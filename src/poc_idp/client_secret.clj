(ns poc-idp.client-secret
  "Segredo de credencial de cliente confidencial: geração, verificador e entrega num arquivo novo do operador.
  Nada daqui apaga, sobrescreve ou muda a permissão de um arquivo."
  (:require [clojure.string :as str])
  (:import [com.sun.jna Function Native Pointer]
           [java.io IOException]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file FileAlreadyExistsException Files InvalidPathException LinkOption OpenOption Path
            StandardOpenOption]
           [java.nio.file.attribute FileAttribute PosixFilePermission PosixFilePermissions]
           [java.security MessageDigest SecureRandom]
           [java.util Base64]))

(def ^:private random (SecureRandom.))

(defn generate
  "32 bytes do SecureRandom em base64url sem padding: 43 caracteres ASCII."
  []
  (let [octets (byte-array 32)]
    (.nextBytes ^SecureRandom random octets)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets)))

(defn digest
  "SHA-256 do texto ASCII do segredo: o único derivado dele que vai ao banco."
  ^bytes [^String secret]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes secret StandardCharsets/US_ASCII)))

(def ^:private mac? (str/starts-with? (System/getProperty "os.name") "Mac"))

(defn- call ^Object [function return arguments]
  (.invoke (Function/getFunction "c" ^String function) ^Class return (object-array arguments)))

(defn- acl-entries
  "Entradas da ACL estendida do macOS, uma por linha do libc. Nos demais sistemas não há o que ler aqui: a ACL POSIX
  não concede mais que o modo de grupo, que é conferido. Uma ACL que não se consegue ler é erro."
  [^Path path]
  (if-not mac?
    []
    ;; 0x100 é ACL_TYPE_EXTENDED; sem ACL, a chamada devolve nulo com ENOENT.
    (if-let [acl (call "acl_get_file" Pointer [(str path) (int 0x100)])]
      (try
        (if-let [^Pointer text (call "acl_to_text" Pointer [acl nil])]
          (try (vec (rest (str/split-lines (.getString text 0))))
               (finally (call "acl_free" Integer [text])))
          (throw (IOException. "ACL ilegível")))
        (finally (call "acl_free" Integer [acl])))
      (if (= 2 (Native/getLastError))
        []
        (throw (IOException. "ACL ilegível"))))))

(defn- user []
  (System/getProperty "user.name"))

(defn- granted
  "Permissões que a ACL concede a alguém além do usuário do processo e do root. As negações não contam para nenhum
  lado: a ACL padrão do diretório pessoal no macOS só nega. Uma linha fora do formato conta como concessão."
  [^Path path]
  (into #{}
        (mapcat (fn [entry]
                  ;; tipo:uuid:nome:id:allow|deny[,marcas]:permissões
                  (let [[tag _ named _ kind permissions :as fields] (str/split entry #":" -1)]
                    (cond
                      (not= 6 (count fields)) ["ilegível"]
                      (or (str/starts-with? kind "deny") (and (= "user" tag) (#{(user) "root"} named))) []
                      :else (str/split permissions #",")))))
        (acl-entries path)))

;; Com uma destas concedida num ancestral, dá para trocar o que há dentro dele.
(def ^:private replacing #{"write" "append" "delete" "delete_child" "writesecurity" "chown" "ilegível"})

(def ^:private nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- owner [^Path path]
  (.getName (Files/getOwner path nofollow)))

(defn- replaceable?
  "Outra conta consegue trocar o que há neste ancestral? Vale o dono, a escrita de grupo ou de outros sem o bit
  sticky (em /tmp só o dono de cada entrada a renomeia) e a ACL."
  [^Path directory]
  (let [mode (Files/getAttribute directory "unix:mode" nofollow)]
    (or (not (#{(user) "root"} (owner directory)))
        (and (pos? (bit-and mode 022)) (zero? (bit-and mode 01000)))
        (boolean (some replacing (granted directory))))))

;; O diretório é do usuário do processo, sem acesso de grupo, outros ou ACL, sem link em nenhum trecho do caminho e
;; com ancestrais que só esse usuário ou o root trocam. A ACL que o arquivo herdaria também está aqui.
(defn- private-directory? [^Path directory]
  (try
    (and (= directory (.toRealPath directory (make-array LinkOption 0)))
         (Files/isDirectory directory nofollow)
         (= (user) (owner directory))
         (every? #{PosixFilePermission/OWNER_READ PosixFilePermission/OWNER_WRITE PosixFilePermission/OWNER_EXECUTE}
                 (Files/getPosixFilePermissions directory nofollow))
         (empty? (granted directory))
         (not-any? replaceable? (take-while some? (iterate #(.getParent ^Path %) (.getParent directory)))))
    (catch IOException _ false)
    (catch UnsupportedOperationException _ false)))

(defn- file-exists []
  (ex-info "O arquivo do segredo já existe" {:code :secret-file-exists}))

(defn destination
  "Caminho absoluto de um arquivo ainda inexistente num diretório privado. Só lê: quem garante que nada é
  sobrescrito é a criação exclusiva de deliver!."
  ^Path [value]
  (let [path (when (seq value)
               (try (.normalize (.toAbsolutePath (Path/of ^String value (make-array String 0))))
                    (catch InvalidPathException _ nil)))
        parent (some-> ^Path path .getParent)]
    (when-not (and parent (private-directory? parent))
      (throw (ex-info "Destino do segredo recusado" {:code :secret-destination})))
    (when (Files/exists path (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
      (throw (file-exists)))
    path))

(defn deliver!
  "Cria o arquivo já com 0600, sem seguir link nem sobrescrever, grava só o segredo, sem quebra de linha, e volta
  depois de levar arquivo e diretório ao disco. Uma falha pode deixar o arquivo incompleto no destino."
  [^Path destination ^String secret]
  (try
    (with-open [channel (FileChannel/open destination
                                          #{StandardOpenOption/CREATE_NEW StandardOpenOption/WRITE
                                            LinkOption/NOFOLLOW_LINKS}
                                          (into-array FileAttribute [(PosixFilePermissions/asFileAttribute
                                                                      (PosixFilePermissions/fromString "rw-------"))]))]
      (let [buffer (ByteBuffer/wrap (.getBytes secret StandardCharsets/US_ASCII))]
        (while (.hasRemaining buffer)
          (.write channel buffer)))
      (.force channel true))
    (with-open [directory (FileChannel/open (.getParent destination)
                                            (into-array OpenOption [StandardOpenOption/READ]))]
      (.force directory true))
    (catch FileAlreadyExistsException _
      (throw (file-exists)))
    (catch IOException exception
      (throw (ex-info "Falha ao gravar o segredo" {:code :secret-delivery-failed} exception)))))
