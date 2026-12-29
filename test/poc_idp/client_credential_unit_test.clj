(ns poc-idp.client-credential-unit-test
  "CLI e auxiliar das credenciais de cliente confidencial, sem banco. Arquivos só em diretório temporário próprio.
  As conferências sobre um segredo são booleanas: uma falha não o imprime."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.cli :as cli]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db])
  (:import [java.nio.file FileVisitOption Files LinkOption Path]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]
           [java.util HexFormat UUID]))

(def ^:private zero "00000000-0000-0000-0000-000000000000")
(def ^:private uri "https://app.example.test/cb")

(defn code
  "Código da recusa de f, ou nil se não houve."
  [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn permissions! [^Path path text]
  (Files/setPosixFilePermissions path (PosixFilePermissions/fromString text)))

(defn permissions [^Path path]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions path (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))))

(defn child ^Path [^Path directory ^String name]
  (.resolve directory name))

(defn present? [^Path path]
  (Files/exists path (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])))

(defn with-private-directory
  "Executa run com um diretório 0700, de caminho real, e apaga só o que ficou dentro dele, sem seguir links."
  [run]
  (let [directory (.toRealPath (Files/createTempDirectory "poc-idp-credencial" (make-array FileAttribute 0))
                               (make-array LinkOption 0))]
    (permissions! directory "rwx------")
    (try
      (run directory)
      (finally
        (with-open [entries (Files/walk directory (make-array FileVisitOption 0))]
          (doseq [entry (reverse (vec (iterator-seq (.iterator entries))))]
            (Files/delete entry)))))))

(defn- refusal [args]
  (with-redefs [db/datasource (fn [& _] (throw (ex-info "datasource reached" {:code :database})))
                db/close! (fn [& _] nil)]
    (code #(cli/execute args))))

(deftest credential-commands-are-validated-before-the-database
  (doseq [[args expected] [[["client" "create-confidential" zero zero] :usage]
                           [["client" "create-confidential" zero zero "http://app.example.test/cb"] :invalid-redirect-uri]
                           [["client" "create-confidential" zero zero uri] :database]
                           [["client" "add-credential" zero zero zero] :usage]
                           [["client" "add-credential" zero zero "not-a-uuid" "/destino"] :invalid-uuid]
                           ;; O caminho não é UUID nem é lido antes do banco.
                           [["client" "add-credential" zero zero zero "/destino"] :database]
                           [["client" "add-credential" zero zero zero "/destino" "extra"] :usage]
                           [["client" "list-credentials" zero zero] :usage]
                           [["client" "list-credentials" zero zero zero "extra"] :usage]
                           [["client" "list-credentials" zero "not-a-uuid" zero] :invalid-uuid]
                           [["client" "list-credentials" zero zero zero] :database]
                           [["client" "retire-credential" zero zero zero] :usage]
                           [["client" "retire-credential" zero zero zero "not-a-uuid"] :invalid-uuid]
                           [["client" "retire-credential" zero zero zero zero] :database]
                           ;; Os comandos de escopo continuam como estavam.
                           [["client" "set-scopes" zero zero zero zero "ok"] :database]
                           [["client" "get-scopes" zero zero zero zero] :database]]]
    (is (= expected (refusal args)) (str/join " " args))))

(deftest secret-is-43-base64url-characters-and-the-digest-covers-its-ascii-text
  (let [secrets (vec (repeatedly 64 client-secret/generate))]
    (is (true? (every? #(some? (re-matches #"[A-Za-z0-9_-]{43}" %)) secrets)))
    (is (= 64 (count (set secrets)))))
  ;; Vetor público de SHA-256.
  (is (= "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
         (.formatHex (HexFormat/of) (client-secret/digest "abc")))))

(deftest delivery-creates-a-new-private-file-and-never-overwrites
  (with-private-directory
    (fn [directory]
      (let [secret (client-secret/generate)
            target (child directory "segredo")
            destination (client-secret/destination (str target))]
        (is (= target destination))
        (is (false? (present? target)) "a conferência do destino não cria nada")
        (client-secret/deliver! destination secret)
        (is (= "rw-------" (permissions target)))
        (is (= 43 (Files/size target)) "sem quebra de linha")
        (is (true? (= secret (Files/readString target))))
        (testing "arquivo existente fica como está"
          (is (= :secret-file-exists (code #(client-secret/destination (str target)))))
          (is (= :secret-file-exists (code #(client-secret/deliver! target (client-secret/generate)))))
          (is (true? (= secret (Files/readString target)))))
        (testing "link para arquivo existente e link pendente não são seguidos"
          (let [to-file (child directory "atalho")
                dangling (child directory "pendente")
                absent (child directory "ausente")]
            (Files/createSymbolicLink to-file target (make-array FileAttribute 0))
            (Files/createSymbolicLink dangling absent (make-array FileAttribute 0))
            (doseq [link [to-file dangling]]
              (is (= :secret-file-exists (code #(client-secret/destination (str link)))))
              (is (= :secret-file-exists (code #(client-secret/deliver! link (client-secret/generate))))))
            (is (false? (present? absent)))
            (is (true? (= secret (Files/readString target))))))))))

(deftest destination-must-be-an-own-private-directory-without-links
  (with-private-directory
    (fn [directory]
      (let [private (child directory "privado")
            shared (child directory "grupo")
            link (child directory "atalho")
            file (child directory "arquivo")]
        (run! #(Files/createDirectory % (make-array FileAttribute 0)) [private shared])
        (permissions! private "rwx------")
        (permissions! shared "rwxr-x---")
        (Files/createSymbolicLink link private (make-array FileAttribute 0))
        (Files/createFile file (make-array FileAttribute 0))
        (doseq [refused [nil "" "/" (str (child shared "segredo")) (str (child link "segredo"))
                         (str (child file "segredo")) (str (child (child directory "ausente") "segredo"))]]
          (is (= :secret-destination (code #(client-secret/destination refused))) (pr-str refused)))
        (is (= (child private "segredo") (client-secret/destination (str (child private "segredo")))))
        (is (= :secret-delivery-failed
               (code #(client-secret/deliver! (child (child directory "ausente") "segredo")
                                              (client-secret/generate)))))))))

(deftest an-ancestor-that-another-account-can-replace-is-refused
  (with-private-directory
    (fn [directory]
      (let [ancestor (child directory "ancestral")
            private (child ancestor "privado")
            target (str (child private "segredo"))]
        (Files/createDirectory ancestor (make-array FileAttribute 0))
        (Files/createDirectory private (make-array FileAttribute 0))
        (permissions! private "rwx------")
        (doseq [open ["rwxrwxrwx" "rwxrwx---" "rwxr-x-w-"]]
          (permissions! ancestor open)
          (is (= :secret-destination (code #(client-secret/destination target))) open))
        (testing "com o bit sticky, como em /tmp, só o dono troca a entrada"
          (Files/setAttribute ancestor "unix:mode" (int 01777) (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
          (is (= target (str (client-secret/destination target)))))
        (permissions! ancestor "rwxr-xr-x")
        (is (= target (str (client-secret/destination target))))))))

(defn- chmod! [& arguments]
  (let [process (.start (ProcessBuilder. ^java.util.List (into ["/bin/chmod"] (map str) arguments)))]
    (when-not (zero? (.waitFor process))
      (throw (ex-info "chmod falhou" {})))))

;; A ACL estendida é do macOS; nos demais sistemas não há o que conferir aqui.
(deftest an-acl-that-grants-access-to-others-is-refused-and-a-denial-is-not
  (when (str/starts-with? (System/getProperty "os.name") "Mac")
    (with-private-directory
      (fn [directory]
        (let [ancestor (child directory "ancestral")
              private (child ancestor "privado")
              target (str (child private "segredo"))
              destination #(code (fn [] (client-secret/destination target)))
              with-entry (fn [path entry run]
                           (chmod! "+a" entry path)
                           (try (run)
                                (finally (chmod! "-N" path))))]
          (Files/createDirectory ancestor (make-array FileAttribute 0))
          (Files/createDirectory private (make-array FileAttribute 0))
          (permissions! private "rwx------")
          (is (nil? (destination)))
          (testing "no próprio diretório, qualquer concessão, inclusive a que só o arquivo herdaria"
            (doseq [entry ["everyone allow list,search"
                           "everyone allow read,file_inherit,only_inherit"]]
              (with-entry private entry #(is (= :secret-destination (destination)) entry))))
          (testing "num ancestral, só o que permite trocar o caminho"
            (doseq [entry ["everyone allow add_file,delete_child"
                           "everyone allow add_subdirectory"
                           "everyone allow writesecurity"]]
              (with-entry ancestor entry #(is (= :secret-destination (destination)) entry)))
            (with-entry ancestor "everyone allow list,search" #(is (nil? (destination)))))
          (testing "negação, como a do diretório pessoal, não bloqueia"
            (with-entry ancestor "everyone deny delete" #(is (nil? (destination))))
            (with-entry private "everyone deny delete"
              #(let [path (client-secret/destination target)]
                 (client-secret/deliver! path (client-secret/generate))
                 (is (= "rw-------" (permissions path)))))))))))

(deftest credential-refusals-have-stable-codes-and-commit-doubts-name-the-credential
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
        public (fn [data] ((juxt :code :exit) (error-info (ex-info "sintético" data))))
        id (UUID/randomUUID)]
    (doseq [[internal expected] {:unsafe-operator-logging ["unsafe_database_logging" 5]
                                 :unconfirmed-record ["unconfirmed_record" 5]
                                 :credential-limit ["credential_limit" 4]
                                 :secret-destination ["secret_destination_error" 3]
                                 :secret-file-exists ["secret_file_exists" 4]
                                 :secret-delivery-failed ["secret_delivery_error" 5]}]
      (is (= expected (public {:code internal})) internal))
    (doseq [[internal subject] {:client-commit-unknown :client
                                :credential-add-unknown :credential
                                :credential-retire-unknown :credential}]
      (let [data {:code internal subject id}]
        (is (= ["commit_unknown" 5] (public data)))
        (is (true? (str/includes? (:message (error-info (ex-info "sintético" data))) (str id))) internal)))))

(deftest credential-writes-publish-the-recorded-correlation-in-the-envelope
  (let [recorded (UUID/fromString "44444444-4444-4444-8444-444444444444")
        envelope (fn [args]
                   (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                                       (apply cli/-main args))))
                        "correlation"))]
    (doseq [args [["client" "create-confidential" zero zero uri]
                  ["client" "add-credential" zero zero zero "/destino"]
                  ["client" "retire-credential" zero zero zero zero]]]
      (is (= (str recorded) (envelope args)) (second args)))
    (is (false? (= (str recorded) (envelope ["client" "list-credentials" zero zero zero]))))))
