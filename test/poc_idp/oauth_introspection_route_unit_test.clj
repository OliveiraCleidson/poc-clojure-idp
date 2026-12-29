(ns poc-idp.oauth-introspection-route-unit-test
  "POST /realms/<uuid>/introspect pelo server/handler inteiro, só pelo contrato público: introspect! e a troca são
  dublês, sem banco, chave, JWT ou Jetty. Todo valor é sintético, e nada lançado chega ao relator dos testes: as
  falhas mostram o rótulo do caso e a expressão conferida, nunca o valor."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.exchange :as oauth-exchange]
            [poc-idp.oauth.introspection :as introspection]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.server :as server]
            [poc-idp.server.token-endpoint :as token-endpoint])
  (:import [java.io ByteArrayInputStream IOException InputStream StringWriter]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql SQLException]
           [java.util Arrays Base64]))

(defmacro ^:private holds [label expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) (str ~label " " ~(pr-str expression))))

(def ^:private realm #uuid "0f0e0d0c-0b0a-4908-8706-abcdefabcdef")
(def ^:private resource #uuid "00000000-0000-4000-8000-0000000000aa")
(def ^:private origin "https://idp.example.test")
(def ^:private path (str "/realms/" realm "/introspect"))
(def ^:private token "MARCA-token.sintetico")
;; A forma emitida: 43 caracteres de base64url, o último com os dois bits baixos em zero.
(def ^:private secret (str "MARCA-segredo-" (apply str (repeat 28 "x")) "A"))
(def ^:private data-source (Object.))
(def ^:private signing-keys (Object.))
(def ^:private body-limit 65536)

(defn- bytes-of ^bytes [^String text]
  (.getBytes text StandardCharsets/UTF_8))

(defn- base64 [^String text]
  (.encodeToString (Base64/getEncoder) (bytes-of text)))

(defn- basic-of [^String user ^String password]
  (str "Basic " (base64 (str user ":" password))))

(def ^:private encoded (base64 (str resource ":" secret)))
(def ^:private basic (str "Basic " encoded))
(def ^:private digest (.digest (MessageDigest/getInstance "SHA-256") (bytes-of secret)))

;; --- pedido e corpos --------------------------------------------------------

(defn- stream [^String text]
  (ByteArrayInputStream. (bytes-of text)))

(defn- headed
  "request com os cabeçalhos trocados; valor nil retira o cabeçalho."
  [request headers]
  (update request :headers #(into {} (remove (comp nil? val)) (merge % headers))))

(defn- post
  "O pedido bom: Basic legível, tipo certo e body (texto ou InputStream)."
  [body]
  {:request-method :post
   :scheme :https
   :uri path
   :headers {"content-type" "application/x-www-form-urlencoded" "authorization" basic}
   :body (if (string? body) (stream body) body)})

(defn- good []
  (post (str "token=" token)))

(defn- untouchable
  "Um corpo que não pode ser lido: toda tentativa é contada em touched e falha."
  [touched]
  (let [refuse (fn []
                 (swap! touched inc)
                 (throw (IOException. "MARCA-leitura")))]
    (proxy [InputStream] []
      (read
        ([] (refuse))
        ([_] (refuse))
        ([_ _ _] (refuse))))))

(defn- metered
  "Um corpo de size bytes, sem tamanho declarado: prefix e depois \"a\", no máximo 1000 por leitura. delivered conta
  os bytes entregues, ends, as vezes em que o fim foi devolvido, e beyond, as leituras pedidas, mesmo de zero bytes,
  depois de entregue um byte além do teto."
  [^String prefix size delivered ends beyond]
  (let [head (bytes-of prefix)
        fill (fn [^bytes target off len]
               (when (> @delivered body-limit)
                 (swap! beyond inc))
               (cond
                 (zero? len) 0
                 (>= @delivered size) (do (swap! ends inc) -1)
                 :else (let [position @delivered
                             n (min len 1000 (- size position))]
                         (dotimes [i n]
                           (let [at (+ position i)]
                             (aset-byte target (+ off i) (if (< at (alength head)) (aget head at) 97))))
                         (swap! delivered + n)
                         n)))]
    (proxy [InputStream] []
      (read
        ([] (let [one (byte-array 1)]
              (if (= -1 (fill one 0 1)) -1 (bit-and 0xff (aget one 0)))))
        ([target] (fill target 0 (alength ^bytes target)))
        ([target off len] (fill target off len))))))

(defn- broken
  "Entrega prefix, se houver, e depois lança o que failure devolver."
  [^String prefix failure]
  (let [left (atom (bytes-of prefix))
        fill (fn [^bytes target off len]
               (let [^bytes head @left
                     n (min len (alength head))]
                 (when (zero? (alength head))
                   (throw (failure)))
                 (System/arraycopy head 0 target off n)
                 (reset! left (Arrays/copyOfRange head (int n) (alength head)))
                 n))]
    (proxy [InputStream] []
      (read
        ([] (throw (failure)))
        ([target] (fill target 0 (alength ^bytes target)))
        ([target off len] (fill target off len))))))

;; --- execução ---------------------------------------------------------------

(defn- exchanged
  "Um pedido pelo handler inteiro, com introspect! trocado. O que for lançado volta em :thrown, a saída e o erro
  padrão em :log, os argumentos de cada chamada em :calls e, em :parses, quantas vezes o leitor do Basic foi tentado.
  O leitor é o original, e o que ele recebe não é guardado."
  ([request] (exchanged {} request))
  ([{:keys [configured answer] :or {configured origin answer (fn [] {:status :active})}} request]
   (let [calls (atom [])
         parses (atom 0)
         parse-basic token-endpoint/basic-client
         outcome (atom nil)
         errors (StringWriter.)]
     (with-redefs-fn {#'introspection/introspect! (fn [& args]
                                                    (swap! calls conj (vec args))
                                                    (answer))
                      #'token-endpoint/basic-client (fn [token68]
                                                      (swap! parses inc)
                                                      (parse-basic token68))}
       (fn []
         (let [printed (with-out-str
                         (binding [*err* errors]
                           (reset! outcome
                                   (try {:response ((server/handler data-source configured true signing-keys) request)}
                                        (catch Throwable failure {:thrown failure})))))]
           (assoc @outcome :log (str printed errors) :calls @calls :parses @parses)))))))

(defn- header-of [response header-name]
  (some (fn [[k v]] (when (= header-name (str/lower-case k)) v)) (:headers response)))

(defn- body-of [result]
  (try (json/read-str (str (:body (:response result))))
       (catch Exception _ ::not-json)))

(defn- token-of [result]
  (:token (nth (first (:calls result)) 4)))

(defn- headers-kept?
  "no-store, JSON, desafio único só no 401, sem cookie e sem CORS."
  [{:keys [status headers] :as response}]
  (let [names (mapv (comp str/lower-case key) headers)]
    (and (= "no-store" (header-of response "cache-control"))
         (str/starts-with? (str (header-of response "content-type")) "application/json")
         (= (when (= 401 status) "Basic realm=\"poc-idp\"") (header-of response "www-authenticate"))
         (>= 1 (count (filter #{"www-authenticate"} names)))
         (not-any? #(or (= "set-cookie" %) (str/starts-with? % "access-control-")) names))))

(defn- silent?
  "Nem resposta nem log trazem valor sintético, credencial, digest ou a instância."
  [{:keys [response log]}]
  (let [printed (str (:headers response) (:body response) log)
        hex (apply str (map #(format "%02x" (bit-and 0xff %)) digest))]
    (not-any? #(str/includes? printed %)
              ["MARCA" secret encoded (str resource) hex (.encodeToString (Base64/getEncoder) ^bytes digest)])))

(defn- logged-safely?
  "Uma só linha, a http_request de sempre, com o status e a correlação da resposta e sem campo novo."
  [{:keys [response log]}]
  (let [lines (remove str/blank? (str/split-lines log))
        line (json/read-str (first lines))
        correlation (header-of response "x-correlation-id")]
    (and (= 1 (count lines))
         (some? (parse-uuid (str correlation)))
         (= ["http_request" (:status response) correlation] (mapv line ["event" "status" "correlation"]))
         (every? #{"timestamp" "level" "source" "event" "correlation" "status" "origin_match" "csrf_match"}
                 (keys line)))))

(def ^:private error-codes
  {400 "invalid_request" 401 "invalid_client" 413 "invalid_request" 503 "temporarily_unavailable"})

(defn- answered [label result status body]
  (holds label (nil? (:thrown result)))
  (holds label (= status (:status (:response result))))
  (holds label (= body (body-of result)))
  (holds label (headers-kept? (:response result)))
  (holds label (logged-safely? result))
  (holds label (silent? result)))

(defn- refused
  "Erro só com o código, sem chamar introspect!. Fora do 401 a recusa vem antes da credencial, e o Basic nem é
  tentado."
  [label result status]
  (answered label result status {"error" (error-codes status)})
  (holds label (empty? (:calls result)))
  (when-not (= 401 status)
    (holds label (zero? (:parses result)))))

(defn- unread
  "Recusa sem nenhuma leitura do corpo."
  ([label request status] (unread label {} request status))
  ([label options request status]
   (let [touched (atom 0)]
     (refused label (exchanged options (assoc request :body (untouchable touched))) status)
     (holds label (zero? @touched)))))

(defn- accepted
  "O pedido válido, controle das recusas: uma leitura do Basic e uma chamada."
  [label result expected-token]
  (answered label result 200 {"active" true})
  (holds label (= 1 (:parses result)))
  (holds label (= 1 (count (:calls result))))
  (holds label (= expected-token (token-of result))))

;; --- emissor ----------------------------------------------------------------

(def ^:private forwarded-https
  {"host" "idp.example.test" "forwarded" "proto=https;host=idp.example.test" "x-forwarded-proto" "https"
   "x-forwarded-host" "idp.example.test"})

(def ^:private forwarded-http
  {"host" "MARCA-host.example" "forwarded" "proto=http;host=MARCA-host.example" "x-forwarded-proto" "http"
   "x-forwarded-host" "MARCA-host.example"})

(deftest without-a-configured-https-issuer-every-introspection-is-503-before-anything-else
  (doseq [[index configured] (map-indexed vector ["http://idp.example.test" "http://127.0.0.1:8080"
                                                  "https://idp.example.test/base" "" nil])
          [case-name request] {:good (good)
                               :anonymous (headed (good) {"authorization" nil})
                               :everything-wrong (-> (good)
                                                     (assoc :query-string "x=MARCA-query")
                                                     (headed {"origin" "https://MARCA-app.example.test"
                                                              "content-encoding" "gzip"
                                                              "content-type" "text/plain"
                                                              "authorization" (str basic "," basic)}))
                               :claims-https (headed (good) forwarded-https)}]
    (unread [:issuer index case-name] {:configured configured} request 503)))

(deftest forwarded-host-and-scheme-do-not-take-the-issuer-away
  (let [result (exchanged (-> (good) (assoc :scheme :http) (headed forwarded-http)))]
    (accepted :forwarded result token)
    (holds :forwarded (= origin (nth (first (:calls result)) 2)))))

;; --- recusas antes do corpo -------------------------------------------------

(deftest query-origin-encoding-media-and-ambiguous-authorization-are-400-before-the-body
  (testing "o mesmo defeito, com credencial boa e sem credencial: o 400 vem antes do 401 e de qualquer leitura"
    (doseq [[case-name request]
            {:empty-query (assoc (good) :query-string "")
             :query (assoc (good) :query-string "token=MARCA-query")
             :own-origin (headed (good) {"origin" origin})
             :null-origin (headed (good) {"origin" "null"})
             :empty-origin (headed (good) {"origin" ""})
             :gzip (headed (good) {"content-encoding" "gzip"})
             :identity (headed (good) {"content-encoding" "identity"})
             :no-type (headed (good) {"content-type" nil})
             :json (headed (good) {"content-type" "application/json"})
             :multipart (headed (good) {"content-type" "multipart/form-data; boundary=x"})
             :plain (headed (good) {"content-type" "text/plain"})
             :latin-1 (headed (good) {"content-type" "application/x-www-form-urlencoded; charset=iso-8859-1"})
             :near-type (headed (good) {"content-type" "application/x-www-form-urlencodedx"})
             :repeated-type (headed (good) {"content-type" (str "application/x-www-form-urlencoded,"
                                                                "application/x-www-form-urlencoded")})}]
      (unread [case-name :basic] request 400)
      (unread [case-name :anonymous] (headed request {"authorization" nil}) 400)))
  (testing "Authorization combinada por vírgula, que é como o adaptador entrega o cabeçalho repetido"
    (doseq [[case-name value] {:repeated (str basic "," basic)
                               :repeated-spaced (str basic ", " basic)
                               :two-users (str basic "," (basic-of (str (random-uuid)) secret))
                               :basic-then-bearer (str basic ", Bearer MARCA-portador")
                               :bearer-then-basic (str "Bearer MARCA-portador," basic)
                               :unreadable-twice "Basic !!!, Basic !!!"}]
      (unread case-name (headed (good) {"authorization" value}) 400))))

;; --- corpo ------------------------------------------------------------------

(defn- sized
  "Manda um corpo de size bytes começado por prefix; devolve o resultado e o que foi lido."
  [prefix size headers]
  (let [delivered (atom 0)
        ends (atom 0)
        beyond (atom 0)
        result (exchanged (headed (post (metered prefix size delivered ends beyond)) headers))]
    {:result result :delivered @delivered :ends @ends :beyond @beyond}))

(def ^:private extended (str "token=" token "&token_type_hint=MARCA-dica&extensao="))

(deftest exactly-65536-raw-bytes-with-an-extension-are-accepted
  (let [{:keys [result delivered ends]} (sized extended body-limit {})]
    (accepted :exact result token)
    (holds :exact (= body-limit delivered))
    (holds :exact (>= 1 ends))))

(deftest one-byte-more-is-413-whatever-else-is-wrong
  (doseq [[case-name prefix headers]
          [[:basic extended {}]
           [:anonymous extended {"authorization" nil}]
           [:unreadable extended {"authorization" "Basic !!!"}]
           [:bearer extended {"authorization" "Bearer MARCA-portador"}]
           [:duplicate "token=MARCA-a&token=MARCA-b&extensao=" {}]
           [:body-secret "token=MARCA-a&client_secret=MARCA-s&extensao=" {"authorization" nil}]
           [:no-token "extensao=" {}]
           [:empty-name "token=MARCA-a&=MARCA-v&extensao=" {"authorization" "Basic !!!"}]
           [:empty-name-readable "token=MARCA-a&=MARCA-v&extensao=" {}]
           [:short-length extended {"content-length" "12"}]]]
    (let [{:keys [result delivered beyond]} (sized prefix (inc body-limit) headers)]
      (refused case-name result 413)
      (holds case-name (= (inc body-limit) delivered))
      (holds case-name (zero? beyond)))))

(deftest the-body-is-read-at-most-up-to-one-byte-past-the-limit
  (let [{:keys [result delivered beyond]} (sized extended 10000000 {})]
    (refused :endless result 413)
    (holds :endless (= (inc body-limit) delivered))
    (holds :endless (zero? beyond)))
  ;; Controle do contador: entregue o byte excedente, a leitura de zero bytes pedida aqui é contada.
  (let [delivered (atom 0)
        beyond (atom 0)
        ^InputStream body (metered extended 10000000 delivered (atom 0) beyond)
        octets (byte-array (inc body-limit))]
    (.readNBytes body octets 0 (alength octets))
    (holds :control (= (inc body-limit) @delivered))
    (holds :control (zero? @beyond))
    (.read body octets 0 0)
    (holds :control (= 1 @beyond))))

(deftest a-large-declared-length-does-not-refuse-a-small-body
  (accepted :long-length (exchanged (headed (good) {"content-length" "999999"})) token))

(deftest a-read-failure-is-400
  (doseq [[case-name prefix] {:at-once "" :midway "token=MARCA-metade"}
          [who authorization] {:basic basic :anonymous nil :unreadable "Basic !!!"}]
    (let [body (broken prefix #(IOException. "MARCA-leitura"))]
      (refused [case-name who] (exchanged (headed (post body) {"authorization" authorization})) 400))))

(deftest a-fatal-error-while-reading-is-not-suppressed
  (let [failure (StackOverflowError. "MARCA-fatal")
        result (exchanged (post (broken "" (constantly failure))))]
    (holds :read (identical? failure (:thrown result)))
    (holds :read (empty? (:calls result)))
    (holds :read (silent? result))))

;; --- forma ------------------------------------------------------------------

(def ^:private refused-bodies
  ["" "x=1" "token_type_hint=access_token"
   "token=" "token" "token=&x=1"
   "token=MARCA-a&token=MARCA-a" "token=MARCA-a&token=" "token=&token=" "token=MARCA-a&tok%65n=MARCA-b"
   "token=MARCA-a&x=1&x=2" "token=MARCA-a&x=&x=" "token=MARCA-a&x+y=1&x%20y=2"
   "token=MARCA-a&token_type_hint=x&token_type_hint=x"
   "token=MARCA-a&client_secret=MARCA-s" "token=MARCA-a&client_secret=" "token=MARCA-a&client_secret"
   "token=MARCA-a&client%5Fsecret=" "token=MARCA-a&client_assertion=MARCA-j" "token=MARCA-a&client_assertion="
   "token=MARCA-a&client_assertion_type=MARCA-t" "token=MARCA-a&client_assertion_type="
   "token=%" "token=%4" "token=%zz" "token=%+1" "token=%C3%28" "token=MARCA-a&x=%FF"
   "token=MARCA a" "token=MARCA#a" "token=MARCA-a&x=\u00e9"])

(deftest form-refusals-are-400-and-come-before-the-credential
  (doseq [[index body] (map-indexed vector refused-bodies)
          [who authorization] {:basic basic :anonymous nil :unreadable "Basic !!!"
                               :bearer "Bearer MARCA-portador"}]
    (refused [index who] (exchanged (headed (post body) {"authorization" authorization})) 400))
  (refused :no-body (exchanged (assoc (good) :body nil)) 400))

(deftest the-form-is-decoded-once-and-hint-and-extensions-are-ignored
  (doseq [[index [body expected]]
          (map-indexed vector
                       [["token=MARCA-token" "MARCA-token"]
                        ["token=MARCA-a%252Eb" "MARCA-a%2Eb"]
                        ["token=MARCA-a%2Eb" "MARCA-a.b"]
                        ["token=MARCA-a+b" "MARCA-a b"]
                        ["tok%65n=MARCA-token" "MARCA-token"]
                        ["&token=MARCA-token&&" "MARCA-token"]
                        ["token_type_hint=refresh_token&token=MARCA-token" "MARCA-token"]
                        ["token=MARCA-token&token_type_hint=&client_id=MARCA-c&resource=MARCA-r&scope=&x"
                         "MARCA-token"]])]
    (accepted index (exchanged (post body)) expected))
  (doseq [[case-name content-type] {:charset "application/x-www-form-urlencoded; charset=UTF-8"
                                    :quoted "Application/X-WWW-Form-Urlencoded;charset=\"utf-8\""}]
    (accepted case-name (exchanged (headed (good) {"content-type" content-type})) token)))

(def ^:private empty-name-bodies
  ["token=MARCA-a&=MARCA-v" "token=MARCA-a&=" "=MARCA-v&token=MARCA-a" "=&token=MARCA-a"
   "token=MARCA-a&=&token_type_hint=access_token"])

(deftest an-empty-field-name-is-a-form-error-even-with-a-valid-token
  (doseq [[index body] (map-indexed vector empty-name-bodies)
          [who authorization] {:basic basic
                               :anonymous nil
                               :unreadable "Basic !!!MARCA"
                               :unissued-secret (basic-of (str resource) "MARCA-curto")
                               :bearer "Bearer MARCA-portador"}]
    (refused [:empty-name index who] (exchanged (headed (post body) {"authorization" authorization})) 400)))

;; --- credencial -------------------------------------------------------------

(deftest an-absent-unreadable-or-foreign-credential-is-401-with-the-basic-challenge
  (doseq [[case-name authorization]
          {:absent nil
           :empty ""
           :scheme-only "Basic"
           :not-base64 "Basic !!!"
           :only-padding "Basic ===="
           :no-colon (str "Basic " (base64 "MARCA-sem-separador"))
           :not-a-uuid (basic-of "MARCA-cliente" secret)
           :uppercase-uuid (basic-of (str/upper-case (str resource)) secret)
           :empty-secret (basic-of (str resource) "")
           :short-secret (basic-of (str resource) (subs secret 0 42))
           :long-secret (basic-of (str resource) (str secret "A"))
           :unissued-ending (basic-of (str resource) (str (subs secret 0 42) "B"))
           :extra-colon (basic-of (str resource) (str secret ":x"))
           :bearer "Bearer MARCA-portador"
           :digest "Digest MARCA-resumo"
           :no-scheme "MARCA-solto"}]
    (refused case-name (exchanged (headed (good) {"authorization" authorization})) 401)))

(deftest a-refused-link-is-401-after-one-call
  (let [result (exchanged {:answer (fn [] {:status :invalid-client})} (good))]
    (answered :link result 401 {"error" "invalid_client"})
    (holds :link (= 1 (count (:calls result))))))

(deftest introspect-gets-only-the-instance-the-digest-and-the-token
  (let [result (exchanged (good))
        [ds handed-keys public-origin realm-id credential :as args] (first (:calls result))]
    (accepted :call result token)
    (holds :call (= 5 (count args)))
    (holds :call (identical? data-source ds))
    (holds :call (identical? signing-keys handed-keys))
    (holds :call (= [origin realm] [public-origin realm-id]))
    (holds :call (= #{:resource-id :secret-hash :token} (set (keys credential))))
    (holds :call (= resource (:resource-id credential)))
    (holds :call (Arrays/equals ^bytes digest ^bytes (:secret-hash credential)))))

(deftest a-large-token-arrives-whole-and-once-only-with-a-readable-basic
  (doseq [[case-name size] {:twenty-kib (* 20 1024)
                            :fills-the-limit (- body-limit (count "token="))}]
    (let [large (str "MARCA." (apply str (repeat (- size 6) "A")))
          body (str "token=" large)]
      (accepted case-name (exchanged (post body)) large)
      (refused [case-name :unreadable] (exchanged (headed (post body) {"authorization" "Basic !!!"})) 401))))

;; --- resultado --------------------------------------------------------------

(deftest active-and-inactive-are-200-with-only-the-boolean
  (doseq [[status active] {:active true :inactive false}]
    (let [result (exchanged {:answer (fn [] {:status status})} (good))]
      (answered status result 200 {"active" active})
      (holds status (= (str "{\"active\":" active "}") (str/replace (str (:body (:response result))) #"\s" "")))
      (holds status (= 1 (count (:calls result)))))))

(deftest unavailability-unexpected-results-and-technical-failures-are-503
  (doseq [[case-name answer]
          {:unavailable (fn [] {:status :unavailable})
           :unknown-status (fn [] {:status :MARCA-outro})
           :text-status (fn [] {:status "active"})
           :nil-status (fn [] {:status nil})
           :empty-map (fn [] {})
           :nothing (fn [] nil)
           :ex-info (fn [] (throw (ex-info "MARCA-falha" {:token "MARCA-dado"})))
           :sql (fn [] (throw (SQLException. "MARCA-falha")))
           :io (fn [] (throw (IOException. "MARCA-falha")))
           :runtime (fn [] (throw (RuntimeException. "MARCA-falha")))
           :error (fn [] (throw (AssertionError. "MARCA-falha")))}]
    (let [result (exchanged {:answer answer} (good))]
      (answered case-name result 503 {"error" "temporarily_unavailable"})
      (holds case-name (= 1 (count (:calls result)))))))

(deftest virtual-machine-error-and-thread-death-are-not-suppressed
  (doseq [[case-name failure] {:stack (StackOverflowError. "MARCA-fatal")
                               :memory (OutOfMemoryError. "MARCA-fatal")
                               :internal (InternalError. "MARCA-fatal")
                               :thread-death (ThreadDeath.)}]
    (let [result (exchanged {:answer (fn [] (throw failure))} (good))]
      (holds case-name (identical? failure (:thrown result)))
      (holds case-name (= 1 (count (:calls result))))
      (holds case-name (silent? result)))))

(deftest a-result-with-anything-besides-the-status-is-503-even-with-a-known-status
  (doseq [[case-name returned]
          {:active-and-subject {:status :active :sub "MARCA-sujeito"}
           :active-and-nil {:status :active :sub nil}
           :active-and-flag {:status :active :active false}
           :active-and-text-key {:status :active "status" "MARCA-estado"}
           :inactive-and-reason {:status :inactive :reason "MARCA-motivo"}
           :invalid-client-and-reason {:status :invalid-client :reason "MARCA-motivo"}
           :unavailable-and-detail {:status :unavailable :detail "MARCA-detalhe"}
           :text-key-only {"status" :active}
           :bare-keyword :active}]
    (let [result (exchanged {:answer (fn [] returned)} (good))]
      (answered case-name result 503 {"error" "temporarily_unavailable"})
      (holds case-name (= 1 (count (:calls result)))))))

;; --- o que não é a rota -----------------------------------------------------

(deftest only-the-exact-post-reaches-introspect
  (doseq [[case-name changes]
          {:uppercase-realm {:uri (str "/realms/" (str/upper-case (str realm)) "/introspect")}
           :compact-realm {:uri (str "/realms/" (str/replace (str realm) "-" "") "/introspect")}
           :short-realm {:uri "/realms/1-1-1-1-1/introspect"}
           :no-realm {:uri "/realms//introspect"}
           :trailing-slash {:uri (str path "/")}
           :suffix {:uri (str path "x")}
           :below {:uri (str path "/status")}
           :capitalized {:uri (str "/realms/" realm "/Introspect")}
           :double-slash {:uri (str "/realms/" realm "//introspect")}
           :prefix {:uri (str "/x" path)}
           :root {:uri "/introspect"}
           :get {:request-method :get}
           :head {:request-method :head}
           :put {:request-method :put}
           :patch {:request-method :patch}
           :delete {:request-method :delete}
           :options {:request-method :options}}]
    (let [result (exchanged (merge (good) changes))
          response (:response result)]
      (holds case-name (= 404 (:status response)))
      (holds case-name (empty? (:calls result)))
      (holds case-name (nil? (header-of response "www-authenticate")))
      (holds case-name (not (str/includes? (str (:body response)) "\"active\"")))
      (holds case-name (silent? result)))))

(defn- oversized
  "8193 bytes, um acima do limite das demais rotas, num POST sem credencial."
  [uri]
  {:request-method :post
   :uri uri
   :headers {"content-type" "application/x-www-form-urlencoded"}
   :body (stream (subs (str "grant_type=authorization_code&extensao=" (apply str (repeat 8193 "a"))) 0 8193))})

(deftest the-token-route-keeps-its-8192-byte-limit
  (let [trades (atom 0)]
    (with-redefs-fn {#'oauth-exchange/exchange! (fn [& _] (swap! trades inc) {:status :invalid-grant})}
      (fn []
        (let [result (exchanged (oversized (str "/realms/" realm "/token")))]
          (holds :token (= 413 (:status (:response result))))
          (holds :token (= {"error" "invalid_request"} (body-of result)))
          (holds :token (empty? (:calls result))))))
    (holds :token (zero? @trades))))

(deftest the-other-strict-readers-keep-their-rules
  (holds :token-reader (= {"grant_type" "a" "" "x"} (oauth-request/read-token-form "grant_type=a&=x&scope=")))
  (holds :screen-reader (= {"a" "1" "" "x" "b" ""} (oauth-request/read-form "a=1&=x&b=")))
  (holds :token-cap (= 1 (count (oauth-request/read-token-form (str "a=" (apply str (repeat 8190 "x")))))))
  (holds :token-cap (nil? (oauth-request/read-token-form (str "a=" (apply str (repeat 8191 "x")))))))

(deftest the-common-routes-keep-their-behaviour
  (let [large (exchanged (oversized (str "/realms/" realm "/login")))
        live (exchanged {:request-method :get :uri "/api/health/live" :headers {}})]
    (holds :login (= 413 (:status (:response large))))
    (holds :login (= "A solicitação é grande demais." (:body (:response large))))
    (holds :login (str/starts-with? (str (header-of (:response large) "content-type")) "text/plain"))
    (holds :live (= [200 "{\"status\":\"live\"}"] ((juxt :status :body) (:response live))))))
