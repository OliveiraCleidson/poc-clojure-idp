(ns poc-idp.token-endpoint-test
  "Entrada HTTP da troca com dublês: sem banco, sem assinador e sem a troca real. Só valores sintéticos."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.client :as client]
            [poc-idp.server :as server]
            [poc-idp.server.token-endpoint :as token-endpoint])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql SQLException]
           [java.util Arrays Base64]))

(def ^:private realm #uuid "00000000-0000-4000-8000-000000000001")
(def ^:private client-text "00000000-0000-4000-8000-0000000000aa")
(def ^:private origin "https://idp.example.test")
(def ^:private redirect "https://app.example.test/cb?keep=1")
(def ^:private app-origin "https://app.example.test")
(def ^:private sentinel "SENTINELA-troca")
(def ^:private token-body "{\"token_type\":\"Bearer\"}")

(def ^:private valid
  {"grant_type" "authorization_code"
   "client_id" client-text
   "redirect_uri" redirect
   "code" (str sentinel "-code")
   "code_verifier" (str sentinel "-verifier")})

(defn- encoded [value]
  (URLEncoder/encode ^String value "UTF-8"))

(defn- form [fields]
  (str/join "&" (for [[key value] fields] (str (encoded key) "=" (encoded value)))))

(defn- request-of [body]
  {:request-method :post
   :uri (str "/realms/" realm "/token")
   :headers {"content-type" "application/x-www-form-urlencoded"}
   :body body})

(defn- from [request sent]
  (assoc-in request [:headers "origin"] sent))

(defn- call
  "Chama a entrada com dublês e devolve a resposta, as chamadas à troca, as leituras de cadastro e o log."
  ([request] (call request {}))
  ([request doubles]
   (let [{:keys [exchange signer public-origin read-client]}
         (merge {:exchange (fn [& _] {:status :ok :body token-body})
                 :signer (fn [_] ::issue)
                 :public-origin origin
                 :read-client (fn [& _] {:client {:redirect_uri redirect}})}
                doubles)
         exchanged (atom [])
         reads (atom [])
         response (atom nil)
         deps {:ds ::ds
               :origin public-origin
               :signer-for signer
               :exchange! (fn [& args] (swap! exchanged conj (vec args)) (apply exchange args))
               :same-origin? @#'server/same-origin?
               :form-type? @#'server/utf8-form-type?
               :max-body-bytes 8192}
         sent (update request :body
                      #(when % (ByteArrayInputStream. (.getBytes ^String % StandardCharsets/UTF_8))))
         log (with-redefs [client/read-client (fn [& args] (swap! reads conj (vec args)) (apply read-client args))]
               (with-out-str (reset! response (token-endpoint/handle deps realm sent "correlacao-sintetica"))))]
     {:response @response :exchanged @exchanged :reads @reads :log log})))

(defn- error-of [response]
  [(:status response) (get (json/read-str (:body response)) "error")])

(defn- allow-origin [response]
  (get-in response [:headers "access-control-allow-origin"]))

(defn- uncached-and-contained [{:keys [response log]}]
  (is (= ["application/json" "no-store" "no-cache" "Origin"]
         (mapv #(get (:headers response) %) ["content-type" "cache-control" "pragma" "vary"])))
  (is (not (contains? (:headers response) "access-control-allow-credentials")))
  (is (not (contains? (:headers response) "set-cookie")))
  (is (not (str/includes? (str (:headers response) (:body response) log) sentinel))))

(deftest only-a-token-post-on-a-uuid-realm-is-routed
  (is (= realm (token-endpoint/realm-of {:request-method :post :uri (str "/realms/" realm "/token")})))
  (doseq [request [{:request-method :get :uri (str "/realms/" realm "/token")}
                   {:request-method :options :uri (str "/realms/" realm "/token")}
                   {:request-method :post :uri (str "/realms/" realm "/token/")}
                   {:request-method :post :uri (str "/realms/" realm "/authorize")}
                   {:request-method :post :uri "/realms/abc/token"}]]
    (is (nil? (token-endpoint/realm-of request)) (pr-str request))))

(deftest a-valid-request-reaches-the-exchange-once-with-the-literal-grant
  (let [result (call (request-of (form valid)))]
    (is (= 200 (get-in result [:response :status])))
    (is (= token-body (get-in result [:response :body])))
    (is (= [[::ds realm {:client-id (parse-uuid client-text)
                         :redirect-uri redirect
                         :code (str sentinel "-code")
                         :code-verifier (str sentinel "-verifier")
                         :resource nil}
             ::issue]]
           (:exchanged result)))
    (is (= [] (:reads result)) "sem Origin não há leitura de cadastro")
    (is (nil? (allow-origin (:response result))))
    (uncached-and-contained result))
  (testing "resource segue literal, extensão única é ignorada e vazio é ausente"
    (doseq [[extra resource] [[{"resource" "https://api.example.test/a?b=%2F"} "https://api.example.test/a?b=%2F"]
                              [{"resource" ""} nil]
                              [{"extensao" "x"} nil]
                              [{"client_secret" ""} nil]]]
      (let [result (call (request-of (form (merge valid extra))))]
        (is (= 200 (get-in result [:response :status])) (pr-str extra))
        (is (= resource (:resource (nth (first (:exchanged result)) 2))) (pr-str extra))))))

(deftest a-refused-request-never-reaches-the-exchange
  (let [ok (form valid)
        without #(form (dissoc valid %))
        with #(form (merge valid %))
        content-type (fn [value] (assoc-in (request-of ok) [:headers "content-type"] value))]
    (doseq [[label request status error]
            [["query" (assoc (request-of ok) :query-string (str "code=" sentinel)) 400 "invalid_request"]
             ["query vazia" (assoc (request-of ok) :query-string "") 400 "invalid_request"]
             ["sem tipo" (update (request-of ok) :headers dissoc "content-type") 400 "invalid_request"]
             ["outro tipo" (content-type "application/json") 400 "invalid_request"]
             ["outro charset" (content-type "application/x-www-form-urlencoded; charset=ISO-8859-1")
              400 "invalid_request"]
             ["aspa incompleta" (content-type "application/x-www-form-urlencoded; charset=\"utf-8")
              400 "invalid_request"]
             ["sem corpo" (request-of nil) 400 "invalid_request"]
             ["trecho sem =" (request-of (str ok "&extensao")) 400 "invalid_request"]
             ["trecho vazio" (request-of (str ok "&")) 400 "invalid_request"]
             ["percent inválido" (request-of (str ok "&extensao=%zz")) 400 "invalid_request"]
             ["UTF-8 inválido" (request-of (str ok "&extensao=%ff")) 400 "invalid_request"]
             ["campo repetido" (request-of (str ok "&code=outro")) 400 "invalid_request"]
             ["desconhecido repetido" (request-of (str ok "&x=1&x=2")) 400 "invalid_request"]
             ["vazio repetido" (request-of (str ok "&resource=&resource=a")) 400 "invalid_request"]
             ["repetido depois de decodificar" (request-of (str ok "&co%64e=outro")) 400 "invalid_request"]
             ["acima do limite" (request-of (str ok "&x=" (apply str (repeat 8192 "a")))) 413 "invalid_request"]
             ["client_secret" (request-of (with {"client_secret" sentinel})) 400 "invalid_client"]
             ["client_assertion" (request-of (with {"client_assertion" sentinel})) 400 "invalid_client"]
             ["client_assertion_type" (request-of (with {"client_assertion_type" "urn:x"})) 400 "invalid_client"]
             ["sem grant_type" (request-of (without "grant_type")) 400 "invalid_request"]
             ["outro grant_type" (request-of (with {"grant_type" "refresh_token"})) 400 "unsupported_grant_type"]
             ["sem client_id" (request-of (without "client_id")) 400 "invalid_request"]
             ["client_id fora da forma" (request-of (with {"client_id" sentinel})) 400 "invalid_request"]
             ["sem redirect_uri" (request-of (without "redirect_uri")) 400 "invalid_request"]
             ["sem code" (request-of (without "code")) 400 "invalid_request"]
             ["code vazio" (request-of (with {"code" ""})) 400 "invalid_request"]
             ["sem code_verifier" (request-of (without "code_verifier")) 400 "invalid_request"]]]
      (testing label
        (let [result (call request)]
          (is (= [status error] (error-of (:response result))))
          (is (= (json/write-str {"error" error}) (get-in result [:response :body])))
          (is (= [] (:exchanged result)))
          (is (nil? (allow-origin (:response result))))
          (uncached-and-contained result))))))

(deftest an-authorization-header-is-refused-by-its-scheme-and-never-redeems
  (let [asked (atom [])
        recording {:signer (fn [id] (swap! asked conj id) ::issue)}
        basic "Basic realm=\"poc-idp\""
        bearer "Bearer realm=\"poc-idp\""
        ;; Basic com Origin é outra recusa, conferida à parte.
        request-with (fn [value]
                       (cond-> (assoc-in (request-of (form valid)) [:headers "authorization"] value)
                         (not (str/starts-with? (str/lower-case value) "basic ")) (from app-origin)))
        refused-with (fn [value status error challenge]
                       (let [result (call (request-with value) recording)]
                         (is (= [status error] (error-of (:response result))) (pr-str value))
                         (is (= (json/write-str {"error" error}) (get-in result [:response :body])) (pr-str value))
                         (is (= challenge (get-in result [:response :headers "www-authenticate"])) (pr-str value))
                         (is (= [] (:exchanged result) (:reads result)) (pr-str value))
                         (is (nil? (allow-origin (:response result))) (pr-str value))
                         (uncached-and-contained result)))]
    (testing "Basic e Bearer, em qualquer caixa: o desafio é constante"
      (doseq [[value challenge] [[(str "Basic " sentinel) basic]
                                 [(str "basic " sentinel) basic]
                                 [(str "BASIC " sentinel "==") basic]
                                 [(str "bAsIc   " sentinel) basic]
                                 [(str "Bearer " sentinel) bearer]
                                 [(str "bearer " sentinel) bearer]
                                 [(str "BEARER " sentinel) bearer]
                                 [(str "BeArEr a.b-c_d~e+f/" sentinel "=") bearer]]]
        (refused-with value 401 "invalid_client" challenge)))
    (testing "ambíguo, malformado ou de outro esquema"
      (doseq [value [""
                     " "
                     sentinel
                     "Basic"
                     "Basic "
                     "Bearer"
                     (str "Basic " sentinel " " sentinel)
                     (str "Basic " sentinel ",Basic " sentinel)
                     (str "Basic " sentinel ", Bearer " sentinel)
                     (str "Basic\t" sentinel)
                     (str " Basic " sentinel)
                     (str "Basic " sentinel " ")
                     (str "Basic " sentinel "=" sentinel)
                     (str "Basic " sentinel "\n")
                     (str "Basic realm=\"" sentinel "\"")
                     (str "Basic " sentinel "ção")
                     (str "BasicX " sentinel)
                     (str "Digest " sentinel)
                     (str "DPoP " sentinel)]]
        (refused-with value 400 "invalid_request" nil)))
    (is (= [] @asked) "o assinador não é consultado")))

(deftest the-origin-of-the-registered-client-is-allowed-without-credentials
  (let [request (request-of (form valid))]
    (doseq [[sent registered] [[app-origin redirect]
                               ["HTTPS://APP.EXAMPLE.TEST" redirect]
                               ["https://app.example.test:443" redirect]
                               [app-origin "https://app.example.test:443/cb"]]]
      (testing sent
        (let [result (call (from request sent) {:read-client (fn [& _] {:client {:redirect_uri registered}})})]
          (is (= 200 (get-in result [:response :status])))
          (is (= sent (allow-origin (:response result))))
          (is (= [[::ds realm (parse-uuid client-text) nil]] (:reads result)))
          (is (= 1 (count (:exchanged result))))
          (uncached-and-contained result))))
    (doseq [sent ["null"
                  ""
                  "https://evil.example.test"
                  "http://app.example.test"
                  "https://app.example.test:8443"
                  "https://app.example.test.evil.test"
                  "https://app.example.test,https://app.example.test"
                  "https://app.example.test, https://evil.example.test"
                  "https://app.example.test https://evil.example.test"
                  (str "https://" sentinel ".example.test")]]
      (testing (str "recusa " sent)
        (let [result (call (from request sent))]
          (is (= [400 "invalid_request"] (error-of (:response result))))
          (is (nil? (allow-origin (:response result))))
          (is (= [] (:exchanged result)))
          (uncached-and-contained result))))
    (testing "cliente desconhecido no realm não tem origem"
      (let [result (call (from request app-origin) {:read-client (fn [& _] nil)})]
        (is (= [400 "invalid_request"] (error-of (:response result))))
        (is (nil? (allow-origin (:response result))))
        (is (= [] (:exchanged result)))))
    (testing "sem client_id não há o que conferir"
      (let [result (call (from (request-of (form (dissoc valid "client_id"))) app-origin))]
        (is (= [400 "invalid_request"] (error-of (:response result))))
        (is (= [] (:reads result) (:exchanged result)))))))

(deftest every-answer-after-the-origin-check-keeps-the-origin
  (doseq [[label body doubles status error]
          [["invalid_grant" (form valid) {:exchange (fn [& _] {:status :invalid-grant})} 400 "invalid_grant"]
           ["invalid_target" (form valid) {:exchange (fn [& _] {:status :invalid-target})} 400 "invalid_target"]
           ["grant_type" (form (assoc valid "grant_type" "password")) {} 400 "unsupported_grant_type"]
           ["segredo" (form (assoc valid "client_secret" sentinel)) {} 400 "invalid_client"]
           ["sem chave" (form valid) {:signer (fn [_] nil)} 503 "temporarily_unavailable"]
           ["falha da troca" (form valid) {:exchange (fn [& _] (throw (ex-info sentinel {:code sentinel})))}
            503 "temporarily_unavailable"]]]
    (testing label
      (let [result (call (from (request-of body) app-origin) doubles)]
        (is (= [status error] (error-of (:response result))))
        (is (= app-origin (allow-origin (:response result))))
        (uncached-and-contained result)))))

(deftest without-a-key-or-an-https-issuer-nothing-is-consumed
  (let [request (request-of (form valid))
        asked (atom [])]
    (doseq [[label doubles] [["sem chave" {:signer (fn [_] nil)}]
                             ["origem http" {:public-origin "http://idp.example.test"
                                             :signer (fn [id] (swap! asked conj id) ::issue)}]
                             ["origem ausente" {:public-origin nil
                                                :signer (fn [id] (swap! asked conj id) ::issue)}]]]
      (testing label
        (let [result (call request doubles)]
          (is (= [503 "temporarily_unavailable"] (error-of (:response result))))
          (is (= [] (:exchanged result)))
          (uncached-and-contained result))))
    (is (= [] @asked) "sem emissor HTTPS o assinador nem é pedido")))

(deftest an-ordinary-error-is-contained-and-a-jvm-error-keeps-propagating
  (let [request (from (request-of (form valid)) app-origin)
        logged #(json/read-str (str/trim (:log %)))
        throwing (fn [failure] (fn [& _] (throw failure)))]
    (doseq [failure [(Error. sentinel (IllegalStateException. sentinel))
                     (AssertionError. sentinel)
                     (NoClassDefFoundError. sentinel)]
            [label doubles allowed] [["na troca" {:exchange (throwing failure)} app-origin]
                                     ["no assinador" {:signer (throwing failure)} app-origin]
                                     ["antes da origem" {:read-client (throwing failure)} nil]]]
      (testing (str label " " (.getSimpleName (class failure)))
        (let [result (call request doubles)]
          (is (= [503 "temporarily_unavailable"] (error-of (:response result))))
          (is (= allowed (allow-origin (:response result))))
          (is (= ["token_failure" "correlacao-sintetica" "internal"]
                 (mapv (logged result) ["event" "correlation" "reason"])))
          (uncached-and-contained result))))
    ;; Objetos sintéticos lançados pelos dublês: nenhuma memória ou pilha é esgotada.
    (doseq [failure [(InternalError. sentinel) (OutOfMemoryError. sentinel) (StackOverflowError. sentinel)
                     (ThreadDeath.)]
            [label doubles] [["na troca" {:exchange (throwing failure)}]
                             ["no assinador" {:signer (throwing failure)}]
                             ["antes da origem" {:read-client (throwing failure)}]]]
      (testing (str "sobe " label " " (.getSimpleName (class failure)))
        (is (true? (identical? failure (try (call request doubles)
                                            nil
                                            (catch Throwable caught caught)))))))))

(deftest a-failure-is-a-contained-503-with-its-correlation
  (let [request (request-of (form valid))
        logged #(json/read-str (str/trim (:log %)))]
    (doseq [[label doubles reason]
            [["exceção da troca" {:exchange (fn [& _] (throw (ex-info sentinel {:code sentinel})))} "internal"]
             ["banco" {:exchange (fn [& _] (throw (SQLException. sentinel "08006")))} "database-unavailable"]
             ["log do banco inseguro"
              {:exchange (fn [& _] (throw (ex-info sentinel {:code :unsafe-database-logging})))}
              "unsafe_database_logging"]
             ["estado desconhecido" {:exchange (fn [& _] {:status (keyword sentinel)})} "internal"]
             ["assinador" {:signer (fn [_] (throw (RuntimeException. sentinel)))} "internal"]]]
      (testing label
        (let [result (call request doubles)]
          (is (= [503 "temporarily_unavailable"] (error-of (:response result))))
          (is (= ["token_failure" "correlacao-sintetica" reason]
                 (mapv (logged result) ["event" "correlation" "reason"])))
          (uncached-and-contained result))))
    (testing "falha na leitura do cadastro: nada é trocado e a origem não foi conferida"
      (let [result (call (from request app-origin)
                         {:read-client (fn [& _] (throw (SQLException. sentinel "08006")))})]
        (is (= [503 "temporarily_unavailable"] (error-of (:response result))))
        (is (nil? (allow-origin (:response result))))
        (is (= [] (:exchanged result)))
        (uncached-and-contained result)))))
;; --- client_secret_basic ----------------------------------------------------

;; Só a falha é relatada: o valor comparado não vai à saída.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

;; Segredo sintético na forma emitida: 43 caracteres, com "_" e "-".
(def ^:private client-secret (str "SENTINELA_segredo-" (apply str (repeat 24 "x")) "A"))
(def ^:private basic-challenge "Basic realm=\"poc-idp\"")

(defn- base64 [^String text]
  (.encodeToString (Base64/getEncoder) (.getBytes text StandardCharsets/ISO_8859_1)))

(defn- basic
  ([] (basic client-text client-secret))
  ([user password] (str "Basic " (base64 (str user ":" password)))))

(defn- sha256 [^String text]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes text StandardCharsets/US_ASCII)))

(defn- authorized [request value]
  (assoc-in request [:headers "authorization"] value))

(defn- without-credential
  "Nem o segredo, nem o cabeçalho, nem o digest aparecem na resposta ou na saída."
  [{:keys [response log] :as result}]
  (let [printed (str (:headers response) (:body response) log)
        digest (sha256 client-secret)]
    (doseq [[label value] [["segredo" client-secret]
                           ["credencial em base64" (base64 (str client-text ":" client-secret))]
                           ["digest em hexadecimal" (format "%064x" (BigInteger. 1 digest))]
                           ["digest em base64" (.encodeToString (Base64/getEncoder) digest)]]]
      (check label (not (str/includes? printed value))))
    (uncached-and-contained result)))

(deftest basic-becomes-the-client-id-and-only-the-digest-of-the-secret
  (let [percent #(-> % (str/replace "-" "%2D") (str/replace "_" "%5F"))
        without-id (dissoc valid "client_id")]
    (doseq [[label header body]
            [["sem client_id no corpo" (basic) without-id]
             ["client_id igual no corpo" (basic) valid]
             ["partes em percent-encoding e esquema em caixa baixa"
              (str "basic " (base64 (str (percent client-text) ":" (percent client-secret)))) without-id]
             ["client_secret vazio é ausente" (basic) (assoc valid "client_secret" "")]]]
      (testing label
        (let [result (call (authorized (request-of (form body)) header))
              [_ realm-id grant] (first (:exchanged result))]
          (is (= 200 (get-in result [:response :status])))
          (is (= 1 (count (:exchanged result))))
          (check "grant" (= {:client-id (parse-uuid client-text)
                             :redirect-uri redirect
                             :code (str sentinel "-code")
                             :code-verifier (str sentinel "-verifier")
                             :resource nil}
                            (dissoc grant :secret-hash)))
          (check "realm da rota" (= realm realm-id))
          (check "SHA-256 do texto ASCII" (Arrays/equals ^bytes (sha256 client-secret) ^bytes (:secret-hash grant)))
          (is (= [] (:reads result)))
          (is (nil? (allow-origin (:response result))))
          (without-credential result))))))

(deftest an-unreadable-basic-is-challenged-and-never-redeems
  (let [asked (atom [])
        recording {:signer (fn [id] (swap! asked conj id) ::issue)}]
    (doseq [[label header]
            [["fora do alfabeto base64" "Basic ab-c_d.e~f"]
             ["base64 truncado" "Basic abcde"]
             ["sem dois-pontos" (str "Basic " (base64 (str client-text client-secret)))]
             ["dois-pontos a mais" (basic client-text (str client-secret ":"))]
             ["sem client_id" (basic "" client-secret)]
             ["sem segredo" (basic client-text "")]
             ["client_id que não é UUID" (basic "cliente" client-secret)]
             ["UUID em maiúsculas" (basic (str/upper-case client-text) client-secret)]
             ["segredo de 42" (basic client-text (subs client-secret 1))]
             ["segredo de 44" (basic client-text (str client-secret "A"))]
             ["com padding" (basic client-text (str client-secret "="))]
             ["último caractere não canônico" (basic client-text (str (subs client-secret 0 42) "B"))]
             ["mais, que o formulário lê como espaço" (basic client-text (str "+" (subs client-secret 1)))]
             ["barra do base64 comum" (basic client-text (str "/" (subs client-secret 1)))]
             ["percent incompleto" (basic client-text (str (subs client-secret 0 41) "%4"))]
             ["percent com sinal" (basic client-text (str "%+1" (subs client-secret 1)))]
             ["byte nulo" (basic client-text (str (subs client-secret 0 42) "%00"))]
             ["fora do ASCII" (basic client-text (str (subs client-secret 0 42) "é"))]
             ["quebra de linha" (basic client-text (str client-secret "\n"))]]]
      (testing label
        (let [result (call (authorized (request-of (form valid)) header) recording)]
          (is (= [401 "invalid_client"] (error-of (:response result))))
          (is (= (json/write-str {"error" "invalid_client"}) (get-in result [:response :body])))
          (is (= basic-challenge (get-in result [:response :headers "www-authenticate"])))
          (is (= [] (:exchanged result) (:reads result)))
          (is (nil? (allow-origin (:response result))))
          (without-credential result))))
    (is (= [] @asked) "o assinador não é consultado")))

(deftest basic-with-origin-or-with-a-second-method-is-refused-before-redemption
  (let [asked (atom [])
        recording {:signer (fn [id] (swap! asked conj id) ::issue)}
        request (authorized (request-of (form valid)) (basic))
        with #(authorized (request-of (form (merge valid %))) (basic))]
    (doseq [[label sent]
            [["origem do cliente" (from request app-origin)]
             ["origem nula" (from request "null")]
             ["origem vazia" (from request "")]
             ["origem com Basic ilegível" (from (authorized request "Basic abcde") app-origin)]
             ["client_secret no corpo" (with {"client_secret" client-secret})]
             ["client_assertion no corpo" (with {"client_assertion" "x"})]
             ["client_assertion_type no corpo" (with {"client_assertion_type" "urn:x"})]
             ["client_id divergente" (with {"client_id" "00000000-0000-4000-8000-0000000000bb"})]
             ["client_id em outra forma" (with {"client_id" (str/upper-case client-text)})]
             ["client_id ilegível" (with {"client_id" "cliente"})]
             ["query" (assoc request :query-string "a=1")]
             ["dois cabeçalhos" (authorized request (str (basic) "," (basic)))]]]
      (testing label
        (let [result (call sent recording)]
          (is (= [400 "invalid_request"] (error-of (:response result))))
          (is (nil? (get-in result [:response :headers "www-authenticate"])))
          (is (nil? (allow-origin (:response result))))
          (is (= [] (:exchanged result) (:reads result)))
          (without-credential result))))
    (is (= [] @asked) "o assinador não é consultado")))

(deftest basic-keeps-the-other-refusals-and-needs-a-key
  (doseq [[label body doubles status error]
          [["sem grant_type" (dissoc valid "grant_type") {} 400 "invalid_request"]
           ["outro grant_type" (assoc valid "grant_type" "client_credentials") {} 400 "unsupported_grant_type"]
           ["refresh" (assoc valid "grant_type" "refresh_token") {} 400 "unsupported_grant_type"]
           ["sem code" (dissoc valid "code") {} 400 "invalid_request"]
           ["sem chave" valid {:signer (fn [_] nil)} 503 "temporarily_unavailable"]
           ["origem http" valid {:public-origin "http://idp.example.test"} 503 "temporarily_unavailable"]]]
    (testing label
      (let [result (call (authorized (request-of (form body)) (basic)) doubles)]
        (is (= [status error] (error-of (:response result))))
        (is (= [] (:exchanged result)))
        (without-credential result)))))

(deftest invalid-client-from-the-exchange-is-challenged
  (let [refusing {:exchange (fn [& _] {:status :invalid-client})}
        public (request-of (form valid))]
    (doseq [[label request allowed] [["sem autenticação" public nil]
                                     ["sem autenticação, com origem" (from public app-origin) app-origin]
                                     ["com Basic" (authorized public (basic)) nil]]]
      (testing label
        (let [result (call request refusing)]
          (is (= [401 "invalid_client"] (error-of (:response result))))
          (is (= basic-challenge (get-in result [:response :headers "www-authenticate"])))
          (is (= allowed (allow-origin (:response result))))
          (is (= 1 (count (:exchanged result))))
          (without-credential result))))
    (testing "sem autenticação o grant não leva :secret-hash"
      (check "público" (not (contains? (nth (first (:exchanged (call public refusing))) 2) :secret-hash))))))

(deftest a-failure-with-basic-logs-only-the-class
  (let [request (authorized (request-of (form valid)) (basic))]
    (doseq [[label failure reason]
            [["exceção" (ex-info client-secret {:secret client-secret}) "internal"]
             ["banco" (SQLException. (str (basic) client-secret) "08006") "database-unavailable"]]]
      (testing label
        (let [result (call request {:exchange (fn [& _] (throw failure))})]
          (is (= [503 "temporarily_unavailable"] (error-of (:response result))))
          ;; Controle: a saída foi capturada.
          (is (= ["token_failure" reason]
                 (mapv (json/read-str (str/trim (:log result))) ["event" "reason"])))
          (without-credential result))))))

;; --- tamanho dos componentes ------------------------------------------------

(defn- percent-encoded
  "Todo caractere como %XX: a forma mais longa que um componente aceito pode ter."
  [text]
  (apply str (map #(format "%%%02X" (int %)) text)))

(deftest the-longest-valid-form-of-each-component-is-accepted
  (let [user (percent-encoded client-text)
        password (percent-encoded client-secret)
        result (call (authorized (request-of (form (dissoc valid "client_id"))) (basic user password)))
        grant (nth (first (:exchanged result)) 2)]
    (is (= [108 129] [(count user) (count password)]))
    (is (= 200 (get-in result [:response :status])))
    (check "cliente" (= (parse-uuid client-text) (:client-id grant)))
    (check "digest" (Arrays/equals ^bytes (sha256 client-secret) ^bytes (:secret-hash grant)))
    (without-credential result)))

(deftest an-oversized-component-is-challenged-without-reaching-the-exchange
  (let [asked (atom [])
        recording {:signer (fn [id] (swap! asked conj id) ::issue)}
        ;; Muito além do que a expressão repetitiva aguentaria na pilha.
        huge (apply str (repeat 100000 "a"))
        user (percent-encoded client-text)
        password (percent-encoded client-secret)]
    (doseq [[label long-user long-password]
            [["client_id um além do limite" (str user "a") client-secret]
             ["segredo um além do limite" client-text (str password "a")]
             ["client_id com um byte percentual a mais" (str user "%41") client-secret]
             ["segredo com um byte percentual a mais" client-text (str password "%41")]
             ["client_id muito longo" huge client-secret]
             ["segredo muito longo" client-text huge]]]
      (testing label
        (let [header (basic long-user long-password)
              result (call (authorized (request-of (form valid)) header) recording)
              printed (str (:headers (:response result)) (:body (:response result)) (:log result))]
          (is (= [401 "invalid_client"] (error-of (:response result))))
          (check "corpo só com o código" (= (json/write-str {"error" "invalid_client"}) (:body (:response result))))
          (is (= basic-challenge (get-in result [:response :headers "www-authenticate"])))
          (is (= [] (:exchanged result) (:reads result)))
          (check "nada do componente nem do cabeçalho"
                 (not-any? #(str/includes? printed %)
                           [(subs long-user 0 36) (subs long-password 0 36) (subs header 6 60)]))
          (without-credential result))))
    (is (= [] @asked) "o assinador não é consultado")))
