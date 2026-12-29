(ns poc-idp.oauth-request-test
  "OAuth-02 e OAuth-03 na borda: leitura da query, emissor (RFC 9207), destino do retorno, erros de protocolo, sucesso,
  API e PKCE. Sem banco nem rede externa."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.request :as request]
            [poc-idp.redirect-uris :as redirect-uris])
  (:import [java.net InetAddress ServerSocket SocketTimeoutException URI URLDecoder URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Base64 UUID]))

;; RFC 7636, apêndice B.
(def ^:private verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

(def ^:private client-id (UUID/fromString "6f1c2a34-9b7d-4e52-8a10-2c4d5e6f7a8b"))
(def ^:private realm-id (UUID/fromString "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"))
(def ^:private redirect-uri "https://App.Example.test:8443/cb/%7e?b=2&a=1&a=&next=%2Fhome&plus=a+b")
(def ^:private resource "https://API.example.test:443/Orders/%7e/../v1")
(def ^:private state "S t&a=t%e+#")
(def ^:private nonce "n-0S6 _+&=%2F")
(def ^:private origin "https://idp.example.test")
(def ^:private issuer (str origin "/realms/" realm-id))
;; O iss como deve sair no fim de todo Location, codificado à mão.
(def ^:private iss (str "&iss=https%3A%2F%2Fidp.example.test%2Frealms%2F" realm-id))

(def ^:private base
  {"response_type" "code"
   "client_id" (str client-id)
   "redirect_uri" redirect-uri
   "state" state
   "resource" resource
   "scope" "orders:read a,b"
   "code_challenge" challenge
   "code_challenge_method" "S256"})

(def ^:private oidc (assoc base "scope" "openid orders:read" "nonce" nonce))

(def ^:private validated
  {:client-id client-id
   :redirect-uri redirect-uri
   :state state
   :resource resource
   :scopes #{"orders:read" "a,b"}
   :openid? false
   :nonce nil
   :code-challenge challenge})

(def ^:private local {:outcome :local})

(defn- client-for [registered]
  {:id client-id :realm_id realm-id :redirect_uri registered})

(def ^:private client (client-for redirect-uri))
(def ^:private api {:realm_id realm-id :audience_uri resource})

(defn- encode [value]
  (URLEncoder/encode ^String value StandardCharsets/UTF_8))

(defn- query
  "Os nomes vão como escritos, para permitir grafias codificadas; os valores são codificados uma vez."
  [params]
  (str/join "&" (for [[name value] params] (str name "=" (encode value)))))

(defn- evaluated
  "Os dois passos, como o chamador os encadeia."
  [text registered]
  (request/evaluate (request/read-request text) origin realm-id (client-for registered)))

(defn- error-in
  "O código de um Location que só acrescenta error, state e o iss esperado à URI cadastrada; qualquer sobra aparece no
  resultado."
  [registered location]
  (let [suffix (when (and (str/starts-with? location registered) (str/ends-with? location iss))
                 (subs location (count registered) (- (count location) (count iss))))
        [_ code] (some->> suffix (re-matches #"[?&]?error=([a-z_]+)(?:&state=[A-Za-z0-9*._%-]+)?"))]
    (or code [:inesperado location])))

(defn- result
  "O que o navegador receberia: :local, o código do redirecionamento ou o pedido validado."
  ([params] (result params redirect-uri))
  ([params registered]
   (let [{:keys [outcome location request]} (evaluated (query params) registered)]
     (case outcome
       :local :local
       :request request
       :redirect (error-in registered location)))))

(defn- returned-state [location]
  (when-let [[_ ^String sent] (re-find #"&state=([^&]*)&iss=[^&]*$" location)]
    (URLDecoder/decode sent StandardCharsets/UTF_8)))

(defn- repeated [n]
  (apply str (repeat n "a")))

(defn- padded [size]
  (str " " (repeated (- size 2)) " "))

(defn- encoded-name [name]
  (str (format "%%%02X" (int (first name))) (subs name 1)))

;; --- leitura ----------------------------------------------------------------

(deftest read-request-decodes-once-and-keeps-only-known-names
  (is (= {:client-id client-id :params (assoc base "response_mode" "query")}
         (request/read-request (query (assoc base "response_mode" "query" "desconhecido" "x" "login_hint" "y")))))
  (is (= "%41" (get-in (request/read-request (query (assoc base "state" "%41"))) [:params "state"]))))

(deftest repeated-names-are-refused-before-any-reduction
  (doseq [name (concat (keys oidc) ["response_mode" "include_granted_scopes" "request_uri" "prompt" "desconhecido"])
          :let [present (merge {"response_mode" "query" "include_granted_scopes" "false" "request_uri" "" "prompt" ""
                                "desconhecido" "1"}
                               oidc)
                text (query present)]]
    (is (some? (request/read-request text)) "controle: sem repetição é lido")
    (doseq [extra [(str name "=" (encode (get present name)))
                   (str (encoded-name name) "=" (encode (get present name)))
                   (str (encoded-name name) "=outro")
                   (str name "=")
                   name]]
      (is (nil? (request/read-request (str text "&" extra))) extra)
      (is (nil? (request/read-request (str extra "&" text))) extra))))

(deftest malformed-encoding-and-oversized-queries-are-refused
  (let [text (query base)]
    (doseq [extra ["x=%" "x=%z1" "x=%+1" "x=%-1" "%=1" "x=%FF" "x=%80" "x=%EF%BF" "x=%E0%80%AF" "x=%C0%AF"
                   "x=%ED%A0%80" "x=%F4%90%80%80" "%EF%BF=1" "x=%EF%BFa%BD" "state%=1" "x=a b" "x=ç" "x=a#b" "x=\n"]]
      (is (nil? (request/read-request (str text "&" extra))) (pr-str extra)))
    (doseq [whole [nil "" "&" "="]]
      (is (nil? (request/read-request whole)) (pr-str whole)))
    (let [grown (fn [size] (str text "&x=" (repeated (- size (count text) 3))))]
      (is (some? (request/read-request (grown 8192))))
      (is (nil? (request/read-request (grown 8193)))))))

(deftest a-literal-replacement-character-is-not-malformed-utf8
  (let [expected (request/read-request (query base))]
    (doseq [extra ["x=%EF%BF%BD" "%EF%BF%BD=1" "x=a%EF%BF%BDb" "x=%EF%BB%BF" "x=%F4%8F%BF%BF"]]
      (is (= expected (request/read-request (str (query base) "&" extra))) extra))
    (is (nil? (request/read-request (str (query base) "&%EF%BF%BD=1&%EF%BF%BD=2"))) "repetido continua recusado")))

(deftest client-id-is-the-literal-registered-uuid
  (doseq [invalid ["" (str/upper-case (str client-id)) "1-1-1-1-1" (str "{" client-id "}") (str client-id " ")
                   (str " " client-id) (str/replace (str client-id) "-" "") "' OR 1=1 --"]]
    (is (nil? (request/read-request (query (assoc base "client_id" invalid)))) (pr-str invalid)))
  (is (nil? (request/read-request (query (dissoc base "client_id")))))
  (is (= local (request/evaluate nil origin realm-id client))))

;; --- pedido válido ----------------------------------------------------------

(deftest a-code-request-keeps-every-literal-text
  (is (= {:outcome :request :request validated} (evaluated (query base) redirect-uri)))
  (is (= validated (result (reverse (seq base)))) "a ordem não importa")
  (testing "OIDC, com espaços nas pontas de state e nonce"
    (is (= (assoc validated :state "  s t  " :nonce "  n o  " :scopes #{"orders:read"} :openid? true)
           (result (assoc oidc "state" "  s t  " "nonce" "  n o  "))))
    (is (= (padded 1024) (:state (result (assoc base "state" (padded 1024))))))
    (is (= (padded 512) (:nonce (result (assoc oidc "nonce" (padded 512)))))))
  (testing "\"+\" sem codificação é espaço"
    (is (= " s " (get-in (evaluated (str (query (dissoc base "state")) "&state=+s+") redirect-uri)
                         [:request :state])))
    (is (= #{"a" "b"} (get-in (evaluated (str (query (dissoc base "scope")) "&scope=a+b") redirect-uri)
                              [:request :scopes]))))
  (testing "a caixa importa nos escopos"
    (is (= {:openid? false :scopes #{"OpenID" "Profile"}}
           (select-keys (result (assoc base "scope" "OpenID Profile")) [:openid? :scopes]))))
  (testing "o valor neutro dos controles e extensões desconhecidas não mudam o pedido"
    (is (= validated (result (assoc base "response_mode" "query" "include_granted_scopes" "false"))))
    (is (= validated (result (assoc base "request" "" "request_uri" "" "prompt" "" "response_mode" ""
                                    "include_granted_scopes" "" "max_age" "" "nonce" ""))))
    (is (= validated (result (assoc base "login_hint" "a@example.test" "display" "popup" "ui_locales" "pt-BR"
                                    "desconhecido" "request_uri=x&prompt=none" "Request_URI" "https://x.test/r"
                                    "client_secret" "x" "code_verifier" "x" "x+y" "z")))))
  (testing "escopo repetido é um só"
    (is (= #{"a"} (:scopes (result (assoc base "scope" "a a")))))
    (is (= #{(repeated 128)} (:scopes (result (assoc base "scope" (repeated 128))))))))

;; --- destino do retorno -----------------------------------------------------

(def ^:private same-request-variants
  "O mesmo pedido válido e com um erro de cada tipo, com o que cada um produz quando o destino confere."
  [[base validated]
   [(dissoc base "code_challenge" "code_challenge_method") "invalid_request"]
   [(assoc base "scope" "orders:*") "invalid_scope"]
   [(assoc base "resource" "http://api.example.test") "invalid_target"]
   [(assoc base "response_type" "token") "unsupported_response_type"]
   [(assoc base "prompt" "none") "invalid_request"]])

(deftest only-the-registered-destination-receives-anything
  (doseq [[params expected] same-request-variants]
    (is (= expected (result params)))
    (testing "cadastro diferente em caixa, porta, percent-encoding ou query"
      (doseq [registered [(str/replace redirect-uri "App" "app")
                          (str/replace redirect-uri ":8443" ":443")
                          (str/replace redirect-uri ":8443" "")
                          (str/replace redirect-uri "%7e" "%7E")
                          (str/replace redirect-uri "%7e" "~")
                          (str/replace redirect-uri "b=2&a=1" "a=1&b=2")
                          (str/replace redirect-uri "a+b" "a%20b")
                          (str/replace redirect-uri #"\?.*" "")
                          (str redirect-uri "&x=1")
                          (str redirect-uri "/")
                          nil]]
        (is (= local (evaluated (query params) registered)) (pr-str registered))))
    (testing "cliente ausente, de outro pedido ou realm divergente"
      (let [input (request/read-request (query params))
            other (UUID/randomUUID)]
        (doseq [[realm row] [[realm-id nil]
                             [realm-id (assoc client :id other)]
                             [realm-id (assoc client :realm_id other)]
                             [other client]
                             [nil (dissoc client :realm_id)]
                             [(str realm-id) (assoc client :realm_id (str realm-id))]]]
          (is (= local (request/evaluate input origin realm row))))))
    (testing "sem redirect_uri"
      (is (= :local (result (dissoc params "redirect_uri"))))
      (is (= :local (result (assoc params "redirect_uri" "")))))))

(deftest invalid-destinations-are-local-even-when-registered
  (doseq [accepted redirect-uris/accepted]
    (let [outcome (result (assoc base "redirect_uri" accepted) accepted)]
      (if (= accepted "https://app.example.test?state=fixo")
        (is (= :local outcome) "colide com a resposta")
        (is (= accepted (:redirect-uri outcome)) accepted))))
  (testing "inclusive gravadas por SQL direto, com ou sem outro erro no pedido"
    (doseq [rejected (concat redirect-uris/rejected ["https://app.example.test/%zz" (str "https://a.test/" (repeated 2048))])
            params [base (dissoc base "code_challenge")]]
      (is (= :local (result (assoc params "redirect_uri" rejected) rejected)) (pr-str rejected)))))

(deftest a-destination-that-collides-with-the-response-is-local
  (doseq [name ["code" "state" "iss" "error" "error_description" "error_uri" "response"]
          suffix [(str "?x=1&" name "=1") (str "?" name) (str "?" name "=")]
          params [base (dissoc base "code_challenge")]
          :let [uri (str "https://app.example.test/cb" suffix)]]
    (is (= :local (result (assoc params "redirect_uri" uri) uri)) suffix))
  (testing "nome codificado dentro da própria URI, separador escondido e byte malformado"
    (doseq [suffix ["?%63ode=1" "?st%61te=1" "?%69ss=1" "?err%6Fr=1" "?x=%26code%3D1" "?%FF=1"]
            :let [uri (str "https://app.example.test/cb" suffix)]]
      (is (= :local (result (assoc base "redirect_uri" uri) uri)) suffix)))
  (testing "só o nome exato colide"
    (doseq [suffix ["?Code=1" "?codex=1" "?x=code" "?session=1" "/code?x=state" "?%EF%BF%BD=1"]
            :let [uri (str "https://app.example.test/cb" suffix)]]
      (is (= uri (:redirect-uri (result (assoc base "redirect_uri" uri) uri))) suffix))))

;; --- erros de protocolo -----------------------------------------------------

(deftest a-state-that-cannot-be-returned-is-local
  (doseq [invalid ["   " "a\tb" "a\nb" "ç" "a\u0000b" "a\uFFFD" (padded 1025)]
          [params _] same-request-variants]
    (is (= :local (result (assoc params "state" invalid))) (pr-str invalid)))
  (testing "repetido é local, ainda que uma das ocorrências esteja vazia"
    (doseq [extra ["&state=x" "&state=" "&st%61te=x"]]
      (is (= local (evaluated (str (query base) extra) redirect-uri)) extra)
      (is (= local (evaluated (str (query (dissoc base "state")) "&state=" extra) redirect-uri)) extra))))

(def ^:private other-defects
  "Um defeito de cada tipo de protocolo; com state, cada um tem o próprio código ou é invalid_request."
  [{} {"response_type" "token"} {"response_type" ""} {"code_challenge" ""} {"code_challenge_method" "plain"}
   {"scope" ""} {"scope" "orders:*"} {"resource" ""} {"resource" "http://api.example.test"} {"nonce" "n"}
   {"prompt" "none"} {"request_uri" "https://x.example.test/r"} {"response_mode" "form_post"}
   {"include_granted_scopes" "true"}])

(deftest initial-absence-of-state-is-invalid-request-whatever-else-is-wrong
  (doseq [defect other-defects
          params [(dissoc (merge base defect) "state") (assoc (merge base defect) "state" "")]]
    (is (= {:outcome :redirect :location (str redirect-uri "&error=invalid_request" iss)}
           (evaluated (query params) redirect-uri))
        (pr-str defect))
    (testing "antes disso o destino precisa conferir"
      (is (= local (evaluated (query params) "https://app.example.test/cb")) (pr-str defect))
      (is (= local (request/evaluate (request/read-request (query params)) origin realm-id nil)) (pr-str defect)))))

(deftest absent-state-takes-precedence-over-the-response-type
  (let [token (assoc base "response_type" "token")]
    (is (= {:outcome :redirect :location (str redirect-uri "&error=invalid_request" iss)}
           (evaluated (query (dissoc token "state")) redirect-uri)))
    (is (= {:outcome :redirect :location (str redirect-uri "&error=unsupported_response_type&state=ok" iss)}
           (evaluated (query (assoc token "state" "ok")) redirect-uri)))))

(deftest an-accepted-request-that-loses-its-state-gets-no-location
  (let [text (str (query (dissoc base "state")) "&state=%20%20a%2Bb%20%20")
        accepted (:request (evaluated text redirect-uri))
        other-api (assoc api :audience_uri "https://api.example.test/other")]
    (is (= "  a+b  " (:state accepted)))
    (testing "com o state, o erro e a conferência da API o devolvem exato"
      (is (= "  a+b  " (returned-state (request/error-location accepted origin realm-id client :access-denied))))
      (is (= {:outcome :request :request accepted} (request/verify-resource accepted origin realm-id client api)))
      (let [{:keys [outcome location]} (request/verify-resource accepted origin realm-id client other-api)]
        (is (= :redirect outcome))
        (is (= "  a+b  " (returned-state location)))))
    (testing "sem o state não há Location nem pedido aceito, com cliente e URI corretos"
      (doseq [lost [(dissoc accepted :state) (assoc accepted :state nil) (assoc accepted :state "")
                    (assoc accepted :state "    ")]]
        (doseq [error [:invalid-request :unsupported-response-type :invalid-scope :invalid-target :access-denied]]
          (is (nil? (request/error-location lost origin realm-id client error)) (pr-str [(:state lost) error])))
        (doseq [row [api other-api nil]]
          (is (= local (request/verify-resource lost origin realm-id client row)) (pr-str (:state lost))))))))

(deftest protocol-errors-go-back-with-their-code
  (doseq [[code changes]
          [["unsupported_response_type" (for [value ["token" "id_token" "code id_token" "code " " code" "Code" "none"]]
                                          {"response_type" value})]
           ["invalid_request" (concat
                               [{"response_type" ""} {"code_challenge" ""} {"code_challenge_method" ""}]
                               (for [value ["plain" "s256" "S512" "S256 " " S256"]] {"code_challenge_method" value})
                               (for [value [(subs challenge 1) (str challenge "A") (str challenge "=") (str challenge " ")
                                            (str (subs challenge 0 42) "N") (str "+" (subs challenge 1))]]
                                 {"code_challenge" value})
                               (for [name ["request" "request_uri" "registration" "prompt" "max_age" "id_token_hint"
                                           "claims" "claims_locales" "acr_values" "authorization_details" "dpop_jkt"
                                           "trust_chain"]]
                                 {name "1"})
                               (for [mode ["form_post" "fragment" "jwt" "query.jwt" "Query" " query"]]
                                 {"response_mode" mode})
                               (for [value ["true" "TRUE" "True" "False" "1" " false" "false "]]
                                 {"include_granted_scopes" value})
                               [{"nonce" "n"} {"scope" "openid a"} {"scope" "openid a" "nonce" "   "}
                                {"scope" "openid a" "nonce" "ç"} {"scope" "openid a" "nonce" (padded 513)}])]
           ["invalid_scope" (for [value (concat ["" "openid" "orders:*" "a\"b" "a\\b" "a  b" " a" "a " "a\tb" "a\nb" "ç"
                                                 " " (repeated 129)]
                                                (for [reserved ["offline_access" "profile" "email" "address" "phone"]]
                                                  (str "orders:read " reserved)))]
                              {"scope" value})]
           ["invalid_target" (for [value ["" "http://api.example.test" "https://api.example.test/o?"
                                          "https://api.example.test/o?x=1" "https://api.example.test/o#"
                                          "https://u@api.example.test" "https://*.example.test" "urn:api:orders"
                                          "/orders" (str resource " ") (str " " resource)]]
                               {"resource" value})]]
          change changes]
    (is (= code (result (merge base change))) (pr-str change)))
  (testing "controle codificado no nome"
    (is (= "invalid_request" (result (assoc base (encoded-name "request_uri") "1"))))
    (is (= "invalid_request" (result (assoc base (encoded-name "include_granted_scopes") "true"))))))

(deftest each-value-has-a-size-limit
  (let [uri (fn [prefix size] (str prefix (repeated (- size (count prefix)))))
        scope (fn [size] (str/join " " (concat (repeat 15 (repeated 128)) [(repeated (- size (* 15 129)))])))
        long-uri (uri "https://app.example.test/" 2048)
        too-long (uri "https://app.example.test/" 2049)]
    (is (= long-uri (:redirect-uri (result (assoc base "redirect_uri" long-uri) long-uri))))
    (is (= :local (result (assoc base "redirect_uri" too-long) too-long)))
    (is (map? (result (assoc base "resource" (uri "https://api.example.test/" 2048)))))
    (is (= "invalid_target" (result (assoc base "resource" (uri "https://api.example.test/" 2049)))))
    (is (map? (result (assoc base "scope" (scope 2048)))))
    (is (= "invalid_scope" (result (assoc base "scope" (scope 2049)))))))

(deftest the-registered-query-is-preserved
  (doseq [[registered separator] [["https://app.example.test/cb" "?"]
                                  ["https://app.example.test/cb?" ""]
                                  ["https://app.example.test/cb?x=1&" ""]
                                  ["https://app.example.test/cb?x=1" "&"]
                                  ["https://app.example.test/cb?a=?" "&"]
                                  [redirect-uri "&"]]
          :let [params (-> base (dissoc "code_challenge") (assoc "redirect_uri" registered "state" "ok"))]]
    (is (= {:outcome :redirect :location (str registered separator "error=invalid_request&state=ok" iss)}
           (evaluated (query params) registered))
        registered)))

(deftest state-with-edge-spaces-and-a-literal-plus-returns-exactly
  (let [sent "&state=%20%20a%2Bb%20%20"
        exact "  a+b  "
        others (query (dissoc base "state" "code_challenge"))
        {:keys [outcome location]} (evaluated (str others sent) redirect-uri)]
    (is (= :redirect outcome))
    (is (= exact (returned-state location)) "decodificado uma vez como formulário")
    (is (str/ends-with? (.getQuery (URI. location)) (str "&state=" exact "&iss=" issuer)) "e como URI")
    (is (str/starts-with? location (str redirect-uri "&")) "a query cadastrada segue intacta")
    (is (= exact (get-in (evaluated (str (query (dissoc base "state")) sent) redirect-uri) [:request :state]))))
  (testing "o mesmo para um state com separadores"
    (let [{:keys [location]} (evaluated (query (dissoc base "code_challenge")) redirect-uri)]
      (is (= state (returned-state location))))))

;; --- API e decisão posterior ------------------------------------------------

(deftest the-api-is-checked-apart-from-the-destination
  (let [invalid {:outcome :redirect
                 :location (str redirect-uri "&error=invalid_target&state=S%20t%26a%3Dt%25e%2B%23" iss)}
        check (fn [row api] (request/verify-resource validated origin realm-id row api))]
    (is (= {:outcome :request :request validated} (check client api)))
    (is (= {:outcome :request :request validated} (check client (assoc api :scopes [])))
        "escopos permitidos são decisão do chamador")
    (doseq [row [nil
                 (assoc api :realm_id (UUID/randomUUID))
                 (assoc api :audience_uri (str/replace resource "API" "api"))
                 (assoc api :audience_uri (str/replace resource "Orders" "orders"))
                 (assoc api :audience_uri (str/replace resource ":443" ""))
                 (assoc api :audience_uri (str/replace resource "%7e" "%7E"))
                 (assoc api :audience_uri (str/replace resource "/Orders/%7e/.." ""))
                 (assoc api :audience_uri (str resource "/"))]]
      (is (= invalid (check client row)) (pr-str (:audience_uri row))))
    (testing "audiência gravada por SQL direto é revalidada"
      (doseq [audience ["https://app_interno.example.test/api" "https://api.example.test/o?"
                        "https://api.example.test/%zz" nil]]
        (is (= "invalid_target"
               (error-in redirect-uri (:location (request/verify-resource (assoc validated :resource audience)
                                                                          origin realm-id client
                                                                          (assoc api :audience_uri audience)))))
            (pr-str audience))))
    (testing "sem destino conferido não há Location"
      (doseq [row [nil (client-for "https://app.example.test/cb") (assoc client :id (UUID/randomUUID))]]
        (is (= local (check row api)))
        (is (= local (check row nil)))))))

(deftest a-later-decision-needs-only-the-stored-intent
  (let [intent {:client-id client-id :redirect-uri redirect-uri :state "  a+b  "}
        location (fn [intent row error] (request/error-location intent origin realm-id row error))]
    (doseq [[error code] [[:access-denied "access_denied"] [:invalid-scope "invalid_scope"]
                          [:invalid-request "invalid_request"] [:invalid-target "invalid_target"]
                          [:unsupported-response-type "unsupported_response_type"]]]
      (is (= (str redirect-uri "&error=" code "&state=%20%20a%2Bb%20%20" iss) (location intent client error))))
    (testing "intenção que perdeu o state não produz Location"
      (is (nil? (location (dissoc intent :state) client :access-denied))))
    (testing "o destino da intenção só vale se for o do cadastro revalidado"
      (is (nil? (location (assoc intent :redirect-uri "https://evil.example.test/cb") client :access-denied)))
      (is (nil? (location intent (client-for "https://app.example.test/cb") :access-denied)))
      (is (nil? (location intent nil :access-denied)))
      (is (nil? (location intent (assoc client :id (UUID/randomUUID)) :access-denied)))
      (is (nil? (location intent (assoc client :realm_id (UUID/randomUUID)) :access-denied)))
      (is (nil? (location (dissoc intent :client-id) (dissoc client :id) :access-denied)))
      (is (nil? (request/error-location intent origin (UUID/randomUUID) client :access-denied)))
      (let [bad "http://app.example.test/cb"]
        (is (nil? (location (assoc intent :redirect-uri bad) (client-for bad) :access-denied))))
      (is (nil? (location nil client :access-denied))))
    (testing "state inválido ou erro fora da lista"
      (is (nil? (location (assoc intent :state "a\r\nX: 1") client :access-denied)))
      (is (nil? (location (assoc intent :state "") client :access-denied)))
      (doseq [error [:server-error "access_denied" nil]]
        (is (nil? (location intent client error)) (pr-str error))))))

(deftest no-uri-or-reference-in-the-request-is-fetched
  (with-open [server (doto (ServerSocket. 0 1 (InetAddress/getLoopbackAddress))
                       (.setSoTimeout 300))]
    (let [local-url (str "https://127.0.0.1:" (.getLocalPort server))
          callback (str local-url "/cb")
          audience (str local-url "/api")
          params (assoc base "redirect_uri" callback "resource" audience)
          accepted (result params callback)]
      (is (= callback (:redirect-uri accepted)))
      (is (= "invalid_request" (result (assoc params "request_uri" (str local-url "/request")) callback)))
      (is (= "invalid_request" (result (assoc params "request" (str local-url "/request")) callback)))
      (is (= :request (:outcome (request/verify-resource accepted origin realm-id (client-for callback)
                                                         {:realm_id realm-id :audience_uri audience}))))
      (testing "nem o emissor é buscado"
        (is (some? (request/success-location accepted local-url realm-id (client-for callback) "codigo"))))
      (is (thrown? SocketTimeoutException (.accept server)) "nenhuma conexão foi aberta"))))

(deftest outcomes-carry-nothing-unexpected-from-the-request
  (let [marked (assoc base "desconhecido" "sentinela-extra" "login_hint" "sentinela-hint")]
    (doseq [change [{"resource" "https://sentinela.test/?q"} {"scope" "sentinela*"} {"code_challenge" "sentinela"}
                    {"nonce" "sentinela"} {"request_uri" "https://sentinela.test/r"}
                    {"include_granted_scopes" "sentinela"} {"response_type" "sentinela"}
                    {"code_challenge_method" "sentinela"}]
            :let [{:keys [outcome location]} (evaluated (query (merge marked change)) redirect-uri)]]
      (is (= :redirect outcome) (pr-str change))
      (is (not (str/includes? (str location) "sentinela")) (pr-str change)))
    (testing "recusa local não tem nenhum campo além do resultado"
      (is (= local (evaluated (query (assoc marked "redirect_uri" "https://sentinela.test/cb")) redirect-uri)))
      (is (= local (evaluated (str (query marked) "&sentinela=%FF") redirect-uri)))
      (is (= local (evaluated (str (query marked) "&desconhecido=sentinela") redirect-uri))))))

;; --- emissor e iss (RFC 9207) -----------------------------------------------

(def ^:private unusable-origins
  [nil "" "idp.example.test" "//idp.example.test" "http://idp.example.test" "http://127.0.0.1:8080" "https://" "https:///"
   "https://idp.example.test/app" "https://idp.example.test//" "https://idp.example.test/%2F"
   "https://idp.example.test?" "https://idp.example.test?x=1" "https://idp.example.test/?x" "https://idp.example.test#"
   "https://u@idp.example.test" "https://*.example.test" "https://idp_interno.example.test" " https://idp.example.test"
   "https://idp.example.test " "https://idp.example.test:0" "https://idp.example.test:65536" "https://idp.éxample.test"
   (URI. "https://idp.example.test") 42])

(deftest the-issuer-is-the-configured-https-origin-plus-the-realm
  (is (= "https://idp.example.test/realms/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d" (request/issuer origin realm-id)))
  (is (= issuer (request/issuer (str origin "/") realm-id)) "a barra final não entra")
  (testing "a origem fica como escrita"
    (doseq [written ["https://IdP.Example.test:8443" "HTTPS://idp.example.test" "https://idp.example.test:443"
                     "https://[::1]:8443" "https://127.0.0.1"]]
      (is (= (str written "/realms/" realm-id) (request/issuer written realm-id)) written)
      (is (= (str written "/realms/" realm-id) (request/issuer (str written "/") realm-id)) written)))
  (testing "origem que não serve"
    (doseq [unusable unusable-origins]
      (is (nil? (request/issuer unusable realm-id)) (pr-str unusable))))
  (testing "o realm é um UUID, nunca texto"
    (doseq [realm [nil "" (str realm-id) (str/upper-case (str realm-id)) "../x" 1]]
      (is (nil? (request/issuer origin realm)) (pr-str realm)))))

(deftest without-a-valid-issuer-nothing-is-returned
  (doseq [unusable ["" nil "http://idp.example.test" "https://idp.example.test/app"]
          params (concat (map first same-request-variants) [(dissoc base "state")])]
    (is (= local (request/evaluate (request/read-request (query params)) unusable realm-id client))
        (pr-str unusable))
    (is (nil? (request/error-location validated unusable realm-id client :access-denied)))
    (is (nil? (request/success-location validated unusable realm-id client "codigo")))
    (doseq [row [api (assoc api :audience_uri "https://api.example.test/other") nil]]
      (is (= local (request/verify-resource validated unusable realm-id client row))))))

(defn- returns
  "Um Location de cada tipo de retorno do realm, todos para o mesmo cliente e state."
  [realm registered params]
  (let [row (assoc (client-for registered) :realm_id realm)
        params (assoc params "redirect_uri" registered)
        sent (fn [params] (:location (request/evaluate (request/read-request (query params)) origin realm row)))
        accepted (:request (request/evaluate (request/read-request (query params)) origin realm row))]
    (concat
     [(sent (dissoc params "state"))
      (:location (request/verify-resource accepted origin realm row (assoc api :realm_id realm :audience_uri nil)))
      (request/success-location accepted origin realm row "codigo")]
     (for [defect (rest other-defects)]
       (sent (merge params defect)))
     (for [error [:invalid-request :unsupported-response-type :invalid-scope :invalid-target :access-denied]]
       (request/error-location accepted origin realm row error)))))

(defn- values-of
  "Os valores decodificados de um parâmetro em toda a query do Location."
  [name ^String location]
  (for [part (str/split (.getRawQuery (URI. location)) #"&")
        :let [[sent ^String value] (str/split part #"=" 2)]
        :when (= name (URLDecoder/decode ^String sent StandardCharsets/UTF_8))]
    (URLDecoder/decode (or value "") StandardCharsets/UTF_8)))

(deftest every-return-carries-iss-exactly-once
  (doseq [registered ["https://app.example.test/cb" "https://app.example.test/cb?" "https://app.example.test/cb?Iss=1&x=iss"
                      redirect-uri]]
    (let [locations (returns realm-id registered base)]
      (is (= (+ 3 (count (rest other-defects)) 5) (count locations)))
      (doseq [location locations]
        (is (str/starts-with? (str location) registered) location)
        (is (= [issuer] (values-of "iss" location)) location))))
  (testing "nada do pedido escolhe o emissor"
    (let [forged (assoc base "iss" "https://evil.example.test" "host" "evil.example.test" "Host" "evil.example.test"
                        "issuer" "https://evil.example.test")]
      (is (= (returns realm-id redirect-uri base) (returns realm-id redirect-uri forged))))))

(deftest each-realm-has-its-own-issuer
  (let [other (UUID/fromString "9c8b7a6d-5e4f-4d3c-9b2a-1f0e0d0c0b0a")
        other-row (assoc client :realm_id other)]
    (doseq [[realm locations] [[realm-id (returns realm-id redirect-uri base)]
                               [other (returns other redirect-uri base)]]
            location locations]
      (is (= [(str "https://idp.example.test/realms/" realm)] (values-of "iss" location)) location))
    (testing "o cliente de um realm não recebe retorno em nome do outro"
      (is (nil? (request/success-location validated origin other client "codigo")))
      (is (nil? (request/success-location validated origin realm-id other-row "codigo")))
      (is (= local (evaluated (query base) nil)))
      (is (= local (request/evaluate (request/read-request (query base)) origin other client))))))

;; --- sucesso ----------------------------------------------------------------

(deftest success-returns-the-code-and-the-literal-state
  (let [accepted (:request (evaluated (str (query (dissoc base "state")) "&state=%20%20a%2Bb%20%20") redirect-uri))
        location (request/success-location accepted origin realm-id client "c0 +&=%#")]
    (is (= (str redirect-uri "&code=c0%20%2B%26%3D%25%23&state=%20%20a%2Bb%20%20" iss) location))
    (is (= "  a+b  " (returned-state location)))
    (is (= ["c0 +&=%#"] (values-of "code" location)))
    (is (= [] (values-of "error" location))))
  (testing "a intenção guardada basta"
    (let [intent (select-keys validated [:client-id :redirect-uri :state])]
      (is (= (str redirect-uri "&code=x&state=S%20t%26a%3Dt%25e%2B%23" iss)
             (request/success-location intent origin realm-id client "x")))))
  (testing "sem query cadastrada"
    (let [registered "https://app.example.test/cb"]
      (is (= (str registered "?code=x&state=ok" iss)
             (request/success-location (assoc validated :redirect-uri registered :state "ok") origin realm-id
                                       (client-for registered) "x"))))))

(deftest success-needs-a-code-a-state-and-the-registered-destination
  (let [location (fn [intent row code] (request/success-location intent origin realm-id row code))
        evil "https://evil.example.test/cb"]
    (is (some? (location validated client "x")) "controle")
    (testing "código"
      (doseq [code [nil "" "   " "a
b" "a	b" "ç" 42 :x]]
        (is (nil? (location validated client code)) (pr-str code))))
    (testing "state perdido ou inválido"
      (doseq [lost [(dissoc validated :state) (assoc validated :state nil) (assoc validated :state "")
                    (assoc validated :state "   ") (assoc validated :state "a\r\nX: 1") (assoc validated :state (padded 1025))]]
        (is (nil? (location lost client "x")) (pr-str (:state lost)))))
    (testing "destino trocado, cadastro trocado ou ausente"
      (is (nil? (location (assoc validated :redirect-uri evil) client "x")))
      (is (nil? (location validated (client-for evil) "x")))
      (is (nil? (location validated nil "x")))
      (is (nil? (location validated (assoc client :id (UUID/randomUUID)) "x")))
      (is (nil? (location validated (assoc client :realm_id (UUID/randomUUID)) "x")))
      (is (nil? (location (assoc validated :client-id (UUID/randomUUID)) client "x")))
      (is (nil? (location (dissoc validated :client-id) (dissoc client :id) "x")))
      (is (nil? (location nil client "x"))))
    (testing "destino inválido ou que colide com a resposta, mesmo cadastrado e igual"
      (doseq [bad ["http://app.example.test/cb" "https://app.example.test/%zz" "https://app.example.test/cb?code=1"
                   "https://app.example.test/cb?state=1" "https://app.example.test/cb?iss=x"
                   "https://app.example.test/cb?%69ss=x"]]
        (is (nil? (location (assoc validated :redirect-uri bad) (client-for bad) "x")) bad)
        (is (nil? (request/error-location (assoc validated :redirect-uri bad) origin realm-id (client-for bad)
                                          :access-denied))
            bad)))))

;; --- PKCE -------------------------------------------------------------------

(defn- s256 [^String value]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder))
                   (.digest (MessageDigest/getInstance "SHA-256") (.getBytes value StandardCharsets/US_ASCII))))

(deftest s256-challenge-refuses-the-verifier-before-any-normalization
  (is (= challenge (request/s256-challenge verifier)))
  (doseq [valid [(repeated 43) (repeated 128) (str "-._~" (repeated 39))]]
    (is (= (s256 valid) (request/s256-challenge valid)) valid))
  (doseq [invalid [(str " " verifier) (str verifier " ") (str verifier "\n") (str "\t" verifier) (repeated 42)
                   (repeated 129) (str "+" (repeated 43)) (str (repeated 43) "=") (str "ç" (repeated 43)) "" nil 43]]
    (is (nil? (request/s256-challenge invalid)) (pr-str invalid))))

(deftest pkce-s256-matches-only-the-original-verifier
  (is (true? (request/valid-code-verifier? challenge verifier)))
  (doseq [valid [(repeated 43) (repeated 128) (str "-._~" (repeated 39))]]
    (is (true? (request/valid-code-verifier? (s256 valid) valid)) valid))
  (testing "fora do tamanho ou do alfabeto é falso mesmo com o hash certo"
    (doseq [invalid [(repeated 42) (repeated 129) (str "+" (repeated 43)) (str (repeated 43) "=")
                     (str " " (repeated 43)) (str (repeated 43) "\n") (str "ç" (repeated 43))]]
      (is (false? (request/valid-code-verifier? (s256 invalid) invalid)) (pr-str invalid))))
  (testing "verifier errado, plain e entradas sem forma"
    (doseq [[stored received] [[challenge (str (subs verifier 0 42) "l")]
                               [challenge challenge]
                               [verifier verifier]
                               [challenge ""]
                               [challenge nil]
                               [challenge 43]
                               [nil verifier]
                               ["" verifier]
                               [(str challenge "=") verifier]
                               [(str (subs challenge 0 42) "N") verifier]]]
      (is (false? (request/valid-code-verifier? stored received)) (pr-str [stored received])))))

;; --- OIDC: destino padrão do UserInfo ---------------------------------------

(def ^:private userinfo (str "https://userinfo.invalid/realms/" realm-id))

(def ^:private openid-only
  (-> oidc (dissoc "resource") (assoc "scope" "openid")))

(def ^:private defaulted
  (assoc validated :resource userinfo :scopes #{"userinfo:read"} :openid? true :nonce nonce :default-userinfo? true))

(deftest openid-alone-without-resource-targets-the-realm-userinfo
  (is (= {:outcome :request :request defaulted} (evaluated (query openid-only) redirect-uri)))
  (is (= defaulted (result (reverse (seq openid-only)))) "a ordem não importa")
  (testing "a audiência é a do realm do emissor"
    (let [other (UUID/randomUUID)
          outcome (request/evaluate (request/read-request (query openid-only)) origin other
                                    (assoc client :realm_id other))]
      (is (= (str "https://userinfo.invalid/realms/" other) (get-in outcome [:request :resource]))))))

(deftest only-a-truly-absent-resource-defaults
  (testing "presente sem valor, com ou sem \"=\", continua sendo resource"
    (doseq [extra ["&resource=" "&resource" (str "&" (encoded-name "resource") "=")]
            :let [text (str (query openid-only) extra)]]
      (is (= "" (get-in (request/read-request text) [:params "resource"])) extra)
      (is (= "invalid_target" (error-in redirect-uri (:location (evaluated text redirect-uri)))) extra)))
  (testing "os outros vazios continuam omitidos"
    (is (= {:client-id client-id :params (assoc openid-only "resource" "")}
           (request/read-request (query (assoc openid-only "resource" "" "prompt" "" "max_age" "" "acr_values" ""
                                               "claims_locales" "" "response_mode" ""))))))
  (testing "inválido"
    (doseq [value [" " "http://api.example.test" "urn:api:orders" (str userinfo " ") (str userinfo "?")]]
      (is (= "invalid_target" (result (assoc openid-only "resource" value))) (pr-str value))))
  (testing "repetido é local, vazio ou não"
    (doseq [text [(str (query openid-only) "&resource=&resource=")
                  (str (query openid-only) "&resource&resource=" (encode resource))
                  (str (query (assoc openid-only "resource" resource)) "&" (encoded-name "resource") "=")]]
      (is (= local (evaluated text redirect-uri)) text)))
  (testing "openid sozinho com recurso explícito não basta, nem o do UserInfo"
    (doseq [value [resource userinfo]]
      (is (= "invalid_scope" (result (assoc openid-only "resource" value))) value))))

(deftest the-default-needs-the-literal-openid-scope
  (doseq [scope ["openid userinfo:read" "userinfo:read openid" "openid orders:read" "openid openid" "openid profile"
                 "openid offline_access" "userinfo:read" "orders:read" " openid" "openid " "OpenID" "" nil]
          :let [params (if scope (assoc openid-only "scope" scope) (dissoc openid-only "scope"))]]
    (is (= "invalid_target" (result params)) (pr-str scope))))

(deftest the-default-keeps-protocol-and-callback-checks
  (doseq [[code params]
          [["invalid_request" (dissoc openid-only "nonce")]
           ["invalid_request" (assoc openid-only "nonce" "")]
           ["invalid_request" (assoc openid-only "nonce" "   ")]
           ["invalid_request" (assoc openid-only "nonce" "ç")]
           ["invalid_request" (assoc openid-only "nonce" (padded 513))]
           ["invalid_request" (dissoc openid-only "code_challenge")]
           ["invalid_request" (assoc openid-only "code_challenge_method" "plain")]
           ["unsupported_response_type" (assoc openid-only "response_type" "code id_token")]
           ["invalid_request" (assoc openid-only "response_mode" "fragment")]
           ["invalid_request" (assoc openid-only "claims" "{\"id_token\":{\"acr\":{\"essential\":true}}}")]
           ["invalid_request" (assoc openid-only "request_uri" "https://x.example.test/r")]]]
    (is (= code (result params)) (pr-str code (keys params))))
  (testing "callback"
    (is (= local (evaluated (query openid-only) "https://app.example.test/cb")))
    (is (= :local (result (dissoc openid-only "redirect_uri"))))
    (is (= :local (result (assoc openid-only "state" "ç"))))
    (is (= {:outcome :redirect :location (str redirect-uri "&error=invalid_request" iss)}
           (evaluated (query (dissoc openid-only "state")) redirect-uri)))))

(deftest the-default-still-needs-the-exact-userinfo-registration
  (let [row {:realm_id realm-id :audience_uri userinfo :resource_key "idp-userinfo" :environment "internal"}
        check (fn [row] (request/verify-resource defaulted origin realm-id client row))]
    (is (= {:outcome :request :request defaulted} (check row)))
    (doseq [other [nil
                   api
                   (assoc api :audience_uri userinfo)
                   (assoc row :resource_key "orders")
                   (assoc row :environment "production")
                   (assoc row :audience_uri resource)
                   (assoc row :realm_id (UUID/randomUUID))]]
      (is (= "invalid_target" (error-in redirect-uri (:location (check other)))) (pr-str other)))))

;; --- OIDC: controles do pedido ----------------------------------------------

(deftest oidc-controls-enter-the-request-only-when-present
  (let [accepted (result oidc)]
    (is (not-any? #(contains? accepted %) [:prompt :max-age :acr-values :default-userinfo?]))
    (testing "prompt é um conjunto, e valor repetido é um só, como no escopo"
      (doseq [[sent expected] [["none" #{"none"}] ["login" #{"login"}] ["consent" #{"consent"}]
                               ["select_account" #{"select_account"}] ["login login" #{"login"}]
                               ["select_account consent login" #{"login" "consent" "select_account"}]
                               [(str/join " " (repeat 341 "login")) #{"login"}]]]
        (is (= (assoc accepted :prompt expected) (result (assoc oidc "prompt" sent))) sent)))
    (testing "max_age em segundos"
      (doseq [[sent expected] [["0" 0] ["60" 60] ["007" 7] ["2147483647" 2147483647]]]
        (is (= (assoc accepted :max-age expected) (result (assoc oidc "max_age" sent))) sent)))
    (testing "acr_values na ordem de preferência"
      (let [outcome (result (assoc oidc "acr_values" "urn:b 2 a"))]
        (is (= (assoc accepted :acr-values ["urn:b" "2" "a"]) outcome))
        (is (vector? (:acr-values outcome))))
      (is (= [(repeated 2048)] (:acr-values (result (assoc oidc "acr_values" (repeated 2048)))))))
    (testing "idioma e tela ficam nos locais, sem erro e sem campo"
      (doseq [[name value] [["display" "popup"] ["display" "inexistente"] ["ui_locales" "xx-XX fr"]
                            ["claims_locales" "xx-XX"] ["claims_locales" "  "]]]
        (is (= accepted (result (assoc oidc name value))) name)))
    (testing "também no destino padrão"
      (is (= (assoc defaulted :prompt #{"none"} :max-age 0 :acr-values ["1"])
             (result (assoc openid-only "prompt" "none" "max_age" "0" "acr_values" "1")))))))

(deftest malformed-oidc-controls-are-refused
  (doseq [[name values]
          [["prompt" ["none login" "login none" "none consent select_account" "create" "None" "login  consent" " login"
                      "login " "login,consent" "   " (str/join " " (repeat 342 "login"))]]
           ["max_age" ["-1" "+1" "1.5" "1e3" " 1" "1 " "abc" "\u0661" "2147483648" "9999999999" "99999999999999999999"
                       "00000000001"]]
           ["acr_values" [" " " a" "a " "a  b" "a\tb" "a\nb" "ç" (repeated 2049)]]]
          value values
          params [oidc openid-only]]
    (is (= "invalid_request" (result (assoc params name value))) (pr-str [name value])))
  (testing "o valor recusado não volta no Location"
    (doseq [name ["prompt" "max_age" "acr_values"]
            :let [{:keys [location]} (evaluated (query (assoc oidc name "sentinela  x")) redirect-uri)]]
      (is (not (str/includes? location "sentinela")) name)))
  (testing "sem openid os controles continuam recusados"
    (doseq [[name value] [["prompt" "none"] ["prompt" "login"] ["max_age" "0"] ["acr_values" "1"]
                          ["claims_locales" "pt-BR"] ["claims_locales" "  "]]
            params [base (dissoc oidc "scope") (assoc oidc "scope" "OpenID orders:read")]]
      (is (= "invalid_request" (result (assoc params name value))) (pr-str [name value]))))
  (testing "parâmetro repetido é local"
    (doseq [name ["prompt" "max_age" "acr_values" "claims_locales" "display" "ui_locales"]
            extra [(str name "=1&" name "=1") (str name "=&" (encoded-name name) "=1")]]
      (is (= local (evaluated (str (query oidc) "&" extra) redirect-uri)) extra))))

(deftest interaction-errors-return-only-code-state-and-iss
  (doseq [[error code] [[:login-required "login_required"]
                        [:consent-required "consent_required"]
                        [:account-selection-required "account_selection_required"]
                        [:access-denied "access_denied"]]]
    (is (= (str redirect-uri "&error=" code "&state=S%20t%26a%3Dt%25e%2B%23" iss)
           (request/error-location defaulted origin realm-id client error)))
    (is (nil? (request/error-location (dissoc defaulted :state) origin realm-id client error)))
    (is (nil? (request/error-location defaulted origin realm-id (client-for "https://app.example.test/cb") error)))
    (is (nil? (request/error-location defaulted "http://idp.example.test" realm-id client error)))))
