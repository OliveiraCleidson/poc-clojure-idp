(ns poc-idp.oauth-introspection-route-test
  "POST /realms/<uuid>/introspect (OAuth-15) pelo server/handler, sobre PostgreSQL: cadastro pelo produto,
  consentimento, troca e giro pelas rotas, assinador e adaptador reais, sem dublês. Os access tokens passam de 8192
  bytes e saem do próprio /token. Banco próprio de poc-idp.introspection-database.

  Só dados sintéticos. Token, segredo, código, sessão e linha não vão ao relatório de uma falha: cada afirmação leva
  só o rótulo, e de uma exceção saem a classe e o SQLSTATE."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-credentials :as introspection-credentials]
            [poc-idp.introspection-database :refer [data-queries guarded snapshot with-database]]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server])
  (:import [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io ByteArrayInputStream StringWriter]
           [java.net URI URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.nio.file Path]
           [java.sql Array SQLException]
           [java.util Base64 UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private host "idp.example.test")
(def ^:private redirect "https://app.example.test/cb")
(def ^:private verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(def ^:private form-type "application/x-www-form-urlencoded")
(def ^:private max-body-bytes 65536)

;; Os maiores que o cadastro e o /authorize aceitam: audiência de 2048 bytes e 16 escopos de 127, que somam 2047 no
;; parâmetro scope. Quase tudo é barra, que o JSON da emissão escreve em dois bytes.
(def ^:private long-audience (str "https://api.example.test" (str/join (repeat 2024 "/"))))
(def ^:private long-scopes (vec (for [n (range 16)] (str (format "%02d" n) (str/join (repeat 125 "/"))))))

(defn- json-answer [status body]
  {:status status :headers {"content-type" "application/json" "cache-control" "no-store"} :body body})

(def ^:private active-answer (json-answer 200 "{\"active\":true}"))
(def ^:private inactive-answer (json-answer 200 "{\"active\":false}"))
(def ^:private refused-answer
  (assoc-in (json-answer 401 "{\"error\":\"invalid_client\"}") [:headers "www-authenticate"] "Basic realm=\"poc-idp\""))
(def ^:private unavailable-answer (json-answer 503 "{\"error\":\"temporarily_unavailable\"}"))
(def ^:private token-refused-answer
  "O 401 do /token traz ainda pragma e vary, como toda resposta dele."
  (update refused-answer :headers assoc "pragma" "no-cache" "vary" "Origin"))

(def ^:private session-query
  "SELECT row_to_json(s)::text AS row, s.xmin::text AS version FROM realm_sessions s ORDER BY 1")

(use-fixtures :once with-database)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- in-scenario
  "Pools guardados, conexão de superusuário e um diretório privado. Todo cadastro, emissão e giro sai de uma conexão
  conferida por db/parameter-exposure."
  [run]
  (try
    (with-open [admin-pool (db/datasource :admin)
                runtime-pool (db/datasource :runtime)
                root (d/superuser)]
      (files/with-private-directory
        (fn [directory]
          (run (guarded admin-pool) (guarded runtime-pool) root directory))))
    (catch Exception failure
      (let [sql (first (filter #(instance? SQLException %) (take-while some? (iterate ex-cause failure))))]
        (is false (str "exceção inesperada " (.getSimpleName (class failure))
                       " SQLSTATE " (if sql (.getSQLState ^SQLException sql) "-")))))))

;; --- pedidos ----------------------------------------------------------------

(defn- encoded [value]
  (URLEncoder/encode ^String value StandardCharsets/UTF_8))

(defn- form [fields]
  (str/join "&" (for [[field value] fields]
                  (str (encoded field) "=" (encoded value)))))

(defn- basic [id secret]
  (str "Basic " (.encodeToString (Base64/getEncoder) (.getBytes (str id ":" secret) StandardCharsets/US_ASCII))))

(defn- send!
  "Um pedido pelo handler, com o corpo em texto. O que o processo escreveu é guardado em :logs do mundo."
  [{:keys [logs]} app {:keys [body] :as ring-request}]
  (let [writer (StringWriter.)
        response (binding [*out* writer]
                   (app (cond-> ring-request
                          body (assoc :body (ByteArrayInputStream. (.getBytes ^String body StandardCharsets/UTF_8))))))]
    (swap! logs conj (str writer))
    response))

;; --- cadastro ---------------------------------------------------------------

(defn- signing-keys!
  "Uma chave RSA nova do realm, carregada por signing/load-keys. O arquivo some com o diretório."
  [realm]
  (files/with-private-directory
    (fn [^Path directory]
      (spit (str (.resolve directory (str realm ".jwks.json")))
            (json/write-str {"keys" [(into {} (.toJSONObject ^RSAKey (.generate (RSAKeyGenerator. 2048))))]}))
      (signing/load-keys (str directory)))))

(defn- api!
  "Uma API do realm e a credencial de introspecção dela, pelas funções do produto."
  [admin-ds realm ^Path directory resource-key audience]
  (let [resource (str (:id (resources/create! admin-ds realm resource-key "prod" audience)))
        file (str (.resolve directory (str resource-key "-introspeccao")))
        _ (introspection-credentials/add-credential! admin-ds realm resource file)
        secret (slurp file)]
    {:resource resource :secret secret :authorization (basic resource secret)}))

(defn- discovered
  "world com :paths, os caminhos que a descoberta do realm anuncia. Antes de qualquer uso o mapa inteiro é conferido
  contra o issuer montado da origem confiável. Sem chaves de assinatura não há descoberta. Se o mapa não for o
  esperado, o cenário é interrompido sem extrair caminho algum, e a falha não leva o documento."
  [{:keys [realm handler keyless] :as world}]
  (let [ask (fn [app]
              (send! world app {:request-method :get :uri (str "/realms/" realm "/.well-known/openid-configuration")
                                :headers {}}))
        response (ask handler)
        document (when (= 200 (:status response)) (json/read-str (:body response)))
        exact? (= (discovery-test/announced (str origin "/realms/" realm)) document)]
    (check "descoberta exata no issuer confiável" exact?)
    (check "sem chaves de assinatura a descoberta é 404" (= 404 (:status (ask keyless))))
    (when-not exact?
      (throw (ex-info "Descoberta fora do issuer confiável" {})))
    (assoc world
           :paths (into {} (for [[route field] [[:authorize "authorization_endpoint"] [:token "token_endpoint"]
                                                [:introspect "introspection_endpoint"]]]
                             [route (some-> (get document field) URI. .getRawPath)])))))

(defn- world!
  "Realm com conta e sessão, cliente confidencial com a renovação ligada, a API de audiência e escopos máximos, outra
  API do mesmo realm e o handler com e sem chaves."
  [admin-ds runtime-ds ^Path directory]
  (let [{:keys [realm-id user-id tokens]} (it/account-fixture! admin-ds runtime-ds "Introspecção pela rota")
        realm (str realm-id)
        app (str (:id (applications/create! admin-ds realm "Lena" (str user-id))))
        client (str (:id (clients/create-confidential! admin-ds realm app redirect)))
        client-file (str (.resolve directory "cliente"))
        _ (clients/add-credential! admin-ds realm app client client-file)
        client-secret-text (slurp client-file)
        api (api! admin-ds realm directory "lena" long-audience)
        other (api! admin-ds realm directory "outra" "https://api.example.test/outra")
        resource (:resource api)]
    (doseq [scope long-scopes]
      (resources/add-scope! admin-ds realm resource scope))
    (resources/set-client-scopes! admin-ds realm app client resource long-scopes)
    (access/grant! admin-ds realm app (str user-id))
    (let [{:keys [scope_mark]} (resources/get-client-refresh admin-ds realm app client resource)
          policy (resources/set-client-refresh! admin-ds realm app client resource true (str scope_mark))]
      (check "renovação ligada" (= "ok" (:policy_status policy))))
    (discovered
     {:realm realm :realm-id realm-id :user-id user-id :session (first tokens)
      :client client :client-secret client-secret-text :client-authorization (basic client client-secret-text)
      :api api :other other :logs (atom [])
      :handler (server/handler runtime-ds origin true (signing-keys! realm))
      :keyless (server/handler runtime-ds origin true)})))

;; --- emissão e giro ---------------------------------------------------------

(defn- authorize!
  "Pedido, tela que informa a renovação e aprovação, pelas rotas. Devolve {:intent-id uuid :code texto}."
  [{:keys [realm client session handler paths] :as world}]
  (let [query (str "response_type=code&client_id=" client "&redirect_uri=" (encoded redirect) "&state=estado"
                   "&code_challenge=" (request/s256-challenge verifier) "&code_challenge_method=S256"
                   ;; As barras vão literais: como %2F a query passaria do teto da borda.
                   "&resource=" long-audience "&scope=" (str/join "+" long-scopes))
        started (send! world handler {:request-method :get :uri (:authorize paths)
                                      :query-string query :headers {"host" host}})
        intent-path (str (get-in started [:headers "location"]))
        intent-id (second (re-matches #"/realms/[0-9a-f-]+/authorize/([0-9a-f-]+)" intent-path))
        cookie (second (re-find #"(?:^|; )idp_oauth=([^;]+)" (str (get-in started [:headers "set-cookie"]))))
        cookies (str "idp_oauth=" cookie "; idp_session_" realm "=" session)
        screen (send! world handler {:request-method :get :uri intent-path :headers {"host" host "cookie" cookies}})
        proof (second (re-find #"name=\"proof\" value=\"([^\"]+)\"" (str (:body screen))))
        _ (check "a tela de consentimento informa a renovação"
                 (and intent-id cookie proof (str/includes? (str (:body screen)) "poderá renovar o acesso")))
        decided (send! world handler {:request-method :post :uri (str intent-path "/decision")
                                      :headers {"host" host "origin" origin "content-type" form-type "cookie" cookies}
                                      :body (form {"decision" "allow" "proof" proof})})
        code (second (re-find #"[?&]code=([^&]+)" (str (get-in decided [:headers "location"]))))]
    (check "aprovação devolve o código ao cliente" (and (= 303 (:status decided)) code))
    {:intent-id (parse-uuid intent-id) :code code}))

(defn- token!
  "POST /token com o Basic do cliente. Devolve o corpo do 200."
  [{:keys [client-authorization handler paths] :as world} fields]
  (let [response (send! world handler {:request-method :post :uri (:token paths)
                                       :headers {"content-type" form-type "authorization" client-authorization}
                                       :body (form fields)})
        body (when (= 200 (:status response)) (json/read-str (:body response)))]
    (check "emissão pelo /token" (and (get body "access_token") (get body "refresh_token")))
    body))

(defn- claims [token]
  (let [^String payload (second (str/split (str token) #"\."))]
    (json/read-str (String. (.decode (Base64/getUrlDecoder) payload) StandardCharsets/UTF_8))))

(defn- persisted
  "O que o banco guarda da raiz: a emissão da troca, a do primeiro giro e o pedido consentido."
  [intent-id]
  (first (it/independent-query
          (str "SELECT r.issuance_id AS code_issuance, g.issuance_id AS turn_issuance, i.client_id, a.audience_uri, "
               "i.scopes FROM oauth_intents i JOIN oauth_redemptions r ON r.intent_id = i.id "
               "JOIN oauth_refresh_generations g ON g.intent_id = i.id AND g.generation = 1 "
               "JOIN api_resources a ON a.realm_id = i.realm_id AND a.id = i.resource_id WHERE i.id = ?")
          intent-id)))

(defn- corresponds?
  "O token traz o titular, o cliente, a audiência, os escopos e o jti que o banco guarda desta emissão."
  [{:keys [user-id client]} row token jti]
  (let [{:strs [sub client_id aud scope] :as found} (claims token)]
    (and (= [(str user-id) client client long-audience long-audience (set long-scopes)]
            [sub client_id (str (:client_id row)) aud (:audience_uri row) (set (str/split (str scope) #" "))])
         (= (set long-scopes) (set (.getArray ^Array (:scopes row))))
         (= jti (get found "jti")))))

(defn- issued!
  "Uma raiz nova, trocada e girada uma vez pelas rotas, com os dois access tokens conferidos contra o banco.
  :sensitive é tudo o que não pode aparecer no que o processo escreve."
  [{:keys [session client-secret client-authorization api other] :as world}]
  (let [{:keys [intent-id code]} (authorize! world)
        exchanged (token! world {"grant_type" "authorization_code" "redirect_uri" redirect "code" code
                                 "code_verifier" verifier})
        renewed (token! world {"grant_type" "refresh_token" "refresh_token" (get exchanged "refresh_token")})
        code-token (get exchanged "access_token")
        turn-token (get renewed "access_token")
        row (persisted intent-id)]
    (check "acesso da troca acima de 8192 bytes" (< 8192 (count code-token)))
    (check "acesso do giro acima de 8192 bytes" (< 8192 (count turn-token)))
    (check "acesso da troca corresponde à emissão persistida"
           (corresponds? world row code-token (str (:code_issuance row))))
    (check "acesso do giro corresponde à geração persistida"
           (corresponds? world row turn-token (str "r." (:turn_issuance row))))
    {:intent-id intent-id
     :tokens [["troca" code-token] ["giro" turn-token]]
     :sensitive [session code verifier client-secret (subs client-authorization 6) (:secret api) (:secret other)
                 (subs (:authorization api) 6) (subs (:authorization other) 6) code-token turn-token
                 (get exchanged "refresh_token") (get renewed "refresh_token")]}))

(defn- redeem
  "A resposta de POST /token ao código, sem o x-correlation-id: só o Basic dado, sem Origin e sem client_id no corpo."
  [{:keys [handler paths] :as world} authorization code]
  (-> (send! world handler {:request-method :post :uri (:token paths)
                            :headers {"content-type" form-type "authorization" authorization}
                            :body (form {"grant_type" "authorization_code" "redirect_uri" redirect "code" code
                                         "code_verifier" verifier})})
      (select-keys [:status :headers :body])
      (update :headers dissoc "x-correlation-id")))

(defn- redemptions
  "Quantos resgates o pedido tem, lido por outra conexão."
  [intent-id]
  (:total (first (it/independent-query "SELECT count(*) AS total FROM oauth_redemptions WHERE intent_id = ?"
                                       intent-id))))

;; --- introspecção -----------------------------------------------------------

(defn- introspect
  "A resposta de POST /introspect sem o x-correlation-id, que muda a cada pedido."
  [{:keys [paths] :as world} app authorization body]
  (-> (send! world app {:request-method :post :uri (:introspect paths)
                        :headers {"content-type" form-type "authorization" authorization}
                        :body body})
      (select-keys [:status :headers :body])
      (update :headers dissoc "x-correlation-id")))

(defn- percent
  "Todo byte do texto ASCII como %XX."
  [value]
  (str/join (map #(format "%%%02X" (int %)) value)))

(defn- padded
  "body completado por um campo de extensão até o teto exato."
  [body]
  (let [prefix (str body "&extensao=")]
    (str prefix (str/join (repeat (- max-body-bytes (count prefix)) "a")))))

(defn- body-shapes [token]
  [["sem codificação" (str "token=" token)]
   ["percent-encoding no nome e no valor" (str (percent "token") "=" (percent token))]
   ["65536 bytes com extensão" (padded (str "token=" (percent token)))]])

(defn- untouched
  "Roda run e confere que pedidos, consentimentos, resgates, gerações, credenciais e sessões ficaram como estavam."
  [root label run]
  (let [queries (conj data-queries session-query)
        before (snapshot root queries)]
    (check (str label ": há sessão a preservar") (seq (peek before)))
    (run)
    (check (str label ": nada gravado, sessões inclusive") (= before (snapshot root queries)))))

(defn- silent?
  "Houve log dos pedidos e nenhum valor sensível nele."
  [{:keys [logs]} sensitive]
  (let [written (str/join @logs)]
    (and (str/includes? written "http_request")
         (not-any? #(str/includes? written %) sensitive))))

;; --- provas -----------------------------------------------------------------

(deftest code-and-turn-tokens-beyond-8192-bytes-are-active-in-every-body-shape
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [api handler] :as world} (world! admin-ds runtime-ds directory)
           {:keys [tokens sensitive]} (issued! world)]
       (untouched
        root "introspecção ativa"
        (fn []
          (doseq [[issuance token] tokens
                  [shape body] (body-shapes token)]
            (when (str/starts-with? shape "65536")
              (check (str issuance ": corpo no teto exato") (= max-body-bytes (count body))))
            (check (str issuance ", " shape ": 200 active true")
                   (= active-answer (introspect world handler (:authorization api) body))))))
       (check "nada sensível nos logs" (silent? world sensitive))))))

(deftest inactive-is-indistinguishable-and-the-credential-is-decided-before-the-keys
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [api other handler keyless realm-id session] :as world} (world! admin-ds runtime-ds directory)
           {:keys [intent-id tokens sensitive]} (issued! world)
           [[_ code-token] [_ turn-token]] tokens
           wrong-secret (client-secret/generate)
           wrong (basic (:resource api) wrong-secret)
           expect (fn [cases]
                    (doseq [[label expected app authorization token] cases]
                      (check label (= expected (introspect world app authorization (str "token=" token))))))]
       (untouched
        root "antes da revogação"
        (fn []
          (expect [["troca vigente" active-answer handler (:authorization api) code-token]
                   ["giro vigente" active-answer handler (:authorization api) turn-token]
                   ["lixo" inactive-answer handler (:authorization api) "nao-e-um-token"]
                   ["troca, pela API de outra audiência" inactive-answer handler (:authorization other) code-token]
                   ["giro, pela API de outra audiência" inactive-answer handler (:authorization other) turn-token]
                   ["credencial errada, com chaves" refused-answer handler wrong code-token]
                   ["credencial errada, sem chaves" refused-answer keyless wrong code-token]
                   ["credencial válida, sem chaves" unavailable-answer keyless (:authorization api) code-token]])))
       (let [sessions #(snapshot root [session-query])
             before (sessions)]
         (check "raiz revogada pelo titular"
                (= :ok (:status (grants/revoke! runtime-ds realm-id session intent-id (UUID/randomUUID)))))
         (check "revogação confirmada por outra conexão"
                (:revoked (first (it/independent-query
                                  "SELECT revoked_at IS NOT NULL AS revoked FROM oauth_redemptions WHERE intent_id = ?"
                                  intent-id))))
         (check "a revogação não toca a sessão" (= before (sessions))))
       (untouched
        root "depois da revogação"
        (fn []
          (expect [["troca de raiz revogada" inactive-answer handler (:authorization api) code-token]
                   ["giro de raiz revogada" inactive-answer handler (:authorization api) turn-token]])))
       (check "nada sensível nos logs"
              (silent? world (conj sensitive wrong-secret (subs wrong 6))))))))

(deftest each-route-authenticates-only-its-own-kind-of-pair
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [api other handler client client-authorization session] :as world}
           (world! admin-ds runtime-ds directory)
           own-secret (:client-secret world)
           {:keys [intent-id code]} (authorize! world)
           ;; Os quatro pares têm forma válida: a recusa vem do vínculo entre identificador e segredo.
           client-with-instance-secret (basic client (:secret api))
           instance-with-client-secret (basic (:resource api) own-secret)
           secrets [session code verifier own-secret (:secret api) (:secret other) (subs client-authorization 6)
                    (subs (:authorization api) 6) (subs (:authorization other) 6)
                    (subs client-with-instance-secret 6) (subs instance-with-client-secret 6)]
           echoes? (fn [response] (boolean (some #(str/includes? (str response) %) secrets)))]
       (untouched
        root "pares trocados no /token"
        (fn []
          (doseq [[label authorization] [["/token, par da instância" (:authorization api)]
                                         ["/token, cliente com o segredo da instância" client-with-instance-secret]]]
            (check (str label ": 401 Basic") (= token-refused-answer (redeem world authorization code))))))
       (check "as recusas não consumiram o código" (= 0 (redemptions intent-id)))
       (let [issued (redeem world client-authorization code)
             {:strs [access_token refresh_token]} (when (= 200 (:status issued)) (json/read-str (:body issued)))]
         (check "o par do cliente troca o mesmo código" (and (= 200 (:status issued)) access_token refresh_token))
         (check "a troca não devolve segredo, Basic, código nem verifier" (not (echoes? issued)))
         (check "o código ficou consumido por essa troca" (= 1 (redemptions intent-id)))
         (untouched
          root "pares no /introspect"
          (fn []
            (doseq [[label expected authorization]
                    [["/introspect, par do cliente" refused-answer client-authorization]
                     ["/introspect, instância com o segredo do cliente" refused-answer instance-with-client-secret]
                     ["/introspect, par da instância" active-answer (:authorization api)]
                     ["/introspect, outra instância" inactive-answer (:authorization other)]]]
              (check label (= expected (introspect world handler authorization (str "token=" access_token)))))))
         (check "nada sensível nos logs" (silent? world (conj secrets access_token refresh_token))))))))
