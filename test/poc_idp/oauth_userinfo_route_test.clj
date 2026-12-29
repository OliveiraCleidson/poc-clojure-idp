(ns poc-idp.oauth-userinfo-route-test
  "UserInfo (OAuth-13) pelo server/handler, sobre PostgreSQL: cadastro pelo produto, duas autorizações na mesma sessão,
  consentimento e troca pelas rotas, assinador e adaptador reais, sem dublês de JWT nem de decisão. Banco próprio de
  poc-idp.introspection-database.

  A reserva, as guardas de cadastro, as colisões e o avanço da migração são de outras provas. Só dados sintéticos.
  Token, segredo, código, sessão, sub e linha não vão ao relatório de uma falha: cada afirmação leva só o rótulo, e de
  uma exceção saem a classe e o SQLSTATE."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-credentials :as introspection-credentials]
            [poc-idp.introspection-database :refer [database guarded require-silent-superuser! snapshot with-database]]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io ByteArrayInputStream StringWriter]
           [java.net URI URLDecoder URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.nio.file Path]
           [java.security MessageDigest]
           [java.sql SQLException Timestamp]
           [java.util Base64 UUID]
           [javax.sql DataSource]
           [org.postgresql.util PSQLException]))

(def ^:private origin "https://idp.example.test")
(def ^:private host "idp.example.test")
(def ^:private redirect "https://app.example.test/cb")
(def ^:private form-type "application/x-www-form-urlencoded")

(def ^:private session-query
  "SELECT row_to_json(s)::text AS row, s.xmin::text AS version FROM realm_sessions s ORDER BY 1")

(def ^:private read-query
  "SELECT issued_at, decided_at FROM idp_api.read_oauth_userinfo(?::uuid, ?::uuid, ?::uuid, ?::uuid)")

(use-fixtures :once with-database)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- in-scenario
  "Pools guardados, conexão de superusuário e um diretório privado. Todo cadastro e emissão sai de uma conexão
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

(defn- answered
  "A resposta sem o x-correlation-id, que muda a cada pedido."
  [response]
  (-> response
      (select-keys [:status :headers :body])
      (update :headers dissoc "x-correlation-id")))

(defn- json-answer [status body]
  {:status status :headers {"content-type" "application/json" "cache-control" "no-store"} :body body})

(defn- subject-answer [sub]
  (json-answer 200 (json/write-str {"sub" sub})))

(def ^:private invalid-answer
  (assoc-in (json-answer 401 "{\"error\":\"invalid_token\"}")
            [:headers "www-authenticate"] "Bearer realm=\"poc-idp\", error=\"invalid_token\""))

(def ^:private unavailable-answer (json-answer 503 "{\"error\":\"temporarily_unavailable\"}"))
(def ^:private active-answer (json-answer 200 "{\"active\":true}"))
(def ^:private inactive-answer (json-answer 200 "{\"active\":false}"))

(defn- userinfo
  "GET ou POST /userinfo só com o Bearer: sem cookie, Origin, corpo ou credencial de cliente ou de API."
  [{:keys [paths] :as world} app method token]
  (answered (send! world app {:request-method method :uri (:userinfo paths)
                              :headers {"authorization" (str "Bearer " token)}})))

(defn- introspect
  "A API irmã pergunta pelo token com a credencial dela."
  [{:keys [api handler paths] :as world} token]
  (answered (send! world handler {:request-method :post :uri (:introspect paths)
                                  :headers {"content-type" form-type "authorization" (:authorization api)}
                                  :body (str "token=" token)})))

(defn- public-document
  "Um documento público do realm, pelo handler."
  [{:keys [handler] :as world} path]
  (let [response (send! world handler {:request-method :get :uri path :headers {}})]
    (when (= 200 (:status response))
      (json/read-str (:body response)))))

(defn- discovered
  "world com :discovery, o documento do realm dele, e :paths, os caminhos anunciados. Antes de qualquer uso o mapa
  inteiro é conferido contra o issuer montado da origem confiável, nunca contra o que o documento diz de si. Se não for
  o esperado, o cenário é interrompido sem extrair caminho algum, e a falha não leva o documento."
  [{:keys [realm] :as world}]
  (let [document (public-document world (str "/realms/" realm "/.well-known/openid-configuration"))
        exact? (= (discovery-test/announced (str origin "/realms/" realm)) document)]
    (check "descoberta exata no issuer confiável" exact?)
    (when-not exact?
      (throw (ex-info "Descoberta fora do issuer confiável" {})))
    (assoc world
           :discovery document
           :paths (into {} (for [[route field] [[:authorize "authorization_endpoint"] [:token "token_endpoint"]
                                                [:jwks "jwks_uri"] [:userinfo "userinfo_endpoint"]
                                                [:introspect "introspection_endpoint"]]]
                             [route (some-> (get document field) URI. .getRawPath)])))))

;; --- cadastro ---------------------------------------------------------------

(defn- signing-keys!
  "Uma chave RSA nova por realm, carregada por signing/load-keys. Os arquivos somem com o diretório."
  [& realm-ids]
  (files/with-private-directory
    (fn [^Path directory]
      (doseq [realm-id realm-ids]
        (spit (str (.resolve directory (str realm-id ".jwks.json")))
              (json/write-str {"keys" [(into {} (.toJSONObject ^RSAKey (.generate (RSAKeyGenerator. 2048))))]})))
      (signing/load-keys (str directory)))))

(defn- consumer!
  "Uma aplicação consumidora: cliente confidencial próprio, acesso do titular e uma instância com um escopo só."
  [admin-ds realm user-id ^Path directory {:keys [label resource-key environment audience scope]}]
  (let [application (str (:id (applications/create! admin-ds realm label (str user-id))))
        client (str (:id (clients/create-confidential! admin-ds realm application redirect)))
        file (str (.resolve directory (str "cliente-" resource-key)))
        _ (clients/add-credential! admin-ds realm application client file)
        secret (slurp file)
        resource (str (:id (resources/create! admin-ds realm resource-key environment audience)))]
    (resources/add-scope! admin-ds realm resource scope)
    (resources/set-client-scopes! admin-ds realm application client resource [scope])
    (access/grant! admin-ds realm application (str user-id))
    {:application application :client client :secret secret :authorization (basic client secret)
     :resource resource :audience audience :scope scope}))

(defn- world!
  "Realm com conta e uma sessão, a instância UserInfo do realm com o cliente dela, uma API irmã com outro cliente, um
  segundo realm com chave e o handler."
  [admin-ds runtime-ds ^Path directory]
  (let [{:keys [realm-id user-id tokens]} (it/account-fixture! admin-ds runtime-ds "UserInfo pela rota")
        realm (str realm-id)
        profile (consumer! admin-ds realm user-id directory
                           {:label "Perfil" :resource-key "idp-userinfo" :environment "internal"
                            :audience (str "https://userinfo.invalid/realms/" realm) :scope "userinfo:read"})
        notes (consumer! admin-ds realm user-id directory
                         {:label "Notas" :resource-key "notas" :environment "prod"
                          :audience "https://api.example.test/notas" :scope "notas:read"})
        credential-file (str (.resolve directory "notas-introspeccao"))
        _ (introspection-credentials/add-credential! admin-ds realm (:resource notes) credential-file)
        api-secret (slurp credential-file)
        other-realm-id (:id (realms/create! admin-ds (str "Outro realm " (UUID/randomUUID))))
        keys-by-realm (signing-keys! realm-id other-realm-id)]
    (discovered
     {:realm realm :realm-id realm-id :user-id user-id :issuer (str origin "/realms/" realm)
      :other-realm (str other-realm-id) :session (first tokens)
      :profile profile :notes notes
      :api {:secret api-secret :authorization (basic (:resource notes) api-secret)}
      :signing-keys keys-by-realm :logs (atom [])
      :handler (server/handler runtime-ds origin true keys-by-realm)})))

;; --- autorização e troca ----------------------------------------------------

(defn- authorization-query
  "A query do pedido. Sem nonce ou sem audiência, o parâmetro não vai."
  [{:keys [client audience]} {:keys [scopes state nonce verifier]}]
  (str "response_type=code&client_id=" client "&redirect_uri=" (encoded redirect) "&state=" state
       "&code_challenge=" (request/s256-challenge verifier) "&code_challenge_method=S256"
       (when audience (str "&resource=" (encoded audience))) "&scope=" (str/join "+" (map encoded scopes))
       (when nonce (str "&nonce=" nonce))))

(defn- redirect-pairs
  "Os pares da query do redirect ao cliente, decodificados; nil se o destino for outro."
  [location]
  (let [prefix (str redirect "?")]
    (when (str/starts-with? location prefix)
      (for [part (str/split (subs location (count prefix)) #"&" -1)]
        (mapv #(URLDecoder/decode ^String % StandardCharsets/UTF_8) (str/split part #"=" 2))))))

(defn- fresh []
  {:state (str "estado-" (UUID/randomUUID))
   :nonce (str "nonce-" (UUID/randomUUID))
   :verifier (str (UUID/randomUUID) "-" (UUID/randomUUID))})

(defn- start!
  "GET /authorize com a sessão do titular no navegador."
  [{:keys [realm session handler paths] :as world} query]
  (send! world handler {:request-method :get :uri (:authorize paths) :query-string query
                        :headers {"host" host "cookie" (str "idp_session_" realm "=" session)}}))

(defn- authorize!
  "Pedido dos escopos (sem eles, openid mais o do consumidor), consentimento e aprovação na mesma sessão, pelas rotas.
  Devolve também a tela apresentada, em :page."
  ([world consumer]
   (authorize! world consumer ["openid" (:scope consumer)]))
  ([{:keys [realm session handler] :as world} consumer scopes]
   (let [own (assoc (fresh) :scopes scopes)
         started (start! world (authorization-query consumer own))
         intent-path (str (get-in started [:headers "location"]))
         intent-id (second (re-matches #"/realms/[0-9a-f-]+/authorize/([0-9a-f-]+)" intent-path))
         cookie (second (re-find #"(?:^|; )idp_oauth=([^;]+)" (str (get-in started [:headers "set-cookie"]))))
         cookies (str "idp_oauth=" cookie "; idp_session_" realm "=" session)
         screen (send! world handler {:request-method :get :uri intent-path :headers {"host" host "cookie" cookies}})
         page (str (:body screen))
         proof (second (re-find #"name=\"proof\" value=\"([^\"]+)\"" page))
         _ (check "a sessão existente leva direto ao consentimento, sem pedir senha"
                  (and intent-id cookie proof (str/includes? page "name=\"decision\"")
                       (not (str/includes? page "type=\"password\""))))
         decided (send! world handler {:request-method :post :uri (str intent-path "/decision")
                                       :headers {"host" host "origin" origin "content-type" form-type "cookie" cookies}
                                       :body (form {"decision" "allow" "proof" proof})})
         location (str (get-in decided [:headers "location"]))
         code (second (re-find #"[?&]code=([^&]+)" location))]
     (check "aprovação devolve o código com o state do pedido"
            (and (= 303 (:status decided)) code (str/includes? location (str "state=" (:state own)))))
     (assoc own :intent-id (parse-uuid intent-id) :code code :page page))))

(defn- validated
  "Consumidor: as claims do ID token se tipo, algoritmo, assinatura por chave do jwks_uri, emissor, audiência, nonce
  e prazo conferem; senão nil."
  [jwks {:keys [issuer client nonce]} token]
  (let [jws (JWSObject/parse token)
        header (.getHeader jws)
        jwk (some #(when (= (.getKeyID header) (get % "kid")) %) (get jwks "keys"))]
    (when (and jwk
               (= ["RS256" "JWT"] [(str (.getAlgorithm header)) (str (.getType header))])
               (.verify jws (RSASSAVerifier. (RSAKey/parse ^java.util.Map jwk))))
      (let [{:strs [iss aud exp] :as found} (json/read-str (str (.getPayload jws)))]
        (when (and (= [issuer client nonce] [iss aud (get found "nonce")])
                   (< (quot (System/currentTimeMillis) 1000) exp))
          found)))))

(defn- token!
  "POST /token do código, com o Basic do consumidor. extra são campos a mais do formulário."
  [{:keys [handler paths] :as world} consumer {:keys [code verifier]} extra]
  (send! world handler {:request-method :post :uri (:token paths)
                        :headers {"content-type" form-type "authorization" (:authorization consumer)}
                        :body (form (merge {"grant_type" "authorization_code" "redirect_uri" redirect
                                            "code" code "code_verifier" verifier}
                                           extra))}))

(defn- grant!
  "Uma autorização e a troca dela por POST /token. Devolve os tokens e as claims validadas do ID token."
  [{:keys [issuer paths] :as world} consumer]
  (let [{:keys [intent-id code verifier nonce state] :as authorized} (authorize! world consumer)
        response (token! world consumer authorized {})
        body (when (= 200 (:status response)) (json/read-str (:body response)))
        jwks (public-document world (:jwks paths))
        identity-claims (when-let [id-token (get body "id_token")]
                          (validated jwks {:issuer issuer :client (:client consumer) :nonce nonce} id-token))]
    (check "troca de código emite acesso e ID token, sem renovação"
           (and (get body "access_token") (get body "id_token") (not (contains? body "refresh_token"))))
    (check "o consumidor valida o ID token desta troca" identity-claims)
    {:intent-id intent-id :code code :verifier verifier :nonce nonce :state state
     :access (get body "access_token") :id-token (get body "id_token") :identity identity-claims}))

(defn- claims [token]
  (let [^String payload (second (str/split (str token) #"\."))]
    (json/read-str (String. (.decode (Base64/getUrlDecoder) payload) StandardCharsets/UTF_8))))

(defn- sensitive
  "Tudo o que não pode aparecer no que o processo escreve."
  [{:keys [session profile notes api]} & grants-made]
  (into [session (:secret profile) (:secret notes) (:secret api)
         (subs (:authorization profile) 6) (subs (:authorization notes) 6) (subs (:authorization api) 6)]
        (mapcat (juxt :code :verifier :access :id-token))
        grants-made))

(defn- silent?
  "Houve log dos pedidos e nenhum valor sensível nele."
  [{:keys [logs]} values]
  (let [written (str/join @logs)]
    (and (str/includes? written "http_request")
         (every? some? values)
         (not-any? #(str/includes? written %) values))))

;; --- banco, como runtime ----------------------------------------------------

(defn- issuance-of [intent-id]
  (:issuance_id (first (it/independent-query "SELECT issuance_id FROM oauth_redemptions WHERE intent_id = ?"
                                             intent-id))))

(defn- consents-of-session
  "Quantas destas duas concessões, no realm e do titular, guardam o hash desta sessão. A conexão é física e própria,
  no banco desta prova, e só recebe o derivado depois da guarda de log; se ela recusar, não há consulta."
  [realm-id user-id session first-intent second-intent]
  (with-open [observer (d/superuser)]
    (when-not (= database (:name (first (d/query observer "SELECT current_database()::text AS name"))))
      (throw (ex-info "Conexão observadora fora do banco descartável" {})))
    (require-silent-superuser! observer)
    (:total (first (d/query observer
                            (str "SELECT count(*) AS total FROM oauth_consents WHERE realm_id = ? AND user_id = ? "
                                 "AND session_hash = ? AND intent_id IN (?, ?)")
                            realm-id user-id (it/token-hash session) first-intent second-intent)))))

(defn- intents [realm-id]
  (:total (first (it/independent-query "SELECT count(*) AS total FROM oauth_intents WHERE realm_id = ?" realm-id))))

(defn- revoked? [intent-id]
  (:revoked (first (it/independent-query
                    "SELECT revoked_at IS NOT NULL AS revoked FROM oauth_redemptions WHERE intent_id = ?"
                    intent-id))))

(defn- read-userinfo
  "idp_api.read_oauth_userinfo numa transação própria do runtime, aberta no modo dado; nil fica no READ COMMITTED de
  escrita. Devolve o vetor de linhas, ou o SQLSTATE da recusa."
  [runtime-ds mode realm-id issuance-id subject client-id]
  (try
    (jdbc/with-transaction [tx runtime-ds]
      (when mode
        (jdbc/execute! tx [(str "SET TRANSACTION " mode)]))
      (jdbc/execute! tx [read-query realm-id issuance-id subject client-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))
    (catch SQLException failure
      (.getSQLState failure))))

(def ^:private snapshot-mode "ISOLATION LEVEL REPEATABLE READ, READ ONLY")

(defn- open-intent
  "idp_api.open_oauth_intent direto, como runtime, em transação READ COMMITTED. Devolve o intent_status, ou o que o
  servidor informou na recusa: SQLSTATE, campo CONSTRAINT, mensagem principal e DETAIL."
  [runtime-ds realm-id {:keys [application client resource]} openid? nonce scopes]
  (let [{:keys [verifier]} (fresh)
        cookie-hash (.digest (MessageDigest/getInstance "SHA-256")
                             (.getBytes (str (UUID/randomUUID)) StandardCharsets/US_ASCII))]
    (try
      (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
        (:intent_status
         (jdbc/execute-one!
          tx
          [(str "SELECT intent_status FROM idp_api.open_oauth_intent(?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::text, "
                "?::text, ?::boolean, ?::text, ?::text, ?::text[], ?::bytea)")
           realm-id (parse-uuid application) (parse-uuid client) (parse-uuid resource) redirect "estado-direto"
           openid? nonce (request/s256-challenge verifier) (into-array String scopes) cookie-hash]
          {:builder-fn rs/as-unqualified-lower-maps})))
      (catch PSQLException failure
        (let [server (.getServerErrorMessage failure)]
          [(.getSQLState failure) (some-> server .getConstraint) (some-> server .getMessage)
           (some-> server .getDetail)])))))

(defn- unreachable
  "DataSource que conta os pedidos de conexão e sempre falha."
  [attempts]
  (reify DataSource
    (getConnection [_]
      (swap! attempts inc)
      (throw (SQLException. "banco indisponível" "08001")))))

(defn- tampered
  "O mesmo JWT com um caractere do meio da assinatura trocado."
  [token]
  (let [position (- (count token) 20)
        other (if (= \A (nth token position)) "B" "A")]
    (str (subs token 0 position) other (subs token (inc position)))))

;; --- provas -----------------------------------------------------------------

(deftest userinfo-returns-only-the-sub-of-the-validated-id-token
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [profile notes realm-id user-id issuer handler session discovery] :as world}
           (world! admin-ds runtime-ds directory)
           sessions #(snapshot root [session-query])
           before (sessions)
           api-grant (grant! world notes)
           own (grant! world profile)
           sub (get (:identity own) "sub")
           answers (mapv #(userinfo world handler % (:access own)) [:get :post])]
       (check "as duas autorizações usaram a mesma sessão, sem criar outra"
              (and session (= (count (peek before)) (count (peek (sessions))))))
       (check "no banco, as duas concessões do realm e do titular guardam o hash da mesma sessão"
              (= 2 (consents-of-session realm-id user-id session (:intent-id api-grant) (:intent-id own))))
       (check "concessões, state, nonce e verifier próprios"
              (every? #(not= (% api-grant) (% own)) [:intent-id :state :nonce :verifier]))
       (check "o mesmo par iss e sub identifica a sessão nas duas trocas"
              (= [issuer (str user-id)] ((juxt #(get % "iss") #(get % "sub")) (:identity own))
                 ((juxt #(get % "iss") #(get % "sub")) (:identity api-grant))))
       (check "GET e POST devolvem só o sub do ID token desta troca"
              (and sub (= [(subject-answer sub) (subject-answer sub)] answers)))
       (check "o token do UserInfo traz a audiência lógica do realm e só userinfo:read"
              (= [(:audience profile) "userinfo:read" (:client profile)]
                 (mapv (claims (:access own)) ["aud" "scope" "client_id"])))
       (check "a API irmã reconhece o token dela" (= active-answer (introspect world (:access api-grant))))
       (check "o UserInfo anunciado, usado acima, é o do issuer confiável"
              (= (str issuer "/userinfo") (get discovery "userinfo_endpoint")))
       (check "nada sensível nos logs" (silent? world (sensitive world api-grant own)))))))

(deftest openid-alone-grants-userinfo-to-a-client-that-also-reads-another-api
  (in-scenario
   (fn [admin-ds runtime-ds _root directory]
     (let [{:keys [profile notes realm realm-id issuer handler paths] :as world} (world! admin-ds runtime-ds directory)
           {:keys [application client]} profile
           link! (fn [resource scopes]
                   (resources/set-client-scopes! admin-ds realm application client resource scopes))
           _ (link! (:resource notes) [(:scope notes)])
           undirected (dissoc profile :audience)
           own (authorize! world undirected ["openid"])
           page (:page own)
           elsewhere (token! world profile own {"resource" (:audience notes)})
           unconsumed (issuance-of (:intent-id own))
           redeemed (token! world profile own {})
           body (when (= 200 (:status redeemed)) (json/read-str (:body redeemed)))
           access (get body "access_token")
           id-token (get body "id_token")
           jwks (public-document world (:jwks paths))
           id-claims (when id-token
                       (validated jwks {:issuer issuer :client client :nonce (:nonce own)} id-token))
           sub (get id-claims "sub")]
       (check "o consentimento mostra o destino, o sentido do UserInfo e userinfo:read"
              (every? #(str/includes? page %)
                      [(str "<dt>Audiência</dt><dd>" (:audience profile) "</dd>") "<li>userinfo:read</li>"
                       "O destino deste acesso é o UserInfo deste realm"]))
       (check "o consentimento não traz a outra API nem anuncia renovação"
              (not-any? #(str/includes? page %) [(:audience notes) (:scope notes) "renovar"]))
       (check "outra audiência na troca: 400 invalid_target, sem consumir o código"
              (and (= [400 "invalid_target"]
                      [(:status elsewhere) (get (json/read-str (:body elsewhere)) "error")])
                   (nil? unconsumed)))
       (check "sem resource na troca: openid e userinfo:read, sem renovação"
              (and access
                   (= #{"openid" "userinfo:read"} (set (str/split (str (get body "scope")) #" ")))
                   (not (contains? body "refresh_token"))))
       (check "o acesso é do cliente, para o UserInfo do realm e só com userinfo:read"
              (= [(:audience profile) "userinfo:read" client] (mapv (claims access) ["aud" "scope" "client_id"])))
       (check "o UserInfo devolve o sub do ID token validado"
              (and sub (= (subject-answer sub) (userinfo world handler :get access))))

       (link! (:resource profile) [])
       (let [asked (assoc (fresh) :scopes ["openid"])
             before (intents realm-id)
             refused (start! world (authorization-query undirected asked))
             location (str (get-in refused [:headers "location"]))]
         (check "sem vínculo com o UserInfo: invalid_scope, sem cair na outra API"
                (and (= 303 (:status refused))
                     (= [["error" "invalid_scope"] ["iss" issuer] ["state" (:state asked)]]
                        (sort-by first (redirect-pairs location)))))
         (check "sem vínculo com o UserInfo: nenhuma intenção" (= before (intents realm-id))))
       (check "nada sensível nos logs"
              (silent? world (sensitive world (assoc own :access access :id-token id-token))))))))

(deftest userinfo-refuses-other-tokens-and-realm-and-separates-503-from-401
  (in-scenario
   (fn [admin-ds runtime-ds _root directory]
     (let [{:keys [profile notes other-realm handler signing-keys] :as world}
           (world! admin-ds runtime-ds directory)
           api-grant (grant! world notes)
           own (grant! world profile)
           elsewhere (discovered (assoc world :realm other-realm))
           attempts (atom 0)
           unavailable (server/handler (unreachable attempts) origin true signing-keys)
           rejected [["access token da API irmã" (:access api-grant)]
                     ["ID token da troca do UserInfo" (:id-token own)]
                     ["ID token da troca da API" (:id-token api-grant)]
                     ["assinatura alterada" (tampered (:access own))]
                     ["texto que não é JWT" "nao-e-um-token"]]]
       (check "controle positivo antes das recusas"
              (= (subject-answer (get (:identity own) "sub")) (userinfo world handler :get (:access own))))
       (doseq [[label token] rejected
               method [:get :post]]
         (check (str label ": 401") (= invalid-answer (userinfo world handler method token))))
       (check "token do UserInfo noutro realm: 401" (= invalid-answer (userinfo elsewhere handler :get (:access own))))
       (check "a API irmã não reconhece o token do UserInfo"
              (= inactive-answer (introspect world (:access own))))
       (doseq [[label token] rejected]
         (check (str label ", banco indisponível: 401") (= invalid-answer (userinfo world unavailable :get token))))
       (check "outro realm, banco indisponível: 401"
              (= invalid-answer (userinfo elsewhere unavailable :get (:access own))))
       (check "JWT rejeitado não chega a pedir conexão" (zero? @attempts))
       (doseq [method [:get :post]]
         (check "candidato válido com o banco indisponível: 503"
                (= unavailable-answer (userinfo world unavailable method (:access own)))))
       (check "cada candidato pediu conexão" (= 2 @attempts))
       (check "nada sensível nos logs" (silent? world (sensitive world api-grant own)))))))

(deftest userinfo-without-openid-never-becomes-an-intent
  (in-scenario
   (fn [admin-ds runtime-ds _root directory]
     (let [{:keys [profile realm-id issuer] :as world} (world! admin-ds runtime-ds directory)
           own (-> (fresh) (assoc :scopes ["userinfo:read"]) (dissoc :nonce))
           before (intents realm-id)
           refused (start! world (authorization-query profile own))
           location (str (get-in refused [:headers "location"]))]
       (check "sem openid: redirect ao cliente só com invalid_scope, state e iss, sem código nem repetição"
              (and (= 303 (:status refused))
                   (= [["error" "invalid_scope"] ["iss" issuer] ["state" (:state own)]]
                      (sort-by first (redirect-pairs location)))))
       (check "sem openid: nenhuma intenção" (= before (intents realm-id)))

       (let [{:keys [nonce]} (fresh)
             direct (fn [openid? sent-nonce scopes]
                      (open-intent runtime-ds realm-id profile openid? sent-nonce scopes))
             ;; A V017 relança a violação sem o campo CONSTRAINT: o nome da guarda fica só na mensagem.
             guarded-refusal ["23514" nil "open_oauth_intent: escrita recusada por oauth_intents_userinfo_guard" nil]]
         (check "direto, pedido íntegro: ok" (= "ok" (direct true nonce ["userinfo:read"])))
         (check "direto, sem openid e sem nonce: recusa da guarda"
                (= guarded-refusal (direct false nil ["userinfo:read"])))
         (check "direto, openid sem nonce: recusa da guarda"
                (= guarded-refusal (direct true nil ["userinfo:read"])))
         (check "direto, escopo duplicado: recusa da guarda"
                (= guarded-refusal (direct true nonce ["userinfo:read" "userinfo:read"])))
         (check "direto: só o pedido íntegro virou intenção" (= (inc before) (intents realm-id))))))))

(deftest the-read-answers-only-for-the-exact-issuance-in-a-read-only-snapshot
  (in-scenario
   (fn [admin-ds runtime-ds _root directory]
     (let [{:keys [profile notes realm-id user-id] :as world} (world! admin-ds runtime-ds directory)
           own (grant! world profile)
           issuance (issuance-of (:intent-id own))
           client (parse-uuid (:client profile))
           read-as (fn [mode subject client-id]
                     (read-userinfo runtime-ds mode realm-id issuance subject client-id))
           rows (read-as snapshot-mode user-id client)
           {:keys [issued_at decided_at]} (when (vector? rows) (first rows))]
       (check "o jti é a emissão persistida" (= (str issuance) (get (claims (:access own)) "jti")))
       (check "uma linha com os dois instantes"
              (and (= 1 (count rows))
                   (= #{:issued_at :decided_at} (set (keys (first rows))))
                   (instance? Timestamp issued_at)
                   (instance? Timestamp decided_at)
                   (not (.after ^Timestamp issued_at decided_at))))
       (check "issued_at é o iat do token"
              (= (get (claims (:access own)) "iat")
                 (some-> ^Timestamp issued_at .toInstant .getEpochSecond)))
       (check "só o sub muda: zero linhas" (= [] (read-as snapshot-mode (UUID/randomUUID) client)))
       (check "só o cliente muda: zero linhas"
              (= [] (read-as snapshot-mode user-id (parse-uuid (:client notes)))))
       (doseq [[label mode]
               [["READ COMMITTED de escrita" nil]
                ["READ COMMITTED somente leitura" "ISOLATION LEVEL READ COMMITTED, READ ONLY"]
                ["REPEATABLE READ de escrita" "ISOLATION LEVEL REPEATABLE READ, READ WRITE"]
                ["SERIALIZABLE somente leitura" "ISOLATION LEVEL SERIALIZABLE, READ ONLY"]]]
         (check (str label ": 25000") (= "25000" (read-as mode user-id client))))))))

(deftest revoking-the-userinfo-grant-keeps-the-sibling-api-grant
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [profile notes realm-id user-id session handler] :as world} (world! admin-ds runtime-ds directory)
           api-grant (grant! world notes)
           own (grant! world profile)
           sub (get (:identity own) "sub")
           asked (fn [] (mapv #(userinfo world handler % (:access own)) [:get :post]))
           read-own #(read-userinfo runtime-ds snapshot-mode realm-id (issuance-of (:intent-id own)) user-id
                                    (parse-uuid (:client profile)))]
       (check "antes: 200 com o sub" (and sub (= [(subject-answer sub) (subject-answer sub)] (asked))))
       (check "antes: API irmã ativa" (= active-answer (introspect world (:access api-grant))))
       (let [sessions #(snapshot root [session-query])
             before (sessions)]
         (check "concessão do UserInfo revogada pelo titular"
                (= :ok (:status (grants/revoke! runtime-ds realm-id session (:intent-id own) (UUID/randomUUID)))))
         (check "revogação confirmada por outra conexão" (revoked? (:intent-id own)))
         (check "a revogação não toca a sessão" (= before (sessions))))
       (check "depois: o mesmo JWT passa a 401" (= [invalid-answer invalid-answer] (asked)))
       (check "depois: leitura sem linhas" (= [] (read-own)))
       (check "depois: API irmã segue ativa" (= active-answer (introspect world (:access api-grant))))
       (check "nada sensível nos logs" (silent? world (sensitive world api-grant own)))))))

(deftest revoking-the-sibling-api-grant-keeps-userinfo
  (in-scenario
   (fn [admin-ds runtime-ds _root directory]
     (let [{:keys [profile notes realm-id session handler] :as world} (world! admin-ds runtime-ds directory)
           api-grant (grant! world notes)
           own (grant! world profile)
           sub (get (:identity own) "sub")
           answer (subject-answer sub)]
       (check "antes: as duas concessões valem"
              (and sub
                   (= answer (userinfo world handler :get (:access own)))
                   (= active-answer (introspect world (:access api-grant)))))
       (check "concessão da API revogada pelo titular"
              (= :ok (:status (grants/revoke! runtime-ds realm-id session (:intent-id api-grant) (UUID/randomUUID)))))
       (check "revogação confirmada por outra conexão"
              (and (revoked? (:intent-id api-grant)) (not (revoked? (:intent-id own)))))
       (check "API irmã inativa" (= inactive-answer (introspect world (:access api-grant))))
       (check "UserInfo segue 200 em GET e POST"
              (= [answer answer] (mapv #(userinfo world handler % (:access own)) [:get :post])))
       (check "nada sensível nos logs" (silent? world (sensitive world api-grant own)))))))
