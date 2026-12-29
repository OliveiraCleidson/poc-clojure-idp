(ns poc-idp.oauth-emission-test
  "Emissão pelas rotas, do authorize ao token, sobre o PostgreSQL da suíte: handler Ring real, assinador real e chaves
  sintéticas em memória. Código, verifier e tokens não vão ao relatório de uma falha."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.oauth-exchange-signing-test :as junction-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-routes-test :as routes-test]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.smtp-collector-test :as smtp-test])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest SecureRandom]
           [java.util Base64 UUID]))

(def ^:private fixture! @#'routes-test/fixture!)
(def ^:private open! @#'routes-test/open!)
(def ^:private internal-get @#'routes-test/internal-get)
(def ^:private post-form @#'routes-test/post-form)
(def ^:private proof-from @#'routes-test/proof-from)
(def ^:private decoded-query @#'routes-test/decoded-query)
(def ^:private origin @#'routes-test/origin)
(def ^:private redirect @#'routes-test/lena-redirect)
(def ^:private audience @#'routes-test/audience)
(def ^:private other-client-redirect @#'routes-test/tutor-redirect)
;; Par do apêndice B da RFC 7636, o mesmo code_challenge do pedido das rotas.
(def ^:private verifier @#'redemption-test/verifier)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private ephemeral-keys @#'junction-test/ephemeral-keys)
(def ^:private failing-second @#'junction-test/failing-second)
(def ^:private capturing @#'smtp-test/capturing)

(def ^:private app-origin "https://lena.example.test")
(def ^:private other-api "https://api.example.test/cursos")
(def ^:private other-environment "https://api.example.test/pedidos-prod")

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(defn- approved-code!
  "O código do redirect, depois de authorize, login e decisão pelas rotas. Devolve a query do redirect."
  [app {:keys [realm email password lena-client]}]
  (let [intent (open! app realm lena-client redirect nil)
        login (internal-get app realm intent {:cookie (:cookie intent)} "idp.example.test")
        entered (post-form app realm intent {"email" email "password" password "proof" (proof-from login)}
                           (:cookie intent) nil origin "idp.example.test")
        session (second (re-find #"(?:^|; )idp_session_[0-9a-f-]+=([^;]+)" (get-in entered [:headers "set-cookie"])))
        consent (internal-get app realm intent {:cookie (:cookie intent) :session session} "idp.example.test")
        approved (post-form app realm intent {"decision" "allow" "proof" (proof-from consent)}
                            (:cookie intent) session origin "idp.example.test")]
    (decoded-query (get-in approved [:headers "location"]))))

(defn- form [fields]
  (str/join "&" (for [[field value] fields]
                  (str (URLEncoder/encode ^String field StandardCharsets/UTF_8) "="
                       (URLEncoder/encode ^String value StandardCharsets/UTF_8)))))

(defn- token-post
  "POST no endpoint de token do realm, com a Origin dada, ou sem ela. Devolve a resposta e o que o processo escreveu."
  [app realm fields sent-origin]
  (let [request {:request-method :post
                 :uri (str "/realms/" realm "/token")
                 :headers (cond-> {"content-type" "application/x-www-form-urlencoded"}
                            sent-origin (assoc "origin" sent-origin))
                 :body (ByteArrayInputStream. (.getBytes ^String (form fields) StandardCharsets/UTF_8))}
        {:keys [result text]} (capturing #(app request))]
    {:response result :log text}))

(defn- outcome
  "[status error Access-Control-Allow-Origin] de uma recusa."
  [{:keys [response]}]
  [(:status response)
   (get (json/read-str (:body response)) "error")
   (get-in response [:headers "access-control-allow-origin"])])

(defn- public-get
  "O documento público de url, pedido ao handler, e os cabeçalhos da resposta."
  [app url]
  (let [writer (java.io.StringWriter.)
        {:keys [status headers body]} (binding [*out* writer]
                                        (app {:request-method :get :uri (subs url (count origin)) :headers {}}))]
    {:status status :headers headers :document (when (= 200 status) (json/read-str body))}))

(defn- published
  "Metadados e JWKS do realm, o segundo lido no jwks_uri anunciado."
  [app realm]
  (let [discovery (public-get app (str origin "/realms/" realm "/.well-known/openid-configuration"))
        jwks (public-get app (get (:document discovery) "jwks_uri"))]
    {:discovery discovery :jwks jwks}))

(defn- accepted
  "As claims, para um consumidor que exige tipo, emissor, audiência e assinatura por uma chave de jwks; senão nil."
  [jwks {:keys [typ iss aud]} token]
  (let [jws (JWSObject/parse token)
        header (.getHeader jws)
        jwk (some #(when (= (.getKeyID header) (get % "kid")) %) (get jwks "keys"))]
    (when (and jwk (.verify jws (RSASSAVerifier. (RSAKey/parse ^java.util.Map jwk))))
      (let [claims (json/read-str (str (.getPayload jws)))]
        (when (= [typ iss aud] [(str (.getType header)) (get claims "iss") (get claims "aud")])
          claims)))))

(deftest a-code-from-authorize-is-exchanged-over-the-routes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm realm-id user-id lena-client] :as fx} (fixture! admin-ds runtime-ds)
          neighbour (fixture! admin-ds runtime-ds)
          _ (resources/create! admin-ds realm "cursos" "hml" other-api)
          _ (resources/create! admin-ds realm "pedidos" "prod" other-environment)
          [signing-keys] (ephemeral-keys realm-id (:realm-id neighbour))
          app (server/handler runtime-ds origin true signing-keys)
          query (approved-code! app fx)
          code (get query "code")
          issuer (str origin "/realms/" realm)
          {:keys [discovery jwks]} (published app realm)
          metadata (:document discovery)
          neighbour-published (published app (:realm neighbour))
          fields {"grant_type" "authorization_code" "client_id" lena-client "redirect_uri" redirect
                  "code" code "code_verifier" verifier}
          post (fn
                 ([sent-origin] (token-post app realm fields sent-origin))
                 ([sent-origin extra] (token-post app realm (merge fields extra) sent-origin)))]
      (testing "o redirect e os metadados anunciam o mesmo emissor e as rotas que respondem"
        (holds (some? code))
        (holds (= issuer (get query "iss") (get metadata "issuer")))
        (holds (= (str issuer "/token") (get metadata "token_endpoint")))
        (holds (= (str issuer "/jwks") (get metadata "jwks_uri")))
        (holds (= [200 200] [(:status discovery) (:status jwks)]))
        (holds (= "*" (get-in jwks [:headers "access-control-allow-origin"])))
        (holds (not= (get (:document jwks) "keys") (get (:document (:jwks neighbour-published)) "keys"))))
      (testing "origem errada é recusada sem CORS e sem consumir"
        (doseq [wrong [(subs other-client-redirect 0 (str/index-of other-client-redirect "/return"))
                       "https://attacker.example.test" "null"]]
          (holds (= [400 "invalid_request" nil] (outcome (post wrong))))))
      (testing "outro realm, outra API e outro ambiente não trocam o código"
        ;; No outro realm o cliente não existe: a V020 não o distingue de um confidencial sem credencial.
        (holds (= [401 "invalid_client" nil] (outcome (token-post app (:realm neighbour) fields nil))))
        (holds (= [400 "invalid_request" nil] (outcome (token-post app (:realm neighbour) fields app-origin))))
        (holds (= [400 "invalid_target" app-origin] (outcome (post app-origin {"resource" other-api}))))
        (holds (= [400 "invalid_target" app-origin] (outcome (post app-origin {"resource" other-environment})))))
      (testing "uma falha de assinatura é um 503 sem detalhe e não consome"
        (let [signatures (atom 0)
              flaky (update-in signing-keys [realm-id :signer] failing-second signatures)
              failed (token-post (server/handler runtime-ds origin true flaky) realm fields app-origin)
              printed (str (:body (:response failed)) (:headers (:response failed)) (:log failed))]
          (holds (= 2 @signatures))
          (holds (= [503 "temporarily_unavailable" app-origin] (outcome failed)))
          (holds (str/includes? (:log failed) "token_failure"))
          (holds (not-any? #(str/includes? printed %) ["SENTINELA" "eyJ" code verifier]))))
      (holds (empty? (redemptions fx)))
      (testing "com a Origin do cliente, o mesmo código é trocado uma vez"
        (let [exchanged (post app-origin {"resource" audience})
              {:keys [status headers body]} (:response exchanged)
              tokens (json/read-str body)
              access (get tokens "access_token")
              id (get tokens "id_token")
              keys-of-realm (:document jwks)
              access-rule {:typ "at+jwt" :iss issuer :aud audience}
              id-rule {:typ "JWT" :iss issuer :aud lena-client}]
          (holds (= [200 app-origin "application/json" "no-store"]
                    [status (get headers "access-control-allow-origin") (get headers "content-type")
                     (get headers "cache-control")]))
          (holds (= ["Bearer" 300] (mapv tokens ["token_type" "expires_in"])))
          (holds (= #{"openid" "pedidos:ler" "pedidos:escrever"} (set (str/split (get tokens "scope") #" "))))
          (holds (not (str/includes? (:log exchanged) "eyJ")))
          (holds (= 1 (count (redemptions fx))))
          (testing "as chaves publicadas pelo realm conferem os dois tokens"
            (let [access-claims (accepted keys-of-realm access-rule access)
                  id-claims (accepted keys-of-realm id-rule id)]
              (holds (= [(str user-id) lena-client] (mapv access-claims ["sub" "client_id"])))
              (holds (= "pedidos:escrever pedidos:ler" (get access-claims "scope")))
              (holds (= [(str user-id) "nonce synthetic"] (mapv id-claims ["sub" "nonce"])))
              (holds (= 300 (- (get access-claims "exp") (get access-claims "iat"))))))
          (testing "o consumidor recusa outro realm, outra API, outro ambiente e outro tipo de JWT"
            (let [neighbour-keys (:document (:jwks neighbour-published))
                  neighbour-issuer (get (:document (:discovery neighbour-published)) "issuer")]
              (holds (nil? (accepted neighbour-keys access-rule access)))
              (holds (nil? (accepted keys-of-realm (assoc access-rule :iss neighbour-issuer) access)))
              (holds (nil? (accepted keys-of-realm (assoc access-rule :aud other-api) access)))
              (holds (nil? (accepted keys-of-realm (assoc access-rule :aud other-environment) access)))
              (holds (nil? (accepted keys-of-realm (assoc id-rule :typ "at+jwt") id)))
              (holds (nil? (accepted keys-of-realm (assoc access-rule :typ "JWT") access)))))))
      (testing "a repetição é recusada e confirma a revogação"
        (holds (= [400 "invalid_grant" app-origin] (outcome (post app-origin))))
        (holds (= 1 (count (redemptions fx))))
        (holds (some? (:revoked_at (first (redemptions fx)))))))))

;; --- ampliação de permissões (RES-10) ---------------------------------------

(def ^:private invoke @#'routes-test/invoke)
(def ^:private start-request @#'routes-test/start-request)
(def ^:private screen @#'routes-test/screen)
(def ^:private decided @#'routes-test/decided)
(def ^:private local? @#'routes-test/local?)

(defn- fresh
  "32 bytes aleatórios em base64url sem padding: serve de state, nonce e code_verifier."
  []
  (let [octets (byte-array 32)]
    (.nextBytes (SecureRandom.) octets)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets)))

(defn- s256 [^String code-verifier]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder))
                   (.digest (MessageDigest/getInstance "SHA-256")
                            (.getBytes code-verifier StandardCharsets/US_ASCII))))

(defn- ask!
  "Abre um pedido com state, nonce e verifier próprios e busca a tela de decisão com a sessão dada."
  [app {:keys [realm lena-client]} session scope]
  (let [state (fresh)
        nonce (fresh)
        code-verifier (fresh)
        intent (open! app realm lena-client redirect
                      {"scope" scope "state" state "nonce" nonce "code_challenge" (s256 code-verifier)
                       "include_granted_scopes" "false"})
        page (internal-get app realm intent {:cookie (:cookie intent) :session session} "idp.example.test")]
    {:intent intent :page page :state state :nonce nonce :code-verifier code-verifier}))

(defn- decide [app {:keys [realm]} session {:keys [intent page]} decision]
  (post-form app realm intent {"decision" decision "proof" (proof-from page)}
             (:cookie intent) session origin "idp.example.test"))

(defn- returned [response]
  (decoded-query (get-in response [:headers "location"])))

(defn- exchange! [app {:keys [realm lena-client]} {:keys [code-verifier]} approved]
  (token-post app realm {"grant_type" "authorization_code" "client_id" lena-client "redirect_uri" redirect
                         "code" (get (returned approved) "code") "code_verifier" code-verifier}
              app-origin))

(defn- issued
  "Status, scope da resposta e as claims dos dois tokens conferidas com jwks; :access ou :id nil se não conferirem."
  [jwks issuer client {:keys [response]}]
  (let [body (json/read-str (:body response))]
    {:status (:status response)
     :scope (get body "scope")
     :access (accepted jwks {:typ "at+jwt" :iss issuer :aud audience} (get body "access_token"))
     :id (accepted jwks {:typ "JWT" :iss issuer :aud client} (get body "id_token"))}))

(defn- grant-row
  "A concessão como o banco a guarda: intenção, consentimento e resgate em texto, para comparar sem imprimir."
  [{:keys [intent]}]
  (first (it/independent-query
          (str "SELECT o::text AS intent, c::text AS consent, r::text AS redemption, r.revoked_at "
               "FROM oauth_intents o JOIN oauth_consents c ON c.intent_id = o.id "
               "JOIN oauth_redemptions r ON r.intent_id = o.id WHERE o.id = ?")
          (:intent-id intent))))

(defn- undecided?
  "A intenção deste pedido existe, segue na etapa de consentimento, sem decisão e sem consentimento gravado. Sem a
  linha o resultado é falso."
  [{:keys [intent state]}]
  (= [{:state state :step "consent" :decision nil :consents 0}]
     (it/independent-query
      (str "SELECT o.state, o.step, o.decision, count(c.intent_id) AS consents "
           "FROM oauth_intents o LEFT JOIN oauth_consents c ON c.intent_id = o.id "
           "WHERE o.id = ? GROUP BY o.id, o.state, o.step, o.decision")
      (:intent-id intent))))

(deftest a-wider-request-is-a-new-decision-and-leaves-the-earlier-grant-alone
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (let [{:keys [realm realm-id user-id email tokens lena-app lena-client] :as fx} (fixture! admin-ds runtime-ds)
            [signing-keys] (ephemeral-keys realm-id)
            app (server/handler runtime-ds origin true signing-keys)
            ;; Uma só sessão do mesmo titular em todos os pedidos.
            session (first tokens)
            issuer (str origin "/realms/" realm)
            resource (str (:id (first (it/independent-query
                                       "SELECT id FROM api_resources WHERE realm_id = ? AND audience_uri = ?"
                                       (UUID/fromString realm) audience))))
            allow-client! #(resources/set-client-scopes! admin-ds realm lena-app lena-client resource %)
            read-only "openid pedidos:ler"
            read-write "openid pedidos:ler pedidos:escrever"
            presents (fn [request scopes]
                       (let [shown (screen (:page request))]
                         (holds (= scopes (:scopes shown)))
                         (holds (:openid? shown))
                         (holds (= [email lena-client "hml" audience]
                                   (mapv (:fields shown)
                                         ["Titular" "Identificador de cliente" "Ambiente" "Audiência"])))))]
        (testing "include_granted_scopes=true não abre pedido"
          (let [state (fresh)
                refused (invoke app (start-request realm lena-client redirect
                                                   {"state" state "include_granted_scopes" "true"}))]
            (holds (= ["invalid_request" state nil] (mapv (returned refused) ["error" "state" "code"])))
            (holds (nil? (get-in refused [:headers "set-cookie"])))))
        (let [narrow (ask! app fx session read-only)
              _ (presents narrow #{"pedidos:ler"})
              narrow-approved (decide app fx session narrow "allow")
              narrow-exchange (exchange! app fx narrow narrow-approved)
              first-grant (grant-row narrow)
              refused (ask! app fx session read-write)
              _ (presents refused #{"pedidos:ler" "pedidos:escrever"})
              denial (decide app fx session refused "deny")]
          (testing "recusar a ampliação não toca a concessão anterior"
            (holds (= ["access_denied" (:state refused) issuer nil]
                      (mapv (returned denial) ["error" "state" "iss" "code"])))
            (holds (= "denied" (:decision (decided (:intent refused)))))
            (holds (nil? (:code_hash (decided (:intent refused)))))
            (holds (every? some? ((juxt :intent :consent :redemption) first-grant)))
            (holds (nil? (:revoked_at first-grant)))
            (holds (= first-grant (grant-row narrow))))
          (let [reduced (ask! app fx session read-write)
                _ (presents reduced #{"pedidos:ler" "pedidos:escrever"})
                _ (allow-client! ["pedidos:ler"])
                blocked (decide app fx session reduced "allow")]
            (testing "limite do cliente reduzido entre a tela e a decisão: nada é concedido"
              (holds (local? blocked))
              (holds (undecided? reduced))
              (holds (= first-grant (grant-row narrow))))
            (let [;; Com o limite ainda reduzido, um pedido de leitura segue até o fim.
                  limited (ask! app fx session read-only)
                  _ (presents limited #{"pedidos:ler"})
                  limited-approved (decide app fx session limited "allow")
                  limited-exchange (exchange! app fx limited limited-approved)
                  _ (allow-client! ["pedidos:ler" "pedidos:escrever"])
                  wider (ask! app fx session read-write)
                  _ (presents wider #{"pedidos:ler" "pedidos:escrever"})
                  wider-approved (decide app fx session wider "allow")
                  wider-exchange (exchange! app fx wider wider-approved)
                  ;; Depois da concessão maior, um pedido menor continua menor: nada se acumula.
                  again (ask! app fx session read-only)
                  _ (presents again #{"pedidos:ler"})
                  again-approved (decide app fx session again "allow")
                  again-exchange (exchange! app fx again again-approved)
                  requests [narrow refused reduced limited wider again]
                  grants [[narrow narrow-approved narrow-exchange read-only "pedidos:ler"]
                          [limited limited-approved limited-exchange read-only "pedidos:ler"]
                          [wider wider-approved wider-exchange
                           "openid pedidos:escrever pedidos:ler" "pedidos:escrever pedidos:ler"]
                          [again again-approved again-exchange read-only "pedidos:ler"]]
                  ;; Chaves lidas depois de todas as decisões: o primeiro token é conferido já com as três.
                  jwks (:document (:jwks (published app realm)))]
              (testing "cada concessão assina só o que foi pedido nela, pelas chaves publicadas"
                (doseq [[request approved exchange response-scope signed-scope] grants
                        :let [signed (issued jwks issuer lena-client exchange)]]
                  (holds (= [(:state request) issuer] (mapv (returned approved) ["state" "iss"])))
                  (holds (= [200 response-scope] ((juxt :status :scope) signed)))
                  (holds (= [(str user-id) lena-client signed-scope]
                            (mapv (:access signed) ["sub" "client_id" "scope"])))
                  (holds (= [(str user-id) (:nonce request)] (mapv (:id signed) ["sub" "nonce"])))
                  (holds (not-any? #(str/includes? (:log exchange) %)
                                   ["eyJ" (:code-verifier request) (get (returned approved) "code")]))))
              (testing "pedidos, segredos e registros são distintos, do mesmo titular, sessão, cliente e instância"
                (holds (apply distinct? (map (comp :intent-id :intent) requests)))
                (holds (apply distinct? (mapcat (juxt :state :nonce :code-verifier) requests)))
                (holds (= first-grant (grant-row narrow)))
                (holds (= [{:intents 6 :pairs 1}]
                          (it/independent-query
                           (str "SELECT count(*) AS intents, count(DISTINCT (client_id, resource_id)) AS pairs "
                                "FROM oauth_intents WHERE realm_id = ?")
                           (UUID/fromString realm))))
                (holds (= [{:consents 4 :same true}]
                          (it/independent-query
                           (str "SELECT count(*) AS consents, bool_and(user_id = ? AND session_hash = ?) AS same "
                                "FROM oauth_consents WHERE realm_id = ?")
                           user-id (it/token-hash session) (UUID/fromString realm))))
                (holds (= [nil nil nil nil] (mapv :revoked_at (redemptions fx))))))))))
    ;; A mensagem de uma falha do banco pode citar a linha: só a classe vai ao relatório.
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))
