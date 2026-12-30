(ns poc-idp.mfa-login-integration-test
  "Login com segundo fator pelas rotas Ring, sobre a V029 e a V030 reais e o pool de verificação real. Uma tentativa
  OIDC superada entre o desafio e a publicação cobra as duas cotas e não consome o passo; o passo que o pedido consumiu
  não vale no login comum, nem em outra instância. Nesse cenário há duas instâncias, cada uma com pool do runtime e de
  verificação próprios, sobre o mesmo primário e na mesma JVM: não são processos nem hosts distintos. As interceptações
  só observam e ordenam: sempre devolvem o que o original devolveu. Senha, segredo, códigos, cookies, provas e digests
  só entram em asserção como booleano."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.login-verification :as login-verification]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.totp :as totp])
  (:import [java.io ByteArrayInputStream StringWriter]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security SecureRandom]
           [java.sql DriverManager SQLException]
           [java.time Clock Instant ZoneOffset]
           [java.util Base64 HexFormat UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private redirect "https://app.example.test/cb")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

(def ^:private ^:dynamic *actor*
  "Qual das duas tentativas do mesmo pedido está no fio corrente: :a, :b ou nil, fora delas."
  nil)

(defmacro ^:private holds
  "Afirma expr sem levar valor algum ao relatório: a mensagem é o texto do fonte."
  [expr]
  `(let [held# (try (boolean ~expr) (catch Exception _# false))]
     (is held# ~(pr-str expr))))

(defn- safely [run]
  (try (run)
       (catch Throwable failure
         (is false (str "falha inesperada: " (.getSimpleName (class failure)) " "
                        (when (instance? SQLException failure) (.getSQLState ^SQLException failure)) " "
                        (:code (ex-data failure)) " " (:signal (ex-data failure)))))))

;; Ambiente, contas e inscrição.

(defn- mfa-env
  "O ambiente que o produto leria, só com os logins da fixture e uma chave que vive neste teste."
  []
  (let [key-bytes (byte-array 32)]
    (.nextBytes (SecureRandom.) key-bytes)
    (assoc (into {} (for [prefix ["IDP_RUNTIME_DATABASE" "IDP_ASSERTION_DATABASE" "IDP_ADMIN_DATABASE"
                                  "IDP_OPERATOR_DATABASE" "IDP_MFA_DATABASE"]
                          suffix ["_URL" "_USER" "_PASSWORD"]
                          :let [variable (str prefix suffix)]
                          :when (not= variable "IDP_MFA_DATABASE_URL")]
                      [variable (System/getProperty variable)]))
           "IDP_MFA_ENCRYPTION_KEY" (.encodeToString (Base64/getEncoder) key-bytes))))

(defn- with-stack
  "Limites de log do operador em 0, com devolução conferida, e o pool de verificação real, fechado em qualquer saída."
  [run]
  (let [before (logging/stored)]
    (logging/with-limits
      0
      #(with-open [admin (db/datasource :admin)
                   runtime (db/datasource :runtime)]
         (let [verifier (pool/open! runtime nil (mfa-env))]
           (try (run admin runtime verifier)
                (finally (pool/close! verifier))))))
    (is (= before (logging/stored)))))

(defn- with-replicas
  "Como with-stack, com duas instâncias sobre o mesmo primário: cada uma com o seu pool do runtime e o seu pool de
  verificação, abertos com a mesma configuração e a mesma chave, gerada uma vez para a dupla. Cada pool fecha por conta
  própria, também em erro. Chama run com o pool :admin e as duas instâncias, {:runtime :verifier}."
  [run]
  (let [before (logging/stored)]
    (logging/with-limits
      0
      #(let [env (mfa-env)]
         (with-open [admin (db/datasource :admin)
                     runtime-1 (db/datasource :runtime)
                     runtime-2 (db/datasource :runtime)]
           (let [verifier-1 (pool/open! runtime-1 nil env)]
             (try
               (let [verifier-2 (pool/open! runtime-2 nil env)]
                 (try (run admin {:runtime runtime-1 :verifier verifier-1} {:runtime runtime-2 :verifier verifier-2})
                      (finally (pool/close! verifier-2))))
               (finally (pool/close! verifier-1)))))))
    (is (= before (logging/stored)))))

(defn- account!
  "Conta sem nenhuma conferência de senha: a cota de login começa sem linha."
  [admin label]
  (let [suffix (str (UUID/randomUUID))
        password (str "Synthetic-mfa-login-" suffix "!")
        email (str "ana-" suffix "@example.test")
        realm-id (:id (realms/create! admin (str label " " suffix)))
        user-id (:id (auth/provision! admin realm-id email (.toCharArray password)))]
    {:realm-id realm-id :user-id user-id :email email :password password}))

(defn- password-charges [{:keys [realm-id email]}]
  (:attempts (first (it/independent-query "SELECT attempts FROM login_attempts WHERE realm_id = ? AND email = ?"
                                          realm-id email))
             0))

(defn- database-step []
  (:step (first (it/independent-query "SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint AS step"))))

(defn- unbase32 ^bytes [^String text]
  (let [bits (apply str (for [symbol text
                              :let [value (.indexOf "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" (int symbol))]
                              position [4 3 2 1 0]]
                          (if (bit-test value position) \1 \0)))]
    (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 2)) (partition 8 bits)))))

(defn- confirmed-factor!
  "begin! e confirm! do adaptador real com uma autorização já emitida, confirmando com o código do passo anterior ao do
  banco, para o atual ficar por consumir. Devolve a versão do fator, o passo atual, os códigos dos dois passos e o
  relógio fixado no atual."
  [runtime verifier {:keys [realm-id email ^String password] :as account} authorization]
  (let [pending (enrollment/begin! verifier runtime realm-id email (.toCharArray password) authorization)
        secret (unbase32 (:secret pending))
        ;; Depois do begin!: o passo devolvido tem folga de janela para o resto do roteiro.
        step (mfa/steady-step)
        clock-at #(Clock/fixed (Instant/ofEpochSecond (* 30 %)) ZoneOffset/UTC)
        previous (totp/totp-code secret (dec step))
        confirmed (enrollment/confirm! verifier (clock-at (dec step)) pending previous (UUID/randomUUID))]
    (holds (= :ok (:status confirmed)))
    {:credential (:credential_id (mfa/factor account))
     :step step
     :code (totp/totp-code secret step)
     :previous previous
     :clock (clock-at step)}))

(defn- enrolled!
  "Primeiro fator, com autorização nova. Só a senha do begin! foi cobrada até aqui."
  [admin runtime verifier {:keys [realm-id user-id] :as account}]
  (let [authorization (:authorization (enrollment/authorize! admin realm-id user-id :enrollment (UUID/randomUUID)))
        {:keys [step] :as result} (confirmed-factor! runtime verifier account authorization)
        factor (mfa/factor account)]
    (holds (= [1 0 (dec step)] [(password-charges account) (:attempts factor) (:last_step factor)]))
    result))

;; Navegador: só o handler real.

(defn- send!
  "A saída da aplicação fica fora do relatório."
  [app request]
  (binding [*out* (StringWriter.)]
    (app request)))

(defn- encoded [value]
  (URLEncoder/encode (str value) StandardCharsets/UTF_8))

(defn- url-encoded [fields]
  (str/join "&" (for [[field value] fields] (str (encoded field) "=" (encoded value)))))

(defn- get!
  ([app uri cookie] (get! app uri cookie nil))
  ([app uri cookie query]
   (send! app (cond-> {:request-method :get :uri uri :headers {"host" "idp.example.test"}}
                cookie (assoc-in [:headers "cookie"] cookie)
                query (assoc :query-string query)))))

(defn- post! [app uri cookie fields]
  (send! app {:request-method :post :uri uri
              :headers {"host" "idp.example.test" "origin" origin "cookie" cookie
                        "content-type" "application/x-www-form-urlencoded; charset=UTF-8"}
              :body (ByteArrayInputStream. (.getBytes ^String (url-encoded fields) StandardCharsets/UTF_8))}))

(defn- cookie-value
  "O valor do cookie name, quando a resposta grava exatamente ele."
  [response name]
  (second (re-matches (re-pattern (str name "=([^;]+);[^\n]*")) (str (get-in response [:headers "set-cookie"])))))

(defn- hidden [response field]
  (second (re-find (re-pattern (str "name=\"" field "\" value=\"([^\"]+)\"")) (str (:body response)))))

(defn- common-login!
  "GET e POST do login comum, com o CSRF que a tela entregou. Sem code, o formulário vai sem o campo."
  [app {:keys [realm-id email password]} code]
  (let [uri (str "/realms/" realm-id "/login")
        csrf-name (str "idp_csrf_" realm-id)
        screen (get! app uri nil)
        csrf (cookie-value screen csrf-name)]
    (holds (and (= 200 (:status screen)) (some? csrf) (= csrf (hidden screen "csrf"))))
    (post! app uri (str csrf-name "=" csrf)
           (cond-> {"email" email "password" password "csrf" csrf} code (assoc "totp" code)))))

(defn- generic-refusal? [{:keys [status headers body]}]
  (and (= 401 status)
       (nil? (get headers "set-cookie"))
       (str/includes? (str body) "E-mail ou senha inválidos.")))

(defn- session-cookie
  "O token da sessão, quando a resposta grava um só cookie, o de sessão do realm."
  [response {:keys [realm-id]}]
  (cookie-value response (str "idp_session_" realm-id)))

(defn- only-session?
  "A conta tem exatamente uma sessão, a do cookie entregue, e da versão vigente do fator."
  [account credential token]
  (= [{:mfa_credential_id credential :token (.formatHex (HexFormat/of) (it/token-hash token))}]
     (vec (mfa/sessions account))))

;; Pedido OIDC.

(defn- oidc-client!
  "Aplicação com acesso da conta, um cliente de redirect exato e uma API com o escopo permitido a ele."
  [admin {:keys [realm-id user-id]}]
  (let [realm (str realm-id)
        app (str (:id (applications/create! admin realm "Pedidos" (str user-id))))
        client (str (:id (clients/create! admin realm app redirect)))
        api (str (:id (resources/create! admin realm "pedidos" "hml" audience)))]
    (resources/add-scope! admin realm api "pedidos:ler")
    (resources/set-client-scopes! admin realm app client api ["pedidos:ler"])
    (access/grant! admin realm app (str user-id))
    client))

(defn- open-request!
  "GET /authorize; por padrão mantém a preferência login dos testes existentes."
  ([app account client] (open-request! app account client {"prompt" "login"}))
  ([app {:keys [realm-id]} client controls]
   (let [response (get! app (str "/realms/" realm-id "/authorize") nil
                        (url-encoded (merge {"response_type" "code" "client_id" client "redirect_uri" redirect
                                             "state" "estado-sintetico" "nonce" "nonce-sintetico" "resource" audience
                                             "scope" "openid pedidos:ler" "code_challenge" challenge
                                             "code_challenge_method" "S256"}
                                            controls)))
         path (str (get-in response [:headers "location"]))
         intent-id (second (re-matches (re-pattern (str "/realms/" realm-id "/authorize/([0-9a-f-]{36})")) path))
         cookie (cookie-value response "idp_oauth")]
     (holds (and (= 303 (:status response)) (some? intent-id) (some? cookie)))
     {:path path :intent-id (UUID/fromString intent-id) :cookie (str "idp_oauth=" cookie)})))

(defn- request-login!
  "GET da tela do pedido e POST do formulário dela, com a prova que ela entregou e TOTP opcional."
  [app {:keys [email password]} {:keys [path cookie]} code]
  (let [screen (get! app path cookie)
        proof (hidden screen "proof")
        fields (cond-> {"email" email "password" password "proof" proof} code (assoc "totp" code))]
    (holds (and (= 200 (:status screen)) (some? proof)))
    (post! app (str path "/login") cookie fields)))

(defn- controls [{:keys [intent-id]}]
  (first (it/independent-query
          (str "SELECT attempt_id, encode(session_hash, 'hex') AS session FROM oauth_intent_controls "
               "WHERE intent_id = ?")
          intent-id)))

(defn- login-on-the-other-instance!
  "Sem interceptação: a instância que não inscreveu o fator entrega a sessão forte a outra conta, com o passo livre."
  [admin {:keys [runtime verifier]} other-instance]
  (let [account (account! admin "Login MFA na outra instância")
        {:keys [credential step code clock]} (enrolled! admin runtime verifier account)
        app (server/handler (:runtime other-instance) origin true nil nil nil (:verifier other-instance) clock)
        response (common-login! app account code)
        token (session-cookie response account)
        factor (mfa/factor account)]
    (is (= 303 (:status response)))
    (holds (some? token))
    (holds (only-session? account credential token))
    (is (= [2 1] [(password-charges account) (:attempts factor)]))
    (holds (= step (:last_step factor)))))

(defn- superseded-journey! [admin {:keys [runtime verifier] :as instance-1} instance-2]
  (holds (distinct? runtime (:runtime instance-2) (:datasource verifier) (:datasource (:verifier instance-2))))
  (holds (java.util.Arrays/equals ^bytes (:encryption-key verifier) ^bytes (:encryption-key (:verifier instance-2))))
  (let [account (account! admin "Login MFA por pedido")
        client (oidc-client! admin account)
        _ (is (= 0 (password-charges account)))
        ;; Cobranças de senha: esta inscrição é a primeira das cinco da janela.
        {:keys [credential step code previous clock]} (enrolled! admin runtime verifier account)
        wrong (first (remove (hash-set code previous) ["00000000" "00000001" "00000002"]))
        app (server/handler runtime origin true nil nil nil verifier clock)
        app-2 (server/handler (:runtime instance-2) origin true nil nil nil (:verifier instance-2) clock)
        ;; A instância do pool que publica, pelo primeiro argumento: só o número sai da interceptação.
        instance (fn [datasource]
                   (condp identical? datasource
                     (:datasource verifier) 1
                     (:datasource (:verifier instance-2)) 2
                     :other))
        publish! login-verification/publish-session!
        reserve! intent/reserve-login-attempt!
        ;; Por publicação: [ator, instância, fator inscrito?, passo S?, vinculada?, retorno]. Nenhum valor do pedido.
        publications (atom [])
        b-reservation (promise)
        release-b (promise)
        b-login (atom nil)
        at-publication (atom nil)
        ;; No fio de A, antes de publicar: B reserva a tentativa do mesmo pedido e para antes da senha.
        intercalate!
        (fn [request bound]
          (reset! b-login (future (binding [*actor* :b] (request-login! app account request code))))
          (let [reservation (it/await-signal! b-reservation 15000 "reserva de B")]
            (reset! at-publication
                    {:a-attempt (:attempt bound)
                     :b-attempt (:attempt reservation)
                     :controls (controls request)
                     :password (password-charges account)
                     :factor (mfa/factor account)
                     :sessions (count (mfa/sessions account))})))]

    ;; Cobrança 2: código errado no login comum.
    (let [response (common-login! app account wrong)
          factor (mfa/factor account)]
      (holds (generic-refusal? response))
      (is (= 0 (count (mfa/sessions account))))
      (is (= [2 1] [(password-charges account) (:attempts factor)]))
      (holds (= (dec step) (:last_step factor))))

    (let [request (open-request! app account client)]
      (with-redefs [login-verification/publish-session!
                    (fn [& [datasource _ used-credential used-step _ bound :as arguments]]
                      (when (= :a *actor*)
                        (intercalate! request bound))
                      (let [published (apply publish! arguments)]
                        (swap! publications conj [*actor* (instance datasource) (= credential used-credential)
                                                  (= step used-step) (some? bound) published])
                        published))
                    intent/reserve-login-attempt!
                    (fn [& arguments]
                      (let [reservation (apply reserve! arguments)]
                        (when (= :b *actor*)
                          (deliver b-reservation reservation)
                          (it/await-signal! release-b 20000 "liberação de B"))
                        reservation))]
        (try
          ;; Cobrança 3: A, com o código certo, é superada entre o desafio e a publicação.
          (let [{:keys [status headers body]} (binding [*actor* :a]
                                                (request-login! app account request code))
                {:keys [a-attempt b-attempt password factor sessions] seen :controls} @at-publication]
            ;; Visto por conexão independente antes de A publicar.
            (holds (and (uuid? a-attempt) (uuid? b-attempt) (not= a-attempt b-attempt)))
            (holds (= b-attempt (:attempt_id seen)))
            (is (= [3 2 0] [password (:attempts factor) sessions]))
            (holds (= (dec step) (:last_step factor)))
            (is (= [[:a 1 true true true false]] @publications))
            (is (= 200 status))
            (holds (str/includes? (str body) "A solicitação não pôde ser validada. Atualize a página e tente novamente."))
            (holds (and (nil? (get headers "location")) (nil? (get headers "set-cookie"))))
            (is (= 0 (count (mfa/sessions account))))
            (holds (= {:attempt_id b-attempt :session nil} (controls request)))
            (holds (= (dec step) (:last_step (mfa/factor account))))
            (holds (and (some? @b-login) (not (realized? @b-login)))))

          ;; Cobrança 4: B segue com o mesmo código.
          (deliver release-b true)
          (let [response (it/await-signal! @b-login 20000 "resposta de B")
                token (session-cookie response account)
                factor (mfa/factor account)]
            (is (= 303 (:status response)))
            (holds (= (:path request) (get-in response [:headers "location"])))
            (holds (some? token))
            (holds (only-session? account credential token))
            (holds (= {:attempt_id nil :session (.formatHex (HexFormat/of) (it/token-hash token))}
                      (controls request)))
            (is (= [4 3] [(password-charges account) (:attempts factor)]))
            (holds (= step (:last_step factor)))
            (is (= [[:a 1 true true true false] [:b 1 true true true true]] @publications))
            (let [decision (get! app (:path request) (str (:cookie request) "; idp_session_" (:realm-id account) "="
                                                          token))]
              (holds (and (= 200 (:status decision)) (str/includes? (str (:body decision)) "name=\"decision\""))))

            ;; Cobrança 5, a última da janela: o passo que o pedido consumiu na instância 1 não vale no login da 2.
            (let [repeated (common-login! app-2 account code)
                  after (mfa/factor account)]
              (holds (generic-refusal? repeated))
              (is (= [[:a 1 true true true false] [:b 1 true true true true] [nil 2 true true false false]]
                     @publications)
                  "a recusa veio da publicação comum, na instância 2")
              (is (= [5 4] [(password-charges account) (:attempts after)]) "cobrada e dentro das duas cotas")
              (holds (<= step (database-step) (inc step)))
              (holds (only-session? account credential token))
              (holds (= {:attempt_id nil :session (.formatHex (HexFormat/of) (it/token-hash token))}
                        (controls request)))
              (holds (= step (:last_step after)))))
          (finally
            (deliver release-b true)
            (when-let [running @b-login]
              (try (deref running 20000 nil)
                   (catch Exception _ nil))))))))
  (login-on-the-other-instance! admin instance-1 instance-2))

(deftest a-superseded-request-login-charges-both-quotas-and-keeps-the-step
  (safely #(with-replicas superseded-journey!)))

(defn- factor-is-required! [admin runtime verifier]
  (let [account (account! admin "Login MFA comum")
        {:keys [credential step code clock]} (enrolled! admin runtime verifier account)
        app (server/handler runtime origin true nil nil nil verifier clock)
        missing (common-login! app account nil)]
    (holds (generic-refusal? missing))
    (is (= 0 (count (mfa/sessions account))))
    (is (= [2 0] [(password-charges account) (:attempts (mfa/factor account))]))
    (let [accepted (common-login! app account code)
          token (session-cookie accepted account)
          factor (mfa/factor account)]
      (is (= 303 (:status accepted)))
      (holds (= (str "/realms/" (:realm-id account) "/session") (get-in accepted [:headers "location"])))
      (holds (only-session? account credential token))
      (is (= [3 1] [(password-charges account) (:attempts factor)]))
      (holds (= step (:last_step factor))))))

(deftest an-enrolled-account-needs-the-code-at-the-common-login
  (safely #(with-stack factor-is-required!)))

;; A rota /realms/<uuid>/mfa pelo handler real: posse da prova e resposta de confirmação perdida.

(defn- store
  "A jar depois do Set-Cookie da resposta."
  [jar response]
  (reduce (fn [jar line]
            (let [[pair & attributes] (str/split line #"; ")
                  [cookie-name value] (str/split pair #"=" 2)]
              (if (some #{"Max-Age=0"} attributes) (dissoc jar cookie-name) (assoc jar cookie-name value))))
          jar
          (remove nil? (flatten [(get-in response [:headers "set-cookie"])]))))

(defn- cookie-header [jar]
  (str/join "; " (for [[cookie-name value] jar] (str cookie-name "=" value))))

(defn- open-mfa!
  "GET da rota num navegador sem cookies: a jar dele e o CSRF que a tela entregou."
  [app uri]
  (let [screen (get! app uri nil)
        csrf (hidden screen "csrf")]
    (holds (and (= 200 (:status screen)) (some? csrf)))
    {:jar (store {} screen) :csrf csrf}))

(defn- submit-mfa! [app uri {:keys [jar csrf]} fields]
  (post! app uri (cookie-header jar) (assoc fields "csrf" csrf)))

(defn- shown-secret [response]
  (second (re-find #"<dt>Segredo \(Base32\)</dt><dd><code>([A-Z2-7]+)</code>" (str (:body response)))))

(defn- shown-codes [response]
  (mapv second (re-seq #"<li><code>([^<]+)</code></li>" (str (:body response)))))

(defn- digests [codes]
  (set (map #(.formatHex (HexFormat/of) ^bytes (totp/recovery-code-digest %)) codes)))

(defn- account-rows [sql {:keys [realm-id user-id]}]
  (it/independent-query (str sql " WHERE realm_id = ? AND user_id = ?") realm-id user-id))

(defn- mfa-state
  "O que uma confirmação mudaria, lido por conexão independente."
  [account]
  {:factor (mfa/factor account)
   :codes (set (map :code (account-rows "SELECT encode(digest, 'hex') AS code FROM mfa_recovery_codes" account)))
   :events (mapv (juxt :action :correlation)
                 (it/independent-query (str "SELECT action, correlation FROM user_admin_events "
                                            "WHERE realm_id = ? AND user_id = ? AND action LIKE 'mfa%' "
                                            "ORDER BY occurred_at, id")
                                       (:realm-id account) (:user-id account)))
   :pending (mapv :attempts (account-rows "SELECT attempts FROM mfa_enrollments" account))
   :sessions (count (mfa/sessions account))})

(defn- event-actions [state]
  (mapv first (:events state)))

(defn- web-enrollment! [admin runtime verifier]
  (let [{:keys [realm-id user-id email password] :as account} (account! admin "Inscrição pela rota")
        authorization (:authorization (enrollment/authorize! admin realm-id user-id :enrollment (UUID/randomUUID)))
        ;; A janela ainda aceita este passo se virar durante o roteiro: o banco admite o anterior.
        step (mfa/steady-step)
        app (server/handler runtime origin true nil nil nil verifier
                            (Clock/fixed (Instant/ofEpochSecond (* 30 step)) ZoneOffset/UTC))
        uri (str "/realms/" realm-id "/mfa")
        owner (open-mfa! app uri)
        begun (submit-mfa! app uri owner {"action" "begin" "email" email "password" password
                                          "authorization" authorization})
        owner (update owner :jar store begun)
        secret (shown-secret begun)]
    (holds (and (= 200 (:status begun)) (some? secret)))
    (let [code (totp/totp-code (unbase32 secret) step)
          confirm {"action" "confirm" "code" code}
          pending (mfa-state account)
          other (open-mfa! app uri)
          copied (submit-mfa! app uri other confirm)]
      (testing "outro navegador, formulário copiado e CSRF próprio, sem a prova"
        (holds (not= (:csrf owner) (:csrf other)))
        (is (= 403 (:status copied)))
        (holds (let [body (str (:body copied))]
                 (and (str/includes? body "Não foi possível concluir.")
                      (not (str/includes? body "A solicitação não pôde ser validada.")))))
        (holds (nil? (:factor pending)))
        (holds (= pending (mfa-state account))))
      (testing "o original confirma uma vez"
        ;; A resposta é descartada: a jar do original continua com a prova antiga.
        (let [lost (submit-mfa! app uri owner confirm)
              codes (shown-codes lost)
              after (mfa-state account)
              correlation (UUID/fromString (get-in lost [:headers "x-correlation-id"]))]
          (is (= 200 (:status lost)))
          (is (= 8 (count codes)))
          (holds (some? (:factor after)))
          (holds (= (digests codes) (:codes after)))
          (is (= ["mfa_authorize" "mfa_enroll"] (event-actions after)))
          (holds (= ["mfa_enroll" correlation] (peek (:events after))))
          (is (= [[] 0] [(:pending after) (:sessions after)]))
          (testing "repetir o POST original com a prova antiga"
            (let [replayed (submit-mfa! app uri owner confirm)]
              (is (= 403 (:status replayed)))
              (holds (not-any? #(str/includes? (str (:body replayed)) %) codes))
              (holds (nil? (get-in replayed [:headers "set-cookie"])))
              (holds (= after (mfa-state account)))))
          (testing "recuperação e substituição: só a passagem dos cookies, que o adaptador não cobre"
            (let [owner (open-mfa! app uri)
                  recovered (submit-mfa! app uri owner {"action" "recover" "email" email "password" password
                                                        "code" (first codes)})
                  owner (update owner :jar store recovered)
                  charged (password-charges account)
                  replace-fields {"action" "replace" "email" email "password" password}
                  stranger (submit-mfa! app uri (open-mfa! app uri) replace-fields)]
              (is (= [303 403] [(:status recovered) (:status stranger)]))
              (is (= charged (password-charges account)) "sem o cookie, a senha nem é conferida")
              (let [replacing (submit-mfa! app uri owner replace-fields)
                    owner (update owner :jar store replacing)
                    confirmed (submit-mfa! app uri owner
                                           {"action" "confirm"
                                            "code" (totp/totp-code (unbase32 (shown-secret replacing)) step)})
                    replaced (mfa-state account)]
                (is (= [200 200] [(:status replacing) (:status confirmed)]))
                (holds (not= (:credential_id (:factor after)) (:credential_id (:factor replaced))))
                (is (= ["mfa_authorize" "mfa_enroll" "mfa_recover" "mfa_replace"] (event-actions replaced)))))))))))

(deftest the-enrollment-route-binds-the-proof-and-delivers-the-codes-once
  (safely #(with-stack web-enrollment!)))

;; V032: política de segundo fator no login do realm.

(defn- member!
  "Outra conta num realm já criado, sem conferência de senha."
  [admin realm-id label]
  (let [suffix (str (UUID/randomUUID))
        password (str "Synthetic-mfa-policy-" suffix "!")
        email (str label "-" suffix "@example.test")]
    {:realm-id realm-id :user-id (:id (auth/provision! admin realm-id email (.toCharArray password)))
     :email email :password password}))

(defn- set-policy! [connectable scope target required]
  (jdbc/execute! connectable
                 [(str "SELECT policy_status, policy_changed, sessions_removed "
                       "FROM idp_installation.set_mfa_login_policy(?, ?, ?, ?)")
                  scope target required (UUID/randomUUID)]
                 {:builder-fn rs/as-unqualified-lower-maps}))

(defn- answer
  "A única linha que o contrato devolve."
  [status changed removed]
  [{:policy_status status :policy_changed changed :sessions_removed removed}])

(defn- proven
  "A conta com as gerações que a conferência de senha observou, antes de qualquer emissão."
  [runtime {:keys [realm-id email ^String password]}]
  (auth/authenticate! runtime realm-id email (.toCharArray password)))

(defn- issue!
  "O token da sessão só de senha, ou o código da recusa. Só entra em asserção como booleano."
  [runtime {:keys [realm-id user-id]} observed]
  (try (auth/issue-session! runtime realm-id user-id (:session_epoch observed) (:auth_epoch observed))
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn- live? [runtime {:keys [realm-id]} token]
  (some? (auth/session-user runtime realm-id token)))

(defn- generations [{:keys [realm-id user-id]}]
  (first (it/independent-query
          (str "SELECT r.session_epoch, u.auth_epoch FROM realm_users u JOIN realms r ON r.id = u.realm_id "
               "WHERE u.realm_id = ? AND u.id = ?")
          realm-id user-id)))

(defn- runtime-blocked-by?
  "Testemunha independente: um backend do runtime esperando o do operador. O prazo é menor que o lock_timeout de 2 s
  do runtime, para a espera não virar erro antes do commit."
  [holder-pid]
  (let [deadline (+ (System/nanoTime) 1500000000)
        waiting (str "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() "
                     "AND usename::text = ? AND ? = ANY(pg_blocking_pids(pid))")]
    (loop []
      (cond
        (pos? (:n (first (it/independent-query waiting (System/getProperty "IDP_RUNTIME_DATABASE_USER") holder-pid))))
        true
        (>= (System/nanoTime) deadline) false
        :else (do (Thread/sleep 10) (recur))))))

(defn- harden-while-issuing!
  "O operador endurece e segura a transação; a emissão por senha, já conferida, espera e é decidida depois do commit.
  Devolve o resultado dela."
  [runtime realm-id account observed]
  (let [issuing (atom nil)]
    (try
      (with-open [holder (delegation/connect "ADMIN")]
        (jdbc/with-transaction [tx holder {:isolation :read-committed}]
          (let [lock-wait #(:ms (jdbc/execute-one!
                                 tx
                                 ["SELECT setting::bigint AS ms FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'"]
                                 {:builder-fn rs/as-unqualified-lower-maps}))
                wait-before (lock-wait)
                applied (set-policy! tx "realm" realm-id true)
                wait-after (lock-wait)
                holder-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                    {:builder-fn rs/as-unqualified-lower-maps}))]
            (is (< 5000 wait-before) "a espera da conexão passa do teto da função")
            (is (= wait-before wait-after) "a função devolve a espera anterior")
            (reset! issuing (future (issue! runtime account observed)))
            (is (true? (runtime-blocked-by? holder-pid)) "a emissão espera a transação do operador")
            (holds (not (realized? @issuing)))
            (is (= 1 (count (mfa/sessions account))) "fora da transação nada mudou")
            (is (= (answer "applied" true 2) applied) "as duas sessões só de senha do realm"))))
      (it/await-signal! @issuing 10000 "emissão do runtime")
      (finally
        (when-let [running @issuing] (future-cancel running))))))

(defn- realm-policy! [admin runtime verifier]
  (let [strong (account! admin "Política de login")
        {:keys [realm-id]} strong
        plain (member! admin realm-id "sem-fator")
        pending (member! admin realm-id "pendente")
        neighbor (account! admin "Vizinho da política")
        inactive (account! admin "Realm inativo")
        _ (enrolled! admin runtime verifier inactive)
        _ (it/independent-query "UPDATE realms SET active = FALSE WHERE id = ?" (:realm-id inactive))
        {:keys [credential code clock]} (enrolled! admin runtime verifier strong)
        app (server/handler runtime origin true nil nil nil verifier clock)
        strong-token (session-cookie (common-login! app strong code) strong)
        plain-token (issue! runtime plain (proven runtime plain))
        pending-token (issue! runtime pending (proven runtime pending))
        neighbor-token (issue! runtime neighbor (proven runtime neighbor))
        authorization (:authorization (enrollment/authorize! admin realm-id (:user-id pending) :enrollment
                                                             (UUID/randomUUID)))
        accounts [strong plain pending neighbor]
        before (mapv generations accounts)]
    (holds (every? string? [strong-token plain-token pending-token neighbor-token authorization]))

    (testing "autoridade, argumento, isolamento e alvo"
      (is (= "42501" (delegation/sql-state #(set-policy! runtime "realm" realm-id true))))
      (with-open [outsider (DriverManager/getConnection
                            (System/getProperty "IDP_ADMIN_DATABASE_URL")
                            (get it/grants-without-membership "IDP_ADMIN_DATABASE_USER")
                            (get it/grants-without-membership "IDP_ADMIN_DATABASE_PASSWORD"))]
        (is (= "42501" (delegation/sql-state #(set-policy! outsider "realm" realm-id true)))))
      (is (= "22023" (delegation/sql-state #(set-policy! admin "global" realm-id true))))
      (is (= "22023" (delegation/sql-state #(set-policy! admin "realm" realm-id nil))))
      (is (= "25000" (delegation/sql-state
                      #(jdbc/with-transaction [tx admin {:isolation :repeatable-read}]
                         (set-policy! tx "realm" realm-id true)))))
      (is (= (answer "rejected" false 0) (set-policy! admin "realm" (:realm-id neighbor) true)) "sem conta apta")
      (holds (empty? (mfa/sessions inactive)))
      (is (= (answer "rejected" false 0) (set-policy! admin "realm" (:realm-id inactive) true))
          "realm inativo, mesmo com conta apta")
      (is (= (answer "rejected" false 0) (set-policy! admin "realm" (UUID/randomUUID) true)) "alvo inexistente")
      (holds (= [1 1 1] (mapv #(count (mfa/sessions %)) [plain pending neighbor]))))

    (testing "o endurecimento retém a emissão e, depois do commit, ela é recusada"
      (let [observed (proven runtime plain)]
        (holds (some? observed))
        (holds (= :account-unavailable (harden-while-issuing! runtime realm-id plain observed)))))

    (testing "só as sessões fracas do realm saem, e as gerações ficam"
      (holds (every? empty? [(mfa/sessions plain) (mfa/sessions pending)]))
      (holds (only-session? strong credential strong-token))
      (holds (and (live? runtime strong strong-token) (live? runtime neighbor neighbor-token)))
      (holds (= before (mapv generations accounts))))

    (testing "sem verificador no handler a regra continua no banco"
      (holds (generic-refusal? (common-login! (server/handler runtime origin true) plain nil)))
      (is (= 0 (count (mfa/sessions plain)))))

    (testing "a autorização pendente ainda confirma o fator e entra forte"
      (let [{:keys [credential code clock]} (confirmed-factor! runtime verifier pending authorization)
            app (server/handler runtime origin true nil nil nil verifier clock)
            token (session-cookie (common-login! app pending code) pending)]
        (holds (some? token))
        (holds (only-session? pending credential token))))

    (testing "repetir e reaplicar as migrações não muda nada"
      (is (= (answer "applied" false 0) (set-policy! admin "realm" realm-id true)))
      (with-open [migration (db/datasource :migration)]
        (is (true? (:applied (migrations/migrate! migration))))))

    (let [observed (proven runtime plain)]
      (testing "a exigência vale logo após o migrate, antes de outra escrita de política"
        (holds (= (generations plain) (select-keys observed [:session_epoch :auth_epoch])))
        (holds (= :account-unavailable (issue! runtime plain observed)))
        (is (= 0 (count (mfa/sessions plain)))))

      (testing "manter não exige conta apta"
        (doseq [{:keys [user-id]} [strong pending]]
          (auth/operator-write! admin realm-id user-id "suspend"))
        (is (= (answer "applied" false 0) (set-policy! admin "realm" realm-id true))))

      (testing "relaxar não devolve sessão antiga, e endurecer de novo volta a exigir conta apta"
        (is (= (answer "applied" true 0) (set-policy! admin "realm" realm-id false)))
        (is (= (answer "applied" false 0) (set-policy! admin "realm" realm-id false)))
        (holds (not (or (live? runtime plain plain-token) (live? runtime pending pending-token))))
        (is (= (answer "rejected" false 0) (set-policy! admin "realm" realm-id true)))
        (holds (string? (issue! runtime plain observed)))))))

(deftest a-realm-login-policy-removes-weak-sessions-and-holds-concurrent-issuance
  (safely #(with-stack realm-policy!)))

;; V035: política de segundo fator do cliente entre a reserva OIDC e a publicação.

(deftest client-mfa-policy-race-rejects-password-session-and-keeps-enrollment-authority
  (safely
   #(with-stack
      (fn [admin runtime verifier]
        (let [strong (account! admin "Titular apto para MFA de cliente")
              {:keys [realm-id]} strong
              plain (member! admin realm-id "sem-fator")
              {:keys [clock]} (enrolled! admin runtime verifier strong)
              client-id (oidc-client! admin plain)
              client-uuid (UUID/fromString client-id)
              app (server/handler runtime origin true nil nil nil verifier clock)
              authorization (:authorization (enrollment/authorize! admin realm-id (:user-id plain)
                                                                   :enrollment (UUID/randomUUID)))
              prior (set-policy! admin "client" client-uuid false)
              policy-result (atom nil)
              authenticated? (atom false)
              reserved-before-policy (atom nil)
              charged-before-policy (atom nil)
              bindings (atom [])
              authenticate! auth/authenticate-result!
              bind! intent/bind-login-session!
              request (open-request! app plain client-id {})
              attempts-row (fn []
                             (first (it/independent-query
                                     (str "SELECT attempts, window_started_at FROM login_attempts "
                                          "WHERE realm_id = ? AND email = ?")
                                     realm-id (:email plain))))
              reply (with-redefs [auth/authenticate-result!
                                  (fn [& args]
                                    (let [result (apply authenticate! args)]
                                      (when (= :authenticated (:outcome result))
                                        (reset! authenticated? true)
                                        (reset! reserved-before-policy (controls request))
                                        (reset! charged-before-policy (attempts-row))
                                        (with-open [operator (delegation/connect "ADMIN")]
                                          (reset! policy-result
                                                  (set-policy! operator "client" client-uuid true))))
                                      result))
                                  intent/bind-login-session!
                                  (fn [& args]
                                    (let [bound (apply bind! args)]
                                      (swap! bindings conj bound)
                                      bound))]
                      (request-login! app plain request nil))
              after-first (attempts-row)
              first-control (controls request)
              local-message "A solicitação não pôde ser validada. Atualize a página e tente novamente."]
          (is (= (answer "applied" false 0) prior))
          (holds @authenticated?)
          (holds (and (uuid? (:attempt_id @reserved-before-policy))
                      (= (:attempt_id @reserved-before-policy) (:attempt_id first-control))))
          (holds (= 1 (:attempts @charged-before-policy)))
          (holds (some? (:window_started_at @charged-before-policy)))
          (is (= (answer "applied" true 0) @policy-result))
          (is (= [false] @bindings) "o bind original recusou uma vez")
          (is (= 200 (:status reply)))
          (holds (str/includes? (str (:body reply)) local-message))
          (holds (and (nil? (get-in reply [:headers "location"]))
                      (nil? (get-in reply [:headers "set-cookie"]))))
          (is (= 0 (count (mfa/sessions plain))))
          (holds (= @charged-before-policy after-first))

          (testing "política ativa consome prova fresca com UUID novo, sem nova cobrança"
            (let [screen (get! app (:path request) (:cookie request))
                  second-proof (hidden screen "proof")
                  second-reply (post! app (str (:path request) "/login") (:cookie request)
                                      {"email" (:email plain) "password" (:password plain) "proof" second-proof})
                  second-control (controls request)
                  after-second (attempts-row)
                  replay (post! app (str (:path request) "/login") (:cookie request)
                                {"email" (:email plain) "password" (:password plain) "proof" second-proof})]
              (holds (some? second-proof))
              (holds (and (uuid? (:attempt_id second-control))
                          (not= (:attempt_id first-control) (:attempt_id second-control))
                          (nil? (:session second-control))))
              (is (= 200 (:status second-reply)))
              (holds (str/includes? (str (:body second-reply)) local-message))
              (holds (and (nil? (get-in second-reply [:headers "location"]))
                          (nil? (get-in second-reply [:headers "set-cookie"]))))
              (is (= 0 (count (mfa/sessions plain))))
              (holds (= after-first after-second))
              (is (= 200 (:status replay)))
              (holds (str/includes? (str (:body replay)) local-message))
              (holds (and (nil? (get-in replay [:headers "location"]))
                          (nil? (get-in replay [:headers "set-cookie"]))))
              (holds (= second-control (controls request)))
              (holds (= after-second (attempts-row)))
              (is (= 0 (count (mfa/sessions plain)))))

            (testing "a autorização anterior ainda permite a primeira inscrição"
              (let [result (confirmed-factor! runtime verifier plain authorization)]
                (holds (and (uuid? (:credential result)) (integer? (:step result))))
                (holds (some? (:factor (mfa-state plain))))
                (holds (= 0 (count (mfa/sessions plain))))))))))))
