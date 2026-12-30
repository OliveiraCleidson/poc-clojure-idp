(ns poc-idp.oauth-intent-test
  "RES-05 a RES-07 e OAuth-04 a OAuth-06: intenção, prova por etapa e decisão pelas funções da V017. Usa o mesmo
  contêiner da integração e só dados sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth.client :as oauth-client]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.oauth.request :as request]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources])
  (:import [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security SecureRandom]
           [java.sql Connection SQLException]
           [java.util Base64 UUID]))

(def ^:private redirect "https://lena.example.test/cb")
(def ^:private origin "https://idp.example.test")
(def ^:private audience "https://api.example.test/lena")
;; Challenge do apêndice B da RFC 7636.
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

;; Resposta, erro, prova, digest e registro não podem aparecer no relatório de uma falha: a comparação é avaliada
;; antes do is, que só vê o booleano. O que fica em is direto é estado, contagem ou projeção booleana.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- secret []
  (let [bytes (byte-array 32)]
    (.nextBytes (SecureRandom.) bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))

(defn- hex [value]
  (format "%064x" (BigInteger. 1 ^bytes (it/token-hash value))))

(defn- permit! [admin-ds {:keys [realm-id app client api]} & scopes]
  (resources/set-client-scopes! admin-ds (str realm-id) (str app) (str client) (str api) scopes))

(defn- fixture!
  "Realm sintético com a aplicação Lena, um cliente, uma API com dois escopos e uma conta com acesso e duas sessões."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id email tokens]} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        app (:id (applications/create! admin-ds realm "Lena" (str user-id)))
        client (:id (clients/create! admin-ds realm (str app) redirect))
        api (:id (resources/create! admin-ds realm "lena" "prod" audience))
        fx {:realm-id realm-id :user-id user-id :email email :sessions tokens :app app :client client :api api}]
    (doseq [scope ["cursos:ler" "cursos:escrever"]]
      (resources/add-scope! admin-ds realm (str api) scope))
    (permit! admin-ds fx "cursos:ler" "cursos:escrever")
    (access/grant! admin-ds realm (str app) (str user-id))
    fx))

(defn- query-string [params]
  (str/join "&" (for [[name value] params]
                  (str name "=" (URLEncoder/encode ^String value StandardCharsets/UTF_8)))))

(defn- accepted
  "O que uma rota passará a open!: o pedido aceito pela borda e a leitura do cliente que o sustentou."
  [runtime-ds {:keys [realm-id client]} overrides]
  (let [params (merge {"response_type" "code" "client_id" (str client) "redirect_uri" redirect
                       "state" "estado-sintetico" "resource" audience "scope" "cursos:ler"
                       "code_challenge" challenge "code_challenge_method" "S256"}
                      overrides)
        registered (jdbc/with-transaction [tx runtime-ds]
                     (oauth-client/read-client tx realm-id client audience))
        result (request/evaluate (request/read-request (query-string params)) origin realm-id (:client registered))]
    (is (= :request (:outcome result)))
    [(:request result) registered]))

(defn- open!
  "Pedido novo: o que o navegador guarda dele."
  [runtime-ds {:keys [realm-id] :as fx}]
  (let [[request registered] (accepted runtime-ds fx {})
        cookie (secret)
        opened (intent/open! runtime-ds realm-id cookie request registered)]
    (is (= :ok (:status opened)))
    {:intent-id (:intent-id opened) :cookie cookie}))

(defn- fresh [browser]
  (assoc browser :proof (secret)))

(defn- consent!
  "Prova nova na etapa de consentimento com a sessão dada."
  [runtime-ds {:keys [realm-id]} browser session]
  (let [browser (assoc (fresh browser) :session session)]
    (is (= :ok (:status (intent/prepare-consent! runtime-ds realm-id browser))))
    browser))

(defn- approve!
  "Aprovação confirmada, na transação do chamador."
  ([ds fx browser] (approve! ds fx browser (secret)))
  ([ds {:keys [realm-id]} browser code]
   (jdbc/with-transaction [tx ds {:isolation :read-committed}]
     (intent/approve! tx realm-id browser code))))

(defn- deny! [ds {:keys [realm-id]} browser]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (intent/deny! tx realm-id browser)))

(defn- stored
  "O que uma operação recusada não pode mudar."
  [{:keys [realm-id]}]
  (it/independent-query
   "SELECT i.id, i.step, encode(i.proof_hash, 'hex') AS proof, encode(i.session_hash, 'hex') AS session, i.user_id, i.decision, c.intent_id AS consent FROM oauth_intents i LEFT JOIN oauth_consents c ON c.intent_id = i.id WHERE i.realm_id = ? ORDER BY i.id"
   realm-id))

(defn- row-of
  "A linha de stored da intenção deste navegador."
  [fx {:keys [intent-id]}]
  (first (filter #(= intent-id (:id %)) (stored fx))))

(defn- consents [{:keys [realm-id]}]
  (:total (first (it/independent-query "SELECT count(*) AS total FROM oauth_consents WHERE realm_id = ?" realm-id))))

(defn- sql-failure [f]
  (try (f) nil
       (catch SQLException exception [(.getSQLState exception) (ex-message exception)])))

(deftest approves-once-and-keeps-only-digests
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email sessions client] :as fx} (fixture! admin-ds runtime-ds "Intenção")
          session (first sessions)
          state "  estado com pontas  "
          [request registered] (accepted runtime-ds fx {"state" state "scope" "openid cursos:ler" "nonce" "nonce sintetico"})
          cookie (secret)
          opened (intent/open! runtime-ds realm-id cookie request registered)
          intent-id (:intent-id opened)
          browser {:intent-id intent-id :cookie cookie}
          realm-name (:display_name (first (it/independent-query "SELECT display_name FROM realms WHERE id = ?" realm-id)))
          screen {:status :ok :intent-id intent-id :expires-at (:expires-at opened) :realm-name realm-name
                  :subject-name nil :application-name "Lena" :client-id client :api-name "lena" :environment "prod"
                  :audience audience :scopes #{"cursos:ler"} :openid? true :registered-redirect-uri redirect}
          session-count #(count (:sessions (it/account-state realm-id user-id)))
          before-login (session-count)]
      (is (= #{:status :intent-id :expires-at} (set (keys opened))))
      (is (= [{:five true}]
             (it/independent-query "SELECT expires_at - created_at = interval '5 minutes' AS five FROM oauth_intents WHERE id = ?" intent-id)))
      (testing "prova de login: vale uma vez e não cria sessão"
        (let [login (fresh browser)]
          (check "dados de tela do login" (= screen (intent/prepare-login! runtime-ds realm-id login)))
          (is (true? (intent/consume-login-proof! runtime-ds realm-id login)))
          (is (false? (intent/consume-login-proof! runtime-ds realm-id login)))
          (is (= before-login (session-count)))))
      (let [consenting (assoc (fresh browser) :session session)
            code (secret)]
        (check "dados de tela do consentimento"
               (= (assoc screen :subject-name email) (intent/prepare-consent! runtime-ds realm-id consenting)))
        (check "retorno da aprovação"
               (= {:status :approved :client-id client :redirect-uri redirect :state state}
                  (approve! runtime-ds fx consenting code)))
        (testing "consentimento com as marcas vigentes e só o digest do código, por 60 s"
          (is (= [{:holder true :session true :code true :sixty true :access true :scope true}]
                 (it/independent-query "SELECT c.user_id = ? AS holder, c.session_hash = ? AS session, c.code_hash = ? AS code, c.code_expires_at - c.approved_at = interval '60 seconds' AS sixty, c.access_mark = (SELECT max(e.id) FROM application_access_events e WHERE e.realm_id = c.realm_id AND e.user_id = c.user_id) AS access, c.scope_mark = (SELECT max(s.id) FROM client_scope_sets s WHERE s.realm_id = c.realm_id) AS scope FROM oauth_consents c WHERE c.intent_id = ?"
                                       user-id (it/token-hash session) (it/token-hash code) intent-id))))
        (testing "nenhum valor bruto gravado"
          (let [row (:row (first (it/independent-query "SELECT row_to_json(i)::text || row_to_json(c)::text AS row FROM oauth_intents i JOIN oauth_consents c ON c.intent_id = i.id WHERE i.id = ?" intent-id)))]
            (doseq [value [cookie session code (:proof consenting)]]
              (check "valor bruto no registro" (not (str/includes? row value))))))
        (testing "decidida, não decide, não prepara e não reemite"
          (check "aprovar de novo" (= {:status :unavailable} (approve! runtime-ds fx consenting code)))
          (check "recusar depois" (= {:status :unavailable} (deny! runtime-ds fx consenting)))
          (check "preparar login" (= {:status :unavailable} (intent/prepare-login! runtime-ds realm-id (fresh browser))))
          (check "preparar consentimento"
                 (= {:status :unavailable} (intent/prepare-consent! runtime-ds realm-id consenting)))
          (is (= 1 (consents fx))))))))

(deftest the-route-intent-id-binds-cookie-and-proof
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id sessions] :as fx} (fixture! admin-ds runtime-ds "Duas abas")
          neighbour (:realm-id (fixture! admin-ds runtime-ds "Realm vizinho"))
          session (first sessions)
          a (fresh (open! runtime-ds fx))
          b (fresh (open! runtime-ds fx))
          ;; URL do pedido B com o cookie e a prova inteiros de A.
          url-b #(assoc % :intent-id (:intent-id b))
          consume #(intent/consume-login-proof! runtime-ds realm-id %)]
      (is (= :ok (:status (intent/prepare-login! runtime-ds realm-id a))))
      (is (= :ok (:status (intent/prepare-login! runtime-ds realm-id b))))
      (testing "preparação"
        (let [before (stored fx)]
          (check "recusa" (= {:status :unavailable} (intent/prepare-login! runtime-ds realm-id (fresh (url-b a)))))
          (check "recusa" (= {:status :unavailable} (intent/prepare-login! runtime-ds neighbour (fresh a))))
          (check "nada mudou" (= before (stored fx)))))
      (testing "login"
        (let [before (stored fx)]
          (is (false? (consume (url-b a))))
          (is (false? (consume (assoc a :proof (:proof b)))))
          (is (false? (consume (assoc a :cookie (:cookie b)))))
          (is (false? (intent/consume-login-proof! runtime-ds neighbour a)))
          (check "nada mudou" (= before (stored fx))))
        (is (true? (consume a)))
        (is (true? (consume b))))
      (testing "consentimento e decisão"
        (let [a (consent! runtime-ds fx a session)
              b (consent! runtime-ds fx b session)
              before (stored fx)]
          (check "recusa" (= {:status :unavailable} (intent/prepare-consent! runtime-ds realm-id (fresh (url-b a)))))
          (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx (url-b a))))
          (check "recusa" (= {:status :unavailable} (deny! runtime-ds fx (url-b a))))
          (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx (assoc a :proof (:proof b)))))
          (check "nada mudou" (= before (stored fx)))
          (is (= :approved (:status (approve! runtime-ds fx a))))
          (is (= :denied (:status (deny! runtime-ds fx b)))))))))

(deftest refresh-and-lost-login-reopen-within-the-original-deadline
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id sessions] :as fx} (fixture! admin-ds runtime-ds "Refresh")
          session (first sessions)
          browser (open! runtime-ds fx)
          first-load (fresh browser)
          reload (fresh browser)
          other (fresh (open! runtime-ds fx))
          prepare #(intent/prepare-login! runtime-ds realm-id %)
          consume #(intent/consume-login-proof! runtime-ds realm-id %)
          deadline (:expires-at (prepare first-load))]
      (is (= :ok (:status (prepare other))))
      (testing "a prova nova substitui a anterior só neste pedido"
        (is (= :ok (:status (prepare reload))))
        (is (false? (consume first-load)))
        (is (true? (consume other)))
        (is (true? (consume reload))))
      (testing "login perdido: o GET prepara outra prova, no prazo original"
        (let [again (fresh browser)]
          (check "prazo original" (= deadline (:expires-at (prepare again))))
          (testing "a prova de login não decide"
            (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx (assoc again :session session)))))
          (is (true? (consume again)))))
      (testing "a prova de consentimento não vale como login e continua valendo"
        (let [consenting (consent! runtime-ds fx browser session)]
          (is (false? (consume consenting)))
          (is (= :approved (:status (approve! runtime-ds fx consenting)))))))))

(deftest the-decision-requires-the-same-session-and-the-current-registration
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id sessions app] :as fx} (fixture! admin-ds runtime-ds "Sessão")
          realm (str realm-id)
          [session-a session-b] sessions
          stranger-session (d/login runtime-ds (d/account! admin-ds realm-id "bia"))
          [request registered] (accepted runtime-ds fx {})
          browser (consent! runtime-ds fx (open! runtime-ds fx) session-a)
          prepare #(intent/prepare-consent! runtime-ds realm-id %)]
      (testing "sessão trocada não decide, nem do mesmo titular"
        (let [before (stored fx)]
          (check "recusa" (= {:status :session-changed} (approve! runtime-ds fx (assoc browser :session session-b))))
          (check "recusa" (= {:status :session-changed} (approve! runtime-ds fx (assoc browser :session stranger-session))))
          (check "recusa" (= {:status :session-changed} (deny! runtime-ds fx (assoc browser :session session-b))))
          (check "recusa" (= {:status :access-denied} (prepare (assoc (fresh browser) :session stranger-session))))
          (check "nada mudou" (= before (stored fx)))))
      (testing "o logout não esbarra no pedido, e a sessão encerrada não decide"
        (auth/revoke-session! runtime-ds realm-id session-a)
        (check "recusa" (= {:status :session-invalid} (approve! runtime-ds fx browser)))
        (check "recusa" (= {:status :session-invalid} (prepare (fresh browser)))))
      (let [browser (consent! runtime-ds fx browser session-b)]
        (testing "acesso revogado depois da preparação"
          (access/revoke! admin-ds realm (str app) (str user-id))
          (check "recusa" (= {:status :access-denied} (approve! runtime-ds fx browser)))
          (check "recusa" (= {:status :access-denied} (deny! runtime-ds fx browser)))
          (access/grant! admin-ds realm (str app) (str user-id)))
        (testing "escopo pedido retirado do cliente"
          (permit! admin-ds fx "cursos:escrever")
          (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx browser)))
          (check "recusa" (= {:status :unavailable} (prepare (fresh browser))))
          (permit! admin-ds fx "cursos:ler"))
        (is (zero? (consents fx)))
        (testing "com o escopo de volta a versão é outra: a aprovação da prova anterior pede nova apresentação"
          (check "prova vigente até aqui" (= (hex (:proof browser)) (:proof (row-of fx browser))))
          (is (= :consent-changed (:status (approve! runtime-ds fx browser))))
          (let [row (row-of fx browser)]
            (check "prova inutilizada, sem decisão, consentimento ou código"
                   (and (some? row) (not= (hex (:proof browser)) (:proof row)) (nil? (:decision row))
                        (nil? (:consent row))))
            (is (zero? (consents fx))))
          (check "a prova anterior não aprova" (= {:status :unavailable} (approve! runtime-ds fx browser)))
          (check "nem recusa" (= {:status :unavailable} (deny! runtime-ds fx browser))))
        (let [again (consent! runtime-ds fx browser session-b)]
          (check "a mesma intenção guarda agora a prova nova"
                 (= (hex (:proof again)) (:proof (row-of fx browser))))
          ;; Só o acesso muda depois da última apresentação: a marca gravada tem de ser a da decisão.
          (access/revoke! admin-ds realm (str app) (str user-id))
          (access/grant! admin-ds realm (str app) (str user-id))
          (is (= :approved (:status (approve! runtime-ds fx again))))
          (testing "as marcas são as da decisão, não as da preparação, e nada autoriza renovação"
            (is (= [{:access true :scope true :renewal false}]
                   (it/independent-query "SELECT c.access_mark = (SELECT max(e.id) FROM application_access_events e WHERE e.realm_id = c.realm_id AND e.user_id = c.user_id) AS access, c.scope_mark = (SELECT max(s.id) FROM client_scope_sets s WHERE s.realm_id = c.realm_id) AS scope, c.refresh_authorized AS renewal FROM oauth_consents c WHERE c.realm_id = ?"
                                         realm-id))))))
      (testing "realm desativado não abre, não prepara e não decide"
        (let [pending (consent! runtime-ds fx (open! runtime-ds fx) session-b)]
          (realms/set-active! admin-ds realm false)
          (check "recusa" (= {:status :session-invalid} (approve! runtime-ds fx pending)))
          (check "recusa" (= {:status :unavailable} (intent/prepare-login! runtime-ds realm-id (fresh pending))))
          (check "recusa" (= {:status :unavailable} (intent/open! runtime-ds realm-id (secret) request registered))))))))

(deftest a-caller-failure-before-commit-keeps-the-proof
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id sessions client] :as fx} (fixture! admin-ds runtime-ds "Rollback")
          approving (consent! runtime-ds fx (open! runtime-ds fx) (first sessions))
          denying (consent! runtime-ds fx (open! runtime-ds fx) (first sessions))
          provisional (atom nil)
          ;; Como o chamador: decide na transação, relê o cliente, monta o retorno real da borda e só desfaz se não
          ;; houver Location.
          attempt (fn [decision public-origin]
                    (reset! provisional nil)
                    (try
                      (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                        (let [code (secret)
                              result (if (= :approved decision)
                                       (intent/approve! tx realm-id approving code)
                                       (intent/deny! tx realm-id denying))
                              registered (:client (oauth-client/read-client tx realm-id client nil))]
                          (reset! provisional (:status result))
                          (when-not (if (= :approved decision)
                                      (request/success-location result public-origin realm-id registered code)
                                      (request/error-location result public-origin realm-id registered :access-denied))
                            (throw (ex-info "destino recusado" {:code :destination-refused})))
                          :committed))
                      (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
          before (stored fx)]
      (testing "sem Location o chamador desfaz: a decisão não fica"
        (doseq [decision [:approved :denied]]
          (is (= :destination-refused (attempt decision "http://idp.example.test")))
          (is (= decision @provisional))
          (check "nada mudou" (= before (stored fx)))))
      (testing "a decisão exige transação do chamador e READ COMMITTED"
        (with-open [connection (d/connect "RUNTIME")]
          (is (= :transaction-required
                 (try (intent/approve! connection realm-id approving (secret)) nil
                      (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))
        (is (= "25000" (first (sql-failure #(jdbc/with-transaction [tx runtime-ds {:isolation :repeatable-read}]
                                              (intent/deny! tx realm-id denying))))))
        (check "nada mudou" (= before (stored fx))))
      (testing "controle positivo: origem válida e a mesma prova confirmam, sem rollback"
        (doseq [decision [:approved :denied]]
          (is (= :committed (attempt decision origin)))
          (is (= decision @provisional)))
        (is (= #{"approved" "denied"} (set (map :decision (stored fx)))))
        (is (= 1 (consents fx))))
      (testing "perdida a resposta já confirmada, a decisão é terminal"
        (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx approving)))
        (check "recusa" (= {:status :unavailable} (deny! runtime-ds fx denying)))
        (is (= 1 (consents fx)))))))

(defn- latest-id [table {:keys [realm-id]}]
  (:id (first (it/independent-query (str "SELECT max(id) AS id FROM " table " WHERE realm_id = ?") realm-id))))

(deftest the-marks-come-from-the-trio-and-the-instance-not-from-newer-neighbours
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id sessions app] :as fx} (fixture! admin-ds runtime-ds "Marcas")
          realm (str realm-id)
          access-event #(latest-id "application_access_events" fx)
          scope-set #(latest-id "client_scope_sets" fx)
          ;; O trio e a instância ganham versões novas: a marca é a última deles, não a primeira.
          _ (access/revoke! admin-ds realm (str app) (str user-id))
          _ (access/grant! admin-ds realm (str app) (str user-id))
          trio (access-event)
          _ (permit! admin-ds fx "cursos:ler")
          instance (scope-set)
          browser (consent! runtime-ds fx (open! runtime-ds fx) (first sessions))
          ;; Vizinhos do mesmo realm, gravados depois: outra aplicação e outra conta; outro cliente e outra API.
          other-app (:id (applications/create! admin-ds realm "Vizinha" (str user-id)))
          _ (access/grant! admin-ds realm (str other-app) (str user-id))
          _ (access/grant! admin-ds realm (str app) (str (:id (d/account! admin-ds realm-id "bia"))))
          other-client (:id (clients/create! admin-ds realm (str app) redirect))
          _ (permit! admin-ds (assoc fx :client other-client) "cursos:ler")
          other-api (:id (resources/create! admin-ds realm "vizinha" "prod" "https://api.example.test/vizinha"))
          _ (resources/add-scope! admin-ds realm (str other-api) "cursos:ler")
          _ (permit! admin-ds (assoc fx :api other-api) "cursos:ler")]
      (is (< trio (access-event)))
      (is (< instance (scope-set)))
      (is (= :approved (:status (approve! runtime-ds fx browser))))
      (is (= [{:access trio :scope instance}]
             (it/independent-query "SELECT access_mark AS access, scope_mark AS scope FROM oauth_consents WHERE realm_id = ?"
                                   realm-id))))))

(deftest a-late-failure-rolls-back-the-decision
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [sessions] :as fx} (fixture! admin-ds runtime-ds "Falha tardia")
          session (first sessions)
          code (secret)
          a (consent! runtime-ds fx (open! runtime-ds fx) session)
          b (consent! runtime-ds fx (open! runtime-ds fx) session)
          _ (approve! runtime-ds fx a code)
          before (stored fx)
          [state message] (sql-failure #(approve! runtime-ds fx b code))]
      ;; O INSERT do consentimento falha depois do UPDATE da intenção.
      (is (= "23505" state))
      (check "restrição do código único" (str/includes? (str message) "oauth_consents_code_unique"))
      (doseq [value [code (hex code) (:cookie b) "estado-sintetico"]]
        (check "valor no erro" (not (str/includes? (str message) value))))
      (check "nada mudou" (= before (stored fx)))
      (is (= :approved (:status (approve! runtime-ds fx b)))))))

(defn- backend-pid [connection]
  (:pid (first (d/query connection "SELECT pg_backend_pid() AS pid"))))

(defn- while-locked
  "holder já tomou a trava do realm numa transação aberta. Roda f numa conexão do runtime, espera o bloqueio, chama
  before-commit, confirma holder e devolve o resultado de f."
  ([holder observer f] (while-locked holder observer f (fn [])))
  ([^Connection holder observer f before-commit]
   (with-open [waiter (d/connect "RUNTIME")]
     (let [holder-pid (backend-pid holder)
           waiter-pid (backend-pid waiter)
           result (future (f waiter))]
       (try
         (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000))
         (before-commit)
         (.commit holder)
         (deref result 5000 ::timeout)
         (finally (future-cancel result)))))))

(defn- holding
  "Executa f com uma conexão do papel, em transação que f deixa aberta."
  [role f]
  (with-open [holder (d/connect role)]
    (.setAutoCommit holder false)
    (f holder)))

(deftest waiting-on-the-realm-lock-sees-what-committed-meanwhile
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (let [{:keys [realm-id user-id sessions app client api] :as fx} (fixture! admin-ds runtime-ds "Concorrência")
          [session-a session-b] sessions
          pending #(consent! runtime-ds fx (open! runtime-ds fx) %)]
      (testing "revogação do acesso"
        (let [browser (pending session-a)]
          (holding "ADMIN"
                   (fn [holder]
                     (access/write! holder realm-id app user-id "revoke" (UUID/randomUUID))
                     (check "recusa" (= {:status :access-denied} (while-locked holder observer #(approve! % fx browser))))))
          (access/grant! admin-ds (str realm-id) (str app) (str user-id))))
      (testing "encerramento da sessão"
        (let [browser (pending session-b)]
          (holding "ADMIN"
                   (fn [holder]
                     (auth/lock-realm! holder realm-id)
                     (jdbc/execute! holder ["DELETE FROM realm_sessions WHERE realm_id = ? AND token_hash = ?"
                                            realm-id (it/token-hash session-b)])
                     (check "recusa" (= {:status :session-invalid} (while-locked holder observer #(approve! % fx browser))))))))
      (is (zero? (consents fx)))
      (testing "decisões concorrentes: a primeira decide e há no máximo um consentimento"
        (doseq [[winner loser decision] [[#(intent/deny! %1 realm-id %2) #(approve! %1 fx %2) "denied"]
                                         [#(intent/approve! %1 realm-id %2 (secret)) #(deny! %1 fx %2) "approved"]
                                         [#(intent/approve! %1 realm-id %2 (secret)) #(approve! %1 fx %2) "approved"]]]
          (let [browser (pending session-a)]
            (holding "RUNTIME"
                     (fn [holder]
                       (is (= (keyword decision) (:status (winner holder browser))))
                       (check "recusa" (= {:status :unavailable} (while-locked holder observer #(loser % browser))))))
            (is (= [{:decision decision :consents (if (= "approved" decision) 1 0)}]
                   (it/independent-query "SELECT i.decision, (SELECT count(*) FROM oauth_consents c WHERE c.intent_id = i.id) AS consents FROM oauth_intents i WHERE i.id = ?"
                                         (:intent-id browser)))))))
      (testing "prazo vencido durante a espera"
        (let [browser (pending session-a)]
          (it/independent-query "UPDATE oauth_intents SET expires_at = clock_timestamp() + interval '1 second' WHERE id = ?"
                                (:intent-id browser))
          (holding "ADMIN"
                   (fn [holder]
                     (auth/lock-realm! holder realm-id)
                     (check "recusa" (= {:status :unavailable}
                                        (while-locked holder observer #(approve! % fx browser)
                                                      #(jdbc/execute! holder ["SELECT pg_sleep(1.5)"]))))))))
      (testing "abertura relê o cadastro depois da trava"
        (let [[request registered] (accepted runtime-ds fx {})]
          (holding "ADMIN"
                   (fn [holder]
                     (auth/lock-realm! holder realm-id)
                     (jdbc/execute! holder ["INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation) VALUES (?, ?, ?, ?, TRUE, ?)"
                                            realm-id app client api (UUID/randomUUID)])
                     (check "recusa" (= {:status :unavailable}
                                        (while-locked holder observer
                                                      #(intent/open! % realm-id (secret) request registered)))))))))))

(def ^:private copy-intents
  "INSERT INTO oauth_intents (realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, nonce, code_challenge, scopes, cookie_hash, created_at, expires_at) SELECT realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, nonce, code_challenge, scopes, sha256(convert_to(gen_random_uuid()::text, 'UTF8')), clock_timestamp() + ?::interval, clock_timestamp() + ?::interval FROM oauth_intents, generate_series(1, ?) WHERE id = ?")

(defn- backdate! [{:keys [intent-id]}]
  (it/independent-query "UPDATE oauth_intents SET created_at = clock_timestamp() - interval '10 minutes', expires_at = clock_timestamp() - interval '6 minutes' WHERE id = ?"
                        intent-id))

(deftest expired-intents-are-refused-and-removed-in-batches-under-a-realm-limit
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id sessions] :as fx} (fixture! admin-ds runtime-ds "Prazo")
          neighbour (fixture! admin-ds runtime-ds "Prazo vizinho")
          session (first sessions)
          consented (consent! runtime-ds fx (open! runtime-ds fx) session)
          login (fresh (open! runtime-ds fx))
          denied (consent! runtime-ds fx (open! runtime-ds fx) session)
          totals #(first (it/independent-query "SELECT count(*) FILTER (WHERE decision IS NULL AND expires_at <= clock_timestamp()) AS expired, count(*) FILTER (WHERE decision IS NULL AND expires_at > clock_timestamp()) AS open, count(*) FILTER (WHERE decision IS NOT NULL) AS decided FROM oauth_intents WHERE realm_id = ?" realm-id))]
      (is (= :denied (:status (deny! runtime-ds fx denied))))
      (is (= :ok (:status (intent/prepare-login! runtime-ds realm-id login))))
      (run! backdate! [consented login denied])
      (testing "vencida não prepara, não consome e não decide"
        (check "recusa" (= {:status :unavailable} (intent/prepare-login! runtime-ds realm-id (fresh login))))
        (is (false? (intent/consume-login-proof! runtime-ds realm-id login)))
        (check "recusa" (= {:status :unavailable} (approve! runtime-ds fx consented))))
      (it/independent-query copy-intents "-10 minutes" "-6 minutes" 150 (:intent-id login))
      (testing "cada abertura remove até 100 vencidos sem decisão; os decididos ficam"
        (is (= {:expired 152 :open 0 :decided 1} (totals)))
        (let [kept (open! runtime-ds fx)]
          (is (= {:expired 52 :open 1 :decided 1} (totals)))
          (open! runtime-ds fx)
          (is (= {:expired 0 :open 2 :decided 1} (totals)))
          (testing "1000 abertos por realm; o vizinho não é afetado e um vencimento libera"
            (it/independent-query copy-intents "0 seconds" "4 minutes" 998 (:intent-id kept))
            (let [[request registered] (accepted runtime-ds fx {})
                  attempt #(:status (intent/open! runtime-ds realm-id (secret) request registered))]
              (is (= :limit (attempt)))
              (is (= 1000 (:open (totals))))
              (open! runtime-ds neighbour)
              (backdate! kept)
              (is (= :ok (attempt))))))))))

(deftest the-storage-floor-and-its-failures-do-not-expose-values
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Piso")
          [request registered] (accepted runtime-ds fx {})
          attempt (fn [changes]
                    (intent/open! runtime-ds realm-id (secret) (merge request changes) registered))]
      (testing "state, nonce e challenge como na borda"
        (doseq [changes [{:state "   "}
                         {:state "SENTINELA-é"}
                         {:state (str "SENTINELA" (apply str (repeat 1024 "s")))}
                         {:openid? true :nonce "   "}
                         {:openid? true :nonce nil}
                         {:nonce "SENTINELA-sem-openid"}
                         {:code-challenge "SENTINELAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaB"}
                         {:code-challenge "SENTINELA-curto"}]]
          (let [[state message] (sql-failure #(attempt changes))]
            (is (= "23514" state) (str (keys changes)))
            (check (str "restrição " (keys changes)) (str/includes? (str message) "oauth_intents_request_check"))
            (check (str "valor no erro " (keys changes)) (not (str/includes? (str message) "SENTINELA"))))))
      (testing "pontas preservadas e todo último caractere canônico do S256"
        (let [opened (attempt {:state "  s  " :openid? true :nonce " n "})]
          (is (= [{:state true :nonce true}]
                 (it/independent-query "SELECT state = '  s  ' AS state, nonce = ' n ' AS nonce FROM oauth_intents WHERE id = ?"
                                       (:intent-id opened)))))
        (doseq [final "AEIMQUYcgkosw048"]
          (is (= :ok (:status (attempt {:code-challenge (str (subs challenge 0 42) final)}))) (str final))))
      (testing "cadastro que não sustenta o pedido"
        (check "recusa" (= {:status :unavailable} (attempt {:redirect-uri (str redirect "/")})))
        (check "recusa" (= {:status :unavailable} (attempt {:scopes #{"cursos:ler" "alheio"}})))
        (doseq [broken [(assoc-in registered [:resource :id] (UUID/randomUUID))
                        (assoc-in registered [:client :application_id] (UUID/randomUUID))]]
          (check "recusa" (= {:status :unavailable} (intent/open! runtime-ds realm-id (secret) request broken)))))
      (testing "o cookie é único"
        (let [cookie (secret)
              reuse #(intent/open! runtime-ds realm-id cookie request registered)
              _ (reuse)
              [state message] (sql-failure reuse)]
          (is (= "23505" state))
          (check "restrição do cookie" (str/includes? (str message) "oauth_intents_cookie_unique"))
          (check "digest no erro" (not (str/includes? (str message) (hex cookie))))))
      (testing "texto fora do formato opaco não chega ao banco"
        (let [browser (assoc (fresh (open! runtime-ds fx)) :session (secret))]
          (check "recusa" (= {:status :unavailable} (intent/open! runtime-ds realm-id "curto" request registered)))
          (check "recusa" (= {:status :unavailable} (intent/prepare-login! runtime-ds realm-id (assoc browser :cookie nil))))
          (check "recusa" (= {:status :session-invalid}
                             (intent/prepare-consent! runtime-ds realm-id (assoc browser :session "x"))))
          (is (false? (intent/consume-login-proof! runtime-ds realm-id (assoc browser :proof "x y"))))
          (is (= :invalid-authorization-code
                 (try (approve! runtime-ds fx browser "curto") nil
                      (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))))))

(def ^:private calls
  ["SELECT * FROM idp_api.open_oauth_intent(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'https://a.example.test/cb', 's', FALSE, NULL, 'c', ARRAY['x'], sha256('a'))"
   "SELECT * FROM idp_api.prepare_oauth_intent(gen_random_uuid(), gen_random_uuid(), sha256('a'), sha256('b'), NULL)"
   "SELECT idp_api.consume_oauth_login_proof(gen_random_uuid(), gen_random_uuid(), sha256('a'), sha256('b'))"
   "SELECT * FROM idp_api.decide_oauth_intent(gen_random_uuid(), gen_random_uuid(), sha256('a'), sha256('b'), sha256('c'), FALSE, NULL)"])

(deftest only-the-runtime-executes-and-no-service-reaches-the-tables
  (with-open [runtime (d/connect "RUNTIME")]
    (testing "o runtime executa as quatro e não alcança tabelas nem a função interna"
      (doseq [call calls]
        (is (nil? (first (sql-failure #(jdbc/execute! runtime [call])))) call))
      (doseq [statement ["SELECT id FROM public.oauth_intents WHERE FALSE"
                         "UPDATE public.oauth_intents SET decision = NULL WHERE FALSE"
                         "DELETE FROM public.oauth_intents WHERE FALSE"
                         "SELECT intent_id FROM public.oauth_consents WHERE FALSE"
                         "SELECT idp_api.oauth_scope_mark(NULL, NULL, NULL, NULL, NULL, NULL)"]]
        (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
    (testing "operador, provisionador e emissores não executam"
      (doseq [role ["OPERATOR" "ADMIN" "MAILER" "RECOVERY"]]
        (with-open [connection (d/connect role)]
          (doseq [call calls]
            (is (= "42501" (d/sql-state #(jdbc/execute! connection [call]))) (str role " " call))))))
    (testing "fora de READ COMMITTED as quatro recusam"
      (doseq [level [Connection/TRANSACTION_REPEATABLE_READ Connection/TRANSACTION_SERIALIZABLE]
              call calls]
        (with-open [connection (d/connect "RUNTIME")]
          (.setTransactionIsolation connection level)
          (is (= "25000" (d/sql-state #(jdbc/execute! connection [call]))) (str level " " call)))))))

(def ^:private catalog-queries
  ;; Privilégio a privilégio e ordenado: reconceder pode trocar a ordem dos itens de uma ACL sem mudar o alcance.
  ["SELECT p.proname::text AS name, p.proowner::regrole::text AS owner, a.grantee::regrole::text AS grantee, a.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'idp_api'::regnamespace ORDER BY 1, 3"
   "SELECT c.relname::text AS name, a.grantee::regrole::text AS grantee, a.privilege_type, a.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' ORDER BY 1, 2, 3"
   "SELECT c.relname::text AS name, t.attname::text AS column_name, a.grantee::regrole::text AS grantee, a.privilege_type, a.is_grantable FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE c.relnamespace = 'public'::regnamespace ORDER BY 1, 2, 3, 4"
   "SELECT row_to_json(i)::text AS row FROM oauth_intents i ORDER BY i.id"
   "SELECT row_to_json(c)::text AS row FROM oauth_consents c ORDER BY c.intent_id"])

;; A reversão documentada em docs/oauth-intencao.md, como o idp_migrator a executa, precedida do que a V018 exige
;; (docs/oauth-resgate.md): a tabela dela referencia o consentimento. Antes dela, a auditoria da V019 referencia o
;; resgate (docs/oauth-concessoes.md). Antes de tudo saem as funções da V021; as colunas dela em
;; client_scope_sets e os gatilhos ficam (reversão da V021 ainda não documentada). Da V022 saem as três funções e as
;; gerações, que referenciam o resgate; sem CASCADE.
(def ^:private revert-statements
  ["SET LOCAL ROLE idp_api_owner"
   "DROP FUNCTION idp_api.publish_bound_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid)"
   "DROP FUNCTION idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer)"
   "DROP FUNCTION idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea)"
   "DROP FUNCTION idp_api.consume_oauth_login_attempt(uuid, uuid, bytea, bytea)"
   "DROP FUNCTION idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)"
   "DROP FUNCTION idp_api.oauth_target_mfa_required(uuid, uuid, uuid)"
   "DROP FUNCTION idp_api.open_oauth_intent_v2(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea, text[], integer, text[])"
   "DROP FUNCTION idp_api.oauth_authentication_current(uuid, uuid, bytea, bytea)"
   "DROP FUNCTION idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)"
   "DROP FUNCTION idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)"
   "DROP FUNCTION idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea)"
   "DROP FUNCTION idp_api.oauth_refresh_policy(uuid, uuid)"
   "DROP FUNCTION idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea)"
   "DROP FUNCTION idp_api.prepare_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea)"
   "DROP FUNCTION idp_api.decide_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean, bytea, boolean)"
   "DROP FUNCTION idp_api.prepare_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean)"
   "DROP FUNCTION idp_api.set_client_refresh(uuid, uuid, uuid, uuid, boolean, bigint, uuid)"
   "DROP FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)"
   "DROP FUNCTION idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea)"
   "DROP FUNCTION idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea)"
   "DROP FUNCTION idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea)"
   "DROP FUNCTION idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea)"
   "DROP FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[])"
   "DROP FUNCTION idp_api.list_oauth_grants(uuid, bytea)"
   "DROP FUNCTION idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid)"
   "DROP FUNCTION idp_api.oauth_grant_eligible(uuid, uuid, timestamptz)"
   "RESET ROLE"
   "DROP TABLE public.oauth_grant_revocations"
   "DROP TABLE public.oauth_refresh_generations"
   "DROP TABLE public.oauth_redemptions"
   "DROP TABLE public.oauth_consents"
   "DROP TABLE public.oauth_intent_controls"
   "DROP TABLE public.oauth_intents"])

(deftest reapplies-keeping-data-refuses-undue-reach-and-reverts
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migrator (d/connect "MIGRATION")
              root (d/superuser)]
    (let [{:keys [sessions] :as fx} (fixture! admin-ds runtime-ds "Reaplicação")
          _ (approve! runtime-ds fx (consent! runtime-ds fx (open! runtime-ds fx) (first sessions)))
          _ (open! runtime-ds fx)
          catalog #(mapv (partial d/query root) catalog-queries)
          migrate #(migrations/migrate! migrator)
          matrix #(with-open [connection (d/superuser)]
                    (jdbc/execute! connection [(slurp "test/fixtures/grants.sql")]))
          installed (catalog)]
      (testing "reaplicar migrate e matriz não muda catálogo nem dados"
        (is (:applied (migrate)))
        (matrix)
        (check "catálogo e dados" (= installed (catalog))))
      (testing "alcance indevido é recusado"
        (doseq [[grant revoke finding paths]
                (concat
                 ;; MAINTAIN existe desde o PostgreSQL 17.
                 (when (<= 170000 (:version (first (d/query root "SELECT current_setting('server_version_num')::int AS version"))))
                   [["GRANT MAINTAIN ON oauth_intents TO idp_runtime"
                     "REVOKE MAINTAIN ON oauth_intents FROM idp_runtime"
                     "intenção OAuth: acesso direto de idp_runtime" [migrate matrix]]
                    ["GRANT MAINTAIN ON oauth_consents TO idp_api_owner"
                     "REVOKE MAINTAIN ON oauth_consents FROM idp_api_owner"
                     "MAINTAIN" [migrate matrix]]])
                 [["GRANT SELECT (state) ON oauth_intents TO idp_runtime"
                   "REVOKE SELECT (state) ON oauth_intents FROM idp_runtime"
                   "intenção OAuth: acesso direto de idp_runtime" [migrate matrix]]
                  ["GRANT SELECT ON oauth_consents TO idp_operator"
                   "REVOKE SELECT ON oauth_consents FROM idp_operator"
                   "intenção OAuth: acesso direto de" [migrate matrix]]
                  ["GRANT SELECT (decided_at) ON oauth_intents TO idp_api_owner"
                   "REVOKE SELECT (decided_at) ON oauth_intents FROM idp_api_owner"
                   "privilégio excessivo: oauth_intents.decided_at:SELECT" [migrate]]
                  ["GRANT SELECT (approved_at) ON oauth_consents TO idp_api_owner"
                   "REVOKE SELECT (approved_at) ON oauth_consents FROM idp_api_owner"
                   "privilégio excessivo: oauth_consents.approved_at:SELECT" [migrate]]
                  ["GRANT EXECUTE ON FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[]) TO idp_runtime"
                   "REVOKE EXECUTE ON FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[]) FROM idp_runtime"
                   "ACL inesperada em oauth_scope_mark: idp_runtime" [migrate]]
                  ["GRANT idp_runtime TO idp_cli_operator WITH INHERIT FALSE, SET TRUE"
                   "REVOKE idp_runtime FROM idp_cli_operator"
                  ;; A matriz recusaria antes, pela recuperação de senha.
                   "intenção OAuth ao alcance de idp_cli_operator" [migrate]]])]
          (jdbc/execute! root [grant])
          (try
            (doseq [path paths]
              (let [[state message] (sql-failure path)]
                (is (= "42501" state) finding)
                (check (str "motivo: " finding) (str/includes? (str message) finding))))
            (finally (jdbc/execute! root [revoke]))))
        (check "catálogo e dados" (= installed (catalog))))
      (testing "a reversão executa inteira e, desfeita, nada muda"
        (jdbc/with-transaction [tx migrator {:rollback-only true}]
          (doseq [statement revert-statements]
            (jdbc/execute! tx [statement]))
          (is (= [{:gone true}]
                 (d/query tx "SELECT to_regclass('public.oauth_intents') IS NULL AND to_regclass('public.oauth_consents') IS NULL AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace AND (proname LIKE '%oauth\\_intent%' OR proname IN ('consume_oauth_login_proof', 'oauth_scope_mark', 'oauth_grant_eligible', 'list_oauth_grants', 'revoke_oauth_grant', 'decide_oauth_consent_v2', 'prepare_oauth_consent_v2', 'decide_oauth_consent_core', 'prepare_oauth_consent_core', 'set_client_refresh', 'oauth_refresh_policy', 'redeem_oauth_code_v3', 'rotate_oauth_refresh', 'consume_oauth_login_attempt', 'bind_oauth_login_session', 'publish_bound_mfa_session', 'check_oauth_silent', 'oauth_authentication_current', 'consume_oauth_login_attempt_v2', 'oauth_target_mfa_required'))) AND to_regclass('public.oauth_intent_controls') IS NULL AND to_regclass('public.oauth_refresh_generations') IS NULL AND to_regclass('public.oauth_refresh_generations_live_unique') IS NULL AS gone"))))
        (check "catálogo e dados" (= installed (catalog)))))))
