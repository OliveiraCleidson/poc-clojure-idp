(ns poc-idp.installation-policy-test
  "V033: a exigência de segundo fator da instalação e a criação de realms ao mesmo tempo, nos dois sentidos. Cada
  cenário tem banco sintético próprio e vazio no mesmo contêiner, e as esperas são lidas em pg_blocking_pids. Senha,
  segredo, códigos e tokens só entram em asserção como booleano."
  (:require [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.transaction :as transaction]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.cli :as cli]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.installation :as installation]
            [poc-idp.installation-policy-oauth :as oauth]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.mfa-login-integration-test :as mfa-login]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.target-policy-oauth :as target])
  (:import [java.util UUID]
           [org.postgresql.util PSQLException]))

;; Banco descartável, inscrição, login e política: os auxiliares dos cenários que já os provam.
(def ^:private with-isolated-database @#'redemption/with-isolated-database)
(def ^:private safely @#'mfa-login/safely)
(def ^:private mfa-env @#'mfa-login/mfa-env)
(def ^:private member! @#'mfa-login/member!)
(def ^:private confirmed-factor! @#'mfa-login/confirmed-factor!)
(def ^:private common-login! @#'mfa-login/common-login!)
(def ^:private session-cookie @#'mfa-login/session-cookie)
(def ^:private only-session? @#'mfa-login/only-session?)
(def ^:private proven @#'mfa-login/proven)
(def ^:private issue! @#'mfa-login/issue!)
(def ^:private live? @#'mfa-login/live?)
(def ^:private generations @#'mfa-login/generations)
(def ^:private set-policy! @#'mfa-login/set-policy!)
(def ^:private answer @#'mfa-login/answer)

(def ^:private database "poc_idp_installation_policy_test")
(def ^:private origin "https://idp.example.test")
(def ^:private console "https://console.example.test/callback")

;; with-isolated-database aponta migração, administração, operador e runtime; os demais ficariam no banco principal.
(def ^:private other-logins ["MFA" "ASSERTION" "MAILER" "RECOVERY"])

(defn- url-property [login]
  (str "IDP_" login "_DATABASE_URL"))

(defn- with-other-logins
  "Aponta os outros quatro logins para o banco próprio, com os dois limites de log em 0 nele, e devolve as URLs na
  saída. O DROP do banco leva junto os ajustes gravados nos papéis."
  [run]
  (let [original (into {} (map (fn [login] [login (System/getProperty (url-property login))])) other-logins)]
    (try
      (with-open [root (delegation/superuser)]
        (doseq [login other-logins]
          (System/setProperty (url-property login) (System/getProperty (url-property "RUNTIME")))
          (doseq [parameter ["log_parameter_max_length" "log_parameter_max_length_on_error"]]
            (jdbc/execute! root [(str "ALTER ROLE " (System/getProperty (str "IDP_" login "_DATABASE_USER"))
                                      " IN DATABASE " database " SET " parameter " = 0")]))))
      (run)
      (finally
        (doseq [[login url] original]
          (System/setProperty (url-property login) url))))))

(defn with-exclusive-database
  "Banco sintético vazio, sem realm nem master, instalado como o principal (bootstrap, todas as migrações e matriz),
  com as URLs dos oito logins nele e os limites de log em 0. Chama run sem argumentos e devolve o resultado dele; na
  saída, mesmo em falha, URLs e limites voltam e o banco é removido. O nome é fixo: um uso por vez."
  [run]
  (with-isolated-database
    database
    (fn []
      (with-other-logins
        #(logging/with-current-database-limits database 0 run)))))

(defn enroll!
  "Autorização emitida agora pelo operador e inscrição pelo adaptador real. account traz :realm-id, :user-id, :email e
  :password. Devolve :credential, :code e :clock, com o código ainda por consumir."
  [{:keys [admin runtime verifier]} {:keys [realm-id user-id] :as account}]
  (confirmed-factor! runtime verifier account
                     (:authorization (enrollment/authorize! admin realm-id user-id :enrollment (UUID/randomUUID)))))

(defn strong-login!
  "Login comum com o código de enroll!. Devolve o token da sessão forte."
  [{:keys [runtime verifier]} account {:keys [code clock]}]
  (let [app (server/handler runtime origin true nil nil nil verifier clock)]
    (session-cookie (common-login! app account code) account)))

(defn- populate!
  "Master inicializada, com o titular inscrito e em sessão forte, e uma conta comum sem fator no mesmo realm, em sessão
  só de senha. A exigência da instalação fica atendida."
  [{:keys [admin runtime] :as world}]
  (let [realm-id (:id (realms/create! admin (str "Master " (UUID/randomUUID))))
        realm (str realm-id)
        holder (member! admin realm-id "titular")
        common (member! admin realm-id "comum")
        application (str (:id (applications/create! admin realm "Console dedicado" (str (:user-id holder)))))
        client (str (:id (clients/create! admin realm application console)))
        _ (access/grant! admin realm application (str (:user-id holder)))
        master-id (:master_id (installation/initialize! admin realm application client console (:user-id holder)))
        factor (enroll! world holder)
        strong (strong-login! world holder factor)
        weak (issue! runtime common (proven runtime common))]
    (is (true? (and (some? (mfa/factor holder)) (string? strong) (string? weak)))
        "controle: titular com fator, uma sessão forte e uma só de senha")
    (assoc world
           :master-id master-id
           :holder (assoc holder :credential (:credential factor) :token strong)
           :common (assoc common :token weak))))

(defn with-installation
  "with-exclusive-database com a master inicializada. Chama run com :admin, :runtime (pools), :verifier (o de MFA),
  :master-id, :holder (conta, :credential e :token da sessão forte) e :common (conta sem fator e :token só de senha)."
  [run]
  (with-exclusive-database
    (fn []
      (with-open [admin (db/datasource :admin)
                  runtime (db/datasource :runtime)]
        (let [verifier (pool/open! runtime nil (mfa-env))]
          (try
            (run (populate! {:admin admin :runtime runtime :verifier verifier}))
            (finally (pool/close! verifier))))))))

(defn- controls
  "O que o endurecimento pode mudar nas duas contas de controle: sessões e gerações."
  [{:keys [holder common]}]
  {:sessions (mapv mfa/sessions [holder common])
   :generations (mapv generations [holder common])})

(defn- installation-events []
  (it/independent-query
   (str "SELECT result, required, changed, sessions_removed, correlation FROM idp_installation.login_policy_events "
        "WHERE scope = 'installation' ORDER BY event_id")))

(defn- tighten!
  "O operador pelo comando real. Devolve os dados do comando ou, na recusa, código, estado e correlação."
  [{:keys [master-id]}]
  (try (cli/execute ["mfa" "policy" "installation" (str master-id) "require"])
       (catch clojure.lang.ExceptionInfo exception
         (select-keys (ex-data exception) [:code :state :operation-correlation]))))

(defn- blocked-logins
  "Espera, com prazo, quem está parado numa trava consultiva de holder-pid e devolve os logins. Desiste se a tentativa
  terminar antes: quem não esperou já decidiu."
  [holder-pid attempt]
  (let [deadline (+ (System/nanoTime) 8000000000)
        query (str "SELECT usename::text AS login FROM pg_stat_activity WHERE datname = current_database() "
                   "AND wait_event_type = 'Lock' AND wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))")]
    (loop []
      (let [logins (mapv :login (it/independent-query query holder-pid))]
        (cond
          (seq logins) logins
          (or (realized? attempt) (>= (System/nanoTime) deadline)) []
          :else (do (Thread/sleep 10) (recur)))))))

(defn- backend-pid [connectable]
  (:pid (first (delegation/query connectable "SELECT pg_backend_pid() AS pid"))))

(defn- creation-holds-tightening!
  [{:keys [holder common] :as world}]
  (let [before (controls world)
        created (atom nil)
        attempt (atom nil)]
    (try
      (with-open [creator (delegation/connect "ADMIN")]
        (jdbc/with-transaction [tx creator {:isolation :read-committed}]
          ;; provision! abre a própria transação: ignorada, o realm e a conta só aparecem no commit daqui.
          (binding [transaction/*nested-tx* :ignore]
            (let [realm-id (:id (realms/create! tx (str "Concorrente " (UUID/randomUUID))))]
              (reset! created (member! tx realm-id "sem-fator"))))
          (let [pid (backend-pid tx)]
            (reset! attempt (future (tighten! world)))
            (is (= [(System/getProperty "IDP_ADMIN_DATABASE_USER")] (blocked-logins pid @attempt))
                "o aperto espera a criação aberta")
            (is (not (realized? @attempt)))
            (is (empty? (installation-events)))
            (is (true? (= before (controls world)))))))
      (let [refusal (it/await-signal! @attempt 10000 "aperto do operador")]
        (is (= {:code :mfa-policy-rejected :state "not_applied"} (dissoc refusal :operation-correlation))
            "a conta nova sem fator recusa o aperto")
        (is (= [{:result "rejected" :required true :changed false :sessions_removed 0
                 :correlation (:operation-correlation refusal)}]
               (installation-events))))
      (is (true? (= before (controls world))) "nem sessões nem gerações mudaram")
      (testing "inscrever a conta nova resolve"
        (enroll! world @created)
        (is (= ["applied" true 1] ((juxt :state :policy_changed :sessions_removed) (tighten! world))))
        (is (true? (empty? (mfa/sessions common))))
        (is (true? (only-session? holder (:credential holder) (:token holder))))
        (is (= (:generations before) (:generations (controls world)))))
      (finally (some-> @attempt future-cancel)))))

(defn- tightening-holds-creation!
  [{:keys [admin runtime master-id holder common] :as world}]
  (let [before (controls world)
        label (str "Posterior " (UUID/randomUUID))
        visible #(:total (first (it/independent-query "SELECT count(*) AS total FROM realms WHERE display_name = ?"
                                                      label)))
        attempt (atom nil)]
    (is (true? (live? runtime common (:token common))) "controle: a sessão só de senha vale antes")
    (try
      (with-open [operator (delegation/connect "OPERATOR")]
        (jdbc/with-transaction [tx operator {:isolation :read-committed}]
          (let [applied (set-policy! tx "installation" master-id true)
                pid (backend-pid tx)]
            (is (= (answer "applied" true 1) applied))
            (reset! attempt (future (realms/create! admin label)))
            (is (= [(System/getProperty "IDP_ADMIN_DATABASE_USER")] (blocked-logins pid @attempt))
                "a criação espera o aperto aberto")
            (is (not (realized? @attempt)))
            (is (zero? (visible)))
            (is (true? (= before (controls world))) "fora da transação nada mudou"))))
      (let [realm-id (:id (it/await-signal! @attempt 10000 "criação do realm"))]
        (testing "só a sessão fraca sai, e as gerações ficam"
          (is (true? (empty? (mfa/sessions common))))
          (is (false? (live? runtime common (:token common))))
          (is (true? (only-session? holder (:credential holder) (:token holder))))
          (is (true? (live? runtime holder (:token holder))))
          (is (= (:generations before) (:generations (controls world)))))
        (testing "o realm novo herda a exigência: senha certa não basta, inscrito entra forte"
          (is (= 1 (visible)))
          (let [account (member! admin realm-id "posterior")
                proof (proven runtime account)]
            (is (true? (some? proof)) "a senha confere")
            (is (true? (= :account-unavailable (issue! runtime account proof))))
            (is (true? (empty? (mfa/sessions account))))
            (let [factor (enroll! world account)
                  token (strong-login! world account factor)]
              (is (true? (only-session? account (:credential factor) token)))
              (is (true? (live? runtime account token)))))))
      (finally (some-> @attempt future-cancel)))))

(deftest a-new-realm-and-the-installation-tightening-serialize-in-both-directions
  ;; Um só safely: se o primeiro cenário lançar, o segundo não começa.
  (safely
   (fn []
     (testing "a criação aberta segura o aperto"
       (with-installation
         (fn [world]
           ;; No banco deste cenário e antes de qualquer future: o migrate! real, sob o login de migração, perde a
           ;; trigger no mesmo comando que roda a fronteira final. A transação inteira tem de voltar.
           (testing "a fronteira final exige a trava de criação"
             (with-open [migrator (delegation/connect "MIGRATION")]
               (let [boundary @#'migrations/boundary-check
                     state (fn []
                             {:trigger (it/independent-query
                                        (str "SELECT t.oid::bigint AS id, (t.tgrelid = to_regclass('public.realms') "
                                             "AND t.tgfoid = to_regprocedure('idp_api.lock_realm_creation()') "
                                             "AND t.tgtype = 6 AND t.tgnargs = 0 AND t.tgenabled = 'A' "
                                             "AND t.tgqual IS NULL AND NOT t.tgisinternal) AS active "
                                             "FROM pg_trigger t WHERE t.tgname = 'realms_installation_creation_lock'"))
                              ;; O vínculo do bootstrap permite SET sem herdar; grant direto não pode sobrar.
                              :reach (it/independent-query
                                      (str "SELECT pg_has_role('idp_migrator', 'idp_api_owner', 'SET') AS can_set, "
                                           "pg_has_role('idp_migrator', 'idp_api_owner', 'USAGE') AS inherits, "
                                           "has_schema_privilege('idp_migrator', 'idp_api', 'USAGE, CREATE') "
                                           "AS reaches_schema, has_function_privilege('idp_migrator', "
                                           "'idp_api.lock_realm_creation()', 'EXECUTE') AS reaches_function, "
                                           "EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a "
                                           "WHERE n.nspname = 'idp_api' AND a.grantee = 'idp_migrator'::regrole) "
                                           "AS schema_grant, EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a "
                                           "WHERE p.oid = to_regprocedure('idp_api.lock_realm_creation()') "
                                           "AND a.grantee = 'idp_migrator'::regrole) AS function_grant"))})
                     ;; Um is reprovado não interrompe: sem o controle, nem a injeção nem os futures começam.
                     require! (fn [held]
                                (when-not (is (= (zipmap (keys held) (repeat true)) held))
                                  (throw (ex-info "Controle da fronteira reprovado" {:code :boundary-control}))))
                     before (state)]
                 (require! {:target (= [{:database database :login "idp_migrator"}]
                                       (delegation/query migrator (str "SELECT current_database() AS database, "
                                                                       "session_user::text AS login")))
                            :trigger (= [true] (mapv :active (:trigger before)))
                            :reach (= [{:can_set true :inherits false :reaches_schema false :reaches_function false
                                        :schema_grant false :function_grant false}]
                                      (:reach before))})
                 (let [[sqlstate reason]
                       (with-redefs-fn {#'migrations/boundary-check
                                        #(str "DROP TRIGGER realms_installation_creation_lock ON public.realms;\n"
                                              (boundary))}
                         (fn []
                           (try
                             (migrations/migrate! migrator)
                             [:applied]
                             (catch PSQLException refusal
                               [(.getSQLState refusal) (some-> (.getServerErrorMessage refusal) .getMessage)]))))
                       after (state)]
                   (require! {:sqlstate (= "42501" sqlstate)
                              :reason (= (str "idp_api: fronteira incompatível após criar os objetos: "
                                              "gatilho de criação de realm ausente ou não ativo por statement")
                                         reason)
                              :trigger (= (:trigger before) (:trigger after))
                              :reach (= (:reach before) (:reach after))})))))
           (creation-holds-tightening! world))))
     (testing "o aperto aberto segura a criação"
       (with-installation tightening-holds-creation!)))))

(deftest installation-tightening-serializes-refresh-and-code-redemption
  (safely #(with-exclusive-database oauth/check-grants!)))

(deftest application-and-client-requirements-reach-silent-consent-code-and-refresh
  (safely #(with-exclusive-database target/check-target!)))
