(ns poc-idp.installation-admin-test
  "Fundação do mandato de instalação e suas fronteiras com a administração de realm."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.installation :as installation]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.mfa-login-integration-test :as mfa-login]
            [poc-idp.mfa-operator :as mfa-operator]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.sql SQLException]
           [java.util UUID]))

;; Inscrição e login reais, com os auxiliares do cenário de login com segundo fator.
(def ^:private safely @#'mfa-login/safely)
(def ^:private with-stack @#'mfa-login/with-stack)
(def ^:private confirmed-factor! @#'mfa-login/confirmed-factor!)
(def ^:private common-login! @#'mfa-login/common-login!)
(def ^:private session-cookie @#'mfa-login/session-cookie)
(def ^:private set-policy! @#'mfa-login/set-policy!)
(def ^:private answer @#'mfa-login/answer)

(defn- account! [ds realm label]
  (let [suffix (str (UUID/randomUUID))
        email (str label "-" suffix "@example.test")
        password (str "Synthetic-installation-" suffix "!")
        id (:id (auth/provision! ds realm email (.toCharArray password)))]
    {:realm realm :id id :email email :password password}))

(defn- cli-data [result]
  (get-in result [:json "data"]))

(defn- safe-account-state [realm user]
  {:account (first (it/independent-query
                    "SELECT id, realm_id, email, active, auth_epoch FROM public.realm_users WHERE realm_id=? AND id=?"
                    realm user))
   :session-count (:count (first (it/independent-query
                                  "SELECT count(*) AS count FROM public.realm_sessions WHERE realm_id=? AND user_id=?"
                                  realm user)))})

(defn- password-session
  "O token da sessão nova por senha, ou o código da recusa. Só entra em asserção como booleano."
  [runtime-ds account]
  (try (delegation/login runtime-ds account)
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn- session-hashes [{:keys [realm id]}]
  (set (map :token (it/independent-query
                    "SELECT encode(token_hash, 'hex') AS token FROM public.realm_sessions WHERE realm_id=? AND user_id=?"
                    realm id))))

(defn- seed-password-session!
  "Sessão só de senha como a que existiria antes da V032, gravada como manutenção pelo superusuário da fixture."
  [{:keys [realm id]}]
  (with-open [root (delegation/superuser)]
    (jdbc/execute-one! root [(str "INSERT INTO public.realm_sessions (token_hash, realm_id, user_id, idle_expires_at, "
                                  "absolute_expires_at) VALUES (?, ?, ?, now() + interval '30 minutes', "
                                  "now() + interval '8 hours')")
                             (mfa/random-bytes 32) realm id])))

(defn- as-mfa
  "A conta desta fixture com as chaves que os auxiliares de inscrição esperam."
  [{:keys [realm id] :as account}]
  (assoc account :realm-id realm :user-id id))

(defn- enroll!
  "Autorização emitida agora pelo operador da fixture e inscrição pelo adaptador real."
  [admin runtime verifier {:keys [realm id] :as account}]
  (let [authorization (:authorization (enrollment/authorize! admin realm id :enrollment (UUID/randomUUID)))]
    (confirmed-factor! runtime verifier (as-mfa account) authorization)))

(defn- weak-sessions [realm]
  (:count (first (it/independent-query
                  "SELECT count(*) AS count FROM public.realm_sessions WHERE realm_id=? AND mfa_credential_id IS NULL"
                  realm))))

(defn- live? [runtime-ds {:keys [realm]} token]
  (some? (auth/session-user runtime-ds realm token)))

(defn- policy-events [operator]
  (:count (first (delegation/query operator "SELECT count(*) AS count FROM idp_installation.login_policy_events"))))

(defn- lose-policy-response!
  "Roda o comando real e perde só a resposta da chamada da política, depois de ela voltar do banco em autocommit."
  [arguments]
  (let [execute jdbc/execute-one!
        policy @#'mfa-operator/policy-command
        calls (atom [])]
    (with-redefs [jdbc/execute-one! (fn [connectable statement & options]
                                      (let [row (apply execute connectable statement options)]
                                        (when (= policy (first statement))
                                          (swap! calls conj {:correlation (peek statement) :row row})
                                          (throw (SQLException. "resposta perdida" "08006")))
                                        row))]
      {:failure (try (cli/execute arguments) nil
                     (catch clojure.lang.ExceptionInfo exception exception))
       :calls @calls})))

(defn- master-policy!
  "Depois do mandato: titular sem fator, inscrição dele, resposta perdida e soma das políticas de realm e master.
  Termina com as duas relaxadas."
  [admin runtime verifier {:keys [master-id holder control other]}]
  (let [realm (:realm holder)
        peer (account! admin realm "inscrito")
        _ (enroll! admin runtime verifier peer)
        weak-before-rejections (weak-sessions realm)]
    (testing "V032: titular sem fator impede endurecer pelos dois alvos, mesmo com outra conta inscrita"
      (is (nil? (mfa/factor (as-mfa holder))))
      (is (some? (mfa/factor (as-mfa peer))))
      (is (= (answer "rejected" false 0) (set-policy! admin "master" master-id true)))
      (is (= (answer "rejected" false 0) (set-policy! admin "realm" realm true)))
      (is (= (answer "rejected" false 0) (set-policy! admin "master" (UUID/randomUUID) true))
          "UUID que não é o da instalação")
      (is (= weak-before-rejections (weak-sessions realm))))
    (let [{:keys [credential code clock]} (enroll! admin runtime verifier holder)
          app (server/handler runtime "https://idp.example.test" true nil nil nil verifier clock)
          strong-token (session-cookie (common-login! app (as-mfa holder) code) (as-mfa holder))
          control-token (password-session runtime control)
          weak-before (weak-sessions realm)
          other-before (session-hashes other)]
      (testing "V032: a autorização posterior ao mandato inscreve o titular, que entra forte"
        (is (true? (string? strong-token)))
        (is (true? (= [credential] (mapv :mfa_credential_id (mfa/sessions (as-mfa holder)))))))
      (is (true? (live? runtime control control-token)))
      (is (pos? weak-before))
      (with-open [operator (delegation/connect "OPERATOR")]
        (let [events-before (policy-events operator)
              {:keys [failure calls]} (lose-policy-response!
                                       ["mfa" "policy" "master" (str master-id) "require"])
              {:keys [correlation row]} (first calls)
              data (ex-data failure)
              report (#'cli/failure-report failure)]
          (testing "V032: resposta perdida depois do commit fica desconhecida, sem repetição"
            (is (= 1 (count calls)))
            (is (= (answer "applied" true weak-before) [row]) "o banco tinha respondido")
            (is (= [:mfa-policy-unknown "unknown"] [(:code data) (:state data)]))
            (is (= [5 "commit_unknown" "unknown"]
                   [(:exit report) (get-in report [:values "error" "code"]) (get-in report [:values "data" "state"])]))
            (is (= correlation (:operation-correlation data)))
            (is (= (str correlation) (get-in report [:values "correlation"]))))
          (testing "um só evento com a correlação, lido pelo operador em conexão própria"
            (is (= (inc events-before) (policy-events operator)))
            (is (= [{:scope "master" :target_id master-id :required true :result "applied" :changed true
                     :sessions_removed weak-before}]
                   (delegation/query operator
                                     (str "SELECT scope, target_id, required, result, changed, sessions_removed "
                                          "FROM idp_installation.login_policy_events WHERE correlation = ?")
                                     correlation))))))
      (testing "as sessões fracas do realm master saem; a forte e o outro realm ficam"
        (is (zero? (weak-sessions realm)))
        (is (false? (live? runtime control control-token)))
        (is (true? (live? runtime holder strong-token)))
        (is (true? (and (seq other-before) (= other-before (session-hashes other))))))
      (testing "V032: realm e master se somam na mesma conta sem fator"
        (let [refused? #(and (= :account-unavailable (password-session runtime control))
                             (empty? (session-hashes control)))]
          (is (true? (refused?)) "só o master")
          (is (= (answer "applied" true 0) (set-policy! admin "realm" realm true)))
          (is (= (answer "applied" true 0) (set-policy! admin "master" master-id false)))
          (is (true? (refused?)) "relaxado o master, o realm mantém")
          (is (= (answer "applied" true 0) (set-policy! admin "master" master-id true)))
          (is (= (answer "applied" true 0) (set-policy! admin "realm" realm false)))
          (is (true? (refused?)) "relaxado o realm, o master mantém")
          (is (= (answer "applied" true 0) (set-policy! admin "master" master-id false)))
          (let [fresh (password-session runtime control)]
            (is (true? (and (string? fresh) (live? runtime control fresh))) "relaxados os dois, só sessão nova")
            (is (false? (live? runtime control control-token)) "a anterior não volta")))))))

(defn- waiter-pid [blocking-pid]
  (loop [attempt 0]
    (or (:pid (first (it/independent-query
                      "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND ? = ANY(pg_blocking_pids(pid)) ORDER BY backend_start DESC LIMIT 1"
                      blocking-pid)))
        (when (< attempt 300)
          (Thread/sleep 10)
          (recur (inc attempt))))))

(deftest installation-master-authorization-recovery-and-reapplication
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [realm-id (:id (realms/create! admin-ds (str "Master " (UUID/randomUUID))))
          owner (account! admin-ds realm-id "titular")
          successor (account! admin-ds realm-id "sucessor")
          delegate (account! admin-ds realm-id "delegado")
          control (account! admin-ds realm-id "comum")
          other-realm (:id (realms/create! admin-ds (str "Outro realm " (UUID/randomUUID))))
          other (account! admin-ds other-realm "isolado")
          application-id (:id (applications/create! admin-ds (str realm-id) "Console dedicado" (str (:id owner))))
          redirect "https://console.example.test/callback"
          client-id (:id (clients/create! admin-ds (str realm-id) (str application-id) redirect))
          _ (doseq [account [owner successor]]
              (access/grant! admin-ds (str realm-id) (str application-id) (str (:id account))))
          repeated-grant (access/grant! admin-ds (str realm-id) (str application-id) (str (:id successor)))
          _ (auth/operator-write! admin-ds realm-id (:id delegate) "grant_admin")
          owner-token (delegation/login runtime-ds owner)
          successor-token (delegation/login runtime-ds successor)
          delegate-token (delegation/login runtime-ds delegate)
          owner-before (:auth_epoch (:account (safe-account-state realm-id (:id owner))))
          successor-before (:auth_epoch (:account (safe-account-state realm-id (:id successor))))
          no-authority (it/cli-with it/grants-without-membership "master" "initialize" (str realm-id)
                                    (str application-id) (str client-id) redirect (str (:id owner)))
          preinit-master-count (:count (first (it/independent-query
                                               "SELECT count(*) AS count FROM idp_installation.master")))
          wrong-callback (it/cli-with it/alternative-operator "master" "initialize" (str realm-id)
                                      (str application-id) (str client-id) "https://console.example.test/other"
                                      (str (:id owner)))
          initialized (it/cli-with it/alternative-operator "master" "initialize" (str realm-id)
                                   (str application-id) (str client-id) redirect (str (:id owner)))
          master-id (get (cli-data initialized) "master_id")]
      (testing "somente a ordem explícita do operador cria mandato e as tentativas antigas são invalidadas"
        (is (str/includes? (slurp (io/resource "fixtures/api-bootstrap.sql"))
                           "CREATE SCHEMA IF NOT EXISTS idp_installation AUTHORIZATION idp_migrator;\nREVOKE ALL ON SCHEMA idp_installation FROM PUBLIC;"))
        (is (not (str/includes? (slurp (io/resource "migrations/V028__installation_master.sql"))
                                "CREATE SCHEMA idp_installation")))
        (is (not= 0 (:status no-authority)))
        (is (not= 0 (:status wrong-callback)))
        (is (= 1 (:count (first (it/independent-query
                                 "SELECT count(*) AS count FROM idp_installation.events WHERE action='initialize' AND result='rejected'")))))
        (is (zero? preinit-master-count) "ter acesso ao console, mesmo com grant repetido, não promove")
        (is (false? (:changed repeated-grant)) "o grant repetido mantém vínculo efetivo")
        (is (= 0 (:status initialized)) (:stderr initialized))
        (is (uuid? (UUID/fromString master-id)))
        (is (= (+ owner-before 1) (:auth_epoch (:account (safe-account-state realm-id (:id owner)))))
            "initialize avança a geração de autenticação")
        (is (nil? (auth/session-user runtime-ds realm-id owner-token))
            "a sessão anterior ao início deixou de valer"))
      (testing "V032: o titular sem fator não abre sessão por senha; delegado local e vínculo ao console seguem"
        (let [refused (password-session runtime-ds owner)]
          (is (true? (= :account-unavailable refused)))
          (is (empty? (session-hashes owner))))
        (is (true? (string? (password-session runtime-ds delegate))) "delegado local, sem mandato")
        (is (true? (string? (password-session runtime-ds successor))) "só o vínculo ao console não exige"))
      (testing "listagem, total, pesquisa, detalhe e suspensão do delegado ocultam o titular"
        (let [page (auth/delegated-list runtime-ds realm-id delegate-token
                                        {:search (:email owner) :limit 20 :offset 0})
              common (auth/delegated-list runtime-ds realm-id delegate-token
                                          {:search (:email control) :limit 20 :offset 0})
              before-control (safe-account-state realm-id (:id control))]
          (is (= {:users [] :total 0 :limit 20 :offset 0} page))
          (is (= [(:id control)] (mapv :id (:users common))))
          (is (= 1 (:total common)))
          (is (= :not-found (try (auth/delegated-get runtime-ds realm-id delegate-token (str (:id owner)))
                                 (catch clojure.lang.ExceptionInfo e (:code (ex-data e))))))
          (is (= :not-found (try (auth/delegated-write! runtime-ds realm-id delegate-token (str (:id owner))
                                                        "suspend" (UUID/randomUUID))
                                 (catch clojure.lang.ExceptionInfo e (:code (ex-data e))))))
          (is (= before-control (safe-account-state realm-id (:id control))) "a conta comum não é alterada")
          (is (some #(= (:id owner) (:id %)) (auth/list-users admin-ds realm-id))
              "a lista do operador SQL continua mostrando o titular")
          (is (= (:id owner) (:id (auth/get-user admin-ds realm-id (str (:id owner)))))
              "o detalhe do operador SQL continua mostrando o titular")))
      (testing "recovery aceita grant repetido e invalida sessão do titular atual e do novo"
        (let [recovered (it/cli-with it/alternative-operator "master" "recover" master-id (str (:id successor)))]
          (is (= 0 (:status recovered)) (:stderr recovered))
          (is (= (+ successor-before 1) (:auth_epoch (:account (safe-account-state realm-id (:id successor)))))
              "a geração antiga do novo titular foi invalidada")
          (is (zero? (:session-count (safe-account-state realm-id (:id owner)))))
          (is (zero? (:session-count (safe-account-state realm-id (:id successor)))))
          (is (nil? (auth/session-user runtime-ds realm-id successor-token)))
          (is (= (:id successor) (:administrator_user_id
                                  (first (it/independent-query
                                          "SELECT administrator_user_id FROM idp_installation.master WHERE id=?"
                                          (UUID/fromString master-id)))))))
        (testing "V032: a exigência acompanha o titular vigente"
          (let [refused (password-session runtime-ds successor)]
            (is (true? (= :account-unavailable refused)))
            (is (empty? (session-hashes successor))))
          (is (true? (string? (password-session runtime-ds owner))) "quem deixou de ser titular volta à regra comum")))
      (testing "perda do predicado após a instalação falha fechada para escrita delegada"
        (let [control-before (safe-account-state realm-id (:id control))]
          (jdbc/execute! migration-ds ["DROP FUNCTION idp_installation.is_installation_admin(uuid, uuid)"])
          (is (= :not-found (try (auth/delegated-write! runtime-ds realm-id delegate-token (str (:id control))
                                                        "suspend" (UUID/randomUUID))
                                 (catch clojure.lang.ExceptionInfo e (:code (ex-data e))))))
          (is (= control-before (safe-account-state realm-id (:id control))))
          (is (:applied (migrations/migrate! migration-ds)) "a reaplicação recompõe o predicado")))
      (testing "migrate reaplicado com master populado preserva a instalação e outras fixtures"
        (let [_ (is (true? (every? #(string? (password-session runtime-ds %)) [control other])))
              untouched [delegate control other]
              sessions-before (mapv session-hashes untouched)
              ;; Depois das leituras acima: a única sessão fraca de titular que a reaplicação tem a retirar.
              _ (seed-password-session! successor)
              _ (is (= 1 (count (session-hashes successor))))
              successor-epoch (:auth_epoch (:account (safe-account-state realm-id (:id successor))))
              master-before (first (it/independent-query
                                    "SELECT id, realm_id, console_application_id, console_client_id, console_redirect_uri, administrator_user_id FROM idp_installation.master"))
              other-before (safe-account-state other-realm (:id other))]
          (is (some #(= "migrations/V028__installation_master.sql" %) migrations/migrations))
          (let [events-before (:count (first (it/independent-query
                                              "SELECT count(*) AS count FROM idp_installation.events")))
                privileges-sql (str "SELECT has_schema_privilege('idp_operator', 'idp_installation', 'USAGE') AS operator_usage, "
                                    "has_function_privilege('idp_operator', 'idp_installation.change_mandate(text, uuid, uuid, uuid, uuid, text, uuid, uuid)', 'EXECUTE') AS operator_mandate, "
                                    "has_table_privilege('idp_operator', 'idp_installation.events', 'SELECT') AS operator_events, "
                                    "has_column_privilege('idp_operator', 'idp_installation.master', 'administrator_user_id', 'SELECT') AS operator_target, "
                                    "has_column_privilege('idp_operator', 'idp_installation.master', 'console_redirect_uri', 'SELECT') AS operator_callback, "
                                    "has_table_privilege('idp_runtime', 'idp_installation.events', 'SELECT') AS runtime_events, "
                                    "has_function_privilege('idp_runtime', 'idp_installation.change_mandate(text, uuid, uuid, uuid, uuid, text, uuid, uuid)', 'EXECUTE') AS runtime_mandate, "
                                    "has_schema_privilege('idp_api_owner', 'idp_installation', 'USAGE') AS api_owner_usage, "
                                    "has_function_privilege('idp_api_owner', 'idp_installation.is_installation_admin(uuid, uuid)', 'EXECUTE') AS api_owner_predicate, "
                                    "has_table_privilege('idp_api_owner', 'idp_installation.master', 'SELECT') AS api_owner_master, "
                                    "has_function_privilege('idp_migrator', 'idp_installation.change_mandate(text, uuid, uuid, uuid, uuid, text, uuid, uuid)', 'EXECUTE') AS owner_mandate")
                privileges-before (first (it/independent-query privileges-sql))]
            (is (= {:operator_usage true
                    :operator_mandate true
                    :operator_events true
                    :operator_target true
                    :operator_callback false
                    :runtime_events false
                    :runtime_mandate false
                    :api_owner_usage true
                    :api_owner_predicate true
                    :api_owner_master false
                    :owner_mandate true}
                   privileges-before)
                "cada papel mantém somente a projeção e a operação esperadas")
            (is (= {:migrations (mapv #(last (str/split % #"/")) migrations/migrations) :applied true}
                   (migrations/migrate! migration-ds)))
            (is (= events-before (:count (first (it/independent-query
                                                 "SELECT count(*) AS count FROM idp_installation.events"))))
                "reaplicação não altera a trilha")
            (is (= privileges-before (first (it/independent-query privileges-sql)))
                "reaplicação preserva privilégios efetivos")
            (is (= master-before (first (it/independent-query
                                         "SELECT id, realm_id, console_application_id, console_client_id, console_redirect_uri, administrator_user_id FROM idp_installation.master"))))
            (is (= other-before (safe-account-state other-realm (:id other)))
                "reaplicação preserva outra conta sem comparar valores de sessão")
            (is (empty? (session-hashes successor)) "V032: a sessão só de senha legada do titular sai")
            (is (true? (every? seq sessions-before)))
            (is (true? (= sessions-before (mapv session-hashes untouched))) "as demais sessões ficam")
            (is (= successor-epoch (:auth_epoch (:account (safe-account-state realm-id (:id successor)))))))))
      (testing "a revoke de vínculo que vence a trava impede recovery atrasado"
        (with-open [holder (delegation/connect "ADMIN")]
          (let [result (promise)
                recovery (atom nil)]
            (try
              (let [blocked? (jdbc/with-transaction [tx holder]
                               (auth/lock-realm! tx realm-id)
                               (let [holder-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                         {:builder-fn rs/as-unqualified-lower-maps}))
                                     _ (reset! recovery
                                               (future (deliver result
                                                                (try {:value (installation/recover! admin-ds master-id (:id owner))}
                                                                     (catch clojure.lang.ExceptionInfo e
                                                                       {:code (:code (ex-data e))})))))
                                     waiter (waiter-pid holder-pid)
                                     blocked? (and (integer? waiter)
                                                   (it/wait-for-blocked-backend migration-ds waiter holder-pid 1000))]
                                 (when blocked?
                                   (access/write! tx realm-id application-id (:id owner) "revoke" (UUID/randomUUID)))
                                 blocked?))]
                (is blocked? "recovery aguardou a trava antes da retirada")
                (let [settled (deref result 5000 ::timeout)]
                  (when (= ::timeout settled) (future-cancel @recovery))
                  (is (not= ::timeout settled) "recovery termina depois do commit da retirada")
                  (when (not= ::timeout settled)
                    (is (= :installation-rejected (:code settled)))
                    (is (= (:id successor) (:administrator_user_id
                                            (first (it/independent-query
                                                    "SELECT administrator_user_id FROM idp_installation.master WHERE id=?"
                                                    (UUID/fromString master-id)))))))))
              (finally
                (when (and @recovery (not (realized? @recovery)))
                  (future-cancel @recovery)))))))
      (safely
       (fn []
         (with-stack
           (fn [admin runtime verifier]
             (master-policy! admin runtime verifier
                             {:master-id (UUID/fromString master-id) :holder successor
                              :control control :other other}))))))))
