(ns poc-idp.operator-account-test
  "Conta pelo operador com a CLI real: ciclo de vida, auditoria, correlação e capacidade mínima."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as idp-cli]
            [poc-idp.db :as db]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.integration-test :refer [account-fixture! account-state alternative-operator await-signal! cli
                                              cli-with denied-without-data grants-without-membership
                                              independent-query]]
            [poc-idp.realms :as realms]
            [poc-idp.user-contract :as user-contract])
  (:import [java.sql DriverManager]
           [java.util UUID]))

(defn- event-records [realm-id user-id]
  (mapv (fn [record]
          (reduce #(update %1 %2 str) record [:id :realm_id :user_id :correlation]))
        (independent-query "SELECT id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? ORDER BY occurred_at"
                           realm-id user-id)))

(deftest operator-user-lifecycle-is-realm-scoped-audited-and-race-safe
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [suffix (str (UUID/randomUUID))
          email (str "ana-" suffix "@example.test")
          password (.toCharArray (str "Synthetic-lifecycle-" suffix "!"))
          realm-a (:id (realms/create! admin-ds (str "Lifecycle A " suffix)))
          realm-b (:id (realms/create! admin-ds (str "Lifecycle B " suffix)))
          ana-a (auth/provision! admin-ds realm-a email password)
          bruno-a (auth/provision! admin-ds realm-a (str "bruno-" suffix "@example.test")
                                   (.toCharArray (str "Synthetic-bruno-" suffix "!")))
          ana-b (auth/provision! admin-ds realm-b email (.toCharArray (str "Synthetic-b-" suffix "!")))
          realm-deactivated (realms/set-active! admin-ds (str realm-a) false)
          inactive-account-op (try (auth/set-user-active! admin-ds realm-a (:id ana-a) false)
                                   nil
                                   (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))
          realm-reactivated (realms/set-active! admin-ds (str realm-a) true)
          auth-a (auth/authenticate! runtime-ds realm-a email (.toCharArray (str "Synthetic-lifecycle-" suffix "!")))
          auth-bruno (auth/authenticate! runtime-ds realm-a (str "bruno-" suffix "@example.test")
                                         (.toCharArray (str "Synthetic-bruno-" suffix "!")))
          auth-b (auth/authenticate! runtime-ds realm-b email (.toCharArray (str "Synthetic-b-" suffix "!")))
          token-a (auth/issue-session! runtime-ds realm-a (:id ana-a) (:session_epoch auth-a) (:auth_epoch auth-a))
          token-bruno (auth/issue-session! runtime-ds realm-a (:id bruno-a) (:session_epoch auth-bruno) (:auth_epoch auth-bruno))
          token-b (auth/issue-session! runtime-ds realm-b (:id ana-b) (:session_epoch auth-b) (:auth_epoch auth-b))
          token-a-reserved (auth/issue-session! runtime-ds realm-a (:id ana-a) (:session_epoch auth-a) (:auth_epoch auth-a))
          epoch (fn [realm-id user-id] (get-in (account-state realm-id user-id) [:account :auth_epoch]))
          epoch-before (epoch realm-a (:id ana-a))
          neighbor-epochs [(epoch realm-a (:id bruno-a)) (epoch realm-b (:id ana-b))]
          sessions-valid-before (mapv #(:email (auth/session-user runtime-ds realm-a %)) [token-a token-a-reserved])
          old-generation-auth (promise)
          continue-auth (promise)
          verify-var #'password-hash-provider/verify-result
          verify-original @verify-var
          held? (atom false)
          auth-race (future
                      (with-redefs-fn {verify-var (fn [encoded chars rehash?]
                                                    (when (compare-and-set! held? false true)
                                                      (deliver old-generation-auth true)
                                                      (when-not (= :liberar (await-signal! continue-auth 10000 "liberação após reativar"))
                                                        (throw (ex-info "Barreira de autenticação abortada" {}))))
                                                    (verify-original encoded chars rehash?))}
                        #(auth/authenticate! runtime-ds realm-a email
                                             (.toCharArray (str "Synthetic-lifecycle-" suffix "!")))))]
      (try
        (is (= 2 (count (auth/list-users admin-ds realm-a))))
        (is (= :realm-unavailable inactive-account-op))
        (is (false? (:active realm-deactivated)))
        (is (true? (:active realm-reactivated)))
        (is (= 1 (count (auth/list-users admin-ds realm-b))))
        (is (= (:id ana-a) (:id (auth/get-user admin-ds realm-a email))))
        (is (= :not-found
               (try (auth/set-user-active! admin-ds realm-a (:id ana-b) false) nil
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
        (is (= true (:active (auth/get-user admin-ds realm-a (str (:id ana-a))))))
        (is (not= token-a token-a-reserved))
        (is (= [email email] sessions-valid-before) "duas sessões válidas antes da suspensão")
        (await-signal! old-generation-auth 5000 "autenticação capturou a geração")
        (let [suspended (auth/set-user-active! admin-ds realm-a (:id ana-a) false)
              event-id (:event_id suspended)]
          (is (= 2 (:sessions_revoked suspended)))
          (is (= [] (:sessions (account-state realm-a (:id ana-a)))) "as duas sessões foram revogadas")
          (is (false? (get-in suspended [:user :active])))
          (is (nil? (auth/session-user runtime-ds realm-a token-a))
              "sessão apresentada durante a suspensão é recusada")
          (is (= 0 (count (remove some? [(auth/session-user runtime-ds realm-b token-b)
                                         (auth/session-user runtime-ds realm-a token-bruno)])))
              "contas não alvo que perderam acesso: zero")
          (let [repeat-suspend (auth/set-user-active! admin-ds realm-a (:id ana-a) false)]
            (is (false? (:changed repeat-suspend)))
            (is (= 0 (:sessions_revoked repeat-suspend))))
          (is (nil? (auth/authenticate! runtime-ds realm-a email (.toCharArray (str "Synthetic-lifecycle-" suffix "!")))))
          (let [reactivated (auth/set-user-active! admin-ds realm-a (:id ana-a) true)]
            (is (true? (get-in reactivated [:user :active])))
            (is (nil? (auth/session-user runtime-ds realm-a token-a-reserved))
                "sessão reservada, reapresentada só após reativar, é recusada")
            (deliver continue-auth :liberar)
            (let [stale-auth (await-signal! auth-race 5000 "autenticação antiga concluída")
                  stale-result (try (auth/issue-session! runtime-ds realm-a (:id ana-a)
                                                         (:session_epoch stale-auth) (:auth_epoch stale-auth))
                                    :issued
                                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))]
              (is (= (:id ana-a) (:id stale-auth)))
              (is (= epoch-before (:auth_epoch stale-auth)))
              (is (= :account-unavailable stale-result) "pré-suspensão não emite token após reativação"))
            (let [fresh-auth (auth/authenticate! runtime-ds realm-a email
                                                 (.toCharArray (str "Synthetic-lifecycle-" suffix "!")))
                  fresh-token (auth/issue-session! runtime-ds realm-a (:id ana-a)
                                                   (:session_epoch fresh-auth) (:auth_epoch fresh-auth))
                  repeat-reactivation (auth/set-user-active! admin-ds realm-a (:id ana-a) true)]
              (is (= (+ 2 epoch-before) (:auth_epoch fresh-auth) (epoch realm-a (:id ana-a))))
              (is (some? (auth/session-user runtime-ds realm-a fresh-token)))
              (is (= (str "bruno-" suffix "@example.test") (:email (auth/session-user runtime-ds realm-a token-bruno))))
              (is (= email (:email (auth/session-user runtime-ds realm-b token-b))))
              (is (= neighbor-epochs [(epoch realm-a (:id bruno-a)) (epoch realm-b (:id ana-b))]))
              (is (false? (:changed repeat-reactivation)))
              (is (some? (auth/session-user runtime-ds realm-a fresh-token))
                  "repetir reativação não invalida sessão criada depois do login")
              (let [events (auth/list-user-events admin-ds realm-a)
                    event (auth/get-user-event admin-ds realm-a event-id)
                    audit-actor (:actor_role event)
                    runtime-user (auth/get-user runtime-ds realm-a email)
                    old-admin-user (System/getProperty "IDP_ADMIN_DATABASE_USER")
                    old-admin-password (System/getProperty "IDP_ADMIN_DATABASE_PASSWORD")
                    admin-like-connection (DriverManager/getConnection
                                           (System/getProperty "IDP_ADMIN_DATABASE_URL")
                                           "idp_admin_like" "synthetic-admin-like-only")]
                (is (= 4 (count events)))
                (is (= "suspend" (:action event)))
                (is (= 2 (:sessions_revoked event)))
                (is (= "idp_admin" audit-actor))
                (is (= "idp_admin" (:connection_role event)))
                (is (not-any? #(contains? event %) [:password_hash :token_hash :password :token]))
                (is (= (:id ana-a) (:id runtime-user)))
                (doseq [unprivileged-ds [runtime-ds admin-like-connection]]
                  (let [denied (try
                                 (with-redefs [db/datasource (fn [& _] unprivileged-ds)
                                               db/close! (fn [& _] nil)]
                                   (idp-cli/execute ["user" "list" (str realm-a)]))
                                 :allowed
                                 (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))]
                    (is (= :operator-required denied))))
                (let [admin-list (cli "user" "list" (str realm-a))
                      b-list (cli "user" "list" (str realm-b))
                      looked-up (cli "user" "get" (str realm-a) email)
                      queried-event (cli "user" "event" (str realm-a) (str event-id))]
                  (is (= 0 (:status admin-list)))
                  (is (= 2 (get-in admin-list [:json "data" "count"])))
                  (is (= 1 (get-in b-list [:json "data" "count"])))
                  (is (= (str (:id ana-a)) (get-in looked-up [:json "data" "id"])))
                  (is (= (str event-id) (get-in queried-event [:json "data" "id"]))))
                (try
                  (jdbc/execute! migration-ds ["REVOKE INSERT ON user_admin_events FROM idp_api_owner"])
                  (let [failed (try (auth/set-user-active! admin-ds realm-a (:id ana-a) false)
                                    nil
                                    (catch java.sql.SQLException exception exception))]
                    (is (= "42501" (.getSQLState failed)))
                    (is (true? (:active (auth/get-user admin-ds realm-a email))))
                    (is (some? (auth/session-user runtime-ds realm-a fresh-token))
                        "falha ao gravar auditoria reverteu suspensão e revogação"))
                  (finally
                    (jdbc/execute! migration-ds ["GRANT INSERT ON user_admin_events TO idp_api_owner"])))
                (.close ^java.sql.Connection admin-like-connection)
                (try
                  (System/setProperty "IDP_ADMIN_DATABASE_USER" "idp_cli_operator")
                  (System/setProperty "IDP_ADMIN_DATABASE_PASSWORD" "synthetic-cli-operator-only")
                  (let [command-result (cli "user" "suspend" (str realm-a) (str (:id ana-a)))
                        returned (get-in command-result [:json "data"])]
                    (is (= 0 (:status command-result)) (pr-str (:json command-result)))
                    (let [event-id-value (get returned "event_id")
                          event-result (auth/get-user-event admin-ds realm-a (UUID/fromString event-id-value))]
                      (is (some? event-id-value) "escrita sempre retorna event_id")
                      (is (= "idp_cli_operator" (:actor_role event-result)))
                      (is (= "idp_cli_operator" (:connection_role event-result)))
                      (is (= (UUID/fromString (get returned "correlation"))
                             (UUID/fromString (get-in command-result [:json "correlation"]))))
                      (is (= (:correlation event-result) (UUID/fromString (get returned "correlation"))))
                      (is (= (get returned "event_id") (str (:id event-result))))
                      (is (= (str realm-a) (str (:realm_id event-result))))
                      (is (= (:id ana-a) (:user_id event-result)))
                      (is (= "suspend" (:action event-result)))
                      (is (= "changed" (:result event-result)))))
                  (finally
                    (System/setProperty "IDP_ADMIN_DATABASE_USER" old-admin-user)
                    (System/setProperty "IDP_ADMIN_DATABASE_PASSWORD" old-admin-password)))))))
        (finally
          (deliver continue-auth :abort)
          (future-cancel auth-race))))))

(deftest account-write-links-envelope-record-and-two-queries
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email]} (account-fixture! admin-ds runtime-ds "Correlação A")
          realm (str realm-id)
          account (str user-id)
          other-realm (str (:id (realms/create! admin-ds (str "Correlação B " (UUID/randomUUID)))))
          url (System/getProperty "IDP_ADMIN_DATABASE_URL")
          ;; SET ROLE na abertura separa o ator SQL (current_user) do papel de conexão (session_user).
          operator (assoc alternative-operator "IDP_ADMIN_DATABASE_URL"
                          (str url (if (str/includes? url "?") "&" "?") "options=-c%20role%3Didp_operator"))]
      (doseq [[action active sessions] [["suspend" false 2] ["reactivate" true 0]]]
        (testing action
          (let [write (cli-with operator "user" action realm account)
                data (get-in write [:json "data"])
                event-id (get data "event_id")
                correlation (get data "correlation")
                expected {:id event-id :realm_id realm :user_id account
                          :actor_role "idp_operator" :connection_role "idp_cli_operator"
                          :actor_user_id nil :outcome "state_changed"
                          :action action :result "changed" :changed true
                          :sessions_revoked sessions :correlation correlation}]
            (is (= 0 (:status write)) (:stderr write))
            (is (= correlation (get-in write [:json "correlation"])) "envelope da escrita usa a correlação gravada")
            (is (= expected (peek (event-records realm-id user-id))) "registro persistido, lido à parte")
            (is (= [realm account active true sessions]
                   [(get data "realm_id") (get-in data ["user" "id"]) (get-in data ["user" "active"])
                    (get data "changed") (get data "sessions_revoked")]))
            (let [queries (vec (repeatedly 2 #(cli-with operator "user" "event" realm event-id)))
                  envelopes (mapv #(get-in % [:json "correlation"]) queries)]
              (doseq [query queries]
                (is (= 0 (:status query)) (:stderr query))
                (is (= expected (-> (get-in query [:json "data"]) (dissoc "occurred_at") (update-keys keyword)))
                    "data preserva correlação da escrita, evento e papéis"))
              (is (every? #(some? (parse-uuid %)) envelopes))
              (is (= 3 (count (set (conj envelopes correlation))))
                  "cada consulta tem correlação própria, distinta entre si e da escrita"))
            (let [listing (cli-with operator "user" "events" realm)]
              (is (= 0 (:status listing)) (:stderr listing))
              (is (not= correlation (get-in listing [:json "correlation"]))))
            (denied-without-data (cli-with operator "user" "event" other-realm event-id)
                                 "not_found" realm account email correlation "idp_cli_operator")))))))

(deftest example-reader-consumes-real-get-and-suspend-output
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email]} (account-fixture! admin-ds runtime-ds "Leitor")
          realm (str realm-id)
          account (str user-id)
          got (cli "user" "get" realm email)
          got-decision (user-contract/read-get (:stdout got))
          suspended (cli "user" "suspend" (:realm got-decision) (:user got-decision))
          repeated (cli "user" "suspend" (:realm got-decision) (:user got-decision))
          [first-record second-record] (event-records realm-id user-id)
          expected {:ok true :decision :suspended-now :realm realm :user account :active false
                    :changed true :sessions-revoked 2
                    :event (:id first-record) :correlation (:correlation first-record)}]
      (is (= [0 0 0] (mapv :status [got suspended repeated])))
      (is (= {:ok true :decision :suspend :realm realm :user account :active true} got-decision))
      (is (= expected (user-contract/read-suspend (:stdout suspended))))
      (is (= (assoc expected :decision :already-suspended :changed false :sessions-revoked 0
                    :event (:id second-record) :correlation (:correlation second-record))
             (user-contract/read-suspend (:stdout repeated))))
      (let [envelope (json/read-str (:stdout suspended))
            extended (-> envelope
                         (assoc-in ["data" "extension"] {"nested" {"optional" [true]}})
                         (assoc-in ["data" "user" "profile"] {"locale" "pt-BR"}))]
        (is (= expected (user-contract/read-suspend (json/write-str extended))))
        (doseq [[variant field] [[(update envelope "data" dissoc "changed") "data.changed"]
                                 [(assoc-in envelope ["data" "changed"] "true") "data.changed"]
                                 [(update envelope "data" dissoc "event_id") "data.event_id"]
                                 [(assoc-in envelope ["data" "event_id"] 42) "data.event_id"]]]
          (is (= [field (str "Campo de contrato ausente ou inválido: " field)]
                 (user-contract/contract-failure user-contract/read-suspend variant)))))
      (let [envelope (json/read-str (:stdout got))]
        (is (= got-decision (user-contract/read-get
                             (json/write-str (assoc-in envelope ["data" "extension"] {"nested" {"optional" true}})))))
        (doseq [[variant field] [[(update envelope "data" dissoc "id") "data.id"]
                                 [(assoc-in envelope ["data" "active"] "true") "data.active"]]]
          (is (= [field (str "Campo de contrato ausente ou inválido: " field)]
                 (user-contract/contract-failure user-contract/read-get variant))))))))

(deftest inactive-realm-hides-accounts-but-keeps-authorized-audit
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email password]} (account-fixture! admin-ds runtime-ds "Realm inativo")
          realm (str realm-id)
          account (str user-id)
          event-id (str (:event_id (auth/set-user-active! admin-ds realm-id user-id true)))
          reads [["user" "get" realm account] ["user" "get" realm email] ["user" "list" realm]]
          returns-data (fn []
                         (doseq [operator [{} alternative-operator]
                                 command reads]
                           (let [result (apply cli-with operator command)
                                 data (get-in result [:json "data"])
                                 returned (if (= "list" (second command)) (first (get data "users")) data)]
                             (is (= 0 (:status result)) (:stderr result))
                             (is (= [account email] [(get returned "id") (get returned "email")])))))]
      (returns-data)
      (is (= 0 (:status (cli "realm" "deactivate" realm))))
      (let [before (account-state realm-id user-id)]
        (doseq [operator [{} alternative-operator]
                command reads]
          (denied-without-data (apply cli-with operator command) "realm_unavailable" realm account email))
        (doseq [operator [{} alternative-operator]]
          (let [events (cli-with operator "user" "events" realm)
                event (cli-with operator "user" "event" realm event-id)]
            (is (= [0 0] [(:status events) (:status event)]))
            (is (= [event-id] (mapv #(get % "id") (get-in events [:json "data" "events"]))))
            (is (= event-id (get-in event [:json "data" "id"])))))
        (is (= before (account-state realm-id user-id))))
      (is (= 0 (:status (cli "realm" "activate" realm))))
      (returns-data)
      (testing "grants sobrepostos sem membership não autorizam"
        (is (= [{:member false :all_grants true}]
               (independent-query "SELECT pg_has_role('idp_admin_like', 'idp_operator', 'MEMBER') AS member, has_table_privilege('idp_admin_like', 'realms', 'SELECT') AND has_table_privilege('idp_admin_like', 'realm_users', 'SELECT') AND has_column_privilege('idp_admin_like', 'realm_users', 'active', 'UPDATE') AND has_column_privilege('idp_admin_like', 'realm_users', 'auth_epoch', 'UPDATE') AND has_column_privilege('idp_admin_like', 'realm_sessions', 'realm_id', 'SELECT') AND has_column_privilege('idp_admin_like', 'realm_sessions', 'user_id', 'SELECT') AND has_table_privilege('idp_admin_like', 'realm_sessions', 'DELETE') AND has_table_privilege('idp_admin_like', 'user_admin_events', 'SELECT') AND has_table_privilege('idp_admin_like', 'user_admin_events', 'INSERT') AS all_grants")))
        ;; A desativação do realm revogou as sessões; emite uma nova para haver o que preservar.
        (let [authenticated (auth/authenticate! runtime-ds realm-id email (.toCharArray password))
              _ (auth/issue-session! runtime-ds realm-id user-id
                                     (:session_epoch authenticated) (:auth_epoch authenticated))
              before (account-state realm-id user-id)]
          (is (true? (get-in before [:account :active])))
          (is (= 1 (count (:sessions before))))
          (doseq [command [["user" "get" realm account]
                           ["user" "get" realm email]
                           ["user" "suspend" realm account]]]
            (denied-without-data (apply cli-with grants-without-membership command)
                                 "operator_required" realm account email))
          (is (= before (account-state realm-id user-id)) "nenhum efeito"))))))

(deftest late-audit-insert-failure-rolls-back-suspension-through-the-cli
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-id user-id tokens]} (account-fixture! admin-ds runtime-ds "Auditoria tardia")
          realm (str realm-id)
          account (str user-id)
          before (account-state realm-id user-id)
          can-insert #(independent-query "SELECT has_table_privilege('idp_api_owner', 'user_admin_events', 'INSERT') AS can_insert")
          reached #(first (independent-query "SELECT is_called, last_value FROM public.fixture_audit_reached"))]
      (is (= [{:can_insert true}] (can-insert)))
      (try
        ;; Sequência não sofre rollback: registra que o INSERT foi atingido com UPDATE e DELETE já feitos.
        (jdbc/execute! migration-ds ["CREATE SEQUENCE public.fixture_audit_reached"])
        (jdbc/execute! migration-ds ["CREATE FUNCTION public.fixture_fail_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN IF EXISTS (SELECT 1 FROM realm_users WHERE id = NEW.user_id AND active = FALSE) AND NOT EXISTS (SELECT 1 FROM realm_sessions WHERE user_id = NEW.user_id) THEN PERFORM nextval('public.fixture_audit_reached'); END IF; RAISE EXCEPTION 'falha sintetica de auditoria'; END $$"])
        (jdbc/execute! migration-ds [(str "CREATE TRIGGER fixture_fail_audit BEFORE INSERT ON user_admin_events FOR EACH ROW WHEN (NEW.user_id = '"
                                          account "'::uuid) EXECUTE FUNCTION public.fixture_fail_audit()")])
        (is (false? (:is_called (reached))))
        (let [failed (cli "user" "suspend" realm account)]
          (is (= 5 (:status failed)))
          (is (= "" (:stdout failed)) "nenhum sucesso publicado")
          (is (false? (get-in failed [:json "ok"])))
          (is (= "database_error" (get-in failed [:json "error" "code"])))
          (is (not (contains? (:json failed) "data"))))
        (is (= {:is_called true :last_value 1} (reached)) "o INSERT da auditoria foi atingido")
        (is (= before (account-state realm-id user-id)) "estado, epoch, sessões e eventos preservados")
        (is (every? some? (mapv #(auth/session-user runtime-ds realm-id %) tokens)))
        (is (= [{:can_insert true}] (can-insert)))
        (finally
          (jdbc/execute! migration-ds ["DROP TRIGGER IF EXISTS fixture_fail_audit ON user_admin_events"])
          (jdbc/execute! migration-ds ["DROP FUNCTION IF EXISTS public.fixture_fail_audit()"])
          (jdbc/execute! migration-ds ["DROP SEQUENCE IF EXISTS public.fixture_audit_reached"])))
      (is (= [] (independent-query "SELECT tgname FROM pg_trigger WHERE tgname = 'fixture_fail_audit'")))
      (let [retried (cli "user" "suspend" realm account)]
        (is (= 0 (:status retried)) (:stderr retried))
        (is (= 2 (get-in retried [:json "data" "sessions_revoked"])))))))

(deftest operator-capability-alone-works-after-owner-bootstrap
  (let [database "poc_idp_bootstrap_test"
        main-url (System/getProperty "IDP_ADMIN_DATABASE_URL")
        url (str/replace main-url "/poc_idp_local_test" (str "/" database))
        superuser! (fn [target-url & statements]
                     (with-open [connection (DriverManager/getConnection target-url
                                                                         (System/getProperty "POC_IDP_SUPERUSER")
                                                                         (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))]
                       (mapv #(jdbc/execute! connection [%] {:builder-fn rs/as-unqualified-lower-maps}) statements)))
        query (fn [sql] (first (superuser! url sql)))
        ;; O dono concede o que falta sem transferir a posse de public ao migrador.
        bootstrap! #(superuser! url (-> (slurp "test/fixtures/grants.sql")
                                        (str/replace "poc_idp_local_test" database)
                                        (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" "")))
        owner "SELECT pg_get_userbyid(nspowner) = 'idp_migrator' AS owner_is_migrator, has_schema_privilege('idp_migrator', 'public', 'USAGE WITH GRANT OPTION') AS grantable, (SELECT rolsuper FROM pg_roles WHERE rolname = 'idp_migrator') AS superuser FROM pg_namespace WHERE nspname = 'public'"
        privileges "SELECT has_schema_privilege('idp_operator', 'public', 'USAGE') AS usage, has_schema_privilege('idp_operator', 'public', 'CREATE') AS create, (SELECT count(*) FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' AND a.grantee = 0) AS public_grants"
        on-database {"IDP_MIGRATION_DATABASE_URL" url "IDP_ADMIN_DATABASE_URL" url "IDP_RUNTIME_DATABASE_URL" url}
        operator (merge on-database alternative-operator)]
    (is (not= main-url url))
    (superuser! main-url (str "CREATE DATABASE " database))
    (try
      (superuser! url
                  "REVOKE ALL ON SCHEMA public FROM PUBLIC"
                  "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                  (slurp "test/fixtures/api-bootstrap.sql"))
      (testing "topologia: migrador não dono, sem repasse; login só com a capacidade"
        (let [migrated (cli-with on-database "migrate")]
          (is (= 0 (:status migrated)) (:stderr migrated)))
        (is (= [{:owner_is_migrator false :grantable false :superuser false}] (query owner)))
        (is (= [{:roles "idp_operator" :direct_grants 0}]
               (query "SELECT (SELECT string_agg(r.rolname, ',') FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid WHERE m.member = l.oid) AS roles, (SELECT count(*) FROM pg_shdepend d WHERE d.refobjid = l.oid AND d.deptype = 'a') AS direct_grants FROM pg_roles l WHERE l.rolname = 'idp_cli_operator'")))
        (is (= [{:usage false :create false :public_grants 0}] (query privileges))
            "o GRANT da V005 não teve efeito")
        (let [denied (cli-with operator "user" "events" (str (UUID/randomUUID)))]
          (is (= [5 "" "database_schema_error"]
                 [(:status denied) (:stdout denied) (get-in denied [:json "error" "code"])]))))
      (testing "o bootstrap do dono habilita a CLI sem ampliar privilégios"
        (bootstrap!)
        ;; Antes de qualquer novo migrate: a posse transferida faria o GRANT da V005 passar a valer.
        (is (= [{:usage true :create false :public_grants 0}] (query privileges)))
        (is (= [{:owner_is_migrator false :grantable false :superuser false}] (query owner))
            "o bootstrap não transfere public ao migrador")
        (let [realm (get-in (cli-with on-database "realm" "create" "Bootstrap") [:json "data" "id"])
              email "bootstrap@example.test"
              user-id (with-open [admin (DriverManager/getConnection url
                                                                     (System/getProperty "IDP_ADMIN_DATABASE_USER")
                                                                     (System/getProperty "IDP_ADMIN_DATABASE_PASSWORD"))]
                        (str (:id (auth/provision! admin realm email (.toCharArray "Synthetic-bootstrap-pass!")))))
              run (fn [& args]
                    (let [result (apply cli-with operator "user" args)]
                      (is (= 0 (:status result)) (:stderr result))
                      (get-in result [:json "data"])))]
          (is (= user-id (get (run "get" realm email) "id")))
          (is (= 1 (get (run "list" realm) "count")))
          (let [suspended (run "suspend" realm user-id)]
            (is (= "idp_cli_operator" (get (run "event" realm (get suspended "event_id")) "connection_role")))
            (is (false? (get-in suspended ["user" "active"]))))
          (is (true? (get-in (run "reactivate" realm user-id) ["user" "active"])))
          (is (= 2 (get (run "events" realm) "count")))
          (testing "mandato pela CLI na topologia mínima"
            (is (= "state_changed" (get (run "grant-admin" realm user-id) "outcome")))
            (is (= "state_changed" (get (run "revoke-admin" realm user-id) "outcome"))))
          (testing "reaplicar bootstrap e migrações preserva o acesso"
            (bootstrap!)
            (let [migrated (cli-with on-database "migrate")]
              (is (= 0 (:status migrated)) (:stderr migrated)))
            (is (= [{:usage true :create false :public_grants 0}] (query privileges)))
            (is (= 4 (get (run "events" realm) "count"))))
          (testing "sem vínculo continua negado e sem efeito"
            (let [state #(query "SELECT active, auth_epoch, (SELECT count(*) FROM user_admin_events) AS events FROM realm_users")
                  before (state)
                  without-link (merge on-database {"IDP_ADMIN_DATABASE_USER" (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                                                   "IDP_ADMIN_DATABASE_PASSWORD" (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")})]
              (doseq [command [["user" "get" realm user-id] ["user" "suspend" realm user-id]]]
                (denied-without-data (apply cli-with without-link command) "operator_required" realm user-id email))
              (is (= before (state)))))))
      (finally
        (superuser! main-url (str "DROP DATABASE " database " WITH (FORCE)"))))))
