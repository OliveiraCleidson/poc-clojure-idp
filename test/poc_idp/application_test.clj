(ns poc-idp.application-test
  "APP-01 e TEN-06: aplicação do realm e responsável. Usa o mesmo contêiner e as mesmas fixtures da integração."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.applications :as applications]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]
           [org.postgresql.util PSQLException]))

(defn- persisted [realm-id]
  {:applications (it/independent-query "SELECT id, name, responsible_user_id FROM applications WHERE realm_id = ? ORDER BY created_at, id" realm-id)
   :registrations (it/independent-query "SELECT application_id, actor_role, connection_role, correlation FROM application_registrations WHERE realm_id = ? ORDER BY occurred_at" realm-id)})

(def ^:private nothing {:applications [] :registrations []})

(defn violation
  "SQLSTATE e constraint informados pelo servidor, ou nil se o comando passar."
  [f]
  (try (f) nil
       (catch PSQLException exception
         [(.getSQLState exception) (some-> (.getServerErrorMessage exception) .getConstraint)])))

(defn authority [realm-id user-id]
  [(it/account-state realm-id user-id)
   (it/independent-query "SELECT user_id FROM realm_administrators WHERE realm_id = ?" realm-id)])

(deftest operator-registers-and-reads-an-application-through-the-cli
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email]} (it/account-fixture! admin-ds runtime-ds "Aplicação")
          realm (str realm-id)
          account (str user-id)
          before (authority realm-id user-id)
          created (it/cli-with it/alternative-operator "app" "create" realm "Portal sintético" account)
          data (get-in created [:json "data"])
          application-id (parse-uuid (str (get data "id")))
          correlation (parse-uuid (str (get data "correlation")))]
      (is (= 0 (:status created)) (:stderr created))
      (is (= (str correlation) (get-in created [:json "correlation"])) "envelope usa a correlação gravada")
      (is (= [realm "Portal sintético" {"id" account "email" email "active" true}]
             [(get data "realm_id") (get data "name") (get data "responsible")]))
      (is (= {:applications [{:id application-id :name "Portal sintético" :responsible_user_id user-id}]
              :registrations [{:application_id application-id :actor_role "idp_cli_operator"
                               :connection_role "idp_cli_operator" :correlation correlation}]}
             (persisted realm-id)))
      (let [got (it/cli "app" "get" realm (str application-id))]
        (is (= 0 (:status got)) (:stderr got))
        (is (= (dissoc data "correlation") (get-in got [:json "data"])))
        (is (not= (str correlation) (get-in got [:json "correlation"])) "consulta tem correlação própria"))
      (is (= before (authority realm-id user-id)) "responsável não ganha mandato, sessão, geração nem evento de conta"))))

(deftest application-refusals-leave-no-effect-and-do-not-reveal-other-realms
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id email]} (it/account-fixture! admin-ds runtime-ds "Aplicação A")
          other (it/account-fixture! admin-ds runtime-ds "Aplicação B")
          suspended (d/account! admin-ds realm-id "suspensa")
          _ (is (= 0 (:status (it/cli "user" "suspend" (str realm-id) (str (:id suspended))))))
          realm (str realm-id)
          account (str user-id)
          other-realm (str (:realm-id other))
          create (fn [realm responsible] (it/cli "app" "create" realm "Recusada" (str responsible)))]
      (testing "papel sem membership, mesmo com grants de conta"
        (it/denied-without-data (it/cli-with it/grants-without-membership "app" "create" realm "Recusada" account)
                                "operator_required" realm account)
        (it/denied-without-data (it/cli-with it/grants-without-membership "app" "get" realm (str (UUID/randomUUID)))
                                "operator_required" realm))
      (testing "responsável ausente, de outro realm ou suspenso"
        (it/denied-without-data (create realm (UUID/randomUUID)) "not_found" realm)
        (it/denied-without-data (create realm (:user-id other)) "not_found" realm (str (:user-id other)) (:email other))
        (it/denied-without-data (create realm (:id suspended)) "account_unavailable" realm (:email suspended)))
      (is (= nothing (persisted realm-id)) "nenhuma recusa grava aplicação nem auditoria")
      (let [application-id (str (:id (applications/create! admin-ds realm "Portal A" account)))
            after-create (persisted realm-id)]
        (testing "aplicação de outro realm responde como inexistente"
          (let [crossed (it/cli "app" "get" other-realm application-id)
                absent (it/cli "app" "get" other-realm (str (UUID/randomUUID)))
                public #(vector (:status %) (:stdout %) (dissoc (:json %) "timestamp" "correlation"))]
            (it/denied-without-data crossed "not_found" application-id realm account email "Portal A")
            (is (= (public absent) (public crossed)))))
        (testing "realm desativado ou ausente"
          (realms/set-active! admin-ds realm false)
          (it/denied-without-data (create realm account) "realm_unavailable" realm account email)
          (it/denied-without-data (it/cli "app" "get" realm application-id)
                                  "realm_unavailable" application-id email "Portal A")
          (it/denied-without-data (create (str (UUID/randomUUID)) account) "realm_unavailable" account)
          (is (= after-create (persisted realm-id))))
        (is (= nothing (persisted (:realm-id other))))))))

(deftest application-registration-rolls-back-when-the-audit-fails
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds "Aplicação sem auditoria")
          realm (str realm-id)
          account (str user-id)]
      (try
        (jdbc/execute! migration-ds ["ALTER TABLE application_registrations ADD CONSTRAINT fixture_no_audit CHECK (FALSE) NOT VALID"])
        (let [failed (it/cli "app" "create" realm "Sem auditoria" account)]
          (is (= [5 "" "database_error"] [(:status failed) (:stdout failed) (get-in failed [:json "error" "code"])])))
        (testing "a recusa vem da auditoria, depois do INSERT da aplicação"
          (let [failure (try (applications/create! admin-ds realm "Sem auditoria" account) nil
                             (catch java.sql.SQLException exception exception))]
            (is (str/includes? (str (some-> ^java.sql.SQLException failure .getMessage)) "fixture_no_audit"))))
        (is (= nothing (persisted realm-id)))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE application_registrations DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (is (= 0 (:status (it/cli "app" "create" realm "Com auditoria" account)))))))

(deftest application-tables-grant-only-the-operator-insert-and-read
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds "Aplicação SQL")
          other (it/account-fixture! admin-ds runtime-ds "Aplicação SQL externa")
          insert "INSERT INTO applications (id, realm_id, name, responsible_user_id) VALUES (?, ?, 'Direta', ?)"]
      (testing "o banco recusa aplicação sem auditoria e responsável de outro realm"
        (is (= ["23503" "applications_registration_fk"]
               (violation #(jdbc/execute! operator [insert (UUID/randomUUID) realm-id user-id]))))
        (is (= ["23503" "applications_responsible_fk"]
               (violation #(jdbc/execute! operator [insert (UUID/randomUUID) realm-id (:user-id other)])))))
      (testing "o operador não escolhe ator ou horário nem altera o que foi gravado"
        (doseq [statement ["INSERT INTO application_registrations (realm_id, application_id, actor_role, correlation) SELECT realm_id, id, 'x', id FROM applications WHERE FALSE"
                           "INSERT INTO application_registrations (realm_id, application_id, occurred_at, correlation) SELECT realm_id, id, now(), id FROM applications WHERE FALSE"
                           "UPDATE applications SET name = name WHERE FALSE"
                           "DELETE FROM applications WHERE FALSE"
                           "UPDATE application_registrations SET correlation = correlation WHERE FALSE"
                           "DELETE FROM application_registrations WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement)))
      (testing "runtime e login sem membership não leem nem escrevem"
        (doseq [role ["idp_runtime" "idp_admin_like"]
                table ["applications" "application_registrations"]]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege(?, ?, 'SELECT, INSERT, UPDATE') OR has_table_privilege(?, ?, 'DELETE') AS allowed"
                                       role table role table))
              (str role " " table)))
        ;; V026: a API pode atualizar apenas o nome da aplicação.
        (is (= [{:attname "name"}]
               (it/independent-query "SELECT attname FROM pg_attribute WHERE attrelid='applications'::regclass AND attnum>0 AND has_column_privilege('idp_api_owner','applications',attname,'UPDATE')")))
        (doseq [[table privileges] [["applications" "INSERT"]
                                    ["application_registrations" "SELECT, INSERT, UPDATE"]]]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege('idp_api_owner', ?, ?) OR has_table_privilege('idp_api_owner', ?, 'DELETE') AS allowed"
                                       table privileges table))
              (str "idp_api_owner " table))))
      (is (= nothing (persisted realm-id))))))

(deftest registration-waits-for-the-realm-lock-and-sees-the-committed-suspension
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "OPERATOR")
              observer (d/superuser)]
    (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds "Aplicação concorrente")]
      (.setAutoCommit holder false)
      (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
            _ (d/query holder "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, 'suspend', NULL, gen_random_uuid())"
                       realm-id user-id)
            attempt (future (try (applications/create! admin-ds (str realm-id) "Concorrente" (str user-id)) :created
                                 (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
            waiting? #(seq (d/query observer "SELECT pid FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))" holder-pid))
            deadline (+ (System/currentTimeMillis) 5000)]
        (try
          (is (loop []
                (cond (waiting?) true
                      (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
                      :else false))
              "o cadastro espera a trava do realm")
          (finally (.commit holder)))
        (is (= :account-unavailable (deref attempt 10000 :timeout)))
        (is (= nothing (persisted realm-id)))))))

;; Consultas e valores esperados saem do próprio roteiro, para o teste e o roteiro não divergirem.
(defn- ops-check-expectations []
  (let [script (slurp "scripts/ops-check.sh")
        unescape #(str/replace % "\\\"" "\"")
        quoted "\"((?:\\\\.|[^\"\\\\])*)\""
        check (fn [title]
                (let [[_ expected sql] (re-find (re-pattern (str "check \"" title "[^\"]*\" \"([^\"]*)\" \"\\$\\(psqlb -c " quoted)) script)]
                  [expected (some-> sql unescape)]))]
    {:tables [(second (re-find #"(?m)^TABLES=(\S+)$" script))
              (some-> (second (re-find (re-pattern (str "tables\\(\\) \\{ PSQL_DB=\\$1 psqlb -c " quoted)) script)) unescape)]
     :table-grants (check "V006: privilégios de tabela do operador")
     :column-scope (check "V006: privilégios de coluna do operador")
     :column-inserts (check "V007: INSERT por coluna do operador")}))

(def ^:private acl-snapshot
  (str "SELECT c.relname, '' AS attname, a.grantee::regrole::text AS grantee, a.privilege_type, a.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.relnamespace = 'public'::regnamespace "
       "UNION ALL SELECT c.relname, t.attname, a.grantee::regrole::text, a.privilege_type, a.is_grantable FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE c.relnamespace = 'public'::regnamespace "
       "ORDER BY 1, 2, 3, 4"))

(deftest reapplying-migrations-on-a-populated-database-preserves-applications-and-privileges
  (let [database "poc_idp_app01_test"
        on-database (into {}
                          (map (fn [property]
                                 [property (str/replace (System/getProperty property) "/poc_idp_local_test" (str "/" database))]))
                          ["IDP_ADMIN_DATABASE_URL" "IDP_MIGRATION_DATABASE_URL"])
        url (get on-database "IDP_ADMIN_DATABASE_URL")
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database))]
    (with-open [root (d/superuser)]
      (jdbc/execute! root [(str "CREATE DATABASE " database)]))
    (try
      (with-open [root (d/superuser url)]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           (fixture "api-bootstrap.sql")]]
          (jdbc/execute! root [statement]))
        (let [migrate! #(let [result (it/cli-with on-database "migrate")]
                          (is (= 0 (:status result)) (:stderr result)))
              realm (UUID/randomUUID)
              user (UUID/randomUUID)]
          (migrate!)
          (jdbc/execute! root [(fixture "grants.sql")])
          (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Reaplicação')" realm])
          (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'responsavel@example.test', 'synthetic-hash')" user realm])
          (let [created (it/cli-with on-database "app" "create" (str realm) "Populada" (str user))
                application (str (get-in created [:json "data" "id"]))
                redirect-uri "https://app.example.test/cb?b=2&a=%2F"
                client (it/cli-with on-database "client" "create" (str realm) application redirect-uri)
                accesses (mapv #(it/cli-with on-database "access" % (str realm) application (str user))
                               ["grant" "revoke" "grant"])
                snapshot #(hash-map :applications (d/query root "SELECT * FROM applications")
                                    :responsible (d/query root "SELECT * FROM realm_users")
                                    :registrations (d/query root "SELECT * FROM application_registrations")
                                    :clients (d/query root "SELECT * FROM application_clients")
                                    :client-registrations (d/query root "SELECT * FROM application_client_registrations")
                                    :access (d/query root "SELECT * FROM application_access_events ORDER BY id")
                                    :acl (d/query root acl-snapshot))
                before (snapshot)]
            (is (= 0 (:status created)) (:stderr created))
            (is (= 0 (:status client)) (:stderr client))
            (is (= [1 1 1 1 1] (mapv (comp count before)
                                     [:applications :responsible :registrations :clients :client-registrations])))
            (is (= redirect-uri (:redirect_uri (first (:clients before)))))
            (is (= [0 0 0] (mapv :status accesses)) (str/join (map :stderr accesses)))
            (is (= ["grant" "revoke" "grant"] (mapv :action (:access before))))
            (is (= (get-in created [:json "correlation"]) (str (:correlation (first (:registrations before))))))
            (is (seq (:acl before)))
            (migrate!)
            (is (= before (snapshot)) "aplicação, responsável, cliente, URI, acesso, auditorias, correlações e ACLs inalterados")
            (is (true? (get-in (it/cli-with on-database "access" "get" (str realm) application (str user))
                               [:json "data" "effective"])))
            (testing "consultas alteradas do ops-check, sobre o banco reaplicado"
              (doseq [[label [expected sql]] (ops-check-expectations)]
                (is (and expected sql) (str label " não encontrado no roteiro"))
                (when sql
                  (is (= expected (-> (d/query root sql) first vals first)) (str label)))))
            (is (= application
                   (get-in (it/cli-with on-database "app" "get" (str realm) application) [:json "data" "id"])))
            (is (= redirect-uri
                   (get-in (it/cli-with on-database "client" "get" (str realm) application
                                        (str (get-in client [:json "data" "id"])))
                           [:json "data" "redirect_uri"]))))))
      (finally
        (with-open [root (d/superuser)]
          (jdbc/execute! root [(str "DROP DATABASE " database " WITH (FORCE)")]))))))
