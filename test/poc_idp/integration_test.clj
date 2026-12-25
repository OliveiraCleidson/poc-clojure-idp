(ns poc-idp.integration-test
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as idp-cli]
            [poc-idp.db :as db]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.test-support :as test-support]
            [poc-idp.user-contract :as user-contract])
  (:import [java.util UUID]
           [java.util.concurrent CountDownLatch TimeUnit]
           [java.io ByteArrayInputStream]
           [java.net InetAddress InetSocketAddress ServerSocket]
           [java.sql DriverManager]))

(defn cli [& args]
  (let [builder (ProcessBuilder. (into ["clojure" "-M" "-m" "poc-idp.cli"] args))
        _ (doseq [name ["IDP_MIGRATION_DATABASE_URL" "IDP_ADMIN_DATABASE_URL" "IDP_RUNTIME_DATABASE_URL"
                        "IDP_MIGRATION_DATABASE_USER" "IDP_ADMIN_DATABASE_USER" "IDP_RUNTIME_DATABASE_USER"
                        "IDP_MIGRATION_DATABASE_PASSWORD" "IDP_ADMIN_DATABASE_PASSWORD" "IDP_RUNTIME_DATABASE_PASSWORD"]]
            (.put (.environment builder) name (System/getProperty name)))
        process (.start builder)
        out (slurp (.getInputStream process))
        err (slurp (.getErrorStream process))
        status (.waitFor process)]
    {:status status :stdout out :stderr err
     :json (json/read-str (if (empty? out) err out))}))

(def alternative-operator
  {"IDP_ADMIN_DATABASE_USER" "idp_cli_operator"
   "IDP_ADMIN_DATABASE_PASSWORD" "synthetic-cli-operator-only"})

(def grants-without-membership
  {"IDP_ADMIN_DATABASE_USER" "idp_admin_like"
   "IDP_ADMIN_DATABASE_PASSWORD" "synthetic-admin-like-only"})

(defn cli-with [overrides & args]
  (let [previous (into {} (map (fn [k] [k (System/getProperty k)])) (keys overrides))]
    (try
      (doseq [[k v] overrides] (System/setProperty k v))
      (apply cli args)
      (finally
        (doseq [[k v] previous] (System/setProperty k v))))))

(defn independent-query [sql & params]
  (with-open [connection (DriverManager/getConnection (System/getProperty "IDP_ADMIN_DATABASE_URL")
                                                      (System/getProperty "POC_IDP_SUPERUSER")
                                                      (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))]
    (jdbc/execute! connection (into [sql] params) {:builder-fn rs/as-unqualified-lower-maps})))

(defn account-state [realm-id user-id]
  {:account (first (independent-query "SELECT active, auth_epoch FROM realm_users WHERE realm_id = ? AND id = ?"
                                      realm-id user-id))
   :sessions (mapv :token (independent-query "SELECT encode(token_hash, 'hex') AS token FROM realm_sessions WHERE realm_id = ? AND user_id = ? ORDER BY 1"
                                             realm-id user-id))
   :events (:events (first (independent-query "SELECT count(*) AS events FROM user_admin_events WHERE realm_id = ? AND user_id = ?"
                                              realm-id user-id)))})

(defn- event-records [realm-id user-id]
  (mapv (fn [record]
          (reduce #(update %1 %2 str) record [:id :realm_id :user_id :correlation]))
        (independent-query "SELECT id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? ORDER BY occurred_at"
                           realm-id user-id)))

(defn account-fixture! [admin-ds runtime-ds label]
  (let [suffix (str (UUID/randomUUID))
        password (str "Synthetic-fixture-" suffix "!")
        realm-id (:id (realms/create! admin-ds (str label " " suffix)))
        email (str "ana-" suffix "@example.test")
        user-id (:id (auth/provision! admin-ds realm-id email (.toCharArray password)))
        authenticated (auth/authenticate! runtime-ds realm-id email (.toCharArray password))
        issue #(auth/issue-session! runtime-ds realm-id user-id
                                    (:session_epoch authenticated) (:auth_epoch authenticated))]
    {:realm-id realm-id :user-id user-id :email email :password password :tokens [(issue) (issue)]}))

(defn await-signal! [signal timeout-ms label]
  (let [value (deref signal timeout-ms ::timeout)]
    (when (= ::timeout value)
      (throw (ex-info (str "Sinal ausente no prazo: " label) {:signal label})))
    value))

(defn denied-without-data [result code & hidden]
  (is (= 4 (:status result)) (:stderr result))
  (is (= "" (:stdout result)))
  (is (= code (get-in result [:json "error" "code"])))
  (is (false? (get-in result [:json "ok"])))
  (is (not (contains? (:json result) "data")))
  (doseq [value hidden]
    (is (not (str/includes? (:stderr result) value)) value)))

(defn token-hash [token]
  (.digest (java.security.MessageDigest/getInstance "SHA-256") (.getBytes ^String token "UTF-8")))

(defn- blocked-by? [ds waiter-pid holder-pid]
  (some? (:pid (jdbc/execute-one! ds
                                  ["SELECT pid FROM pg_stat_activity WHERE pid = ? AND ? = ANY(pg_blocking_pids(pid))"
                                   waiter-pid holder-pid]
                                  {:builder-fn rs/as-unqualified-lower-maps}))))

(defn wait-for-blocked-backend [ds waiter-pid holder-pid timeout-ms]
  (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/MILLISECONDS timeout-ms))]
    (loop []
      (cond
        (blocked-by? ds waiter-pid holder-pid) true
        (>= (System/nanoTime) deadline) false
        :else (do (Thread/sleep 10) (recur))))))

(deftest reserved-unserved-loopback-port-is-database-unavailable
  (let [previous-url (System/getProperty "IDP_ADMIN_DATABASE_URL")]
    (with-open [socket (ServerSocket.)]
      (.setReuseAddress socket false)
      (.bind socket (InetSocketAddress. (InetAddress/getByName "127.0.0.1") 0) 1)
      (let [url (str "jdbc:postgresql://127.0.0.1:" (.getLocalPort socket)
                     "/synthetic_unavailable?connectTimeout=1&socketTimeout=1")]
        (try
          (System/setProperty "IDP_ADMIN_DATABASE_URL" url)
          (let [failure (try
                          (with-open [_ (DriverManager/getConnection url "synthetic-admin" "synthetic-only")]
                            nil)
                          (catch java.sql.SQLException exception exception))
                cli-result (cli "realm" "list")]
            (is (some? failure))
            (is (= :database-unavailable (db/failure-kind failure)))
            (is (= 5 (:status cli-result)))
            (is (= "database_unavailable" (get-in cli-result [:json "error" "code"]))))
          (finally
            (if previous-url
              (System/setProperty "IDP_ADMIN_DATABASE_URL" previous-url)
              (System/clearProperty "IDP_ADMIN_DATABASE_URL"))))))))

(deftest populated-v003-upgrade-to-v004-is-atomic-and-retryable
  (let [previous-url (System/getProperty "IDP_RUNTIME_DATABASE_URL")]
    (try
      (System/setProperty "IDP_RUNTIME_DATABASE_URL" (System/getProperty "POC_IDP_V003_URL"))
      (with-open [connection (DriverManager/getConnection (System/getProperty "POC_IDP_V003_URL")
                                                          (System/getProperty "POC_IDP_SUPERUSER")
                                                          (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))]
        (doseq [migration (take 3 migrations/migrations)]
          (jdbc/execute! connection [(slurp (io/resource migration))]))
        (jdbc/execute! connection ["ALTER SCHEMA public OWNER TO idp_migrator"])
        (jdbc/execute! connection ["GRANT USAGE ON SCHEMA public TO idp_runtime"])
        (jdbc/execute! connection ["GRANT SELECT ON realms, realm_users TO idp_runtime"])
        (jdbc/execute! connection ["GRANT SELECT, INSERT, UPDATE, DELETE ON realm_sessions TO idp_runtime"])
        (jdbc/execute! connection ["GRANT SELECT, INSERT, UPDATE ON login_attempts TO idp_runtime"])
        (let [realm-a (UUID/randomUUID)
              realm-b (UUID/randomUUID)
              user-id (UUID/randomUUID)
              token-hash (byte-array 32)]
          (jdbc/execute! connection ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade A'), (?, 'Upgrade B')"
                                     realm-a realm-b])
          (jdbc/execute! connection ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'upgrade@example.test', 'synthetic-hash')"
                                     user-id realm-b])
          (jdbc/execute! connection ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, now() + interval '5 minutes', now() + interval '1 hour')"
                                     token-hash realm-a user-id])
          (with-open [runtime-ds (db/datasource :runtime)]
            (is (= 503 (:status ((server/handler runtime-ds "http://127.0.0.1:8080" false)
                                 {:request-method :get :uri "/api/health/ready" :headers {}}))))
            (let [failure (try (migrations/migrate! connection)
                               nil
                               (catch java.sql.SQLException exception exception))]
              (is (= "23503" (.getSQLState failure)))
              (is (.contains (.getMessage failure) "realm_sessions_realm_user_fk"))
              (is (= 1 (:sessions (jdbc/execute-one! connection
                                                     ["SELECT count(*) AS sessions FROM realm_sessions WHERE token_hash = ?"
                                                      token-hash]
                                                     {:builder-fn rs/as-unqualified-lower-maps}))))
              (is (= 0 (:constraints (jdbc/execute-one! connection
                                                        ["SELECT count(*) AS constraints FROM pg_constraint WHERE conrelid IN ('public.realm_users'::regclass, 'public.realm_sessions'::regclass) AND conname IN ('realm_users_realm_id_id_unique', 'realm_sessions_realm_user_fk')"]
                                                        {:builder-fn rs/as-unqualified-lower-maps}))))
              (jdbc/execute! connection ["DELETE FROM realm_sessions WHERE token_hash = ?" token-hash])
              (migrations/migrate! connection)
              (jdbc/execute! connection ["ALTER TABLE public.realms OWNER TO idp_migrator"])
              (jdbc/execute! connection ["ALTER TABLE public.realm_users OWNER TO idp_migrator"])
              (jdbc/execute! connection ["ALTER TABLE public.realm_sessions OWNER TO idp_migrator"])
              (jdbc/execute! connection ["ALTER TABLE public.login_attempts OWNER TO idp_migrator"])
              (jdbc/execute! connection ["GRANT SELECT ON realm_administrators TO idp_runtime"])
              (is (= {:active true :auth_epoch 0}
                     (jdbc/execute-one! connection
                                        ["SELECT active, auth_epoch FROM realm_users WHERE id = ?" user-id]
                                        {:builder-fn rs/as-unqualified-lower-maps})))
              (is (= 200 (:status ((server/handler runtime-ds "http://127.0.0.1:8080" false)
                                   {:request-method :get :uri "/api/health/ready" :headers {}}))))
              (is (= 2 (:constraints (jdbc/execute-one! connection
                                                        ["SELECT count(*) AS constraints FROM pg_constraint WHERE conrelid IN ('public.realm_users'::regclass, 'public.realm_sessions'::regclass) AND conname IN ('realm_users_realm_id_id_unique', 'realm_sessions_realm_user_fk') AND convalidated"]
                                                        {:builder-fn rs/as-unqualified-lower-maps}))))))))
      (finally (System/setProperty "IDP_RUNTIME_DATABASE_URL" previous-url)))))

(deftest runtime-timeouts-are-isolated-and-migrations-wait-past-runtime-limit
  (let [previous-url (System/getProperty "IDP_MIGRATION_DATABASE_URL")
        previous-admin-url (System/getProperty "IDP_ADMIN_DATABASE_URL")
        previous-runtime-url (System/getProperty "IDP_RUNTIME_DATABASE_URL")]
    (try
      (System/setProperty "IDP_MIGRATION_DATABASE_URL"
                          (str (System/getProperty "POC_IDP_TIMEOUT_URL") "?currentSchema=shadow"))
      (System/setProperty "IDP_ADMIN_DATABASE_URL" (str previous-admin-url "?currentSchema=shadow"))
      (System/setProperty "IDP_RUNTIME_DATABASE_URL"
                          (str previous-runtime-url
                               "?currentSchema=shadow&options=-c%20lock_timeout%3D0%20-c%20statement_timeout%3D0"))
      (with-open [migration-ds (db/datasource :migration)
                  admin-ds (db/datasource :admin)
                  runtime-ds (db/datasource :runtime)
                  holder (DriverManager/getConnection (System/getProperty "POC_IDP_TIMEOUT_URL")
                                                      (System/getProperty "POC_IDP_SUPERUSER")
                                                      (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))]
        (migrations/migrate! migration-ds)
        (let [read-timeouts (fn [ds]
                              (jdbc/execute-one! ds
                                                 ["SELECT current_setting('lock_timeout') AS lock_timeout, current_setting('statement_timeout') AS statement_timeout, current_schema() AS schema"]
                                                 {:builder-fn rs/as-unqualified-lower-maps}))]
          (is (= {:lock_timeout "7s" :statement_timeout "9s" :schema "public"} (read-timeouts migration-ds)))
          (is (= {:lock_timeout "11s" :statement_timeout "13s" :schema "public"} (read-timeouts admin-ds)))
          (is (= {:lock_timeout "2s" :statement_timeout "5s" :schema "public"} (read-timeouts runtime-ds)))
          (is (= 200 (:status ((server/handler runtime-ds "http://127.0.0.1:8080" false)
                               {:request-method :get :uri "/api/health/ready" :headers {}}))))
          (.setAutoCommit holder false)
          (jdbc/execute-one! holder ["SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" "poc-idp:migrations"])
          (let [holder-pid (:pid (jdbc/execute-one! holder ["SELECT pg_backend_pid() AS pid"]
                                                    {:builder-fn rs/as-unqualified-lower-maps}))
                result (promise)
                started (CountDownLatch. 1)
                migrator (Thread. #(do
                                     (.countDown started)
                                     (deliver result
                                              (try
                                                (migrations/migrate! migration-ds)
                                                (catch java.sql.SQLException exception exception)))))]
            (.start migrator)
            (is (.await started 3 TimeUnit/SECONDS))
            (let [waiter-pid (loop [attempt 0]
                               (let [pid (:pid (jdbc/execute-one! holder
                                                                  ["SELECT a.pid FROM pg_stat_activity a WHERE a.usename = 'idp_migrator' AND a.wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(a.pid)) LIMIT 1"
                                                                   holder-pid]
                                                                  {:builder-fn rs/as-unqualified-lower-maps}))]
                                 (cond pid pid
                                       (= attempt 100) nil
                                       :else (do (Thread/sleep 10) (recur (inc attempt))))))]
              (is (integer? waiter-pid) "o migrador fica identificado como waiter do backend que segura o advisory lock")
              (let [held-at-least-runtime-timeout (CountDownLatch. 1)]
                (.await held-at-least-runtime-timeout 2500 TimeUnit/MILLISECONDS))
              (is (= waiter-pid (:pid (jdbc/execute-one! holder
                                                         ["SELECT a.pid FROM pg_stat_activity a WHERE a.pid = ? AND a.wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(a.pid))"
                                                          waiter-pid holder-pid]
                                                         {:builder-fn rs/as-unqualified-lower-maps})))
                  "o mesmo migrador continua enfileirado depois de mais de 2 s"))
            (jdbc/execute! holder ["COMMIT"])
            (is (= {:migrations (mapv #(last (str/split % #"/")) migrations/migrations) :applied true}
                   (deref result 5000 ::timeout))
                "migrate termina depois de aguardar mais que o timeout do runtime e antes do prazo externo"))))
      (finally
        (System/setProperty "IDP_MIGRATION_DATABASE_URL" previous-url)
        (System/setProperty "IDP_ADMIN_DATABASE_URL" previous-admin-url)
        (System/setProperty "IDP_RUNTIME_DATABASE_URL" previous-runtime-url)))))

(deftest realm-lifecycle
  (with-open [ds (db/datasource :migration)]
    (let [suffix (str (UUID/randomUUID))]
      (migrations/migrate! ds)
      (migrations/migrate! ds)
      (testing "two realms permit the same display name and persist across CLI processes"
        (let [a (get-in (cli "realm" "create" (str "Compartilhado " suffix)) [:json "data"])
              b (get-in (cli "realm" "create" (str "Compartilhado " suffix)) [:json "data"])
              id-a (get a "id")
              id-b (get b "id")]
          (is (not= id-a id-b))
          (is (= (get a "id") (get-in (cli "realm" "get" id-a) [:json "data" "id"])))
          (is (= 2 (count (filter #(= (str "Compartilhado " suffix) (get % "display_name"))
                                  (get-in (cli "realm" "list") [:json "data"])))))
          (let [renamed (:json (cli "realm" "rename" id-a (str "A renomeado " suffix)))
                b-after (get-in (cli "realm" "get" id-b) [:json "data"])]
            (is (= id-a (get-in renamed ["data" "id"])))
            (is (= (str "A renomeado " suffix) (get-in renamed ["data" "display_name"])))
            (is (= (str "Compartilhado " suffix) (get b-after "display_name")))
            (doseq [_ (range 2)] (cli "realm" "deactivate" id-a))
            (is (= false (get-in (cli "realm" "get" id-a) [:json "data" "active"])))
            (doseq [_ (range 2)] (cli "realm" "activate" id-a))
            (is (= true (get-in (cli "realm" "get" id-a) [:json "data" "active"]))))))
      (testing "validation and missing UUID errors return stable nonzero statuses"
        (let [missing (str (UUID/randomUUID))
              missing-result (cli "realm" "get" missing)
              invalid-result (cli "realm" "get" "not-a-uuid")
              empty-result (cli "realm" "create" "   ")]
          (is (= 4 (:status missing-result)))
          (is (= "not_found" (get-in missing-result [:json "error" "code"])))
          (is (= 3 (:status invalid-result)))
          (is (= "invalid_uuid" (get-in invalid-result [:json "error" "code"])))
          (is (= 3 (:status empty-result)))
          (is (= "invalid_name" (get-in empty-result [:json "error" "code"]))))))))

(deftest test-database-preflight-is-explicit-and-consistent
  (let [url "jdbc:postgresql://127.0.0.1:55432/poc_idp_local_test"
        base {"POC_IDP_TEST_DISPOSABLE" "1"
              "POC_IDP_TEST_DATABASE_URL" url
              "IDP_MIGRATION_DATABASE_URL" url
              "IDP_ADMIN_DATABASE_URL" url
              "IDP_RUNTIME_DATABASE_URL" url
              "IDP_MIGRATION_DATABASE_USER" "migrator"
              "IDP_ADMIN_DATABASE_USER" "admin"
              "IDP_RUNTIME_DATABASE_USER" "runtime"
              "IDP_MIGRATION_DATABASE_PASSWORD" "migration-test-only"
              "IDP_ADMIN_DATABASE_PASSWORD" "admin-test-only"
              "IDP_RUNTIME_DATABASE_PASSWORD" "runtime-test-only"}]
    (is (nil? (test-support/config-error base)))
    (is (= :missing-disposable-marker
           (test-support/config-error (dissoc base "POC_IDP_TEST_DISPOSABLE"))))
    (is (= :conflicting-role-database-url
           (test-support/config-error (assoc base "IDP_RUNTIME_DATABASE_URL"
                                             "jdbc:postgresql://127.0.0.1:55432/other_test"))))
    (is (= :unsafe-test-database-url
           (test-support/config-error (assoc base "POC_IDP_TEST_DATABASE_URL"
                                             "jdbc:postgresql://127.0.0.1:55432/existing"))))
    (doseq [unsafe ["jdbc:postgresql://127.0.0.1:55432/poc_idp_local_test?currentSchema=public"
                    "jdbc:postgresql://127.0.0.1:55432/poc_idp_local_test?options=-c%20search_path=public"
                    "jdbc:postgresql://user@127.0.0.1:55432/poc_idp_local_test"]]
      (is (= :unsafe-test-database-url
             (test-support/config-error (assoc base "POC_IDP_TEST_DATABASE_URL" unsafe
                                               "IDP_MIGRATION_DATABASE_URL" unsafe
                                               "IDP_ADMIN_DATABASE_URL" unsafe
                                               "IDP_RUNTIME_DATABASE_URL" unsafe)))))
    (is (= :roles-must-use-distinct-users
           (test-support/config-error (assoc base "IDP_RUNTIME_DATABASE_USER" "admin"))))))

(deftest database-failure-categories-are-sanitized-and-distinct
  (is (= :database-credentials (db/failure-kind (java.sql.SQLException. "password for user secret rejected" "28P01"))))
  (is (= :database-tls (db/failure-kind (java.sql.SQLException. "PKIX certificate path for internal host" "08006"))))
  (is (= :database-access-policy (db/failure-kind (java.sql.SQLException. "no pg_hba.conf entry with no encryption" "28000"))))
  (is (= :database-unavailable (db/failure-kind (java.sql.SQLException. "connection refused" "08006"))))
  (is (= :database-schema (db/failure-kind (java.sql.SQLException. "relation missing" "42P01")))))

(deftest absent-user-still-runs-password-verification
  (let [verify-var (ns-resolve 'poc-idp.auth 'verify-password)
        verified (atom [])
        realm-id (UUID/randomUUID)]
    (with-redefs-fn {#'auth/allow-attempt? (fn [& _] true)
                     #'jdbc/execute-one! (fn [_ sql & _]
                                           (when (= "present@example.test" (nth sql 2 nil))
                                             {:id (UUID/randomUUID) :password_hash "encoded" :session_epoch 0}))
                     verify-var (fn [encoded _] (swap! verified conj encoded) false)}
      (fn []
        (auth/authenticate! nil realm-id "missing@example.test" (.toCharArray "Synthetic-password!"))
        (auth/authenticate! nil realm-id "present@example.test" (.toCharArray "Synthetic-password!"))))
    (is (= [nil "encoded"] @verified))))

(deftest runtime-role-has-no-realm-write-permission
  (with-open [runtime-ds (db/datasource :runtime)
              admin-ds (db/datasource :admin)]
    (let [privileges (jdbc/execute-one! runtime-ds
                                        ["SELECT has_table_privilege(current_user, 'realms', 'SELECT') AS can_read, has_table_privilege(current_user, 'realms', 'UPDATE') AS can_update, has_table_privilege(current_user, 'realms', 'DELETE') AS can_delete, has_table_privilege(current_user, 'login_attempts', 'INSERT') AS can_count_attempts, has_schema_privilege(current_user, 'public', 'CREATE') AS can_create"]
                                        {:builder-fn rs/as-unqualified-lower-maps})
          admin-privileges (jdbc/execute-one! admin-ds
                                              ["SELECT has_table_privilege(current_user, 'realms', 'DELETE') AS can_delete_realms, has_table_privilege(current_user, 'realm_sessions', 'DELETE') AS can_delete_sessions, has_column_privilege(current_user, 'realm_users', 'active', 'UPDATE') AS can_suspend, has_column_privilege(current_user, 'realm_users', 'auth_epoch', 'UPDATE') AS can_advance_auth_epoch, has_column_privilege(current_user, 'realm_users', 'email', 'UPDATE') AS can_change_email, has_column_privilege(current_user, 'realm_users', 'password_hash', 'UPDATE') AS can_change_password, has_schema_privilege(current_user, 'public', 'CREATE') AS can_create"]
                                              {:builder-fn rs/as-unqualified-lower-maps})]
      (is (:can_read privileges))
      (is (false? (:can_update privileges)))
      (is (false? (:can_delete privileges)))
      (is (:can_count_attempts privileges))
      (is (false? (:can_create privileges)))
      (is (false? (:can_delete_realms admin-privileges)))
      (is (:can_delete_sessions admin-privileges))
      (is (false? (:can_suspend admin-privileges)) "V006: conta só muda pela função")
      (is (false? (:can_advance_auth_epoch admin-privileges)))
      (is (false? (:can_change_email admin-privileges)))
      (is (false? (:can_change_password admin-privileges)))
      (is (false? (:can_create admin-privileges))))))

(deftest runtime-rejects-session-user-from-another-realm
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [a (get-in (cli "realm" "create" (str "FK A " (UUID/randomUUID))) [:json "data"])
          b (get-in (cli "realm" "create" (str "FK B " (UUID/randomUUID))) [:json "data"])
          user (auth/provision! admin-ds (get b "id") "fk-user@example.test" (.toCharArray "Synthetic-fk-pass!"))
          failure (try
                    (jdbc/execute! runtime-ds
                                   ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, now() + interval '5 minutes', now() + interval '1 hour')"
                                    (byte-array 32) (UUID/fromString (get a "id")) (:id user)])
                    nil
                    (catch java.sql.SQLException exception exception))]
      (is (= "23503" (.getSQLState failure)))
      (is (.contains (.getMessage failure) "realm_sessions_realm_user_fk")))))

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
          verify-var (ns-resolve 'poc-idp.auth 'verify-password)
          verify-original @verify-var
          held? (atom false)
          auth-race (future
                      (with-redefs-fn {verify-var (fn [encoded chars]
                                                    (when (compare-and-set! held? false true)
                                                      (deliver old-generation-auth true)
                                                      (when-not (= :liberar (await-signal! continue-auth 10000 "liberação após reativar"))
                                                        (throw (ex-info "Barreira de autenticação abortada" {}))))
                                                    (verify-original encoded chars))}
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

(deftest readiness-checks-runtime-schema-permissions
  (with-open [migration-ds (db/datasource :migration)
              runtime-ds (db/datasource :runtime)]
    (let [app (server/handler runtime-ds "http://127.0.0.1:8080" false)]
      (let [timeouts (jdbc/execute-one! runtime-ds
                                        ["SELECT current_setting('lock_timeout') AS lock_timeout, current_setting('statement_timeout') AS statement_timeout"]
                                        {:builder-fn rs/as-unqualified-lower-maps})]
        (is (= "2s" (:lock_timeout timeouts)))
        (is (= "5s" (:statement_timeout timeouts))))
      (is (= 200 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))
          "schema completo deve estar pronto")
      (jdbc/execute! migration-ds ["REVOKE INSERT ON login_attempts FROM idp_runtime"])
      (try
        (is (= 503 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))
            "falta de permissão essencial deve retirar prontidão")
        (finally
          (jdbc/execute! migration-ds ["GRANT SELECT, INSERT, UPDATE ON login_attempts TO idp_runtime"])))
      (doseq [[privilege table grant] [["INSERT" "realm_sessions" "INSERT, UPDATE, DELETE"]
                                       ["UPDATE" "realm_sessions" "INSERT, UPDATE, DELETE"]
                                       ["DELETE" "realm_sessions" "INSERT, UPDATE, DELETE"]
                                       ["INSERT" "login_attempts" "SELECT, INSERT, UPDATE"]
                                       ["UPDATE" "login_attempts" "SELECT, INSERT, UPDATE"]]]
        (jdbc/execute! migration-ds [(str "REVOKE " privilege " ON " table " FROM idp_runtime")])
        (is (= 503 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))
            (str "prontidão requer " privilege " em " table))
        (jdbc/execute! migration-ds [(str "GRANT " grant " ON " table " TO idp_runtime")]))
      (jdbc/execute! migration-ds ["REVOKE SELECT ON login_attempts FROM idp_runtime"])
      (is (= 503 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))
          "prontidão requer leitura de login_attempts")
      (jdbc/execute! migration-ds ["GRANT SELECT ON login_attempts TO idp_runtime"])
      (is (= 200 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))))))

(deftest sqlstate-28p01-wins-over-misleading-tls-message
  (let [failure (java.sql.SQLException. "role tls_runtime password authentication failed" "28P01")]
    (is (= :database-credentials (db/failure-kind failure)))))

(deftest session-expiration-covers-idle-absolute-and-lock-queue
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [realm (get-in (cli "realm" "create" (str "Expiry " (UUID/randomUUID))) [:json "data"])
          realm-id (UUID/fromString (get realm "id"))
          email (str "expiry-" realm-id "@example.test")
          user (auth/provision! admin-ds realm-id email (.toCharArray "Synthetic-expiry-pass!"))
          authenticated (auth/authenticate! runtime-ds realm-id email (.toCharArray "Synthetic-expiry-pass!"))
          issue #(auth/issue-session! runtime-ds realm-id (:id user) (:session_epoch authenticated) (:auth_epoch authenticated))
          idle-token (issue)
          absolute-token (issue)
          queued-token (issue)]
      (jdbc/execute! runtime-ds ["UPDATE realm_sessions SET idle_expires_at = statement_timestamp() - interval '1 second' WHERE token_hash = ?" (token-hash idle-token)])
      (is (nil? (auth/session-user runtime-ds realm-id idle-token)) "expiração ociosa revoga a sessão")
      (jdbc/execute! runtime-ds ["UPDATE realm_sessions SET absolute_expires_at = statement_timestamp() - interval '1 second' WHERE token_hash = ?" (token-hash absolute-token)])
      (is (nil? (auth/session-user runtime-ds realm-id absolute-token)) "expiração absoluta revoga apesar de haver atividade")
      (let [locked (CountDownLatch. 1)
            release (CountDownLatch. 1)
            holder-pid (atom nil)
            reader-pid (atom nil)
            reader-pid-ready (CountDownLatch. 1)
            holder-result (promise)
            result (promise)
            original-lock auth/lock-realm!
            holder (Thread. #(deliver holder-result
                                      (try
                                        (jdbc/with-transaction [tx runtime-ds]
                                          (reset! holder-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                                      {:builder-fn rs/as-unqualified-lower-maps})))
                                          (auth/lock-realm! tx realm-id)
                                          (jdbc/execute! tx ["UPDATE realm_sessions SET idle_expires_at = statement_timestamp() + interval '300 milliseconds' WHERE token_hash = ?" (token-hash queued-token)])
                                          (.countDown locked)
                                          (.await release 5 TimeUnit/SECONDS))
                                        (catch Throwable exception exception))))]
        (.start holder)
        (is (.await locked 5 TimeUnit/SECONDS))
        (with-redefs [auth/lock-realm! (fn [tx id]
                                         (when (= "session-expiry-reader" (.getName (Thread/currentThread)))
                                           (reset! reader-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                                       {:builder-fn rs/as-unqualified-lower-maps})))
                                           (.countDown reader-pid-ready))
                                         (original-lock tx id))]
          (let [reader (Thread. #(deliver result
                                          (try (auth/session-user runtime-ds realm-id queued-token)
                                               (catch Throwable exception exception)))
                                "session-expiry-reader")]
            (.start reader)
            (try
              (is (.await reader-pid-ready 1 TimeUnit/SECONDS))
              (is (wait-for-blocked-backend runtime-ds @reader-pid @holder-pid 1000)
                  "a leitura identificada espera o lock da transação que encurta a sessão")
              (let [hold (CountDownLatch. 1)]
                (.await hold 450 TimeUnit/MILLISECONDS))
              (is (blocked-by? runtime-ds @reader-pid @holder-pid)
                  "a leitura segue bloqueada quando a sessão já expirou")
              (finally (.countDown release)))
            (.join holder 5000)
            (.join reader 5000)
            (is (realized? holder-result))
            (is (not (instance? Throwable (deref holder-result 1000 ::timeout))))
            (is (nil? (deref result 1000 ::timeout))
                "sessão que expira na fila do lock não é renovada")))))))

(deftest session-read-racing-revocation-cannot-survive-reactivation
  (with-open [admin-ds (db/datasource :admin)
              migration-ds (db/datasource :migration)
              runtime-ds (db/datasource :runtime)]
    (let [realm (get-in (cli "realm" "create" (str "Read race " (UUID/randomUUID))) [:json "data"])
          realm-id (get realm "id")
          email (str "race-" realm-id "@example.test")
          user (auth/provision! admin-ds realm-id email (.toCharArray "Synthetic-read-race-pass!"))
          auth-user (auth/authenticate! runtime-ds realm-id email (.toCharArray "Synthetic-read-race-pass!"))
          session (auth/issue-session! runtime-ds realm-id (:id user) (:session_epoch auth-user) (:auth_epoch auth-user))
          original-lock auth/lock-realm!
          read-locked (CountDownLatch. 1)
          release-read (CountDownLatch. 1)
          disable-started (CountDownLatch. 1)
          reader-pid (atom nil)
          deactivator-pid (atom nil)
          read-result (promise)
          disable-result (promise)]
      (with-redefs [auth/lock-realm! (fn [tx id]
                                       (case (.getName (Thread/currentThread))
                                         "session-reader" (do
                                                            (reset! reader-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                                                        {:builder-fn rs/as-unqualified-lower-maps})))
                                                            (original-lock tx id)
                                                            (.countDown read-locked)
                                                            (.await release-read 5 TimeUnit/SECONDS))
                                         "realm-deactivator" (do
                                                               (reset! deactivator-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                                                                {:builder-fn rs/as-unqualified-lower-maps})))
                                                               (.countDown disable-started)
                                                               (original-lock tx id))
                                         (original-lock tx id)))]
        (let [reader (Thread. #(deliver read-result
                                        (try (auth/session-user runtime-ds realm-id session)
                                             (catch Throwable exception exception)))
                              "session-reader")
              deactivator (Thread. #(deliver disable-result
                                             (try (realms/set-active! admin-ds realm-id false)
                                                  (catch Throwable exception exception)))
                                   "realm-deactivator")]
          (.start reader)
          (is (.await read-locked 5 TimeUnit/SECONDS))
          (.start deactivator)
          (is (.await disable-started 1 TimeUnit/SECONDS))
          (try
            (is (wait-for-blocked-backend migration-ds @deactivator-pid @reader-pid 1000)
                "a desativação identificada espera pelo backend leitor")
            (finally (.countDown release-read)))
          (.join reader 5000)
          (.join deactivator 5000)
          (is (realized? read-result))
          (is (realized? disable-result))
          (is (not (instance? Throwable (deref read-result 1000 ::timeout))))
          (is (= email (:email (deref read-result 1000 ::timeout))))
          (is (not (instance? Throwable (deref disable-result 1000 ::timeout))))
          (is (false? (:active (deref disable-result 1000 ::timeout)))))
        (realms/set-active! admin-ds realm-id true)
        (is (nil? (auth/session-user runtime-ds realm-id session)))))))

(deftest login-is-confined-and-deactivation-wins
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [suffix (str (UUID/randomUUID))
          a (get-in (cli "realm" "create" (str "Realm A " suffix)) [:json "data"])
          b (get-in (cli "realm" "create" (str "Realm B " suffix)) [:json "data"])
          id-a (get a "id")
          id-b (get b "id")
          email (str "poc-" suffix "@example.test")
          password-a (.toCharArray (str "Senha-A-" suffix))
          password-b (.toCharArray (str "Senha-B-" suffix))
          user-a (auth/provision! admin-ds id-a email password-a)]
      (auth/provision! admin-ds id-a email (.toCharArray (str "Tentativa-de-reset-" suffix)))
      (let [user-b (auth/provision! admin-ds id-b email password-b)]
        (let [limited-email (str "limite-" suffix "@example.test")]
          (is (every? true? (repeatedly 5 #(auth/allow-attempt? runtime-ds (UUID/fromString id-a) limited-email))))
          (is (false? (auth/allow-attempt? runtime-ds (UUID/fromString id-a) limited-email)))
          (is (false? (auth/allow-attempt? runtime-ds (UUID/fromString id-a) limited-email))))
        (is (= (:id user-a) (:id (auth/provision! admin-ds id-a email (.toCharArray (str "Outra-senha-" suffix))))))
        (is (some? (auth/authenticate! runtime-ds id-a email (.toCharArray (str "Senha-A-" suffix)))))
        (is (nil? (auth/authenticate! runtime-ds id-a email (.toCharArray (str "Senha-B-" suffix)))))
        (is (some? (auth/authenticate! runtime-ds id-b email (.toCharArray (str "Senha-B-" suffix)))))
        (let [auth-a (auth/authenticate! runtime-ds id-a email (.toCharArray (str "Senha-A-" suffix)))
              auth-b (auth/authenticate! runtime-ds id-b email (.toCharArray (str "Senha-B-" suffix)))
              session-a (auth/issue-session! runtime-ds (UUID/fromString id-a) (:id user-a) (:session_epoch auth-a) (:auth_epoch auth-a))
              session-b (auth/issue-session! runtime-ds (UUID/fromString id-b) (:id user-b) (:session_epoch auth-b) (:auth_epoch auth-b))
              verified (CountDownLatch. 1)
              release (CountDownLatch. 1)
              result (promise)
              login-thread (Thread.
                            (fn []
                              (let [valid-user (auth/authenticate! runtime-ds id-a email (.toCharArray (str "Senha-A-" suffix)))]
                                (.countDown verified)
                                (.await release 10 TimeUnit/SECONDS)
                                (deliver result
                                         {:user-id (:id valid-user)
                                          :epoch (:session_epoch valid-user)
                                          :outcome (try
                                                     {:token (auth/issue-session! runtime-ds (UUID/fromString id-a) (:id valid-user) (:session_epoch valid-user) (:auth_epoch valid-user))}
                                                     (catch clojure.lang.ExceptionInfo exception
                                                       {:error (:code (ex-data exception))}))}))))]
          (.start login-thread)
          (is (.await verified 20 TimeUnit/SECONDS))
          (realms/set-active! admin-ds id-a false)
          (realms/set-active! admin-ds id-a true)
          (.countDown release)
          (.join login-thread 20000)
          (is (= (:id user-a) (:user-id @result)) "login capturou a identidade esperada")
          (is (integer? (:epoch @result)) "login capturou a geração anterior")
          (is (= :realm-unavailable (get-in @result [:outcome :error])) "emissão atrasada é recusada pela geração alterada")
          (is (nil? (get-in @result [:outcome :token])))
          (is (nil? (auth/session-user runtime-ds (UUID/fromString id-a) session-a)))
          (is (= email (:email (auth/session-user runtime-ds (UUID/fromString id-b) session-b))))
          (is (nil? (auth/session-user runtime-ds (UUID/fromString id-b) session-a)))
          (let [fresh-user (auth/authenticate! runtime-ds id-a email (.toCharArray (str "Senha-A-" suffix)))
                logout-session (auth/issue-session! runtime-ds (UUID/fromString id-a) (:id fresh-user) (:session_epoch fresh-user) (:auth_epoch fresh-user))]
            (auth/revoke-session! runtime-ds (UUID/fromString id-a) logout-session)
            (is (nil? (auth/session-user runtime-ds (UUID/fromString id-a) logout-session)))))))))

(deftest http-origin-and-cookie-contract
  (with-open [ds (db/datasource :runtime)]
    (let [realm (get-in (cli "realm" "create" (str "HTTP " (UUID/randomUUID))) [:json "data"])
          realm-id (get realm "id")
          origin "http://127.0.0.1:8080"
          app (server/handler ds origin false)
          uppercase-id (str/upper-case realm-id)
          uppercase-response (app {:request-method :get :uri (str "/realms/" uppercase-id "/login") :headers {}})
          get-response (app {:request-method :get :uri (str "/realms/" realm-id "/login") :headers {}})
          csrf-cookie (first (str/split (get-in get-response [:headers "set-cookie"]) #";"))
          csrf (second (re-find #"=([^;]+)" csrf-cookie))
          second-tab (app {:request-method :get :uri (str "/realms/" realm-id "/login")
                           :headers {"cookie" csrf-cookie}})
          body (str "csrf=" csrf "&email=not-found%40example.test&password=incorrect")
          post-request (fn [request-origin & [request-body]]
                         (app {:request-method :post
                               :uri (str "/realms/" realm-id "/login")
                               :headers {"origin" request-origin
                                         "cookie" csrf-cookie
                                         "content-type" "application/x-www-form-urlencoded"}
                               :body (ByteArrayInputStream. (.getBytes (or request-body body) "UTF-8"))}))]
      (is (.contains (get-in get-response [:headers "set-cookie"]) "SameSite=Lax"))
      (is (.startsWith (get-in uppercase-response [:headers "set-cookie"])
                       (str "idp_csrf_" realm-id "=")))
      (is (.startsWith (get-in second-tab [:headers "set-cookie"])
                       (str "idp_csrf_" realm-id "=" csrf)))
      (is (= 401 (:status (post-request origin))))
      (is (= 403 (:status (post-request "http://evil.example"))))
      (is (= 403 (:status (post-request nil))))
      (is (= 403 (:status (post-request "null"))))
      (is (= 403 (:status (post-request origin (str/replace body (str "csrf=" csrf) "csrf=incorrect")))))
      (is (.contains (get-in ((server/handler ds "https://idp.example" true)
                              {:request-method :get :uri (str "/realms/" realm-id "/login") :headers {}})
                             [:headers "set-cookie"])
                     "; Secure")))))

(deftest http-authenticates-with-jdbc-uuid-and-rejects-query-or-duplicate-fields
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [realm (get-in (cli "realm" "create" (str "Browser HTTP " (UUID/randomUUID))) [:json "data"])
          realm-id (get realm "id")
          email "http-user@example.test"
          password "Synthetic-http-pass!"
          _ (auth/provision! admin-ds realm-id email (.toCharArray password))
          origin "http://127.0.0.1:8080"
          app (server/handler runtime-ds origin false)
          get-response (app {:request-method :get :uri (str "/realms/" realm-id "/login") :headers {}})
          csrf-cookie (first (str/split (get-in get-response [:headers "set-cookie"]) #";"))
          csrf (second (re-find #"=([^;]+)" csrf-cookie))
          post (fn [uri body request-origin]
                 (app {:request-method :post :uri uri
                       :headers {"origin" request-origin "cookie" csrf-cookie
                                 "content-type" "application/x-www-form-urlencoded"}
                       :body (ByteArrayInputStream. (.getBytes body "UTF-8"))}))
          encoded-email (java.net.URLEncoder/encode email "UTF-8")
          encoded-password (java.net.URLEncoder/encode password "UTF-8")
          valid-body (str "csrf=" csrf "&email=" encoded-email "&password=" encoded-password)
          result (post (str "/realms/" realm-id "/login") valid-body origin)
          duplicate (post (str "/realms/" realm-id "/login")
                          (str "csrf=" csrf "&email=" encoded-email "&password=x&password=" encoded-password) origin)
          oversized (post (str "/realms/" realm-id "/login") (apply str (repeat 8193 "x")) origin)
          query-password (app {:request-method :post
                               :uri (str "/realms/" realm-id "/login")
                               :query-string (str "password=" encoded-password)
                               :headers {"origin" origin "cookie" csrf-cookie
                                         "content-type" "application/x-www-form-urlencoded"}
                               :body (ByteArrayInputStream. (.getBytes (str "csrf=" csrf "&email=" encoded-email) "UTF-8"))})]
      (is (= 303 (:status result)))
      (is (str/starts-with? (get-in result [:headers "set-cookie"]) (str "idp_session_" realm-id "=")))
      (let [session-cookie (first (str/split (get-in result [:headers "set-cookie"]) #";"))
            session-page (app {:request-method :get :uri (str "/realms/" realm-id "/session")
                               :headers {"cookie" (str csrf-cookie "; " session-cookie)}})
            bare-session-page (app {:request-method :get :uri (str "/realms/" realm-id "/session")
                                    :headers {"cookie" session-cookie}})
            issued-csrf-cookie (first (str/split (get-in bare-session-page [:headers "set-cookie"]) #";"))
            issued-csrf (second (re-find #"=([^;]+)" issued-csrf-cookie))
            logout (app {:request-method :post
                         :uri (str "/realms/" realm-id "/logout")
                         :headers {"origin" origin
                                   "cookie" (str session-cookie "; " issued-csrf-cookie)
                                   "content-type" "application/x-www-form-urlencoded"}
                         :body (ByteArrayInputStream. (.getBytes (str "csrf=" issued-csrf) "UTF-8"))})
            after-logout (app {:request-method :get :uri (str "/realms/" realm-id "/session")
                               :headers {"cookie" session-cookie}})]
        (is (= 200 (:status session-page)))
        (is (.contains (:body session-page) email))
        (is (not (.contains (:body session-page) "{:email")))
        (is (= 200 (:status bare-session-page)))
        (is (string? issued-csrf))
        (is (= 303 (:status logout)))
        (is (= 303 (:status after-logout))))
      (is (= 400 (:status duplicate)))
      (is (= 413 (:status oversized)))
      (is (string? (get-in oversized [:headers "x-correlation-id"])))
      (is (= 401 (:status query-password))))))

(deftest stale-login-epoch-is-forbidden-without-session-cookie
  (let [login-post (ns-resolve 'poc-idp.server 'login-post)
        response (with-redefs [auth/authenticate! (fn [& _] {:id (UUID/randomUUID) :session_epoch 2})
                               auth/issue-session! (fn [& _] (throw (ex-info "Realm indisponível" {:code :realm-unavailable})))]
                   (login-post nil {:id (UUID/randomUUID)} "Realm sintético"
                               "/realms/id/" "idp_session_test" false
                               {"email" "race@example.test" "password" "synthetic"}))]
    (is (= 403 (:status response)))
    (is (nil? (get-in response [:headers "set-cookie"])))))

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
