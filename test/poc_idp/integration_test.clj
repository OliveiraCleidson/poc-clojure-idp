(ns poc-idp.integration-test
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.migrations :as migrations]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.test-support :as test-support])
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
        ;; Emissor: só o que o teste definiu.
        _ (doseq [name ["IDP_MAILER_DATABASE_URL" "IDP_MAILER_DATABASE_USER" "IDP_MAILER_DATABASE_PASSWORD"
                        "IDP_SMTP_PORT" "IDP_SMTP_FROM" "IDP_PUBLIC_ORIGIN" "IDP_SMTP_READ_TIMEOUT_MS"]]
            (when-let [value (System/getProperty name)]
              (.put (.environment builder) name value)))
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
        (doseq [[k v] previous] (if v (System/setProperty k v) (System/clearProperty k)))))))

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

(def session-grants
  "O que a matriz dá ao runtime em realm_sessions, retirando antes a concessão ampla."
  ["REVOKE INSERT, UPDATE ON realm_sessions FROM idp_runtime"
   "GRANT SELECT, DELETE ON realm_sessions TO idp_runtime"
   "GRANT INSERT (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at), UPDATE (last_seen_at, idle_expires_at) ON realm_sessions TO idp_runtime"])

(defn expire-session!
  "Fixture do superusuário, limitada a um prazo de uma sessão: a web já não consegue vencê-la."
  [column token]
  (let [sql (case column
              :idle "UPDATE realm_sessions SET idle_expires_at = statement_timestamp() - interval '1 second' WHERE token_hash = ?"
              :absolute "UPDATE realm_sessions SET absolute_expires_at = statement_timestamp() - interval '1 second' WHERE token_hash = ?")]
    (independent-query sql (token-hash token))))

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
        :else (do (Thread/yield) (recur))))))

(defn- with-role-isolation [purpose isolation run]
  (let [prefix (str "IDP_" (str/upper-case (name purpose)) "_DATABASE")
        role (System/getProperty (str prefix "_USER"))
        url-property (str prefix "_URL")
        role-url (System/getProperty url-property)
        url (System/getProperty "IDP_ADMIN_DATABASE_URL")
        superuser (System/getProperty "POC_IDP_SUPERUSER")
        password (System/getProperty "POC_IDP_SUPERUSER_PASSWORD")]
    (when-not (and (contains? #{"idp_admin" "idp_runtime"} role)
                   (contains? #{"read committed" "repeatable read"} isolation))
      (throw (ex-info "Configuração sintética de isolamento inválida" {})))
    (with-open [connection (DriverManager/getConnection url superuser password)]
      (jdbc/execute! connection [(str "ALTER ROLE " role " SET default_transaction_isolation = '" isolation "'")])
      (try
        (run)
        (finally
          (System/setProperty url-property role-url)
          (jdbc/execute! connection [(str "ALTER ROLE " role " RESET default_transaction_isolation")]))))))

(defn- connection-settings [ds]
  (jdbc/execute-one! ds
                     ["SELECT pg_backend_pid() AS pid, current_setting('transaction_isolation') AS isolation, current_setting('default_transaction_isolation') AS default_isolation"]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn- realm-session-epoch [ds realm-id]
  (:session_epoch (jdbc/execute-one! ds ["SELECT session_epoch FROM realms WHERE id = ?" realm-id]
                                     {:builder-fn rs/as-unqualified-lower-maps})))

(defn- session-count [realm-id user-id]
  (:sessions (first (independent-query "SELECT count(*) AS sessions FROM realm_sessions WHERE realm_id = ? AND user_id = ?"
                                       realm-id user-id))))

(defn- write-account-in-transaction! [tx realm-id user-id action]
  ((ns-resolve 'poc-idp.auth 'write-account!) tx realm-id user-id action nil (UUID/randomUUID)))

(deftest issue-session-rechecks-account-after-advisory-wait
  (doseq [[configured-isolation expected-isolation]
          [["read committed" "read committed"] ["repeatable read" "repeatable read"]]]
    (testing (str "runtime configured " configured-isolation)
      (with-role-isolation :runtime configured-isolation
        (fn []
          (with-open [admin-ds (db/datasource :admin)
                      migration-ds (db/datasource :migration)
                      runtime-ds (db/datasource :runtime)]
            (let [runtime-settings (connection-settings runtime-ds)]
              (is (= expected-isolation (:default_isolation runtime-settings))
                  "o padrão configurado no papel runtime é verificado antes da transação")
              (let [realm-id (:id (realms/create! admin-ds (str "T4b " (UUID/randomUUID))))
                    email (str "t4b-" realm-id "@example.test")
                    user (auth/provision! admin-ds realm-id email (.toCharArray "Synthetic-t4b-pass!"))
                    authenticated (auth/authenticate! runtime-ds realm-id email (.toCharArray "Synthetic-t4b-pass!"))
                    original-lock auth/lock-realm!
                    issuer-pid (promise)
                    issued (promise)
                    initial-session-epoch (realm-session-epoch admin-ds realm-id)
                    initial-auth-epoch (:auth_epoch (:account (account-state realm-id (:id user))))
                    barrier-confirmed? (atom false)
                    issuer (Thread. #(deliver issued
                                              (try {:token (auth/issue-session! runtime-ds realm-id (:id user)
                                                                                (:session_epoch authenticated)
                                                                                (:auth_epoch authenticated))}
                                                   (catch Throwable exception exception)))
                                    "session-issuer")]
                (try
                  (with-redefs [auth/lock-realm!
                                (fn [tx id]
                                  (if (= "session-issuer" (.getName (Thread/currentThread)))
                                    (let [state (jdbc/execute-one! tx
                                                                   ["SELECT pg_backend_pid() AS pid, current_setting('transaction_isolation') AS isolation"]
                                                                   {:builder-fn rs/as-unqualified-lower-maps})]
                                      (deliver issuer-pid state)
                                      (original-lock tx id))
                                    (original-lock tx id)))]
                    (jdbc/with-transaction [tx admin-ds]
                      (original-lock tx realm-id)
                      (.start issuer)
                      (let [state (await-signal! issuer-pid 3000 "backend e isolamento de T4b")
                            holder-pid (:pid (jdbc/execute-one! tx ["SELECT pg_backend_pid() AS pid"]
                                                                {:builder-fn rs/as-unqualified-lower-maps}))]
                        (is (= "read committed" (:isolation state))
                            "T4b observa transaction_isolation antes do lock de produto")
                        (if (wait-for-blocked-backend migration-ds (:pid state) holder-pid 2000)
                          (do
                            (reset! barrier-confirmed? true)
                            (let [suspended (write-account-in-transaction! tx realm-id (:id user) "suspend")]
                              (is (true? (:changed suspended)) "a transição para suspensa registra changed=true")
                              (is (false? (get-in suspended [:user :active])) "a conta fica suspensa dentro do commit")
                              (let [reactivated (write-account-in-transaction! tx realm-id (:id user) "reactivate")]
                                (is (true? (:changed reactivated)) "a transição para ativa registra changed=true")
                                (is (true? (get-in reactivated [:user :active])) "a conta fica ativa dentro do commit"))))
                          (is false "T4b abortado: observador não confirmou o par de PIDs; sem conclusão sobre o produto")))))
                  (finally
                    (.join issuer 5000)
                    (is (not (.isAlive issuer)) "a emissão T4b encerra após limpeza limitada")))
                (when @barrier-confirmed?
                  (let [issued-result (deref issued 0 ::timeout)]
                    (is (and (not= ::timeout issued-result) (not (.isAlive issuer)))
                        "a emissão conclui dentro do prazo após o commit da suspensão e reativação")
                    (is (and (instance? clojure.lang.ExceptionInfo issued-result)
                             (= :account-unavailable (:code (ex-data issued-result))))
                        "a emissão recusa pelo domínio account-unavailable"))
                  (is (= 0 (session-count realm-id (:id user)))
                      "outra conexão não observa uma sessão emitida com geração obsoleta")
                  (is (true? (:active (auth/get-user admin-ds realm-id (str (:id user)))))
                      "a conta termina ativa")
                  (is (= (+ initial-auth-epoch 2)
                         (:auth_epoch (:account (account-state realm-id (:id user)))))
                      "as duas transições avançam auth_epoch da conta")
                  (is (= initial-session-epoch (realm-session-epoch admin-ds realm-id))
                      "as transições de conta não alteram session_epoch do realm")
                  (let [reused (connection-settings runtime-ds)]
                    (is (= (:pid runtime-settings) (:pid @issuer-pid))
                        "a transação executou na conexão cuja configuração original foi lida")
                    (is (= (:pid @issuer-pid) (:pid reused))
                        "o Hikari devolve e reutiliza a mesma conexão física após a recusa")
                    (is (= expected-isolation (:default_isolation reused))
                        "o padrão de isolamento é restaurado após a recusa")))))))))))

(deftest set-active-revokes-session-committed-after-advisory-wait
  (doseq [[configured-isolation expected-isolation]
          [["read committed" "read committed"] ["repeatable read" "repeatable read"]]]
    (testing (str "admin configured " configured-isolation)
      (with-role-isolation :admin configured-isolation
        (fn []
          (with-open [admin-ds (db/datasource :admin)
                      observer (DriverManager/getConnection
                                (System/getProperty "IDP_MIGRATION_DATABASE_URL")
                                (System/getProperty "POC_IDP_SUPERUSER")
                                (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))
                      runtime-ds (db/datasource :runtime)]
            (is (.getAutoCommit observer) "o observador usa conexão independente em autocommit")
            (let [admin-settings (connection-settings admin-ds)]
              (is (= expected-isolation (:default_isolation admin-settings))
                  "o padrão configurado no papel administrador é verificado antes da transação")
              (let [realm-id (:id (realms/create! admin-ds (str "T4c " (UUID/randomUUID))))
                    email (str "t4c-" realm-id "@example.test")
                    user (auth/provision! admin-ds realm-id email (.toCharArray "Synthetic-t4c-pass!"))
                    authenticated (auth/authenticate! runtime-ds realm-id email (.toCharArray "Synthetic-t4c-pass!"))
                    original-lock auth/lock-realm!
                    original-execute jdbc/execute-one!
                    session-written (CountDownLatch. 1)
                    release-issuer (CountDownLatch. 1)
                    issuer-pid (promise)
                    setter-connection (promise)
                    issued (promise)
                    deactivated (promise)
                    issuer (Thread. #(deliver issued
                                              (try {:token (auth/issue-session! runtime-ds realm-id (:id user)
                                                                                (:session_epoch authenticated)
                                                                                (:auth_epoch authenticated))}
                                                   (catch Throwable exception exception)))
                                    "session-issuer")
                    deactivator (Thread. #(deliver deactivated
                                                   (try (realms/set-active! admin-ds (str realm-id) false)
                                                        (catch Throwable exception exception)))
                                         "realm-deactivator")]
                (with-redefs [auth/lock-realm!
                              (fn [tx id]
                                (when (= "realm-deactivator" (.getName (Thread/currentThread)))
                                  (deliver setter-connection
                                           (jdbc/execute-one! tx
                                                              ["SELECT pg_backend_pid() AS pid, current_setting('transaction_isolation') AS isolation"]
                                                              {:builder-fn rs/as-unqualified-lower-maps})))
                                (original-lock tx id))
                              jdbc/execute-one!
                              (fn [tx sql & options]
                                (let [result (apply original-execute (into [tx sql] options))]
                                  (when (and (= "session-issuer" (.getName (Thread/currentThread)))
                                             (string? (first sql))
                                             (str/includes? (first sql) "INSERT INTO realm_sessions"))
                                    (deliver issuer-pid (:pid (original-execute tx ["SELECT pg_backend_pid() AS pid"]
                                                                                {:builder-fn rs/as-unqualified-lower-maps})))
                                    (.countDown session-written)
                                    (when-not (.await release-issuer 5 TimeUnit/SECONDS)
                                      (throw (ex-info "barreira de T4c expirou" {}))))
                                  result))]
                  (.start issuer)
                  (try
                    (let [session-ready? (.await session-written 5 TimeUnit/SECONDS)]
                      (if session-ready?
                        (let [holder-pid (deref issuer-pid 0 ::timeout)
                              holder-has-lock? (and (not= ::timeout holder-pid)
                                                    (some :granted
                                                          (jdbc/execute! observer
                                                                         ["SELECT granted FROM pg_locks WHERE pid = ? AND locktype = 'advisory'"
                                                                          holder-pid]
                                                                         {:builder-fn rs/as-unqualified-lower-maps})))]
                          (is holder-has-lock?
                              "T4c abortado: observador não confirmou a trava do emissor; sem conclusão sobre o produto")
                          (when holder-has-lock?
                            (.start deactivator)
                            (let [admin-connection (await-signal! setter-connection 1000
                                                                  "PID e isolamento do desativador antes do lock")]
                              (if (wait-for-blocked-backend observer (:pid admin-connection) holder-pid 1200)
                                (do
                                  (.countDown release-issuer)
                                  (.join issuer 5000)
                                  (.join deactivator 15000)
                                  (let [issued-result (deref issued 0 ::timeout)
                                        deactivated-result (deref deactivated 0 ::timeout)
                                        token (when (map? issued-result) (:token issued-result))]
                                    (is (integer? (:pid admin-connection))
                                        "PID exato do desativador capturado antes da trava")
                                    (is (and (map? issued-result) (not (instance? Throwable issued-result)))
                                        "a emissão confirma antes da desativação")
                                    (is (and (not= ::timeout deactivated-result)
                                             (not (instance? Throwable deactivated-result)))
                                        "a desativação confirma após a emissão")
                                    (is (= "read committed" (:isolation admin-connection))
                                        "T4c observa transaction_isolation antes do lock de produto")
                                    (is (= (:pid admin-settings) (:pid admin-connection))
                                        "T4c usa a conexão física cujo padrão foi verificado no empréstimo anterior")
                                    (is (and (string? token) (seq token))
                                        "T4c confirma emissão de token não vazio")
                                    (is (false? (:active (realms/get-by-id admin-ds (str realm-id))))
                                        "realm fica observavelmente inativo depois da desativação")
                                    (let [after-deactivation (connection-settings admin-ds)]
                                      (is (= (:pid admin-connection) (:pid after-deactivation))
                                          "Hikari reutiliza a conexão física após desativar")
                                      (is (= expected-isolation (:default_isolation after-deactivation))
                                          "o padrão de isolamento volta após desativar"))
                                    (realms/set-active! admin-ds (str realm-id) true)
                                    (is (true? (:active (realms/get-by-id admin-ds (str realm-id))))
                                        "realm fica observavelmente ativo depois da reativação")
                                    (is (= 0 (session-count realm-id (:id user)))
                                        "outra conexão não encontra sessão sobrevivente após desativar e reativar")
                                    (is (and (string? token)
                                             (nil? (auth/session-user runtime-ds realm-id token)))
                                        "a sessão confirmada antes da desativação está revogada depois da reativação")
                                    (let [after-reactivation (connection-settings admin-ds)]
                                      (is (= (:pid admin-connection) (:pid after-reactivation))
                                          "Hikari reutiliza a mesma conexão física após reativar")
                                      (is (= expected-isolation (:default_isolation after-reactivation))
                                          "o padrão de isolamento volta após reativar"))))
                                (is false "barreira não alcançada; T4c abortado sem conclusão sobre o produto")))))
                        (is false "T4c abortado: emissor não alcançou a inserção; sem conclusão sobre o produto")))
                    (finally
                      (.countDown release-issuer)
                      (.join issuer 5000)
                      (when (.isAlive deactivator) (.join deactivator 15000))
                      (is (not (.isAlive issuer)) "emissor T4c encerra após liberação limitada")
                      (is (not (.isAlive deactivator)) "desativador T4c encerra após join limitado"))))))))))))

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
        ;; Base antiga: a matriz anterior à V029 dava INSERT e UPDATE de tabela.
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
              (is (= 503 (:status ((server/handler runtime-ds "http://127.0.0.1:8080" false)
                                   {:request-method :get :uri "/api/health/ready" :headers {}})))
                  "a concessão ampla antiga retira a prontidão")
              ;; A prontidão também exige a entrada de resgate (V030), que só a matriz concede.
              (doseq [statement (concat session-grants ["GRANT USAGE ON SCHEMA idp_api TO idp_runtime"])]
                (jdbc/execute! connection [statement]))
              (is (= 503 (:status ((server/handler runtime-ds "http://127.0.0.1:8080" false)
                                   {:request-method :get :uri "/api/health/ready" :headers {}})))
                  "sessão e USAGE sem o EXECUTE da V4 não dão prontidão")
              (jdbc/execute! connection [(str "GRANT EXECUTE ON FUNCTION idp_api.redeem_oauth_code_v4"
                                              "(uuid, uuid, bytea, text, bytea, text, text, bytea) TO idp_runtime")])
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
  (let [verified (atom [])
        realm-id (UUID/randomUUID)]
    (with-redefs-fn {#'auth/allow-attempt? (fn [& _] true)
                     #'jdbc/execute-one! (fn [_ sql & _]
                                           (when (= "present@example.test" (nth sql 2 nil))
                                             {:id (UUID/randomUUID) :password_hash "encoded" :session_epoch 0}))
                     #'password-hash-provider/verify-result
                     (fn [encoded _ _] (swap! verified conj encoded) {:valid? false})}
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
      (doseq [[privilege table grant] [["INSERT" "login_attempts" "SELECT, INSERT, UPDATE"]
                                       ["UPDATE" "login_attempts" "SELECT, INSERT, UPDATE"]]]
        (jdbc/execute! migration-ds [(str "REVOKE " privilege " ON " table " FROM idp_runtime")])
        (is (= 503 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}})))
            (str "prontidão requer " privilege " em " table))
        (jdbc/execute! migration-ds [(str "GRANT " grant " ON " table " TO idp_runtime")]))
      (doseq [change ["REVOKE INSERT ON realm_sessions FROM idp_runtime"
                      "REVOKE UPDATE ON realm_sessions FROM idp_runtime"
                      "REVOKE DELETE ON realm_sessions FROM idp_runtime"
                      "GRANT INSERT ON realm_sessions TO idp_runtime"
                      "GRANT UPDATE ON realm_sessions TO idp_runtime"
                      "GRANT INSERT (mfa_credential_id) ON realm_sessions TO idp_runtime"
                      "GRANT UPDATE (absolute_expires_at) ON realm_sessions TO idp_runtime"]]
        (jdbc/execute! migration-ds [change])
        (try
          (is (= 503 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}}))) change)
          (finally
            (doseq [statement session-grants]
              (jdbc/execute! migration-ds [statement]))))
        (is (= 200 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}}))) change))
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
              migration-ds (db/datasource :migration)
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
      (expire-session! :idle idle-token)
      (is (nil? (auth/session-user runtime-ds realm-id idle-token)) "expiração ociosa revoga a sessão")
      (expire-session! :absolute absolute-token)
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
                                        ;; O dono da tabela encurta o prazo; quem lê é o runtime.
                                        (jdbc/with-transaction [tx migration-ds]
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

(deftest stale-login-epoch-is-refused-like-a-wrong-password
  (let [login-post (ns-resolve 'poc-idp.server.session-endpoint 'login-post)
        response (with-redefs [auth/login-session! (fn [& _]
                                                     (throw (ex-info "Realm indisponível" {:code :realm-unavailable})))]
                   (login-post nil {:id (UUID/randomUUID)} "Realm sintético"
                               "/realms/id/" "idp_session_test" false
                               {"email" "race@example.test" "password" "synthetic"} (str (UUID/randomUUID))))]
    (is (= 401 (:status response)) "a recusa é a da senha errada")
    (is (nil? (get-in response [:headers "set-cookie"])))))
