(ns poc-idp.test-runner
  (:require [clojure.string :as str]
            [clojure.test :as test]
            [poc-idp.access-test]
            [poc-idp.application-test]
            [poc-idp.assertion-integration-test]
            [poc-idp.assertion-persistence-test]
            [poc-idp.assertion-pool-db-test]
            [poc-idp.client-credential-test]
            [poc-idp.client-refresh-test]
            [poc-idp.client-test]
            [poc-idp.db :as db]
            [poc-idp.delegation-test]
            [poc-idp.delivery-test]
            [poc-idp.grants-route-db-test]
            [poc-idp.integration-test]
            [poc-idp.installation-admin-test]
            [poc-idp.installation-policy-test]
            [poc-idp.installation-rename-test]
            [poc-idp.invitation-test]
            [poc-idp.mfa-enrollment-integration-test]
            [poc-idp.mfa-enrollment-test]
            [poc-idp.mfa-factor-test]
            [poc-idp.mfa-login-integration-test]
            [poc-idp.mfa-pool-test]
            [poc-idp.introspection-credential-test]
            [poc-idp.oauth-authentication-evidence-test]
            [poc-idp.oauth-redemption-cut-test]
            [poc-idp.oauth-introspection-test]
            [poc-idp.oauth-introspection-concurrency-test]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-authorization-test]
            [poc-idp.oauth-client-test]
            [poc-idp.oauth-confidential-test]
            [poc-idp.oauth-confidential-token-test]
            [poc-idp.oauth-discovery-db-test]
            [poc-idp.oauth-emission-test]
            [poc-idp.oauth-exchange-signing-test]
            [poc-idp.oauth-exchange-test]
            [poc-idp.oauth-grants-test]
            [poc-idp.oauth-intent-test]
            [poc-idp.oauth-logout-jetty-test]
            [poc-idp.oauth-logout-route-test]
            [poc-idp.oauth-logout-session-test]
            [poc-idp.oauth-redemption-test]
            [poc-idp.oauth-refresh-policy-test]
            [poc-idp.oauth-refresh-rotation-test]
            [poc-idp.oauth-rotation-jti-test]
            [poc-idp.oauth-refresh-structure-test]
            [poc-idp.oauth-rotation-route-test]
            [poc-idp.oauth-routes-test]
            [poc-idp.operator-account-test]
            [poc-idp.password-test]
            [poc-idp.protection-test :as protection-test]
            [poc-idp.recovery-authority-test]
            [poc-idp.recovery-delivery-test]
            [poc-idp.recovery-test]
            [poc-idp.resource-test]
            [poc-idp.sdk-http-proof :as sdk-http-proof]
            [poc-idp.service-test]
            [poc-idp.session-guard-test]
            [poc-idp.demo-proof :as demo-proof]
            [poc-idp.token-jetty-test]
            [poc-idp.oauth-introspection-route-test]
            [poc-idp.oauth-introspection-jetty-test]
            [poc-idp.oauth-userinfo-jetty-test]
            [poc-idp.oauth-userinfo-route-test]
            [poc-idp.oauth-userinfo-guard-test])
  (:import [java.sql DriverManager]
           [org.testcontainers.postgresql PostgreSQLContainer]))

(def ^:private environment-datasource db/datasource)

(defn- fixture-config [purpose]
  (let [prefix (str "IDP_" (str/upper-case (name purpose)) "_DATABASE")]
    {:url (System/getProperty (str prefix "_URL"))
     :user (System/getProperty (str prefix "_USER"))
     :password (System/getProperty (str prefix "_PASSWORD"))}))

(defn- test-datasource
  ([purpose]
   (environment-datasource purpose (fixture-config purpose)))
  ;; open! passa a configuração explícita; aqui só a própria fixture sintética chega ao banco.
  ([purpose explicit-config]
   (when-not (= (fixture-config purpose) explicit-config)
     (throw (ex-info "Configuração explícita fora da fixture" {:code :configuration})))
   (environment-datasource purpose explicit-config)))

(defn- execute-sql! [url user password statements]
  (with-open [connection (DriverManager/getConnection url user password)]
    (doseq [statement statements]
      (with-open [sql (.createStatement connection)]
        (.execute sql statement)))))

(defn- configure-container! [container]
  (let [url (.getJdbcUrl container)
        user (.getUsername container)
        password (.getPassword container)
        roles {:migration ["idp_migrator" "synthetic-migration-only"]
               :admin ["idp_admin" "synthetic-admin-only"]
               :operator ["idp_cli_operator" "synthetic-cli-operator-only"]
               :runtime ["idp_runtime" "synthetic-runtime-only"]
               :mailer ["idp_mailer_login" "synthetic-mailer-only"]
               :recovery ["idp_recovery_login" "synthetic-recovery-only"]
               :mfa ["idp_mfa_login" "synthetic-mfa-only"]
               :assertion ["idp_assertion_login" "synthetic-assertion-only"]}]
    (doseq [[role [username role-password]] roles]
      (System/setProperty (str "IDP_" (str/upper-case (name role)) "_DATABASE_URL") url)
      (System/setProperty (str "IDP_" (str/upper-case (name role)) "_DATABASE_USER") username)
      (System/setProperty (str "IDP_" (str/upper-case (name role)) "_DATABASE_PASSWORD") role-password))
    (execute-sql! url user password
                  ["CREATE ROLE idp_migrator LOGIN PASSWORD 'synthetic-migration-only'"
                   "CREATE ROLE idp_admin LOGIN PASSWORD 'synthetic-admin-only'"
                   "CREATE ROLE idp_operator NOLOGIN"
                   "GRANT idp_operator TO idp_admin"
                   "CREATE ROLE idp_cli_operator LOGIN PASSWORD 'synthetic-cli-operator-only'"
                   "GRANT idp_operator TO idp_cli_operator"
                   "CREATE ROLE idp_admin_like LOGIN PASSWORD 'synthetic-admin-like-only'"
                   "CREATE ROLE idp_runtime LOGIN PASSWORD 'synthetic-runtime-only'"
                   "CREATE ROLE idp_mailer_login LOGIN PASSWORD 'synthetic-mailer-only'"
                   "CREATE ROLE idp_recovery_login LOGIN PASSWORD 'synthetic-recovery-only'"
                   "CREATE ROLE idp_mfa_login LOGIN PASSWORD 'synthetic-mfa-only'"
                   "CREATE ROLE idp_assertion_login LOGIN PASSWORD 'synthetic-assertion-only'"
                   "ALTER ROLE idp_migrator SET lock_timeout = '7s'"
                   "ALTER ROLE idp_migrator SET statement_timeout = '9s'"
                   "ALTER ROLE idp_admin SET lock_timeout = '11s'"
                   "ALTER ROLE idp_admin SET statement_timeout = '13s'"
                   "ALTER SCHEMA public OWNER TO idp_migrator"
                   "GRANT CREATE ON SCHEMA public TO PUBLIC"
                   "CREATE SCHEMA shadow"
                   "CREATE TABLE shadow.realms (id UUID PRIMARY KEY)"
                   "GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_admin, idp_runtime"])
    (execute-sql! url user password [(slurp "test/fixtures/api-bootstrap.sql")])
    (execute-sql! url user password ["GRANT idp_mailer TO idp_mailer_login"
                                     "ALTER ROLE idp_mailer_login IN DATABASE poc_idp_local_test SET log_parameter_max_length = 0"
                                     "ALTER ROLE idp_mailer_login IN DATABASE poc_idp_local_test SET log_parameter_max_length_on_error = 0"
                                     "GRANT idp_recovery_issuer TO idp_recovery_login"
                                     "ALTER ROLE idp_recovery_login IN DATABASE poc_idp_local_test SET log_parameter_max_length = 0"
                                     "ALTER ROLE idp_recovery_login IN DATABASE poc_idp_local_test SET log_parameter_max_length_on_error = 0"
                                     "GRANT idp_mfa_verifier TO idp_mfa_login"
                                     "ALTER ROLE idp_mfa_login IN DATABASE poc_idp_local_test SET log_parameter_max_length = 0"
                                     "ALTER ROLE idp_mfa_login IN DATABASE poc_idp_local_test SET log_parameter_max_length_on_error = 0"
                                     "GRANT idp_assertion_issuer TO idp_assertion_login"
                                     "ALTER ROLE idp_assertion_login IN DATABASE poc_idp_local_test SET log_parameter_max_length = 0"
                                     "ALTER ROLE idp_assertion_login IN DATABASE poc_idp_local_test SET log_parameter_max_length_on_error = 0"])
    (let [migration-ds (test-datasource :migration)]
      (try (migrations/migrate! migration-ds)
           (finally (db/close! migration-ds))))
    (execute-sql! url user password ["GRANT DELETE ON realms TO idp_admin"])
    (execute-sql! url user password [(slurp "test/fixtures/grants.sql")])
    (execute-sql! url user password ["GRANT SELECT ON realms, realm_users TO idp_admin_like"
                                     "GRANT UPDATE (active, auth_epoch) ON realm_users TO idp_admin_like"
                                     "GRANT SELECT (realm_id, user_id) ON realm_sessions TO idp_admin_like"
                                     "GRANT DELETE ON realm_sessions TO idp_admin_like"
                                     "GRANT SELECT, INSERT ON user_admin_events TO idp_admin_like"])
    (execute-sql! url user password ["CREATE DATABASE poc_idp_v003_test"
                                     "CREATE DATABASE poc_idp_timeout_test"])
    (let [v003-url (str/replace url "/poc_idp_local_test" "/poc_idp_v003_test")
          timeout-url (str/replace url "/poc_idp_local_test" "/poc_idp_timeout_test")]
      (execute-sql! v003-url user password ["ALTER SCHEMA public OWNER TO idp_migrator"
                                            "CREATE SCHEMA shadow"
                                            "CREATE TABLE shadow.realms (id UUID PRIMARY KEY)"
                                            "GRANT USAGE ON SCHEMA shadow TO idp_admin, idp_runtime"])
      (execute-sql! timeout-url user password ["ALTER SCHEMA public OWNER TO idp_migrator"
                                               "CREATE SCHEMA shadow"
                                               "GRANT USAGE ON SCHEMA shadow TO idp_admin, idp_runtime"])
      (doseq [database-url [v003-url timeout-url]]
        (execute-sql! database-url user password [(slurp "test/fixtures/api-bootstrap.sql")]))
      (System/setProperty "POC_IDP_V003_URL" v003-url)
      (System/setProperty "POC_IDP_TIMEOUT_URL" timeout-url))
    (System/setProperty "POC_IDP_SUPERUSER" user)
    (System/setProperty "POC_IDP_SUPERUSER_PASSWORD" password)))

(defn- run-upgrade-tests-reversed []
  (let [test-ns (the-ns 'poc-idp.integration-test)
        vars (mapv #(ns-resolve test-ns %)
                   ['runtime-timeouts-are-isolated-and-migrations-wait-past-runtime-limit
                    'populated-v003-upgrade-to-v004-is-atomic-and-retryable])]
    (binding [test/*report-counters* (ref test/*initial-report-counters*)]
      (test/do-report {:type :begin-test-ns :ns test-ns})
      (test/test-vars vars)
      (test/do-report {:type :end-test-ns :ns test-ns})
      (let [summary (assoc @test/*report-counters* :type :summary)]
        (test/do-report summary)
        summary))))

(defn- run-t4-isolation-tests []
  (let [test-ns (the-ns 'poc-idp.integration-test)
        vars (mapv #(ns-resolve test-ns %)
                   ['issue-session-rechecks-account-after-advisory-wait
                    'set-active-revokes-session-committed-after-advisory-wait])]
    (binding [test/*report-counters* (ref test/*initial-report-counters*)]
      (test/do-report {:type :begin-test-ns :ns test-ns})
      (test/test-vars vars)
      (test/do-report {:type :end-test-ns :ns test-ns})
      (let [summary (assoc @test/*report-counters* :type :summary)]
        (test/do-report summary)
        summary))))

(defn- run-ses03-tests []
  (let [vars (mapv (fn [[namespace name]] (ns-resolve (the-ns namespace) name))
                   [['poc-idp.password-test 'populated-v010-upgrades-and-reapplies-keeping-the-audit]
                    ['poc-idp.password-test 'logout-all-preserves-authentication-state-and-refuses-old-cookies]
                    ['poc-idp.password-test 'logout-all-origin-csrf-and-log-guards]
                    ['poc-idp.password-test 'concurrent-logout-all-revokes-once-and-rechecks-expiry-after-the-lock]
                    ['poc-idp.password-test 'logout-all-late-audit-failure-rolls-back-epoch-and-sessions]
                    ['poc-idp.password-test 'logout-all-function-validates-context-and-isolation]
                    ['poc-idp.delegation-test 'effective-database-privileges-allow-only-the-function]
                    ['poc-idp.protection-test 'unsafe-logging-refuses-before-the-token-is-sent]
                    ['poc-idp.protection-test 'accept-invite-acl-allows-only-a-configured-login]
                    ['poc-idp.protection-test 'bootstrap-and-migration-check-the-same-boundary]])]
    (binding [test/*report-counters* (ref test/*initial-report-counters*)]
      (test/test-vars vars)
      (let [summary (assoc @test/*report-counters* :type :summary)]
        (test/do-report summary)
        summary))))

(defn- run-assertion-integration-tests
  "Janela focal do marco 2.1: conferência da abertura, jornada pela rota, reaplicação sobre base populada e a matriz
  efetiva de privilégios, cada prova uma vez, com um só total."
  []
  (let [namespaces (test/run-tests 'poc-idp.assertion-pool-db-test 'poc-idp.assertion-integration-test
                                   'poc-idp.assertion-persistence-test)
        matrix (binding [test/*report-counters* (ref test/*initial-report-counters*)]
                 (test/test-vars [#'poc-idp.delegation-test/effective-database-privileges-allow-only-the-function
                                  #'protection-test/alternative-runtime-login-is-protected-only-after-bootstrap])
                 @test/*report-counters*)
        total (merge-with + (dissoc namespaces :type) matrix)]
    (println "Focal 2.1:" total)
    total))

(defn select-suite [args]
  (let [args (vec args)]
    (case args
      ["--upgrade-tests-reversed"] (fn [] (run-upgrade-tests-reversed))
      ["--t4-isolation-tests"] (fn [] (run-t4-isolation-tests))
      ["--ses03-tests"] (fn [] (run-ses03-tests))
      ["--resource-tests"] (fn [] (test/run-tests 'poc-idp.resource-test))
      ["--demo-tests"] (fn [] (demo-proof/run-proof))
      ["--service-tests"] (fn [] (test/run-tests 'poc-idp.service-test))
      ["--assertion-persistence-tests"] (fn [] (test/run-tests 'poc-idp.assertion-persistence-test))
      ["--assertion-integration-tests"] (fn [] (run-assertion-integration-tests))
      ["--password-rehash-tests"] (fn []
                                    (let [summary (ref {:test 0 :pass 0 :fail 0 :error 0})]
                                      (binding [test/*report-counters* summary]
                                        (test/test-vars [#'poc-idp.password-test/login-rehash-is-audited-once-and-password-change-wins-after-verification
                                                         #'poc-idp.password-test/rehash-function-reapplies-with-only-runtime-execute
                                                         #'poc-idp.recovery-test/recovery-winning-after-password-verification-discards-login-rehash
                                                         #'poc-idp.oauth-routes-test/unavailable-account-after-consumed-login-proof-stays-local]))
                                      (let [result @summary]
                                        (println "Password rehash focal:" result)
                                        (when-not (= 4 (:test result))
                                          (throw (ex-info "contagem inesperada no seletor focal de rehash" {:code :test-count})))
                                        result)))
      ["--sdk-http-tests"] (fn [] (sdk-http-proof/run-proof))
      ["--oauth-introspection-credential-cli-tests"] (fn [] (test/run-tests 'poc-idp.introspection-credential-test))
      ["--oauth-introspection-tests"] (fn [] (test/run-tests 'poc-idp.oauth-introspection-test))
      ["--oauth-introspection-concurrency-tests"] (fn [] (test/run-tests 'poc-idp.oauth-introspection-concurrency-test))
      ["--oauth-introspection-route-tests"] (fn [] (test/run-tests 'poc-idp.oauth-introspection-route-test))
      ["--oauth-introspection-jetty-tests"] (fn [] (test/run-tests 'poc-idp.oauth-introspection-jetty-test))
      ["--oauth-userinfo-jetty-tests"] (fn [] (test/run-tests 'poc-idp.oauth-userinfo-jetty-test))
      ["--oauth-userinfo-route-tests"] (fn [] (test/run-tests 'poc-idp.oauth-userinfo-route-test))
      ["--oauth-userinfo-guard-tests"] (fn [] (test/run-tests 'poc-idp.oauth-userinfo-guard-test))
      ["--oauth-logout-session-tests"] (fn [] (test/run-tests 'poc-idp.oauth-logout-session-test))
      ["--oauth-logout-jetty-tests"] (fn [] (test/run-tests 'poc-idp.oauth-logout-jetty-test))
      ["--oauth-logout-route-tests"] (fn [] (test/run-tests 'poc-idp.oauth-logout-route-test))
      ["--oauth-client-tests"] (fn [] (test/run-tests 'poc-idp.oauth-client-test))
      ["--oauth-intent-tests"] (fn [] (test/run-tests 'poc-idp.oauth-intent-test))
      ["--oauth-authorization-tests"] (fn [] (test/run-tests 'poc-idp.oauth-authorization-test))
      ["--oauth-redemption-tests"] (fn [] (test/run-tests 'poc-idp.oauth-redemption-test))
      ["--oauth-grant-tests"] (fn [] (test/run-tests 'poc-idp.oauth-grants-test))
      ["--oauth-exchange-tests"] (fn [] (test/run-tests 'poc-idp.oauth-exchange-test))
      ["--oauth-exchange-signing-tests"] (fn [] (test/run-tests 'poc-idp.oauth-exchange-signing-test))
      ["--oauth-authentication-evidence-tests"]
      (fn [] (test/run-tests 'poc-idp.oauth-authentication-evidence-test))
      ["--oauth-redemption-cut-tests"] (fn [] (test/run-tests 'poc-idp.oauth-redemption-cut-test))
      ["--oauth-route-tests"] (fn [] (test/run-tests 'poc-idp.oauth-routes-test))
      ["--oauth-discovery-tests"] (fn [] (test/run-tests 'poc-idp.oauth-discovery-db-test))
      ["--oauth-emission-tests"] (fn [] (test/run-tests 'poc-idp.oauth-emission-test))
      ["--oauth-confidential-token-tests"] (fn [] (test/run-tests 'poc-idp.oauth-confidential-token-test))
      ["--oauth-grants-route-tests"] (fn [] (test/run-tests 'poc-idp.grants-route-db-test))
      ["--oauth-jetty-tests"] (fn [] (test/run-tests 'poc-idp.token-jetty-test))
      ["--oauth-confidential-tests"] (fn [] (test/run-tests 'poc-idp.oauth-confidential-test))
      ["--oauth-confidential-cli-tests"] (fn [] (test/run-tests 'poc-idp.client-credential-test))
      ["--oauth-refresh-policy-tests"] (fn [] (test/run-tests 'poc-idp.oauth-refresh-policy-test))
      ["--oauth-refresh-structure-tests"] (fn [] (test/run-tests 'poc-idp.oauth-refresh-structure-test))
      ["--oauth-rotation-route-tests"] (fn [] (test/run-tests 'poc-idp.oauth-rotation-route-test))
      ["--oauth-refresh-rotation-tests"] (fn [] (test/run-tests 'poc-idp.oauth-refresh-rotation-test))
      ["--oauth-rotation-jti-tests"] (fn [] (test/run-tests 'poc-idp.oauth-rotation-jti-test))
      ["--oauth-refresh-cli-tests"] (fn [] (test/run-tests 'poc-idp.client-refresh-test))
      ["--recovery-tests"] (fn [] (test/run-tests 'poc-idp.recovery-test
                                                  'poc-idp.recovery-authority-test
                                                  'poc-idp.recovery-delivery-test))
      ["--v010-runtime-login-acl"] (fn [] (let [summary (ref {:test 0 :pass 0 :fail 0 :error 0})]
                                            (binding [test/*report-counters* summary]
                                              (test/test-vars [#'protection-test/accept-invite-acl-allows-only-a-configured-login
                                                               #'protection-test/bootstrap-and-migration-check-the-same-boundary]))
                                            (println "Focal V010:" @summary)
                                            @summary))
      ["--session-guard-tests"] (fn [] (test/run-tests 'poc-idp.session-guard-test))
      ["--mfa-factor-tests"] (fn [] (test/run-tests 'poc-idp.session-guard-test 'poc-idp.mfa-factor-test))
      ["--mfa-enrollment-tests"] (fn [] (test/run-tests 'poc-idp.mfa-enrollment-test))
      ["--mfa-enrollment-adapter-tests"] (fn [] (test/run-tests 'poc-idp.mfa-enrollment-integration-test))
      ["--mfa-pool-tests"] (fn [] (test/run-tests 'poc-idp.mfa-pool-test))
      ["--mfa-login-tests"] (fn [] (test/run-tests 'poc-idp.mfa-login-integration-test))
      ["--installation-admin-tests"] (fn [] (test/run-tests 'poc-idp.installation-admin-test))
      ["--installation-policy-tests"] (fn [] (test/run-tests 'poc-idp.installation-policy-test))
      ["--installation-rename-tests"] (fn [] (test/run-tests 'poc-idp.installation-rename-test))
      [] (fn [] (test/run-tests 'poc-idp.integration-test 'poc-idp.operator-account-test
                                'poc-idp.delegation-test 'poc-idp.protection-test
                                'poc-idp.application-test 'poc-idp.client-test
                                'poc-idp.client-credential-test
                                'poc-idp.access-test 'poc-idp.invitation-test
                                'poc-idp.password-test 'poc-idp.delivery-test
                                'poc-idp.recovery-test
                                'poc-idp.recovery-authority-test
                                'poc-idp.recovery-delivery-test
                                'poc-idp.resource-test
                                'poc-idp.oauth-client-test
                                'poc-idp.oauth-intent-test
                                'poc-idp.oauth-authorization-test
                                'poc-idp.oauth-redemption-test
                                'poc-idp.oauth-grants-test
                                'poc-idp.oauth-exchange-test
                                'poc-idp.oauth-exchange-signing-test
                                'poc-idp.oauth-authentication-evidence-test
                                'poc-idp.oauth-redemption-cut-test
                                'poc-idp.oauth-routes-test
                                'poc-idp.oauth-discovery-db-test
                                'poc-idp.oauth-emission-test
                                'poc-idp.oauth-confidential-token-test
                                'poc-idp.grants-route-db-test
                                'poc-idp.token-jetty-test
                                'poc-idp.oauth-confidential-test
                                'poc-idp.client-refresh-test
                                'poc-idp.oauth-refresh-policy-test
                                'poc-idp.oauth-refresh-structure-test
                                'poc-idp.oauth-rotation-route-test
                                'poc-idp.oauth-refresh-rotation-test
                                'poc-idp.oauth-rotation-jti-test
                                'poc-idp.introspection-credential-test
                                'poc-idp.oauth-introspection-test
                                'poc-idp.oauth-introspection-concurrency-test
                                'poc-idp.oauth-introspection-route-test
                                'poc-idp.oauth-introspection-jetty-test
                                'poc-idp.oauth-userinfo-jetty-test
                                'poc-idp.oauth-userinfo-route-test
                                'poc-idp.service-test
                                'poc-idp.mfa-factor-test
                                'poc-idp.mfa-enrollment-test
                                'poc-idp.mfa-enrollment-integration-test
                                'poc-idp.mfa-login-integration-test
                                'poc-idp.mfa-pool-test
                                'poc-idp.session-guard-test
                                'poc-idp.assertion-persistence-test
                                'poc-idp.assertion-pool-db-test
                                'poc-idp.assertion-integration-test
                                'poc-idp.oauth-userinfo-guard-test
                                'poc-idp.oauth-logout-session-test
                                'poc-idp.oauth-logout-jetty-test
                                'poc-idp.oauth-logout-route-test
                                'poc-idp.installation-admin-test
                                'poc-idp.installation-policy-test
                                'poc-idp.installation-rename-test))
      nil)))

(defn -main [& args]
  (let [suite (select-suite args)]
    (if-not suite
      (do (binding [*out* *err*] (println "Unknown integration test selector")) (System/exit 2))
      (let [container (doto (PostgreSQLContainer. "postgres:17.6")
                        (.withDatabaseName "poc_idp_local_test"))
            failed? (try
                      (.start container)
                      (configure-container! container)
                      (reset! protection-test/server-log #(.getLogs container))
                      (let [{:keys [fail error]} (with-redefs [db/datasource test-datasource]
                                                   (suite))]
                        (pos? (+ fail error)))
                      (finally
                        (try
                          (when (.isRunning container)
                            (.stop container))
                          (finally (shutdown-agents)))))]
        (when failed?
          (System/exit 1))))))
