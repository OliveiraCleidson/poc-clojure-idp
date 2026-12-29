(ns poc-idp.db
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [com.zaxxer.hikari HikariConfig HikariDataSource]
           [java.sql Connection SQLException]
           [java.util Properties]
           [org.postgresql Driver]
           [org.postgresql PGConnection]
           [org.postgresql.jdbc PreferQueryMode]
           [org.postgresql.util PSQLException]))

(def ^:private log-lock (Object.))

(defn log-json! [line]
  (locking log-lock
    (println line)
    (flush)))

;; O JUL guarda os loggers por referência fraca: sem estas, uma coleta leva junto o nível e o corte de propagação, e o
;; driver volta a entregar, parâmetros inclusive, ao que a raiz tiver.
(def ^:private driver-loggers
  (mapv #(java.util.logging.Logger/getLogger %) ["org.postgresql" "org.postgresql.ssl.PGjdbcHostnameVerifier"]))

(run! #(.setLevel ^java.util.logging.Logger % java.util.logging.Level/OFF) driver-loggers)
(.setUseParentHandlers ^java.util.logging.Logger (first driver-loggers) false)
;; pgJDBC's hostname verifier can retain a JUL logger created before its
;; package logger is configured. Keep JUL handlers silent; application events
;; use log-json! and remain the only stdout/stderr contract.
(doseq [handler (.getHandlers (java.util.logging.Logger/getLogger ""))]
  (.setLevel handler java.util.logging.Level/OFF))

(defn failure-kind [exception]
  (let [causes (take-while some? (iterate ex-cause exception))
        sql-error (some #(when (instance? java.sql.SQLException %) %) causes)
        state (some-> sql-error .getSQLState)
        text (->> causes (keep ex-message) (str/join " ") str/lower-case)
        tls-cause? (some #(or (instance? javax.net.ssl.SSLHandshakeException %)
                              (instance? javax.net.ssl.SSLPeerUnverifiedException %)
                              (instance? java.security.cert.CertificateException %)
                              (instance? java.security.cert.CertPathValidatorException %))
                         causes)
        tls-message? (some #(str/includes? text %)
                           ["pkix" "certificate" "ssl handshake" "sslhandshake"
                            "subject alternative" "could not be verified by hostnameverifier" "peer not authenticated"
                            "server does not support ssl"])]
    (cond
      (= state "28P01") :database-credentials
      (= state "28000") :database-access-policy
      (= state "42501") :database-permission
      (and state (str/starts-with? state "28")) :database-credentials
      (and state (or (str/starts-with? state "42") (str/starts-with? state "3F"))) :database-schema
      (or tls-cause? tls-message?) :database-tls
      (and state (or (str/starts-with? state "08") (str/starts-with? state "55P") (str/starts-with? state "57P"))) :database-unavailable
      (and text (str/includes? text "no pg_hba.conf entry")) :database-access-policy
      :else :database)))

(defn idle-transaction-termination?
  "O PostgreSQL encerrou o backend por ociosidade com a transação aberta (25P03) e o rollback também falhou?
  Reconhece só o invólucro que o next.jdbc monta nesse caso: ex-info sem causa, com :handling e :rollback, em que
  a primária é PSQLException 25P03. Não consulta mensagem, estado do rollback nem exceções seguintes."
  [exception]
  (and (instance? clojure.lang.ExceptionInfo exception)
       (nil? (ex-cause exception))
       (let [{:keys [handling rollback] :as data} (ex-data exception)]
         (and (= 2 (count data))
              (instance? PSQLException handling)
              (instance? SQLException rollback)
              (= "25P03" (.getSQLState ^PSQLException handling))))))

;; Canais medidos no PostgreSQL 17.6 em que um parâmetro vinculado chega ao log do servidor.
(def ^:private parameter-settings
  (str "SELECT current_setting('log_parameter_max_length') AS normal, "
       "current_setting('log_parameter_max_length_on_error') AS on_error, "
       "current_setting('debug_print_plan') AS plan, "
       "current_setting('auto_explain.log_min_duration', true) AS explain"))

(defn parameter-exposure
  "Motivo pelo qual um segredo enviado como parâmetro nesta conexão poderia ir para o log, ou nil."
  [^Connection connection]
  (if (= PreferQueryMode/SIMPLE (.getPreferQueryMode ^PGConnection (.unwrap connection PGConnection)))
    :simple-query-mode
    (let [{:keys [normal on_error plan explain]}
          (jdbc/execute-one! connection [parameter-settings] {:builder-fn rs/as-unqualified-lower-maps})]
      (cond
        (not= "0" normal) :parameter-logging
        (not= "0" on_error) :parameter-logging-on-error
        (not= "off" plan) :plan-logging
        (not (contains? #{nil "-1"} explain)) :auto-explain))))

(defn ready?
  "Confere o esquema e os privilégios exigidos pelo runtime."
  [ds]
  (let [options {:builder-fn rs/as-unqualified-lower-maps}
        ready (jdbc/execute-one! ds
                                 ["SELECT to_regclass('public.realms') IS NOT NULL AS realms, to_regclass('public.realm_users') IS NOT NULL AS users, to_regclass('public.realm_sessions') IS NOT NULL AS sessions, to_regclass('public.login_attempts') IS NOT NULL AS attempts, NOT has_schema_privilege(current_user, 'public', 'CREATE') AS no_schema_create, has_table_privilege(current_user, 'public.realms', 'SELECT') AS realm_read, NOT has_table_privilege(current_user, 'public.realms', 'INSERT') AS no_realm_insert, NOT has_table_privilege(current_user, 'public.realms', 'UPDATE') AS no_realm_update, NOT has_table_privilege(current_user, 'public.realms', 'DELETE') AS no_realm_delete, has_table_privilege(current_user, 'public.realm_users', 'SELECT') AS user_read, NOT has_table_privilege(current_user, 'public.realm_users', 'INSERT') AS no_user_insert, NOT has_table_privilege(current_user, 'public.realm_users', 'UPDATE') AS no_user_update, NOT has_table_privilege(current_user, 'public.realm_users', 'DELETE') AS no_user_delete, has_table_privilege(current_user, 'public.realm_sessions', 'SELECT') AS session_read, has_table_privilege(current_user, 'public.realm_sessions', 'INSERT') AS session_insert, has_table_privilege(current_user, 'public.realm_sessions', 'UPDATE') AS session_update, has_table_privilege(current_user, 'public.realm_sessions', 'DELETE') AS session_delete, has_table_privilege(current_user, 'public.login_attempts', 'SELECT') AS attempt_read, has_table_privilege(current_user, 'public.login_attempts', 'INSERT') AS attempt_insert, has_table_privilege(current_user, 'public.login_attempts', 'UPDATE') AS attempt_update, to_regclass('public.realm_administrators') IS NOT NULL AS administrators, has_table_privilege(current_user, 'public.realm_administrators', 'SELECT') AS administrator_read, NOT has_any_column_privilege(current_user, 'public.realm_administrators', 'INSERT, UPDATE') AS no_administrator_write, NOT has_table_privilege(current_user, 'public.realm_administrators', 'DELETE') AS no_administrator_delete, NOT has_any_column_privilege(current_user, 'public.realm_users', 'INSERT, UPDATE') AS no_user_column_write, NOT has_any_column_privilege(current_user, 'public.user_admin_events', 'INSERT, UPDATE') AS no_event_write, NOT pg_has_role(current_user, 'idp_operator', 'MEMBER') AS not_operator, NOT pg_has_role(current_user, 'idp_api_owner', 'MEMBER') AS not_api_owner"]
                                 options)
        columns (jdbc/execute-one! ds
                                   ["SELECT (SELECT count(*) = 1 FROM pg_attribute WHERE attrelid = to_regclass('public.realms') AND attname = 'session_epoch' AND NOT attisdropped) AS epoch, (SELECT count(*) = 1 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_users') AND attname = 'password_hash' AND NOT attisdropped) AS password_hash, (SELECT count(*) = 3 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_users') AND attname IN ('active', 'auth_epoch', 'suspension_protection') AND NOT attisdropped) AS user_lifecycle_columns, (SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = to_regclass('public.user_admin_events') AND attname IN ('actor_user_id', 'outcome') AND NOT attisdropped) AS event_columns, (SELECT count(*) = 3 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_sessions') AND attname IN ('token_hash', 'idle_expires_at', 'absolute_expires_at') AND NOT attisdropped) AS session_columns, (SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = to_regclass('public.login_attempts') AND attname IN ('attempts', 'window_started_at') AND NOT attisdropped) AS attempt_columns, (SELECT count(*) = 1 FROM pg_constraint WHERE conrelid = to_regclass('public.realm_users') AND conname = 'realm_users_realm_id_id_unique' AND contype = 'u' AND convalidated) AS realm_user_unique, (SELECT count(*) = 1 FROM pg_constraint WHERE conrelid = to_regclass('public.realm_sessions') AND conname = 'realm_sessions_realm_user_fk' AND contype = 'f' AND convalidated) AS session_user_fk"]
                                   options)]
    (every? true? (concat (vals ready) (vals columns)))))

(defn require-operator! [ds]
  (let [authority (jdbc/execute-one! ds
                                     ["SELECT COALESCE((SELECT pg_has_role(current_user, oid, 'USAGE') FROM pg_roles WHERE rolname = 'idp_operator'), FALSE) AS is_operator, has_table_privilege(current_user, 'realms', 'SELECT') AS can_read_realms, has_table_privilege(current_user, 'realm_users', 'SELECT') AS can_read_users, has_table_privilege(current_user, 'user_admin_events', 'SELECT') AS can_read_events, (SELECT has_schema_privilege(current_user, n.oid, 'USAGE') AND has_function_privilege(current_user, p.oid, 'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'idp_api' AND p.proname = 'account_write') AS can_write_accounts"]
                                     {:builder-fn rs/as-unqualified-lower-maps})]
    ;; Função ausente é schema sem V006, não falta de autoridade.
    (when (nil? (:can_write_accounts authority))
      (throw (ex-info "Schema sem a função de escrita de conta" {:code :database-schema})))
    (when-not (every? authority [:is_operator :can_read_realms :can_read_users :can_read_events :can_write_accounts])
      (throw (ex-info "Operador não autorizado" {:code :operator-required})))
    true))

(defn- variables-prefix [purpose]
  (case purpose
    :migration "IDP_MIGRATION_DATABASE"
    :admin "IDP_ADMIN_DATABASE"
    :mailer "IDP_MAILER_DATABASE"
    :recovery "IDP_RECOVERY_DATABASE"
    "IDP_RUNTIME_DATABASE"))

(defn configured-url
  "URL da finalidade, com o fallback comum."
  [purpose]
  (or (System/getenv (str (variables-prefix purpose) "_URL")) (System/getenv "IDP_DATABASE_URL")))

(defn require-credential-free-url!
  "No pgJDBC a URL prevalece sobre o usuário e a senha dados à parte. Recusa a que traga um deles, por parâmetro,
  serviço ou userinfo, e a que o driver não interprete. A falha não leva URL, valor nem causa."
  [url]
  (let [parsed (try (Driver/parseURL (str url) (Properties.))
                    (catch Exception _ nil))]
    (when (or (nil? parsed)
              (.containsKey ^Properties parsed "user")
              (.containsKey ^Properties parsed "password")
              (str/includes? (str (.getProperty ^Properties parsed "PGHOST")) "@"))
      (throw (ex-info "URL do banco recusada" {:code :configuration})))))

(defn datasource
  ([] (datasource :runtime))
  ([purpose] (datasource purpose nil))
  ([purpose explicit-config]
   (let [prefix (variables-prefix purpose)
         url (if explicit-config (:url explicit-config)
                 (configured-url purpose))
         user (if explicit-config (:user explicit-config)
                  (System/getenv (str prefix "_USER")))
         password (if explicit-config (:password explicit-config)
                      (System/getenv (str prefix "_PASSWORD")))]
     (when (or (str/blank? url) (str/blank? user) (str/blank? password))
       (throw (ex-info "Configuração de banco ausente" {:code :configuration})))
     (let [config (doto (HikariConfig.)
                    (.setJdbcUrl url)
                    (.setUsername user)
                    (.setPassword password)
                    (.setMaximumPoolSize (if (= purpose :runtime) 4 1))
                    (.setMinimumIdle 0)
                    (.setConnectionTimeout 3000)
                    (.setPoolName "poc-idp"))]
       (.setConnectionInitSql config
                              (if (#{:runtime :mailer :recovery} purpose)
                                "SET lock_timeout = '2s'; SET statement_timeout = '5s'; SET search_path = public"
                                "SET search_path = public"))
       (HikariDataSource. config)))))

(defn close! [ds]
  (.close ^HikariDataSource ds))
