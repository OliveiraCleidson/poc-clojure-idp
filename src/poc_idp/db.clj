(ns poc-idp.db
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [com.zaxxer.hikari HikariConfig HikariDataSource]
           [java.sql Connection SQLException]
           [org.postgresql PGConnection]
           [org.postgresql.jdbc PreferQueryMode]
           [org.postgresql.util PSQLException]))

(def ^:private log-lock (Object.))

(defn log-json! [line]
  (locking log-lock
    (println line)
    (flush)))

(.setLevel (java.util.logging.Logger/getLogger "org.postgresql") java.util.logging.Level/OFF)
(.setUseParentHandlers (java.util.logging.Logger/getLogger "org.postgresql") false)
(.setLevel (java.util.logging.Logger/getLogger "org.postgresql.ssl.PGjdbcHostnameVerifier") java.util.logging.Level/OFF)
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

(defn datasource
  ([] (datasource :runtime))
  ([purpose] (datasource purpose nil))
  ([purpose explicit-config]
   (let [prefix (case purpose :migration "IDP_MIGRATION_DATABASE" :admin "IDP_ADMIN_DATABASE" "IDP_RUNTIME_DATABASE")
         url (if explicit-config (:url explicit-config)
                 (or (System/getenv (str prefix "_URL")) (System/getenv "IDP_DATABASE_URL")))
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
                              (if (= purpose :runtime)
                                "SET lock_timeout = '2s'; SET statement_timeout = '5s'; SET search_path = public"
                                "SET search_path = public"))
       (HikariDataSource. config)))))

(defn close! [ds]
  (.close ^HikariDataSource ds))
