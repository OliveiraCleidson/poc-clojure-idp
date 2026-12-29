(ns poc-idp.login-logging
  "Os dois limites de log de parâmetros dos logins do operador, só no banco descartável dos testes, com devolução do
  que cada login tinha gravado."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]))

(def ^:private operators ["idp_admin" "idp_cli_operator"])
(def ^:private parameters ["log_parameter_max_length" "log_parameter_max_length_on_error"])

(def ^:private stored-query
  "SELECT unnest(s.setconfig) AS entry FROM pg_db_role_setting s WHERE s.setrole = ?::text::regrole AND s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())")

(defn stored
  "O que está gravado para cada login e parâmetro neste banco; nil quando não há."
  []
  (with-open [root (d/superuser)]
    (into {}
          (for [role operators
                :let [entries (into {} (map #(str/split (:entry %) #"=" 2)) (d/query root stored-query role))]
                parameter parameters]
            [[role parameter] (get entries parameter)]))))

(defn- store! [settings]
  (with-open [root (d/superuser)]
    (doseq [[[role parameter] value] settings]
      (jdbc/execute! root [(str "ALTER ROLE " role " IN DATABASE poc_idp_local_test "
                                (if value (str "SET " parameter " = " value) (str "RESET " parameter)))]))))

(defn with-limits
  "Roda run com os dois limites em value nos dois logins. Vale para conexões abertas dentro de run."
  [value run]
  (let [before (stored)]
    (try
      (store! (into {} (map (fn [k] [k value])) (keys before)))
      (run)
      (finally (store! before)))))

(defn- current-database [connection]
  (:database (jdbc/execute-one! connection ["SELECT current_database() AS database"]
                                {:builder-fn rs/as-unqualified-lower-maps})))

(defn- current-store! [expected-database settings]
  (with-open [root (d/superuser)]
    (when-not (= expected-database (current-database root))
      (throw (ex-info "Banco efetivo inesperado para limites de log" {})))
    (doseq [[[role parameter] raw-value] settings]
      (when-not (and (some #{role} operators) (some #{parameter} parameters))
        (throw (ex-info "Parâmetro de log fora da lista fixa" {})))
      (let [action (if (nil? raw-value)
                     (str "RESET " parameter)
                     (str "SET " parameter " = " (Long/parseLong raw-value)))
            command (:command
                     (jdbc/execute-one! root
                                        ["SELECT format('ALTER ROLE %I IN DATABASE %I %s', ?::text, current_database(), ?::text) AS command"
                                         role action]
                                        {:builder-fn rs/as-unqualified-lower-maps}))]
        (jdbc/execute! root [command])))))

(defn- assert-effective-safety! [expected-database]
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              admin-connection (jdbc/get-connection admin-ds)
              runtime-connection (jdbc/get-connection runtime-ds)
              admin (d/connect "ADMIN")
              operator (d/connect "OPERATOR")
              runtime (d/connect "RUNTIME")]
    (let [connections [admin-connection runtime-connection admin operator runtime]]
      (when-not (every? #(and (= expected-database (current-database %))
                              (nil? (db/parameter-exposure %)))
                        connections)
        (throw (ex-info "Parâmetros podem aparecer no log do banco efetivo" {}))))))

(defn with-current-database-limits
  "Aplica limites no banco efetivo, valida as conexões antes da fixture e restaura os valores originais mesmo em falha.
  expected-database é somente uma guarda de identidade; nomes e valores de identificadores vão ao PostgreSQL por %I."
  [expected-database value run]
  (with-open [root (d/superuser)]
    (when-not (= expected-database (current-database root))
      (throw (ex-info "Banco efetivo inesperado para limites de log" {}))))
  (let [before (stored)]
    (when-not (= (set (for [role operators parameter parameters] [role parameter])) (set (keys before)))
      (throw (ex-info "Configuração de log incompleta no banco efetivo" {})))
    (try
      (current-store! expected-database (into {} (map (fn [key] [key (str value)])) (keys before)))
      (assert-effective-safety! expected-database)
      (run)
      (finally
        (current-store! expected-database before)
        (when-not (= before (stored))
          (throw (ex-info "Limites de log originais não restaurados" {})))))))
