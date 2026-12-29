(ns poc-idp.login-logging
  "Os dois limites de log de parâmetros dos logins do operador, só no banco descartável dos testes, com devolução do
  que cada login tinha gravado."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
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
