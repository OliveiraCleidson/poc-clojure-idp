(ns poc-idp.realms
  (:require [clojure.string :as str]
            [poc-idp.auth :as auth]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [java.util UUID]))

(defn parse-id [value]
  (try
    (UUID/fromString value)
    (catch Exception _
      (throw (ex-info "UUID inválido" {:code :invalid-uuid})))))

(defn validate-name [value]
  (when (or (not (string? value)) (str/blank? value))
    (throw (ex-info "O nome deve ser uma string não vazia" {:code :invalid-name})))
  value)

(defn create! [ds name]
  (validate-name name)
  (jdbc/execute-one! ds
                     ["INSERT INTO realms (id, display_name, active) VALUES (?, ?, TRUE) RETURNING id, display_name, active, created_at"
                      (UUID/randomUUID) name]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn find-by-id [ds uuid]
  (jdbc/execute-one! ds
                     ["SELECT id, display_name, active, created_at FROM realms WHERE id = ?" uuid]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn get-by-id [ds id]
  (or (find-by-id ds (parse-id id))
      (throw (ex-info "Realm não encontrado" {:code :not-found}))))

(defn list-all [ds]
  (jdbc/execute! ds ["SELECT id, display_name, active, created_at FROM realms ORDER BY created_at, id"]
                 {:builder-fn rs/as-unqualified-lower-maps}))

(defn rename! [ds id name]
  (validate-name name)
  (or (jdbc/execute-one! ds
                         ["UPDATE realms SET display_name = ? WHERE id = ? RETURNING id, display_name, active, created_at"
                          name (parse-id id)]
                         {:builder-fn rs/as-unqualified-lower-maps})
      (throw (ex-info "Realm não encontrado" {:code :not-found}))))

(defn set-active! [ds id active]
  (let [id (parse-id id)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx id)
      (let [row (jdbc/execute-one! tx
                                   ["UPDATE realms SET session_epoch = CASE WHEN active = TRUE AND ? = FALSE THEN session_epoch + 1 ELSE session_epoch END, active = ? WHERE id = ? RETURNING id, display_name, active, created_at"
                                    active active id]
                                   {:builder-fn rs/as-unqualified-lower-maps})]
        (when-not row (throw (ex-info "Realm não encontrado" {:code :not-found})))
        (when-not active (auth/revoke-realm-sessions! tx id))
        row))))
