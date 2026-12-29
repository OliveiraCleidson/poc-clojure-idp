(ns poc-idp.applications
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(defn- application [tx realm-id application-id]
  (when-let [row (jdbc/execute-one! tx
                                    ["SELECT a.id, a.realm_id, a.name, a.created_at, u.id AS user_id, u.email, u.active FROM applications a JOIN realm_users u ON u.realm_id = a.realm_id AND u.id = a.responsible_user_id WHERE a.realm_id = ? AND a.id = ?"
                                     realm-id application-id]
                                    {:builder-fn rs/as-unqualified-lower-maps})]
    (assoc (select-keys row [:id :realm_id :name :created_at])
           :responsible {:id (:user_id row) :email (:email row) :active (:active row)})))

(defn create!
  "Cadastra a aplicação e a auditoria numa transação, sob a mesma trava de realm das escritas de conta e realm."
  [ds realm-id name responsible-id]
  (let [realm-id (realms/parse-id realm-id)
        responsible-id (realms/parse-id responsible-id)
        _ (realms/validate-name name)
        application-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (auth/realm-active! tx realm-id)
      (let [account (jdbc/execute-one! tx ["SELECT active FROM realm_users WHERE realm_id = ? AND id = ?"
                                           realm-id responsible-id]
                                       {:builder-fn rs/as-unqualified-lower-maps})]
        (when-not account (throw (ex-info "Conta não encontrada" {:code :not-found})))
        (when-not (:active account) (throw (ex-info "Conta indisponível" {:code :account-unavailable}))))
      (jdbc/execute-one! tx ["INSERT INTO applications (id, realm_id, name, responsible_user_id) VALUES (?, ?, ?, ?)"
                             application-id realm-id name responsible-id])
      (jdbc/execute-one! tx ["INSERT INTO application_registrations (realm_id, application_id, correlation) VALUES (?, ?, ?)"
                             realm-id application-id correlation])
      (assoc (application tx realm-id application-id) :correlation correlation))))

(defn get-by-id
  "Consulta somente pelo par realm e aplicação: a de outro realm responde como ausente."
  [ds realm-id application-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)]
    (jdbc/with-transaction [tx ds]
      (auth/realm-active! tx realm-id)
      (or (application tx realm-id application-id)
          (throw (ex-info "Aplicação não encontrada" {:code :not-found}))))))
