(ns poc-idp.access
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(defn- state
  "Conta ativa e vínculo vigente do trio. Aplicação ou conta fora do realm respondem como ausentes."
  [tx realm-id application-id user-id]
  (or (jdbc/execute-one! tx
                         ["SELECT u.active AS account_active, COALESCE((SELECT e.action = 'grant' FROM application_access_events e WHERE e.realm_id = a.realm_id AND e.application_id = a.id AND e.user_id = u.id ORDER BY e.id DESC LIMIT 1), FALSE) AS granted FROM applications a JOIN realm_users u ON u.realm_id = a.realm_id WHERE a.realm_id = ? AND a.id = ? AND u.id = ?"
                          realm-id application-id user-id]
                         {:builder-fn rs/as-unqualified-lower-maps})
      (throw (ex-info "Aplicação ou conta não encontrada" {:code :not-found}))))

(defn- result
  "O acesso efetivo exige o vínculo e a conta ativa; o realm ativo é conferido por quem chama."
  [realm-id application-id user-id granted account-active]
  {:realm_id realm-id
   :application_id application-id
   :user_id user-id
   :granted granted
   :effective (and granted account-active)})

(defn write!
  "Concede (\"grant\") ou revoga (\"revoke\") dentro da transação de quem chama, em READ COMMITTED. Toma a trava
  do realm antes de ler. Conceder exige realm e conta ativos; revogar não, para funcionar na suspensão."
  [tx realm-id application-id user-id action correlation]
  (auth/lock-realm! tx realm-id)
  (let [granting? (= "grant" action)
        _ (when granting? (auth/realm-active! tx realm-id))
        {:keys [account_active granted]} (state tx realm-id application-id user-id)
        changed (not= granting? granted)]
    (when (and granting? (not account_active))
      (throw (ex-info "Conta indisponível" {:code :account-unavailable})))
    (jdbc/execute-one! tx ["INSERT INTO application_access_events (realm_id, application_id, user_id, action, changed, correlation) VALUES (?, ?, ?, ?, ?, ?)"
                           realm-id application-id user-id action changed correlation])
    (assoc (result realm-id application-id user-id granting? account_active)
           :changed changed
           :correlation correlation)))

(defn invite!
  "Convida a conta ativa para a aplicação. A marca é o último evento de acesso do trio, lido sob a trava do
  realm: um revoke posterior anula o convite. Emissor e prazo vêm do banco."
  [ds realm-id application-id user-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        user-id (realms/parse-id user-id)
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (auth/realm-active! tx realm-id)
      (when-not (:account_active (state tx realm-id application-id user-id))
        (throw (ex-info "Conta indisponível" {:code :account-unavailable})))
      (let [{:keys [id expires_at]}
            (jdbc/execute-one! tx
                               ["INSERT INTO application_invitations (realm_id, application_id, user_id, access_mark, correlation) SELECT ?, ?, ?, COALESCE(max(e.id), 0), ? FROM application_access_events e WHERE e.realm_id = ? AND e.application_id = ? AND e.user_id = ? RETURNING id, expires_at"
                                realm-id application-id user-id correlation realm-id application-id user-id]
                               {:builder-fn rs/as-unqualified-lower-maps})]
        {:invitation_id id
         :realm_id realm-id
         :application_id application-id
         :user_id user-id
         :expires_at (.toInstant ^java.sql.Timestamp expires_at)
         :correlation correlation}))))

(defn- operator-write! [ds realm-id application-id user-id action]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        user-id (realms/parse-id user-id)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (write! tx realm-id application-id user-id action (UUID/randomUUID)))))

(defn grant! [ds realm-id application-id user-id]
  (operator-write! ds realm-id application-id user-id "grant"))

(defn revoke! [ds realm-id application-id user-id]
  (operator-write! ds realm-id application-id user-id "revoke"))

(defn get-access
  "Consulta sem trava. REPEATABLE READ: realm e vínculo saem do mesmo instantâneo, sem estado intermediário."
  [ds realm-id application-id user-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        user-id (realms/parse-id user-id)]
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read}]
      (auth/realm-active! tx realm-id)
      (let [{:keys [account_active granted]} (state tx realm-id application-id user-id)]
        (result realm-id application-id user-id granted account_active)))))
