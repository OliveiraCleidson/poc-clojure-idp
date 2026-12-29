(ns poc-idp.introspection-credentials
  "Credenciais de uma API para a introspecção (V023), geridas só pelo operador. É outra autoridade, à parte da
  credencial de cliente: outra tabela e outras funções. A API as usa em POST /realms/<realm-uuid>/introspect, não em
  POST /realms/<realm-uuid>/token."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]
           [javax.sql DataSource]))

(def ^:private row {:builder-fn rs/as-unqualified-lower-maps})

;; O verificador não tem leitura para o operador: nunca use SELECT *.
(def ^:private credential-query
  (str "SELECT id, realm_id, resource_id, slot, actor_role, connection_role, correlation, created_at, retired_at, "
       "retired_actor_role, retired_connection_role, retire_correlation "
       "FROM public.oauth_introspection_credentials WHERE realm_id = ? AND resource_id = ?"))

(defn- credential [tx realm-id resource-id credential-id]
  (jdbc/execute-one! tx [(str credential-query " AND id = ?") realm-id resource-id credential-id] row))

(defn- absent []
  (ex-info "Cadastro não encontrado" {:code :catalog-not-found}))

(defn- active-realm! [tx realm-id]
  (when-not (jdbc/execute-one! tx ["SELECT id FROM public.realms WHERE id = ? AND active = TRUE" realm-id])
    (throw (ex-info "Realm indisponível" {:code :introspection-realm-unavailable}))))

;; A instância já é a API num ambiente: a de outro realm responde como ausente.
(defn- resource! [tx realm-id resource-id]
  (when-not (jdbc/execute-one! tx ["SELECT id FROM public.api_resources WHERE realm_id = ? AND id = ?"
                                   realm-id resource-id])
    (throw (absent))))

(defn- status [tx sql-params]
  (:status (jdbc/execute-one! tx sql-params row)))

;; Uma escrita pode não valer sem erro: a linha relida tem de ser a que acabou de ser gravada.
(defn- reread! [found expected?]
  (when-not (and found (expected? found))
    (throw (ex-info "A releitura não confirmou a gravação" {:code :unconfirmed-record})))
  found)

(defn- locked-transaction
  "Transação própria, sob a trava do realm e com o operador conferido. Com doubt, uma falha depois que body terminou
  sai como commit sem confirmação: o servidor pode ter gravado. Nada é repetido, desfeito ou apagado aqui."
  [ds realm-id doubt body]
  ;; Um embrulho (:rollback-only) ou uma conexão já em transação devolveriam sucesso sem commit próprio.
  (when-not (instance? DataSource ds)
    (throw (ex-info "A operação exige DataSource, sem embrulho" {:code :unsupported-connectable})))
  (let [committing (volatile! false)]
    (try
      (jdbc/with-transaction [tx ds {:isolation :read-committed}]
        (auth/lock-realm! tx realm-id)
        (db/require-operator! tx)
        (let [result (body tx)]
          (vreset! committing true)
          result))
      (catch Exception exception
        (if (and doubt @committing)
          (throw (ex-info "Commit sem confirmação" doubt exception))
          (throw exception))))))

(defn add-credential!
  "Gera a credencial da API e entrega o segredo em secret-file antes do commit. Só o SHA-256 vai ao banco. Exige realm
  ativo. Há no máximo duas vigentes por API e ambiente."
  [ds realm-id resource-id secret-file]
  (let [realm-id (realms/parse-id realm-id)
        resource-id (realms/parse-id resource-id)
        destination (client-secret/destination secret-file)
        credential-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (locked-transaction
     ds realm-id {:code :introspection-add-unknown :credential credential-id}
     (fn [tx]
       (active-realm! tx realm-id)
       (resource! tx realm-id resource-id)
       (when-let [reason (db/parameter-exposure tx)]
         (throw (ex-info "Log de parâmetros inseguro" {:code :unsafe-operator-logging :reason reason})))
       (let [secret (client-secret/generate)]
         (case (status tx ["SELECT idp_api.add_oauth_introspection_credential(?, ?, ?, ?, ?) AS status"
                           realm-id resource-id credential-id (client-secret/digest secret) correlation])
           ;; A entrega é o último passo antes do commit: depois dela, só ele pode falhar.
           "ok" (let [added (reread! (credential tx realm-id resource-id credential-id)
                                     #(and (= [credential-id correlation] [(:id %) (:correlation %)])
                                           (nil? (:retired_at %))))]
                  (client-secret/deliver! destination secret)
                  (assoc added :secret_file (str destination)))
           "limit" (throw (ex-info "Limite de credenciais vigentes" {:code :introspection-credential-limit}))
           (throw (absent))))))))

(defn list-credentials
  "Metadados das credenciais da API, vigentes e retiradas, inclusive em realm inativo. Espera a trava do realm: a
  resposta já inclui o desfecho de uma emissão ou retirada que estava em curso."
  [ds realm-id resource-id]
  (let [realm-id (realms/parse-id realm-id)
        resource-id (realms/parse-id resource-id)]
    (locked-transaction
     ds realm-id nil
     (fn [tx]
       (resource! tx realm-id resource-id)
       (let [credentials (jdbc/execute! tx [(str credential-query " ORDER BY created_at, id") realm-id resource-id]
                                        row)]
         {:realm_id realm-id :resource_id resource-id :credentials credentials :count (count credentials)})))))

(defn retire-credential!
  "Retirada definitiva e idempotente, inclusive em realm inativo. Na repetição, :changed é falso e a auditoria é a da
  primeira retirada. :correlation é a gravada na retirada, não a da criação."
  [ds realm-id resource-id credential-id]
  (let [realm-id (realms/parse-id realm-id)
        resource-id (realms/parse-id resource-id)
        credential-id (realms/parse-id credential-id)
        correlation (UUID/randomUUID)]
    (locked-transaction
     ds realm-id {:code :introspection-retire-unknown :credential credential-id}
     (fn [tx]
       (resource! tx realm-id resource-id)
       (let [outcome (status tx ["SELECT idp_api.retire_oauth_introspection_credential(?, ?, ?, ?) AS status"
                                 realm-id resource-id credential-id correlation])]
         (when-not (#{"ok" "unchanged"} outcome)
           (throw (absent)))
         (let [retired (reread! (credential tx realm-id resource-id credential-id)
                                #(and (:retired_at %)
                                      (or (= "unchanged" outcome) (= correlation (:retire_correlation %)))))]
           (assoc retired :correlation (:retire_correlation retired) :changed (= "ok" outcome))))))))
