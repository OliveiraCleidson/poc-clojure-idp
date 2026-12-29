(ns poc-idp.clients
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.realms :as realms])
  (:import [java.net URI URISyntaxException]
           [java.util UUID]
           [javax.sql DataSource]))

(defn- server-uri [value]
  (try (.parseServerAuthority (URI. value))
       (catch URISyntaxException _ nil)))

(defn validate-redirect-uri
  "Devolve o texto recebido, sem normalizar, se for uma URI HTTPS absoluta com host, sem credenciais,
  fragmento ou curinga. Só analisa o texto: não resolve nem busca o destino."
  [value]
  (let [^URI uri (when (and (string? value) (re-matches #"[!-~]+" value) (not (re-find #"[#*]" value)))
                   (server-uri value))]
    (when-not (and uri
                   (.equalsIgnoreCase "https" (.getScheme uri))
                   (.getHost uri)
                   (nil? (.getRawUserInfo uri))
                   (or (= -1 (.getPort uri)) (< 0 (.getPort uri) 65536)))
      (throw (ex-info "URI de redirecionamento inválida" {:code :invalid-redirect-uri})))
    value))

;; As tabelas vão sempre com public: o search_path de quem chama não escolhe onde o cadastro é lido ou gravado.
(defn- active-realm! [tx realm-id]
  (when-not (jdbc/execute-one! tx ["SELECT id FROM public.realms WHERE id = ? AND active = TRUE" realm-id])
    (throw (ex-info "Realm indisponível" {:code :realm-unavailable}))))

(defn- client [tx realm-id application-id client-id]
  (jdbc/execute-one! tx
                     ["SELECT id, realm_id, application_id, redirect_uri, created_at FROM public.application_clients WHERE realm_id = ? AND application_id = ? AND id = ?"
                      realm-id application-id client-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn- absent []
  (ex-info "Cadastro não encontrado" {:code :catalog-not-found}))

(defn- confidential-row [tx realm-id application-id client-id]
  (jdbc/execute-one! tx ["SELECT id FROM public.application_clients WHERE realm_id = ? AND application_id = ? AND id = ? AND client_type = 'confidential'"
                         realm-id application-id client-id]))

;; Um INSERT ou UPDATE pode não valer sem erro (gatilho que descarta ou troca a linha). Antes de responder ou de
;; entregar um segredo, a linha relida tem de ser a que acabou de ser gravada.
(defn- reread! [row expected?]
  (when-not (and row (expected? row))
    (throw (ex-info "A releitura não confirmou a gravação" {:code :unconfirmed-record})))
  row)

(defn- confirmed-transaction
  "Roda body numa transação própria. Com doubt, uma falha depois que body terminou sai como commit sem confirmação:
  o servidor pode ter gravado. Nada é desfeito nem apagado aqui, e o operador concilia pelo ID."
  [ds doubt body]
  (let [committing (volatile! false)]
    (try
      (jdbc/with-transaction [tx ds {:isolation :read-committed}]
        (let [result (body tx)]
          (vreset! committing true)
          result))
      (catch Exception exception
        (if (and doubt @committing)
          (throw (ex-info "Commit sem confirmação" doubt exception))
          (throw exception))))))

(def ^:private insert-public
  "INSERT INTO public.application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)")

;; O tipo é definitivo no banco; o cadastro público omite a coluna e fica com o padrão dela.
(def ^:private insert-confidential
  "INSERT INTO public.application_clients (id, realm_id, application_id, redirect_uri, client_type) VALUES (?, ?, ?, ?, 'confidential')")

(defn- register! [insert confidential? ds realm-id application-id redirect-uri]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        _ (validate-redirect-uri redirect-uri)
        client-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (confirmed-transaction
     ds (when confidential? {:code :client-commit-unknown :client client-id})
     (fn [tx]
       (auth/lock-realm! tx realm-id)
       (active-realm! tx realm-id)
       (when-not (jdbc/execute-one! tx ["SELECT id FROM public.applications WHERE realm_id = ? AND id = ?"
                                        realm-id application-id])
         (throw (ex-info "Aplicação não encontrada" {:code :not-found})))
       (jdbc/execute-one! tx [insert client-id realm-id application-id redirect-uri])
       (jdbc/execute-one! tx ["INSERT INTO public.application_client_registrations (realm_id, application_id, client_id, correlation) VALUES (?, ?, ?, ?)"
                              realm-id application-id client-id correlation])
       (when confidential?
         (reread! (confidential-row tx realm-id application-id client-id) some?))
       (assoc (reread! (client tx realm-id application-id client-id)
                       #(= [client-id redirect-uri] [(:id %) (:redirect_uri %)]))
              :correlation correlation)))))

(defn create!
  "Cadastra o cliente público e a auditoria numa transação, sob a trava do realm."
  [ds realm-id application-id redirect-uri]
  (register! insert-public false ds realm-id application-id redirect-uri))

(defn create-confidential!
  "Como create!, com o tipo confidential. Não emite credencial: ver add-credential!."
  [ds realm-id application-id redirect-uri]
  (register! insert-confidential true ds realm-id application-id redirect-uri))

(defn get-by-id
  "Consulta somente pelo trio realm, aplicação e cliente: fora desse escopo responde como ausente."
  [ds realm-id application-id client-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)]
    (jdbc/with-transaction [tx ds]
      (active-realm! tx realm-id)
      (or (client tx realm-id application-id client-id)
          (throw (ex-info "Cliente não encontrado" {:code :not-found}))))))

;; Credenciais de cliente confidencial. O verificador não tem leitura para o operador: nunca use SELECT *.
(def ^:private credential-query
  "SELECT id, realm_id, application_id, client_id, slot, actor_role, connection_role, correlation, created_at, retired_at, retired_actor_role, retired_connection_role, retire_correlation FROM public.oauth_client_credentials WHERE realm_id = ? AND application_id = ? AND client_id = ?")

(defn- credential [tx realm-id application-id client-id credential-id]
  (jdbc/execute-one! tx
                     [(str credential-query " AND id = ?") realm-id application-id client-id credential-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn- confidential-client! [tx realm-id application-id client-id]
  (when-not (confidential-row tx realm-id application-id client-id)
    (throw (absent))))

(defn- status [tx sql-params]
  (:status (jdbc/execute-one! tx sql-params {:builder-fn rs/as-unqualified-lower-maps})))

(defn- credential-transaction
  "Transação própria, sob a trava do realm e com o operador conferido."
  [ds realm-id doubt body]
  ;; Um embrulho (:rollback-only) ou uma conexão já em transação devolveriam sucesso sem commit próprio.
  (when-not (instance? DataSource ds)
    (throw (ex-info "A operação exige DataSource, sem embrulho" {:code :unsupported-connectable})))
  (confirmed-transaction ds doubt (fn [tx]
                                    (auth/lock-realm! tx realm-id)
                                    (db/require-operator! tx)
                                    (body tx))))

(defn add-credential!
  "Gera a credencial e entrega o segredo em secret-file antes do commit. Só o SHA-256 vai ao banco. Há no máximo
  duas vigentes por cliente."
  [ds realm-id application-id client-id secret-file]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        destination (client-secret/destination secret-file)
        credential-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (credential-transaction
     ds realm-id {:code :credential-add-unknown :credential credential-id}
     (fn [tx]
       (active-realm! tx realm-id)
       (confidential-client! tx realm-id application-id client-id)
       (when-let [reason (db/parameter-exposure tx)]
         (throw (ex-info "Log de parâmetros inseguro" {:code :unsafe-operator-logging :reason reason})))
       (let [secret (client-secret/generate)]
         (case (status tx ["SELECT idp_api.add_oauth_client_credential(?, ?, ?, ?, ?) AS status"
                           realm-id client-id credential-id (client-secret/digest secret) correlation])
           ;; A entrega é o último passo antes do commit: depois dela, só ele pode falhar.
           "ok" (let [row (reread! (credential tx realm-id application-id client-id credential-id)
                                   #(and (= [credential-id correlation] [(:id %) (:correlation %)])
                                         (nil? (:retired_at %))))]
                  (client-secret/deliver! destination secret)
                  (assoc row :secret_file (str destination)))
           "limit" (throw (ex-info "Limite de credenciais vigentes" {:code :credential-limit}))
           (throw (absent))))))))

(defn list-credentials
  "Metadados das credenciais, vigentes e retiradas, inclusive em realm inativo. Espera a trava do realm: a resposta
  já inclui o desfecho de uma emissão ou retirada que estava em curso."
  [ds realm-id application-id client-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)]
    (credential-transaction
     ds realm-id nil
     (fn [tx]
       (confidential-client! tx realm-id application-id client-id)
       (let [credentials (jdbc/execute! tx [(str credential-query " ORDER BY created_at, id")
                                            realm-id application-id client-id]
                                        {:builder-fn rs/as-unqualified-lower-maps})]
         {:realm_id realm-id :application_id application-id :client_id client-id
          :credentials credentials :count (count credentials)})))))

(defn retire-credential!
  "Retirada definitiva e idempotente, inclusive em realm inativo. Na repetição, :changed é falso e a auditoria é a da
  primeira retirada. :correlation é a gravada na retirada, não a da criação."
  [ds realm-id application-id client-id credential-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        credential-id (realms/parse-id credential-id)
        correlation (UUID/randomUUID)]
    (credential-transaction
     ds realm-id {:code :credential-retire-unknown :credential credential-id}
     (fn [tx]
       (confidential-client! tx realm-id application-id client-id)
       (let [outcome (status tx ["SELECT idp_api.retire_oauth_client_credential(?, ?, ?, ?) AS status"
                                 realm-id client-id credential-id correlation])]
         (when-not (#{"ok" "unchanged"} outcome)
           (throw (absent)))
         (let [row (reread! (credential tx realm-id application-id client-id credential-id)
                            #(and (:retired_at %)
                                  (or (= "unchanged" outcome) (= correlation (:retire_correlation %)))))]
           (assoc row :correlation (:retire_correlation row) :changed (= "ok" outcome))))))))
