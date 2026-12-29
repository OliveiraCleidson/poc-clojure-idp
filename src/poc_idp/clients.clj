(ns poc-idp.clients
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.realms :as realms])
  (:import [java.net URI URISyntaxException]
           [java.util UUID]))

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

(defn- client [tx realm-id application-id client-id]
  (jdbc/execute-one! tx
                     ["SELECT id, realm_id, application_id, redirect_uri, created_at FROM application_clients WHERE realm_id = ? AND application_id = ? AND id = ?"
                      realm-id application-id client-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn create!
  "Cadastra o cliente público e a auditoria numa transação, sob a trava do realm."
  [ds realm-id application-id redirect-uri]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        _ (validate-redirect-uri redirect-uri)
        client-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (auth/realm-active! tx realm-id)
      (when-not (jdbc/execute-one! tx ["SELECT id FROM applications WHERE realm_id = ? AND id = ?"
                                       realm-id application-id])
        (throw (ex-info "Aplicação não encontrada" {:code :not-found})))
      (jdbc/execute-one! tx ["INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
                             client-id realm-id application-id redirect-uri])
      (jdbc/execute-one! tx ["INSERT INTO application_client_registrations (realm_id, application_id, client_id, correlation) VALUES (?, ?, ?, ?)"
                             realm-id application-id client-id correlation])
      (assoc (client tx realm-id application-id client-id) :correlation correlation))))

(defn get-by-id
  "Consulta somente pelo trio realm, aplicação e cliente: fora desse escopo responde como ausente."
  [ds realm-id application-id client-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)]
    (jdbc/with-transaction [tx ds]
      (auth/realm-active! tx realm-id)
      (or (client tx realm-id application-id client-id)
          (throw (ex-info "Cliente não encontrado" {:code :not-found}))))))
