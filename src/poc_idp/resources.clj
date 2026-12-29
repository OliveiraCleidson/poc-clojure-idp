(ns poc-idp.resources
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(def ^:private row {:builder-fn rs/as-unqualified-lower-maps})

(def ^:private label-pattern #"[a-z0-9][a-z0-9-]{0,62}")

;; Nomes reservados pelo perfil local para o OIDC: o cadastro é imutável e não pode ocupá-los. Sensível à caixa.
(def ^:private reserved-scopes #{"openid" "offline_access" "profile" "email" "address" "phone"})

(defn validate-resource-key [value]
  (when-not (and (string? value) (re-matches label-pattern value))
    (throw (ex-info "Chave de recurso inválida" {:code :invalid-resource-key})))
  value)

(defn validate-environment [value]
  (when-not (and (string? value) (re-matches label-pattern value))
    (throw (ex-info "Ambiente inválido" {:code :invalid-environment})))
  value)

(defn validate-audience-uri
  "Devolve o texto recebido, sem normalizar: URI HTTPS absoluta com host, sem credenciais, query, fragmento ou
  curinga, de até 2048 bytes. Só analisa o texto: não resolve nem busca o destino."
  [value]
  (when-not (and (string? value)
                 (<= (count value) 2048)
                 (not (str/includes? value "?"))
                 (try (clients/validate-redirect-uri value)
                      (catch clojure.lang.ExceptionInfo _ nil)))
    (throw (ex-info "URI de audiência inválida" {:code :invalid-audience-uri})))
  value)

(defn validate-scope
  "scope-token da RFC 6749 §3.3, sem curinga, de até 128 bytes e fora dos nomes reservados."
  [value]
  (when-not (and (string? value)
                 (re-matches #"[!-~]{1,128}" value)
                 (not (re-find #"[\"\\*]" value))
                 (not (reserved-scopes value)))
    (throw (ex-info "Escopo inválido" {:code :invalid-scope})))
  value)

(defn validate-scope-mark
  "Marca de versão como client get-refresh a devolve: inteiro positivo em decimal, dentro do bigint."
  [value]
  (or (when (and (string? value) (re-matches #"[1-9][0-9]*" value))
        (parse-long value))
      (throw (ex-info "Marca de versão inválida" {:code :invalid-scope-mark}))))

(defn- scopes-of [tx realm-id resource-id]
  (mapv :scope (jdbc/execute! tx ["SELECT scope FROM api_resource_scopes WHERE realm_id = ? AND resource_id = ? ORDER BY scope COLLATE \"C\""
                                  realm-id resource-id]
                              row)))

(defn- resource [tx realm-id resource-id]
  (when-let [found (jdbc/execute-one! tx
                                      ["SELECT id, realm_id, resource_key, environment, audience_uri, created_at FROM api_resources WHERE realm_id = ? AND id = ?"
                                       realm-id resource-id]
                                      row)]
    (assoc found :scopes (scopes-of tx realm-id resource-id))))

(defn- resource-id-of [tx realm-id resource-key environment]
  (:id (jdbc/execute-one! tx ["SELECT id FROM api_resources WHERE realm_id = ? AND resource_key = ? AND environment = ?"
                              realm-id resource-key environment]
                          row)))

(defn create!
  "Cadastra a API em um ambiente e a auditoria numa transação, sob a trava do realm."
  [ds realm-id resource-key environment audience-uri]
  (let [realm-id (realms/parse-id realm-id)
        _ (validate-resource-key resource-key)
        _ (validate-environment environment)
        _ (validate-audience-uri audience-uri)
        resource-id (UUID/randomUUID)
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (auth/realm-active! tx realm-id)
      (when (resource-id-of tx realm-id resource-key environment)
        (throw (ex-info "API já cadastrada no ambiente" {:code :resource-exists})))
      (when (jdbc/execute-one! tx ["SELECT id FROM api_resources WHERE realm_id = ? AND audience_uri = ?"
                                   realm-id audience-uri])
        (throw (ex-info "Audiência em uso no realm" {:code :audience-in-use})))
      (jdbc/execute-one! tx ["INSERT INTO api_resources (id, realm_id, resource_key, environment, audience_uri) VALUES (?, ?, ?, ?, ?)"
                             resource-id realm-id resource-key environment audience-uri])
      (jdbc/execute-one! tx ["INSERT INTO api_resource_registrations (realm_id, resource_id, correlation) VALUES (?, ?, ?)"
                             realm-id resource-id correlation])
      (assoc (resource tx realm-id resource-id) :correlation correlation))))

(defn get-by-id
  "Consulta somente pelo par realm e instância: a de outro realm responde como ausente."
  [ds realm-id resource-id]
  (let [realm-id (realms/parse-id realm-id)
        resource-id (realms/parse-id resource-id)]
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read}]
      (auth/realm-active! tx realm-id)
      (or (resource tx realm-id resource-id)
          (throw (ex-info "API não encontrada" {:code :catalog-not-found}))))))

(defn find-by-key
  "A mesma consulta pela chave lógica e pelo ambiente, para recuperar o id."
  [ds realm-id resource-key environment]
  (let [realm-id (realms/parse-id realm-id)
        _ (validate-resource-key resource-key)
        _ (validate-environment environment)]
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read}]
      (auth/realm-active! tx realm-id)
      (or (resource tx realm-id (resource-id-of tx realm-id resource-key environment))
          (throw (ex-info "API não encontrada" {:code :catalog-not-found}))))))

(defn add-scope!
  "Define um escopo na instância, sob a trava do realm. A linha gravada é a auditoria."
  [ds realm-id resource-id scope]
  (let [realm-id (realms/parse-id realm-id)
        resource-id (realms/parse-id resource-id)
        _ (validate-scope scope)
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (auth/realm-active! tx realm-id)
      (let [found (or (resource tx realm-id resource-id)
                      (throw (ex-info "API não encontrada" {:code :catalog-not-found})))]
        (when (some #{scope} (:scopes found))
          (throw (ex-info "Escopo já definido nesta API" {:code :scope-exists}))))
      (jdbc/execute-one! tx ["INSERT INTO api_resource_scopes (realm_id, resource_id, scope, correlation) VALUES (?, ?, ?, ?)"
                             realm-id resource-id scope correlation])
      (assoc (resource tx realm-id resource-id) :correlation correlation))))

(defn- require-client-and-resource!
  "O cliente pelo trio e a instância pelo mesmo realm. Qualquer um fora do escopo responde como ausente."
  [tx realm-id application-id client-id resource-id]
  (when-not (jdbc/execute-one! tx ["SELECT c.id FROM public.application_clients c JOIN public.api_resources r ON r.realm_id = c.realm_id WHERE c.realm_id = ? AND c.application_id = ? AND c.id = ? AND r.id = ?"
                                   realm-id application-id client-id resource-id])
    (throw (ex-info "Cliente ou API não encontrado" {:code :catalog-not-found}))))

(defn- allowed-scopes [tx realm-id application-id client-id resource-id]
  (mapv :scope (jdbc/execute! tx ["SELECT i.scope FROM client_scope_set_items i WHERE i.set_id = (SELECT s.id FROM client_scope_sets s WHERE s.realm_id = ? AND s.application_id = ? AND s.client_id = ? AND s.resource_id = ? ORDER BY s.id DESC LIMIT 1) ORDER BY i.scope COLLATE \"C\""
                                  realm-id application-id client-id resource-id]
                              row)))

(defn- client-scopes [realm-id application-id client-id resource-id scopes]
  {:realm_id realm-id
   :application_id application-id
   :client_id client-id
   :resource_id resource-id
   :scopes scopes})

(defn set-client-scopes!
  "Substitui o conjunto permitido ao cliente em uma instância, numa transação sob a trava do realm. Conjunto vazio
  nega tudo e, por só retirar, vale também com o realm desativado."
  [ds realm-id application-id client-id resource-id scopes]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        resource-id (realms/parse-id resource-id)
        requested (vec (sort (distinct (map validate-scope scopes))))
        correlation (UUID/randomUUID)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (when (seq requested) (auth/realm-active! tx realm-id))
      (require-client-and-resource! tx realm-id application-id client-id resource-id)
      (when-not (every? (set (scopes-of tx realm-id resource-id)) requested)
        (throw (ex-info "Escopo não definido nesta API" {:code :unknown-scope})))
      (let [changed (not= requested (allowed-scopes tx realm-id application-id client-id resource-id))
            set-id (:id (jdbc/execute-one! tx ["INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation) VALUES (?, ?, ?, ?, ?, ?) RETURNING id"
                                               realm-id application-id client-id resource-id changed correlation]
                                           row))]
        (doseq [scope requested]
          (jdbc/execute-one! tx ["INSERT INTO client_scope_set_items (set_id, realm_id, resource_id, scope) VALUES (?, ?, ?, ?)"
                                 set-id realm-id resource-id scope]))
        (assoc (client-scopes realm-id application-id client-id resource-id requested)
               :changed changed
               :correlation correlation)))))

(defn get-client-scopes
  "Conjunto vigente do cliente em uma instância. Consulta sem trava, em um só instantâneo."
  [ds realm-id application-id client-id resource-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        resource-id (realms/parse-id resource-id)]
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read}]
      (auth/realm-active! tx realm-id)
      (require-client-and-resource! tx realm-id application-id client-id resource-id)
      (client-scopes realm-id application-id client-id resource-id
                     (allowed-scopes tx realm-id application-id client-id resource-id)))))

;; Política de renovação por vínculo (cliente e API). É só configuração: nada aqui emite token.
(defn get-client-refresh
  "Versão vigente do vínculo em um só instantâneo: escopos, marca, indicador de renovação e se o indicador difere do
  da versão anterior. Versão ausente conta como desligada."
  [ds realm-id application-id client-id resource-id]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        resource-id (realms/parse-id resource-id)]
    (jdbc/with-transaction [tx ds {:isolation :repeatable-read}]
      (when-not (jdbc/execute-one! tx ["SELECT id FROM public.realms WHERE id = ? AND active = TRUE" realm-id])
        (throw (ex-info "Realm indisponível" {:code :realm-unavailable})))
      (require-client-and-resource! tx realm-id application-id client-id resource-id)
      (let [[current previous] (jdbc/execute! tx ["SELECT s.id, s.refresh_enabled FROM public.client_scope_sets s WHERE s.realm_id = ? AND s.application_id = ? AND s.client_id = ? AND s.resource_id = ? ORDER BY s.id DESC LIMIT 2"
                                                  realm-id application-id client-id resource-id]
                                              row)
            scopes (if current
                     (mapv :scope (jdbc/execute! tx ["SELECT i.scope FROM public.client_scope_set_items i WHERE i.realm_id = ? AND i.resource_id = ? AND i.set_id = ? ORDER BY i.scope COLLATE \"C\""
                                                     realm-id resource-id (:id current)]
                                                 row))
                     [])
            enabled (boolean (:refresh_enabled current))]
        (assoc (client-scopes realm-id application-id client-id resource-id scopes)
               :scope_mark (:id current)
               :refresh_enabled enabled
               :refresh_changed (not= enabled (boolean (:refresh_enabled previous))))))))

(defn set-client-refresh!
  "Liga ou desliga a renovação do vínculo pela função do banco, sob a trava do realm. Ligar exige a marca da versão
  conferida; desligar não aceita marca. Não repete: marca vencida é recusada para o operador decidir de novo.
  :correlation só vem quando uma versão foi gravada."
  [ds realm-id application-id client-id resource-id enabled mark]
  (let [realm-id (realms/parse-id realm-id)
        application-id (realms/parse-id application-id)
        client-id (realms/parse-id client-id)
        resource-id (realms/parse-id resource-id)
        expected (cond
                   enabled (validate-scope-mark mark)
                   (some? mark) (throw (ex-info "Uso inválido" {:code :usage})))
        correlation (UUID/randomUUID)
        written (volatile! false)]
    (try
      (jdbc/with-transaction [tx ds {:isolation :read-committed}]
        (auth/lock-realm! tx realm-id)
        (let [{:keys [policy_status scope_mark refresh_enabled]}
              (jdbc/execute-one! tx ["SELECT policy_status, scope_mark, refresh_enabled FROM idp_api.set_client_refresh(?, ?, ?, ?, ?, ?, ?)"
                                     realm-id application-id client-id resource-id (boolean enabled) expected correlation]
                                 row)]
          (case policy_status
            ("ok" "unchanged")
            (do (vreset! written (= "ok" policy_status))
                (cond-> {:realm_id realm-id
                         :application_id application-id
                         :client_id client-id
                         :resource_id resource-id
                         :policy_status policy_status
                         :scope_mark scope_mark
                         :refresh_enabled refresh_enabled}
                  (= "ok" policy_status) (assoc :correlation correlation)))
            "stale" (throw (ex-info "Marca de versão vencida" {:code :stale-scope-mark}))
            "unavailable" (throw (ex-info "Política indisponível" {:code :refresh-unavailable}))
            (throw (ex-info "Resposta inesperada da política" {})))))
      (catch Exception exception
        ;; Depois de um ok, só o commit pode falhar, e o servidor pode ter gravado.
        (if @written
          (throw (ex-info "Commit sem confirmação" {:code :refresh-commit-unknown} exception))
          (throw exception))))))
