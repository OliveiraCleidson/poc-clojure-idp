(ns poc-idp.oauth.client
  "Leitura do cliente e da API pedida num pedido de autorização (OAuth-02, RES-05), pela função da V016. Só lê: não
  abre transação, não toma a trava do realm e não decide autorização."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [java.sql Array]))

;; Toda audiência cadastrada é ASCII visível de até 2048 bytes (V015). Outro texto não casa com nenhuma e não é
;; enviado: um NUL vindo da query faria o banco recusar o comando.
(def ^:private stored-audience-pattern #"[!-~]{1,2048}")

(defn read-client
  "Lê, na conexão tx do chamador (READ COMMITTED), o cliente do realm ativo e, se audience for literalmente a de uma
  instância do realm, a instância e os escopos da última versão permitidos ao cliente.

  nil: cliente ausente, de outro realm ou realm desativado. Senão {:client {:id :realm_id :application_id
  :redirect_uri} :resource nil|{:id :realm_id :audience_uri :resource_key :environment} :scopes #{}}. scopes vazio
  nega. Para serializar com escritas, o chamador toma auth/lock-realm! antes, na mesma transação."
  [tx realm-id client-id audience]
  (when-let [row (jdbc/execute-one!
                  tx
                  ["SELECT application_id, redirect_uri, resource_id, resource_key, environment, audience_uri, scopes FROM idp_api.read_oauth_client(?, ?, ?::text)"
                   realm-id client-id (when (some->> audience (re-matches stored-audience-pattern)) audience)]
                  {:builder-fn rs/as-unqualified-lower-maps})]
    {:client {:id client-id
              :realm_id realm-id
              :application_id (:application_id row)
              :redirect_uri (:redirect_uri row)}
     :resource (when (:resource_id row)
                 {:id (:resource_id row)
                  :realm_id realm-id
                  :audience_uri (:audience_uri row)
                  :resource_key (:resource_key row)
                  :environment (:environment row)})
     :scopes (set (.getArray ^Array (:scopes row)))}))
