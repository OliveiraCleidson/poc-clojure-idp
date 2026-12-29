(ns poc-idp.oauth.refresh
  "Token de renovação opaco e o giro dele, pela função idp_api.rotate_oauth_refresh, que autentica o cliente
  confidencial. Do token apresentado, do novo e do segredo do cliente só vão ao banco os digests. Não abre transação,
  não assina e não responde HTTP."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db])
  (:import [java.sql Array Connection Timestamp]))

;; 32 bytes em base64url sem padding: 43 caracteres, o último com os dois bits baixos em zero.
(def ^:private token-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
;; Como no resgate: um resource que nenhuma audiência pode ter segue como "", e o banco decide quando ele importa.
(def ^:private audience-pattern #"[!-~]{1,2048}")
;; scope-token da RFC 6749 §3.3.
(def ^:private scope-pattern #"[!#-\[\]-~]+")
(def ^:private max-scope-chars 2048)

(def ^:private invalid-grant {:status :invalid-grant})

(defn new-token
  "{:token texto :digest 32-bytes}: 32 bytes do SecureRandom em base64url sem padding e o SHA-256 do texto ASCII."
  []
  (let [token (client-secret/generate)]
    {:token token :digest (client-secret/digest token)}))

(defn- requested-scopes
  "Os escopos pedidos, sem repetição, ou nil sem o parâmetro. Texto que não é uma lista de scope-token vira [\"\"], que
  nenhum conjunto concedido iguala: o pedido segue ao banco, que revoga a reutilização antes de olhar os escopos."
  [^String scope]
  (when scope
    (let [items (when (<= (count scope) max-scope-chars)
                  (str/split scope #" " -1))]
      (into-array String (if (and items (every? #(re-matches scope-pattern %) items))
                           (distinct items)
                           [""])))))

(defn rotate!
  "Gira o token na transação tx do chamador (READ COMMITTED). grant é {:client-id uuid :secret-hash 32-bytes
  :refresh-token texto :resource texto-ou-nil :scope texto-ou-nil :correlation uuid}, e new-digest é o do token que
  substituirá o apresentado.

  {:status :ok ...}: os dados de redemption/redeem!, com :issuance-kind :refresh e :nonce nil. O chamador assina dentro
  de tx e só responde depois do commit.
  {:status :invalid-grant}: confirmar tx, porque o banco grava nela a revogação de um reuso comprovado, com quaisquer
  resource e scope.
  {:status :invalid-target} e {:status :invalid-scope}: nada é consumido.
  {:status :invalid-client}: sem :secret-hash, sem ir ao banco, ou credencial que o banco não aceita. Token fora da
  forma emitida responde :invalid-grant sem ir ao banco."
  [^Connection tx realm-id {:keys [client-id secret-hash refresh-token resource scope correlation]} new-digest]
  (when (.getAutoCommit tx)
    (throw (ex-info "O giro exige a transação do chamador" {:code :transaction-required})))
  (cond
    (nil? secret-hash) {:status :invalid-client}
    (not (and (uuid? client-id) (string? refresh-token) (re-matches token-pattern refresh-token))) invalid-grant
    :else
    (do
      (when-let [reason (db/parameter-exposure tx)]
        (throw (ex-info "Giro recusado: o log do banco pode registrar parâmetros"
                        {:code :unsafe-database-logging :reason reason})))
      (let [row (jdbc/execute-one!
                 tx
                 [(str "SELECT redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, "
                       "redemption_subject, redemption_client, redemption_audience, redemption_scopes, "
                       "redemption_openid, redemption_nonce FROM idp_api.rotate_oauth_refresh("
                       "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, ?::text, ?::text[], ?::uuid)")
                  realm-id client-id secret-hash (client-secret/digest refresh-token) new-digest
                  (when (some? resource) (or (re-matches audience-pattern resource) ""))
                  (requested-scopes scope)
                  correlation]
                 {:builder-fn rs/as-unqualified-lower-maps})]
        (case (:redemption_status row)
          "ok" {:status :ok
                :issuance-kind :refresh
                :sub (:redemption_subject row)
                :client-id (:redemption_client row)
                :audience (:redemption_audience row)
                :scopes (set (.getArray ^Array (:redemption_scopes row)))
                :openid? (:redemption_openid row)
                :nonce nil
                :jti (:redemption_issuance row)
                :issued-at (.toInstant ^Timestamp (:redemption_issued_at row))
                :intent-id (:redemption_intent row)}
          "invalid_client" {:status :invalid-client}
          "invalid_grant" invalid-grant
          "invalid_target" {:status :invalid-target}
          "invalid_scope" {:status :invalid-scope})))))
