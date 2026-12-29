(ns poc-idp.oauth.redemption
  "Resgate do código de autorização (OAuth-06 e OAuth-07 parciais, RES-11 parcial), pela função da V020, que autentica
  o cliente confidencial e aplica as regras da V018. Do código e do segredo do cliente só vão ao banco os digests, e do
  verifier o S256. Não abre transação, não assina nem grava token e não responde HTTP."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.oauth.request :as request])
  (:import [java.sql Array Connection Timestamp]
           [java.security MessageDigest]
           [java.nio.charset StandardCharsets]))

;; A forma do código que o caso de uso gera. Outro texto não tem digest guardado.
(def ^:private code-pattern #"[A-Za-z0-9_-]{43}")
;; redirect_uri e audiência cadastradas são ASCII visível de até 2048 bytes. Outro texto não casa com nenhuma, e um
;; NUL faria o banco recusar o comando.
(def ^:private stored-uri-pattern #"[!-~]{1,2048}")

(def ^:private invalid-grant {:status :invalid-grant})

(defn- stored-uri [value]
  (when (string? value)
    (re-matches stored-uri-pattern value)))

(defn- digest [^String code]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes code StandardCharsets/US_ASCII)))

(defn redeem!
  "Troca o código na transação tx do chamador (READ COMMITTED), que fica com a trava do realm até o fim. grant é o
  que o cliente enviou: {:client-id uuid :redirect-uri :code :code-verifier :resource}, com :resource nil quando
  ausente, e :secret-hash, os 32 bytes do SHA-256 do segredo, só quando o pedido traz autenticação. Sem ela o cliente
  tem de ser público. Uma credencial ilegível é recusada por quem chama: nunca chega aqui como ausente.

  {:status :ok :sub :client-id :audience :scopes :openid? :nonce :jti :issued-at :intent-id}: o chamador assina dentro
  de tx e só responde depois do commit; lançar antes dele desfaz o consumo. :intent-id liga a emissão ao resgate.
  {:status :invalid-grant}: confirmar tx, porque a repetição com a prova correta, com qualquer resource, grava a
  revogação nela.
  {:status :invalid-target}: primeiro uso elegível com resource diferente da audiência autorizada; nada muda.
  {:status :invalid-client}: a autenticação não serve ao cliente; o código nem é consultado. client_id, redirect_uri,
  code ou verifier fora da forma respondem :invalid-grant antes dela, sem ir ao banco."
  [^Connection tx realm-id {:keys [client-id redirect-uri code code-verifier resource secret-hash]}]
  (when (.getAutoCommit tx)
    (throw (ex-info "O resgate exige a transação do chamador" {:code :transaction-required})))
  (let [challenge (request/s256-challenge code-verifier)]
    (if-not (and challenge (uuid? client-id) (stored-uri redirect-uri)
                 (string? code) (re-matches code-pattern code))
      invalid-grant
      (do
        (when-let [reason (db/parameter-exposure tx)]
          (throw (ex-info "Resgate recusado: o log do banco pode registrar parâmetros"
                          {:code :unsafe-database-logging :reason reason})))
        (let [row (jdbc/execute-one!
                   tx
                   [(str "SELECT redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, "
                         "redemption_subject, redemption_client, redemption_audience, redemption_scopes, "
                         "redemption_openid, redemption_nonce FROM idp_api.redeem_oauth_code_v2("
                         "?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, ?::text, ?::text)")
                    realm-id client-id secret-hash redirect-uri (digest code) challenge
                    ;; Um resource que nenhuma audiência pode ter segue como "": o banco decide quando ele importa.
                    (when (some? resource) (or (stored-uri resource) ""))]
                   {:builder-fn rs/as-unqualified-lower-maps})]
          (case (:redemption_status row)
            "ok" {:status :ok
                  :sub (:redemption_subject row)
                  :client-id (:redemption_client row)
                  :audience (:redemption_audience row)
                  :scopes (set (.getArray ^Array (:redemption_scopes row)))
                  :openid? (:redemption_openid row)
                  :nonce (:redemption_nonce row)
                  :jti (:redemption_issuance row)
                  :issued-at (.toInstant ^Timestamp (:redemption_issued_at row))
                  :intent-id (:redemption_intent row)}
            "invalid_target" {:status :invalid-target}
            "invalid_client" {:status :invalid-client}
            "invalid_grant" invalid-grant))))))
