(ns poc-idp.oauth.redemption
  "Resgate do código de autorização (OAuth-06 e OAuth-07 parciais, RES-11 parcial), pela V4 (V030), que compõe a função
  da V020, que autentica o cliente confidencial e aplica as regras da V018, ou, para quem pode receber refresh token, a
  V3. Com openid ela devolve na mesma chamada a evidência de autenticação da sessão aprovada, para o ID token. Do
  código, do segredo do cliente e do refresh token só vão ao banco os digests, e do verifier o S256. Não abre transação,
  não assina nem grava token e não responde HTTP."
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

(defn- redeem
  "O resgate pela V4: sem refresh-digest ela usa a V2; com ele, a V3, que diz se criou o refresh."
  [^Connection tx realm-id {:keys [client-id redirect-uri code code-verifier resource secret-hash]} refresh-digest]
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
                         "redemption_openid, redemption_nonce, refresh_created, redemption_auth_time, "
                         "redemption_second_factor FROM idp_api.redeem_oauth_code_v4("
                         "?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, ?::text, ?::text, ?::bytea)")
                    realm-id client-id secret-hash redirect-uri (digest code) challenge
                    ;; Um resource que nenhuma audiência pode ter segue como "": o banco decide quando ele importa.
                    (when (some? resource) (or (stored-uri resource) ""))
                    refresh-digest]
                   {:builder-fn rs/as-unqualified-lower-maps})]
          (case (:redemption_status row)
            "ok" (cond-> {:status :ok
                          :sub (:redemption_subject row)
                          :client-id (:redemption_client row)
                          :audience (:redemption_audience row)
                          :scopes (set (.getArray ^Array (:redemption_scopes row)))
                          :openid? (:redemption_openid row)
                          :nonce (:redemption_nonce row)
                          :jti (:redemption_issuance row)
                          :issued-at (.toInstant ^Timestamp (:redemption_issued_at row))
                          :intent-id (:redemption_intent row)}
                   (:redemption_openid row)
                   (assoc :auth-time (.toInstant ^Timestamp (:redemption_auth_time row))
                          :second-factor? (:redemption_second_factor row))
                   refresh-digest (assoc :refresh-created (true? (:refresh_created row))))
            "invalid_target" {:status :invalid-target}
            "invalid_client" {:status :invalid-client}
            "invalid_grant" invalid-grant))))))

(defn redeem!
  "Troca o código na transação tx do chamador (READ COMMITTED), que fica com a trava do realm até o fim. grant é o
  que o cliente enviou: {:client-id uuid :redirect-uri :code :code-verifier :resource}, com :resource nil quando
  ausente, e :secret-hash, os 32 bytes do SHA-256 do segredo, só quando o pedido traz autenticação. Sem ela o cliente
  tem de ser público. Uma credencial ilegível é recusada por quem chama: nunca chega aqui como ausente.

  {:status :ok :sub :client-id :audience :scopes :openid? :nonce :jti :issued-at :intent-id}: o chamador assina dentro
  de tx e só responde depois do commit; lançar antes dele desfaz o consumo. :intent-id liga a emissão ao resgate. Com
  openid traz também :auth-time (Instant) e :second-factor?. Se o banco não puder provar a sessão, lança SQLException
  55000: o comando é desfeito, o código não é consumido e a transação fica abortada.
  {:status :invalid-grant}: confirmar tx, porque a repetição com a prova correta, com qualquer resource, grava a
  revogação nela.
  {:status :invalid-target}: primeiro uso elegível com resource diferente da audiência autorizada; nada muda.
  {:status :invalid-client}: a autenticação não serve ao cliente; o código nem é consultado. client_id, redirect_uri,
  code ou verifier fora da forma respondem :invalid-grant antes dela, sem ir ao banco."
  [tx realm-id grant]
  (redeem tx realm-id grant nil))

(defn redeem-with-refresh!
  "Como redeem!, para o cliente com client_secret_basic, pela V3. refresh-digest são os 32 bytes do SHA-256 do refresh
  token que o chamador gerou. No :ok, :refresh-created diz se ele passou a valer; sem isso, não deve ser entregue."
  [tx realm-id grant refresh-digest]
  (redeem tx realm-id grant refresh-digest))
