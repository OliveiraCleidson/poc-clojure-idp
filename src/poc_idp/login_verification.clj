(ns poc-idp.login-verification
  "Internal TOTP verification and atomic publication adapter; codes and decrypted secrets stay in memory."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.totp :as totp])
  (:import [java.util Arrays]
           [java.sql Connection]))

(defn- require-quiet! [connection]
  (when-let [reason (db/parameter-exposure connection)]
    (throw (ex-info "Verificador de login recusado" {:code :mfa-configuration :reason reason}))))

(defn verify-code!
  "Charges an MFA attempt on the verifier pool, then decrypts and verifies with an injected UTC clock."
  [verifier encryption-key account code clock]
  (let [challenge
        (with-open [connection (jdbc/get-connection verifier)]
          (when-not (and (.getAutoCommit ^Connection connection)
                         (= Connection/TRANSACTION_READ_COMMITTED (.getTransactionIsolation ^Connection connection)))
            (throw (ex-info "Verificador de login recusado" {:code :mfa-configuration})))
          (require-quiet! connection)
          (jdbc/execute-one! connection
                             ["SELECT challenge_credential, challenge_version, challenge_nonce, challenge_ciphertext FROM idp_api.mfa_challenge(?::uuid, ?::uuid, ?::bigint, ?::bigint)"
                              (:realm_id account) (:id account) (:auth_epoch account) (:session_epoch account)]
                             {:builder-fn rs/as-unqualified-lower-maps}))]
    (when-let [credential (:challenge_credential challenge)]
      (let [encrypted {:version (some-> (:challenge_version challenge) long)
                       :nonce (:challenge_nonce challenge)
                       :ciphertext (:challenge_ciphertext challenge)}
            secret (totp/decrypt-secret encryption-key (:realm_id account) (:id account) credential encrypted)]
        (if secret
          (try
            (when-let [step (totp/verify-code secret code (long (clock)))]
              {:credential-id credential :step step})
            (finally (Arrays/fill ^bytes secret (byte 0))))
          (throw (ex-info "Fator indisponível" {:code :factor-unreadable})))))))

(defn publish-session!
  "Publishes one fresh token hash under PostgreSQL autocommit READ COMMITTED; true means the statement committed."
  ([verifier account credential-id step token-hash]
   (publish-session! verifier account credential-id step token-hash nil))
  ([verifier account credential-id step token-hash mfa-binding]
   (with-open [connection (jdbc/get-connection verifier)]
     (when-not (and (.getAutoCommit ^Connection connection)
                    (= Connection/TRANSACTION_READ_COMMITTED (.getTransactionIsolation ^Connection connection)))
       (throw (ex-info "Verificador de login recusado" {:code :mfa-configuration})))
     (require-quiet! connection)
     (let [query (if mfa-binding
                   ["SELECT idp_api.publish_bound_mfa_session(?::uuid, ?::uuid, ?::uuid, ?::bigint, ?::bigint, ?::bigint, ?::bytea, ?::uuid, ?::bytea, ?::uuid) AS published"
                    (:realm_id account) (:id account) credential-id step
                    (:auth_epoch account) (:session_epoch account) token-hash
                    (:intent-id mfa-binding) (:cookie-hash mfa-binding) (:attempt mfa-binding)]
                   ["SELECT idp_api.publish_mfa_session(?::uuid, ?::uuid, ?::uuid, ?::bigint, ?::bigint, ?::bigint, ?::bytea) AS published"
                    (:realm_id account) (:id account) credential-id step
                    (:auth_epoch account) (:session_epoch account) token-hash])
           result (jdbc/execute-one! connection query {:builder-fn rs/as-unqualified-lower-maps})]
       (true? (:published result))))))
