(ns poc-idp.oauth-authentication-evidence-test
  "OAuth-05, OAuth-06, OAuth-07, AUTH-10, SES-05 e RES-11 parciais: auth_time, acr e amr do ID token vêm da sessão que
  aprovou o código, de senha ou de senha e TOTP, ainda que o acr_values gravado no pedido aponte para o outro caso. Só a
  V4 do resgate devolve essa evidência. Exige a V029 e a V030. Usa o mesmo contêiner da integração e só dados
  sintéticos."
  (:require [clojure.data.json :as json]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-login-integration-test :as mfa-login-test]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-exchange-signing-test :as signing-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as policy-test]
            [poc-idp.oauth.exchange :as exchange]
            [poc-idp.oauth.signing :as signing])
  (:import [java.sql Timestamp]
           [java.util HexFormat UUID]))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private approve-code! @#'redemption-test/issue!)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private enable-refresh! @#'policy-test/enable!)
(def ^:private ephemeral-keys @#'signing-test/ephemeral-keys)
(def ^:private opened @#'signing-test/opened)
(def ^:private with-stack @#'mfa-login-test/with-stack)
(def ^:private safely @#'mfa-login-test/safely)
(def ^:private confirmed-factor! @#'mfa-login-test/confirmed-factor!)

(def ^:private origin "https://idp.example.test")

;; Código, token, digest e instante da sessão não vão ao relatório de uma falha.
(defmacro ^:private check [label form]
  `(let [ok# (try (boolean ~form) (catch Exception _# false))]
     (is ok# ~label)))

(defn- guarded
  "Falha inesperada vira só rótulo e classe: a original pode citar linha, código ou token."
  [label f]
  (try (f)
       (catch Exception cause
         (throw (ex-info (str "falha na prova: " label) {:signal label :class (.getName (class cause))})))))

(defn- session-of
  "A sessão que aprovou a intenção, lida sem enviar token nem digest."
  [intent-id]
  (first (it/independent-query
          (str "SELECT s.created_at, s.last_seen_at FROM realm_sessions s "
               "JOIN oauth_consents k ON k.session_hash = s.token_hash WHERE k.intent_id = ?")
          intent-id)))

(defn- approval-of
  "A preferência gravada no pedido e a sessão que o consentimento vinculou."
  [intent-id]
  (guarded "consentimento"
           #(first (it/independent-query
                    (str "SELECT array_to_string(c.acr_values, ' ') AS preference, s.created_at, s.mfa_credential_id, "
                         "encode(k.session_hash, 'hex') AS session FROM oauth_consents k "
                         "JOIN oauth_intent_controls c ON c.intent_id = k.intent_id "
                         "JOIN realm_sessions s ON s.realm_id = k.realm_id AND s.user_id = k.user_id "
                         "AND s.token_hash = k.session_hash WHERE k.intent_id = ?")
                    intent-id))))

(defn- bound-to?
  "O consentimento guarda essa preferência e o digest dessa sessão, com essa versão de fator, nil sem fator. A
  comparação é local: token e digest não vão à consulta."
  [approval session preference credential]
  (= [preference (.formatHex (HexFormat/of) (it/token-hash session)) credential]
     ((juxt :preference :session :mfa_credential_id) approval)))

(defn- without-evidence?
  "Claims ausentes só contam num mapa: opened devolve nil para assinatura que não confere."
  [access]
  (and (map? access) (not-any? #(contains? access %) ["auth_time" "acr" "amr"])))

(defn- shift-creation!
  "Como manutenção confiável, move o instante de criação da sessão que aprovou a intenção."
  [intent-id delta]
  (it/independent-query
   (str "UPDATE realm_sessions s SET created_at = s.created_at + ?::interval FROM oauth_consents k "
        "WHERE k.session_hash = s.token_hash AND k.intent_id = ?")
   delta intent-id))

(defn- generation-count [intent-id]
  (:total (first (it/independent-query "SELECT count(*) AS total FROM oauth_refresh_generations WHERE intent_id = ?"
                                       intent-id))))

(defn- trade [runtime-ds signing-keys realm-id grant]
  (exchange/exchange! runtime-ds realm-id grant (signing/signer signing-keys origin realm-id)))

(defn- traded
  "O corpo de uma troca que precisa dar certo."
  [runtime-ds signing-keys realm-id grant]
  (guarded "troca" #(json/read-str (:body (trade runtime-ds signing-keys realm-id grant)))))

(defn- claims
  "As claims dos dois tokens da troca, depois de conferida a assinatura."
  [runtime-ds signing-keys realm-id grant]
  (let [body (traded runtime-ds signing-keys realm-id grant)]
    (guarded "tokens"
             #(hash-map :access (second (opened signing-keys realm-id (get body "access_token")))
                        :id (second (opened signing-keys realm-id (get body "id_token")))))))

(defn- repeated
  "A V4 chamada direto pelo runtime com a prova correta de um código de cliente público, na transação tx."
  [tx realm-id {:keys [client-id redirect-uri code]}]
  (guarded "repetição"
           #(jdbc/execute-one!
             tx
             [(str "SELECT redemption_status, redemption_issuance, redemption_auth_time, redemption_second_factor "
                   "FROM idp_api.redeem_oauth_code_v4(?::uuid, ?::uuid, NULL, ?::text, ?::bytea, ?::text, NULL, NULL)")
              realm-id client-id redirect-uri (it/token-hash code) challenge]
             {:builder-fn rs/as-unqualified-lower-maps})))

(deftest the-id-token-states-when-the-password-session-authenticated
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Evidência")
          [signing-keys] (ephemeral-keys realm-id)
          first-code (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico A"
                                                   :acr-values ["urn:poc-idp:acr:pwd-totp"]})
          second-code (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico B"})
          before (session-of (:intent-id first-code))
          authenticated (.getEpochSecond (.toInstant ^Timestamp (:created_at before)))]
      (check "preferência pelo fator gravada e sessão de senha no consentimento"
             (bound-to? (approval-of (:intent-id first-code)) session "urn:poc-idp:acr:pwd-totp" nil))
      ;; auth_time e iat são segundos inteiros: a troca acontece num segundo posterior ao do login.
      (Thread/sleep 1100)
      (let [{:keys [access id]} (claims runtime-ds signing-keys realm-id (:grant first-code))]
        (check "dois tokens com assinatura conferida" (and (map? access) (map? id)))
        (check "auth_time é o do login" (= authenticated (get id "auth_time")))
        (check "auth_time anterior ao iat" (< (get id "auth_time") (get id "iat")))
        (check "sessão de senha" (= ["urn:poc-idp:acr:pwd" ["pwd"]] [(get id "acr") (get id "amr")]))
        (check "token de acesso sem as claims" (without-evidence? access))
        (testing "o toque da sessão não muda o instante"
          (check "sessão tocada" (some? (guarded "toque" #(auth/session-user runtime-ds realm-id session))))
          (let [after (session-of (:intent-id first-code))]
            (check "última atividade avançou"
                   (.after ^Timestamp (:last_seen_at after) ^Timestamp (:last_seen_at before)))
            (check "criação preservada" (= (:created_at before) (:created_at after))))
          (let [later (:id (claims runtime-ds signing-keys realm-id (:grant second-code)))]
            (check "mesmo auth_time depois do toque" (= authenticated (get later "auth_time")))
            (check "sempre anterior ao iat" (< authenticated (get later "iat")))))))))

(deftest the-id-token-of-a-reused-strong-session-states-the-factor-despite-a-password-preference
  (safely
   (fn []
     (with-stack
       (fn [admin-ds runtime-ds verifier]
         (let [{:keys [realm-id user-id email ^String password] :as fx} (fixture! admin-ds runtime-ds "Evidência forte")
               authorization (:authorization
                              (enrollment/authorize! admin-ds realm-id user-id :enrollment (UUID/randomUUID)))
               {:keys [credential step code]} (confirmed-factor! runtime-ds verifier fx authorization)
                ;; Login comum, fora de qualquer pedido: a intenção abaixo só reutiliza a sessão.
               session (:session (guarded "login forte"
                                          #(auth/login-session! runtime-ds realm-id email (.toCharArray password)
                                                                (UUID/randomUUID)
                                                                {:code code :verifier verifier
                                                                 :clock (constantly (* 30000 step))})))
               _ (check "sessão forte criada" (string? session))
               [signing-keys] (ephemeral-keys realm-id)
               {:keys [intent-id grant]} (approve-code! runtime-ds (assoc fx :session session)
                                                        {:openid? true :nonce "nonce sintetico forte"
                                                         :acr-values ["urn:poc-idp:acr:pwd"]})
               approval (approval-of intent-id)
               {:keys [access id]} (claims runtime-ds signing-keys realm-id grant)]
           (check "preferência por senha gravada e sessão forte no consentimento"
                  (and (uuid? credential) (bound-to? approval session "urn:poc-idp:acr:pwd" credential)))
           (check "dois tokens com assinatura conferida" (and (map? access) (map? id)))
           (check "auth_time é o da sessão forte"
                  (= (.getEpochSecond (.toInstant ^Timestamp (:created_at approval))) (get id "auth_time")))
           (check "senha e TOTP" (= ["urn:poc-idp:acr:pwd-totp" ["pwd" "otp"]] [(get id "acr") (get id "amr")]))
           (check "token de acesso sem as claims" (without-evidence? access))))))))

(deftest inconsistent-evidence-undoes-the-redemption-and-the-first-generation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] :as fx} (confidential! admin-ds (fixture! admin-ds runtime-ds "Evidência inconsistente"))
          _ (enable-refresh! admin-ds fx)
          [signing-keys] (ephemeral-keys realm-id)
          {:keys [intent-id grant]} (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico recusa"})
          grant (assoc grant :secret-hash (it/token-hash (:secret fx)))]
      (testing "sessão criada depois do resgate, pela V3 elegível: nada é gravado"
        (shift-creation! intent-id "1 hour")
        (check "o banco recusa" (= "55000" (d/sql-state #(trade runtime-ds signing-keys realm-id grant))))
        (is (empty? (redemptions fx)))
        (is (zero? (generation-count intent-id))))
      (testing "restaurada, o mesmo código troca"
        (shift-creation! intent-id "-1 hour")
        (let [body (traded runtime-ds signing-keys realm-id grant)]
          (check "ID token e refresh token" (every? #(string? (get body %)) ["id_token" "refresh_token"])))
        (is (= 1 (count (redemptions fx))))
        (is (= 1 (generation-count intent-id)))
        (check "sem revogação" (nil? (:revoked_at (first (redemptions fx)))))))))

(deftest a-transaction-already-open-cannot-reread-the-evidence-of-another-redemption
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Evidência alheia")
          [signing-keys] (ephemeral-keys realm-id)
          {:keys [grant]} (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico alheio"})]
      (jdbc/with-transaction [a runtime-ds {:isolation :read-committed}]
        (let [started (:started (jdbc/execute-one! a ["SELECT transaction_timestamp() AS started"]
                                                   {:builder-fn rs/as-unqualified-lower-maps}))]
          (check "B resgata e confirma" (string? (get (traded runtime-ds signing-keys realm-id grant) "id_token")))
          (check "A começou antes do resgate de B"
                 (.before ^Timestamp started ^Timestamp (:redeemed_at (first (redemptions fx)))))
          (check "sem revogação antes da repetição" (nil? (:revoked_at (first (redemptions fx)))))
          (let [row (repeated a realm-id grant)]
            (check "a prova correta repetida é recusada" (= "invalid_grant" (:redemption_status row)))
            (check "sem evidência nem emissão"
                   (every? nil? ((juxt :redemption_issuance :redemption_auth_time :redemption_second_factor) row))))))
      (check "a revogação da repetição fica gravada" (some? (:revoked_at (first (redemptions fx)))))
      (testing "nenhuma outra função devolve a evidência"
        (is (= ["redeem_oauth_code_v4"]
               (mapv :proname
                     (it/independent-query
                      (str "SELECT proname::text AS proname FROM pg_proc "
                           "WHERE pronamespace = 'idp_api'::regnamespace "
                           "AND 'redemption_auth_time' = ANY (proargnames)")))))))))
