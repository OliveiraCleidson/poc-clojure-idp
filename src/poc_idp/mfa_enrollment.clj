(ns poc-idp.mfa-enrollment
  "Inscrição, troca e recuperação do TOTP sobre as funções da V029, para a rota do titular e a CLI. Não abre sessão.
  Cada comando roda em conexão própria e autocommit, para a cobrança de uma recusa ficar confirmada. Nenhum material
  sensível vai a log, exceção ou evento; recusa é {:status :refused} e falha de serviço, {:status :unavailable}."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.credential :as credential]
            [poc-idp.db :as db]
            [poc-idp.totp :as totp])
  (:import [java.nio.charset StandardCharsets]
           [java.security MessageDigest SecureRandom]
           [java.sql Connection SQLException Timestamp]
           [java.time Clock]
           [java.util Arrays Base64 UUID]
           [javax.sql DataSource]))

(def ^:private random (SecureRandom.))
(def ^:private refused {:status :refused})

(defn- encode [^bytes value]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) value))

(defn- new-token
  "32 bytes aleatórios em Base64URL canônico, sem padding."
  []
  (let [out (byte-array 32)]
    (try
      (.nextBytes ^SecureRandom random out)
      (encode out)
      (finally (Arrays/fill out (byte 0))))))

(defn- token-digest
  "SHA-256 do token, ou nil se o valor não for a forma canônica de 32 bytes."
  [token]
  (when (and (string? token) (re-matches #"[A-Za-z0-9_-]{43}" token))
    (let [decoded (.decode (Base64/getUrlDecoder) ^String token)]
      (try
        (when (= token (encode decoded))
          (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String token StandardCharsets/US_ASCII)))
        (finally (Arrays/fill decoded (byte 0)))))))

(defn- require-contract!
  "Erro de composição, não do usuário: falha sem levar o valor."
  [valid?]
  (when-not valid?
    (throw (ex-info "Composição MFA inválida" {:code :configuration}))))

(defn- require-key! [encryption-key]
  (require-contract! (and (bytes? encryption-key) (= 32 (alength ^bytes encryption-key)))))

(defn- wipe-password! [password]
  (when (= (Class/forName "[C") (class password))
    (credential/wipe! password)))

(defn- with-autocommit!
  "Conexão nova da fonte, que precisa estar em autocommit: transação de quem chama não é aceita."
  [datasource f]
  (require-contract! (instance? DataSource datasource))
  (with-open [^Connection connection (jdbc/get-connection datasource)]
    (require-contract! (.getAutoCommit connection))
    (f connection)))

(defn- execute! [connectable statement]
  (jdbc/execute-one! connectable statement {:builder-fn rs/as-unqualified-lower-maps}))

(defn- command! [datasource statement]
  (with-autocommit! datasource #(execute! % statement)))

(defn- operator?
  "Autoridade do operador nesta conexão. Só a falta dela é recusa; schema incompleto continua erro."
  [connection]
  (try
    (db/require-operator! connection)
    (catch clojure.lang.ExceptionInfo exception
      (if (= :operator-required (:code (ex-data exception)))
        false
        (throw exception)))))

(defn- operator-command!
  "Autoridade e log de parâmetros conferidos na própria conexão que leva o comando. Sem autoridade, devolve o mesmo
  estado que a função devolveria; com log inseguro, falha sem dizer o ajuste, e nenhum parâmetro sai."
  [operator statement]
  (with-autocommit! operator
    (fn [connection]
      (if-not (operator? connection)
        {:authorize_status "operator_required"}
        (do
          (when (db/parameter-exposure connection)
            (throw (ex-info "Log de parâmetros inseguro" {:code :unsafe-operator-logging})))
          (execute! connection statement))))))

(defn- available
  "Falha do banco ou verificação de senha saturada é indisponibilidade, nunca recusa. A causa fica de fora."
  [operation]
  (try
    (operation)
    (catch SQLException exception
      {:status :unavailable :kind (db/failure-kind exception)})
    (catch clojure.lang.ExceptionInfo exception
      (if (= :authentication-overloaded (:code (ex-data exception)))
        {:status :unavailable :kind :authentication-overloaded}
        (throw exception)))))

(defn- instant [^Timestamp value]
  (.toInstant value))

(defn- proven-account
  "Conta cuja senha o runtime acabou de conferir, com as gerações; nil na recusa. Não abre sessão."
  [runtime realm-id email password]
  (when (and (uuid? realm-id) (= (Class/forName "[C") (class password)))
    ;; A conferência devolve a conexão antes do Argon2; authenticate! usa a fonte, como o login.
    (with-autocommit! runtime identity)
    (auth/authenticate! runtime realm-id email password)))

(defn authorize!
  "Só o operador, pela fonte :admin, com idp_operator por associação: autorização curta para :enrollment ou
  :replacement. O token volta uma vez, para entrega fora de banda."
  [operator realm-id user-id purpose correlation]
  (require-contract! (and (contains? #{:enrollment :replacement} purpose) (uuid? correlation)))
  (available
   (fn []
     (if-not (and (uuid? realm-id) (uuid? user-id))
       refused
       (let [token (new-token)
             {:keys [authorize_status authorize_expires_at]}
             (operator-command! operator ["SELECT * FROM idp_api.authorize_mfa_enrollment(?, ?, ?, ?, ?)"
                                          realm-id user-id (name purpose) (token-digest token) correlation])]
         (if (= "ok" authorize_status)
           {:status :ok :authorization token :expires-at (instant authorize_expires_at)}
           (assoc refused :reason (keyword (str/replace (str authorize_status) "_" "-")))))))))

(defn- pending! [datasource encryption-key realm-id {:keys [id auth_epoch session_epoch]} authorization-digest]
  (let [secret (totp/new-secret)]
    (try
      (let [proof (new-token)
            credential-id (UUID/randomUUID)
            {:keys [version nonce ciphertext]} (totp/encrypt-secret encryption-key realm-id id credential-id secret)
            {:keys [enrollment_attempt enrollment_expires_at]}
            (command! datasource ["SELECT * FROM idp_api.begin_mfa_enrollment(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                                  realm-id id auth_epoch session_epoch credential-id (short version) nonce ciphertext
                                  (token-digest proof) authorization-digest])]
        (if enrollment_attempt
          {:status :ok :realm-id realm-id :user-id id :attempt enrollment_attempt :proof proof
           :secret (totp/base32 secret) :expires-at (instant enrollment_expires_at)}
          refused))
      (finally (Arrays/fill ^bytes secret (byte 0))))))

(defn begin!
  "Com a senha conferida, cria o segredo, cifra-o para a versão nova e grava a pendência. `authorization` nil só passa
  se a política no banco permitir; um valor fornecido e malformado é recusado, nunca tratado como ausente. O segredo em
  Base32 e a prova voltam só no sucesso. A senha é apagada."
  [{:keys [datasource encryption-key]} runtime realm-id email password authorization]
  (try
    (require-key! encryption-key)
    (available
     (fn []
       (let [authorization-digest (token-digest authorization)]
         (if (and (some? authorization) (nil? authorization-digest))
           refused
           (if-let [account (proven-account runtime realm-id email password)]
             (pending! datasource encryption-key realm-id account authorization-digest)
             refused)))))
    (finally (wipe-password! password))))

(defn- install!
  "Confere o código no relógio injetado e confirma. Os códigos novos só saem com a confirmação comprometida."
  [datasource ^Clock clock ^bytes secret {:keys [realm-id user-id attempt]} proof-digest code correlation]
  (if-let [step (totp/verify-code secret code (.millis clock))]
    (let [{:keys [codes digests]} (totp/new-recovery-codes)
          {:keys [confirmed]}
          (command! datasource
                    (-> [(str "SELECT idp_api.confirm_mfa_enrollment(?, ?, ?, ?, ?, "
                              "ARRAY[?, ?, ?, ?, ?, ?, ?, ?]::bytea[], ?) AS confirmed")
                         realm-id user-id attempt proof-digest step]
                        (into digests)
                        (conj correlation)))]
      (if (true? confirmed)
        {:status :ok :recovery-codes codes}
        refused))
    refused))

(defn confirm!
  "Cobra o desafio, decifra, confere o código e confirma a troca. `pending` são :realm-id, :user-id, :attempt e :proof
  devolvidos por begin!. Depois do desafio, toda recusa mantém a cobrança."
  [{:keys [datasource encryption-key]} clock {:keys [realm-id user-id attempt proof] :as pending} code correlation]
  (require-key! encryption-key)
  (require-contract! (and (instance? Clock clock) (uuid? correlation)))
  (available
   (fn []
     (let [proof-digest (token-digest proof)]
       (if-not (and proof-digest (uuid? realm-id) (uuid? user-id) (uuid? attempt)
                    (string? code) (re-matches #"[0-9]{8}" code))
         refused
         (let [{:keys [challenge_credential challenge_version challenge_nonce challenge_ciphertext]}
               (command! datasource ["SELECT * FROM idp_api.mfa_enrollment_challenge(?, ?, ?, ?)"
                                     realm-id user-id attempt proof-digest])]
           (if-not challenge_credential
             refused
             (if-let [secret (totp/decrypt-secret encryption-key realm-id user-id challenge_credential
                                                  {:version (long challenge_version)
                                                   :nonce challenge_nonce
                                                   :ciphertext challenge_ciphertext})]
               (try
                 (install! datasource clock secret pending proof-digest code correlation)
                 (finally (Arrays/fill ^bytes secret (byte 0))))
               ;; Chave errada ou cifra alterada: falha do serviço, igual para qualquer código digitado.
               {:status :unavailable :kind :factor-unreadable}))))))))

(defn recover!
  "Com a senha conferida, um código de recuperação de uso único vira só uma autorização de substituição, para begin!.
  Não troca o fator nem abre sessão. O resgate fica confirmado também na recusa, o que preserva a cota. A senha é
  apagada."
  [{:keys [datasource]} runtime realm-id email password code correlation]
  (try
    (require-contract! (uuid? correlation))
    (available
     (fn []
       (let [code-digest (totp/recovery-code-digest code)
             account (when code-digest (proven-account runtime realm-id email password))]
         (if-not account
           refused
           (let [token (new-token)
                 {:keys [recovery_expires_at]}
                 (command! datasource ["SELECT * FROM idp_api.redeem_mfa_recovery_code(?, ?, ?, ?, ?, ?, ?)"
                                       realm-id (:id account) (:auth_epoch account) (:session_epoch account)
                                       code-digest (token-digest token) correlation])]
             (if recovery_expires_at
               {:status :ok :realm-id realm-id :user-id (:id account) :authorization token
                :expires-at (instant recovery_expires_at)}
               refused))))))
    (finally (wipe-password! password))))
