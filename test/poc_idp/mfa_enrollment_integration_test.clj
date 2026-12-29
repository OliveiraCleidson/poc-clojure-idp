(ns poc-idp.mfa-enrollment-integration-test
  "Adaptador de inscrição sobre a V029 real, com o operador em :admin, o runtime e o verificador dedicado da fixture.
  Os contadores são lidos por conexão independente. Senha, segredo, prova, autorização e códigos só entram em asserção
  como booleano, e uma exceção inesperada sai sem a mensagem, que o driver pode compor com valores."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.realms :as realms]
            [poc-idp.totp :as totp])
  (:import [java.io ByteArrayOutputStream]
           [java.nio.file Files OpenOption Path StandardOpenOption]
           [java.security SecureRandom]
           [java.sql SQLException]
           [java.time Clock Instant ZoneOffset]
           [java.util Base64 HexFormat UUID]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})
(def ^:private refused {:status :refused})

(defn- safely [run]
  (try (run)
       (catch Throwable failure
         (is false (str "falha inesperada: " (.getSimpleName (class failure)) " "
                        (when (instance? SQLException failure) (.getSQLState ^SQLException failure)) " "
                        (:code (ex-data failure)))))))

(defn- random-bytes [size]
  (let [out (byte-array size)]
    (.nextBytes (SecureRandom.) out)
    out))

(defn- mfa-env
  "O ambiente que o produto leria, só com os logins da fixture e uma chave que vive neste teste."
  []
  (assoc (into {} (for [prefix ["IDP_RUNTIME_DATABASE" "IDP_ASSERTION_DATABASE" "IDP_ADMIN_DATABASE"
                                "IDP_OPERATOR_DATABASE" "IDP_MFA_DATABASE"]
                        suffix ["_URL" "_USER" "_PASSWORD"]
                        :let [variable (str prefix suffix)]
                        :when (not= variable "IDP_MFA_DATABASE_URL")]
                    [variable (System/getProperty variable)]))
         "IDP_MFA_ENCRYPTION_KEY" (.encodeToString (Base64/getEncoder) (random-bytes 32))))

(defn- account!
  "Conta sem nenhuma conferência de senha: a cota de login começa sem linha."
  [admin label]
  (let [suffix (str (UUID/randomUUID))
        password (str "Synthetic-enrollment-" suffix "!")
        email (str "ana-" suffix "@example.test")
        realm-id (:id (realms/create! admin (str label " " suffix)))
        user-id (:id (auth/provision! admin realm-id email (.toCharArray password)))]
    {:realm-id realm-id :user-id user-id :email email :password password}))

(defn- rows [sql {:keys [realm-id user-id]}]
  (it/independent-query (str sql " WHERE realm_id = ? AND user_id = ?") realm-id user-id))

(defn- password-charges [{:keys [realm-id email]}]
  (:attempts (first (it/independent-query "SELECT attempts FROM login_attempts WHERE realm_id = ? AND email = ?"
                                          realm-id email))
             0))

(defn- factor [account]
  (first (rows "SELECT credential_id, recovery_attempts FROM mfa_factors" account)))

(defn- hex [^bytes value]
  (.formatHex (HexFormat/of) value))

(defn- installed-codes [account]
  (set (map :code (rows "SELECT encode(digest, 'hex') AS code FROM mfa_recovery_codes" account))))

(defn- delivered [codes]
  (set (map (comp hex totp/recovery-code-digest) codes)))

(defn- sessions [account]
  (set (map :token (rows "SELECT encode(token_hash, 'hex') AS token FROM realm_sessions" account))))

(defn- grants [account]
  (rows (str "SELECT encode(digest, 'hex') AS granted, purpose, attempts, expires_at "
             "FROM mfa_enrollment_authorizations")
        account))

(defn- pending-attempts [account]
  (mapv :attempts (rows "SELECT attempts FROM mfa_enrollments" account)))

(defn- events [{:keys [realm-id user-id]}]
  (it/independent-query (str "SELECT action, sessions_revoked FROM user_admin_events "
                             "WHERE realm_id = ? AND user_id = ? AND action LIKE 'mfa%' ORDER BY occurred_at, id")
                        realm-id user-id))

(defn- factor-sessions!
  "Duas sessões da versão vigente, gravadas como manutenção pelo superusuário da fixture. Depois do fator, sessão só de
  senha é descartada pelo banco, e publicar pelo verificador gastaria um passo: nenhuma cota do roteiro é usada."
  [{:keys [realm-id user-id]} credential]
  (with-open [root (d/superuser)]
    (dotimes [_ 2]
      (jdbc/execute-one! root [(str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, mfa_credential_id, "
                                    "idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, ?, "
                                    "now() + interval '30 minutes', now() + interval '8 hours')")
                               (random-bytes 32) realm-id user-id credential]))))

(defn- unbase32 ^bytes [^String text]
  (let [out (ByteArrayOutputStream.)]
    (reduce (fn [[buffer bits] symbol]
              (let [buffer (bit-or (bit-shift-left buffer 5)
                                   (.indexOf "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" (int symbol)))
                    bits (+ bits 5)]
                (if (< bits 8)
                  [buffer bits]
                  (let [left (- bits 8)]
                    (.write out (int (bit-and 0xff (unsigned-bit-shift-right buffer left))))
                    [(bit-and buffer (dec (bit-shift-left 1 left))) left]))))
            [0 0]
            text)
    (.toByteArray out)))

(defn- totp-now
  "Relógio fixado no passo do banco, o código certo nele e um de formato válido que não vale."
  [pending]
  (let [secret (unbase32 (:secret pending))
        step (mfa/steady-step)
        accepted #{(totp/totp-code secret step) (totp/totp-code secret (dec step))}]
    {:clock (Clock/fixed (Instant/ofEpochSecond (* 30 step)) ZoneOffset/UTC)
     :right (totp/totp-code secret step)
     :wrong (first (remove accepted ["00000000" "00000001" "00000002"]))}))

(defn- authorize! [admin {:keys [realm-id user-id]} purpose]
  (enrollment/authorize! admin realm-id user-id purpose (UUID/randomUUID)))

(defn- begin! [verifier runtime {:keys [realm-id email ^String password]} authorization]
  (enrollment/begin! verifier runtime realm-id email (.toCharArray password) authorization))

(defn- confirm! [verifier clock pending code]
  (enrollment/confirm! verifier clock pending code (UUID/randomUUID)))

(defn- recover! [verifier runtime {:keys [realm-id email ^String password]} code]
  (enrollment/recover! verifier runtime realm-id email (.toCharArray password) code (UUID/randomUUID)))

(defn- enrolled!
  "Primeiro fator de uma conta de apoio; devolve os códigos entregues."
  [admin verifier runtime account]
  (let [authorization (:authorization (authorize! admin account :enrollment))
        pending (begin! verifier runtime account authorization)
        {:keys [clock right]} (totp-now pending)
        confirmed (confirm! verifier clock pending right)]
    (is (= :ok (:status confirmed)))
    (:recovery-codes confirmed)))

(defn- journey! [admin runtime verifier]
  (let [account (account! admin "Inscrição pelo adaptador")
        other (account! admin "Código alheio")
        other-codes (enrolled! admin verifier runtime other)
        untouched (password-charges account)
        _ (is (= 0 untouched))
        granted (authorize! admin account :enrollment)
        _ (is (= :ok (:status granted)))
        pending (begin! verifier runtime account (:authorization granted))
        _ (testing "primeiro begin!: uma cobrança de senha"
            (let [charges (password-charges account)]
              (is (= :ok (:status pending)))
              (is (= 1 charges))))
        {:keys [clock right wrong]} (totp-now pending)
        missed (confirm! verifier clock pending wrong)
        _ (testing "TOTP errado de formato válido: sem códigos, com o incremento persistido"
            (let [seen-pending (pending-attempts account)
                  seen-grant (mapv :attempts (grants account))
                  installed (factor account)]
              (is (true? (= refused missed)))
              (is (= [1] seen-pending))
              (is (= [1] seen-grant))
              (is (nil? installed))))
        confirmed (confirm! verifier clock pending right)
        first-codes (:recovery-codes confirmed)
        first-factor (factor account)
        _ (testing "o código certo instala o fator e entrega oito códigos"
            (let [installed (installed-codes account)]
              (is (= :ok (:status confirmed)))
              (is (= 8 (count first-codes) (count installed)))
              (is (true? (= installed (delivered first-codes))))))
        _ (factor-sessions! account (:credential_id first-factor))
        prepared (sessions account)
        _ (testing "sessões prontas sem gastar a cota de senha"
            (let [charges (password-charges account)]
              (is (= 2 (count prepared)))
              (is (= 1 charges))))
        alien (recover! verifier runtime account (first other-codes))
        _ (testing "código canônico de outra conta: recusado, com senha e cota de recuperação cobradas"
            (let [charges (password-charges account)
                  attempts (:recovery_attempts (factor account))
                  installed (installed-codes account)
                  others (installed-codes other)
                  open (grants account)]
              (is (true? (= refused alien)))
              (is (= 2 charges))
              (is (= 1 attempts))
              (is (true? (= installed (delivered first-codes))))
              (is (true? (= others (delivered other-codes))))
              (is (= 0 (count open)))))
        recovered (recover! verifier runtime account (first first-codes))
        _ (testing "código da lista entregue: só a autorização de troca, sem sessão"
            (let [charges (password-charges account)
                  current (factor account)
                  installed (installed-codes account)
                  open (mapv :purpose (grants account))
                  live (sessions account)]
              (is (= :ok (:status recovered)))
              (is (= 3 charges))
              (is (= 2 (:recovery_attempts current)))
              (is (true? (= (:credential_id current) (:credential_id first-factor))))
              (is (true? (= installed (delivered (rest first-codes)))))
              (is (= ["replacement"] open))
              (is (true? (= live prepared)))))
        replacing (begin! verifier runtime account (:authorization recovered))
        _ (testing "segundo begin!: quarta cobrança, ainda sem revogar"
            (let [charges (password-charges account)
                  live (sessions account)]
              (is (= :ok (:status replacing)))
              (is (= 4 charges))
              (is (true? (= live prepared)))))
        {:keys [clock right]} (totp-now replacing)
        replaced (confirm! verifier clock replacing right)
        new-codes (:recovery-codes replaced)
        _ (testing "a troca confirmada revoga as sessões e substitui os oito códigos"
            (let [current (factor account)
                  installed (installed-codes account)
                  live (sessions account)
                  trail (events account)
                  replacement (last trail)]
              (is (= :ok (:status replaced)))
              (is (true? (not= (:credential_id current) (:credential_id first-factor))))
              (is (= 0 (:recovery_attempts current)))
              (is (= 8 (count new-codes) (count installed)))
              (is (true? (= installed (delivered new-codes))))
              (is (true? (not-any? installed (delivered first-codes))))
              (is (= 0 (count live)))
              (is (= ["mfa_authorize" "mfa_enroll" "mfa_recover" "mfa_replace"] (mapv :action trail)))
              (is (= 2 (:sessions_revoked replacement)))))
        stale (recover! verifier runtime account (second first-codes))]
    (testing "quinta senha com código antigo não usado: o fator novo recusa e cobra a própria cota"
      (let [charges (password-charges account)
            attempts (:recovery_attempts (factor account))
            installed (installed-codes account)
            open (grants account)
            trail (mapv :action (events account))]
        (is (true? (= refused stale)))
        (is (= 5 charges))
        (is (= 1 attempts))
        (is (true? (= installed (delivered new-codes))))
        (is (= 0 (count open)))
        (is (= ["mfa_authorize" "mfa_enroll" "mfa_recover" "mfa_replace"] trail))))))

(deftest one-journey-from-enrollment-to-a-refused-old-code
  (safely
   (fn []
     (let [before (logging/stored)]
       (logging/with-limits
         0
         #(with-open [admin (db/datasource :admin)
                      runtime (db/datasource :runtime)]
            (let [verifier (pool/open! runtime nil (mfa-env))]
              (try (journey! admin runtime verifier)
                   (finally (pool/close! verifier))))))
       (is (= before (logging/stored)))))))

(defn- operator-limit!
  "Muda só o limite de parâmetros do login :admin da fixture, no banco sintético. O limite em erro não é tocado."
  [value]
  (when-not (= "idp_admin" (System/getProperty "IDP_ADMIN_DATABASE_USER"))
    (throw (ex-info "Login inesperado para o limite" {:code :configuration})))
  (with-open [root (d/superuser)]
    (when-not (= "poc_idp_local_test" (:database (jdbc/execute-one! root ["SELECT current_database() AS database"]
                                                                    options)))
      (throw (ex-info "Banco inesperado para o limite" {:code :configuration})))
    (jdbc/execute! root [(str "ALTER ROLE idp_admin IN DATABASE poc_idp_local_test "
                              "SET log_parameter_max_length = " (long value))])))

(defn- effective
  "[limite de parâmetros, limite em erro] de uma conexão da fonte."
  [admin]
  (with-open [connection (jdbc/get-connection admin)]
    (let [{:keys [normal on_error]}
          (jdbc/execute-one! connection
                             [(str "SELECT current_setting('log_parameter_max_length') AS normal, "
                                   "current_setting('log_parameter_max_length_on_error') AS on_error")]
                             options)]
      [normal on_error])))

(defn- unsafe-logging! []
  (let [account (with-open [admin (db/datasource :admin)]
                  (account! admin "Log do operador"))]
    (testing "controle positivo: os dois limites em 0 autorizam"
      (with-open [admin (db/datasource :admin)]
        (let [limits (effective admin)
              granted (authorize! admin account :enrollment)]
          (is (= ["0" "0"] limits))
          (is (= :ok (:status granted))))))
    (let [authorization (grants account)
          trail (events account)]
      (is (= 1 (count authorization)))
      (is (= 1 (count trail)))
      (testing "só o limite de parâmetros ligado: recusa antes de escrever"
        (try
          (operator-limit! -1)
          (with-open [admin (db/datasource :admin)]
            (let [limits (effective admin)
                  failure (try (authorize! admin account :enrollment) nil
                               (catch clojure.lang.ExceptionInfo exception exception))
                  data (ex-data failure)
                  cause (ex-cause failure)
                  left (grants account)
                  seen (events account)]
              (is (= ["-1" "0"] limits))
              (is (= {:code :unsafe-operator-logging} data))
              (is (nil? cause))
              (is (true? (= authorization left)))
              (is (true? (= trail seen)))))
          (finally (operator-limit! 0))))
      (with-open [admin (db/datasource :admin)]
        (let [limits (effective admin)]
          (is (= ["0" "0"] limits)))))))

(deftest an-operator-with-parameter-logging-writes-nothing
  (safely
   (fn []
     (let [before (logging/stored)]
       (logging/with-limits 0 unsafe-logging!)
       (is (= before (logging/stored)))))))

(defn- operator-events [{:keys [realm-id user-id]}]
  (it/independent-query (str "SELECT action, connection_role, correlation FROM user_admin_events "
                             "WHERE realm_id = ? AND user_id = ? AND action LIKE 'mfa%'")
                        realm-id user-id))

(def ^:private sentinel "arquivo de terceiro")

(defn- collide!
  "Emite pela CLI e ocupa o destino só na entrada da entrega, depois do COMMIT: cria em modo exclusivo o arquivo de
  terceiro e delega à entrega original, que encontra o nome ocupado. Autorização, SQL e auditoria seguem os reais."
  [arguments]
  (let [deliver client-secret/deliver!
        calls (atom [])
        planted (atom nil)]
    (with-redefs [client-secret/deliver!
                  (fn [^Path destination token]
                    (swap! calls conj {:destination destination :token token})
                    (Files/write destination (.getBytes ^String sentinel "US-ASCII")
                                 ^"[Ljava.nio.file.OpenOption;"
                                 (into-array OpenOption [StandardOpenOption/CREATE_NEW StandardOpenOption/WRITE]))
                    (reset! planted (files/permissions destination))
                    (deliver destination token))]
      (let [failure (try (cli/execute arguments) nil
                         (catch clojure.lang.ExceptionInfo exception exception))]
        {:failure failure :calls @calls :permissions @planted}))))

(defn- cli-issue! [directory]
  (let [account (with-open [admin (db/datasource :admin)]
                  (account! admin "Emissão pela CLI"))
        target (files/child directory "autorizacao")
        arguments ["mfa" "authorize" (str (:realm-id account)) (str (:user-id account)) "enrollment" (str target)]
        result (cli/execute arguments)
        token (slurp (str target))
        trail (operator-events account)
        open (grants account)
        event (first trail)
        grant (first open)]
    (testing "um evento do operador autorizado, com a correlação do resultado"
      (is (= "delivered" (:state result)))
      (is (= #{:correlation :state :expires_at} (set (keys result))))
      (is (= 1 (count trail)))
      (is (= ["mfa_authorize" "idp_admin"] [(:action event) (:connection_role event)]))
      (is (true? (= (:correlation result) (:correlation event)))))
    (testing "uma autorização, do token que só o arquivo tem"
      (let [permissions (files/permissions target)
            expected (hex (it/token-hash token))
            expires (.toInstant ^java.sql.Timestamp (:expires_at grant))]
        (is (= "rw-------" permissions))
        (is (= 1 (count open)))
        (is (= "enrollment" (:purpose grant)))
        (is (true? (= expected (:granted grant))))
        (is (true? (= (:expires_at result) expires)))))
    (testing "colisão depois do COMMIT: a emissão fica gravada, o operador a vê e o arquivo alheio fica"
      (let [occupied (files/child directory "segunda-autorizacao")
            free (not (files/present? occupied))
            {:keys [failure calls permissions]} (collide! (assoc arguments 5 (str occupied)))
            data (ex-data failure)
            report (#'cli/failure-report failure)
            {destination :destination sent :token} (first calls)
            later-trail (operator-events account)
            known (set (map :correlation trail))
            fresh (remove (comp known :correlation) later-trail)
            new-event (first fresh)
            listed (:events (cli/execute ["user" "events" (str (:realm-id account))]))
            seen (count (filter #(and (= (:user-id account) (:user_id %))
                                      (= "mfa_authorize" (:action %))
                                      (= (:operation-correlation data) (:correlation %)))
                                listed))
            later-open (grants account)
            current (first later-open)
            live (mapv :live (rows "SELECT expires_at > clock_timestamp() AS live FROM mfa_enrollment_authorizations"
                                   account))
            printed (pr-str (ex-message failure) data report)
            planted (slurp (str occupied))
            first-file (slurp (str target))]
        (is (true? free))
        (is (= 1 (count calls)))
        (is (true? (= occupied destination)))
        (is (= [:mfa-delivery-collision "issued_not_delivered"] [(:code data) (:state data)]))
        (is (= #{:code :operation-correlation :state :expires-at} (set (keys data))))
        (is (true? (nil? (ex-cause failure))))
        (is (= (inc (count trail)) (count later-trail)))
        (is (true? (every? (set (map :correlation later-trail)) known)))
        (is (= ["mfa_authorize"] (mapv :action fresh)))
        (is (= "idp_admin" (:connection_role new-event)))
        (is (true? (not= (:correlation result) (:correlation new-event))))
        (is (true? (= (:operation-correlation data) (:correlation new-event))))
        (is (= 1 seen))
        (is (= 1 (count later-open)))
        (is (= "enrollment" (:purpose current)))
        (is (= [true] live))
        (is (true? (= (hex (it/token-hash sent)) (:granted current))))
        (is (true? (not= (:granted grant) (:granted current))))
        (is (true? (= (:expires-at data) (.toInstant ^java.sql.Timestamp (:expires_at current)))))
        (is (= [5 "secret_delivery_error"] [(:exit report) (get-in report [:values "error" "code"])]))
        (is (true? (= (str (:correlation new-event)) (get-in report [:values "correlation"]))))
        (is (true? (= sentinel planted)))
        (is (true? (= permissions (files/permissions occupied))))
        (is (true? (= token first-file)))
        (is (true? (not-any? #(str/includes? printed %) [token sent])))))))

(deftest the-cli-issues-one-correlated-authorization
  (safely
   (fn []
     (let [before (logging/stored)]
       (logging/with-limits 0 #(files/with-private-directory cli-issue!))
       (is (= before (logging/stored)))))))
