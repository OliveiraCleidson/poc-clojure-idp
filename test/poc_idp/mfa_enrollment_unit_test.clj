(ns poc-idp.mfa-enrollment-unit-test
  "Ordem, recusa, sucesso e falha do adaptador de inscrição, com stubs de conexão, SQL e verificação de senha. Sem
  banco. Segredo, token e código só entram em asserção como booleano, para a falha não os imprimir."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.totp :as totp])
  (:import [java.security MessageDigest]
           [java.sql Connection SQLException Timestamp]
           [java.time Clock Instant ZoneOffset]
           [java.util Arrays Base64 UUID]
           [javax.sql DataSource]))

(def ^:private realm (UUID/randomUUID))
(def ^:private user (UUID/randomUUID))
(def ^:private account {:id user :realm_id realm :auth_epoch 3 :session_epoch 7})
(def ^:private expires (Instant/parse "2030-01-01T00:15:00Z"))
(def ^:private now (Instant/parse "2030-01-01T00:00:10Z"))
(def ^:private step (quot (.toEpochMilli ^Instant now) 30000))
(def ^:private clock (Clock/fixed now ZoneOffset/UTC))
(def ^:private synthetic-password "Synthetic-enrollment-password")

(defn- shared-key []
  (byte-array (repeat 32 (byte 7))))

(defn- source
  "Fonte fictícia: registra abertura e fechamento, que em autocommit delimitam o que já está confirmado."
  ([journal label] (source journal label true))
  ([journal label autocommit?]
   (reify DataSource
     (getConnection [_]
       (swap! journal conj [:open label])
       (reify Connection
         (getAutoCommit [_] autocommit?)
         (close [_] (swap! journal conj [:close label])))))))

(defn- operation [sql]
  (cond (str/includes? sql "authorize_mfa_enrollment") :authorize
        (str/includes? sql "begin_mfa_enrollment") :begin
        (str/includes? sql "mfa_enrollment_challenge") :challenge
        (str/includes? sql "confirm_mfa_enrollment") :confirm
        (str/includes? sql "redeem_mfa_recovery_code") :redeem))

(defn- run
  "Executa call com as fronteiras trocadas. `answers` dá o retorno de cada operação SQL; uma função é chamada. A
  autoridade e o log do operador valem :operator-authorized e :exposure, por padrão em ordem."
  [journal answers call]
  (with-redefs [db/require-operator! (fn [connection]
                                       (swap! journal conj [:operator connection])
                                       (when-not (:operator-authorized answers true)
                                         (throw (ex-info "sem autoridade" {:code :operator-required})))
                                       true)
                db/parameter-exposure (fn [connection]
                                        (swap! journal conj [:log-guard connection])
                                        (:exposure answers))
                jdbc/execute-one! (fn [connection [sql & params] & _]
                                    (let [op (operation sql)]
                                      (swap! journal conj [op (vec params) connection])
                                      (let [answer (get answers op)]
                                        (if (fn? answer) (answer) answer))))
                auth/authenticate! (fn [_ realm-id email ^chars password]
                                     (let [valid? (= synthetic-password (String. password))]
                                       (swap! journal conj [:authenticate [realm-id email]])
                                       (Arrays/fill password \space)
                                       (when valid? account)))]
    (call)))

(defn- labels [journal]
  (mapv (fn [[kind detail]] (if (#{:open :close} kind) [kind detail] kind)) @journal))

(defn- params [journal op]
  (some (fn [[kind detail]] (when (= op kind) detail)) @journal))

(defn- sha256 [^String value]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes value "US-ASCII")))

(defn- same-bytes? [^bytes a ^bytes b]
  (boolean (and a b (MessageDigest/isEqual a b))))

(defn- canonical-token? [value]
  (and (string? value)
       (= 32 (alength (.decode (Base64/getUrlDecoder) ^String value)))
       (= 43 (count value))))

(defn- wiped? [password]
  (every? #{\space \u0000} password))

(defn- refused?
  "Recusa sem mais nada. Como booleano, um resultado com material não é impresso na falha."
  [result]
  (= {:status :refused} result))

(defn- factor
  "Segredo sintético cifrado como o banco o devolveria no desafio."
  []
  (let [secret (totp/new-secret)
        credential (UUID/randomUUID)
        {:keys [version nonce ciphertext]} (totp/encrypt-secret (shared-key) realm user credential secret)]
    {:secret secret
     :row {:challenge_credential credential :challenge_version (short version)
           :challenge_nonce nonce :challenge_ciphertext ciphertext}}))

(defn- pending []
  {:realm-id realm :user-id user :attempt (UUID/randomUUID)
   :proof (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) (totp/new-secret))})

(defn- wrong-code
  "Oito dígitos que não conferem no passo atual nem no anterior."
  [secret]
  (first (remove #{(totp/totp-code secret step) (totp/totp-code secret (dec step))}
                 ["00000000" "00000001" "00000002"])))

(deftest the-operator-authorization-sends-only-the-digest
  (let [journal (atom [])
        result (run journal {:authorize {:authorize_status "ok" :authorize_expires_at (Timestamp/from expires)}}
                    #(enrollment/authorize! (source journal :operator) realm user :replacement (UUID/randomUUID)))
        [sent-realm sent-user purpose digest] (params journal :authorize)]
    (is (= [[:open :operator] :operator :log-guard :authorize [:close :operator]] (labels journal)))
    (testing "autoridade, log e comando na mesma conexão"
      (let [used (into {} (map (fn [[kind detail connection]] [kind (or connection detail)])) @journal)]
        (is (true? (identical? (:operator used) (:log-guard used))))
        (is (true? (identical? (:operator used) (:authorize used))))))
    (is (= [realm user "replacement"] [sent-realm sent-user purpose]))
    (is (true? (canonical-token? (:authorization result))))
    (is (true? (same-bytes? digest (sha256 (:authorization result)))))
    (is (= {:status :ok :expires-at expires} (dissoc result :authorization))))
  (doseq [[status reason] [["operator_required" :operator-required]
                           ["account_unavailable" :account-unavailable]
                           ["purpose_mismatch" :purpose-mismatch]]]
    (let [journal (atom [])]
      (is (= {:status :refused :reason reason}
             (run journal {:authorize {:authorize_status status}}
                  #(enrollment/authorize! (source journal :operator) realm user :enrollment (UUID/randomUUID))))))))

(deftest unsafe-logging-or-missing-authority-never-sends-the-command
  (let [authorize (fn [journal answers]
                    (run journal answers
                         #(enrollment/authorize! (source journal :operator) realm user :enrollment (UUID/randomUUID))))]
    (testing "log inseguro impede o comando, sem dizer o ajuste nem levar dados"
      (let [journal (atom [])
            failure (try (authorize journal {:exposure :parameter-logging}) nil
                         (catch clojure.lang.ExceptionInfo exception exception))]
        (is (= {:code :unsafe-operator-logging} (ex-data failure)))
        (is (nil? (ex-cause failure)))
        (is (= [[:open :operator] :operator :log-guard [:close :operator]] (labels journal)))))
    (testing "sem autoridade é a mesma recusa da função, e o log nem é consultado"
      (let [journal (atom [])]
        (is (= {:status :refused :reason :operator-required} (authorize journal {:operator-authorized false})))
        (is (= [[:open :operator] :operator [:close :operator]] (labels journal)))))))

(deftest begin-proves-the-password-first-and-returns-the-secret-only-on-success
  (let [journal (atom [])
        key (shared-key)
        password (.toCharArray ^String synthetic-password)
        created (atom nil)
        attempt (UUID/randomUUID)
        new-secret totp/new-secret
        result (with-redefs [totp/new-secret #(reset! created (new-secret))]
                 (run journal {:begin {:enrollment_attempt attempt :enrollment_expires_at (Timestamp/from expires)}}
                      #(enrollment/begin! {:datasource (source journal :verifier) :encryption-key key}
                                          (source journal :runtime) realm "a@example.test" password nil)))
        [sent-realm sent-user auth-epoch session-epoch credential version nonce ciphertext proof authorization]
        (params journal :begin)
        stored (totp/decrypt-secret key realm user credential {:version (long version) :nonce nonce
                                                               :ciphertext ciphertext})]
    (is (= [[:open :runtime] [:close :runtime] :authenticate [:open :verifier] :begin [:close :verifier]]
           (labels journal)))
    (is (= [realm user 3 7 1] [sent-realm sent-user auth-epoch session-epoch (int version)]))
    (is (true? (nil? authorization)) "ausência só chega ao banco quando nada foi fornecido")
    (is (true? (same-bytes? proof (sha256 (:proof result)))))
    (is (true? (= (:secret result) (totp/base32 stored))))
    (is (= {:status :ok :realm-id realm :user-id user :attempt attempt :expires-at expires}
           (dissoc result :proof :secret)))
    (testing "buffers próprios apagados e chave compartilhada preservada"
      (is (true? (every? zero? @created)))
      (is (true? (wiped? password)))
      (is (true? (same-bytes? key (shared-key))))))
  (testing "autorização fornecida chega como digest"
    (let [journal (atom [])
          grant (:proof (pending))]
      (run journal {:begin {}} #(enrollment/begin! {:datasource (source journal :verifier) :encryption-key (shared-key)}
                                                   (source journal :runtime) realm "a@example.test"
                                                   (.toCharArray ^String synthetic-password) grant))
      (is (true? (same-bytes? (last (params journal :begin)) (sha256 grant)))))))

(deftest begin-refusals-expose-nothing
  (let [begin (fn [journal answers password authorization]
                (run journal answers
                     #(enrollment/begin! {:datasource (source journal :verifier) :encryption-key (shared-key)}
                                         (source journal :runtime) realm "a@example.test" password authorization)))]
    (testing "valor malformado nunca vira ausente e nada é consultado"
      (doseq [value ["" "curto" (str (apply str (repeat 42 "A")) "B") (apply str (repeat 44 "A")) false 42]]
        (let [journal (atom [])
              password (.toCharArray ^String synthetic-password)]
          (is (true? (refused? (begin journal {} password value))))
          (is (= [] @journal))
          (is (true? (wiped? password))))))
    (testing "senha recusada não alcança o verificador"
      (let [journal (atom [])]
        (is (true? (refused? (begin journal {} (.toCharArray "Synthetic-wrong-password") nil))))
        (is (= [[:open :runtime] [:close :runtime] :authenticate] (labels journal)))))
    (testing "banco recusa a pendência: sem segredo nem prova"
      (let [journal (atom [])]
        (is (true? (refused? (begin journal {:begin {:enrollment_attempt nil}}
                                    (.toCharArray ^String synthetic-password) nil))))))))

(deftest confirmation-commits-the-challenge-before-decrypting-and-releases-codes-after-commit
  (let [{:keys [secret row]} (factor)
        journal (atom [])
        opened (atom nil)
        request (pending)
        correlation (UUID/randomUUID)
        key (shared-key)
        decrypt totp/decrypt-secret
        result (with-redefs [totp/decrypt-secret (fn [& args]
                                                   (swap! journal conj [:decrypt nil])
                                                   (reset! opened (apply decrypt args)))]
                 (run journal {:challenge row :confirm {:confirmed true}}
                      #(enrollment/confirm! {:datasource (source journal :verifier) :encryption-key key}
                                            clock request (totp/totp-code secret step) correlation)))
        [sent-realm sent-user attempt proof sent-step & more] (params journal :confirm)]
    (is (= [[:open :verifier] :challenge [:close :verifier] :decrypt [:open :verifier] :confirm [:close :verifier]]
           (labels journal)))
    (is (= [realm user (:attempt request) step correlation] [sent-realm sent-user attempt sent-step (last more)]))
    (is (true? (same-bytes? proof (sha256 (:proof request)))))
    (is (= :ok (:status result)))
    (is (= 8 (count (:recovery-codes result)) (count (set (:recovery-codes result)))))
    (is (true? (every? true? (map same-bytes? (butlast more)
                                  (map totp/recovery-code-digest (:recovery-codes result))))))
    (is (= 8 (count (butlast more))))
    (is (true? (every? zero? @opened)))
    (is (true? (same-bytes? key (shared-key)))))
  (testing "o passo anterior ainda vale no relógio injetado"
    (let [{:keys [secret row]} (factor)
          journal (atom [])]
      (is (= :ok (:status (run journal {:challenge row :confirm {:confirmed true}}
                               #(enrollment/confirm! {:datasource (source journal :verifier)
                                                      :encryption-key (shared-key)}
                                                     clock (pending) (totp/totp-code secret (dec step))
                                                     (UUID/randomUUID))))))
      (is (= (dec step) (nth (params journal :confirm) 4))))))

(deftest refused-confirmations-return-no-codes
  (let [{:keys [secret row]} (factor)
        attempt (fn [answers key request code]
                  (let [journal (atom [])
                        result (run journal answers
                                    #(enrollment/confirm! {:datasource (source journal :verifier) :encryption-key key}
                                                          clock request code (UUID/randomUUID)))]
                    [result (labels journal)]))
        challenged [[:open :verifier] :challenge [:close :verifier]]
        right (totp/totp-code secret step)]
    (testing "entrada malformada não consulta o banco"
      (doseq [[request code] [[(assoc (pending) :proof "curto") right]
                              [(assoc (pending) :attempt "x") right]
                              [(pending) "1234567"]
                              [(pending) nil]
                              [nil right]]]
        (let [[result seen] (attempt {} (shared-key) request code)]
          (is (true? (refused? result)))
          (is (= [] seen)))))
    (doseq [[label answers code] [["desafio recusado" {:challenge {}} right]
                                  ["código errado mantém a cobrança e não confirma" {:challenge row}
                                   (wrong-code secret)]]]
      (let [[result seen] (attempt answers (shared-key) (pending) code)]
        (is (true? (refused? result)) label)
        (is (= challenged seen) label)))
    (is (true? (refused? (first (attempt {:challenge row :confirm {:confirmed false}} (shared-key) (pending) right))))
        "confirmação recusada descarta os códigos")
    (let [[result seen] (attempt {:challenge row} (byte-array (repeat 32 (byte 8))) (pending) right)]
      (is (true? (= {:status :unavailable :kind :factor-unreadable} result)))
      (is (= challenged seen)))))

(deftest recovery-grants-only-a-replacement-authorization
  (let [code (first (:codes (totp/new-recovery-codes)))
        recover (fn [journal answers password supplied]
                  (run journal answers
                       #(enrollment/recover! {:datasource (source journal :verifier)} (source journal :runtime)
                                             realm "a@example.test" password supplied (UUID/randomUUID))))
        redeemed [[:open :runtime] [:close :runtime] :authenticate [:open :verifier] :redeem [:close :verifier]]]
    (let [journal (atom [])
          password (.toCharArray ^String synthetic-password)
          result (recover journal {:redeem {:recovery_expires_at (Timestamp/from expires)}} password code)
          [sent-realm sent-user auth-epoch session-epoch code-digest grant-digest] (params journal :redeem)]
      (is (= redeemed (labels journal)))
      (is (= [realm user 3 7] [sent-realm sent-user auth-epoch session-epoch]))
      (is (true? (same-bytes? code-digest (totp/recovery-code-digest code))))
      (is (true? (canonical-token? (:authorization result))))
      (is (true? (same-bytes? grant-digest (sha256 (:authorization result)))))
      (is (= {:status :ok :realm-id realm :user-id user :expires-at expires} (dissoc result :authorization)))
      (is (true? (wiped? password))))
    (testing "recusa normal é confirmada na conexão, para a cota valer, e não entrega autorização"
      (let [journal (atom [])]
        (is (true? (refused? (recover journal {:redeem {:recovery_expires_at nil}}
                                      (.toCharArray ^String synthetic-password) code))))
        (is (= redeemed (labels journal)))))
    (testing "código fora da forma e senha errada param antes do resgate"
      (let [journal (atom [])
            password (.toCharArray ^String synthetic-password)]
        (is (true? (refused? (recover journal {} password (str code "=")))))
        (is (= [] @journal))
        (is (true? (wiped? password))))
      (let [journal (atom [])]
        (is (true? (refused? (recover journal {} (.toCharArray "Synthetic-wrong-password") code))))
        (is (= [[:open :runtime] [:close :runtime] :authenticate] (labels journal)))))))

(deftest unavailability-is-not-refusal-and-external-transactions-are-refused
  (let [grant #(enrollment/authorize! % realm user :enrollment (UUID/randomUUID))]
    (let [journal (atom [])]
      (is (= {:status :unavailable :kind :database-unavailable}
             (run journal {:authorize #(throw (SQLException. "synthetic outage" "08006"))}
                  #(grant (source journal :operator))))))
    (let [journal (atom [])
          password (.toCharArray ^String synthetic-password)]
      (is (= {:status :unavailable :kind :authentication-overloaded}
             (with-redefs [auth/authenticate! (fn [& _]
                                                (throw (ex-info "ocupado" {:code :authentication-overloaded})))]
               (enrollment/begin! {:datasource (source journal :verifier) :encryption-key (shared-key)}
                                  (source journal :runtime) realm "a@example.test" password nil))))
      (is (true? (wiped? password))))
    (testing "sem autocommit ou com uma conexão no lugar da fonte, nada é executado"
      (doseq [target [:no-autocommit :connection]]
        (let [journal (atom [])
              datasource (if (= :connection target)
                           (reify Connection (getAutoCommit [_] true) (close [_]))
                           (source journal :operator false))
              failure (try (run journal {} #(grant datasource)) nil
                           (catch clojure.lang.ExceptionInfo exception exception))]
          (is (= {:code :configuration} (ex-data failure)))
          (is (nil? (ex-cause failure)))
          (is (nil? (params journal :authorize))))))
    (testing "o runtime sem autocommit é recusado antes de conferir a senha"
      (let [journal (atom [])
            password (.toCharArray ^String synthetic-password)]
        (is (= {:code :configuration}
               (try (run journal {} #(enrollment/begin! {:datasource (source journal :verifier)
                                                         :encryption-key (shared-key)}
                                                        (source journal :runtime false) realm "a@example.test"
                                                        password nil))
                    (catch clojure.lang.ExceptionInfo exception (ex-data exception)))))
        (is (= [[:open :runtime] [:close :runtime]] (labels journal)))
        (is (true? (wiped? password)))))
    (testing "chave ausente é composição inválida, sem consultar o banco"
      (let [journal (atom [])]
        (is (= {:code :configuration}
               (try (run journal {} #(enrollment/begin! {:datasource (source journal :verifier)}
                                                        (source journal :runtime) realm "a@example.test"
                                                        (.toCharArray ^String synthetic-password) nil))
                    (catch clojure.lang.ExceptionInfo exception (ex-data exception)))))
        (is (= [] @journal))))))
