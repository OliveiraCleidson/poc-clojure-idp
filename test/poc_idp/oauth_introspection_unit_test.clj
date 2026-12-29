(ns poc-idp.oauth-introspection-unit-test
  "Ordem, precedência e falhas de introspect!, sem banco. O with-transaction é o de verdade, sobre uma Connection de
  mentira; execute!, execute-one!, a conferência do log e, na maior parte, o verificador são trocados. As asserções
  mostram só a forma conferida. As funções da V024 são testadas à parte, com PostgreSQL."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.oauth.introspection :as introspection]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.signing :as signing])
  (:import [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.sql Array Connection SQLException Timestamp]
           [java.time Instant]
           [javax.sql DataSource]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private realm (random-uuid))
(def ^:private resource (random-uuid))
(def ^:private subject (random-uuid))
(def ^:private client (random-uuid))
(def ^:private issuance (random-uuid))
(def ^:private origin "https://idp.example.test")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private issued-at (Instant/parse "2026-01-02T03:04:05.987Z"))
;; Sintéticos: 32 bytes repetidos e um texto que não é token.
(def ^:private secret-hash (byte-array (repeat 32 (byte 7))))
(def ^:private presented "token-sintetico")

(defn- scope-array [& items]
  (reify Array (getArray [_] (into-array String items))))

(defn- at [seconds]
  (Timestamp/from (.plusSeconds issued-at seconds)))

(defn- candidate []
  {:decision_status "candidate"
   :decision_subject subject
   :decision_client client
   :decision_audience audience
   :decision_scopes (scope-array "zeta:ler" "alfa:ler")
   :decision_issued_at (Timestamp/from issued-at)
   :decided_at (at 10)})

(defn- bare [status]
  {:decision_status status
   :decision_subject nil
   :decision_client nil
   :decision_audience nil
   :decision_scopes nil
   :decision_issued_at nil
   :decided_at (at 10)})

(def ^:private verified {:status :verified :kind :code :issuance-id issuance :claims {}})
(def ^:private refused {:status :invalid})
(def ^:private keyless {:status :unavailable})

;; --- banco falso ------------------------------------------------------------

(defn- run
  "introspect! sobre um banco falso. :auth é a linha da autenticação, :rows as da decisão, :verification e :match? as
  respostas do verificador (:real? usa o de verdade), :state e :exposure recebem a fase (1 ou 2), :fail é o passo que
  lança :failure. Devolve o resultado, os passos, os parâmetros vinculados, os fatos comparados, as conexões ainda
  abertas e quantas estavam abertas durante a verificação."
  ([] (run {}))
  ([{:keys [auth rows verification match? real? state exposure fail failure autocommit signing-keys token request]
     :or {auth {:audience audience}
          rows [(candidate)]
          verification verified
          match? true
          state (fn [_ natural] natural)
          exposure (fn [_] nil)
          failure (SQLException. "SENTINELA")
          autocommit true
          token presented}}]
   (let [events (atom [])
         bound (atom [])
         compared (atom nil)
         open (atom 0)
         open-at-verify (atom nil)
         phase (atom 0)
         isolated (atom false)
         step! (fn [step]
                 (swap! events conj step)
                 (when (= fail step) (throw failure)))
         connect (fn []
                   (step! :connect)
                   (swap! open inc)
                   (swap! phase inc)
                   (reset! isolated false)
                   (let [auto (atom autocommit)]
                     (reify Connection
                       (getAutoCommit [_] @auto)
                       (setAutoCommit [_ value] (reset! auto value))
                       (getTransactionIsolation [_] Connection/TRANSACTION_READ_COMMITTED)
                       (setTransactionIsolation [_ _] (step! :session-change))
                       (isReadOnly [_] false)
                       (setReadOnly [_ _] (step! :session-change))
                       (commit [_] (step! :commit))
                       (rollback [_] (step! :rollback))
                       (close [_]
                         (swap! open dec)
                         (step! :close)))))
         ds (reify DataSource (getConnection [_] (connect)))
         verify (if real? introspection-token/verify-token (fn [& _] verification))
         compare-issuance (if real? introspection-token/matches-issuance? (fn [& _] match?))
         result (with-redefs [jdbc/execute-one!
                              (fn [_ [sql & params] & _]
                                (if (str/includes? sql "pg_is_in_recovery")
                                  (do (step! :state)
                                      (state @phase {:recovery false
                                                     :isolation (if @isolated "repeatable read" "read committed")
                                                     :read_only (if @isolated "on" "off")}))
                                  (do (step! :authenticate)
                                      (swap! bound conj (vec params))
                                      auth)))
                              jdbc/execute!
                              (fn [_ [sql & params] & _]
                                (if (str/starts-with? sql "SET TRANSACTION")
                                  (do (step! :set-transaction)
                                      (reset! isolated true)
                                      [])
                                  (do (step! :introspect)
                                      (swap! bound conj (vec params))
                                      rows)))
                              db/parameter-exposure
                              (fn [_]
                                (step! :exposure)
                                (exposure @phase))
                              introspection-token/verify-token
                              (fn [& arguments]
                                (step! :verify)
                                (reset! open-at-verify @open)
                                (apply verify arguments))
                              introspection-token/matches-issuance?
                              (fn [verification issuer facts]
                                (step! :match)
                                (reset! compared [issuer facts])
                                (compare-issuance verification issuer facts))]
                  (introspection/introspect! ds signing-keys origin realm
                                             (merge {:resource-id resource :secret-hash secret-hash :token token}
                                                    request)))]
     {:result result
      :events @events
      :bound @bound
      :compared @compared
      :open @open
      :open-at-verify @open-at-verify})))

(defn- status [options]
  (get-in (run options) [:result :status]))

(defn- happened? [outcome step]
  (boolean (some #{step} (:events outcome))))

(def ^:private first-phase [:connect :state :exposure :authenticate :commit :close])
(def ^:private second-phase [:connect :set-transaction :state :exposure :introspect :commit :close])

;; --- ordem e parâmetros -----------------------------------------------------

(deftest the-two-transactions-surround-the-local-verification
  (let [outcome (run)]
    (holds (= {:status :active} (:result outcome)))
    (holds (= (concat first-phase [:verify] second-phase [:match]) (:events outcome)))
    (holds (zero? (:open-at-verify outcome)))
    (holds (zero? (:open outcome)))
    (holds (= [[realm resource secret-hash] [realm resource secret-hash "code" issuance]] (:bound outcome))))
  (testing "o giro vai como refresh"
    (let [outcome (run {:verification (assoc verified :kind :refresh)})]
      (holds (= [realm resource secret-hash "refresh" issuance] (second (:bound outcome))))))
  (testing "token recusado ou sem chaves ainda reautentica, com NULL nos dois"
    (doseq [verification [refused keyless]]
      (let [outcome (run {:verification verification :rows [(bare "inactive")]})]
        (holds (= (concat first-phase [:verify] second-phase) (:events outcome)))
        (holds (= [realm resource secret-hash nil nil] (second (:bound outcome))))))))

(deftest the-facts-of-a-candidate-are-compared-with-the-database-time
  (let [[issuer facts] (:compared (run))]
    (holds (= (str origin "/realms/" realm) issuer))
    (holds (= {:kind :code
               :issuance-id issuance
               :sub subject
               :client-id client
               :audience audience
               :scopes #{"alfa:ler" "zeta:ler"}
               :issued-at issued-at
               :decided-at (.plusSeconds issued-at 10)}
              facts))))

;; --- precedência ------------------------------------------------------------

(deftest a-malformed-credential-is-refused-before-anything-else
  (doseq [change [{:resource-id nil}
                  {:resource-id (str resource)}
                  {:secret-hash nil}
                  {:secret-hash (apply str (repeat 32 "a"))}
                  {:secret-hash (byte-array 31)}
                  {:secret-hash (byte-array 33)}]]
    (let [outcome (run {:request change})]
      (holds (= {:status :invalid-client} (:result outcome)))
      (holds (= [] (:events outcome)))))
  (testing "realm que não é UUID"
    (holds (= {:status :invalid-client}
              (introspection/introspect! nil nil origin (str realm)
                                         {:resource-id resource :secret-hash secret-hash :token nil})))))

(deftest an-unrecognized-credential-never-reaches-the-token
  (let [outcome (run {:auth {:audience nil}})]
    (holds (= {:status :invalid-client} (:result outcome)))
    (holds (= first-phase (:events outcome)))))

(deftest a-credential-refused-by-the-second-read-wins-over-the-token
  (doseq [verification [verified refused keyless]]
    (holds (= :invalid-client (status {:verification verification :rows [(bare "invalid_client")]})))))

(deftest the-answer-follows-the-local-verification-and-the-snapshot
  (doseq [[verification rows match? expected]
          [[verified [(candidate)] true :active]
           [verified [(candidate)] false :inactive]
           [verified [(bare "inactive")] true :inactive]
           [refused [(bare "inactive")] true :inactive]
           [keyless [(bare "inactive")] true :unavailable]
           [refused [(candidate)] true :unavailable]
           [keyless [(candidate)] true :unavailable]]]
    (holds (= expected (status {:verification verification :rows rows :match? match?})))))

;; --- respostas incoerentes e falhas -----------------------------------------

(deftest an-incoherent-authentication-answer-is-unavailable
  (doseq [auth [nil {} {:audience ""} {:audience "  "} {:audience 1} {:other audience}]]
    (let [outcome (run {:auth auth})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (not (happened? outcome :verify))))))

(deftest an-incoherent-decision-is-unavailable
  (doseq [rows [nil
                []
                [(candidate) (candidate)]
                [(bare "inactive") (bare "inactive")]
                [(bare nil)]
                [(bare "active")]
                [(bare "candidate")]
                [(assoc (bare "inactive") :decided_at nil)]
                [(assoc (bare "inactive") :decided_at "agora")]
                [(assoc (bare "invalid_client") :decided_at nil)]
                [(assoc (bare "inactive") :decision_subject subject)]
                [(assoc (bare "invalid_client") :decision_audience audience)]]]
    (holds (= :unavailable (status {:rows rows}))))
  (doseq [[column value] [[:decision_subject nil]
                          [:decision_subject (str subject)]
                          [:decision_client nil]
                          [:decision_audience nil]
                          [:decision_audience ""]
                          [:decision_scopes nil]
                          [:decision_scopes (scope-array)]
                          [:decision_scopes (scope-array "alfa:ler" nil)]
                          [:decision_scopes "alfa:ler"]
                          [:decision_issued_at nil]
                          [:decision_issued_at issued-at]]]
    (let [outcome (run {:rows [(assoc (candidate) column value)]})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (not (happened? outcome :match))))))

(deftest any-technical-failure-is-unavailable-without-a-retry
  (doseq [failure [(SQLException. "SENTINELA") (IllegalStateException. "SENTINELA") (AssertionError. "SENTINELA")]
          step [:connect :state :exposure :authenticate :set-transaction :introspect :commit :close :verify :match]]
    (let [outcome (run {:fail step :failure failure})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (zero? (:open outcome)))
      (holds (= 1 (count (filter #{step} (:events outcome))))))))

(deftest an-unsafe-handle-never-binds-the-digest
  (doseq [[phase expected-binds] [[1 0] [2 1]]
          options [{:exposure #(when (= phase %) :parameter-logging)}
                   {:state (fn [current natural] (cond-> natural (= phase current) (assoc :recovery true)))}
                   {:state (fn [current natural] (when-not (= phase current) natural))}]]
    (let [outcome (run options)]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= expected-binds (count (:bound outcome))))
      (holds (happened? outcome :rollback))
      (holds (zero? (:open outcome)))))
  (testing "a segunda leitura confere isolamento e modo"
    (doseq [change [{:isolation "read committed"} {:read_only "off"}]]
      (let [outcome (run {:state (fn [phase natural] (cond-> natural (= 2 phase) (merge change)))})]
        (holds (= {:status :unavailable} (:result outcome)))
        (holds (not (happened? outcome :introspect)))))))

(deftest only-a-datasource-with-a-fresh-connection-is-accepted
  (let [request {:resource-id resource :secret-hash secret-hash :token presented}
        attempts (atom 0)
        ds (reify DataSource (getConnection [_] (swap! attempts inc) (throw (SQLException. "não deve abrir"))))]
    (doseq [connectable [nil
                         (reify Connection (getAutoCommit [_] true))
                         (jdbc/with-options ds {})
                         {:dbtype "postgresql"}]]
      (holds (= {:status :unavailable}
                (introspection/introspect! connectable nil origin realm request))))
    (holds (zero? @attempts))
    (holds (= {:status :unavailable} (introspection/introspect! ds nil origin realm request)))
    (holds (= 1 @attempts)))
  (testing "conexão já em transação não é confirmada nem usada"
    (let [outcome (run {:autocommit false})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= [:connect :close] (:events outcome))))))

;; --- com o verificador de verdade -------------------------------------------

(def ^:private signing-keys
  (delay
    (let [directory (.toFile (Files/createTempDirectory "introspection" (make-array FileAttribute 0)))
          file (File. directory (str realm ".jwks.json"))
          key (.generate (RSAKeyGenerator. 2048))]
      (try
        (spit file (json/write-str {"keys" [(into {} (.toJSONObject ^RSAKey key))]}))
        (signing/load-keys (str directory))
        (finally
          (.delete file)
          (.delete directory))))))

(defn- emitted [changes]
  (get ((signing/signer @signing-keys origin realm)
        (merge {:status :ok
                :realm-id realm
                :sub subject
                :client-id client
                :audience audience
                :scopes #{"zeta:ler" "alfa:ler"}
                :openid? false
                :nonce nil
                :jti issuance
                :issued-at issued-at}
               changes))
       "access_token"))

(deftest an-emitted-token-is-active-only-while-the-facts-and-the-time-agree
  (let [real (fn [options]
               (run (merge {:real? true :signing-keys @signing-keys :token (emitted {})} options)))]
    (holds (= {:status :active} (:result (real {}))))
    (testing "giro"
      (let [outcome (real {:token (emitted {:issuance-kind :refresh})})]
        (holds (= {:status :active} (:result outcome)))
        (holds (= "refresh" (nth (second (:bound outcome)) 3)))))
    (testing "fora do prazo ou fatos de outra emissão"
      (doseq [row [(assoc (candidate) :decided_at (at 300))
                   (assoc (candidate) :decided_at (at -1))
                   (assoc (candidate) :decision_subject client)
                   (assoc (candidate) :decision_scopes (scope-array "alfa:ler"))
                   (assoc (candidate) :decision_audience (str audience "/outra"))]]
        (holds (= {:status :inactive} (:result (real {:rows [row]}))))))
    (testing "texto que não é token"
      (let [outcome (real {:token presented :rows [(bare "inactive")]})]
        (holds (= {:status :inactive} (:result outcome)))
        (holds (= [nil nil] (subvec (second (:bound outcome)) 3)))))
    (testing "sem chaves, com a credencial aceita ou recusada"
      (holds (= {:status :unavailable} (:result (real {:signing-keys nil :rows [(bare "inactive")]}))))
      (holds (= {:status :invalid-client} (:result (real {:signing-keys nil :rows [(bare "invalid_client")]})))))))
