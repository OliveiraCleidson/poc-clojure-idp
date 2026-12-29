(ns poc-idp.oauth-userinfo-unit-test
  "Contrato local de UserInfo e ordem da consulta V025, com token, JDBC e respostas sintéticos. Sem HTTP, rede ou PostgreSQL."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.oauth.userinfo :as userinfo])
  (:import [java.sql Connection SQLException Timestamp]
           [java.time Instant]
           [java.util UUID]
           [javax.sql DataSource]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private realm (UUID/fromString "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"))
(def ^:private other-realm (UUID/fromString "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"))
(def ^:private client-id (UUID/fromString "2c3d4e5f-6071-4c8d-ae9f-102a3b4c5d6e"))
(def ^:private subject (UUID/fromString "3d4e5f60-7182-4d9e-bfa0-213b4c5d6e7f"))
(def ^:private issuance-id (UUID/fromString "4e5f6071-8293-4eaf-80b1-324c5d6e7f80"))
(def ^:private origin "https://idp.example.test")
(def ^:private issuer (str origin "/realms/" realm))
(def ^:private audience (request/userinfo-audience realm))
(def ^:private redirect-uri "https://app.example.test/cb")
(def ^:private issued-at (Instant/parse "2026-01-02T03:04:05.987Z"))
(def ^:private verified-claims
  (signing/access-claims issuer {:sub subject :client-id client-id :audience audience
                                 :scopes #{"userinfo:read"} :jti issuance-id :issued-at issued-at}))
(def ^:private verified-code {:status :verified :kind :code :issuance-id issuance-id :claims verified-claims})
(def ^:private verified-refresh
  {:status :verified :kind :refresh :issuance-id issuance-id
   :claims (assoc verified-claims "jti" (str "r." issuance-id))})

(defn- candidate-row
  ([] (candidate-row issued-at (.plusSeconds issued-at 10)))
  ([issued decided]
   [{:issued_at (Timestamp/from issued) :decided_at (Timestamp/from decided)}]))

(defn- connection-test
  "Falso pequeno: registra ordem e quantidade de binds, nunca valores. As funções JDBC continuam determinando a ordem da decisão."
  [{:keys [verification rows exposure failure-step autocommit ds]
    :or {verification verified-code rows (candidate-row) exposure nil autocommit true}}]
  (let [events (atom [])
        binds (atom [])
        queries (atom [])
        verify-input (atom nil)
        open (atom 0)
        isolated (atom false)
        step! (fn [step]
                (swap! events conj step)
                (when (= failure-step step) (throw (SQLException. "SENTINELA"))))
        connection (fn []
                     (step! :connect)
                     (swap! open inc)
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
                         (close [_] (swap! open dec) (step! :close)))))
        datasource (or ds (reify DataSource (getConnection [_] (connection))))
        result (with-redefs [jdbc/execute-one!
                             (fn [_ [_sql & params] & _]
                               (step! :state)
                               (swap! binds conj (count params))
                               {:recovery false
                                :isolation (if @isolated "repeatable read" "read committed")
                                :read_only (if @isolated "on" "off")})
                             jdbc/execute!
                             (fn [_ [sql & params] & _]
                               (if (= "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY" sql)
                                 (do (step! :set-transaction) (reset! isolated true) [])
                                 (do (step! :query)
                                     (swap! binds conj (count params))
                                     (swap! queries conj {:sql sql
                                                          :parameter-types (mapv #(some-> % class .getName) params)
                                                          :parameters-match? (= [realm issuance-id subject client-id]
                                                                                (vec params))})
                                     rows)))
                             db/parameter-exposure
                             (fn [_] (step! :exposure) exposure)
                             introspection-token/verify-token
                             (fn [_keys verify-origin verify-realm verify-audience verify-token]
                               (step! :verify)
                               (reset! verify-input [verify-origin verify-realm verify-audience
                                                     (string? verify-token)])
                               verification)]
                 (userinfo/userinfo! datasource ::keys origin realm "synthetic-token"))]
    {:result result :events @events :bind-counts @binds :query-calls @queries
     :open @open :verify-input @verify-input}))

(defn- valid-request
  ([] (valid-request {}))
  ([changes]
   (merge {:client-id client-id :redirect-uri redirect-uri :state "opaque-state"
           :resource audience :scopes #{"userinfo:read"} :openid? true :nonce "synthetic-nonce"}
          changes)))

(def ^:private client-row {:id client-id :realm_id realm :redirect_uri redirect-uri})
(defn- userinfo-row
  ([] {:id (UUID/randomUUID) :realm_id realm :resource_key "idp-userinfo"
       :environment "internal" :audience_uri audience})
  ([changes] (merge (userinfo-row) changes)))

(defn- request-result [req resource]
  (request/verify-resource req origin realm client-row resource))

(deftest the-reserved-request-needs-openid-the-exact-api-scope-and-a-nonce
  (holds (= audience (str "https://userinfo.invalid/realms/" realm)))
  (holds (= {:outcome :request :request (valid-request)}
            (request-result (valid-request) (userinfo-row))))
  (doseq [req [(valid-request {:openid? false})
               (valid-request {:scopes #{"userinfo:read" "extra:read"}})
               (valid-request {:scopes #{"openid"}})
               (valid-request {:nonce nil})
               (valid-request {:nonce "   "})]]
    (let [answer (request-result req (userinfo-row))]
      (holds (= :redirect (:outcome answer)))
      (holds (str/includes? (:location answer) "error=invalid_scope"))))
  (testing "audiência e par reserved precisam ser exatos; outro UUID não vira instância deste realm"
    (doseq [[req row] [[(valid-request {:resource (request/userinfo-audience other-realm)}) (userinfo-row)]
                       [(valid-request) (userinfo-row {:audience_uri (request/userinfo-audience other-realm)})]
                       [(valid-request) (userinfo-row {:resource_key "other-api"})]]]
      (holds (= :redirect (:outcome (request-result req row))))
      (holds (str/includes? (:location (request-result req row)) "error=invalid_target"))))
  (testing "erro anterior à conferência do recurso continua local"
    (holds (= {:outcome :local} (request-result (valid-request {:state nil}) (userinfo-row))))
    (holds (= {:outcome :local}
              (request/verify-resource (valid-request) origin realm
                                       (assoc client-row :redirect_uri "https://other.example.test/cb")
                                       (userinfo-row)))))
  (testing "vizinho comum mantém sua audiência, inclusive sufixo /userinfo e variação só de caixa"
    (doseq [neighbor-audience [(str "https://api.example.test/userinfo")
                               (str "https://userinfo.invalid/Realms/" realm)
                               (str "https://userinfo.invalid/realms/" (str/upper-case (str realm)))]]
      (let [req (valid-request {:openid? false :nonce nil :resource neighbor-audience
                                :scopes #{"profile:read"}})
            row (userinfo-row {:resource_key "ordinary-api" :environment "internal"
                               :audience_uri neighbor-audience})]
        (holds (= {:outcome :request :request req} (request-result req row)))))))

(deftest verification-errors-are-local-and-refresh-cannot-reach-v025
  (testing "verificação inválida ou sem conjunto de chaves não abre conexão"
    (doseq [[verification expected] [[{:status :invalid} {:status :invalid-token}]
                                     [{:status :unavailable} {:status :unavailable}]]]
      (let [outcome (connection-test {:verification verification})]
        (holds (= expected (:result outcome)))
        (holds (not (some #{:connect} (:events outcome))))
        (holds (zero? (:open outcome))))))
  (testing "giro com o mesmo UUID interno é recusado antes de banco"
    (let [outcome (connection-test {:verification verified-refresh})]
      (holds (= {:status :invalid-token} (:result outcome)))
      (holds (not (some #{:connect} (:events outcome))))))
  (testing "candidato revogado é distinguido pela ausência no retrato"
    (let [outcome (connection-test {:rows []})]
      (holds (= {:status :invalid-token} (:result outcome)))
      (holds (= 1 (count (filter #{:query} (:events outcome)))))
      (holds (zero? (:open outcome))))))

(deftest a-valid-candidate-uses-one-guarded-read-only-snapshot-and-returns-only-sub
  (let [outcome (connection-test {})
        result (:result outcome)]
    (holds (= #{:status :sub} (set (keys result))))
    (holds (= :ok (:status result)))
    (holds (= (str subject) (:sub result)))
    (holds (= [:verify :connect :set-transaction :state :exposure :query :commit :close]
              (:events outcome)))
    (holds (= [origin realm audience true] (:verify-input outcome)))
    (holds (= [0 4] (:bind-counts outcome)))
    (holds (= [{:sql "SELECT issued_at, decided_at FROM idp_api.read_oauth_userinfo(?::uuid, ?::uuid, ?::uuid, ?::uuid)"
                :parameter-types ["java.util.UUID" "java.util.UUID" "java.util.UUID" "java.util.UUID"]
                :parameters-match? true}]
              (:query-calls outcome)))
    (holds (zero? (:open outcome)))))

(deftest snapshot-rows-and-time-boundaries-have-distinct-fail-closed-results
  (testing "ausência ou fato divergente do token recusa como inválido"
    (holds (= {:status :invalid-token} (:result (connection-test {:rows []}))))
    (doseq [rows [(candidate-row (.minusSeconds issued-at 1) (.plusSeconds issued-at 10))
                  (candidate-row issued-at (.plusSeconds issued-at 300))]]
      (holds (= {:status :invalid-token} (:result (connection-test {:rows rows})))))
    (holds (= :ok (get-in (connection-test {:rows (candidate-row issued-at issued-at)}) [:result :status])))
    (holds (= :ok (get-in (connection-test {:rows (candidate-row issued-at (.plusSeconds issued-at 299))})
                          [:result :status]))))
  (testing "linha duplicada, incompleta ou com tipo inválido é indisponibilidade"
    (doseq [rows [[(first (candidate-row)) (first (candidate-row))]
                  [(dissoc (first (candidate-row)) :decided_at)]
                  [(assoc (first (candidate-row)) :decided_at "not-a-timestamp")]]]
      (holds (= {:status :unavailable} (:result (connection-test {:rows rows})))))))

(deftest a-database-guard-failure-wrapper-or-open-transaction-never-binds
  (testing "a guarda efetiva precede os quatro parâmetros e a conexão sempre fecha"
    (let [outcome (connection-test {:exposure true})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= [:verify :connect :set-transaction :state :exposure :rollback :close]
                (:events outcome)))
      (holds (= [0] (:bind-counts outcome)))
      (holds (zero? (:open outcome)))))
  (testing "falha técnica também fecha sem repetir"
    (let [outcome (connection-test {:failure-step :query})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= 1 (count (filter #{:query} (:events outcome)))))
      (holds (zero? (:open outcome)))))
  (testing "wrapper JDBC não é DataSource e não abre outra conexão"
    (let [outcome (connection-test {:ds (reify Connection
                                          (getAutoCommit [_] true)
                                          (close [_] nil))})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= [:verify] (:events outcome)))))
  (testing "transação recebida já aberta é recusada e encerrada sem bind"
    (let [outcome (connection-test {:autocommit false})]
      (holds (= {:status :unavailable} (:result outcome)))
      (holds (= [:verify :connect :close] (:events outcome)))
      (holds (empty? (:bind-counts outcome)))
      (holds (zero? (:open outcome))))))
