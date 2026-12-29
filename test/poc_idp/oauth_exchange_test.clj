(ns poc-idp.oauth-exchange-test
  "OAuth-06 e OAuth-07 parciais: caso de uso da troca do código sobre a V018, com assinador sintético. Usa o mesmo
  contêiner da integração, as fixtures do resgate e só dados sintéticos; as regras do resgate são testadas lá."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.exchange :as exchange])
  (:import [java.sql Connection]
           [javax.sql DataSource]))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private approve-code! @#'redemption-test/issue!)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private revoked-at @#'redemption-test/revoked-at)
(def ^:private row-version @#'redemption-test/row-version)
(def ^:private backend-pid @#'redemption-test/backend-pid)

;; Como no teste do resgate: código, verifier, token e corpo não vão ao relatório de uma falha.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(def ^:private both-scopes #{"cursos:ler" "cursos:escrever"})

(defn- token-response [{:keys [scopes openid? jti]}]
  (cond-> {"access_token" (str "acesso-sintetico." jti)
           "token_type" "Bearer"
           "expires_in" 300
           "scope" (str/join " " (cond-> (sort scopes) openid? (conj "openid")))}
    openid? (assoc "id_token" (str "id-sintetico." jti))))

(defn- signer
  "Assinador sintético que guarda em calls o que recebeu."
  [calls]
  (fn [granted]
    (swap! calls conj granted)
    (token-response granted)))

(defn- rescoped
  "A resposta com os itens do scope trocados por change."
  [change]
  (fn [response]
    (update response "scope" #(str/join " " (change (str/split % #" "))))))

(defn- trade
  "A troca, ou o :code do que ela lançou."
  [connectable {:keys [realm-id]} grant issue!]
  (try (exchange/exchange! connectable realm-id grant issue!)
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(deftest answers-with-the-serialized-body-only-after-commit
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [user-id] :as fx} (fixture! admin-ds runtime-ds "Troca")]
      (doseq [[label overrides openid?] [["OIDC" {:openid? true :nonce "nonce-sintetico"} true]
                                         ["só OAuth" {} false]]]
        (testing label
          (let [{:keys [grant intent-id]} (approve-code! runtime-ds fx (assoc overrides :scopes both-scopes))
                before (count (redemptions fx))
                calls (atom [])
                visible (atom nil)
                result (trade runtime-ds fx grant (fn [granted]
                                                    (reset! visible (count (redemptions fx)))
                                                    ((signer calls) granted)))
                granted (first @calls)]
            (is (= :ok (:status result)))
            (is (= #{:status :body} (set (keys result))))
            (is (= 1 (count @calls)))
            (is (= before @visible) "o resgate ainda não confirmado durante a assinatura")
            (is (= (inc before) (count (redemptions fx))))
            (check "o assinador recebe o :ok do resgate"
                   (and (= :ok (:status granted)) (= user-id (:sub granted)) (= intent-id (:intent-id granted))
                        (= openid? (:openid? granted))))
            (check "o assinador recebe o realm do resgate" (= (:realm-id fx) (:realm-id granted)))
            (check "o assinador recebe os escopos sem openid" (= both-scopes (:scopes granted)))
            (check "o scope da resposta traz openid só quando pedido"
                   (= (cond-> both-scopes openid? (conj "openid"))
                      (set (str/split (get (json/read-str (:body result)) "scope") #" "))))
            (check "o corpo é o que o assinador devolveu"
                   (= (token-response granted) (json/read-str (:body result))))
            (check "id_token só com openid" (= openid? (contains? (json/read-str (:body result)) "id_token")))))))))

(deftest a-signer-failure-carries-no-secret-and-the-same-code-still-trades
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [fx (fixture! admin-ds runtime-ds "Segredo")]
      (doseq [[label fail]
              [["exceção com dados e causa"
                (fn [{:keys [code code-verifier]}]
                  (throw (ex-info (str "SENTINELA " code) {:verifier code-verifier} (RuntimeException. "SENTINELA"))))]
               ["AssertionError" (fn [{:keys [code]}] (assert false (str "SENTINELA " code)))]]]
        (testing label
          (let [{:keys [grant]} (approve-code! runtime-ds fx)
                before (count (redemptions fx))
                calls (atom [])
                thrown (try (exchange/exchange! runtime-ds (:realm-id fx) grant
                                                (fn [granted]
                                                  (swap! calls conj (:status granted))
                                                  (fail grant)))
                            nil
                            (catch clojure.lang.ExceptionInfo exception exception))
                printed (pr-str (some-> thrown Throwable->map))]
            (is (= [:ok] @calls) "chamado uma vez, depois do INSERT, sem nova tentativa")
            (check "só código e classe"
                   (and (= :issuance-failed (:code (ex-data thrown)))
                        (= #{:code :class} (set (keys (ex-data thrown))))))
            (check "sem causa" (nil? (ex-cause thrown)))
            (check "sem segredo"
                   (not-any? #(str/includes? printed %) ["SENTINELA" (:code grant) (:code-verifier grant)]))
            (is (= before (count (redemptions fx))) "o resgate foi desfeito")
            (is (= :ok (:status (trade runtime-ds fx grant token-response))) "o mesmo código troca depois")
            (is (= (inc before) (count (redemptions fx))))))))))

(deftest a-failed-or-incomplete-issuance-undoes-the-redemption
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [fx (fixture! admin-ds runtime-ds "Emissão")
          oidc (:grant (approve-code! runtime-ds fx {:openid? true :nonce "nonce-sintetico" :scopes both-scopes}))
          plain (:grant (approve-code! runtime-ds fx {:scopes both-scopes}))
          answering (fn [change] (fn [granted] (change (token-response granted))))]
      (testing "um Error fatal da JVM sobe como veio, e o resgate é desfeito"
        (let [fatal (InternalError. "erro sintético")
              thrown (try (exchange/exchange! runtime-ds (:realm-id fx) oidc (fn [_] (throw fatal)))
                          nil
                          (catch Error error error))]
          (check "o mesmo Error" (identical? fatal thrown))
          (is (empty? (redemptions fx)))))
      (testing "resposta incompleta ou com outro scope"
        (doseq [[label grant change]
                [["nenhuma" oidc (constantly nil)]
                 ["sem access_token" oidc #(dissoc % "access_token")]
                 ["access_token vazio" oidc #(assoc % "access_token" "")]
                 ["outro token_type" oidc #(assoc % "token_type" "MAC")]
                 ["expires_in zero" oidc #(assoc % "expires_in" 0)]
                 ["expires_in em texto" oidc #(assoc % "expires_in" "300")]
                 ["sem scope" oidc #(dissoc % "scope")]
                 ["openid sem id_token" oidc #(dissoc % "id_token")]
                 ["id_token sem openid" plain #(assoc % "id_token" "id-sintetico")]
                 ["campo a mais" plain #(assoc % "refresh_token" "refresh-sintetico")]
                 ["falta um escopo" plain (rescoped #(remove #{"cursos:escrever"} %))]
                 ["falta openid" oidc (rescoped #(remove #{"openid"} %))]
                 ["escopo ampliado" plain (rescoped #(conj (vec %) "cursos:apagar"))]
                 ["openid sem ter sido pedido" plain (rescoped #(conj (vec %) "openid"))]
                 ["escopo repetido" plain (rescoped #(conj (vec %) (first %)))]
                 ["dois espaços" plain #(update % "scope" str/replace-first " " "  ")]
                 ["espaço na ponta" plain #(update % "scope" str " ")]
                 ["vírgula no lugar do espaço" plain #(update % "scope" str/replace " " ",")]
                 ["scope em lista" plain #(update % "scope" str/split #" ")]
                 ["chaves que não são texto" plain #(update-keys % keyword)]]]
          (check label (= :incomplete-issuance (trade runtime-ds fx grant (answering change))))
          (is (empty? (redemptions fx)) label)))
      (testing "os códigos continuam válidos, e a ordem do scope é livre"
        (doseq [grant [oidc plain]]
          (is (= :ok (:status (trade runtime-ds fx grant (answering (rescoped reverse))))))))
      (is (= 2 (count (redemptions fx)))))))

(def ^:private wrapper-options [{} {:rollback-only true}])

;; Sem banco: o DataSource e a Connection de mentira só sabem o que está escrito; qualquer outra chamada lançaria.
(deftest a-wrapper-is-refused-before-any-command
  (let [touched (atom 0)
        datasource (reify DataSource (getConnection [_] (swap! touched inc) (throw (IllegalStateException.))))
        idle (reify Connection)
        refused #(trade % {:realm-id (random-uuid)} {} (fn [_] (swap! touched inc)))]
    (doseq [connectable [datasource idle]
            options wrapper-options]
      (is (= :unsupported-connectable (refused (jdbc/with-options connectable options)))))
    (is (= :unsupported-connectable (refused {:dbtype "postgresql"})))
    (is (= :transaction-open (refused (reify Connection (getAutoCommit [_] false)))))
    (is (zero? @touched) "nenhuma conexão pedida e nenhuma assinatura")))

(deftest a-connection-in-a-transaction-or-a-wrapper-leaves-the-caller-untouched
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              caller (d/connect "RUNTIME")]
    (let [fx (fixture! admin-ds runtime-ds "Transação do chamador")
          {:keys [grant]} (approve-code! runtime-ds fx)
          calls (atom [])
          transaction #(:id (first (d/query caller "SELECT pg_current_xact_id()::text AS id")))]
      (testing "embrulho de conexão em autocommit e de DataSource, sem transação aberta"
        (doseq [connectable [caller runtime-ds]
                options wrapper-options]
          (check "recusado"
                 (= :unsupported-connectable
                    (trade (jdbc/with-options connectable options) fx grant (signer calls))))
          (is (true? (.getAutoCommit caller)))))
      (.setAutoCommit caller false)
      (let [before (transaction)]
        (testing "conexão em transação, direta ou embrulhada"
          (check "direta" (= :transaction-open (trade caller fx grant (signer calls))))
          (doseq [options wrapper-options]
            (check "embrulhada"
                   (= :unsupported-connectable
                      (trade (jdbc/with-options caller options) fx grant (signer calls))))))
        (is (false? (.getAutoCommit caller)))
        (is (= before (transaction)) "a transação do chamador segue aberta: nem confirmada nem desfeita"))
      (.rollback caller)
      (is (empty? @calls))
      (is (empty? (redemptions fx)))
      (testing "a mesma conexão, em autocommit, troca"
        (.setAutoCommit caller true)
        (is (= :ok (:status (trade caller fx grant (signer calls)))))))))

(deftest refusals-never-sign-and-a-replay-stays-recorded
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [fx (fixture! admin-ds runtime-ds "Recusas")
          {:keys [grant intent-id]} (approve-code! runtime-ds fx)
          neighbour (approve-code! runtime-ds fx)
          wrong-verifier (assoc grant :code-verifier (apply str (repeat 43 "a")))
          calls (atom [])
          answer #(trade runtime-ds fx % (signer calls))]
      (is (= :ok (:status (answer (:grant neighbour)))))
      (reset! calls [])
      (let [untouched (row-version (:intent-id neighbour))]
        (testing "verifier errado e alvo errado não consomem nem assinam"
          (is (= :invalid-grant (:status (answer wrong-verifier))))
          (is (= :invalid-target (:status (answer (assoc grant :resource "https://api.example.test/outra")))))
          (is (empty? @calls))
          (is (nil? (row-version intent-id))))
        (testing "a troca correta ainda vale"
          (is (= :ok (:status (answer grant))))
          (is (= 1 (count @calls))))
        (testing "a repetição é recusa normal, confirmada, e nada depois a desfaz"
          (is (= :invalid-grant (:status (answer grant))))
          (let [revoked (revoked-at fx intent-id)
                version (row-version intent-id)]
            (check "revogação confirmada" (some? revoked))
            (is (= :invalid-grant (:status (answer grant))))
            (is (= :invalid-grant (:status (answer wrong-verifier))))
            (is (= :invalid-grant (:status (trade runtime-ds fx grant
                                                  (fn [_] (throw (IllegalStateException. "não deveria assinar")))))))
            (check "mesmo instante" (= revoked (revoked-at fx intent-id)))
            (is (= version (row-version intent-id)))
            (is (= 1 (count @calls)) "nenhuma repetição assinou")))
        (is (= untouched (row-version (:intent-id neighbour))))
        (check "o vizinho não foi revogado" (nil? (revoked-at fx (:intent-id neighbour))))))))

(defn- racing
  "Duas trocas do mesmo código em conexões próprias. A primeira fica na assinatura, com a trava do realm, até a segunda
  ser vista bloqueada por ela. Devolve o que cada uma respondeu."
  [observer fx grant first-signer second-signer]
  (with-open [one (d/connect "RUNTIME")
              another (d/connect "RUNTIME")]
    (let [one-pid (backend-pid one)
          another-pid (backend-pid another)
          signing (promise)
          release (promise)
          holder (future (trade one fx grant (fn [granted]
                                               (deliver signing true)
                                               (deref release 10000 nil)
                                               (first-signer granted))))]
      (try
        (is (true? (deref signing 5000 false)) "a primeira chegou à assinatura")
        (let [waiter (future (trade another fx grant second-signer))]
          (try
            (is (it/wait-for-blocked-backend observer another-pid one-pid 5000) "a segunda espera a trava")
            (deliver release true)
            [(deref holder 5000 ::timeout) (deref waiter 5000 ::timeout)]
            (finally (future-cancel waiter))))
        (finally
          (deliver release true)
          (future-cancel holder))))))

(deftest two-exchanges-wait-on-the-realm-lock-in-either-order
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (let [fx (fixture! admin-ds runtime-ds "Disputa")
          failing (fn [_] (throw (IllegalStateException. "assinatura sintética recusada")))]
      (testing "a que falha chega primeiro: desfaz, e a que esperava emite"
        (let [{:keys [grant intent-id]} (approve-code! runtime-ds fx)
              calls (atom [])
              [failed waited] (racing observer fx grant failing (signer calls))]
          (check "a primeira falha" (= :issuance-failed failed))
          (check "a segunda emite" (= :ok (:status waited)))
          (is (= 1 (count @calls)))
          (is (= [intent-id] (mapv :intent_id (redemptions fx))))
          (check "sem revogação" (nil? (revoked-at fx intent-id)))))
      (testing "a que emite chega primeiro: a outra não assina e a repetição revoga"
        (let [{:keys [grant intent-id]} (approve-code! runtime-ds fx)
              calls (atom [])
              [issued waited] (racing observer fx grant token-response (signer calls))]
          (check "a primeira emite" (= :ok (:status issued)))
          (check "a segunda é recusada" (= :invalid-grant (:status waited)))
          (is (empty? @calls))
          (check "revogado" (some? (revoked-at fx intent-id))))))))
