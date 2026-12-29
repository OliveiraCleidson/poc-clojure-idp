(ns poc-idp.oauth-introspection-concurrency-test
  "Concorrência da decisão de introspecção (OAuth-15): introspect! sobre PostgreSQL, com o pool real do runtime, de
  quatro conexões, no mesmo processo. Usa o contêiner da integração, pelo seletor futuro
  --oauth-introspection-concurrency-tests do test_runner, no banco próprio de poc-idp.introspection-database. O
  comportamento de JWT e jti é de outros testes. Ordem só por barreiras; todo prazo é teto de espera, não prova.
  Segredos, derivados e tokens não vão ao relatório: as asserções mostram status, contagens e estado de sessão."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :refer [backend-pid guarded require-silent! require-silent-superuser! with-database]]
            [poc-idp.oauth-exchange-signing-test :as signing-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as policy-test]
            [poc-idp.oauth-refresh-structure-test :as structure-test]
            [poc-idp.oauth.exchange :as exchange]
            [poc-idp.oauth.introspection :as introspection]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.signing :as signing])
  (:import [com.zaxxer.hikari HikariDataSource]
           [java.lang.reflect InvocationHandler InvocationTargetException Method Proxy]
           [java.sql Connection PreparedStatement SQLException]
           [java.util UUID]
           [java.util.concurrent CountDownLatch ExecutionException ExecutorService Executors Future TimeUnit
            TimeoutException]
           [javax.sql DataSource]
           [org.postgresql PGConnection]))

(use-fixtures :once with-database)

(def ^:private origin "https://idp.example.test")
(def ^:private deadline-s 20)

(def ^:private redirect @#'redemption-test/redirect)
(def ^:private verifier @#'redemption-test/verifier)
(def ^:private setup! @#'policy-test/setup!)
(def ^:private code! @#'structure-test/code!)
(def ^:private ephemeral-keys @#'signing-test/ephemeral-keys)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defmacro ^:private safely
  "A exceção inesperada sai só com a classe e o SQLSTATE: a mensagem pode citar valores."
  [& body]
  `(try ~@body
        (catch Exception failure#
          (let [sql# (first (filter #(instance? SQLException %) (take-while some? (iterate ex-cause failure#))))]
            (is false (str "exceção inesperada " (.getSimpleName (class failure#))
                           " SQLSTATE " (if sql# (.getSQLState ^SQLException sql#) "-")))))))

;; --- sessões do pool --------------------------------------------------------

(def ^:private state-sql
  (str "SELECT current_setting('transaction_isolation') AS isolation, "
       "current_setting('transaction_read_only') AS read_only, "
       "current_setting('default_transaction_isolation') AS default_isolation, "
       "current_setting('default_transaction_read_only') AS default_read_only"))

(def ^:private pristine
  {:autocommit true :mode-read-only false :jdbc-isolation Connection/TRANSACTION_READ_COMMITTED
   :isolation "read committed" :read_only "off" :default_isolation "read committed" :default_read_only "off"})

(defn- session-state [^Connection connection]
  (try
    (assoc (first (d/query connection state-sql))
           :autocommit (.getAutoCommit connection)
           :mode-read-only (.isReadOnly connection)
           :jdbc-isolation (.getTransactionIsolation connection))
    (catch SQLException failure
      {:unreadable (.getSQLState failure)})))

(defn- pid-of [^Connection connection]
  (.getBackendPID ^PGConnection (.unwrap connection PGConnection)))

(defn- phase-of [sql]
  (cond (str/includes? sql "idp_api.authenticate_oauth_resource(") :authentication
        (str/includes? sql "idp_api.introspect_oauth_access(") :decision
        :else :other))

(defn- watching
  "PreparedStatement que repassa tudo. Se a execução falhar no banco, anota em entry só a fase e o SQLSTATE e relança a
  mesma exceção; mensagem e parâmetro não são guardados."
  [^PreparedStatement statement phase entry]
  (Proxy/newProxyInstance
   (.getClassLoader PreparedStatement)
   (into-array Class [PreparedStatement])
   (reify InvocationHandler
     (invoke [_ _ method args]
       (try
         (.invoke ^Method method statement args)
         (catch InvocationTargetException failure
           (let [cause (.getCause failure)]
             (when (and (str/starts-with? (.getName ^Method method) "execute") (instance? SQLException cause))
               (swap! entry update :faults conj {:phase phase :sqlstate (.getSQLState ^SQLException cause)}))
             (throw cause))))))))

(defn- delegating
  "Connection que repassa tudo à do pool. Antes de cada preparo chama before-sql com os SQL já preparados nela e o novo;
  antes do close anota em entry o estado em que a sessão volta. O statement preparado sai sob watching. Não troca SQL,
  parâmetro, resultado nem erro."
  [^Connection connection entry before-sql]
  (Proxy/newProxyInstance
   (.getClassLoader Connection)
   (into-array Class [Connection])
   (reify InvocationHandler
     (invoke [_ _ method args]
       (case (.getName ^Method method)
         "prepareStatement" (let [sql (aget ^objects args 0)]
                              (before-sql (:prepared @entry) sql)
                              (swap! entry update :prepared conj sql))
         "close" (swap! entry assoc :returned (session-state connection))
         nil)
       (try
         (let [result (.invoke ^Method method connection args)]
           (if (instance? PreparedStatement result)
             (watching result (phase-of (aget ^objects args 0)) entry)
             result))
         (catch InvocationTargetException failure
           (throw (.getCause failure))))))))

(defn- observed
  "DataSource sobre o pool real. record ganha, por conexão entregue, o PID, a espera pela entrega, os SQL preparados, as
  falhas de execução e o estado na devolução."
  ([pool record] (observed pool record (fn [_ _])))
  ([^DataSource pool record before-sql]
   (reify DataSource
     (getConnection [_]
       (let [started (System/nanoTime)
             connection (jdbc/get-connection (guarded pool))
             entry (atom {:wait-ns (- (System/nanoTime) started) :pid (pid-of connection) :prepared [] :faults []})]
         (swap! record conj entry)
         (delegating connection entry before-sql))))))

(defn- clean-returns!
  "Cada conexão que record viu voltou ao pool no estado de fábrica, e o PID dela não tem transação aberta."
  [record]
  (let [entries (mapv deref @record)]
    (check "há conexões observadas" (seq entries))
    (is (= #{pristine} (set (map :returned entries))) "autocommit, modo e isolamento restaurados")
    (with-open [root (d/superuser)]
      (doseq [pid (distinct (map :pid entries))]
        (is (= [{:state "idle" :open false}]
               (d/query root "SELECT state, xact_start IS NOT NULL AS open FROM pg_stat_activity WHERE pid = ?" pid))
            (str "sem transação pendente no PID " pid))))))

(defn- four-sessions!
  "Empresta juntas as quatro conexões do pool: nenhuma ficou retida, os PIDs de record são delas, o estado é o de
  fábrica, os parâmetros seguem protegidos e uma escrita comum funciona em cada uma."
  [pool {:keys [realm-id]} record]
  (with-open [one (jdbc/get-connection pool)
              two (jdbc/get-connection pool)
              three (jdbc/get-connection pool)
              four (jdbc/get-connection pool)]
    (let [sessions [one two three four]
          pids (set (map pid-of sessions))]
      (is (= 4 (count pids)) "quatro sessões distintas")
      (check "os PIDs observados continuam no pool" (every? pids (map (comp :pid deref) @record)))
      (doseq [session sessions]
        (is (= pristine (session-state session)) (str "estado no PID " (pid-of session)))
        (check "parâmetros protegidos" (nil? (db/parameter-exposure session)))
        (check "escrita comum"
               (pos? (:next.jdbc/update-count
                      (jdbc/execute-one!
                       session
                       [(str "UPDATE realm_sessions SET last_seen_at = statement_timestamp(), idle_expires_at = "
                             "LEAST(statement_timestamp() + interval '30 minutes', absolute_expires_at) "
                             "WHERE realm_id = ?")
                        realm-id]))))))))

(defn- active-connections [^HikariDataSource pool]
  (.getActiveConnections (.getHikariPoolMXBean pool)))

;; --- barreira ---------------------------------------------------------------

(defn- gate
  "Barreira para n chegadas. :pause! chega e espera a abertura; :arrived? espera as n; :open! libera."
  [n]
  (let [arrived (CountDownLatch. n)
        release (CountDownLatch. 1)]
    {:pause! (fn []
               (.countDown arrived)
               (when-not (.await release deadline-s TimeUnit/SECONDS)
                 (throw (ex-info "Barreira não foi aberta no prazo" {}))))
     :arrived? #(.await arrived deadline-s TimeUnit/SECONDS)
     :open! #(.countDown release)}))

(defn- submit!
  "Como future, com os bindings de quem chama, mas num executor que o caso encerra e confere."
  ^Future [^ExecutorService executor work]
  (.submit executor ^Callable (bound-fn* work)))

(defn- settle!
  "Abre a barreira e espera cada chamada, sem parar na que falhar: ela aparece como ::failed; a que passar do prazo,
  como ::timeout."
  [{:keys [open!]} calls]
  (open!)
  (mapv (fn [^Future call]
          (try
            (:status (.get call deadline-s TimeUnit/SECONDS))
            (catch ExecutionException _ ::failed)
            (catch TimeoutException _ ::timeout)))
        calls))

(defn- close-calls!
  "Saída verificada das chamadas, no finally e antes de restaurar redefinições e fechar o pool: abre a barreira,
  encerra o executor e espera o término. Quem passar do prazo é interrompido, esperado por mais um prazo, e o caso
  falha."
  [{:keys [open!]} ^ExecutorService executor]
  (open!)
  (.shutdown executor)
  (let [in-time (.awaitTermination executor deadline-s TimeUnit/SECONDS)]
    (when-not in-time
      (.shutdownNow executor)
      (.awaitTermination executor deadline-s TimeUnit/SECONDS))
    (check "chamadas saíram no prazo" in-time)
    (check "executor encerrado" (.isTerminated executor))))

;; --- fixtures ---------------------------------------------------------------

(defn- credential!
  "Credencial de introspecção nova da API, confirmada pelo operador."
  [{:keys [realm-id api]}]
  (let [id (UUID/randomUUID)
        digest (it/token-hash (client-secret/generate))]
    (with-open [operator (d/connect "OPERATOR")]
      (jdbc/with-transaction [tx operator {:isolation :read-committed}]
        (require-silent! tx)
        (is (= "ok" (:status (first (d/query tx
                                             (str "SELECT idp_api.add_oauth_introspection_credential(?::uuid, ?::uuid, "
                                                  "?::uuid, ?::bytea, ?::uuid) AS status")
                                             realm-id api id digest (UUID/randomUUID)))))
            "credencial criada")))
    {:id id :digest digest}))

(defn- retire!
  "Retirada na transação corrente de connectable: o status."
  [connectable {:keys [realm-id api]} {:keys [id]}]
  (require-silent! connectable)
  (:status (first (d/query connectable
                           (str "SELECT idp_api.retire_oauth_introspection_credential(?::uuid, ?::uuid, ?::uuid, "
                                "?::uuid) AS status")
                           realm-id api id (UUID/randomUUID)))))

(defn- token!
  "Access token real da API de fx: decisão v2, troca confidencial confirmada e assinatura local."
  [pool signing-keys {:keys [realm-id client] :as fx}]
  (let [grant {:client-id client :redirect-uri redirect :code (code! pool fx) :code-verifier verifier :resource nil
               :secret-hash (it/token-hash (:secret fx))}
        result (exchange/exchange! pool realm-id grant (signing/signer signing-keys origin realm-id))
        token (some-> (:body result) json/read-str (get "access_token"))]
    (check "token emitido" (string? token))
    token))

(defn- with-parties
  "Pool real do runtime e uma parte por rótulo, cada uma no próprio realm, com credencial de introspecção e token.
  Chama run com o pool, as chaves locais e as partes."
  [labels run]
  (with-open [admin-ds (db/datasource :admin)
              pool (db/datasource :runtime)]
    (let [admin (guarded admin-ds)
          runtime (guarded pool)
          fixtures (mapv #(setup! admin runtime %) labels)
          [signing-keys _] (apply ephemeral-keys (map :realm-id fixtures))]
      (run pool
           signing-keys
           (mapv (fn [fx] (assoc fx :introspection (credential! fx) :token (token! runtime signing-keys fx)))
                 fixtures)))))

(defn- ask
  "introspect! da API de fx com a credencial e o token dados."
  [ds signing-keys {:keys [realm-id api]} {:keys [digest]} token]
  (introspection/introspect! ds signing-keys origin realm-id {:resource-id api :secret-hash digest :token token}))

;; --- decisões ---------------------------------------------------------------

(deftest paused-queries-hold-no-connection-and-finish-active-while-the-writer-is-uncommitted
  (safely
   (with-parties
     ["Introspecção concorrente A" "Introspecção concorrente B"]
     (fn [pool signing-keys [a b]]
       (four-sessions! pool a (atom []))
       (let [real introspection-token/verify-token
             intent (with-open [root (d/superuser)]
                      (:intent_id (first (d/query root "SELECT intent_id FROM oauth_redemptions WHERE realm_id = ?"
                                                  (:realm-id a)))))
             seen (atom [])]
         (doseq [[finish after] [[:rollback :active] [:commit :inactive]]]
           (let [barrier (gate 4)
                 record (atom [])
                 b-record (atom [])]
             (with-open [control (d/connect "RUNTIME")
                         root (d/superuser)]
               (.setAutoCommit control false)
               (require-silent! control)
               (with-redefs [introspection-token/verify-token
                             (fn [keys* public-origin realm-id audience token]
                               (when (= realm-id (:realm-id a))
                                 ((:pause! barrier)))
                               (real keys* public-origin realm-id audience token))]
                 (let [executor (Executors/newFixedThreadPool 4)
                       work #(ask (observed pool record) signing-keys a (:introspection a) (:token a))]
                   (try
                     (let [calls (vec (repeatedly 4 #(submit! executor work)))]
                       (check "quatro paradas na verificação" ((:arrived? barrier)))
                       (is (= 4 (count @record)) "quatro autenticações feitas")
                       (is (zero? (active-connections pool)) "nenhuma conexão retida")
                       (clean-returns! record)
                       (auth/lock-realm! control (:realm-id a))
                       (is (= "ok" (:status (first (d/query control
                                                            (str "SELECT idp_api.revoke_oauth_grant(?::uuid, ?::bytea, "
                                                                 "?::uuid, ?::uuid) AS status")
                                                            (:realm-id a) (it/token-hash (:session a)) intent
                                                            (UUID/randomUUID)))))
                           "revogação escrita")
                       (let [started (System/nanoTime)
                             result (ask (observed pool b-record) signing-keys b (:introspection b) (:token b))
                             elapsed (- (System/nanoTime) started)]
                         (is (= :active (:status result)) "B ativo pelo mesmo pool")
                         (println "Introspecção de B com quatro de A paradas, em ms:"
                                  {:espera-por-conexao (mapv #(/ (:wait-ns (deref %)) 1e6) @b-record)
                                   :latencia (/ elapsed 1e6)}))
                       (check "as quatro seguem paradas" (not-any? future-done? calls))
                       (is (= [:active :active :active :active] (settle! barrier calls)) "ativas com o escritor aberto")
                       (is (pos? (:total (first (d/query root
                                                         (str "SELECT count(*) AS total FROM pg_locks WHERE locktype = "
                                                              "'advisory' AND granted AND pid = ?")
                                                         (backend-pid control)))))
                           "o escritor ainda tem a trava")
                       (is (= [{:open true}]
                              (d/query root "SELECT revoked_at IS NULL AS open FROM oauth_redemptions WHERE intent_id = ?"
                                       intent))
                           "revogação não confirmada"))
                     (finally
                       (close-calls! barrier executor)))))
               (case finish
                 :rollback (.rollback control)
                 :commit (.commit control)))
             (is (= after (:status (ask (observed pool record) signing-keys a (:introspection a) (:token a))))
                 (str "primeira consulta nova depois de " (name finish)))
             (clean-returns! record)
             (clean-returns! b-record)
             (swap! seen into (concat @record @b-record))))
         (four-sessions! pool a seen))))))

(deftest a-credential-retired-after-the-preview-is-refused-before-any-decisive-read
  (safely
   (with-parties
     ["Introspecção troca de credencial"]
     (fn [pool signing-keys [a]]
       (let [replacement (:introspection a)
             seen (atom [])]
         (doseq [[label keys* token accepted]
                 [["chaves e token válidos" signing-keys (:token a) :active]
                  ["sem chaves" nil (:token a) :unavailable]
                  ["token inválido" signing-keys "token.sintetico.invalido" :inactive]]]
           (let [old (credential! a)
                 barrier (gate 1)
                 record (atom [])
                 ;; Segunda transação, depois do SET TRANSACTION e antes do primeiro SELECT: ainda não há retrato.
                 paused (observed pool record
                                  (fn [prepared sql]
                                    (when (and (= 1 (count prepared))
                                               (str/starts-with? (first prepared) "SET TRANSACTION")
                                               (str/starts-with? sql "SELECT pg_is_in_recovery()"))
                                      ((:pause! barrier)))))
                 answer (fn [credential]
                          (:status (ask (observed pool seen) keys* a credential token)))]
             (is (= accepted (answer old)) (str label ": anterior aceita antes"))
             (let [executor (Executors/newSingleThreadExecutor)]
               (try
                 (let [call (submit! executor #(ask paused keys* a old token))]
                   (check (str label ": parou depois da prévia") ((:arrived? barrier)))
                   (is (= 2 (count @record)) (str label ": prévia concluída"))
                   (with-open [operator (d/connect "OPERATOR")]
                     (jdbc/with-transaction [tx operator {:isolation :read-committed}]
                       (require-silent! tx)
                       (is (= "ok" (retire! tx a old)) (str label ": retirada"))))
                   (is (= [:invalid-client] (settle! barrier [call])) (str label ": anterior recusada")))
                 (finally
                   (close-calls! barrier executor))))
             (is (= accepted (answer replacement)) (str label ": substituta"))
             (is (= :invalid-client (answer old)) (str label ": anterior depois"))
             (clean-returns! record)
             (swap! seen into @record)))
         (clean-returns! seen)
         (four-sessions! pool a seen))))))

(deftest the-fixed-snapshot-never-turns-the-retired-credential-active
  (safely
   (with-parties
     ["Introspecção retrato fixado"]
     (fn [pool signing-keys [{:keys [client token] :as a}]]
       (let [old (:introspection a)
             replacement (credential! a)
             seen (atom [])
             record (atom [])
             barrier (gate 1)
             answer (fn [credential]
                      (:status (ask (observed pool seen) signing-keys a credential token)))
             paused (observed pool record
                              (fn [_ sql]
                                (when (str/includes? sql "idp_api.introspect_oauth_access(")
                                  ((:pause! barrier)))))]
         (is (= :active (answer old)) "ativo antes da suspensão")
         (with-open [root (d/superuser)]
           (require-silent-superuser! root)
           (is (= 1 (:next.jdbc/update-count
                     (jdbc/execute-one! root ["UPDATE application_clients SET suspended_at = now() WHERE id = ?"
                                              client])))
               "cliente suspenso"))
         (is (= [:inactive :inactive] [(answer old) (answer replacement)]) "suspenso com credencial válida")
         (let [executor (Executors/newSingleThreadExecutor)]
           (try
             (let [call (submit! executor #(ask paused signing-keys a old token))]
               (check "parou antes da decisão" ((:arrived? barrier)))
               (with-open [root (d/superuser)]
                 (require-silent-superuser! root)
                 (is (= [{:state "idle in transaction" :fixed true}]
                        (d/query root
                                 "SELECT state, backend_xmin IS NOT NULL AS fixed FROM pg_stat_activity WHERE pid = ?"
                                 (:pid (deref (second @record)))))
                     "retrato fixado, transação aberta"))
               (with-open [writer (d/superuser)]
                 (jdbc/with-transaction [tx writer {:isolation :read-committed}]
                   (require-silent-superuser! tx)
                   (is (= "ok" (retire! tx a old)) "anterior retirada")
                   (is (= 1 (:next.jdbc/update-count
                             (jdbc/execute-one! tx ["UPDATE application_clients SET suspended_at = NULL WHERE id = ?"
                                                    client])))
                       "suspensão encerrada")))
               (is (= [:inactive] (settle! barrier [call])) "a consulta sobreposta vê o retrato"))
             (finally
               (close-calls! barrier executor))))
         (is (= :invalid-client (answer old)) "a seguinte recusa a anterior")
         (is (= :active (answer replacement)) "positivo com a substituta")
         (is (= :invalid-client (answer old)) "a anterior nunca volta")
         (clean-returns! record)
         (swap! seen into @record)
         (clean-returns! seen)
         (four-sessions! pool a seen))))))

(defn- while-locked-table
  "Chama run com a tabela em ACCESS EXCLUSIVE por outra sessão: a leitura do runtime esbarra no lock_timeout do pool."
  [table run]
  (with-open [locker (d/superuser)]
    (.setAutoCommit locker false)
    (try
      (jdbc/execute! locker [(str "LOCK TABLE " table " IN ACCESS EXCLUSIVE MODE")])
      (run)
      (finally
        (.rollback locker)))))

(deftest pooled-sessions-come-back-clean-after-success-and-database-failure
  (safely
   (with-parties
     ["Introspecção sessões"]
     (fn [pool signing-keys [a]]
       (let [seen (atom [])
             attempt (fn []
                       (let [record (atom [])
                             status (:status (ask (observed pool record) signing-keys a (:introspection a) (:token a)))]
                         (clean-returns! record)
                         (swap! seen into @record)
                         [status (count @record) (vec (mapcat (comp :faults deref) @record))]))]
         (four-sessions! pool a seen)
         (is (= [:active 2 []] (attempt)) "sucesso")
         (is (= [:unavailable 1 [{:phase :authentication :sqlstate "55P03"}]]
                (while-locked-table "public.oauth_introspection_credentials" attempt))
             "erro na primeira leitura")
         (is (= [:unavailable 2 [{:phase :decision :sqlstate "55P03"}]]
                (while-locked-table "public.oauth_consents" attempt))
             "erro na decisão")
         (is (= [:active 2 []] (attempt)) "sucesso depois dos erros")
         (four-sessions! pool a seen))))))
