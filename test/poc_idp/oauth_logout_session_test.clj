(ns poc-idp.oauth-logout-session-test
  "auth/logout-session e auth/end-logout-session!, as duas operações de persistência do logout iniciado pela aplicação,
  sobre PostgreSQL. Banco próprio de poc-idp.introspection-database. Não há rota, prova assinada, CSRF nem cookie aqui.

  Só dados sintéticos. Token, digest, e-mail, linha e mensagem do banco não vão ao relatório de uma falha: cada
  afirmação leva só o rótulo, e de uma exceção inesperada saem a classe e o SQLSTATE."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :refer [backend-pid guarded require-silent-superuser! with-database]]
            [poc-idp.lost-commit-proxy :as proxy])
  (:import [java.lang.reflect InvocationHandler InvocationTargetException Method Proxy]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Connection PreparedStatement SQLException]
           [javax.sql DataSource]))

(use-fixtures :once with-database)

(def ^:private absent {:status :absent})
(def ^:private ended {:status :ended})
(def ^:private reconfirm {:status :reconfirm})

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- scenario
  "Pools guardados e uma conexão de superusuário que não registra parâmetros, usada para observar e preparar."
  [run]
  (try
    (with-open [admin-pool (db/datasource :admin)
                runtime-pool (db/datasource :runtime)
                root (d/superuser)]
      (require-silent-superuser! root)
      (run {:admin (guarded admin-pool) :runtime (guarded runtime-pool) :root root}))
    (catch Exception failure
      (let [sql (first (filter #(instance? SQLException %) (take-while some? (iterate ex-cause failure))))]
        (is false (str "exceção inesperada " (.getSimpleName (class failure))
                       (when sql (str " SQLSTATE " (.getSQLState ^SQLException sql)))))))))

(defn- account!
  "Realm e conta sintéticos com duas sessões, S1 e S2, no formato que d/login aceita para abrir outras."
  [{:keys [admin runtime]} label]
  (let [{:keys [realm-id user-id email password tokens]} (it/account-fixture! admin runtime label)]
    {:realm realm-id :id user-id :email email :password password :s1 (first tokens) :s2 (second tokens)}))

(defn- sha256 ^bytes [^String token]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes token StandardCharsets/UTF_8)))

(defn- stored
  "A linha da sessão, sem o digest e com a transação que a escreveu, lida por conexão que não é a da operação."
  [{:keys [root]} token]
  (first (d/query root
                  (str "SELECT realm_id, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at, "
                       "xmin::text AS version FROM realm_sessions WHERE token_hash = ?")
                  (sha256 token))))

(defn- db-second [{:keys [root]}]
  (:s (first (d/query root "SELECT floor(extract(epoch FROM statement_timestamp()))::bigint AS s"))))

(defn- outcome
  "O retorno da operação; numa recusa, o :code; numa falha do banco, o SQLSTATE. Sem mensagem nem dado."
  [run]
  (try (run)
       (catch clojure.lang.ExceptionInfo failure {:refused (:code (ex-data failure))})
       (catch SQLException failure {:sql (.getSQLState failure)})))

(defn- read! [ds {:keys [realm]} token]
  (outcome #(auth/logout-session ds realm token)))

(defn- end! [ds {:keys [realm]} token issued-at]
  (outcome #(auth/end-logout-session! ds realm token issued-at)))

(deftest the-read-shows-the-account-without-renewing-the-session
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s1 email] :as ana} (account! world "Logout leitura")
           before (stored world s1)
           started (db-second world)
           result (read! runtime ana s1)
           finished (db-second world)
           issued-at (:issued-at result)]
       (check "a conta e nada além dela" (= {:status :present :email email} (dissoc result :issued-at)))
       (check "instante do banco em segundos inteiros" (and (int? issued-at) (<= started issued-at finished)))
       (check "linha, prazos e versão intactos" (and before (= before (stored world s1))))
       (check "token malformado é ausência" (= [absent absent absent] (mapv #(read! runtime ana %) [nil "" "curto"])))
       (check "token bem formado sem sessão é ausência"
              (= [absent absent]
                 (let [unknown (apply str (repeat 43 "A"))]
                   [(read! runtime ana unknown) (end! runtime ana unknown issued-at)])))
       (check "nenhuma leitura excluiu" (= before (stored world s1)))))))

(deftest the-end-removes-only-the-confirmed-session
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s1 s2] :as ana} (account! world "Logout sessão")
           bia (account! world "Logout outro realm")
           before (stored world s1)
           others #(vector (stored world s2) (stored world (:s1 bia)) (stored world (:s2 bia)))
           others-before (others)
           issued-at (:issued-at (read! runtime ana s1))]
       (check "outro realm é ausência" (= [absent absent] [(read! runtime bia s1) (end! runtime bia s1 issued-at)]))
       (check "S1 intacta depois do outro realm" (and before (= before (stored world s1))))
       (check "S1 encerrada" (= ended (end! runtime ana s1 issued-at)))
       (check "outra conexão já não vê S1" (nil? (stored world s1)))
       (check "S2 e o outro realm intactos" (and (every? some? others-before) (= others-before (others))))
       (check "repetição é ausência" (= [absent absent] [(end! runtime ana s1 issued-at) (read! runtime ana s1)]))
       (check "ausente com prova vencida segue ausente" (= absent (end! runtime ana s1 (- issued-at 1000))))
       (check "repetição sem efeito" (= others-before (others)))))))

(def ^:private dead-sessions
  [["prazo ocioso vencido" :id
    "UPDATE realm_sessions SET idle_expires_at = statement_timestamp() - interval '1 second' WHERE user_id = ?"]
   ["prazo absoluto vencido" :id
    "UPDATE realm_sessions SET absolute_expires_at = statement_timestamp() - interval '1 second' WHERE user_id = ?"]
   ["conta inativa" :id
    "UPDATE realm_users SET active = false, suspension_protection = 'operator_required' WHERE id = ?"]
   ["realm inativo" :realm
    "UPDATE realms SET active = false WHERE id = ?"]])

(deftest an-expired-or-inactive-session-is-absence-and-stays-untouched
  (scenario
   (fn [{:keys [runtime root] :as world}]
     (doseq [[label target sql] dead-sessions]
       (let [{:keys [s1] :as ana} (account! world "Logout vencida")]
         (jdbc/execute! root [sql (get ana target)])
         (let [before (stored world s1)]
           (check (str label ": ausência")
                  (= [absent absent] [(read! runtime ana s1) (end! runtime ana s1 (db-second world))]))
           (check (str label ": nada excluído nem renovado") (and before (= before (stored world s1))))))))))

(deftest a-stale-or-future-proof-asks-for-a-new-confirmation
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s1 s2] :as ana} (account! world "Logout prazo")
           sessions #(vector (stored world s1) (stored world s2))
           before (sessions)
           now (db-second world)]
       (check "emitida há 300 s" (= reconfirm (end! runtime ana s1 (- now 300))))
       (check "emitida na origem do relógio" (= reconfirm (end! runtime ana s1 0)))
       (check "emitida no futuro" (= reconfirm (end! runtime ana s1 (+ now 60))))
       (check "extremos sem estouro"
              (= [reconfirm reconfirm] [(end! runtime ana s1 Long/MAX_VALUE) (end! runtime ana s1 Long/MIN_VALUE)]))
       (check "instante que não é inteiro é recusado"
              (every? #(= {:refused :logout-instant-invalid} (end! runtime ana s1 %))
                      [nil (str now) (double now) (bigint now)]))
       (check "S1 e S2 intactas nas negativas" (and (every? some? before) (= before (sessions))))
       (check "a mesma sessão sai com prova nova" (= ended (end! runtime ana s1 (:issued-at (read! runtime ana s1)))))
       (check "S2 preservada" (= (second before) (stored world s2)))))))

(defn- within-one-second
  "Abre uma sessão e chama (run token s) até a chamada começar e terminar no mesmo segundo s do banco."
  [{:keys [runtime] :as world} account run]
  (loop [attempt 1]
    (let [token (d/login runtime account)
          started (db-second world)
          result (run token started)]
      (cond
        (= started (db-second world)) result
        (< attempt 20) (recur (inc attempt))
        :else ::sem-janela))))

(deftest the-window-is-issued-at-up-to-but-excluding-300-seconds
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s2] :as ana} (account! world "Logout fronteiras")
           other (stored world s2)
           at (fn [offset]
                (within-one-second world ana
                                   (fn [token now]
                                     [(end! runtime ana token (+ now offset))
                                      (some? (stored world token))])))]
       (check "no próprio segundo da emissão vale" (= [ended false] (at 0)))
       (check "aos 299 s vale" (= [ended false] (at -299)))
       (check "aos 300 s não vale" (= [reconfirm true] (at -300)))
       (check "um segundo no futuro não vale" (= [reconfirm true] (at 1)))
       (check "S2 preservada" (and other (= other (stored world s2))))))))

(defn- await-second-start
  "Espera o começo de um segundo do banco, para a espera pela trava caber no lock_timeout de 2 s do runtime."
  [{:keys [root]}]
  (loop [tries 300]
    (let [fraction (:f (first (d/query root "SELECT mod(extract(epoch FROM clock_timestamp()), 1)::float8 AS f")))]
      (when (and (pos? tries) (>= fraction 0.2))
        (Thread/sleep 10)
        (recur (dec tries))))))

(defn- bounded-url
  "A URL do papel com prazo de leitura no socket, em segundos: nenhuma chamada fica presa na rede."
  [role]
  (let [url (System/getProperty (str "IDP_" role "_DATABASE_URL"))]
    (str url (if (str/includes? url "?") "&" "?") "socketTimeout=10")))

(defn- bounded!
  "Prazo no servidor para cada comando e cada espera de trava desta sessão."
  [connection]
  (jdbc/execute! connection ["SET statement_timeout = '5s'"])
  (jdbc/execute! connection ["SET lock_timeout = '2s'"])
  connection)

(defn- runtime-handle
  "DataSource de conexões runtime próprias, com prazo de leitura no socket. prepare altera cada conexão e wrap define o
  que é entregue. Se um deles lançar, a conexão é fechada e a mesma falha segue."
  ([prepare]
   (runtime-handle prepare identity))
  ([prepare wrap]
   (reify DataSource
     (getConnection [_]
       (let [connection (d/connect "RUNTIME" (bounded-url "RUNTIME"))]
         (try
           (prepare connection)
           (wrap connection)
           (catch Throwable failure
             (try
               (.close ^Connection connection)
               (catch Throwable _ nil))
             (throw failure))))))))

(defn- forwarding
  "Proxy da interface que repassa tudo a target e entrega (after method args result), relançando a causa original."
  [^Class interface target after]
  (Proxy/newProxyInstance
   (.getClassLoader interface)
   (into-array Class [interface])
   (reify InvocationHandler
     (invoke [_ _ method args]
       (try
         (after method args (.invoke ^Method method target args))
         (catch InvocationTargetException failure
           (throw (.getCause failure))))))))

(def ^:private no-binds {:total 0 :bytes 0})

(defn- counting-binds
  "A mesma conexão, contando em binds as ligações de parâmetro dos comandos preparados nela: o total e as de byte[], a
  forma do digest. Nenhum valor é guardado."
  [connection binds]
  (forwarding
   Connection connection
   (fn [^Method method _ result]
     (if (= "prepareStatement" (.getName method))
       (forwarding
        PreparedStatement result
        (fn [^Method method args result]
          (when (and (str/starts-with? (.getName method) "set") (<= 2 (count args)))
            (swap! binds update :total inc)
            (when (bytes? (aget ^objects args 1))
              (swap! binds update :bytes inc)))
          result))
       result))))

(defn- await-expiry
  "Espera, com número de voltas limitado, o segundo do banco chegar a deadline."
  [world deadline]
  (loop [tries 150]
    (when (and (pos? tries) (< (db-second world) deadline))
      (Thread/sleep 10)
      (recur (dec tries)))))

(deftest the-deadline-is-judged-after-the-realm-lock
  (scenario
   (fn [world]
     (with-open [holder (d/superuser (bounded-url "ADMIN"))
                 observer (d/superuser (bounded-url "ADMIN"))]
       (bounded! holder)
       (require-silent-superuser! observer)
       (bounded! observer)
       (let [watched (assoc world :root observer)
             {:keys [realm s1] :as ana} (account! world "Logout trava")
             before (stored watched s1)
             waiter-pid (promise)
             handle (runtime-handle (fn [connection]
                                      (bounded! connection)
                                      (deliver waiter-pid (backend-pid connection))))
             attempt (atom nil)]
         (try
           (await-second-start watched)
           (let [issued-at (- (db-second watched) 299)
                 blocked-while-valid
                 (jdbc/with-transaction [tx holder]
                   (auth/lock-realm! tx realm)
                   (reset! attempt (future (end! handle ana s1 issued-at)))
                   (let [pid (deref waiter-pid 1500 nil)
                         blocked (and pid
                                      (it/wait-for-blocked-backend observer pid (backend-pid tx) 1500)
                                      (< (db-second watched) (+ issued-at 300)))]
                     (await-expiry watched (+ issued-at 300))
                     blocked))]
             (check "o PID da tentativa espera o PID que segura a trava, com a prova ainda válida" blocked-while-valid)
             (check "vencida durante a espera pede nova confirmação"
                    (= reconfirm (deref @attempt 10000 ::sem-retorno))))
           (finally
             ;; A transação que segurava a trava já terminou: a tentativa só pode estar presa dentro dos prazos.
             (when-let [running @attempt]
               (when (= ::sem-retorno (deref running 10000 ::sem-retorno))
                 (future-cancel running)))))
         (check "S1 intacta" (and before (= before (stored watched s1))))
         (jdbc/with-transaction [tx holder]
           (auth/lock-realm! tx realm)
           (check "trava que não sai no prazo é indisponibilidade"
                  (= {:sql "55P03"} (end! (runtime-handle bounded!) ana s1 (db-second watched)))))
         (check "S1 intacta depois da indisponibilidade" (= before (stored watched s1))))))))

(deftest unsafe-handles-are-refused-before-anything-is-deleted
  (scenario
   (fn [{:keys [runtime] :as world}]
     (with-open [connection (d/connect "RUNTIME")]
       (let [{:keys [s1] :as ana} (account! world "Logout handle")
             before (stored world s1)
             answers (fn [ds] [(read! ds ana s1) (end! ds ana s1 (db-second world))])
             refused (fn [code] [{:refused code} {:refused code}])
             on-error (atom "-1")
             binds (atom no-binds)
             observed (runtime-handle
                       #(jdbc/execute! % [(str "SET log_parameter_max_length_on_error = " @on-error)])
                       #(counting-binds % binds))
             opened (atom nil)
             failing (runtime-handle (fn [prepared]
                                       (reset! opened prepared)
                                       (throw (SQLException. "preparo recusado" "XX000"))))]
         (check "Connection do chamador" (= (refused :unsupported-connectable) (answers connection)))
         (check "embrulho com rollback-only"
                (= (refused :unsupported-connectable) (answers (jdbc/with-options runtime {:rollback-only true}))))
         (check "conexão já em transação"
                (= (refused :transaction-open)
                   (answers (runtime-handle #(.setAutoCommit ^Connection % false)))))
         (check "falha no preparo chega intacta" (= {:sql "XX000"} (read! failing ana s1)))
         (check "falha no preparo fecha a conexão" (and @opened (.isClosed ^Connection @opened)))
         (check "log que registra parâmetros" (= (refused :unsafe-database-logging) (answers observed)))
         (check "nenhuma ligação de parâmetro antes da guarda" (= no-binds @binds))
         (check "banco indisponível não é ausência"
                (= [{:sql "08001"} {:sql "08001"}]
                   (answers (reify DataSource
                              (getConnection [_]
                                (throw (SQLException. "indisponível" "08001")))))))
         (check "S1 intacta" (and before (= before (stored world s1))))
         (reset! on-error "0")
         (check "controle: o mesmo handle, seguro, lê" (= :present (:status (read! observed ana s1))))
         (check "controle: a leitura ligou o digest e é vista" (= 1 (:bytes @binds)))
         (reset! binds no-binds)
         (check "controle: o mesmo handle, seguro, exclui" (= ended (end! observed ana s1 (db-second world))))
         (check "controle: a exclusão ligou o digest e é vista" (= 1 (:bytes @binds))))))))

(defn- with-session-trigger
  "Roda run com um gatilho de DELETE em realm_sessions, só no banco descartável, removido na saída."
  [{:keys [root]} body timing run]
  (jdbc/execute! root [(str "CREATE FUNCTION logout_test_trigger() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                            body " END $$")])
  (try
    (jdbc/execute! root [(str "CREATE " timing " FOR EACH ROW EXECUTE FUNCTION logout_test_trigger()")])
    (run)
    (finally
      (jdbc/execute! root ["DROP FUNCTION logout_test_trigger() CASCADE"]))))

(deftest a-delete-that-does-not-happen-or-does-not-commit-is-never-success
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s1] :as ana} (account! world "Logout commit")
           before (stored world s1)]
       (with-session-trigger
         world "RETURN NULL;" "TRIGGER logout_test BEFORE DELETE ON realm_sessions"
         #(check "sessão vigente que não saiu não é ausência nem sucesso"
                 (= {:refused :logout-not-applied} (end! runtime ana s1 (db-second world)))))
       (with-session-trigger
         world "RAISE EXCEPTION 'recusa provocada';"
         "CONSTRAINT TRIGGER logout_test AFTER DELETE ON realm_sessions DEFERRABLE INITIALLY DEFERRED"
         #(check "commit recusado não é sucesso"
                 (= {:refused :logout-commit-unknown} (end! runtime ana s1 (db-second world)))))
       (check "S1 intacta nas duas falhas" (and before (= before (stored world s1))))))))

(deftest a-lost-commit-answer-is-neither-success-nor-absence
  (scenario
   (fn [{:keys [runtime] :as world}]
     (let [{:keys [s1 s2] :as ana} (account! world "Logout resposta")
           other (stored world s2)]
       (proxy/with-lost-commits
         (System/getProperty "IDP_RUNTIME_DATABASE_URL")
         (fn [url dropped]
           (let [lossy (jdbc/get-datasource {:jdbcUrl url
                                             :user (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                                             :password (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")})
                 unread (read! lossy ana s1)]
             (check "leitura sem confirmação lança" (and (some? unread) (nil? (:status unread))))
             (check "exclusão sem confirmação não é sucesso"
                    (= {:refused :logout-commit-unknown} (end! lossy ana s1 (db-second world))))
             (check "dois commits sem resposta" (= 2 @dropped)))))
       (check "o commit valeu só para S1" (and (nil? (stored world s1)) other (= other (stored world s2))))
       (check "a repetição informa a ausência" (= absent (end! runtime ana s1 (db-second world))))))))
