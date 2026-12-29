(ns poc-idp.session-guard-test
  "V029: a web só cria sessão de senha e só faz o toque normal, por privilégio de coluna e por guarda no banco."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it])
  (:import [java.sql DriverManager SQLException]
           [java.util UUID]
           [java.util.concurrent TimeUnit]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})

(def ^:private touch
  (str "UPDATE realm_sessions SET last_seen_at = statement_timestamp(), idle_expires_at = "
       "LEAST(statement_timestamp() + interval '30 minutes', absolute_expires_at) WHERE token_hash = ?"))

(def ^:private update-sql "UPDATE realm_sessions SET %s WHERE token_hash = ?")

(defn superuser []
  (DriverManager/getConnection (System/getProperty "IDP_ADMIN_DATABASE_URL")
                               (System/getProperty "POC_IDP_SUPERUSER")
                               (System/getProperty "POC_IDP_SUPERUSER_PASSWORD")))

(defn refusal
  "[SQLSTATE mensagem] da recusa, ou nil quando o comando passa."
  [connectable statement]
  (try (jdbc/execute! connectable statement)
       nil
       (catch SQLException exception [(.getSQLState exception) (.getMessage exception)])))

(defn refusal-in
  "Como refusal, sem abortar a transação em curso."
  [tx statement]
  (jdbc/execute! tx ["SAVEPOINT recusa"])
  (let [result (refusal tx statement)]
    (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT recusa"])
    result))

(defn refused? [[state message] fragment]
  (and (= "42501" state) (str/includes? (str message) fragment)))

(defn changed [connectable statement]
  (:next.jdbc/update-count (jdbc/execute-one! connectable statement)))

(defn row [token]
  (first (it/independent-query
          (str "SELECT realm_id, user_id, mfa_credential_id, created_at, last_seen_at, idle_expires_at, "
               "absolute_expires_at, xmin::text AS version FROM realm_sessions WHERE token_hash = ?")
          (it/token-hash token))))

(defn- new-hash []
  (it/token-hash (str (UUID/randomUUID))))

(defn- insert
  "INSERT do login, com os prazos como expressões SQL."
  [realm-id user-id idle absolute]
  [(str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) "
        "VALUES (?, ?, ?, " idle ", " absolute ")")
   (new-hash) realm-id user-id])

(def ^:private idle-limit "statement_timestamp() + interval '30 minutes'")
(def ^:private absolute-limit "statement_timestamp() + interval '8 hours'")

(defn- excessive-deadlines [realm-id user-id]
  {"absoluto além de 8 h" (insert realm-id user-id idle-limit "statement_timestamp() + interval '9 hours'")
   "ocioso além de 30 min" (insert realm-id user-id "statement_timestamp() + interval '31 minutes'" absolute-limit)
   "ocioso além do absoluto" (insert realm-id user-id idle-limit "statement_timestamp() + interval '1 minute'")})

(defn- abnormal-touches
  "Só colunas que a web atualiza, fora do formato do toque."
  [token-hash]
  (into {}
        (map (fn [[label assignment]] [label [(format update-sql assignment) token-hash]]))
        {"ocioso até o absoluto" "idle_expires_at = absolute_expires_at"
         "sem renovar o último uso" "idle_expires_at = idle_expires_at"
         "último uso no futuro" "last_seen_at = statement_timestamp() + interval '1 day'"
         "ocioso além de 30 min" (str "last_seen_at = statement_timestamp(), "
                                      "idle_expires_at = statement_timestamp() + interval '31 minutes'")}))

(defn- rebindings
  "Promoção, troca de sujeito ou de hash e mudança do prazo absoluto."
  [token-hash other-user-id]
  {"promoção" [(format update-sql "mfa_credential_id = ?") (UUID/randomUUID) token-hash]
   "troca de sujeito" [(format update-sql "user_id = ?") other-user-id token-hash]
   "troca de realm" [(format update-sql "realm_id = ?") (UUID/randomUUID) token-hash]
   "troca de hash" [(format update-sql "token_hash = ?") (new-hash) token-hash]
   "prazo absoluto" [(format update-sql "absolute_expires_at = absolute_expires_at + interval '1 hour'") token-hash]
   "criação" [(format update-sql "created_at = created_at - interval '1 hour'") token-hash]})

(deftest password-login-and-normal-touch-stay-eligible
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id email] [token] :tokens} (it/account-fixture! admin-ds runtime-ds "Toque")
          before (row token)]
      (is (db/ready? runtime-ds))
      (is (nil? (:mfa_credential_id before)) "sessão de senha")
      (is (= email (:email (auth/session-user runtime-ds realm-id token))))
      (let [after (row token)]
        (is (not= (:version before) (:version after)) "o toque grava")
        (is (.after ^java.sql.Timestamp (:last_seen_at after) (:last_seen_at before)))
        (is (= (:absolute_expires_at before) (:absolute_expires_at after)))))))

(deftest runtime-cannot-promote-rebind-or-extend
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id] [token] :tokens} (it/account-fixture! admin-ds runtime-ds "Recusa")
          token-hash (it/token-hash token)
          before (row token)]
      (testing "coluna sem privilégio"
        (doseq [[label statement] (rebindings token-hash (UUID/randomUUID))]
          (is (= "42501" (first (refusal runtime-ds statement))) label))
        (is (= "42501" (first (refusal runtime-ds
                                       [(str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, "
                                             "mfa_credential_id, idle_expires_at, absolute_expires_at) VALUES "
                                             "(?, ?, ?, ?, " idle-limit ", " absolute-limit ")")
                                        (new-hash) realm-id user-id (UUID/randomUUID)])))
            "sessão nova com fator"))
      (testing "coluna com privilégio, fora do toque normal"
        (doseq [[label statement] (abnormal-touches token-hash)]
          (is (refused? (refusal runtime-ds statement) "só o toque normal") label)))
      (testing "prazo de sessão nova"
        (doseq [[label statement] (excessive-deadlines realm-id user-id)]
          (is (refused? (refusal runtime-ds statement) "prazo acima do limite") label)))
      (is (= before (row token))))))

(deftest expired-session-is-not-revived-and-the-owner-keeps-fixtures
  (with-open [admin-ds (db/datasource :admin)
              migration-ds (db/datasource :migration)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] [idle absolute] :tokens} (it/account-fixture! admin-ds runtime-ds "Vencida")]
      (doseq [[column token] [[:idle idle] [:absolute absolute]]]
        (it/expire-session! column token)
        (let [before (row token)]
          (is (zero? (changed runtime-ds [touch (it/token-hash token)])) (str column ": toque direto"))
          (is (nil? (auth/session-user runtime-ds realm-id token)) (str column ": leitura"))
          (is (= before (row token)) (str column ": intacta"))))
      (testing "o dono da tabela ajusta a fixture"
        (is (= 1 (changed migration-ds
                          [(format update-sql "idle_expires_at = statement_timestamp() + interval '1 minute'")
                           (it/token-hash idle)])))
        (is (some? (auth/session-user runtime-ds realm-id idle)))))))

(defn wait-until [condition]
  (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/MILLISECONDS 2000))]
    (loop []
      (cond
        (condition) true
        (>= (System/nanoTime) deadline) false
        :else (do (Thread/sleep 10) (recur))))))

(defn- valid? [token]
  (:valid (first (it/independent-query
                  (str "SELECT LEAST(idle_expires_at, absolute_expires_at) > clock_timestamp() AS valid "
                       "FROM realm_sessions WHERE token_hash = ?")
                  (it/token-hash token)))))

(defn blocking? [holder-pid]
  (boolean (seq (it/independent-query "SELECT pid FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))"
                                      holder-pid))))

;; A trava é só da linha, não a do realm: o statement_timestamp() do toque fica anterior ao vencimento e o WHERE de
;; touch-session aceita a sessão. Só a guarda, depois da espera, a recusa. A espera cabe no lock_timeout de 2 s.
(deftest session-expiring-while-waiting-for-the-row-is-not-touched
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] [idle absolute] :tokens} (it/account-fixture! admin-ds runtime-ds "Fila")
          soon "clock_timestamp() + interval '1 second'"]
      (doseq [[label token assignment]
              [["ociosa" idle (str "idle_expires_at = " soon)]
               ["absoluta" absolute (str "idle_expires_at = " soon ", absolute_expires_at = " soon)]]]
        (with-open [holder (superuser)]
          (.setAutoCommit holder false)
          (let [holder-pid (:pid (jdbc/execute-one! holder ["SELECT pg_backend_pid() AS pid"] options))]
            (it/independent-query (format update-sql assignment) (it/token-hash token))
            (let [before (row token)]
              (jdbc/execute! holder ["SELECT 1 FROM realm_sessions WHERE token_hash = ? FOR UPDATE"
                                     (it/token-hash token)])
              (let [reader (future (auth/session-user runtime-ds realm-id token))]
                (try
                  (is (wait-until #(blocking? holder-pid)) (str label ": o toque espera a linha"))
                  (is (valid? token) (str label ": a espera começou antes do vencimento"))
                  (is (wait-until #(not (valid? token))) label)
                  (is (blocking? holder-pid) (str label ": segue na fila depois de vencer"))
                  (finally (.rollback holder)))
                (is (nil? (deref reader 5000 ::timeout)) (str label ": não é renovada"))
                (is (= before (row token)) (str label ": intacta"))))))))))

(deftest the-guard-survives-a-regrant-of-the-old-matrix
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (superuser)]
    (let [{:keys [realm-id user-id] [token] :tokens} (it/account-fixture! admin-ds runtime-ds "Regrant")
          other (:id (auth/provision! admin-ds realm-id (str "outra-" (UUID/randomUUID) "@example.test")
                                      (.toCharArray (str "Synthetic-other-" (UUID/randomUUID)))))
          token-hash (it/token-hash token)
          before (row token)]
      (jdbc/with-transaction [tx root {:rollback-only true}]
        (jdbc/execute! tx ["GRANT SELECT, INSERT, UPDATE, DELETE ON realm_sessions TO idp_runtime"])
        (testing "o papel assumido conta, mesmo com conexão de superusuário e em modo de réplica"
          (jdbc/execute! tx ["SET LOCAL session_replication_role = replica"])
          (jdbc/execute! tx ["SET LOCAL ROLE idp_runtime"])
          (is (refused? (refusal-in tx (get (rebindings token-hash other) "promoção")) "só o toque normal"))
          (jdbc/execute! tx ["RESET ROLE"])
          (jdbc/execute! tx ["SET LOCAL session_replication_role = origin"]))
        (jdbc/execute! tx ["SET LOCAL SESSION AUTHORIZATION idp_runtime"])
        (is (false? (db/ready? tx)) "concessão ampla não fica pronta")
        (doseq [[label statement] (merge (rebindings token-hash other) (abnormal-touches token-hash))]
          (is (refused? (refusal-in tx statement) "só o toque normal") label))
        (doseq [[label statement] (excessive-deadlines realm-id user-id)]
          (is (refused? (refusal-in tx statement) "prazo acima do limite") label))
        (is (refused? (refusal-in tx [(str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, "
                                           "mfa_credential_id, idle_expires_at, absolute_expires_at) VALUES "
                                           "(?, ?, ?, ?, " idle-limit ", " absolute-limit ")")
                                      (new-hash) realm-id user-id (UUID/randomUUID)])
                      "não atribui fator"))
        (is (= {:same true :during true}
               (jdbc/execute-one! tx
                                  [(str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, created_at, "
                                        "last_seen_at, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, "
                                        "'2000-01-01', '2001-01-01', " idle-limit ", " absolute-limit ") "
                                        "RETURNING created_at = last_seen_at AS same, "
                                        "created_at BETWEEN statement_timestamp() AND clock_timestamp() AS during")
                                   (new-hash) realm-id user-id]
                                  options))
            "os instantes de criação são do servidor")
        (is (= 1 (changed tx [touch token-hash])) "o toque normal segue valendo"))
      (is (= before (row token)) "a transação foi revertida")
      (is (db/ready? runtime-ds)))))

(deftest definer-of-the-table-owner-does-not-lend-the-exemption
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (superuser)]
    (let [{[token] :tokens} (it/account-fixture! admin-ds runtime-ds "Definer")]
      (jdbc/with-transaction [tx root {:rollback-only true}]
        (jdbc/execute! tx ["SET LOCAL ROLE idp_migrator"])
        (jdbc/execute! tx [(str "CREATE FUNCTION public.fixture_promote_session(p bytea) RETURNS void "
                                "LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ "
                                "UPDATE realm_sessions SET mfa_credential_id = gen_random_uuid() "
                                "WHERE token_hash = p $$")])
        (jdbc/execute! tx ["RESET ROLE"])
        (jdbc/execute! tx ["SET LOCAL SESSION AUTHORIZATION idp_runtime"])
        (is (refused? (refusal-in tx ["SELECT public.fixture_promote_session(?)" (it/token-hash token)])
                      "só o toque normal")))
      (is (nil? (:mfa_credential_id (row token)))))))

(deftest grants-remove-the-old-broad-privileges-and-refuse-third-party-excess
  (with-open [root (superuser)]
    (let [grants [(slurp "test/fixtures/grants.sql")]
          as-runtime "SET LOCAL SESSION AUTHORIZATION idp_runtime"]
      (jdbc/with-transaction [tx root {:rollback-only true}]
        (testing "base antiga, matriz aplicada e reaplicada"
          (jdbc/execute! tx ["GRANT SELECT, INSERT, UPDATE, DELETE ON realm_sessions TO idp_runtime"])
          (jdbc/execute! tx grants)
          (jdbc/execute! tx grants)
          (is (= {:ins false :upd false}
                 (jdbc/execute-one! tx
                                    [(str "SELECT has_table_privilege('idp_runtime', 'public.realm_sessions', "
                                          "'INSERT') AS ins, has_table_privilege('idp_runtime', "
                                          "'public.realm_sessions', 'UPDATE') AS upd")]
                                    options)))
          (jdbc/execute! tx ["SAVEPOINT pronta"])
          (jdbc/execute! tx [as-runtime])
          (is (true? (db/ready? tx)))
          (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT pronta"]))
        (testing "guarda desligada tira a prontidão"
          (jdbc/execute! tx ["SAVEPOINT guarda"])
          (jdbc/execute! tx ["ALTER TABLE public.realm_sessions DISABLE TRIGGER realm_sessions_guard"])
          (jdbc/execute! tx [as-runtime])
          (is (false? (db/ready? tx)))
          (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT guarda"]))
        ;; A escrita a PUBLIC alcança também o emissor por asserção, que a matriz confere antes da sessão.
        (doseq [[label runtime-ready? expected statements]
                [["escrita a PUBLIC" false "emissor-e-tabela"
                  ["GRANT UPDATE (user_id) ON realm_sessions TO PUBLIC"]]
                 ["provisionador insere" true "sessao" ["GRANT INSERT ON realm_sessions TO idp_admin"]]
                 ["gatilho ao runtime" false "sessao" ["GRANT TRIGGER ON realm_sessions TO idp_runtime"]]
                 ["assumível pelo runtime sem herança" false "sessao"
                  ["CREATE ROLE fixture_session_writer NOLOGIN"
                   "GRANT UPDATE (user_id) ON realm_sessions TO fixture_session_writer"
                   "GRANT fixture_session_writer TO idp_runtime WITH INHERIT FALSE, SET TRUE"]]]]
          (testing label
            (jdbc/execute! tx ["SAVEPOINT excesso"])
            (doseq [statement statements]
              (jdbc/execute! tx [statement]))
            ;; A falha mostra só a categoria e o SQLSTATE, nunca a mensagem do banco.
            (let [[state message :as result] (refusal-in tx grants)
                  line (first (str/split-lines (str message)))
                  category (cond
                             (nil? result) "sem-recusa"
                             (not= "42501" state) "estado-diferente"
                             (and (str/starts-with? line "ERROR: grants: emissor por asserção: ")
                                  (str/includes? line "alcança a tabela realm_sessions")) "emissor-e-tabela"
                             (refused? result "grants: sessão") "sessao"
                             :else "outro")]
              (is (true? (= expected category)) (str "categoria=" category " sqlstate=" state)))
            (jdbc/execute! tx [as-runtime])
            (is (= runtime-ready? (db/ready? tx)))
            (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT excesso"])))))))
