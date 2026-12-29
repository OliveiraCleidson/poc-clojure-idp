(ns poc-idp.mfa-factor-test
  "V029: fator vigente, cota do TOTP e sessão forte publicada só pelo verificador, em conexão própria."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.session-guard-test :as guard])
  (:import [java.security SecureRandom]
           [java.util Base64 UUID]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})

(def legacy-insert
  "O INSERT do login anterior (auth/issue-session!), sem a trava do realm."
  (str "INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) "
       "SELECT ?, ?, u.id, statement_timestamp() + interval '30 minutes', statement_timestamp() + interval '8 hours' "
       "FROM realm_users u WHERE u.realm_id = ? AND u.id = ? AND u.active = TRUE AND u.auth_epoch = ? "
       "RETURNING token_hash"))

(defn random-bytes [n]
  (let [out (byte-array n)]
    (.nextBytes (SecureRandom.) out)
    out))

(defn new-token []
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) (random-bytes 32)))

(defn account!
  "Conta sintética com duas sessões de senha e as gerações que a prova de senha observou."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds label)]
    (merge account
           (first (it/independent-query
                   (str "SELECT u.auth_epoch, r.session_epoch FROM realm_users u JOIN realms r ON r.id = u.realm_id "
                        "WHERE u.realm_id = ? AND u.id = ?")
                   realm-id user-id)))))

(defn confirm-factor!
  "Fixture de manutenção, só para conta sintética; não há função que semeie fator. A cifra é aleatória: o banco não a
  abre. Devolve a versão."
  [connectable {:keys [realm-id user-id]}]
  (let [credential (UUID/randomUUID)]
    (is (= 1 (guard/changed
              connectable
              [(str "INSERT INTO mfa_factors (realm_id, user_id, credential_id, cipher_version, nonce, ciphertext) "
                    "SELECT u.realm_id, u.id, ?, 1, ?, ? FROM realm_users u "
                    "WHERE u.realm_id = ? AND u.id = ? AND u.email LIKE '%@example.test'")
               credential (random-bytes 12) (random-bytes 48) realm-id user-id])))
    credential))

(defn- enrolled!
  "Conta com sessões de senha anteriores à confirmação do fator."
  [admin-ds runtime-ds label]
  (let [account (account! admin-ds runtime-ds label)]
    (with-open [root (guard/superuser)]
      (assoc account :credential (confirm-factor! root account)))))

(defn factor [{:keys [realm-id user-id]}]
  (first (it/independent-query
          "SELECT credential_id, last_step, attempts FROM mfa_factors WHERE realm_id = ? AND user_id = ?"
          realm-id user-id)))

(defn sessions
  "Sessões da conta: versão do fator e hash em hexadecimal."
  [{:keys [realm-id user-id]}]
  (it/independent-query
   (str "SELECT mfa_credential_id, encode(token_hash, 'hex') AS token FROM realm_sessions "
        "WHERE realm_id = ? AND user_id = ? ORDER BY 2")
   realm-id user-id))

(defn strong-sessions [account]
  (filterv :mfa_credential_id (sessions account)))

(defn- password-attempts [{:keys [realm-id email]}]
  (:attempts (first (it/independent-query "SELECT attempts FROM login_attempts WHERE realm_id = ? AND email = ?"
                                          realm-id email))))

(defn steady-step
  "Passo atual pela hora do banco, com folga na janela para o passo anterior não envelhecer durante o teste."
  []
  (let [{:keys [step left]} (first (it/independent-query
                                    (str "SELECT floor(extract(epoch FROM t) / 30)::bigint AS step, "
                                         "(30 - mod(extract(epoch FROM t), 30))::float8 AS left "
                                         "FROM (SELECT clock_timestamp() AS t) AS now")))]
    (if (< left 8.0)
      (do (Thread/sleep (long (+ 200 (* 1000 left)))) (recur))
      step)))

(defn- challenge-statement [{:keys [realm-id user-id auth_epoch session_epoch]}]
  ["SELECT * FROM idp_api.mfa_challenge(?, ?, ?, ?)" realm-id user-id auth_epoch session_epoch])

(defn challenge [connectable account]
  (jdbc/execute-one! connectable (challenge-statement account) options))

(defn- publish-statement [{:keys [realm-id user-id auth_epoch session_epoch]} credential step token-hash]
  ["SELECT idp_api.publish_mfa_session(?, ?, ?, ?, ?, ?, ?) AS published"
   realm-id user-id credential step auth_epoch session_epoch token-hash])

(defn publish [connectable account credential step token-hash]
  (:published (jdbc/execute-one! connectable (publish-statement account credential step token-hash) options)))

(defn- bound-statement
  "A publicação vinculada (V030) com pedido, cookie e tentativa que não existem: serve para privilégio e guarda."
  [{:keys [realm-id user-id auth_epoch session_epoch]} credential step token-hash]
  ["SELECT idp_api.publish_bound_mfa_session(?, ?, ?, ?, ?, ?, ?, gen_random_uuid(), ?, gen_random_uuid())"
   realm-id user-id credential step auth_epoch session_epoch token-hash (byte-array 32)])

(defn while-held
  "Executa held! numa transação de holder e, antes de confirmá-la, parte attempt! e confere que ele espera por ela.
  Devolve os dois resultados e a hora do banco imediatamente antes da confirmação. Serve também à ativação de política,
  depois."
  [holder held! attempt!]
  (.setAutoCommit holder false)
  (let [pid (:pid (jdbc/execute-one! holder ["SELECT pg_backend_pid() AS pid"] options))
        held (held! holder)
        attempt (future (attempt!))
        released (try
                   (is (guard/wait-until #(guard/blocking? pid)) "a segunda conexão espera a primeira")
                   (:instant (jdbc/execute-one! holder ["SELECT clock_timestamp() AS instant"] options))
                   (finally (.commit holder)))]
    [held (deref attempt 5000 ::timeout) released]))

(deftest the-same-step-on-two-connections-publishes-one-new-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              first-ds (db/datasource :mfa)
              second-ds (db/datasource :mfa)]
    (let [{:keys [realm-id email credential] [weak] :tokens :as account} (enrolled! admin-ds runtime-ds "Passo")
          before (mapv guard/row (:tokens account))
          winner (new-token)
          step (steady-step)]
      (testing "o hash de uma sessão existente não a promove nem consome o passo"
        (let [[state message] (guard/refusal first-ds (publish-statement account credential step
                                                                         (it/token-hash weak)))]
          (is (= "23505" state))
          (is (re-find #"escrita recusada por realm_sessions_pkey" (str message)))
          (is (not (re-find #"token_hash\)=" (str message))) "sem o hash na mensagem"))
        (is (nil? (:last_step (factor account)))))
      (with-open [holder (.getConnection first-ds)]
        (let [[published repeated] (while-held holder
                                               #(publish % account credential step (it/token-hash winner))
                                               #(publish second-ds account credential step (it/token-hash (new-token))))]
          (is (= [true false] [published repeated]))))
      (is (= [credential] (mapv :mfa_credential_id (strong-sessions account))))
      (is (= before (mapv guard/row (:tokens account))) "as sessões de senha não mudam")
      (is (= step (:last_step (factor account))))
      (is (= {:same true :idle true :absolute true}
             (first (it/independent-query
                     (str "SELECT created_at = last_seen_at AS same, "
                          "idle_expires_at - created_at <= interval '30 minutes' AS idle, "
                          "absolute_expires_at - created_at <= interval '8 hours' AS absolute "
                          "FROM realm_sessions WHERE token_hash = ?")
                     (it/token-hash winner)))))
      (is (= email (:email (auth/session-user runtime-ds realm-id winner))) "a sessão forte segue o toque normal")
      (is (false? (publish second-ds account credential step (it/token-hash (new-token)))) "repetição")
      (is (false? (publish second-ds account credential (dec step) (it/token-hash (new-token))))
          "o passo não volta"))))

(deftest stale-version-epoch-step-and-account-are-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [realm-id user-id credential] :as account} (enrolled! admin-ds runtime-ds "Versao")
          step (steady-step)
          attempt #(publish verifier-ds %1 %2 %3 (it/token-hash (new-token)))]
      (doseq [[label stale-account stale-credential stale-step]
              [["passo antigo" account credential (- step 3)]
               ["passo futuro" account credential (+ step 2)]
               ["outra versão" account (UUID/randomUUID) step]
               ["geração da conta" (update account :auth_epoch inc) credential step]
               ["geração do realm" (update account :session_epoch inc) credential step]]]
        (is (false? (attempt stale-account stale-credential stale-step)) label))
      (is (nil? (:challenge_credential (challenge verifier-ds (update account :auth_epoch inc)))))
      (is (nil? (:challenge_credential (challenge verifier-ds (update account :session_epoch inc)))))
      (is (= {:last_step nil :attempts 0} (select-keys (factor account) [:last_step :attempts])))
      (testing "conta ou realm inativo"
        (doseq [[label break restore]
                [["conta"
                  ["UPDATE realm_users SET active = FALSE, suspension_protection = 'operator_required' WHERE id = ?"
                   user-id]
                  ["UPDATE realm_users SET active = TRUE, suspension_protection = NULL WHERE id = ?" user-id]]
                 ["realm"
                  ["UPDATE realms SET active = FALSE WHERE id = ?" realm-id]
                  ["UPDATE realms SET active = TRUE WHERE id = ?" realm-id]]]]
          (jdbc/execute! root break)
          (is (nil? (:challenge_credential (challenge verifier-ds account))) label)
          (is (false? (attempt account credential step)) label)
          (jdbc/execute! root restore)))
      (testing "a versão é imutável, inclusive para o dono"
        (is (guard/refused? (guard/refusal migration-ds ["UPDATE mfa_factors SET credential_id = ? WHERE user_id = ?"
                                                         (UUID/randomUUID) user-id])
                            "a versão do fator é imutável")))
      (testing "o passo anterior vale uma vez, e a troca do fator encerra as sessões da versão antiga"
        (is (true? (attempt account credential (dec step))))
        (is (= 1 (count (strong-sessions account))))
        (is (= 1 (guard/changed root ["DELETE FROM mfa_factors WHERE realm_id = ? AND user_id = ?"
                                      realm-id user-id])))
        (is (empty? (strong-sessions account)))
        (let [current (confirm-factor! root account)]
          (is (false? (attempt account credential step)) "versão antiga")
          (is (true? (attempt account current step))))))))

(deftest the-totp-quota-is-separate-bounded-and-serialized
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              first-ds (db/datasource :mfa)
              second-ds (db/datasource :mfa)
              root (guard/superuser)]
    (testing "conta sem fator não recebe nem gasta nada"
      (let [plain (account! admin-ds runtime-ds "Sem fator")]
        (is (every? nil? (vals (challenge first-ds plain))))
        (is (nil? (factor plain)))))
    (let [{:keys [realm-id user-id email password credential] :as account} (enrolled! admin-ds runtime-ds "Cota")
          password-before (password-attempts account)]
      (auth/authenticate! runtime-ds realm-id email (.toCharArray ^String password))
      (is (zero? (:attempts (factor account))) "a senha não gasta a cota do fator")
      (dotimes [attempt 5]
        (let [answer (challenge first-ds account)]
          (is (= credential (:challenge_credential answer)) attempt)
          (is (= [1 12 48] [(int (:challenge_version answer)) (alength ^bytes (:challenge_nonce answer))
                            (alength ^bytes (:challenge_ciphertext answer))]))))
      (is (every? nil? (vals (challenge first-ds account))) "sexta tentativa")
      (is (= 5 (:attempts (factor account))))
      (is (= (inc password-before) (password-attempts account)) "o desafio não gasta a cota de senha")
      (testing "janela limitada"
        (jdbc/execute! root ["UPDATE mfa_factors SET window_started_at = clock_timestamp() - interval '16 minutes' WHERE user_id = ?"
                             user-id])
        (is (= credential (:challenge_credential (challenge first-ds account))))
        (is (= 1 (:attempts (factor account)))))
      (testing "a última tentativa não serve duas conexões"
        (jdbc/execute! root ["UPDATE mfa_factors SET attempts = 4 WHERE user_id = ?" user-id])
        (with-open [holder (.getConnection first-ds)]
          (let [[granted denied] (while-held holder #(challenge % account) #(challenge second-ds account))]
            (is (= credential (:challenge_credential granted)))
            (is (every? nil? (vals denied)))))
        (is (= 5 (:attempts (factor account))))))))

(deftest a-protected-account-gets-no-password-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)
              root (guard/superuser)]
    (let [{:keys [realm-id user-id auth_epoch session_epoch] :as account} (enrolled! admin-ds runtime-ds "Titular")
          insert (fn [] [legacy-insert (it/token-hash (new-token)) realm-id realm-id user-id auth_epoch])
          before (count (sessions account))]
      (is (= :account-unavailable
             (try (auth/issue-session! runtime-ds realm-id user-id session_epoch auth_epoch)
                  nil
                  (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
      (is (nil? (jdbc/execute-one! runtime-ds (insert))) "binário anterior")
      (testing "concessão ampla antiga não abre a recusa"
        (jdbc/with-transaction [tx root {:rollback-only true}]
          (jdbc/execute! tx ["GRANT SELECT, INSERT, UPDATE ON realm_sessions TO idp_runtime"])
          (jdbc/execute! tx ["SET LOCAL SESSION AUTHORIZATION idp_runtime"])
          (is (nil? (jdbc/execute-one! tx (insert))))))
      (testing "fora de READ COMMITTED a sessão de senha é recusada"
        (jdbc/with-transaction [tx runtime-ds {:isolation :repeatable-read :rollback-only true}]
          (is (= "25000" (first (guard/refusal tx (insert)))))))
      (is (= before (count (sessions account))))
      (is (some? (jdbc/execute-one! migration-ds (insert))) "o dono da tabela mantém a fixture"))))

;; A confirmação segura a trava do realm, grava o fator e remove as sessões fracas. O login que já esperava não pode
;; usar o que viu antes da espera.
(deftest a-password-login-waiting-for-the-confirmation-is-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (doseq [[label attempt! refused]
            [["INSERT anterior, sem trava própria"
              (fn [{:keys [realm-id user-id auth_epoch]}]
                (jdbc/execute-one! runtime-ds [legacy-insert (it/token-hash (new-token)) realm-id realm-id user-id
                                               auth_epoch]))
              nil]
             ["login atual, que trava o realm antes"
              (fn [{:keys [realm-id user-id auth_epoch session_epoch]}]
                (try (auth/issue-session! runtime-ds realm-id user-id session_epoch auth_epoch)
                     (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
              :account-unavailable]]]
      (testing label
        (let [{:keys [realm-id user-id] :as account} (account! admin-ds runtime-ds "Confirmação")]
          (is (= 2 (count (sessions account))))
          (with-open [root (guard/superuser)]
            (is (= refused
                   (second (while-held
                            root
                            (fn [tx]
                              (auth/lock-realm! tx realm-id)
                              (confirm-factor! tx account)
                              (jdbc/execute! tx [(str "DELETE FROM realm_sessions WHERE realm_id = ? AND user_id = ? "
                                                      "AND mfa_credential_id IS NULL")
                                                 realm-id user-id]))
                            #(attempt! account))))))
          (is (empty? (sessions account))))))))

;; A transação do login começa antes da espera: o instante gravado tem de ser o de depois dela.
(deftest the-session-instant-is-read-after-the-wait
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (guard/superuser)]
    (let [{:keys [realm-id user-id auth_epoch]} (account! admin-ds runtime-ds "Instante")
          token-hash (it/token-hash (new-token))
          [_ _ released] (while-held
                          root
                          #(auth/lock-realm! % realm-id)
                          #(jdbc/execute-one! runtime-ds [legacy-insert token-hash realm-id realm-id user-id
                                                          auth_epoch]))]
      (is (= {:same true :after true}
             (first (it/independent-query
                     (str "SELECT created_at = last_seen_at AS same, created_at > ? AS after "
                          "FROM realm_sessions WHERE token_hash = ?")
                     released token-hash)))))))

(deftest web-operator-and-verifier-stay-separate
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)]
    (let [{:keys [realm-id user-id credential] :as account} (enrolled! admin-ds runtime-ds "Separacao")
          factor-read ["SELECT ciphertext FROM public.mfa_factors"]
          policy ["SELECT public.mfa_session_required(?, ?)" realm-id user-id]]
      (doseq [[label connectable statements]
              [["web" runtime-ds [factor-read policy (challenge-statement account)
                                  (publish-statement account credential 1 (byte-array 32))
                                  (bound-statement account credential 1 (byte-array 32))]]
               ["operador" operator-ds [factor-read policy (challenge-statement account)
                                        (bound-statement account credential 1 (byte-array 32))]]
               ["verificador" verifier-ds
                [factor-read policy
                 ["SELECT user_id FROM public.mfa_factors"]
                 ["SELECT token_hash FROM public.realm_sessions"]
                 ["SELECT password_hash FROM public.realm_users"]
                 ["SELECT idp_api.bind_oauth_login_session(?, gen_random_uuid(), ?, gen_random_uuid(), ?)"
                  realm-id (byte-array 32) (byte-array 32)]
                 [legacy-insert (byte-array 32) realm-id realm-id user-id 0]
                 ["SET ROLE idp_runtime"]
                 ["SET ROLE idp_api_owner"]
                 ["SELECT * FROM idp_api.logout_all(?, 'x', gen_random_uuid())" realm-id]]]]
              statement statements]
        (is (= "42501" (first (guard/refusal connectable statement))) (str label ": " (first statement))))
      (with-open [connection (.getConnection verifier-ds)]
        (is (nil? (db/parameter-exposure connection)) "parâmetros do verificador fora do log"))
      (is (db/ready? runtime-ds)))))

(deftest excess-around-the-verifier-is-refused-and-never-publishes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (guard/superuser)]
    (let [{:keys [credential] :as account} (enrolled! admin-ds runtime-ds "Excesso")
          grants [(slurp "test/fixtures/grants.sql")]
          boundary [(re-find #"(?s)-- >>> fronteira idp_api.*?-- <<< fronteira idp_api"
                             (slurp (io/resource "migrations/V006__realm_administrators.sql")))]
          signature "idp_api.publish_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea)"
          bound (str "idp_api.publish_bound_mfa_session("
                     "uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid)")
          as-runtime ["SET LOCAL SESSION AUTHORIZATION idp_runtime"]
          step (steady-step)]
      (jdbc/with-transaction [tx root {:rollback-only true}]
        (testing "a matriz e a fronteira aceitam o estado instalado"
          (is (nil? (guard/refusal-in tx grants)))
          (is (nil? (guard/refusal-in tx boundary))))
        (doseq [[label statement finding web-ready?]
                [["só ADMIN no vínculo do login" "GRANT idp_mfa_verifier TO idp_mfa_login WITH ADMIN OPTION"
                  "verificador com ADMIN" true]
                 ["web com papel do verificador" "GRANT idp_mfa_verifier TO idp_runtime" "acumula papel" false]
                 ["fator à web" "GRANT SELECT (ciphertext) ON mfa_factors TO idp_runtime" "fator" false]
                 ["tabela ao verificador" "GRANT SELECT ON realm_users TO idp_mfa_verifier" "acesso direto" true]
                 ["publicação à web" (str "GRANT EXECUTE ON FUNCTION " signature " TO idp_runtime")
                  "publish_mfa_session" false]
                 ["publicação vinculada à web" (str "GRANT EXECUTE ON FUNCTION " bound " TO idp_runtime")
                  "publish_bound_mfa_session" false]]]
          (testing label
            (jdbc/execute! tx ["SAVEPOINT excesso"])
            (jdbc/execute! tx [statement])
            (is (guard/refused? (guard/refusal-in tx grants) "grants: verificador"))
            (is (guard/refused? (guard/refusal-in tx boundary) finding))
            (jdbc/execute! tx as-runtime)
            (is (= web-ready? (db/ready? tx)))
            (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT excesso"])))
        (testing "com EXECUTE indevido, a guarda ainda impede a web de publicar, também pela entrada vinculada"
          (jdbc/execute! tx [(str "GRANT EXECUTE ON FUNCTION " signature " TO idp_runtime")])
          (jdbc/execute! tx [(str "GRANT EXECUTE ON FUNCTION " bound " TO idp_runtime")])
          (jdbc/execute! tx as-runtime)
          (doseq [statement [(publish-statement account credential step (it/token-hash (new-token)))
                             (bound-statement account credential step (it/token-hash (new-token)))]]
            (is (guard/refused? (guard/refusal-in tx statement) "não atribui fator")))))
      (is (empty? (strong-sessions account)))
      (is (nil? (:last_step (factor account)))))))
