(ns poc-idp.recovery-test
  "AUTH-03/04, etapa A: pedido e consumo no handler real; reserva, preparo e conclusão pelas funções do emissor, sem
  SMTP. O código é sintético: a derivação é da etapa B. Código, senha, hash e endereço não entram em asserção que os
  imprima."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.protection-test :as protection]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.security SecureRandom]
           [java.sql Connection]
           [java.util Base64 UUID]
           [java.util.concurrent CountDownLatch TimeUnit]))

(defn holds
  "Confere sem levar os valores comparados ao relatório."
  [ok? label]
  (is ok? label))

(def ^:private root! it/independent-query)

(defn- clean! []
  (root! "DELETE FROM password_recoveries"))

(defn- synthetic-code
  "Formato do contrato: localizador da emissão e 32 bytes em base64url no lugar do HMAC da etapa B."
  [recovery]
  (let [mac (byte-array 32)]
    (.nextBytes (SecureRandom.) mac)
    (str "v1." (str/replace (str recovery) "-" "") "." (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) mac))))

(defn new-secret []
  (str "Synthetic-new-" (UUID/randomUUID) "!"))

(defn- encode [pairs]
  (str/join "&" (for [[k v] pairs]
                  (str (URLEncoder/encode ^String k "UTF-8") "=" (URLEncoder/encode ^String v "UTF-8")))))

(defn- post
  ([app realm action pairs] (post app realm action pairs {}))
  ([app realm action pairs options]
   (let [{:keys [csrf request-origin method]} (merge {:csrf "synthetic-csrf" :request-origin d/origin :method :post}
                                                     options)]
     (app {:request-method method
           :uri (str "/realms/" realm "/" action)
           :headers (cond-> {"content-type" "application/x-www-form-urlencoded"}
                      csrf (assoc "cookie" (str "idp_csrf_" realm "=" csrf))
                      request-origin (assoc "origin" request-origin))
           :body (ByteArrayInputStream. (.getBytes ^String (encode pairs) "UTF-8"))}))))

(defn ask [app realm email]
  (post app realm "recovery" [["csrf" "synthetic-csrf"] ["email" email]]))

(defn consume
  ([app realm code new-password] (consume app realm code new-password []))
  ([app realm code new-password extra]
   (post app realm "recovery-consume"
         (into [["csrf" "synthetic-csrf"] ["code" code] ["new_password" new-password]] extra))))

(defn- shape
  "Resposta sem a correlação, que muda a cada pedido."
  [response]
  [(:status response) (:body response) (dissoc (:headers response) "x-correlation-id")])

(defn- address-key [{:keys [realm email]}]
  (it/token-hash (str realm ":" email)))

(defn rows-of [{:keys [realm] :as account}]
  (root! "SELECT recovery_id, user_id, status, attempts, verifications, verified_at, consumed_at, digest, expires_at, last_outcome FROM password_recoveries WHERE realm_id = ? AND address_key = ? ORDER BY created_at, recovery_id"
         realm (address-key account)))

(defn- recovery-row [recovery]
  (first (root! "SELECT status, attempts, verifications, verified_at, consumed_at, digest, expires_at <= clock_timestamp() AS expired, EXTRACT(EPOCH FROM next_attempt_at - clock_timestamp())::int AS due_in, attempt_id, last_outcome FROM password_recoveries WHERE recovery_id = ?"
                recovery)))

(defn snapshot
  "Conta, geração, sessões com os prazos e auditoria."
  [{:keys [realm id]}]
  {:account (first (root! "SELECT active, auth_epoch, password_hash FROM realm_users WHERE realm_id = ? AND id = ?" realm id))
   :sessions (root! "SELECT encode(token_hash, 'hex') AS token, last_seen_at, idle_expires_at, absolute_expires_at FROM realm_sessions WHERE realm_id = ? AND user_id = ? ORDER BY 1"
                    realm id)
   :events (:total (first (root! "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND user_id = ?" realm id)))})

(defn- recovery-events [{:keys [realm id]}]
  (root! "SELECT actor_user_id, actor_role, connection_role, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'recover_password' ORDER BY occurred_at"
         realm id))

(defn- attempt-row [{:keys [realm email]}]
  (first (root! "SELECT attempts, window_started_at FROM login_attempts WHERE realm_id = ? AND email = ?" realm email)))

(defn- used-attempts!
  "Janela de login em andamento, para qualquer escrita nela aparecer."
  [{:keys [realm email]}]
  (root! "DELETE FROM login_attempts WHERE realm_id = ? AND email = ?" realm email)
  (root! "INSERT INTO login_attempts (realm_id, email, attempts, window_started_at) VALUES (?, ?, 3, statement_timestamp() - interval '5 minutes')"
         realm email))

(defn signs-in? [runtime-ds {:keys [realm email]} password]
  (boolean (auth/authenticate! runtime-ds realm email (.toCharArray ^String password))))

(defn world!
  "Realm A com duas contas; realm B com o mesmo e-mail e a mesma senha da ana. Uma sessão para cada."
  [admin-ds runtime-ds label]
  (clean!)
  (let [suffix (str (UUID/randomUUID))
        a (:id (realms/create! admin-ds (str label " A " suffix)))
        b (:id (realms/create! admin-ds (str label " B " suffix)))
        ana (d/account! admin-ds a "ana")
        bruno (d/account! admin-ds a "bruno")
        ana-b (assoc ana :realm b
                     :id (:id (auth/provision! admin-ds b (:email ana) (.toCharArray ^String (:password ana)))))
        with-token #(assoc % :token (d/login runtime-ds %))]
    {:a a :b b :ana (with-token ana) :bruno (with-token bruno) :ana-b (with-token ana-b)}))

;; --- emissor, sem SMTP ---------------------------------------------------------

(defn- claim! [issuer]
  (first (d/query issuer "SELECT * FROM idp_api.claim_password_recovery()")))

(defn- prepare! [issuer {:keys [claim_recovery claim_attempt]} code]
  (first (d/query issuer "SELECT * FROM idp_api.prepare_password_recovery(?, ?, ?)"
                  claim_recovery claim_attempt (it/token-hash code))))

(defn- finish! [issuer {:keys [claim_recovery claim_attempt]} outcome]
  (:finish (first (d/query issuer "SELECT idp_api.finish_password_recovery(?, ?, ?, NULL, NULL) AS finish"
                           claim_recovery claim_attempt outcome))))

(defn- issue!
  "Pede, reserva, prepara e conclui uma emissão da conta; devolve a reserva com o código."
  [runtime-ds issuer {:keys [realm email]}]
  (auth/request-recovery! runtime-ds realm email)
  (let [claimed (claim! issuer)
        code (synthetic-code (:claim_recovery claimed))]
    (holds (= "ready" (:prepare_status (prepare! issuer claimed code))) "preparo da emissão sintética")
    (holds (= "recorded" (finish! issuer claimed "accepted")) "conclusão da emissão sintética")
    (assoc claimed :code code)))

;; --- chamadas diretas do runtime -----------------------------------------------

(defn- check [connection realm code]
  (:valid (first (d/query connection "SELECT idp_api.check_password_recovery(?::uuid, ?::text) AS valid" realm code))))

(defn- consume-sql [connection realm code]
  (:consume_status (first (d/query connection "SELECT consume_status FROM idp_api.consume_password_recovery(?::uuid, ?::text, ?::text, ?::uuid)"
                                   realm code "$argon2id$synthetic-not-a-real-hash" (UUID/randomUUID)))))

;; --- concorrência --------------------------------------------------------------

(defn- runtime-datasource
  "Conexões do runtime sem os prazos do pool: a espera pela trava não vira timeout durante o ensaio."
  []
  (jdbc/get-datasource {:jdbcUrl (System/getProperty "IDP_RUNTIME_DATABASE_URL")
                        :user (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                        :password (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")}))

(defn- wait-until [condition]
  (let [deadline (+ (System/currentTimeMillis) 10000)]
    (loop []
      (cond (condition) true
            (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
            :else false))))

(defn- blocked [observer holder-pid]
  (:total (first (d/query observer "SELECT count(*) AS total FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))"
                          holder-pid))))

(defn- backend-pid [connection]
  (:pid (first (d/query connection "SELECT pg_backend_pid() AS pid"))))

(defn- queued
  "Segura a trava do realm, enfileira os pedidos já com o Argon2id feito, roda before-release na transação que
  segura a trava e libera."
  [realm requests before-release]
  (with-open [holder (d/superuser)
              observer (d/superuser)]
    (.setAutoCommit holder false)
    (auth/lock-realm! holder realm)
    (let [holder-pid (backend-pid holder)
          results (mapv #(future (%)) requests)]
      (try
        (is (wait-until #(= (count requests) (blocked observer holder-pid))) "todos aguardam a trava do realm")
        (before-release holder observer)
        (.commit holder)
        (mapv #(it/await-signal! % 10000 "consumo enfileirado") results)
        (finally
          (.rollback holder)
          (run! future-cancel results))))))

;; --- pedido --------------------------------------------------------------------

(deftest the-request-answers-the-same-and-admits-at-most-three-per-address
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a b ana bruno ana-b]} (world! admin-ds runtime-ds "Pedido")
          app (server/handler runtime-ds d/origin false)
          absent {:realm a :email (str "ninguem-" (UUID/randomUUID) "@example.test")}
          _ (auth/operator-write! admin-ds a (:id bruno) "suspend")
          attempts-before (mapv attempt-row [ana bruno ana-b])
          responses (atom [])
          log (with-out-str
                (reset! responses (mapv #(ask app a (:email %)) [ana absent bruno ana ana ana])))]
      (testing "ativa, ausente, suspensa e limitada respondem igual, sem cookie"
        (is (= 202 (:status (first @responses))))
        (holds (str/includes? (:body (first @responses))
                              "Se houver uma conta ativa para este e-mail, um código de recuperação pode ser enviado.")
               "condicional")
        (holds (str/includes? (:body (first @responses)) "tente pedir de novo mais tarde") "orienta nova tentativa")
        (holds (not (str/includes? (:body (first @responses)) "será enviado")) "sem promessa de envio")
        (holds (apply = (map shape @responses)) "mesmo status, corpo e cabeçalhos")
        (is (nil? (get-in (first @responses) [:headers "set-cookie"]))))
      (testing "três linhas no máximo; só a conta ativa fica reservável"
        (is (= (repeat 3 ["pending" (:id ana)]) (map (juxt :status :user_id) (rows-of ana))))
        (is (= [["ignored" nil]] (map (juxt :status :user_id) (rows-of absent))))
        (is (= [["ignored" nil]] (map (juxt :status :user_id) (rows-of bruno))))
        (is (= [{:seconds 1800}]
               (distinct (root! "SELECT EXTRACT(EPOCH FROM expires_at - created_at)::int AS seconds FROM password_recoveries")))))
      (testing "nenhum endereço em claro na tabela, no log ou no contador de login"
        (holds (not-any? #(str/includes? (:line %) "@") (root! "SELECT to_jsonb(p)::text AS line FROM password_recoveries p"))
               "tabela sem endereço")
        (holds (not (str/includes? log "@")) "log HTTP sem endereço")
        (holds (= attempts-before (mapv attempt-row [ana bruno ana-b])) "login_attempts intacta"))
      (testing "o limite é por realm e por janela"
        (is (= 202 (:status (ask app b (:email ana-b)))))
        (is (= [["pending" (:id ana-b)]] (map (juxt :status :user_id) (rows-of ana-b))))
        (root! "UPDATE password_recoveries SET created_at = created_at - interval '15 minutes'")
        (ask app a (:email ana))
        (is (= 4 (count (rows-of ana)))))
      (testing "responde com a trava do realm segurada por outra transação"
        (with-open [holder (d/superuser)]
          (.setAutoCommit holder false)
          (auth/lock-realm! holder a)
          (try
            (is (= 202 (:status (it/await-signal! (future (ask app a (:email absent))) 5000 "pedido sob trava"))))
            (finally (.rollback holder)))))
      (testing "pedidos simultâneos do mesmo endereço não passam do limite"
        (let [email (str "simultaneo-" (UUID/randomUUID) "@example.test")
              direct (runtime-datasource)
              results (mapv (fn [_] (future (auth/request-recovery! direct a email))) (range 8))]
          (run! #(it/await-signal! % 10000 "pedido simultâneo") results)
          (is (= 3 (count (rows-of {:realm a :email email}))))))
      (testing "origem, CSRF, formato e método continuam recusados, sem gravar"
        (let [total #(:total (first (root! "SELECT count(*) AS total FROM password_recoveries")))
              before (total)
              pairs [["csrf" "synthetic-csrf"] ["email" (:email bruno)]]]
          (is (= 403 (:status (post app a "recovery" pairs {:request-origin "http://outra.invalid"}))))
          (is (= 403 (:status (post app a "recovery" pairs {:csrf "outro"}))))
          (is (= 400 (:status (post app a "recovery" [["csrf" "synthetic-csrf"]]))))
          (is (= 400 (:status (ask app a "sem-arroba"))))
          (is (= 404 (:status (post app a "recovery" pairs {:method :get}))))
          (is (= before (total))))))))

;; --- consumo -------------------------------------------------------------------

(deftest the-code-changes-only-its-own-account-and-revokes-every-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (let [{:keys [a b ana bruno ana-b]} (world! admin-ds runtime-ds "Consumo")
          app (server/handler runtime-ds d/origin false)
          _ (d/login runtime-ds ana)
          {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
          _ (used-attempts! ana)
          attempts-before (attempt-row ana)
          new-password (new-secret)
          before (snapshot ana)
          others (mapv snapshot [bruno ana-b])
          response (atom nil)
          log (with-out-str
                (reset! response (consume app a code new-password
                                          [["email" (:email bruno)] ["user_id" (str (:id bruno))] ["realm_id" (str b)]])))
          correlation (get-in @response [:headers "x-correlation-id"])
          after (snapshot ana)]
      (testing "volta ao login, sem sessão nova e sem tocar no cookie"
        (is (= 303 (:status @response)))
        (is (= (str "/realms/" a "/login") (get-in @response [:headers "location"])))
        (is (= "no-store" (get-in @response [:headers "cache-control"])))
        (is (nil? (get-in @response [:headers "set-cookie"]))))
      (testing "o login de retorno avisa que o limite pode continuar"
        (let [page (atom nil)
              _ (with-out-str (reset! page (app {:request-method :get
                                                 :uri (get-in @response [:headers "location"])
                                                 :headers {}})))]
          (is (= 200 (:status @page)))
          (holds (str/includes? (:body @page)
                                "o limite de login pode continuar valendo por um tempo, mesmo depois de recuperar a senha.")
                 "aviso no formulário")
          (holds (str/starts-with? (get-in @page [:headers "set-cookie"]) (str "idp_csrf_" a "=")) "só o cookie CSRF")))
      (testing "hash, geração, sessões, consumo e auditoria no mesmo resultado"
        (holds (not= (get-in before [:account :password_hash]) (get-in after [:account :password_hash])) "hash novo")
        (is (= (inc (get-in before [:account :auth_epoch])) (get-in after [:account :auth_epoch])))
        (is (= [] (:sessions after)))
        (is (some? (:consumed_at (recovery-row claim_recovery))))
        (is (= [{:actor_user_id (:id ana) :actor_role "idp_runtime" :connection_role "idp_runtime" :result "changed"
                 :changed true :outcome "state_changed" :sessions_revoked 2 :correlation (parse-uuid correlation)}]
               (recovery-events ana))))
      (testing "outra conta e o homônimo em B não mudam"
        (holds (= others (mapv snapshot [bruno ana-b])) "hash, geração, sessões e auditoria de B")
        (is (some? (auth/session-user runtime-ds b (:token ana-b)))))
      (testing "o contador de login não muda"
        (holds (= attempts-before (attempt-row ana)) "tentativas e início da janela"))
      (testing "replay recusado, antiga falha e nova entra"
        (is (= 403 (:status (consume app a code (new-secret)))))
        (holds (= after (snapshot ana)) "replay sem efeito")
        (is (false? (signs-in? runtime-ds ana (:password ana))))
        (is (true? (signs-in? runtime-ds ana new-password))))
      (testing "log HTTP sem código, senha ou hash"
        (holds (str/includes? log "\"csrf_match\":true") "CSRF conferido")
        (holds (not-any? #(str/includes? log %) [code new-password "$argon2" (:email ana)]) "sem segredo")))))

(deftest five-verifications-per-emission-without-a-new-login-quota
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")
              runtime (d/connect "RUNTIME")]
    (let [app (server/handler runtime-ds d/origin false)
          verifications (comp (juxt :verifications (comp some? :verified_at)) recovery-row :claim_recovery)
          wrong! (fn [realm {:keys [claim_recovery]} total]
                   (dotimes [_ total]
                     (is (false? (check runtime realm (synthetic-code claim_recovery))))))]
      (testing "a quinta verificação, com o código certo, ainda consome"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Quinta")
              issued (issue! runtime-ds issuer ana)]
          (dotimes [_ 4]
            (is (= 403 (:status (consume app a (synthetic-code (:claim_recovery issued)) (new-secret))))))
          (is (= 303 (:status (consume app a (:code issued) (new-secret)))))
          (is (= [5 true] (verifications issued)))))
      (testing "a sexta é recusada pelo limite, antes do Argon2id, com a emissão ainda válida"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Sexta")
              issued (issue! runtime-ds issuer ana)
              _ (used-attempts! ana)
              attempts-before (attempt-row ana)
              before (snapshot ana)
              calls (atom [])]
          (wrong! a issued 4)
          (is (true? (check runtime a (:code issued))))
          (is (false? (check runtime a (:code issued))))
          (with-redefs [auth/hash-password (fn [_] (swap! calls conj :hash) "nao-usado")]
            (is (= 403 (:status (consume app a (:code issued) (new-secret))))))
          (is (= [] @calls))
          (is (= [5 true] (verifications issued)))
          (is (nil? (:consumed_at (recovery-row (:claim_recovery issued)))))
          (holds (= before (snapshot ana)) "sem efeito na conta")
          (holds (= attempts-before (attempt-row ana)) "login_attempts intacta")))
      (testing "a quinta passa e o consumo não acontece: a web não repete, e verified_at permanece"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Quinta perdida")
              issued (issue! runtime-ds issuer ana)
              before (snapshot ana)]
          (wrong! a issued 4)
          (with-redefs [auth/hash-password (fn [_] (throw (ex-info "ocupado" {:code :authentication-overloaded})))]
            (is (= 503 (:status (consume app a (:code issued) (new-secret))))))
          (is (= 403 (:status (consume app a (:code issued) (new-secret)))))
          (is (= [5 true] (verifications issued)))
          (is (nil? (:consumed_at (recovery-row (:claim_recovery issued)))))
          (holds (= before (snapshot ana)) "sem efeito na conta")
          ;; Fronteira de confiança: o runtime ainda consome direto o código já verificado, dentro do prazo.
          (is (= "ok" (consume-sql runtime a (:code issued))))))
      (testing "sem verificação aceita dentro do limite, o consumo direto recusa o código certo"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Direto")
              issued (issue! runtime-ds issuer ana)
              before (snapshot ana)]
          (is (= "refused" (consume-sql runtime a (:code issued))) "nunca verificado")
          (wrong! a issued 5)
          (is (false? (check runtime a (:code issued))))
          (is (= "refused" (consume-sql runtime a (:code issued))) "limite esgotado sem acerto")
          (is (= [5 false] (verifications issued)))
          (holds (= before (snapshot ana)) "sem efeito na conta")))
      (testing "duas verificações simultâneas na última vaga: só uma passa"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Última vaga")
              issued (issue! runtime-ds issuer ana)]
          (wrong! a issued 4)
          (with-open [holder (d/connect "RUNTIME")
                      waiter (d/connect "RUNTIME")
                      observer (d/superuser)]
            (.setAutoCommit ^Connection holder false)
            (let [holder-pid (backend-pid holder)]
              (is (true? (check holder a (:code issued))))
              (let [second-check (future (check waiter a (:code issued)))]
                (try
                  (is (wait-until #(= 1 (blocked observer holder-pid))) "a segunda aguarda a linha")
                  (.commit ^Connection holder)
                  (is (false? (it/await-signal! second-check 10000 "segunda verificação")))
                  (finally
                    (.rollback ^Connection holder)
                    (future-cancel second-check))))))
          (is (= [5 true] (verifications issued)))))
      (testing "localizador desconhecido ou de outro realm não passa nem conta"
        (let [{:keys [a b ana]} (world! admin-ds runtime-ds "Alheio")
              issued (issue! runtime-ds issuer ana)]
          (is (false? (check runtime a (synthetic-code (UUID/randomUUID)))))
          (is (false? (check runtime b (:code issued))))
          (is (false? (check runtime a "v1.fora-do-formato")))
          (is (= [0 false] (verifications issued))))))))

(deftest recovery-does-not-renew-the-login-quota
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Cota")
          app (server/handler runtime-ds d/origin false)
          new-password (new-secret)
          _ (root! "DELETE FROM login_attempts WHERE realm_id = ? AND email = ?" a (:email ana))
          _ (dotimes [_ 5] (signs-in? runtime-ds ana (new-secret)))
          before (attempt-row ana)]
      (is (false? (signs-in? runtime-ds ana (:password ana))) "a sexta é recusada")
      (let [exhausted (attempt-row ana)]
        (is (= [5 6] (mapv :attempts [before exhausted])))
        (is (= 303 (:status (consume app a (:code (issue! runtime-ds issuer ana)) new-password))))
        (holds (= exhausted (attempt-row ana)) "a recuperação não mexe na janela"))
      (is (false? (signs-in? runtime-ds ana new-password)) "a espera residual continua")
      (root! "UPDATE login_attempts SET window_started_at = window_started_at - interval '15 minutes' WHERE realm_id = ? AND email = ?"
             a (:email ana))
      (is (true? (signs-in? runtime-ds ana new-password))))))

(deftest two-consumes-record-one-change-and-the-other-codes-die
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Disputa")
          app (server/handler (runtime-datasource) d/origin false)
          first-code (:code (issue! runtime-ds issuer ana))
          other-code (:code (issue! runtime-ds issuer ana))
          before (snapshot ana)
          statuses (mapv :status (queued a
                                         (vec (repeatedly 2 #(let [new-password (new-secret)]
                                                               (fn [] (consume app a first-code new-password)))))
                                         (fn [_ _])))]
      (is (= [303 403] (sort statuses)))
      (is (= (inc (get-in before [:account :auth_epoch])) (get-in (snapshot ana) [:account :auth_epoch])))
      (is (= 1 (count (recovery-events ana))))
      (is (= 403 (:status (consume app a other-code (new-secret)))) "a geração nova mata a outra emissão"))))

(deftest refusals-are-equal-and-without-effect
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (let [app (server/handler runtime-ds d/origin false)]
      (doseq [[label change!]
              [["geração da conta mudou" (fn [{:keys [ana]}] (root! "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?" (:id ana)))]
               ["geração do realm mudou" (fn [{:keys [a]}] (root! "UPDATE realms SET session_epoch = session_epoch + 1 WHERE id = ?" a))]
               ["endereço mudou" (fn [{:keys [ana]}] (root! "UPDATE realm_users SET email = 'novo-' || email WHERE id = ?" (:id ana)))]
               ["conta suspensa" (fn [{:keys [a ana]}] (auth/operator-write! admin-ds a (:id ana) "suspend"))]
               ["sessões encerradas pelo titular" (fn [{:keys [a ana]}] (auth/logout-all! runtime-ds a (:token ana) (UUID/randomUUID)))]
               ["prazo vencido" (fn [{:keys [ana]}] (root! "UPDATE password_recoveries SET expires_at = clock_timestamp() WHERE user_id = ?" (:id ana)))]]]
        (testing label
          (let [{:keys [a ana] :as world} (world! admin-ds runtime-ds "Recusa")
                {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
                unknown (shape (consume app a (synthetic-code (UUID/randomUUID)) (new-secret)))
                _ (change! world)
                before (snapshot ana)
                calls (atom [])]
            (with-redefs [auth/hash-password (fn [_] (swap! calls conj :hash) "nao-usado")]
              (holds (= unknown (shape (consume app a code (new-secret)))) "mesma resposta do código inexistente"))
            (is (= 403 (first unknown)))
            (is (= [] @calls) "recusado antes do Argon2id")
            (is (nil? (:consumed_at (recovery-row claim_recovery))))
            (holds (= before (snapshot ana)) "sem efeito"))))
      (testing "o código de A não vale em B"
        (let [{:keys [b ana ana-b] :as world} (world! admin-ds runtime-ds "Outro realm")
              code (:code (issue! runtime-ds issuer (:ana world)))
              before (mapv snapshot [ana ana-b])]
          (is (= 403 (:status (consume app b code (new-secret)))))
          (holds (= before (mapv snapshot [ana ana-b])) "sem efeito"))))))

(deftest the-consume-revalidates-after-the-realm-lock-wait
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (let [app (server/handler (runtime-datasource) d/origin false)
          attempt
          (fn [label prepare before-release]
            (testing label
              (let [{:keys [a ana] :as world} (world! admin-ds runtime-ds "Espera")
                    {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
                    hash-of #(get-in (snapshot ana) [:account :password_hash])
                    before (hash-of)
                    new-password (new-secret)]
                (prepare world)
                (is (= [403] (mapv :status (queued a [#(consume app a code new-password)]
                                                   (fn [holder observer] (before-release world holder observer))))))
                (holds (= before (hash-of)) "hash intacto")
                (is (= [] (recovery-events ana)))
                (is (nil? (:consumed_at (recovery-row claim_recovery)))))))
          nothing (fn [_])]
      (attempt "conta suspensa na fila" nothing
               (fn [{:keys [a ana]} holder _]
                 (d/query holder "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, 'suspend', NULL, gen_random_uuid())"
                          a (:id ana))))
      (attempt "geração da conta mudou na fila" nothing
               (fn [{:keys [ana]} holder _]
                 (d/query holder "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?" (:id ana))))
      (attempt "geração do realm mudou na fila" nothing
               (fn [{:keys [a]} holder _]
                 (d/query holder "UPDATE realms SET session_epoch = session_epoch + 1 WHERE id = ?" a)))
      (attempt "prazo vence na fila"
               (fn [{:keys [ana]}]
                 (root! "UPDATE password_recoveries SET expires_at = clock_timestamp() + interval '4 seconds' WHERE user_id = ?"
                        (:id ana)))
               (fn [{:keys [ana]} _ observer]
                 (let [valid? #(:valid (first (d/query observer "SELECT expires_at > clock_timestamp() AS valid FROM password_recoveries WHERE user_id = ?"
                                                       (:id ana))))]
                   (is (true? (valid?)) "o pedido entrou na fila ainda dentro do prazo")
                   (is (wait-until #(not (valid?))) "o prazo venceu durante a espera")))))))

(defn database-log
  "Log do banco até uma sentinela escrita agora."
  []
  (let [sentinel (str "recovery-sentinel-" (UUID/randomUUID))]
    (with-open [root (d/superuser)]
      (d/sql-state #(d/query root (str "SELECT '" sentinel "'::int"))))
    (loop [attempt 0]
      (let [log (@protection/server-log)]
        (cond
          (str/includes? log sentinel) log
          (< attempt 200) (do (Thread/sleep 50) (recur (inc attempt)))
          :else (throw (ex-info "Sentinela ausente no log do banco descartável" {})))))))

(deftest a-late-audit-failure-rolls-back-and-the-code-still-works
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)
              issuer (d/connect "RECOVERY")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Falha")
          app (server/handler runtime-ds d/origin false)
          {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
          new-password (new-secret)
          before (snapshot ana)
          original auth/hash-password
          produced (atom nil)
          app-log (atom nil)]
      (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events ADD CONSTRAINT fixture_no_audit CHECK (action <> 'recover_password') NOT VALID"])
      (try
        (with-redefs [auth/hash-password (fn [password] (reset! produced (original password)))]
          (reset! app-log (with-out-str (is (= 503 (:status (consume app a code new-password)))))))
        (holds (= before (snapshot ana)) "hash, geração, sessões e auditoria intactos")
        (is (nil? (:consumed_at (recovery-row claim_recovery))))
        (let [log (str @app-log (database-log))
              salt (nth (str/split @produced #"\$") 4)]
          (holds (not-any? #(str/includes? log %) [code new-password salt]) "sem código, senha ou hash nos logs"))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (is (= 303 (:status (consume app a code new-password))) "sem a falha, aplica"))))

;; --- emissor -------------------------------------------------------------------

(deftest only-the-current-lease-writes-the-digest-and-concludes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")
              runtime (d/connect "RUNTIME")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Reserva")
          ask! #(auth/request-recovery! runtime-ds a (:email ana))
          expire-lease! #(root! "UPDATE password_recoveries SET lease_expires_at = lease_expires_at - interval '41 seconds' WHERE status = 'sending'")
          due! #(root! "UPDATE password_recoveries SET next_attempt_at = clock_timestamp() WHERE status = 'pending'")]
      (testing "reserva sem destinatário; vencida, não prepara nem conclui"
        (ask!)
        (let [stale (claim! issuer)
              recovery (:claim_recovery stale)
              code (synthetic-code recovery)]
          (is (= ["claimed" 1 a] ((juxt :claim_status :claim_attempt_number :claim_realm) stale)))
          (is (= "idle" (:claim_status (claim! issuer))) "reserva vigente não é retomada")
          (is (false? (check runtime a code)) "sem digest não há o que verificar")
          (is (= 0 (:verifications (recovery-row recovery))))
          (expire-lease!)
          (is (= "stale" (:prepare_status (prepare! issuer stale code))))
          (is (= "stale" (finish! issuer stale "accepted")))
          (is (nil? (:digest (recovery-row recovery))))
          (testing "a retomada prepara uma vez; a chave trocada encerra e invalida"
            (let [current (claim! issuer)]
              (is (= 2 (:claim_attempt_number current)))
              (is (= "stale" (:prepare_status (prepare! issuer stale code))))
              (let [prepared (prepare! issuer current code)]
                (holds (= ["ready" (:email ana)] ((juxt :prepare_status :prepare_recipient) prepared)) "destinatário"))
              (is (= "recorded" (finish! issuer current "temporary")))
              (is (< 250 (:due_in (recovery-row recovery)) 301) "segunda espera: 5 minutos")
              (is (= "idle" (:claim_status (claim! issuer)))))
            (due!)
            (let [digest (:digest (recovery-row recovery))
                  swapped (prepare! issuer (claim! issuer) (synthetic-code recovery))]
              (is (= ["discarded" "digest_mismatch" nil]
                     ((juxt :prepare_status :prepare_reason :prepare_recipient) swapped)))
              (let [row (recovery-row recovery)]
                (holds (java.util.Arrays/equals ^bytes digest ^bytes (:digest row)) "o digest não é substituído")
                (is (= ["cancelled" true] ((juxt :status :expired) row))))
              (is (false? (check runtime a code)) "a emissão deixa de valer")))))
      (testing "três envios no máximo"
        (clean!)
        (ask!)
        (let [outcomes (vec (for [_ (range 3)]
                              (do (due!)
                                  (finish! issuer (claim! issuer) "temporary"))))]
          (is (= (repeat 3 "recorded") outcomes))
          (is (= [["failed" 3]] (map (juxt :status :attempts) (rows-of ana))))
          (due!)
          (is (= "idle" (:claim_status (claim! issuer))))))
      (testing "reservas perdidas também contam"
        (clean!)
        (ask!)
        (dotimes [_ 3]
          (is (= "claimed" (:claim_status (claim! issuer))))
          (expire-lease!))
        (is (= ["discarded" "lease_expired"] ((juxt :claim_status :claim_reason) (claim! issuer))))
        (is (= [["failed" 3]] (map (juxt :status :attempts) (rows-of ana)))))
      (testing "consumir antes da conclusão não reabre a emissão"
        (clean!)
        (ask!)
        (let [claimed (claim! issuer)
              code (synthetic-code (:claim_recovery claimed))]
          (is (= "ready" (:prepare_status (prepare! issuer claimed code))))
          (is (true? (check runtime a code)))
          (is (= "ok" (consume-sql runtime a code)))
          (is (= "recorded" (finish! issuer claimed "accepted")))
          (let [row (recovery-row (:claim_recovery claimed))]
            (is (= "delivered" (:status row)))
            (is (some? (:consumed_at row))))
          (is (false? (check runtime a code)))))
      (testing "o obsoleto é encerrado sem destinatário"
        (doseq [[reason change!]
                [["superseded" #(root! "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?" (:id ana))]
                 ["expired" #(root! "UPDATE password_recoveries SET expires_at = clock_timestamp()")]]]
          (clean!)
          (ask!)
          (change!)
          (is (= ["discarded" reason] ((juxt :claim_status :claim_reason) (claim! issuer))))
          (is (= ["cancelled"] (map :status (rows-of ana))))))
      (testing "pedido sem conta nunca é reservado"
        (clean!)
        (auth/request-recovery! runtime-ds a (str "ninguem-" (UUID/randomUUID) "@example.test"))
        (is (= "idle" (:claim_status (claim! issuer))))))))

;; --- travas alheias -------------------------------------------------------------

(defn- ask-all [app realm accounts]
  (let [responses (atom [])]
    (with-out-str (reset! responses (mapv #(shape (ask app realm (:email %))) accounts)))
    @responses))

(deftest a-locked-account-row-does-not-change-the-answer
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/superuser)
              observer (d/superuser)]
    (let [{:keys [a ana bruno]} (world! admin-ds runtime-ds "Conta travada")
          app (server/handler runtime-ds d/origin false)
          absent {:realm a :email (str "ninguem-" (UUID/randomUUID) "@example.test")}
          _ (auth/operator-write! admin-ds a (:id bruno) "suspend")]
      (.setAutoCommit ^Connection holder false)
      (try
        (d/query holder "SELECT id FROM realm_users WHERE realm_id = ? AND id IN (?, ?) FOR UPDATE" a (:id ana) (:id bruno))
        (let [responses (ask-all app a [ana absent bruno])]
          (is (= [202 202 202] (mapv first responses)))
          (holds (apply = responses) "ativa, ausente e suspensa respondem igual com a conta travada"))
        (testing "a trava continua com o outro dono e o estado já está gravado"
          (is (= "55P03" (d/sql-state #(d/query observer "SELECT id FROM realm_users WHERE id = ? FOR UPDATE NOWAIT" (:id ana)))))
          (is (= [["pending" (:id ana)]] (map (juxt :status :user_id) (rows-of ana))))
          (is (= [["ignored" nil]] (map (juxt :status :user_id) (rows-of absent))))
          (is (= [["ignored" nil]] (map (juxt :status :user_id) (rows-of bruno)))))
        (testing "a cota segue valendo sob a trava"
          (is (= [202 202 202] (mapv first (ask-all app a [ana ana ana]))))
          (is (= 3 (count (rows-of ana)))))
        (finally (.rollback ^Connection holder))))))

;; Sem o prazo curto na função, o INSERT abaixo da cota esperaria a FK do realm e o pool desistiria com 503.
(deftest a-locked-realm-row-keeps-the-uniform-answer-without-consuming-the-quota
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              runtime (d/connect "RUNTIME")
              holder (d/superuser)
              observer (d/superuser)]
    (let [{:keys [a ana bruno]} (world! admin-ds runtime-ds "Realm travado")
          app (server/handler runtime-ds d/origin false)
          absent {:realm a :email (str "ninguem-" (UUID/randomUUID) "@example.test")}
          full {:realm a :email (str "cheio-" (UUID/randomUUID) "@example.test")}
          _ (auth/operator-write! admin-ds a (:id bruno) "suspend")
          _ (ask-all app a [full full full])
          total #(:total (first (root! "SELECT count(*) AS total FROM password_recoveries")))
          timeout #(:lock_timeout (first (d/query % "SELECT current_setting('lock_timeout') AS lock_timeout")))
          request! (fn [connection {:keys [realm email]}]
                     (d/query connection "SELECT idp_api.request_password_recovery(?::uuid, ?::text)" realm email))
          settings (fn [account]
                     (d/query runtime "SET lock_timeout = '7s'")
                     (request! runtime account)
                     (let [session (timeout runtime)
                           local (jdbc/with-transaction [tx runtime]
                                   (jdbc/execute! tx ["SET LOCAL lock_timeout = '3s'"])
                                   (request! tx account)
                                   (timeout tx))]
                       [session local (timeout runtime)]))
          before (total)]
      (.setAutoCommit ^Connection holder false)
      (try
        (d/query holder "SELECT id FROM realms WHERE id = ? FOR UPDATE" a)
        (testing "ativa, ausente, suspensa e limitada: o mesmo 202 enquanto o outro mantém a trava"
          (let [responses (ask-all app a [ana absent bruno full])]
            (is (= [202 202 202 202] (mapv first responses)))
            (holds (apply = responses) "mesmo status, corpo e cabeçalhos nos quatro casos")
            (is (= "55P03" (d/sql-state #(d/query observer "SELECT id FROM realms WHERE id = ? FOR UPDATE NOWAIT" a)))
                "a trava continua com o outro dono")))
        (testing "não espera a trava, mesmo que o chamador não tenha prazo para ela"
          (d/query runtime "SET lock_timeout = 0")
          (d/query runtime "SET statement_timeout = '3s'")
          (is (nil? (d/sql-state #(request! runtime ana))) "sem o prazo curto, o comando venceria em 57014")
          (is (= "0" (timeout runtime))))
        (testing "sem linha e sem cota"
          (dotimes [_ 3] (ask-all app a [ana]))
          (is (= before (total))))
        (testing "o prazo de trava do chamador não muda quando o pedido não é admitido"
          (is (= ["7s" "3s" "7s"] (settings ana)))
          (is (= before (total))))
        (finally (.rollback ^Connection holder)))
      (testing "liberada a trava, a cota está inteira"
        (is (= [202 202 202] (mapv first (ask-all app a [ana absent bruno]))))
        (is (= (+ before 3) (total)))
        (is (= [["pending" (:id ana)]] (map (juxt :status :user_id) (rows-of ana)))))
      (testing "nem quando o pedido é admitido"
        (is (= ["7s" "3s" "7s"] (settings ana)))
        (is (= 3 (count (rows-of ana))))))))

(deftest only-the-short-wait-for-a-lock-is-absorbed
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              runtime (d/connect "RUNTIME")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Outro erro")
          request! #(d/query runtime "SELECT idp_api.request_password_recovery(?::uuid, ?::text)" a (:email ana))]
      (root! "ALTER TABLE password_recoveries ADD CONSTRAINT fixture_reject CHECK (status <> 'pending') NOT VALID")
      (try
        (is (= "23514" (d/sql-state request!)) "a recusa do INSERT que não é espera de trava continua visível")
        (finally (root! "ALTER TABLE password_recoveries DROP CONSTRAINT fixture_reject"))))))

;; --- controles ------------------------------------------------------------------

(defn- uncertain-delivery!
  "Emissão com digest gravado, entrega incerta e novo envio já devido."
  [runtime-ds issuer {:keys [realm email]}]
  (auth/request-recovery! runtime-ds realm email)
  (let [claimed (claim! issuer)
        code (synthetic-code (:claim_recovery claimed))]
    (holds (= "ready" (:prepare_status (prepare! issuer claimed code))) "preparo da emissão sintética")
    (holds (= "recorded" (finish! issuer claimed "uncertain")) "conclusão incerta")
    (root! "UPDATE password_recoveries SET next_attempt_at = clock_timestamp() WHERE recovery_id = ?" (:claim_recovery claimed))
    (assoc claimed :code code)))

(deftest five-verifications-stop-resending-without-stopping-the-consume-in-progress
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")
              runtime (d/connect "RUNTIME")]
    (let [app (server/handler runtime-ds d/origin false)
          wrong! (fn [realm {:keys [claim_recovery]}]
                   (dotimes [_ 4]
                     (is (false? (check runtime realm (synthetic-code claim_recovery))))))]
      (testing "depois da quinta, a reserva de reenvio é recusada e o consumo dela segue"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Sem reenvio")
              {:keys [claim_recovery code] :as issued} (uncertain-delivery! runtime-ds issuer ana)]
          (wrong! a issued)
          (is (true? (check runtime a code)))
          (is (= ["discarded" "verification_limit"] ((juxt :claim_status :claim_reason) (claim! issuer))))
          (is (= ["cancelled" false] ((juxt :status :expired) (recovery-row claim_recovery))))
          (is (= "ok" (consume-sql runtime a code)))))
      (testing "reserva anterior à quinta não chega a preparar"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Preparo tardio")
              {:keys [claim_recovery code] :as issued} (uncertain-delivery! runtime-ds issuer ana)]
          (wrong! a issued)
          (let [resend (claim! issuer)]
            (is (= "claimed" (:claim_status resend)))
            (is (true? (check runtime a code)))
            (is (= ["discarded" "verification_limit" nil]
                   ((juxt :prepare_status :prepare_reason :prepare_recipient) (prepare! issuer resend code))))
            (is (= "stale" (finish! issuer resend "accepted"))))
          (is (= "ok" (consume-sql runtime a code)))
          (is (some? (:consumed_at (recovery-row claim_recovery))))))
      (testing "a reserva tentada durante o Argon2id da quinta não atrapalha o consumo"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "Quinta em curso")
              {:keys [code] :as issued} (uncertain-delivery! runtime-ds issuer ana)
              original auth/hash-password
              during (atom nil)]
          (wrong! a issued)
          (with-redefs [auth/hash-password (fn [password]
                                             (reset! during (claim! issuer))
                                             (original password))]
            (is (= 303 (:status (consume app a code (new-secret))))))
          (is (= ["discarded" "verification_limit"] ((juxt :claim_status :claim_reason) @during))))))))

(deftest a-wrong-code-after-the-verification-does-not-replace-the-right-one
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")
              runtime (d/connect "RUNTIME")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Código trocado")
          app (server/handler runtime-ds d/origin false)
          {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
          wrong (synthetic-code claim_recovery)
          before (snapshot ana)]
      (is (true? (check runtime a code)))
      (let [verified (:verified_at (recovery-row claim_recovery))]
        (is (some? verified))
        (is (false? (check runtime a wrong)))
        (is (= "refused" (consume-sql runtime a wrong)))
        (is (= 403 (:status (consume app a wrong (new-secret)))))
        (is (= verified (:verified_at (recovery-row claim_recovery)))))
      (holds (= before (snapshot ana)) "o código errado não altera a conta")
      (is (= 303 (:status (consume app a code (new-secret))))))))

(deftest a-logout-all-holding-the-realm-lock-voids-the-queued-consume
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")
              holder (d/connect "RUNTIME")
              observer (d/superuser)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Encerramento")
          app (server/handler (runtime-datasource) d/origin false)
          {:keys [code claim_recovery]} (issue! runtime-ds issuer ana)
          hash-of #(get-in (snapshot ana) [:account :password_hash])
          before (hash-of)
          new-password (new-secret)]
      (.setAutoCommit ^Connection holder false)
      (let [holder-pid (backend-pid holder)]
        (is (= "ok" (:logout_status (first (d/query holder "SELECT logout_status FROM idp_api.logout_all(?::uuid, ?::text, gen_random_uuid())"
                                                    a (:token ana))))))
        (let [consumption (future (consume app a code new-password))]
          (try
            (is (wait-until #(= 1 (blocked observer holder-pid))) "o consumo, já verificado, aguarda a trava")
            (is (some? (:verified_at (recovery-row claim_recovery))))
            (.commit ^Connection holder)
            (is (= 403 (:status (it/await-signal! consumption 10000 "consumo após logout_all"))))
            (finally
              (.rollback ^Connection holder)
              (future-cancel consumption)))))
      (holds (= before (hash-of)) "hash intacto")
      (is (= [] (recovery-events ana)))
      (is (nil? (:consumed_at (recovery-row claim_recovery)))))))

;; --- banco ---------------------------------------------------------------------

;; V013 povoada: V014 acrescenta recover_password e não toca convites, fila, auditoria ou ACL anterior.
(deftest populated-v013-upgrades-and-reapplies-keeping-history-and-acls
  (let [database "poc_idp_auth03_test"
        url #(str/replace (System/getProperty (str "IDP_" % "_DATABASE_URL")) "/poc_idp_local_test" (str "/" database))
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database)
                     (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" ""))]
    (with-open [superuser (d/superuser)]
      (jdbc/execute! superuser [(str "CREATE DATABASE " database)]))
    (try
      (with-open [root (d/superuser (url "ADMIN"))]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator, idp_runtime"
                           (fixture "api-bootstrap.sql")]]
          (jdbc/execute! root [statement]))
        (with-open [migrator (d/connect "MIGRATION" (url "MIGRATION"))]
          (doseq [migration (take 13 migrations/migrations)]
            (jdbc/execute! migrator [(slurp (io/resource migration))]))
          (jdbc/execute! root [(fixture "grants.sql")])
          (with-open [runtime (d/connect "RUNTIME" (url "RUNTIME"))
                      issuer (d/connect "RECOVERY" (url "RECOVERY"))
                      admin (d/connect "ADMIN" (url "ADMIN"))]
            (let [realm (:id (realms/create! admin "Upgrade V013"))
                  account (d/account! admin realm "povoada")
                  application (:id (applications/create! admin (str realm) "Portal" (str (:id account))))
                  _ (access/invite! admin (str realm) (str application) (str (:id account)))
                  _ (auth/operator-write! admin realm (:id account) "suspend")
                  _ (auth/operator-write! admin realm (:id account) "reactivate")
                  token (d/login runtime account)
                  _ (auth/logout-all! runtime realm token (UUID/randomUUID))
                  history #(vector (d/query root "SELECT * FROM user_admin_events ORDER BY occurred_at, id")
                                   (d/query root "SELECT * FROM application_invitations ORDER BY id")
                                   (d/query root "SELECT * FROM invitation_deliveries ORDER BY delivery_id"))
                  acls #(vector (d/query root "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                                (d/query root "SELECT attrelid::regclass::text AS relation, attname::text, attacl::text FROM pg_attribute WHERE attacl IS NOT NULL ORDER BY 1, 2")
                                (d/query root "SELECT relname::text, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1"))
                  app (server/handler runtime d/origin false)
                  recover! (fn []
                             (consume app realm (:code (issue! runtime issuer account)) (new-secret)))
                  before (history)]
              (is (= [3 1 1] (mapv count before)))
              (is (:applied (migrations/migrate! migrator)))
              (jdbc/execute! root [(fixture "grants.sql")])
              (holds (= before (history)) "V014 não reescreve histórico, convite ou fila")
              (is (= 303 (:status (recover!))))
              (let [audited (history)
                    granted (acls)]
                (is (= 4 (count (first audited))))
                (is (:applied (migrations/migrate! migrator)))
                (is (:applied (migrations/migrate! migrator)))
                (with-open [bootstrap (d/superuser (url "ADMIN"))]
                  (jdbc/execute! bootstrap [(fixture "api-bootstrap.sql")]))
                (jdbc/execute! root [(fixture "grants.sql")])
                (holds (= audited (history)) "reaplicação preserva os dados")
                (is (= granted (acls)))
                (is (= 303 (:status (recover!)))))))))
      (finally
        (with-open [superuser (d/superuser)]
          (jdbc/execute! superuser [(str "DROP DATABASE " database " WITH (FORCE)")]))))))

(deftest recovery-winning-after-password-verification-discards-login-rehash
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              issuer (d/connect "RECOVERY")]
    (clean!)
    (let [realm (:id (realms/create! admin-ds (str "Recuperação rehash " (UUID/randomUUID))))
          weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
          account (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                    #(d/account! admin-ds realm "rehash-recovery"))
          prior-token (d/login runtime-ds account)
          prior-session (auth/session-user runtime-ds realm prior-token)
          issued (issue! runtime-ds issuer account)
          _ (do
              (holds (= realm (:claim_realm issued)) "a reserva pertence ao realm da conta sintética")
              (holds (boolean (some #(and (= (:claim_recovery issued) (:recovery_id %))
                                          (= (:id account) (:user_id %)))
                                    (rows-of account)))
                     "a reserva corresponde à recuperação da conta sintética"))
          code (:code issued)
          entered (CountDownLatch. 1)
          release (CountDownLatch. 1)
          candidate? (atom false)
          verify password-hash-provider/verify-result
          login auth/login-session!
          safe-login (fn [& args]
                       (try (if (login (first args) (second args) (nth args 2) (nth args 3) (last args))
                              :session :refused)
                            (catch clojure.lang.ExceptionInfo error
                              (if (= :account-unavailable (:code (ex-data error)))
                                :stale-generation
                                (throw error)))))
          safe-verify (fn [& args]
                        (let [result (apply verify args)]
                          (when (and (:password-hash-update result)
                                     (compare-and-set! candidate? false true))
                            (.countDown entered)
                            (when-not (.await release 30 TimeUnit/SECONDS)
                              (throw (ex-info "barreira de recuperação não liberada" {:code :test-timeout}))))
                          result))
          outcome (with-redefs [password-hash-provider/verify-result safe-verify]
                    (let [pending (future (safe-login runtime-ds realm (:email account)
                                                      (.toCharArray ^String (:password account)) (UUID/randomUUID)))]
                      (try
                        (let [reached? (.await entered 30 TimeUnit/SECONDS)]
                          (when-not reached? (.countDown release))
                          (when reached?
                            (auth/recover-password! runtime-ds realm code
                                                    (.toCharArray "Synthetic-recovery-wins-2026") (UUID/randomUUID)))
                          (.countDown release)
                          {:reached? reached? :result (deref pending 30000 :timeout)})
                        (finally
                          (.countDown release)
                          (when (= :timeout (deref pending 30000 :timeout))
                            (future-cancel pending))))))
          saved-hash (:password_hash (first (it/independent-query
                                             "SELECT password_hash FROM realm_users WHERE realm_id = ? AND id = ?"
                                             realm (:id account))))
          winner (password-hash-provider/verify-result saved-hash
                                                       (.toCharArray "Synthetic-recovery-wins-2026"))
          events (:total (first (root! "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'rehash_password'"
                                       realm (:id account))))
          sessions (:total (first (root! "SELECT count(*) AS total FROM realm_sessions WHERE realm_id = ? AND user_id = ?"
                                         realm (:id account))))]
      (is (true? (:reached? outcome)) "a verificação e o candidato foram observados antes da recuperação")
      (is (= :stale-generation (:result outcome)) "somente a recusa esperada da geração é reduzida")
      (is (true? (:valid? winner)) "a credencial gravada pela recuperação continua válida")
      (is (some? prior-session) "a sessão anterior era válida antes da disputa")
      (is (nil? (auth/session-user runtime-ds realm prior-token)) "a recuperação vencedora revoga a sessão anterior")
      (is (zero? sessions) "V014 remove todas as sessões da conta no realm")
      (is (zero? events) "a tentativa obsoleta não registra rehash")
      (is (= 1 (count (recovery-events account))))
      (is (= 1 (:sessions_revoked (first (recovery-events account))))))))
