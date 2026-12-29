(ns poc-idp.access-test
  "Acesso direto de conta a aplicação. Usa o mesmo contêiner e as mesmas fixtures da integração."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.application-test :as app-test]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(defn- fixture!
  "Realm sintético com uma conta de duas sessões e as aplicações A e B."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds label)
        application #(str (:id (applications/create! admin-ds (str realm-id) % (str user-id))))]
    (assoc account :realm (str realm-id) :user (str user-id) :a (application "A") :b (application "B"))))

(defn- events [realm-id]
  (it/independent-query "SELECT application_id, user_id, action, changed, actor_role, connection_role, correlation FROM application_access_events WHERE realm_id = ? ORDER BY id" realm-id))

(defn- public [result]
  [(:status result) (:stdout result) (dissoc (:json result) "timestamp" "correlation")])

(deftest operator-grants-consults-and-revokes-access-without-touching-the-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id realm user a b tokens]} (fixture! admin-ds runtime-ds "Acesso")
          run (fn [operation application]
                (let [result (it/cli-with it/alternative-operator "access" operation realm application user)]
                  (is (= 0 (:status result)) (:stderr result))
                  result))
          data #(get-in (run %1 %2) [:json "data"])
          link (fn [application] (select-keys (data "get" application) ["granted" "effective"]))
          sessions-alive? #(every? some? (mapv (fn [token] (auth/session-user runtime-ds realm-id token)) tokens))
          before (app-test/authority realm-id user-id)
          writes (mapv (fn [[operation application]] (run operation application))
                       [["grant" a] ["grant" b] ["revoke" a] ["revoke" a] ["grant" b]])
          payloads (mapv #(get-in % [:json "data"]) writes)]
      (testing "conceder A e B, revogar A duas vezes e repetir B"
        (is (= [[true true true] [true true true] [false false true] [false false false] [true true false]]
               (mapv (juxt #(get % "granted") #(get % "effective") #(get % "changed")) payloads)))
        (is (= {"realm_id" realm "application_id" a "user_id" user}
               (select-keys (first payloads) ["realm_id" "application_id" "user_id"])))
        (is (every? (fn [write] (= (get-in write [:json "correlation"]) (get-in write [:json "data" "correlation"]))) writes)
            "envelope usa a correlação gravada")
        (is (= (mapv (fn [application action changed payload]
                       {:application_id (parse-uuid application) :user_id user-id :action action :changed changed
                        :actor_role "idp_cli_operator" :connection_role "idp_cli_operator"
                        :correlation (parse-uuid (get payload "correlation"))})
                     [a b a a b] ["grant" "grant" "revoke" "revoke" "grant"] [true true true false false] payloads)
               (events realm-id))))
      (testing "só A mudou; a mesma sessão e a conta seguem iguais"
        (is (= {"granted" false "effective" false} (link a)))
        (is (= {"granted" true "effective" true} (link b)))
        (is (sessions-alive?))
        (is (= before (app-test/authority realm-id user-id)) "nenhum mandato, sessão, geração ou evento de conta"))
      (testing "suspensão bloqueia o efeito e mantém o vínculo"
        (is (= 0 (:status (it/cli "user" "suspend" realm user))))
        (is (= {"granted" true "effective" false} (link b)))
        (let [recorded (events realm-id)]
          (it/denied-without-data (it/cli "access" "grant" realm a user) "account_unavailable" realm user)
          (is (= recorded (events realm-id))))
        (is (= [false false true] ((juxt #(get % "granted") #(get % "effective") #(get % "changed")) (data "revoke" b)))))
      (testing "reativar não restabelece o que foi revogado"
        (is (= 0 (:status (it/cli "user" "reactivate" realm user))))
        (is (= [{"granted" false "effective" false} {"granted" false "effective" false}] [(link a) (link b)]))))))

(deftest access-refusals-leave-no-effect-and-do-not-reveal-other-realms
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id realm user a]} (fixture! admin-ds runtime-ds "Acesso A")
          other (fixture! admin-ds runtime-ds "Acesso B")
          absent (str (UUID/randomUUID))]
      (testing "papel sem membership"
        (doseq [operation ["grant" "get" "revoke"]]
          (it/denied-without-data (it/cli-with it/grants-without-membership "access" operation realm a user)
                                  "operator_required" realm a user)))
      (testing "aplicação ou conta de outro realm respondem como ausentes"
        (doseq [operation ["grant" "get" "revoke"]]
          (let [missing (it/cli "access" operation realm absent user)]
            (it/denied-without-data missing "not_found" realm user)
            (doseq [[label application account] [["aplicação externa" (:a other) user]
                                                 ["conta externa" a (:user other)]
                                                 ["ambas externas" (:a other) (:user other)]
                                                 ["conta ausente" a absent]]]
              (let [crossed (it/cli "access" operation realm application account)]
                (it/denied-without-data crossed "not_found" application account)
                (is (= (public missing) (public crossed)) (str operation ": " label)))))))
      (is (= [] (events realm-id)) "nenhuma recusa grava vínculo nem auditoria")
      (is (= [] (events (:realm-id other))))
      (testing "realm desativado não concede nem consulta, mas permite revogar"
        (access/grant! admin-ds realm a user)
        (realms/set-active! admin-ds realm false)
        (let [recorded (events realm-id)]
          (it/denied-without-data (it/cli "access" "grant" realm a user) "realm_unavailable" realm a user)
          (it/denied-without-data (it/cli "access" "get" realm a user) "realm_unavailable" realm a user)
          (is (= recorded (events realm-id))))
        (is (= {:granted false :effective false :changed true}
               (select-keys (access/revoke! admin-ds realm a user) [:granted :effective :changed])))))))

(deftest access-is-unchanged-when-the-audit-write-or-the-caller-fails
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-id user-id realm user a b]} (fixture! admin-ds runtime-ds "Acesso sem auditoria")]
      (access/grant! admin-ds realm a user)
      (let [recorded (events realm-id)]
        (try
          (jdbc/execute! migration-ds ["ALTER TABLE application_access_events ADD CONSTRAINT fixture_no_audit CHECK (FALSE) NOT VALID"])
          (doseq [[operation application] [["grant" b] ["revoke" a]]]
            (let [failed (it/cli "access" operation realm application user)]
              (is (= [5 "" "database_error"]
                     [(:status failed) (:stdout failed) (get-in failed [:json "error" "code"])])
                  operation)))
          (let [failure (try (access/revoke! admin-ds realm a user) nil
                             (catch java.sql.SQLException exception exception))]
            (is (str/includes? (str (some-> ^java.sql.SQLException failure .getMessage)) "fixture_no_audit")))
          (finally
            (jdbc/execute! migration-ds ["ALTER TABLE application_access_events DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
        (testing "quem compõe a operação numa transação própria desfaz tudo ao falhar"
          (is (= :abandonado
                 (try (jdbc/with-transaction [tx admin-ds {:isolation :read-committed}]
                        (access/write! tx realm-id (parse-uuid b) user-id "grant" (UUID/randomUUID))
                        (throw (ex-info "falha sintética do chamador" {:code :abandonado})))
                      (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))
        (is (= recorded (events realm-id)))
        (is (true? (:granted (access/get-access admin-ds realm a user))))
        (is (false? (:granted (access/get-access admin-ds realm b user))))))))

(deftest access-events-are-append-only-and-scoped-for-the-operator
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id user-id a]} (fixture! admin-ds runtime-ds "Acesso SQL")
          other (fixture! admin-ds runtime-ds "Acesso SQL externo")
          insert "INSERT INTO application_access_events (realm_id, application_id, user_id, action, changed, correlation) VALUES (?, ?, ?, 'grant', TRUE, ?)"
          attempt (fn [application account]
                    (app-test/violation
                     #(jdbc/execute! operator [insert realm-id (parse-uuid application) account (UUID/randomUUID)])))]
      (testing "o banco recusa aplicação ou conta de outro realm"
        (is (= ["23503" "application_access_events_application_fk"] (attempt (:a other) user-id)))
        (is (= ["23503" "application_access_events_user_fk"] (attempt a (:user-id other)))))
      (testing "o operador não escolhe ordem, ator ou horário nem reescreve o histórico"
        (doseq [statement ["INSERT INTO application_access_events (id, correlation) OVERRIDING SYSTEM VALUE SELECT id, correlation FROM application_access_events WHERE FALSE"
                           "INSERT INTO application_access_events (actor_role, correlation) SELECT actor_role, correlation FROM application_access_events WHERE FALSE"
                           "INSERT INTO application_access_events (connection_role, correlation) SELECT connection_role, correlation FROM application_access_events WHERE FALSE"
                           "INSERT INTO application_access_events (occurred_at, correlation) SELECT occurred_at, correlation FROM application_access_events WHERE FALSE"
                           "UPDATE application_access_events SET action = action WHERE FALSE"
                           "DELETE FROM application_access_events WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement)))
      (testing "runtime e login sem membership não leem nem escrevem"
        ;; idp_api_owner recebe na V010 as colunas do aceite; o conjunto exato é conferido em delegation-test.
        (doseq [role ["idp_runtime" "idp_admin_like"]]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege(?, 'application_access_events', 'SELECT, INSERT, UPDATE') OR has_table_privilege(?, 'application_access_events', 'DELETE') AS allowed"
                                       role role))
              role)))
      (is (= [] (events realm-id))))))

;; A consulta não toma trava. A desativação e a revogação confirmam entre as duas leituras dela, sem espera.
(deftest consultation-reads-realm-and-access-from-the-same-snapshot
  (with-open [admin-ds (db/datasource :admin)
              other-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm user a]} (fixture! admin-ds runtime-ds "Acesso instantâneo")
          realm-active! auth/realm-active!
          link #(select-keys % [:granted :effective])]
      (access/grant! admin-ds realm a user)
      (is (= {:granted true :effective true}
             (with-redefs [auth/realm-active! (fn [tx realm-id]
                                                (realm-active! tx realm-id)
                                                (realms/set-active! other-ds realm false)
                                                (access/revoke! other-ds realm a user))]
               (link (access/get-access admin-ds realm a user))))
          "responde o estado que existia quando o realm foi conferido")
      (is (= :realm-unavailable
             (try (access/get-access admin-ds realm a user) :answered
                  (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
      (realms/set-active! admin-ds realm true)
      (is (= {:granted false :effective false} (link (access/get-access admin-ds realm a user)))))))

(deftest grant-waits-for-the-realm-lock-and-sees-the-committed-suspension
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "OPERATOR")
              observer (d/superuser)]
    (let [{:keys [realm-id user-id realm user a]} (fixture! admin-ds runtime-ds "Acesso concorrente")]
      (.setAutoCommit holder false)
      (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
            _ (d/query holder "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, 'suspend', NULL, gen_random_uuid())"
                       realm-id user-id)
            attempt (future (try (access/grant! admin-ds realm a user) :granted
                                 (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
            waiting? #(seq (d/query observer "SELECT pid FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))" holder-pid))
            deadline (+ (System/currentTimeMillis) 5000)]
        (try
          (is (loop []
                (cond (waiting?) true
                      (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
                      :else false))
              "a concessão espera a trava do realm")
          (finally (.commit holder)))
        (is (= :account-unavailable (deref attempt 10000 :timeout)))
        (is (= [] (events realm-id)))))))
