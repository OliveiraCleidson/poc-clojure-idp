(ns poc-idp.client-test
  "APP-03, APP-05 e TEN-06: cliente público de uma aplicação e sua URI. Usa o mesmo contêiner da integração."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.application-test :as app-test]
            [poc-idp.applications :as applications]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.realms :as realms]
            [poc-idp.redirect-uris :as redirect-uris])
  (:import [java.util UUID]))

(def ^:private uri "https://App.Example.test:8443/cb/%7e?b=2&a=1&a=&next=%2Fhome")

(defn- fixture!
  "Realm sintético com conta responsável e uma aplicação."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds label)
        application (applications/create! admin-ds (str realm-id) "Portal" (str user-id))]
    (assoc account :realm (str realm-id) :app (str (:id application)))))

(defn- persisted [realm-id]
  {:clients (it/independent-query "SELECT id, application_id, redirect_uri FROM application_clients WHERE realm_id = ? ORDER BY created_at, id" realm-id)
   :registrations (it/independent-query "SELECT application_id, client_id, actor_role, connection_role, correlation FROM application_client_registrations WHERE realm_id = ? ORDER BY occurred_at" realm-id)})

(def ^:private nothing {:clients [] :registrations []})

;; O JSON escreve "/" como "\/": as conferências de vazamento usam o host, que aparece igual no texto.
(def ^:private host "xample.test")

(defn- public [result]
  [(:status result) (:stdout result) (dissoc (:json result) "timestamp" "correlation")])

(deftest operator-registers-and-reads-a-public-client-through-the-cli
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id realm app]} (fixture! admin-ds runtime-ds "Cliente")
          before (app-test/authority realm-id user-id)
          created (it/cli-with it/alternative-operator "client" "create" realm app uri)
          data (get-in created [:json "data"])
          client-id (parse-uuid (str (get data "id")))
          correlation (parse-uuid (str (get data "correlation")))]
      (is (= 0 (:status created)) (:stderr created))
      (is (= #{"id" "realm_id" "application_id" "redirect_uri" "created_at" "correlation"} (set (keys data)))
          "nenhum segredo")
      (is (= [realm app uri] [(get data "realm_id") (get data "application_id") (get data "redirect_uri")]))
      (is (not= app (str client-id)))
      (is (= (str correlation) (get-in created [:json "correlation"])) "envelope usa a correlação gravada")
      (is (= {:clients [{:id client-id :application_id (parse-uuid app) :redirect_uri uri}]
              :registrations [{:application_id (parse-uuid app) :client_id client-id :actor_role "idp_cli_operator"
                               :connection_role "idp_cli_operator" :correlation correlation}]}
             (persisted realm-id)))
      (let [got (it/cli "client" "get" realm app (str client-id))]
        (is (= 0 (:status got)) (:stderr got))
        (is (= (dissoc data "correlation") (get-in got [:json "data"]))))
      (testing "o piso do banco aceita o que o validador aceita e devolve o texto literal"
        (doseq [accepted redirect-uris/accepted]
          (let [client (clients/create! admin-ds realm app accepted)]
            (is (= accepted (:redirect_uri (clients/get-by-id admin-ds realm app (str (:id client))))) accepted))))
      (is (= before (app-test/authority realm-id user-id)) "cliente não dá acesso, sessão nem mandato"))))

(deftest client-refusals-leave-no-effect-and-do-not-reveal-other-scopes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id realm app]} (fixture! admin-ds runtime-ds "Cliente A")
          other (fixture! admin-ds runtime-ds "Cliente B")
          sibling (str (:id (applications/create! admin-ds realm "Irmã" (str user-id))))
          create (fn [realm app] (it/cli "client" "create" realm app uri))
          absent (str (UUID/randomUUID))]
      (testing "papel sem membership"
        (it/denied-without-data (it/cli-with it/grants-without-membership "client" "create" realm app uri)
                                "operator_required" realm app host)
        (it/denied-without-data (it/cli-with it/grants-without-membership "client" "get" realm app absent)
                                "operator_required" realm app))
      (testing "URI inválida não é ecoada"
        (doseq [invalid ["http://app.example.test/cb" "https://u:segredo@app.example.test/cb"
                         "https://app.example.test/cb#x" "https://*.example.test/cb"]]
          (let [result (it/cli "client" "create" realm app invalid)]
            (is (= [3 "" "invalid_redirect_uri"]
                   [(:status result) (:stdout result) (get-in result [:json "error" "code"])])
                invalid)
            (is (not (str/includes? (:stderr result) host)) invalid))))
      (testing "aplicação de outro realm responde como ausente"
        (let [crossed (create realm (:app other))]
          (it/denied-without-data crossed "not_found" realm (:app other) host)
          (is (= (public (create realm absent)) (public crossed)))))
      (is (= nothing (persisted realm-id)) "nenhuma recusa grava cliente nem auditoria")
      (let [client-id (str (:id (clients/create! admin-ds realm app uri)))
            after-create (persisted realm-id)]
        (testing "cliente fora do escopo responde como ausente"
          (let [missing (it/cli "client" "get" realm app absent)]
            (it/denied-without-data missing "not_found" realm app)
            (doseq [[label scope-realm scope-app] [["outra aplicação do realm" realm sibling]
                                                   ["outro realm" (:realm other) (:app other)]
                                                   ["outro realm com a aplicação original" (:realm other) app]]]
              (let [crossed (it/cli "client" "get" scope-realm scope-app client-id)]
                (it/denied-without-data crossed "not_found" client-id host)
                (is (= (public missing) (public crossed)) label)))))
        (testing "realm desativado"
          (realms/set-active! admin-ds realm false)
          (it/denied-without-data (create realm app) "realm_unavailable" realm app host)
          (it/denied-without-data (it/cli "client" "get" realm app client-id) "realm_unavailable" client-id host)
          (is (= after-create (persisted realm-id))))
        (is (= nothing (persisted (:realm-id other))))))))

(deftest client-registration-rolls-back-when-the-audit-fails
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-id realm app]} (fixture! admin-ds runtime-ds "Cliente sem auditoria")]
      (try
        (jdbc/execute! migration-ds ["ALTER TABLE application_client_registrations ADD CONSTRAINT fixture_no_audit CHECK (FALSE) NOT VALID"])
        (let [failed (it/cli "client" "create" realm app uri)]
          (is (= [5 "" "database_error"] [(:status failed) (:stdout failed) (get-in failed [:json "error" "code"])])))
        (testing "a recusa vem da auditoria, depois do INSERT do cliente"
          (let [failure (try (clients/create! admin-ds realm app uri) nil
                             (catch java.sql.SQLException exception exception))]
            (is (str/includes? (str (some-> ^java.sql.SQLException failure .getMessage)) "fixture_no_audit"))))
        (is (= nothing (persisted realm-id)))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE application_client_registrations DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (is (= 0 (:status (it/cli "client" "create" realm app uri)))))))

(deftest client-tables-grant-only-the-operator-insert-and-read
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id app]} (fixture! admin-ds runtime-ds "Cliente SQL")
          other (fixture! admin-ds runtime-ds "Cliente SQL externo")
          insert "INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
          attempt (fn [application redirect-uri]
                    (app-test/violation
                     #(jdbc/execute! operator [insert (UUID/randomUUID) realm-id (parse-uuid application) redirect-uri])))]
      (testing "o banco recusa cliente sem auditoria, aplicação de outro realm e URI fora do piso"
        (is (= ["23503" "application_clients_registration_fk"] (attempt app uri)))
        (is (= ["23503" "application_clients_application_fk"] (attempt (:app other) uri)))
        (doseq [invalid ["http://app.example.test/cb" "https://u@app.example.test/cb"
                         "https://app.example.test/cb#x" "https://app.example.test/*"
                         "https://app.example.test/com espaço"]]
          (is (= ["23514" "application_clients_redirect_uri_check"] (attempt app invalid)) invalid)))
      (testing "o operador não escolhe ator ou horário nem altera o que foi gravado"
        (doseq [statement ["INSERT INTO application_client_registrations (realm_id, application_id, client_id, actor_role, correlation) SELECT realm_id, application_id, id, 'x', id FROM application_clients WHERE FALSE"
                           "INSERT INTO application_client_registrations (realm_id, application_id, client_id, occurred_at, correlation) SELECT realm_id, application_id, id, now(), id FROM application_clients WHERE FALSE"
                           "UPDATE application_clients SET redirect_uri = redirect_uri WHERE FALSE"
                           "DELETE FROM application_clients WHERE FALSE"
                           "UPDATE application_client_registrations SET correlation = correlation WHERE FALSE"
                           "DELETE FROM application_client_registrations WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement)))
      (testing "runtime e login sem membership não leem nem escrevem"
        (doseq [role ["idp_runtime" "idp_admin_like"]
                table ["application_clients" "application_client_registrations"]]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege(?, ?, 'SELECT, INSERT, UPDATE') OR has_table_privilege(?, ?, 'DELETE') AS allowed"
                                       role table role table))
              (str role " " table)))
        ;; V016: o dono da API lê colunas do cliente para o /authorize, sem escrever nem ler o cadastro.
        (doseq [[table privileges] [["application_clients" "INSERT, UPDATE"]
                                    ["application_client_registrations" "SELECT, INSERT, UPDATE"]]]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege('idp_api_owner', ?, ?) OR has_table_privilege('idp_api_owner', ?, 'DELETE') AS allowed"
                                       table privileges table))
              (str "idp_api_owner " table))))
      (is (= nothing (persisted realm-id))))))

(deftest client-registration-waits-for-the-realm-lock-and-sees-the-committed-deactivation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "ADMIN")
              observer (d/superuser)]
    (let [{:keys [realm-id realm app]} (fixture! admin-ds runtime-ds "Cliente concorrente")]
      (.setAutoCommit holder false)
      (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
            _ (d/query holder "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" realm)
            _ (jdbc/execute! holder ["UPDATE realms SET active = FALSE WHERE id = ?" realm-id])
            attempt (future (try (clients/create! admin-ds realm app uri) :created
                                 (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
            waiting? #(seq (d/query observer "SELECT pid FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))" holder-pid))
            deadline (+ (System/currentTimeMillis) 5000)]
        (try
          (is (loop []
                (cond (waiting?) true
                      (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
                      :else false))
              "o cadastro espera a trava do realm")
          (finally (.commit holder)))
        (is (= :realm-unavailable (deref attempt 10000 :timeout)))
        (is (= nothing (persisted realm-id)))))))
