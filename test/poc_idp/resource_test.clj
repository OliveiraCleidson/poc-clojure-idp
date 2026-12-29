(ns poc-idp.resource-test
  "RES-01 a RES-04 e TEN-06: API por ambiente, audiência, escopos e permissão por cliente. Usa o mesmo contêiner da
  integração."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.access :as access]
            [poc-idp.application-test :as app-test]
            [poc-idp.applications :as applications]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.redirect-uris :as redirect-uris]
            [poc-idp.resources :as resources])
  (:import [java.util UUID]))

(defn- without-userinfo-guard
  "Recusa de write com a guarda do UserInfo de table desligada só nesta transação, sempre desfeita. A escrita sai com
  o papel do operador, como na recusa da guarda. Devolve o que app-test/violation devolve."
  [root table write]
  (app-test/violation
   #(jdbc/with-transaction [tx root {:rollback-only true}]
      (jdbc/execute! tx [(str "ALTER TABLE public." table " DISABLE TRIGGER " table "_userinfo_guard")])
      (jdbc/execute! tx ["SET LOCAL ROLE idp_operator"])
      (write tx))))

(defn- userinfo-guard-state [table]
  (:state (first (it/independent-query
                  "SELECT tgenabled::text AS state FROM pg_trigger WHERE tgrelid = ?::regclass AND tgname = ?"
                  (str "public." table) (str table "_userinfo_guard")))))

(defn- fixture!
  "Realm sintético com as aplicações Lena e Tutor, um cliente em cada."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        register (fn [name host]
                   (let [app (str (:id (applications/create! admin-ds realm name (str user-id))))]
                     {:app app
                      :client (str (:id (clients/create! admin-ds realm app (str "https://" host "/cb"))))}))]
    (assoc account
           :realm realm
           :lena (register "Lena" "lena.example.test")
           :tutor (register "Tutor" "tutor.example.test"))))

(defn- api!
  "API em um ambiente, já com os escopos pedidos."
  [ds realm resource-key environment audience & scopes]
  (let [id (str (:id (resources/create! ds realm resource-key environment audience)))]
    (doseq [scope scopes]
      (resources/add-scope! ds realm id scope))
    id))

(defn- permit! [ds realm {:keys [app client]} resource & scopes]
  (resources/set-client-scopes! ds realm app client resource scopes))

(defn- permitted [ds realm {:keys [app client]} resource]
  (:scopes (resources/get-client-scopes ds realm app client resource)))

(defn- persisted [realm-id]
  {:resources (it/independent-query "SELECT id, resource_key, environment, audience_uri FROM api_resources WHERE realm_id = ? ORDER BY created_at, id" realm-id)
   :registrations (it/independent-query "SELECT resource_id, actor_role, connection_role, correlation FROM api_resource_registrations WHERE realm_id = ? ORDER BY occurred_at" realm-id)
   :scopes (it/independent-query "SELECT resource_id, scope, actor_role, connection_role, correlation FROM api_resource_scopes WHERE realm_id = ? ORDER BY occurred_at, scope" realm-id)
   :sets (it/independent-query "SELECT id, application_id, client_id, resource_id, changed, actor_role, connection_role, correlation FROM client_scope_sets WHERE realm_id = ? ORDER BY id" realm-id)
   :items (it/independent-query "SELECT set_id, resource_id, scope FROM client_scope_set_items WHERE realm_id = ? ORDER BY set_id, scope" realm-id)})

(defn- public [result]
  [(:status result) (:stdout result) (dissoc (:json result) "timestamp" "correlation")])

(defn- refused [f]
  (try (f) :accepted
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(deftest operator-registers-apis-and-permits-scopes-through-the-cli
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id realm lena tutor]} (fixture! admin-ds runtime-ds "Recursos")
          before (app-test/authority realm-id user-id)
          run (fn [& args]
                (let [result (apply it/cli-with it/alternative-operator args)]
                  (is (= 0 (:status result)) (:stderr result))
                  result))
          data (fn [& args] (get-in (apply run args) [:json "data"]))
          write! (fn [& args]
                   (let [result (apply run args)
                         written (get-in result [:json "data"])]
                     (is (= (get written "correlation") (get-in result [:json "correlation"]))
                         "envelope usa a correlação gravada")
                     written))
          lena-prod (write! "resource" "create" realm "lena" "prod" "https://api.example.test/lena")
          id (get lena-prod "id")
          ;; A mesma chave em outro ambiente e outra API no mesmo ambiente.
          lena-dev (api! admin-ds realm "lena" "dev" "https://dev.example.test/lena" "cursos:ler")
          tutor-prod (api! admin-ds realm "tutor" "prod" "https://api.example.test/tutor" "cursos:ler")]
      (is (= #{"id" "realm_id" "resource_key" "environment" "audience_uri" "created_at" "scopes" "correlation"}
             (set (keys lena-prod))))
      (is (= [realm "lena" "prod" "https://api.example.test/lena" []]
             (mapv lena-prod ["realm_id" "resource_key" "environment" "audience_uri" "scopes"])))
      (write! "resource" "add-scope" realm id "cursos:ler")
      (write! "resource" "add-scope" realm id "cursos:escrever")
      (is (= ["conta:email" "cursos:escrever" "cursos:ler"]
             (get (write! "resource" "add-scope" realm id "conta:email") "scopes"))
          "nome composto que contém um reservado é aceito")
      (testing "consulta pelo id e pela chave com o ambiente"
        (let [by-id (data "resource" "get" realm id)]
          (is (= by-id (data "resource" "find" realm "lena" "prod")))
          (is (= (dissoc lena-prod "scopes" "correlation") (dissoc by-id "scopes")))))
      (testing "o conjunto substitui o anterior e não repete nomes"
        (let [set-lena #(write! "client" "set-scopes" realm (:app lena) (:client lena) id
                                "cursos:ler" "cursos:escrever" "cursos:ler")
              first-write (set-lena)]
          (is (= [["cursos:escrever" "cursos:ler"] true] (mapv first-write ["scopes" "changed"])))
          (is (= [["cursos:escrever" "cursos:ler"] false] (mapv (set-lena) ["scopes" "changed"])))))
      (write! "client" "set-scopes" realm (:app tutor) (:client tutor) tutor-prod "cursos:ler")
      (testing "Lena e Tutor recebem retornos distintos e nada soma entre ambientes ou APIs"
        (let [got (data "client" "get-scopes" realm (:app lena) (:client lena) id)]
          (is (= {"realm_id" realm "application_id" (:app lena) "client_id" (:client lena) "resource_id" id
                  "scopes" ["cursos:escrever" "cursos:ler"]}
                 got)))
        (is (= ["cursos:ler"] (get (data "client" "get-scopes" realm (:app tutor) (:client tutor) tutor-prod) "scopes")))
        (is (= [] (permitted admin-ds realm lena lena-dev)) "o mesmo nome em outro ambiente é outro escopo")
        (is (= [] (permitted admin-ds realm lena tutor-prod)) "o mesmo nome em outra API também")
        (is (= [] (permitted admin-ds realm tutor id)))
        (permit! admin-ds realm lena lena-dev "cursos:ler")
        (is (= [["cursos:escrever" "cursos:ler"] ["cursos:ler"]]
               [(permitted admin-ds realm lena id) (permitted admin-ds realm lena lena-dev)])
            "o segundo ambiente é autorizado à parte"))
      (testing "auditoria de cadastro, catálogo e substituições"
        (let [{:keys [registrations scopes sets items]} (persisted realm-id)
              roles (fn [rows] (set (map (juxt :actor_role :connection_role) rows)))]
          (is (= [3 5 4] (mapv count [registrations scopes sets])))
          (is (= 6 (count items)))
          (is (= (parse-uuid (get lena-prod "correlation"))
                 (:correlation (first (filter #(= (parse-uuid id) (:resource_id %)) registrations)))))
          (is (contains? (roles registrations) ["idp_cli_operator" "idp_cli_operator"]))
          (is (= [true false true true] (mapv :changed sets)))
          (is (= 4 (count (set (map :correlation sets)))))))
      (is (= before (app-test/authority realm-id user-id)) "nenhum mandato, sessão, geração ou evento de conta")
      (is (= [{:total 0}] (it/independent-query "SELECT count(*) AS total FROM application_access_events WHERE realm_id = ?" realm-id))
          "permissão de cliente não concede acesso de conta"))))

(deftest resource-refusals-leave-no-effect-and-do-not-cross-scopes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Recursos A")
          other (fixture! admin-ds runtime-ds "Recursos B")
          audience "https://api.example.test/lena"
          absent (str (UUID/randomUUID))
          lena-prod (api! admin-ds realm "lena" "prod" audience "cursos:ler" "cursos:escrever")
          tutor-prod (api! admin-ds realm "tutor" "prod" "https://api.example.test/tutor" "cursos:ler")
          ;; Outro realm repete chave, ambiente, audiência e nomes de escopo.
          external (api! admin-ds (:realm other) "lena" "prod" audience "cursos:ler")
          _ (permit! admin-ds realm lena lena-prod "cursos:ler")
          recorded (persisted realm-id)
          external-recorded (persisted (:realm-id other))]
      (testing "papel sem membership"
        (doseq [args [["resource" "create" realm "novo" "prod" "https://api.example.test/novo"]
                      ["resource" "get" realm lena-prod]
                      ["resource" "find" realm "lena" "prod"]
                      ["resource" "add-scope" realm lena-prod "cursos:apagar"]
                      ["client" "set-scopes" realm (:app lena) (:client lena) lena-prod]
                      ["client" "get-scopes" realm (:app lena) (:client lena) lena-prod]]]
          (it/denied-without-data (apply it/cli-with it/grants-without-membership args)
                                  "operator_required" realm lena-prod)))
      (testing "entrada inválida sai com 3 e não é ecoada"
        (doseq [[args code echoed]
                [[["resource" "create" realm "Maiusculo" "prod" audience] "invalid_resource_key" "Maiusculo"]
                 [["resource" "create" realm "novo" "PROD" audience] "invalid_environment" "PROD"]
                 [["resource" "create" realm "novo" "prod" "https://segredo.example.test/x?"]
                  "invalid_audience_uri" "segredo"]
                 [["resource" "add-scope" realm lena-prod "offline_access"] "invalid_scope" nil]]]
          (let [result (apply it/cli args)]
            (is (= [3 "" code] [(:status result) (:stdout result) (get-in result [:json "error" "code"])]) args)
            (when echoed (is (not (str/includes? (:stderr result) echoed)) code)))))
      (testing "duplicidade tem recusa própria, inclusive de audiência entre ambientes"
        (it/denied-without-data (it/cli "resource" "create" realm "lena" "prod" "https://api.example.test/outra")
                                "resource_exists" realm lena-prod)
        (it/denied-without-data (it/cli "resource" "create" realm "lena" "dev" audience)
                                "audience_in_use" realm lena-prod)
        (it/denied-without-data (it/cli "resource" "add-scope" realm lena-prod "cursos:ler")
                                "scope_exists" lena-prod))
      (testing "aplicação, cliente ou API fora do escopo respondem como ausentes"
        (let [missing (it/cli "resource" "get" realm absent)]
          (it/denied-without-data missing "not_found" absent)
          (is (= "Cadastro não encontrado no escopo informado." (get-in missing [:json "error" "message"])))
          (is (= (public missing) (public (it/cli "resource" "get" realm external))))
          (is (= (public missing) (public (it/cli "resource" "find" realm "nao-existe" "prod"))))
          (is (= (public missing) (public (it/cli "resource" "add-scope" realm external "cursos:apagar")))))
        (let [command (fn [operation app client resource]
                        (it/cli "client" operation realm app client resource))]
          (doseq [operation ["set-scopes" "get-scopes"]]
            (let [missing (command operation (:app lena) (:client lena) absent)]
              (it/denied-without-data missing "not_found" absent)
              (is (= "Cadastro não encontrado no escopo informado." (get-in missing [:json "error" "message"])))
              (doseq [[label app client resource]
                      [["API de outro realm" (:app lena) (:client lena) external]
                       ["cliente de outro realm" (:app lena) (:client (:lena other)) lena-prod]
                       ["aplicação e cliente de outro realm" (:app (:lena other)) (:client (:lena other)) lena-prod]
                       ["cliente de outra aplicação" (:app tutor) (:client lena) lena-prod]
                       ["aplicação de outro cliente" (:app lena) (:client tutor) lena-prod]]]
                (is (= (public missing) (public (command operation app client resource)))
                    (str operation ": " label)))))))
      (testing "escopo desconhecido rejeita o conjunto inteiro"
        (it/denied-without-data (it/cli "client" "set-scopes" realm (:app lena) (:client lena) lena-prod
                                        "cursos:escrever" "nao:definido")
                                "unknown_scope" lena-prod)
        (is (= :unknown-scope (refused #(permit! admin-ds realm tutor tutor-prod "cursos:ler" "cursos:escrever")))
            "definido só na outra API"))
      (is (= recorded (persisted realm-id)) "nenhuma recusa grava cadastro, escopo, conjunto ou auditoria")
      (is (= external-recorded (persisted (:realm-id other))))
      (is (= ["cursos:ler"] (permitted admin-ds realm lena lena-prod)))
      (testing "audiência e chave são literais"
        (doseq [[resource-key literal] [["barra" (str audience "/")]
                                        ["caixa" "https://API.example.test/lena"]
                                        ["porta" "https://api.example.test:443/lena"]]]
          (is (= literal (:audience_uri (resources/create! admin-ds realm resource-key "prod" literal))) literal))))))

(deftest reducing-to-empty-preserves-neighbours-and-works-on-a-suspended-realm
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Recursos redução")
          sibling {:app (:app lena)
                   :client (str (:id (clients/create! admin-ds realm (:app lena) "https://lena.example.test/outro")))}
          lena-prod (api! admin-ds realm "lena" "prod" "https://api.example.test/lena" "a" "b")
          lena-dev (api! admin-ds realm "lena" "dev" "https://dev.example.test/lena" "a")
          tutor-prod (api! admin-ds realm "tutor" "prod" "https://api.example.test/tutor" "a")
          neighbours #(vector (permitted admin-ds realm lena lena-dev)
                              (permitted admin-ds realm sibling lena-prod)
                              (permitted admin-ds realm tutor tutor-prod))
          empty-set #(it/cli "client" "set-scopes" realm (:app %1) (:client %1) %2)]
      (permit! admin-ds realm lena lena-prod "a" "b")
      (permit! admin-ds realm lena lena-dev "a")
      (permit! admin-ds realm sibling lena-prod "b")
      (permit! admin-ds realm tutor tutor-prod "a")
      (testing "sem escopos o comando retira tudo daquela instância"
        (let [result (empty-set lena lena-prod)]
          (is (= 0 (:status result)) (:stderr result))
          (is (= [[] true] (mapv (get-in result [:json "data"]) ["scopes" "changed"])))
          (is (= (get-in result [:json "data" "correlation"]) (get-in result [:json "correlation"]))))
        (is (false? (:changed (permit! admin-ds realm lena lena-prod))))
        (is (= [] (permitted admin-ds realm lena lena-prod)))
        (is (= [["a"] ["b"] ["a"]] (neighbours))))
      (testing "realm desativado só aceita a retirada total"
        (realms/set-active! admin-ds realm false)
        (let [recorded (persisted realm-id)]
          (doseq [args [["resource" "create" realm "novo" "prod" "https://api.example.test/novo"]
                        ["resource" "add-scope" realm lena-prod "c"]
                        ["resource" "get" realm lena-prod]
                        ["resource" "find" realm "lena" "prod"]
                        ["client" "set-scopes" realm (:app tutor) (:client tutor) tutor-prod "a"]
                        ["client" "get-scopes" realm (:app tutor) (:client tutor) tutor-prod]]]
            (it/denied-without-data (apply it/cli args) "realm_unavailable" realm lena-prod))
          (is (= recorded (persisted realm-id)))
          (let [result (empty-set tutor tutor-prod)]
            (is (= 0 (:status result)) (:stderr result)))
          (let [after (persisted realm-id)]
            (is (= (dissoc recorded :sets) (dissoc after :sets)) "só a versão vazia foi acrescentada")
            (is (= (inc (count (:sets recorded))) (count (:sets after))))))
        (realms/set-active! admin-ds realm true)
        (is (= [["a"] ["b"] []] (neighbours)))))))

(deftest a-late-failure-leaves-no-partial-registration-or-set
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-id realm lena]} (fixture! admin-ds runtime-ds "Recursos falha tardia")
          resource (api! admin-ds realm "lena" "prod" "https://api.example.test/lena" "a:anterior" "a:primeiro" "z:ultimo")
          _ (permit! admin-ds realm lena resource "a:anterior")
          recorded (persisted realm-id)
          with-check (fn [table expression f]
                       (try
                         (jdbc/execute! migration-ds [(str "ALTER TABLE " table " ADD CONSTRAINT fixture_late CHECK (" expression ") NOT VALID")])
                         (f)
                         (finally
                           (jdbc/execute! migration-ds [(str "ALTER TABLE " table " DROP CONSTRAINT IF EXISTS fixture_late")]))))
          failure (fn [f] (try (f) "aceitou" (catch java.sql.SQLException exception (ex-message exception))))]
      (testing "a falha no segundo item desfaz o cabeçalho e o primeiro"
        (with-check "client_scope_set_items" "scope <> 'z:ultimo'"
          (fn []
            (let [result (it/cli "client" "set-scopes" realm (:app lena) (:client lena) resource
                                 "z:ultimo" "a:primeiro")]
              (is (= [5 "" "database_error"]
                     [(:status result) (:stdout result) (get-in result [:json "error" "code"])])))
            ;; Os itens entram em ordem: a recusa nomeia o segundo, depois de o primeiro ter sido aceito.
            (let [message (failure #(permit! admin-ds realm lena resource "z:ultimo" "a:primeiro"))]
              (is (str/includes? message "fixture_late") message)
              (is (str/includes? message "z:ultimo") message)))))
      (testing "a falha na auditoria do cadastro desfaz a instância"
        (with-check "api_resource_registrations" "FALSE"
          (fn []
            (is (str/includes? (failure #(api! admin-ds realm "nova" "prod" "https://api.example.test/nova"))
                               "fixture_late")))))
      (is (= recorded (persisted realm-id)))
      (is (= ["a:anterior"] (permitted admin-ds realm lena resource)))
      (is (= ["a:primeiro" "z:ultimo"] (:scopes (permit! admin-ds realm lena resource "z:ultimo" "a:primeiro")))))))

(def ^:private tables
  ["api_resources" "api_resource_registrations" "api_resource_scopes" "client_scope_sets" "client_scope_set_items"])

(deftest resource-tables-grant-only-the-operator-insert-and-read
  (with-open [operator (d/connect "OPERATOR")]
    (testing "o operador não altera nem apaga o que foi gravado"
      (doseq [table tables
              statement [(str "UPDATE " table " SET realm_id = realm_id WHERE FALSE")
                         (str "DELETE FROM " table " WHERE FALSE")
                         (str "TRUNCATE " table)]]
        (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement)))
    (testing "nem escolhe ator, horário, identidade ou a transação da versão"
      (doseq [[table column] [["api_resources" "created_at"]
                              ["api_resource_registrations" "actor_role"]
                              ["api_resource_registrations" "connection_role"]
                              ["api_resource_registrations" "occurred_at"]
                              ["api_resource_scopes" "actor_role"]
                              ["api_resource_scopes" "connection_role"]
                              ["api_resource_scopes" "occurred_at"]
                              ["client_scope_sets" "id"]
                              ["client_scope_sets" "recorded_xid"]
                              ["client_scope_sets" "actor_role"]
                              ["client_scope_sets" "connection_role"]
                              ["client_scope_sets" "occurred_at"]
                              ["client_scope_set_items" "recorded_xid"]
                              ["client_scope_set_items" "recorded_at"]]]
        (let [statement (str "INSERT INTO " table " (" column ") "
                             (when (= "id" column) "OVERRIDING SYSTEM VALUE ")
                             "VALUES (NULL)")]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement))
        (is (= [{:allowed false}]
               (it/independent-query "SELECT has_column_privilege('idp_operator', ?, ?, 'INSERT, UPDATE') AS allowed"
                                     table column))
            (str table "." column))))
    (testing "runtime, emissores e login sem membership não alcançam nada"
      (doseq [role ["public" "idp_runtime" "idp_admin_like" "idp_mailer_login" "idp_recovery_login"]]
        (doseq [table tables]
          (is (= [{:allowed false}]
                 (it/independent-query "SELECT has_any_column_privilege(?, ?, 'SELECT, INSERT, UPDATE, REFERENCES') OR has_table_privilege(?, ?, 'DELETE, TRUNCATE, TRIGGER') AS allowed"
                                       role table role table))
              (str role " " table)))))
    (testing "o dono da API tem só as colunas que as funções da V016 e da V021 usam, sem outro privilégio nem repasse"
      (doseq [[table [readable insertable]]
              {"api_resources" [["id" "realm_id" "resource_key" "environment" "audience_uri"] []]
               "api_resource_registrations" [[] []]
               "api_resource_scopes" [[] []]
               "client_scope_sets" [["id" "realm_id" "application_id" "client_id" "resource_id" "refresh_enabled"]
                                    ["realm_id" "application_id" "client_id" "resource_id" "changed" "refresh_enabled"
                                     "actor_role" "connection_role" "correlation"]]
               "client_scope_set_items" [["set_id" "realm_id" "resource_id" "scope"]
                                         ["set_id" "realm_id" "resource_id" "scope"]]
               "application_clients" [["id" "realm_id" "application_id" "redirect_uri" "client_type" "suspended_at"]
                                      []]}]
        (is (= (set (concat (for [column readable] [column "SELECT"]) (for [column insertable] [column "INSERT"])))
               (set (map (juxt :column_name :privilege)
                         (it/independent-query "SELECT a.attname::text AS column_name, p AS privilege FROM pg_attribute a CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p WHERE a.attrelid = ?::regclass AND a.attnum > 0 AND NOT a.attisdropped AND has_column_privilege('idp_api_owner', a.attrelid, a.attnum, p)"
                                               table))))
            table)
        (is (= [{:allowed false}]
               (it/independent-query "SELECT has_table_privilege('idp_api_owner', ?, 'DELETE, TRUNCATE, TRIGGER') OR has_any_column_privilege('idp_api_owner', ?, 'SELECT WITH GRANT OPTION, INSERT WITH GRANT OPTION, UPDATE WITH GRANT OPTION, REFERENCES WITH GRANT OPTION') AS allowed"
                                     table table))
            table)))
    (testing "ninguém além do dono mexe na sequência que ordena as versões"
      (doseq [role ["public" "idp_operator" "idp_runtime" "idp_admin_like"]]
        (is (= [{:allowed false}]
               (it/independent-query "SELECT has_sequence_privilege(?, 'public.client_scope_sets_id_seq', 'USAGE, SELECT, UPDATE') AS allowed"
                                     role))
            role)))))

(deftest the-database-enforces-scope-links-and-closes-each-version-for-direct-sql
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              root (d/superuser)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Recursos SQL")
          other (fixture! admin-ds runtime-ds "Recursos SQL externo")
          prod (api! admin-ds realm "lena" "prod" "https://api.example.test/lena" "comum" "so-prod")
          dev (api! admin-ds realm "lena" "dev" "https://dev.example.test/lena" "comum" "so-dev")
          external (api! admin-ds (:realm other) "lena" "prod" "https://api.example.test/lena" "comum")
          _ (permit! admin-ds realm lena prod "comum")
          recorded (persisted realm-id)
          uuid parse-uuid
          insert-resource (fn [realm-id resource-key environment audience]
                            (app-test/violation
                             #(jdbc/execute! operator ["INSERT INTO api_resources (id, realm_id, resource_key, environment, audience_uri) VALUES (?, ?, ?, ?, ?)"
                                                       (UUID/randomUUID) realm-id resource-key environment audience])))
          scope-insert "INSERT INTO api_resource_scopes (realm_id, resource_id, scope, correlation) VALUES (?, ?, ?, ?)"
          scope-row (fn [resource scope]
                      [scope-insert realm-id (uuid resource) scope (UUID/randomUUID)])
          insert-scope (fn [resource scope]
                         (app-test/violation #(jdbc/execute! operator (scope-row resource scope))))
          header "INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation) VALUES (?, ?, ?, ?, TRUE, ?) RETURNING id"
          insert-set (fn [ds app client resource]
                       (:id (jdbc/execute-one! ds [header realm-id (uuid app) (uuid client) (uuid resource) (UUID/randomUUID)]
                                               {:builder-fn rs/as-unqualified-lower-maps})))
          item "INSERT INTO client_scope_set_items (set_id, realm_id, resource_id, scope) VALUES (?, ?, ?, ?)"
          ;; Cabeçalho e item na mesma transação, sempre desfeita.
          insert-item (fn [item-realm resource scope]
                        (app-test/violation
                         #(jdbc/with-transaction [tx operator {:rollback-only true}]
                            (let [set-id (insert-set tx (:app lena) (:client lena) prod)]
                              (jdbc/execute! tx [item set-id item-realm (uuid resource) scope])))))]
      (testing "cadastro direto sem auditoria, em realm inexistente ou fora do piso"
        (is (= ["23503" "api_resources_registration_fk"]
               (insert-resource realm-id "direta" "prod" "https://api.example.test/direta")))
        (is (= ["23503" "api_resources_realm_fk"]
               (insert-resource (UUID/randomUUID) "direta" "prod" "https://api.example.test/direta")))
        (is (= ["23514" "api_resources_resource_key_check"]
               (insert-resource realm-id "Direta" "prod" "https://api.example.test/direta")))
        (is (= ["23514" "api_resources_environment_check"]
               (insert-resource realm-id "direta" "-prod" "https://api.example.test/direta")))
        (doseq [invalid ["http://api.example.test" "https://u@api.example.test" "https://api.example.test?"
                         "https://api.example.test/x?a=1" "https://api.example.test#" "https://*.example.test"
                         "https://api.example.test/com espaço"
                         (str "https://api.example.test/" (apply str (repeat 2024 "a")))]]
          (is (= ["23514" "api_resources_audience_uri_check"]
                 (insert-resource realm-id "direta" "prod" invalid))
              (subs invalid 0 (min 60 (count invalid))))))
      (testing "chave com ambiente e audiência são únicas no realm, cada uma pela própria restrição"
        (is (= ["23505" "api_resources_key_environment_unique"]
               (insert-resource realm-id "lena" "prod" "https://api.example.test/livre")))
        (is (= ["23505" "api_resources_audience_unique"]
               (insert-resource realm-id "livre" "prod" "https://api.example.test/lena"))))
      (testing "o piso aceita o que o validador aceita, até 2048 bytes"
        (let [longest (str "https://api.example.test/" (apply str (repeat 2023 "a")))
              accepted (cons longest (remove #(str/includes? % "?") redirect-uris/accepted))]
          (is (= 2048 (count longest)))
          (doseq [[index audience] (map-indexed vector accepted)]
            (is (= audience (:audience_uri (resources/create! admin-ds (:realm other) (str "literal-" index) "prod" audience)))
                (subs audience 0 (min 60 (count audience)))))))
      (testing "escopo fora do piso, reservado ou em API de outro realm"
        (doseq [scope ["openid" "offline_access" "profile" "email" "address" "phone"]]
          (is (= ["23514" "api_resource_scopes_reserved_check"] (insert-scope prod scope)) scope))
        (doseq [scope ["" "*" "cursos:*" "com espaço" "a\"b" "a\\b" "ação" (apply str (repeat 129 "a"))]]
          (is (= ["23514" "api_resource_scopes_scope_check"] (insert-scope prod scope)) scope))
        (is (= ["23503" "api_resource_scopes_userinfo_guard"] (insert-scope external "novo"))))
      (testing "versão só com o trio e a API do mesmo realm"
        (doseq [[constraint app client resource]
                [["client_scope_sets_client_fk" (:app lena) (:client tutor) prod]
                 ["client_scope_sets_client_fk" (:app (:lena other)) (:client (:lena other)) prod]
                 ["client_scope_sets_userinfo_guard" (:app lena) (:client lena) external]]]
          (is (= ["23503" constraint]
                 (app-test/violation #(insert-set operator app client resource))))))
      (testing "sem a guarda do UserInfo, só numa transação desfeita, a própria FK recusa a API de outro realm"
        (is (= ["23503" "api_resource_scopes_resource_fk"]
               (without-userinfo-guard root "api_resource_scopes"
                                       #(jdbc/execute! % (scope-row external "novo")))))
        (is (= ["23503" "client_scope_sets_resource_fk"]
               (without-userinfo-guard root "client_scope_sets"
                                       #(insert-set % (:app lena) (:client lena) external))))
        (is (= ["O" "O"] (mapv userinfo-guard-state ["api_resource_scopes" "client_scope_sets"]))
            "as guardas seguem ligadas"))
      (testing "realm_id ou resource_id nulo segue para o NOT NULL, com a guarda ligada"
        (doseq [[column row-realm row-resource] [["realm_id" nil (uuid prod)] ["resource_id" realm-id nil]]
                statement [[scope-insert row-realm row-resource "nulo" (UUID/randomUUID)]
                           [header row-realm (uuid (:app lena)) (uuid (:client lena)) row-resource (UUID/randomUUID)]]]
          (is (= ["23502" nil] (app-test/violation #(jdbc/execute! operator statement))) column)))
      (testing "item preso à mesma instância da versão e do catálogo"
        (is (nil? (insert-item realm-id prod "so-prod")) "controle: o par correto passa")
        (is (= ["23503" "client_scope_set_items_scope_fk"] (insert-item realm-id prod "so-dev")))
        (is (= ["23503" "client_scope_set_items_set_fk"] (insert-item realm-id dev "so-dev")))
        (is (= ["23503" "client_scope_set_items_set_fk"] (insert-item (:realm-id other) external "comum"))))
      (testing "versão confirmada não recebe item depois"
        (let [set-id (:id (first (d/query root "SELECT id FROM client_scope_sets WHERE realm_id = ?" realm-id)))]
          (is (= ["23503" "client_scope_set_items_set_fk"]
                 (app-test/violation #(jdbc/execute! operator [item set-id realm-id (uuid prod) "so-prod"]))))))
      (testing "nem quando a contagem de xid se repete: o instante também precisa coincidir"
        (jdbc/with-transaction [tx operator {:rollback-only true}]
          (let [{:keys [xid at]} (first (d/query tx "SELECT pg_current_xact_id()::text AS xid, transaction_timestamp()::text AS at"))
                ;; Cabeçalho como uma restauração lógica o traria, gravado pela fixture com o xid desta transação.
                restored (fn [recorded-xid occurred-at]
                           (:id (first (d/query root "INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation, recorded_xid, occurred_at) VALUES (?, ?, ?, ?, TRUE, ?, ?::xid8, ?::timestamptz) RETURNING id"
                                                realm-id (uuid (:app tutor)) (uuid (:client tutor)) (uuid prod)
                                                (UUID/randomUUID) recorded-xid occurred-at))))
                same-instant (restored xid at)
                other-xid (restored (str (inc (parse-long xid))) at)
                earlier (:id (first (d/query root "INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation, recorded_xid, occurred_at) VALUES (?, ?, ?, ?, TRUE, ?, ?::xid8, ?::timestamptz - interval '1 microsecond') RETURNING id"
                                             realm-id (uuid (:app tutor)) (uuid (:client tutor)) (uuid prod)
                                             (UUID/randomUUID) xid at)))]
            (is (nil? (app-test/violation #(jdbc/execute! tx [item same-instant realm-id (uuid prod) "comum"])))
                "controle: com xid e instante iguais a chave confere")
            ;; O savepoint mantém a transação utilizável para a recusa seguinte.
            (let [savepoint (.setSavepoint ^java.sql.Connection tx)]
              (is (= ["23503" "client_scope_set_items_set_fk"]
                     (app-test/violation #(jdbc/execute! tx [item other-xid realm-id (uuid prod) "comum"])))
                  "com o instante igual, só o xid diverge")
              (.rollback ^java.sql.Connection tx savepoint))
            (is (= ["23503" "client_scope_set_items_set_fk"]
                   (app-test/violation #(jdbc/execute! tx [item earlier realm-id (uuid prod) "comum"])))))))
      (d/query root "DELETE FROM client_scope_sets WHERE realm_id = ? AND client_id = ? RETURNING id" realm-id (uuid (:client tutor)))
      (is (= (dissoc recorded :resources :registrations) (dissoc (persisted realm-id) :resources :registrations)))
      (is (= ["comum"] (permitted admin-ds realm lena prod))))))

(defn- waiting-on [observer holder-pid]
  (count (d/query observer "SELECT pid FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))" holder-pid)))

(defn- race!
  "Segura a trava do realm, dispara as tentativas, confirma que todas esperam e libera."
  [realm before-commit attempts]
  (with-open [holder (d/connect "ADMIN")
              observer (d/superuser)]
    (.setAutoCommit holder false)
    (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
          _ (d/query holder "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" realm)
          _ (before-commit holder)
          running (mapv (fn [attempt] (future (refused attempt))) attempts)
          deadline (+ (System/currentTimeMillis) 2500)]
      (try
        (is (loop []
              (cond (= (count attempts) (waiting-on observer holder-pid)) true
                    (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
                    :else false))
            "todas esperam a trava do realm")
        (finally (.commit holder)))
      (mapv #(deref % 10000 :timeout) running))))

(deftest concurrent-writes-are-serialized-by-the-realm-lock
  ;; O pool administrativo tem uma conexão: cada tentativa usa o seu para disputar no banco.
  (with-open [admin-ds (db/datasource :admin)
              second-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Recursos concorrentes")
          audience "https://api.example.test/disputada"]
      (testing "a mesma audiência em duas instâncias: uma entra, a outra recebe o conflito específico"
        (is (= #{:accepted :audience-in-use}
               (set (race! realm (fn [_])
                           [#(resources/create! admin-ds realm "alfa" "prod" audience)
                            #(resources/create! second-ds realm "beta" "dev" audience)]))))
        (is (= [1 1] (mapv count ((juxt :resources :registrations) (persisted realm-id))))))
      (let [resource (api! admin-ds realm "lena" "prod" "https://api.example.test/lena" "a" "b")]
        (testing "duas substituições simultâneas nunca somam"
          (is (= [:accepted :accepted]
                 (race! realm (fn [_])
                        [#(permit! admin-ds realm lena resource "a")
                         #(permit! second-ds realm lena resource "b")])))
          (is (contains? #{["a"] ["b"]} (permitted admin-ds realm lena resource)))
          (is (= [2 2] (mapv count ((juxt :sets :items) (persisted realm-id))))))
        (testing "quem esperou vê a desativação confirmada: só a retirada passa"
          (permit! admin-ds realm tutor resource "a")
          (is (= [:realm-unavailable :accepted]
                 (race! realm #(jdbc/execute! % ["UPDATE realms SET active = FALSE WHERE id = ?" realm-id])
                        [#(permit! admin-ds realm lena resource "a" "b")
                         #(permit! second-ds realm tutor resource)])))
          (realms/set-active! admin-ds realm true)
          (is (= [] (permitted admin-ds realm tutor resource)))
          (is (contains? #{["a"] ["b"]} (permitted admin-ds realm lena resource))))))))

(defn- upgrade-state [root]
  [(d/query root "SELECT * FROM applications")
   (d/query root "SELECT * FROM application_clients")
   (d/query root "SELECT * FROM application_access_events ORDER BY id")
   ;; Privilégios um a um e ordenados: reaplicar pode mudar a ordem interna da ACL sem mudar o acesso.
   (d/query root "SELECT c.relname::text, x.attname, x.grantee::regrole::text AS grantee, x.privilege_type, x.is_grantable FROM pg_class c CROSS JOIN LATERAL (SELECT '' AS attname, a.* FROM aclexplode(c.relacl) a UNION ALL SELECT t.attname::text, a.* FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE t.attrelid = c.oid) x WHERE c.relnamespace = 'public'::regnamespace AND c.relname !~ '^(api_resource|client_scope_)' ORDER BY 1, 2, 3, 4")])

(defn- resource-state [root]
  [(d/query root "SELECT * FROM api_resources ORDER BY id")
   (d/query root "SELECT * FROM api_resource_registrations ORDER BY resource_id")
   (d/query root "SELECT * FROM api_resource_scopes ORDER BY resource_id, scope")
   (d/query root "SELECT * FROM client_scope_sets ORDER BY id")
   (d/query root "SELECT * FROM client_scope_set_items ORDER BY set_id, scope")
   (d/query root "SELECT c.relname::text, c.relacl::text, (SELECT string_agg(t.attname || '=' || t.attacl::text, ';' ORDER BY t.attnum) FROM pg_attribute t WHERE t.attrelid = c.oid AND t.attacl IS NOT NULL) AS columns FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relname ~ '^(api_resource|client_scope_)' AND c.relkind IN ('r', 'S') ORDER BY 1")
   (d/query root "SELECT conname::text, pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE connamespace = 'public'::regnamespace AND conname ~ '^(api_resource|client_scope_)' ORDER BY 1")])

(defn- refusal [f]
  (try (f) nil
       (catch java.sql.SQLException exception [(.getSQLState exception) (ex-message exception)])))

(deftest populated-v014-upgrades-refusing-undue-privileges-and-reapplies
  (let [database "poc_idp_res01_test"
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
        (with-open [migrator (d/connect "MIGRATION" (url "MIGRATION"))
                    operator (d/connect "OPERATOR" (url "OPERATOR"))]
          (doseq [migration (take 14 migrations/migrations)]
            (jdbc/execute! migrator [(slurp (io/resource migration))]))
          (jdbc/execute! root [(fixture "grants.sql")])
          ;; Para na V015: a V016 acrescenta leitura ao dono da API e tem a sua conferência em oauth-client-test.
          (with-redefs [migrations/migrations (vec (take 15 migrations/migrations))]
            (let [realm (str (UUID/randomUUID))
                  user (str (UUID/randomUUID))]
              (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V014')" (parse-uuid realm)])
              (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'responsavel@example.test', 'synthetic-hash')" (parse-uuid user) (parse-uuid realm)])
              (let [app (str (:id (applications/create! operator realm "Populada" user)))
                    client (str (:id (clients/create! operator realm app "https://app.example.test/cb")))
                    _ (access/grant! operator realm app user)
                    before (upgrade-state root)
                    absent #(d/query root "SELECT count(*) AS total FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname ~ '^(api_resource|client_scope_)'")]
                (testing "default indevido do migrador: falha específica e nada da V015 fica"
                  (doseq [[privilege objects grantee finding]
                          [["INSERT" "TABLES" "idp_runtime" "api_resources INSERT para idp_runtime"]
                           ["UPDATE" "TABLES" "idp_operator" "client_scope_sets UPDATE para idp_operator"]
                           ["SELECT" "TABLES" "PUBLIC" "api_resource_scopes SELECT para PUBLIC"]
                           ["UPDATE" "SEQUENCES" "idp_runtime" "client_scope_sets_id_seq UPDATE para idp_runtime"]]]
                    (let [defaults #(jdbc/execute! root [(str "ALTER DEFAULT PRIVILEGES FOR ROLE idp_migrator IN SCHEMA public "
                                                              %1 " " privilege " ON " objects " " %2 " " grantee)])]
                      (defaults "GRANT" "TO")
                      (try
                        (let [[state message] (refusal #(migrations/migrate! migrator))]
                          (is (= "42501" state) finding)
                          (is (str/includes? (str message) "V015: ACL incompatível") (str message))
                          (is (str/includes? (str message) finding) (str message)))
                        (is (= [{:total 0}] (absent)) finding)
                        (is (= before (upgrade-state root)) finding)
                        (finally (defaults "REVOKE" "FROM"))))))
                (is (:applied (migrations/migrate! migrator)) "removido só o default, a migração passa")
                (is (= before (upgrade-state root)) "acesso V009, cliente e ACLs anteriores inalterados")
                (let [resource (str (:id (resources/create! operator realm "lena" "prod" "https://api.example.test/lena")))]
                  (resources/add-scope! operator realm resource "cursos:ler")
                  (resources/set-client-scopes! operator realm app client resource ["cursos:ler"])
                  (let [recorded (resource-state root)]
                    (testing "reaplicar preserva cadastro, conjunto, auditoria, restrições e ACLs"
                      (is (:applied (migrations/migrate! migrator)))
                      (is (:applied (migrations/migrate! migrator)))
                      (jdbc/execute! root [(fixture "grants.sql")])
                      (is (= recorded (resource-state root)))
                      (is (= before (upgrade-state root))))
                    (testing "desvio de tabela ou coluna depois de aplicada é recusado sem ser revogado"
                      (doseq [[grant revoke finding]
                              [["GRANT UPDATE (scope) ON client_scope_set_items TO idp_operator"
                                "REVOKE UPDATE (scope) ON client_scope_set_items FROM idp_operator"
                                "client_scope_set_items.scope UPDATE para idp_operator"]
                               ["GRANT INSERT (actor_role) ON api_resource_scopes TO idp_operator"
                                "REVOKE INSERT (actor_role) ON api_resource_scopes FROM idp_operator"
                                "api_resource_scopes.actor_role INSERT para idp_operator"]
                               ["GRANT SELECT (audience_uri) ON api_resources TO idp_runtime"
                                "REVOKE SELECT (audience_uri) ON api_resources FROM idp_runtime"
                                "api_resources.audience_uri SELECT para idp_runtime"]
                               ["GRANT DELETE ON client_scope_sets TO idp_operator"
                                "REVOKE DELETE ON client_scope_sets FROM idp_operator"
                                "client_scope_sets DELETE para idp_operator"]
                               ["GRANT SELECT ON api_resources TO idp_operator WITH GRANT OPTION"
                                "REVOKE GRANT OPTION FOR SELECT ON api_resources FROM idp_operator"
                                "api_resources SELECT para idp_operator"]]]
                        (jdbc/execute! migrator [grant])
                        (try
                          (let [drifted (resource-state root)
                                [state message] (refusal #(migrations/migrate! migrator))]
                            (is (= "42501" state) finding)
                            (is (str/includes? (str message) finding) (str message))
                            (is (= drifted (resource-state root)) "o privilégio alheio continua lá"))
                          (finally (jdbc/execute! migrator [revoke])))
                        (is (:applied (migrations/migrate! migrator)) finding))
                      (is (= recorded (resource-state root))))
                    (is (= ["cursos:ler"]
                           (:scopes (resources/get-client-scopes operator realm app client resource)))))))))))
      (finally
        (with-open [superuser (d/superuser)]
          (jdbc/execute! superuser [(str "DROP DATABASE " database " WITH (FORCE)")]))))))
