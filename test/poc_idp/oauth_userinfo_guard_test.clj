(ns poc-idp.oauth-userinfo-guard-test
  "Guardas PostgreSQL da V025: reserva, pai não visível e dependentes. Fixture descartável; sem teste de HTTP ou fluxo
  de intenção."
  (:require [clojure.data.json :as json]
            [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :as idb]
            [poc-idp.migrations :as migrations]
            [poc-idp.resources :as resources])
  (:import [java.sql SQLException]
           [java.util UUID]
           [java.util.concurrent CountDownLatch TimeUnit]
           [org.postgresql.util PSQLException]))

;; Falhas não imprimem SQL, parâmetros, linhas, caminhos ou saída de CLI.
(defmacro ^:private check [label expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~label))

(use-fixtures :once idb/with-database)

(def ^:private userinfo-scope "userinfo:read")
;; Fixa e independente do rótulo, que tem espaços.
(def ^:private redirect-uri "https://app.example.test/cb")
;; Realm de id fixo com letras: a variação de caixa do próprio UUID não depende de sorteio.
(def ^:private lettered-realm #uuid "abcdefab-cdef-4abc-8def-abcdefabcdef")
(def ^:private cli-deadline-seconds 120)
;; Prazo único para encerrar o processo, os descendentes vistos e os coletores da saída.
(def ^:private cli-shutdown-seconds 10)
(def ^:private cli-variables
  (for [purpose ["MIGRATION" "ADMIN" "RUNTIME"]
        suffix ["URL" "USER" "PASSWORD"]]
    (str "IDP_" purpose "_DATABASE_" suffix)))
(def ^:private userinfo-host "https://userinfo.invalid/realms/")
(def ^:private invisible-message "escrita recusada pela guarda do UserInfo: API do dependente não visível")
(def ^:private profile-message "escrita recusada pelo perfil do UserInfo")
(def ^:private expected-invisible-trigger "client_scope_sets_userinfo_guard")
;; A V023 relança a violação só com a mensagem e o SQLSTATE.
(def ^:private relayed-credential-message
  "add_oauth_introspection_credential: escrita recusada por oauth_introspection_credentials_userinfo_guard")
;; [status código] do CLI. database_error é genérico: nos casos de guarda a causa vem do controle SQL de cada um.
(def ^:private database-failure [5 "database_error"])
(def ^:private unknown-scope-failure [4 "unknown_scope"])
(def ^:private secret-pattern #"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])|[0-9a-fA-F]{64}")

(defn- fixture! [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        app (str (:id (applications/create! admin-ds realm (str label " application") (str user-id))))
        client (str (:id (clients/create-confidential! admin-ds realm app redirect-uri)))]
    {:realm-id realm-id :realm realm :app app :client client}))

(defn- resource! [ds realm key environment audience]
  (str (:id (resources/create! ds realm key environment audience))))

(defn- reserved-audience [realm-id]
  (str userinfo-host realm-id))

(defn- sql-result [operation]
  (try
    (operation)
    {:state "accepted" :constraint nil :message-matches? false}
    (catch PSQLException exception
      (let [server (.getServerErrorMessage exception)]
        {:state (.getSQLState exception)
         :constraint (some-> server .getConstraint)
         :invisible-message? (= invisible-message (some-> server .getMessage))
         :profile-message? (= profile-message (some-> server .getMessage))
         :relayed-message? (= relayed-credential-message (some-> server .getMessage))}))
    (catch SQLException exception
      {:state (.getSQLState exception) :constraint nil :message-matches? false})))

(defn- observe!
  "Guarda os descendentes do processo próprio enquanto ele vive: um órfão sai da árvore e deixa de aparecer."
  [seen ^Process process]
  (when (.isAlive process)
    (swap! seen into (iterator-seq (.iterator (.descendants process))))))

(defn- collector!
  "Lê o fluxo numa thread daemon e a registra antes de iniciar: uma leitura presa não segura a saída da JVM."
  [collectors ^java.io.InputStream stream]
  (let [text (promise)
        thread (Thread. ^Runnable (fn [] (deliver text (try (slurp stream) (catch Exception _ nil)))))
        started {:thread thread :text text}]
    (.setDaemon thread true)
    (swap! collectors conj started)
    (.start thread)
    started))

(defn- collected [{:keys [^Thread thread text]}]
  (.join thread 5000)
  (or (deref text 0 nil)
      (throw (ex-info "A saída do CLI não fechou no prazo" {}))))

(defn- await-exit! [seen ^Process process]
  (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/SECONDS cli-deadline-seconds))]
    (loop []
      (observe! seen process)
      (when-not (.waitFor process 100 TimeUnit/MILLISECONDS)
        (when-not (< (System/nanoTime) deadline)
          (throw (ex-info "CLI excedeu o prazo" {})))
        (recur)))))

(defn- stop-cli!
  "Força o fim do processo próprio e dos descendentes vistos, e espera por eles e pelos coletores sob um prazo único.
  Uma interrupção não abrevia a espera e é reposta na saída. Devolve false se algo continuar vivo."
  [^Process process seen collectors]
  (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/SECONDS cli-shutdown-seconds))
        alive? (fn []
                 (or (.isAlive process)
                     (some #(.isAlive ^java.lang.ProcessHandle %) @seen)
                     (some #(.isAlive ^Thread (:thread %)) collectors)))]
    (loop [interrupted? (Boolean/valueOf (Thread/interrupted))]
      (observe! seen process)
      (run! #(.destroyForcibly ^java.lang.ProcessHandle %) @seen)
      (.destroyForcibly (.toHandle process))
      (if (and (alive?) (< (System/nanoTime) deadline))
        (recur (or (try (Thread/sleep 50) false (catch InterruptedException _ true)) interrupted?))
        (do (when interrupted? (.interrupt (Thread/currentThread)))
            (not (alive?)))))))

(defn- operator-cli
  "O CLI de it/cli com it/alternative-operator, com prazo: estourar encerra o processo e falha a prova. Do start em
  diante, sair daqui exige o processo, os descendentes vistos e os coletores encerrados. Não muda as propriedades da
  JVM."
  [& args]
  (let [builder (ProcessBuilder. ^java.util.List (into ["clojure" "-M" "-m" "poc-idp.cli"] args))
        _ (doseq [variable cli-variables]
            (.put (.environment builder) variable
                  (or (it/alternative-operator variable) (System/getProperty variable))))
        seen (atom #{})
        collectors (atom [])
        process (.start builder)]
    (try
      (let [out-collector (collector! collectors (.getInputStream process))
            err-collector (collector! collectors (.getErrorStream process))
            _ (await-exit! seen process)
            out (collected out-collector)
            err (collected err-collector)]
        {:status (.exitValue process) :stdout out :stderr err
         :json (json/read-str (if (empty? out) err out))})
      (finally
        (when-not (stop-cli! process seen @collectors)
          (throw (ex-info "O CLI não encerrou no prazo" {})))))))

(defn- refused-cli?
  "A recusa esperada daquele caminho: status e código exatos, nada no stdout, sem dado nem valor com forma de segredo."
  [[status code] result]
  (and (= status (:status result))
       (= code (get-in result [:json "error" "code"]))
       (empty? (:stdout result))
       (false? (get-in result [:json "ok"]))
       (not (contains? (:json result) "data"))
       (not (re-find secret-pattern (str (:stdout result) (:stderr result))))))

(defn- succeeded? [result]
  (and (zero? (:status result)) (true? (get-in result [:json "ok"]))))

(defn- count-for [connection sql & params]
  (:total (first (apply d/query connection sql params))))

(defn- bounded!
  "Prazo no servidor para cada comando e cada espera de trava desta sessão. Estourar falha a prova, com 57014 ou 55P03."
  [connection]
  (jdbc/execute! connection ["SET statement_timeout = '10s'"])
  (jdbc/execute! connection ["SET lock_timeout = '2s'"])
  connection)

(defn- operator-session!
  "Conexão física do operador: guarda de log, prazos e o papel efetivo idp_operator, que o login já pode assumir. Não
  concede nada."
  [connection]
  (idb/require-silent! connection)
  (bounded! connection)
  (jdbc/execute! connection ["SET ROLE idp_operator"])
  connection)

(defn- session-identity [connection]
  (first (d/query connection (str "SELECT pg_backend_pid() AS pid, current_user::text AS role, "
                                  "current_database()::text AS database"))))

(defn- rolled-back
  "O comando numa transação sempre desfeita, na conexão já conferida, e o que o servidor informou."
  [connection sql-params]
  (sql-result #(jdbc/with-transaction [tx connection {:rollback-only true}]
                 (jdbc/execute! tx sql-params))))

(defn- refused-by-guard? [guard result]
  (= ["23514" guard true] ((juxt :state :constraint :profile-message?) result)))

(defn- scope-write [realm-id resource-id scope]
  ["INSERT INTO public.api_resource_scopes (realm_id, resource_id, scope, correlation) VALUES (?, ?, ?, ?)"
   realm-id resource-id scope (UUID/randomUUID)])

(defn- under-realm-lock
  "Consulta a fixture sob a trava do realm: uma escrita em curso termina antes da leitura."
  [observer realm sql & params]
  (jdbc/with-transaction [tx observer]
    (auth/lock-realm! tx realm)
    (apply d/query tx sql params)))

(defn- restore-neighbor!
  "Desliga a renovação e retira toda credencial vigente da API vizinha, que é só desta fixture. Não depende do que os
  passos anteriores devolveram, nem uma limpeza da outra, e só vale o que o banco confirma. Não lê o verificador."
  [observer realm app client neighbor]
  (let [interrupted? (Thread/interrupted)
        realm-uuid (UUID/fromString realm)
        neighbor-uuid (UUID/fromString neighbor)
        current-policy #(under-realm-lock
                         observer realm
                         (str "SELECT refresh_enabled FROM public.client_scope_sets "
                              "WHERE realm_id = ? AND client_id = ? AND resource_id = ? ORDER BY id DESC LIMIT 1")
                         realm-uuid (UUID/fromString client) neighbor-uuid)
        live-credentials #(under-realm-lock
                           observer realm
                           (str "SELECT id FROM public.oauth_introspection_credentials "
                                "WHERE realm_id = ? AND resource_id = ? AND retired_at IS NULL")
                           realm-uuid neighbor-uuid)]
    (try
      (check "limpeza: o desligamento da renovação da vizinha passa"
             (succeeded? (operator-cli "client" "set-refresh" realm app client neighbor "off")))
      (check "limpeza: a versão vigente da vizinha está sem renovação"
             (not-any? :refresh_enabled (current-policy)))
      (finally
        (try
          (doseq [{:keys [id]} (live-credentials)]
            (check "limpeza: credencial vigente da vizinha retirada"
                   (succeeded? (operator-cli "resource" "retire-introspection-credential" realm neighbor (str id)))))
          (check "limpeza: nenhuma credencial vigente resta na vizinha" (empty? (live-credentials)))
          (finally
            (when interrupted?
              (.interrupt (Thread/currentThread)))))))))

(defn- neighbor-controls!
  "Os mesmos comandos numa API comum vizinha: todos passam. A limpeza cobre desde a primeira escrita; o arquivo da
  credencial some com o diretório privado."
  [observer realm app client neighbor ^java.io.File directory]
  (try
    (check "vizinha: add-scope passa" (succeeded? (operator-cli "resource" "add-scope" realm neighbor "extra:read")))
    (check "vizinha: set-scopes com os dois escopos cadastrados passa"
           (succeeded? (operator-cli "client" "set-scopes" realm app client neighbor "neighbor:read" "extra:read")))
    (let [secret-file (java.io.File. directory "vizinha")
          mark (get-in (operator-cli "client" "get-refresh" realm app client neighbor) [:json "data" "scope_mark"])
          refresh (operator-cli "client" "set-refresh" realm app client neighbor "on" (str mark))
          credential (operator-cli "resource" "add-introspection-credential" realm neighbor (.getPath secret-file))
          credential-id (get-in credential [:json "data" "id"])]
      (check "vizinha: set-refresh on com a marca vigente grava a política"
             (and (succeeded? refresh)
                  (= ["ok" true] (mapv #(get-in refresh [:json "data" %]) ["policy_status" "refresh_enabled"]))))
      (check "vizinha: a credencial de introspecção é criada e entregue em arquivo"
             (and (succeeded? credential) (string? credential-id) (pos? (.length secret-file)))))
    (finally
      (restore-neighbor! observer realm app client neighbor))))

(deftest the-refusal-predicate-rejects-usage-errors-and-divergent-results
  (let [refusal (fn [status code]
                  {:status status :stdout "" :stderr "" :json {"ok" false "error" {"code" code}}})
        expected (refusal 5 "database_error")]
    (check "sintético: a recusa esperada é aceita" (refused-cli? database-failure expected))
    (doseq [[label result]
            [["usage_error de comando removido" (refusal 2 "usage_error")]
             ["usage_error com o status esperado" (refusal 5 "usage_error")]
             ["status divergente" (refusal 4 "database_error")]
             ["código divergente" (refusal 5 "unsafe_database_logging")]
             ["destino recusado antes da guarda" (refusal 3 "secret_destination_error")]
             ["sucesso" {:status 0 :stdout "{}" :stderr "" :json {"ok" true "data" {}}}]
             ["saída no stdout" (assoc expected :stdout "x")]
             ["dado no envelope" (assoc-in expected [:json "data"] {})]
             ["valor com forma de segredo" (assoc expected :stderr (apply str (repeat 43 "a")))]]]
      (check (str "sintético rejeitado: " label) (not (refused-cli? database-failure result))))))

(defn- parent-in-current-transaction! [connection realm-id resource-id app-id client-id]
  (let [correlation (UUID/randomUUID)
        audience (reserved-audience realm-id)]
    (jdbc/execute! connection
                   [(str "INSERT INTO public.api_resources (id, realm_id, resource_key, environment, audience_uri) "
                         "VALUES (?, ?, 'idp-userinfo', 'internal', ?)")
                    resource-id realm-id audience])
    (jdbc/execute! connection
                   [(str "INSERT INTO public.api_resource_registrations (realm_id, resource_id, correlation) "
                         "VALUES (?, ?, ?)")
                    realm-id resource-id correlation])
    (jdbc/execute! connection
                   [(str "INSERT INTO public.api_resource_scopes (realm_id, resource_id, scope, correlation) "
                         "VALUES (?, ?, ?, ?)")
                    realm-id resource-id userinfo-scope (UUID/randomUUID)])
    (let [set-id (:id (jdbc/execute-one!
                       connection
                       [(str "INSERT INTO public.client_scope_sets "
                             "(realm_id, application_id, client_id, resource_id, changed, correlation) "
                             "VALUES (?, ?, ?, ?, TRUE, ?) RETURNING id")
                        realm-id app-id client-id resource-id (UUID/randomUUID)]
                       {:builder-fn rs/as-unqualified-lower-maps}))]
      (when-not set-id
        (throw (ex-info "O conjunto não devolveu id; nenhum item gravado" {})))
      (jdbc/execute! connection
                     [(str "INSERT INTO public.client_scope_set_items (set_id, realm_id, resource_id, scope) "
                           "VALUES (?, ?, ?, ?)")
                      set-id realm-id resource-id userinfo-scope]))
    resource-id))

(deftest the-reservation-is-exact-and-neighbor-apis-keep-the-existing-path
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (d/superuser)]
    (idb/require-silent-superuser! root)
    (bounded! root)
    (jdbc/execute! root ["INSERT INTO public.realms (id, display_name, active) VALUES (?, 'userinfo uuid case', TRUE)"
                         lettered-realm])
    (let [{:keys [realm-id realm app client]} (fixture! admin-ds runtime-ds "userinfo reservation")
          audience (reserved-audience realm-id)
          rows #(count-for root "SELECT count(*) AS total FROM public.api_resources WHERE realm_id = ?" realm-id)
          ;; As negativas vêm antes do cadastro: sem chave nem audiência ocupada, quem recusa é a guarda.
          bad-pair (sql-result #(resources/create! admin-ds realm "idp-userinfo" "internal"
                                                   "https://api.example.test/not-userinfo"))
          bad-audience (sql-result #(resources/create! admin-ds realm "ordinary-api" "internal" audience))
          foreign-realm (sql-result #(resources/create! admin-ds realm "another-api" "internal"
                                                        (reserved-audience (UUID/randomUUID))))
          refused-rows (rows)
          actual (resource! admin-ds realm "idp-userinfo" "internal" audience)
          _ (resources/add-scope! admin-ds realm actual userinfo-scope)
          suffix-neighbor (resource! admin-ds realm "neighbor-suffix" "internal" "https://api.example.test/userinfo")
          case-neighbor (resource! admin-ds realm "neighbor-case" "internal"
                                   (str "https://userinfo.invalid/Realms/" realm-id))
          uuid-case-neighbor (resource! admin-ds (str lettered-realm) "neighbor-uuid-case" "internal"
                                        (str userinfo-host (.toUpperCase (str lettered-realm))))]
      (check "reserved pair and canonical audience are accepted" (and (string? actual) (pos? (count actual))))
      (doseq [result [bad-pair bad-audience foreign-realm]]
        (check "both directions of the reservation and a foreign UUID fail in the named guard"
               (and (= "23514" (:state result))
                    (= "api_resources_userinfo_guard" (:constraint result)))))
      (check "as recusas da reserva não deixam linha" (zero? refused-rows))
      (doseq [[owner resource-id] [[realm suffix-neighbor]
                                   [realm case-neighbor]
                                   [(str lettered-realm) uuid-case-neighbor]]]
        (check "common neighbor audience remains writable"
               (map? (resources/add-scope! admin-ds owner resource-id "neighbor:read"))))
      (let [neighbor-set (operator-cli "client" "set-scopes" realm app client suffix-neighbor "neighbor:read")]
        (check "existing operator SELECT and INSERT path still works for a neighbor API"
               (and (zero? (:status neighbor-set)) (get-in neighbor-set [:json "ok"]))))
      (let [acl (first (d/query
                        root
                        (str "SELECT "
                             "has_table_privilege('idp_operator', 'public.api_resources', 'SELECT') "
                             "AND has_column_privilege('idp_operator', 'public.api_resources', "
                             "'id', 'INSERT') "
                             "AND has_column_privilege('idp_operator', 'public.api_resource_registrations', "
                             "'resource_id', 'INSERT') "
                             "AND has_table_privilege('idp_operator', 'public.api_resource_scopes', 'SELECT') "
                             "AND has_column_privilege('idp_operator', 'public.api_resource_scopes', "
                             "'scope', 'INSERT') "
                             "AND has_table_privilege('idp_operator', 'public.client_scope_sets', 'SELECT') "
                             "AND has_column_privilege('idp_operator', 'public.client_scope_sets', "
                             "'changed', 'INSERT') "
                             "AND has_table_privilege('idp_operator', 'public.client_scope_set_items', 'SELECT') "
                             "AND has_column_privilege('idp_operator', 'public.client_scope_set_items', "
                             "'scope', 'INSERT') AS allowed")))]
        (check "existing SELECT/INSERT grants remain available" (:allowed acl))))))

(deftest a-dependent-write-cannot-hide-behind-an-uncommitted-parent
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              parent (d/connect "OPERATOR")
              dependent (d/connect "OPERATOR")
              root (d/superuser)]
    (operator-session! parent)
    (operator-session! dependent)
    (idb/require-silent-superuser! root)
    (bounded! root)
    (let [{:keys [realm-id app client]} (fixture! admin-ds runtime-ds "userinfo invisible parent")
          resource-id (UUID/randomUUID)
          sessions (mapv session-identity [parent dependent])
          committed (atom false)
          ;; O operador não tem INSERT em refresh_enabled: a coluna fica no default, false.
          operator-write [(str "INSERT INTO public.client_scope_sets "
                               "(realm_id, application_id, client_id, resource_id, changed, correlation) "
                               "VALUES (?, ?, ?, ?, TRUE, ?)")
                          realm-id (UUID/fromString app) (UUID/fromString client) resource-id (UUID/randomUUID)]
          sets (fn [refresh?]
                 (count-for dependent
                            (str "SELECT count(*) AS total FROM public.client_scope_sets "
                                 "WHERE realm_id = ? AND resource_id = ? AND refresh_enabled = ?")
                            realm-id resource-id refresh?))]
      (check "two independent physical connections" (= 2 (count (set (map :pid sessions)))))
      (check "as duas com o papel efetivo de operador, no banco descartável"
             (every? #(= ["idp_operator" idb/database] ((juxt :role :database) %)) sessions))
      (.setAutoCommit ^java.sql.Connection parent false)
      (try
        (jdbc/execute! parent ["SET TRANSACTION ISOLATION LEVEL READ COMMITTED"])
        (jdbc/execute! parent
                       [(str "INSERT INTO public.api_resources (id, realm_id, resource_key, environment, audience_uri) "
                             "VALUES (?, ?, 'idp-userinfo', 'internal', ?)")
                        resource-id realm-id (reserved-audience realm-id)])
        (jdbc/execute! parent
                       [(str "INSERT INTO public.api_resource_registrations (realm_id, resource_id, correlation) "
                             "VALUES (?, ?, ?)")
                        realm-id resource-id (UUID/randomUUID)])
        (let [refusal (sql-result #(jdbc/execute! dependent operator-write))]
          (check "invisible parent is refused as 23503, with the guard trigger name and fixed message"
                 (and (= "23503" (:state refusal))
                      (= expected-invisible-trigger (:constraint refusal))
                      (:invisible-message? refusal))))
        (check "a recusa do pai invisível não deixa linha" (= [0 0] [(sets false) (sets true)]))
        (.commit ^java.sql.Connection parent)
        (reset! committed true)
        (check "depois do commit, a mesma escrita do operador passa"
               (= "accepted" (:state (sql-result #(jdbc/execute! dependent operator-write)))))
        (let [refresh-refusal (rolled-back
                               root
                               [(str "INSERT INTO public.client_scope_sets (realm_id, application_id, client_id, "
                                     "resource_id, changed, refresh_enabled, correlation) "
                                     "VALUES (?, ?, ?, ?, TRUE, TRUE, ?)")
                                realm-id (UUID/fromString app) (UUID/fromString client) resource-id
                                (UUID/randomUUID)])]
          (check "refresh=true on a visible reserved parent is refused as 23514 by its guard"
                 (and (= "23514" (:state refresh-refusal))
                      (= expected-invisible-trigger (:constraint refresh-refusal))
                      (:profile-message? refresh-refusal))))
        (check "the invisible true row did not appear and the committed false control did"
               (= [1 0] [(sets false) (sets true)]))
        (finally
          (when-not @committed
            (.rollback ^java.sql.Connection parent)))))))

(deftest a-parent-and-its-valid-dependents-are-visible-in-the-same-transaction
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              connection (d/superuser)]
    (idb/require-silent-superuser! connection)
    (bounded! connection)
    (let [{:keys [realm-id app client]} (fixture! admin-ds runtime-ds "userinfo same transaction")
          resource-id (UUID/randomUUID)]
      (.setAutoCommit ^java.sql.Connection connection false)
      (jdbc/execute! connection ["SET TRANSACTION ISOLATION LEVEL READ COMMITTED"])
      (parent-in-current-transaction! connection realm-id resource-id (UUID/fromString app) (UUID/fromString client))
      (.commit ^java.sql.Connection connection)
      (check "valid parent, scope and client set committed together"
             (and (= 1 (count-for connection
                                  "SELECT count(*) AS total FROM public.api_resources WHERE realm_id = ? AND id = ?"
                                  realm-id resource-id))
                  (= 1 (count-for connection
                                  (str "SELECT count(*) AS total FROM public.api_resource_scopes "
                                       "WHERE realm_id = ? AND resource_id = ? AND scope = ?")
                                  realm-id resource-id userinfo-scope))
                  (= 1 (count-for connection
                                  (str "SELECT count(*) AS total FROM public.client_scope_sets "
                                       "WHERE realm_id = ? AND resource_id = ? AND refresh_enabled = false")
                                  realm-id resource-id)))))))

(deftest operator-cli-refuses-extra-scope-refresh-and-introspection-credential-without-residue
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migrator (d/connect "MIGRATION")
              root (d/superuser)]
    (idb/require-silent-superuser! root)
    (bounded! root)
    (files/with-private-directory
      (fn [directory]
        (let [{:keys [realm-id realm app client]} (fixture! admin-ds runtime-ds "userinfo CLI guard")
              directory (.toFile ^java.nio.file.Path directory)
              audience (reserved-audience realm-id)
              resource-id (resource! admin-ds realm "idp-userinfo" "internal" audience)
              _ (resources/add-scope! admin-ds realm resource-id userinfo-scope)
              neighbor (resource! admin-ds realm "neighbor-cli" "internal" "https://api.example.test/neighbor-cli")
              _ (resources/add-scope! admin-ds realm neighbor "neighbor:read")
              _ (neighbor-controls! root realm app client neighbor directory)
              resource-uuid (UUID/fromString resource-id)
              counts (fn []
                       (mapv #(count-for root (str "SELECT count(*) AS total FROM public." %
                                                   " WHERE realm_id = ? AND resource_id = ?")
                                         realm-id resource-uuid)
                             ["api_resource_scopes" "client_scope_sets" "oauth_introspection_credentials"]))
              exact (operator-cli "client" "set-scopes" realm app client resource-id userinfo-scope)
              mark-result (operator-cli "client" "get-refresh" realm app client resource-id)
              mark (get-in mark-result [:json "data" "scope_mark"])
              mark-valid? (and (succeeded? mark-result) (integer? mark) (pos? mark))
              confidential-client? (= 1 (count-for root
                                                   (str "SELECT count(*) AS total FROM public.application_clients "
                                                        "WHERE realm_id = ? AND id = ? AND client_type = 'confidential'")
                                                   realm-id (UUID/fromString client)))
              before (counts)
              extra-scope (operator-cli "resource" "add-scope" realm resource-id "extra:read")
              extra-client-scope (operator-cli "client" "set-scopes" realm app client resource-id
                                               userinfo-scope "extra:read")
              secret-file (java.io.File. ^java.io.File directory "recusado")]
          (check "operator CLI writes the exact userinfo scope set" (succeeded? exact))
          (check "refresh denial uses a confidential client" confidential-client?)
          (check "confidential client has a current scope mark from the operator query" mark-valid?)

          (check "escopo extra na API: database_error" (refused-cli? database-failure extra-scope))
          (check "controle SQL: a escrita do escopo extra é recusada pela guarda de api_resource_scopes"
                 (refused-by-guard? "api_resource_scopes_userinfo_guard"
                                    (rolled-back root (scope-write realm-id resource-uuid "extra:read"))))
         ;; client_scope_set_items não tem guarda própria: este caso não exercita a V025.
          (check "escopo não cadastrado no conjunto do cliente: unknown_scope, antes de qualquer guarda"
                 (refused-cli? unknown-scope-failure extra-client-scope))

          (let [refresh (when mark-valid?
                          (operator-cli "client" "set-refresh" realm app client resource-id "on" (str mark)))
                credential (operator-cli "resource" "add-introspection-credential" realm resource-id
                                         (.getPath secret-file))]
            (check "refresh no UserInfo: database_error" (and refresh (refused-cli? database-failure refresh)))
            (check "controle SQL: a mesma política é recusada pela guarda de client_scope_sets"
                   (refused-by-guard?
                    "client_scope_sets_userinfo_guard"
                    (rolled-back root ["SELECT * FROM idp_api.set_client_refresh(?, ?, ?, ?, TRUE, ?, ?)"
                                       realm-id (UUID/fromString app) (UUID/fromString client) resource-uuid
                                       (long mark) (UUID/randomUUID)])))
            (check "credencial de introspecção no UserInfo: database_error, sem arquivo"
                   (and (refused-cli? database-failure credential) (not (.exists secret-file))))
            (check "controle SQL: a mesma função é recusada pela guarda das credenciais de introspecção"
                   (= ["23514" nil true]
                      ((juxt :state :constraint :relayed-message?)
                       (rolled-back root ["SELECT idp_api.add_oauth_introspection_credential(?, ?, ?, ?, ?) AS status"
                                          realm-id resource-uuid (UUID/randomUUID) (byte-array 32)
                                          (UUID/randomUUID)]))))
            (check "refusals leave scope, set and credential counts unchanged" (= before (counts))))

          (check "V025 migrator reapplies over valid data"
                 (let [{:keys [applied] :as result} (migrations/migrate! migrator)]
                   (and applied (some #{"V025__oauth_userinfo.sql"} (:migrations result)))))
          (check "depois da reaplicação: database_error"
                 (refused-cli? database-failure (operator-cli "resource" "add-scope" realm resource-id "after:read")))
          (check "controle SQL: a guarda continua ativa depois da reaplicação"
                 (refused-by-guard? "api_resource_scopes_userinfo_guard"
                                    (rolled-back root (scope-write realm-id resource-uuid "after:read"))))
          (check "vizinha: o mesmo add-scope passa depois da reaplicação"
                 (succeeded? (operator-cli "resource" "add-scope" realm neighbor "after:read")))
          (check "a recusa depois da reaplicação também não deixa linha" (= before (counts))))))))

;; Quem espera a mesma chave consultiva que o detentor segura, neste banco, e quem bloqueia cada um.
(def ^:private realm-lock-waiters
  (str "SELECT w.pid, pg_blocking_pids(w.pid) AS blockers FROM pg_locks h "
       "JOIN pg_locks w ON w.locktype = 'advisory' AND NOT w.granted "
       "AND (w.database, w.classid, w.objid, w.objsubid) = (h.database, h.classid, h.objid, h.objsubid) "
       "JOIN pg_database d ON d.oid = w.database "
       "WHERE h.locktype = 'advisory' AND h.granted AND h.pid = ? AND d.datname = ?"))

(defn- queued-behind?
  "Duas sessões distintas esperam a trava do detentor. As duas o têm como bloqueador e, na fila, só podem ter além
  dele a outra."
  [observer holder-pid]
  (let [waiting (d/query observer realm-lock-waiters holder-pid idb/database)
        pids (set (map :pid waiting))]
    (and (= 2 (count waiting) (count pids))
         (every? (fn [{:keys [blockers]}]
                   (let [blocking (set (.getArray ^java.sql.Array blockers))]
                     (and (contains? blocking holder-pid)
                          (every? (conj pids holder-pid) blocking))))
                 waiting))))

(defn- held-race
  "Segura a trava do realm em holder, dispara as tentativas, confirma a espera e libera. A liberação e o encerramento
  das tentativas acontecem mesmo que a observação falhe. Devolve o que cada uma retornou, o código da recusa ou o
  SQLSTATE."
  [holder observer realm attempts]
  (let [done (CountDownLatch. (count attempts))
        holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
        _ (.setAutoCommit ^java.sql.Connection holder false)
        _ (auth/lock-realm! holder realm)
        running (mapv (fn [attempt]
                        (future
                          (try
                            (attempt)
                            (catch clojure.lang.ExceptionInfo exception
                              (:code (ex-data exception)))
                            (catch SQLException exception
                              (.getSQLState exception))
                            (finally
                              (.countDown done)))))
                      attempts)]
    (try
      (check "as duas tentativas esperam a trava deste realm, em sessões distintas do banco descartável"
             (let [deadline (+ (System/nanoTime) 5000000000)]
               (loop []
                 (cond
                   (queued-behind? observer holder-pid) true
                   (< (System/nanoTime) deadline) (do (Thread/sleep 20) (recur))
                   :else false))))
      (finally
        (try
          (.commit ^java.sql.Connection holder)
          (finally
            ;; O prazo cobre o lock_timeout e o statement_timeout do papel das tentativas.
            (check "as duas tentativas encerraram" (.await done 20 TimeUnit/SECONDS))
            ;; O latch abre antes de o future guardar o resultado: só cancela quem não o devolver.
            (run! #(when (= :timeout (deref % 1000 :timeout)) (future-cancel %)) running)))))
    (mapv #(if (future-cancelled? %) :timeout (deref %)) running)))

(deftest concurrent-reserved-registration-keeps-one-exact-instance
  ;; O pool administrativo tem uma conexão: cada tentativa usa o seu, para disputar no banco.
  (with-open [admin-ds (db/datasource :admin)
              second-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "ADMIN")
              root (d/superuser)]
    (idb/require-silent! holder)
    (bounded! holder)
    (idb/require-silent-superuser! root)
    (bounded! root)
    (let [{:keys [realm-id realm]} (fixture! admin-ds runtime-ds "userinfo concurrent uniqueness")
          audience (reserved-audience realm-id)
          results (held-race holder root realm
                             [#(resources/create! admin-ds realm "idp-userinfo" "internal" audience)
                              #(resources/create! second-ds realm "idp-userinfo" "internal" audience)])
          created (filter map? results)
          winner (first created)]
      (check "nenhuma tentativa estourou o prazo" (not-any? #{:timeout} results))
      (check "um sucesso e uma recusa :resource-exists"
             (and (= 1 (count created)) (= [:resource-exists] (remove map? results))))
      (check "uma linha no realm, a do vencedor, com o par e a audiência exatos"
             (and (= 1 (count-for root
                                  "SELECT count(*) AS total FROM public.api_resources WHERE realm_id = ?" realm-id))
                  (= 1 (count-for root
                                  (str "SELECT count(*) AS total FROM public.api_resources "
                                       "WHERE realm_id = ? AND id = ? AND resource_key = 'idp-userinfo' "
                                       "AND environment = 'internal' AND audience_uri = ?")
                                  realm-id (:id winner) audience))))
      (check "uma auditoria de cadastro, com a instância e a correlação do vencedor"
             (and (= 1 (count-for root
                                  "SELECT count(*) AS total FROM public.api_resource_registrations WHERE realm_id = ?"
                                  realm-id))
                  (= 1 (count-for root
                                  (str "SELECT count(*) AS total FROM public.api_resource_registrations "
                                       "WHERE realm_id = ? AND resource_id = ? AND correlation = ?")
                                  realm-id (:id winner) (:correlation winner))))))))
