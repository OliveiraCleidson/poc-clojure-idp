(ns poc-idp.oauth-client-test
  "OAuth-02 e RES-05: leitura do cliente e da API pedida pela função da V016, sozinha e sob a borda do pedido. Usa o
  mesmo contêiner da integração."
  (:require [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth.client :as oauth-client]
            [poc-idp.oauth.request :as request]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources])
  (:import [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.sql Connection SQLException]
           [java.util UUID]))

(def ^:private call "SELECT * FROM idp_api.read_oauth_client(gen_random_uuid(), gen_random_uuid(), NULL)")

(defn- register!
  "Aplicação com um cliente."
  [ds realm user-id app-name host]
  (let [app (str (:id (applications/create! ds realm app-name (str user-id))))]
    {:app app
     :client (str (:id (clients/create! ds realm app (str "https://" host "/cb"))))}))

(defn- fixture!
  "Realm sintético com as aplicações Lena e Tutor, um cliente em cada."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)]
    {:realm-id realm-id
     :realm realm
     :lena (register! admin-ds realm user-id "Lena" "lena.example.test")
     :tutor (register! admin-ds realm user-id "Tutor" "tutor.example.test")}))

(defn- api!
  "API em um ambiente, já com os escopos pedidos."
  [ds realm resource-key environment audience & scopes]
  (let [id (str (:id (resources/create! ds realm resource-key environment audience)))]
    (doseq [scope scopes]
      (resources/add-scope! ds realm id scope))
    id))

(defn- permit! [ds realm {:keys [app client]} resource & scopes]
  (resources/set-client-scopes! ds realm app client resource scopes))

(defn- read!
  "Leitura como a web faria: transação própria do chamador, na conexão do runtime."
  [runtime-ds realm-id {:keys [client]} audience]
  (jdbc/with-transaction [tx runtime-ds]
    (oauth-client/read-client tx realm-id (parse-uuid client) audience)))

(defn- header!
  "Versão sem itens, como SQL direto do operador a grava."
  [connection realm-id {:keys [app client]} resource]
  (jdbc/execute! connection ["INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation) VALUES (?, ?, ?, ?, TRUE, ?)"
                             realm-id (parse-uuid app) (parse-uuid client) (parse-uuid resource) (UUID/randomUUID)]))

(deftest reads-the-client-and-only-the-requested-instance
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Leitura A")
          other (fixture! admin-ds runtime-ds "Leitura B")
          audience "https://api.example.test/lena"
          prod (api! admin-ds realm "lena" "prod" audience "cursos:ler" "cursos:escrever" "conta:email")
          dev (api! admin-ds realm "lena" "dev" "https://dev.example.test/lena" "cursos:ler")
          ;; A mesma audiência em outro realm é outra instância, com outro escopo.
          foreign (api! admin-ds (:realm other) "lena" "prod" audience "alheio")
          only-foreign "https://api.example.test/so-no-outro"
          _ (api! admin-ds (:realm other) "outra" "prod" only-foreign)
          _ (permit! admin-ds (:realm other) (:lena other) foreign "alheio")
          client {:id (parse-uuid (:client lena))
                  :realm_id realm-id
                  :application_id (parse-uuid (:app lena))
                  :redirect_uri "https://lena.example.test/cb"}
          bare {:client client :resource nil :scopes #{}}
          instance (fn [id environment uri]
                     {:id (parse-uuid id) :realm_id realm-id :audience_uri uri
                      :resource_key "lena" :environment environment})
          in-prod (instance prod "prod" audience)
          lena-read #(read! runtime-ds realm-id lena %)
          granted #(:scopes (lena-read audience))]
      (permit! admin-ds realm lena prod "cursos:ler" "cursos:escrever")
      (permit! admin-ds realm lena dev "cursos:ler")
      (permit! admin-ds realm tutor prod "conta:email")
      (testing "sem audiência, só o cliente"
        (is (= bare (lena-read nil))))
      (testing "audiência literal: a instância dela e os escopos deste cliente nela"
        (is (= {:client client :resource in-prod :scopes #{"cursos:ler" "cursos:escrever"}} (lena-read audience)))
        (is (= {:client client
                :resource (instance dev "dev" "https://dev.example.test/lena")
                :scopes #{"cursos:ler"}}
               (lena-read "https://dev.example.test/lena"))))
      (testing "audiência que não é a de uma instância do realm mantém o cliente para validar o retorno"
        (doseq [unknown ["https://api.example.test/ausente" (str audience "/") "https://API.example.test/lena"
                         "https://api.example.test:443/lena" only-foreign "" "https://api.example.test/com espaço"
                         (str audience (char 0)) (str "https://api.example.test/" (apply str (repeat 4096 "a")))]]
          (is (= bare (lena-read unknown)) (subs unknown 0 (min 60 (count unknown))))))
      (testing "cliente ausente ou de outro realm não resolve"
        (is (nil? (read! runtime-ds realm-id (:lena other) audience)))
        (is (nil? (read! runtime-ds (:realm-id other) lena audience)))
        (is (nil? (read! runtime-ds realm-id {:client (str (UUID/randomUUID))} audience)))
        (is (nil? (read! runtime-ds (UUID/randomUUID) lena audience))))
      (testing "o conjunto vazio nega e a versão anterior não volta"
        (permit! admin-ds realm lena prod)
        (is (= {:client client :resource in-prod :scopes #{}} (lena-read audience)))
        (permit! admin-ds realm lena prod "cursos:ler")
        (is (= #{"cursos:ler"} (granted)) "só a última versão")
        (header! admin-ds realm-id lena prod)
        (is (= #{} (granted)) "cabeçalho sem itens também nega")
        (is (= #{"conta:email"} (:scopes (read! runtime-ds realm-id tutor audience))) "o Tutor não muda"))
      (testing "instância sem conjunto para o cliente nega"
        (let [bare-api "https://api.example.test/sem-conjunto"
              _ (api! admin-ds realm "nova" "prod" bare-api "cursos:ler")
              got (lena-read bare-api)]
          (is (= ["nova" #{}] [(get-in got [:resource :resource_key]) (:scopes got)]))))
      (testing "a leitura não grava nada"
        (let [counts #(it/independent-query "SELECT (SELECT count(*) FROM client_scope_sets) AS sets, (SELECT count(*) FROM application_access_events) AS access, (SELECT count(*) FROM realm_sessions) AS sessions, (SELECT count(*) FROM user_admin_events) AS events")
              before (counts)]
          (lena-read audience)
          (is (= before (counts)))))
      (testing "realm desativado não resolve, e volta a resolver reativado"
        (realms/set-active! admin-ds realm false)
        (is (nil? (lena-read audience)))
        (is (nil? (lena-read nil)))
        (realms/set-active! admin-ds realm true)
        (is (= #{} (granted)))))))

(deftest read-after-the-realm-lock-sees-the-committed-empty-set
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "ADMIN")
              observer (d/superuser)]
    (let [{:keys [realm-id realm lena tutor]} (fixture! admin-ds runtime-ds "Leitura concorrente")
          audience "https://api.example.test/lena"
          prod (api! admin-ds realm "lena" "prod" audience "cursos:ler")
          _ (permit! admin-ds realm lena prod "cursos:ler")
          _ (permit! admin-ds realm tutor prod "cursos:ler")]
      (.setAutoCommit holder false)
      (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
            _ (d/query holder "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" realm)
            _ (header! holder realm-id lena prod)
            unlocked (read! runtime-ds realm-id lena audience)
            attempt (future
                      (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                        ;; A trava é um comando; a leitura é outro, com a sua própria fotografia.
                        (auth/lock-realm! tx realm-id)
                        (oauth-client/read-client tx realm-id (parse-uuid (:client lena)) audience)))
            waiting? #(seq (d/query observer "SELECT pid FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))" holder-pid))
            deadline (+ (System/currentTimeMillis) 1500)]
        (try
          (is (= #{"cursos:ler"} (:scopes unlocked)) "antes do commit vale a versão confirmada")
          (is (loop []
                (cond (waiting?) true
                      (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
                      :else false))
              "a leitura espera a trava do realm")
          (finally (.commit holder)))
        (is (= #{} (:scopes (deref attempt 10000 {:scopes :timeout}))))
        (is (= #{"cursos:ler"} (:scopes (read! runtime-ds realm-id tutor audience))) "o Tutor não muda")))))

(deftest only-the-runtime-executes-the-read-in-read-committed
  (with-open [runtime (d/connect "RUNTIME")]
    (testing "o runtime executa a função e não lê as tabelas"
      (is (= [] (d/query runtime call)))
      (doseq [statement ["SELECT id FROM public.application_clients WHERE FALSE"
                         "SELECT id FROM public.api_resources WHERE FALSE"
                         "SELECT id FROM public.client_scope_sets WHERE FALSE"
                         "SELECT set_id FROM public.client_scope_set_items WHERE FALSE"
                         "SET ROLE idp_api_owner"]]
        (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
    (testing "operador, provisionador e emissores não executam"
      (doseq [role ["OPERATOR" "ADMIN" "MAILER" "RECOVERY"]]
        (with-open [connection (d/connect role)]
          (is (= "42501" (d/sql-state #(jdbc/execute! connection [call]))) role))))
    (testing "fora de READ COMMITTED a função recusa"
      (doseq [level [Connection/TRANSACTION_REPEATABLE_READ Connection/TRANSACTION_SERIALIZABLE]]
        (with-open [connection (d/connect "RUNTIME")]
          (.setTransactionIsolation connection level)
          (is (= "25000" (d/sql-state #(jdbc/execute! connection [call]))) (str level)))))))

;; --- borda do pedido sobre as linhas lidas -----------------------------------

(def ^:private origin "https://idp.example.test")

(defn- query-string
  "O :query-string como o navegador o mandaria, sem os parâmetros nulos."
  [params]
  (str/join "&" (for [[name value] params :when value]
                  (str name "=" (URLEncoder/encode ^String value StandardCharsets/UTF_8)))))

(defn- edge!
  "O que uma rota faria antes de decidir os escopos: borda e leitura na mesma transação do runtime. Não há rota; a
  ordem das chamadas é deste teste."
  [runtime-ds realm-id params]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (let [input (request/read-request (query-string params))
          row (when input
                (oauth-client/read-client tx realm-id (:client-id input) (get-in input [:params "resource"])))
          checked (request/evaluate input origin realm-id (:client row))
          checked (if (= :request (:outcome checked))
                    (request/verify-resource (:request checked) origin realm-id (:client row) (:resource row))
                    checked)]
      {:result checked :row row})))

(defn- insert-client!
  "Cliente gravado por SQL direto do operador, com a auditoria que o banco exige, sem o validador da CLI."
  [operator realm-id app redirect-uri]
  (let [id (UUID/randomUUID)]
    (jdbc/with-transaction [tx operator]
      (jdbc/execute! tx ["INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
                         id realm-id (parse-uuid app) redirect-uri])
      (jdbc/execute! tx ["INSERT INTO application_client_registrations (realm_id, application_id, client_id, correlation) VALUES (?, ?, ?, ?)"
                         realm-id (parse-uuid app) id (UUID/randomUUID)]))
    (str id)))

(deftest the-request-edge-decides-over-the-rows-read-in-the-same-transaction
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id realm lena]} (fixture! admin-ds runtime-ds "Borda")
          other (fixture! admin-ds runtime-ds "Borda alheia")
          redirect "https://lena.example.test/cb?b=2&a=%2F"
          client (str (:id (clients/create! admin-ds realm (:app lena) redirect)))
          registered {:app (:app lena) :client client}
          prod-uri "https://api.example.test/lena"
          dev-uri "https://dev.example.test/lena"
          foreign-uri "https://api.example.test/so-no-outro"
          prod (api! admin-ds realm "lena" "prod" prod-uri "cursos:ler" "cursos:escrever")
          dev (api! admin-ds realm "lena" "dev" dev-uri "cursos:ler" "cursos:escrever")
          _ (api! admin-ds (:realm other) "outra" "prod" foreign-uri "cursos:ler")
          _ (permit! admin-ds realm registered prod "cursos:ler" "cursos:escrever")
          _ (permit! admin-ds realm registered dev "cursos:ler")
          state "estado opaco+1&x=%"
          returned (str "&state=estado%20opaco%2B1%26x%3D%25"
                        "&iss=https%3A%2F%2Fidp.example.test%2Frealms%2F" realm-id)
          params {"response_type" "code"
                  "client_id" client
                  "redirect_uri" redirect
                  "state" state
                  "resource" prod-uri
                  "scope" "cursos:escrever"
                  "code_challenge" "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                  "code_challenge_method" "S256"}
          without-pkce (dissoc params "code_challenge" "code_challenge_method")
          edge #(edge! runtime-ds realm-id %)
          result #(:result (edge %))
          failed (fn [code] {:outcome :redirect :location (str redirect "&error=" code returned)})
          ;; A decisão de escopos ainda não existe no produto: aqui é o teste que compara o pedido com a leitura.
          covered? (fn [{:keys [result row]}]
                     (set/subset? (get-in result [:request :scopes]) (:scopes row)))
          counts #(it/independent-query "SELECT (SELECT count(*) FROM client_scope_sets) AS sets, (SELECT count(*) FROM client_scope_set_items) AS items, (SELECT count(*) FROM application_access_events) AS access, (SELECT count(*) FROM realm_sessions) AS sessions, (SELECT count(*) FROM user_admin_events) AS events")
          before (counts)]
      (testing "pedido válido: a borda aceita com o cliente e a API que o banco devolveu"
        (let [{:keys [result row] :as got} (edge params)]
          (is (= {:outcome :request
                  :request {:client-id (parse-uuid client)
                            :redirect-uri redirect
                            :state state
                            :resource prod-uri
                            :scopes #{"cursos:escrever"}
                            :openid? false
                            :nonce nil
                            :code-challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}
                 result))
          (is (= (parse-uuid prod) (get-in row [:resource :id])))
          (is (covered? got))))
      (testing "sem PKCE, com cliente e destino literais: invalid_request com a query cadastrada e o state"
        (is (= (failed "invalid_request") (result without-pkce))))
      (testing "o escopo de uma instância não vale em outra"
        (let [got (edge (assoc params "resource" dev-uri))]
          (is (= (parse-uuid dev) (get-in got [:row :resource :id])))
          (is (= #{"cursos:ler"} (get-in got [:row :scopes])))
          (is (not (covered? got)))
          (is (= (failed "invalid_scope")
                 {:outcome :redirect
                  :location (request/error-location (get-in got [:result :request]) origin realm-id
                                                    (get-in got [:row :client]) :invalid-scope)}))))
      (testing "audiência de instância de outro realm é invalid_target"
        (is (= (failed "invalid_target") (result (assoc params "resource" foreign-uri)))))
      (testing "URI divergente recusa aqui, sem Location, com ou sem PKCE"
        (doseq [divergent ["https://lena.example.test/cb?a=%2F&b=2" "https://lena.example.test/cb?b=2&a=%2f"
                           "https://lena.example.test/cb" "https://outro.example.test/cb"]
                request [params without-pkce]]
          (is (= {:outcome :local} (result (assoc request "redirect_uri" divergent))) divergent)))
      (testing "cliente gravado por SQL direto passa o piso da V008, é lido e recusado aqui, sem Location"
        (doseq [invalid ["https://app_interno.example.test/cb" "https://app.example.test/%zz"
                         "https://app.example.test:0/cb"]]
          (let [stored (insert-client! operator realm-id (:app lena) invalid)]
            (doseq [request [params without-pkce]]
              (let [got (edge (assoc request "client_id" stored "redirect_uri" invalid))]
                (is (= invalid (get-in got [:row :client :redirect_uri])) invalid)
                (is (= {:outcome :local} (:result got)) invalid))))))
      (testing "cliente de outro realm recusa aqui"
        (is (= {:outcome :local} (result (assoc params "client_id" (:client (:lena other)))))))
      (is (= before (counts)) "a borda e a leitura não concedem nem gravam nada")
      (testing "o último conjunto vazio nega na leitura, sem voltar ao anterior"
        (permit! admin-ds realm registered prod)
        (let [emptied (counts)
              got (edge params)]
          (is (= :request (get-in got [:result :outcome])) "a borda não decide escopos")
          (is (= #{} (get-in got [:row :scopes])))
          (is (not (covered? got)))
          (is (= emptied (counts))))))))

(def ^:private catalog-sql
  (str "SELECT 'function' AS kind, p.proname::text || ':' || p.proowner::regrole::text || ':' || a.grantee::regrole::text || ':' || a.is_grantable AS item FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'idp_api'::regnamespace "
       "UNION ALL SELECT 'table', c.relname::text || ':' || a.grantee::regrole::text || ':' || a.privilege_type || ':' || a.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.relnamespace = 'public'::regnamespace "
       "UNION ALL SELECT 'column', c.relname::text || '.' || t.attname::text || ':' || a.grantee::regrole::text || ':' || a.privilege_type || ':' || a.is_grantable FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE c.relnamespace = 'public'::regnamespace "
       "ORDER BY 1, 2"))

;; A reversão documentada em docs/recursos-e-escopos.md, como o idp_migrator a executa.
(def ^:private revert-statements
  ["SET LOCAL ROLE idp_api_owner"
   "DROP FUNCTION idp_api.read_oauth_client(uuid, uuid, text)"
   "RESET ROLE"
   "REVOKE SELECT (id, realm_id, application_id, redirect_uri) ON public.application_clients FROM idp_api_owner"
   "REVOKE SELECT (id, realm_id, resource_key, environment, audience_uri) ON public.api_resources FROM idp_api_owner"
   "REVOKE SELECT (id, realm_id, application_id, client_id, resource_id) ON public.client_scope_sets FROM idp_api_owner"
   "REVOKE SELECT (set_id, realm_id, resource_id, scope) ON public.client_scope_set_items FROM idp_api_owner"])

;; Para na V016: o que a V017 acrescenta tem a sua conferência em oauth-intent-test.
(def ^:private through-v016 (vec (take 16 migrations/migrations)))

(defn- migrate-v016! [connection]
  (with-redefs [migrations/migrations through-v016]
    (migrations/migrate! connection)))

(defn- refusal [f]
  (try (f) nil
       (catch SQLException exception [(.getSQLState exception) (ex-message exception)])))

(deftest populated-v015-upgrades-refusing-undue-reach-and-reverts
  (let [database "poc_idp_oauth_test"
        third-party "idp_oauth_terceiro_sintetico"
        reader "idp_oauth_leitor_sintetico"
        signature "idp_api.read_oauth_client(uuid, uuid, text)"
        client-gap "acesso direto do runtime a application_clients"
        url #(str/replace (System/getProperty (str "IDP_" % "_DATABASE_URL")) "/poc_idp_local_test" (str "/" database))
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database)
                     (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" ""))]
    (with-open [superuser (d/superuser)]
      (doseq [statement [(str "CREATE DATABASE " database)
                         (str "CREATE ROLE " third-party " LOGIN")
                         (str "CREATE ROLE " reader " NOLOGIN")]]
        (jdbc/execute! superuser [statement])))
    (try
      (with-open [root (d/superuser (url "ADMIN"))]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator, idp_runtime"
                           (fixture "api-bootstrap.sql")]]
          (jdbc/execute! root [statement]))
        (with-open [migrator (d/connect "MIGRATION" (url "MIGRATION"))
                    operator (d/connect "OPERATOR" (url "OPERATOR"))]
          (let [sql! (fn [& statements]
                       (doseq [statement statements]
                         (jdbc/execute! root [statement])))
                catalog #(d/query root catalog-sql)
                paths [["bootstrap" #(with-open [connection (d/superuser (url "ADMIN"))]
                                       (jdbc/execute! connection [(fixture "api-bootstrap.sql")]))]
                       ["migrate" #(migrate-v016! migrator)]
                       ["matriz" #(with-open [connection (d/superuser (url "ADMIN"))]
                                    (jdbc/execute! connection [(fixture "grants.sql")]))]]
                refused! (fn [scenario finding applied]
                           (let [before (catalog)
                                 issuer-prefix "ERROR: grants: emissor por asserção: "
                                 issuer-item "idp_assertion_issuer alcança a tabela application_clients"]
                             (doseq [[path run] applied]
                               (let [[state message] (refusal run)
                                     line (first (str/split-lines (str message)))
                                     issuer-items (when (str/starts-with? line issuer-prefix)
                                                    (str/split (subs line (count issuer-prefix)) #"; "))
                                     state-ok? (= "42501" state)
                                     reason-ok? (cond
                                                  (= :public-client finding)
                                                  (if (= "matriz" path)
                                                    (boolean (some #{issuer-item} issuer-items))
                                                    (str/includes? (str message) client-gap))
                                                  :else (str/includes? (str message) finding))
                                     catalog-ok? (= before (catalog))]
                                 (testing (str scenario " / " path)
                                   (is (true? state-ok?) "SQLSTATE esperado")
                                   (is (true? reason-ok?) "motivo esperado")
                                   (is (true? catalog-ok?) "catálogo preservado"))))))]
            (with-redefs [migrations/migrations (vec (take 15 migrations/migrations))]
              (migrations/migrate! migrator))
            (sql! (fixture "grants.sql"))
            (let [realm (str (UUID/randomUUID))
                  user (str (UUID/randomUUID))
                  _ (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V015')" (parse-uuid realm)])
                  _ (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'responsavel@example.test', 'synthetic-hash')" (parse-uuid user) (parse-uuid realm)])
                  registered (register! operator realm user "Populada" "app.example.test")
                  audience "https://api.example.test/lena"
                  resource (api! operator realm "lena" "prod" audience "cursos:ler")
                  _ (permit! operator realm registered resource "cursos:ler")
                  data #(mapv (partial d/query root)
                              ["SELECT * FROM application_clients ORDER BY id"
                               "SELECT * FROM api_resources ORDER BY id"
                               "SELECT * FROM api_resource_scopes ORDER BY resource_id, scope"
                               "SELECT * FROM client_scope_sets ORDER BY id"
                               "SELECT * FROM client_scope_set_items ORDER BY set_id, scope"])
                  populated (data)
                  baseline (catalog)
                  absent? #(= [{:function nil}]
                              (d/query root "SELECT to_regprocedure(?)::text AS function" signature))]
              (doseq [[scenario grant revoke finding]
                      [["dono lê actor_role"
                        "GRANT SELECT (actor_role) ON client_scope_sets TO idp_api_owner"
                        "REVOKE SELECT (actor_role) ON client_scope_sets FROM idp_api_owner"
                        "privilégio excessivo: client_scope_sets.actor_role:SELECT"]
                       ["dono lê correlation em api_resource_scopes"
                        "GRANT SELECT (correlation) ON api_resource_scopes TO idp_api_owner"
                        "REVOKE SELECT (correlation) ON api_resource_scopes FROM idp_api_owner"
                        "concessão inesperada ao dono"]
                       ["dono lê correlation em application_client_registrations"
                        "GRANT SELECT (correlation) ON application_client_registrations TO idp_api_owner"
                        "REVOKE SELECT (correlation) ON application_client_registrations FROM idp_api_owner"
                        "concessão inesperada ao dono"]]]
                (jdbc/execute! migrator [grant])
                (try
                  (refused! (str "dono em auditoria antes da V016: " scenario) finding (take 2 paths))
                  (testing "V016 ausente / migrate"
                    (is (absent?) "função da V016 ausente"))
                  (finally (jdbc/execute! migrator [revoke]))))
              (is (= baseline (catalog)) "desfeitos os desvios, o catálogo é o da V015")
              (is (:applied (migrate-v016! migrator)))
              (sql! (fixture "grants.sql"))
              (is (= populated (data)) "a V016 não grava nada")
              (with-open [runtime (d/connect "RUNTIME" (url "RUNTIME"))]
                (is (= #{"cursos:ler"}
                       (:scopes (oauth-client/read-client runtime (parse-uuid realm) (parse-uuid (:client registered))
                                                          audience)))))
              (let [installed (catalog)]
                (testing "reaplicar migrate, bootstrap e matriz não muda o catálogo"
                  (doseq [[_ run] (concat paths paths)]
                    (run))
                  (is (= installed (catalog)))
                  (is (= populated (data))))
                (doseq [[scenario grant revoke finding]
                        [["dono lê occurred_at"
                          "GRANT SELECT (occurred_at) ON client_scope_sets TO idp_api_owner"
                          "REVOKE SELECT (occurred_at) ON client_scope_sets FROM idp_api_owner"
                          "privilégio excessivo: client_scope_sets.occurred_at:SELECT"]
                         ["dono lê created_at"
                          "GRANT SELECT (created_at) ON application_clients TO idp_api_owner"
                          "REVOKE SELECT (created_at) ON application_clients FROM idp_api_owner"
                          "privilégio excessivo: application_clients.created_at:SELECT"]
                         ["dono recebe grant option em audience_uri"
                          "GRANT SELECT (audience_uri) ON api_resources TO idp_api_owner WITH GRANT OPTION"
                          "REVOKE GRANT OPTION FOR SELECT (audience_uri) ON api_resources FROM idp_api_owner"
                          "privilégio excessivo: api_resources.audience_uri:SELECT"]]]
                  (jdbc/execute! migrator [grant])
                  (try
                    (refused! scenario finding (take 2 paths))
                    (finally (jdbc/execute! migrator [revoke]))))
                (sql! (str "ALTER ROLE " third-party " IN DATABASE " database " SET log_parameter_max_length = 0")
                      (str "ALTER ROLE " third-party " IN DATABASE " database " SET log_parameter_max_length_on_error = 0")
                      (str "GRANT USAGE ON SCHEMA idp_api TO " third-party))
                (doseq [[grantee finding]
                        [["PUBLIC" "ACL inesperada em read_oauth_client: PUBLIC"]
                         [third-party (str "ACL inesperada em read_oauth_client: " third-party)]
                         ["idp_operator" "ACL inesperada em read_oauth_client: idp_operator"]]]
                  (sql! (str "GRANT EXECUTE ON FUNCTION " signature " TO " grantee))
                  (try
                    (refused! (str "EXECUTE read_oauth_client para " grantee) finding (take 2 paths))
                    (finally (sql! (str "REVOKE EXECUTE ON FUNCTION " signature " FROM " grantee)))))
                (sql! (str "REVOKE USAGE ON SCHEMA idp_api FROM " third-party))
                (sql! "GRANT idp_runtime TO idp_cli_operator WITH INHERIT FALSE, SET TRUE")
                (try
                  (refused! "membership de operador" "leitura OAuth ao alcance de idp_cli_operator" (take 2 paths))
                  (finally (sql! "REVOKE idp_runtime FROM idp_cli_operator")))
                (sql! (str "GRANT EXECUTE ON FUNCTION " signature " TO " reader)
                      (str "GRANT " reader " TO idp_cli_operator WITH INHERIT FALSE, SET TRUE"))
                (try
                  (refused! "membership transitivo" "leitura OAuth ao alcance de idp_cli_operator" paths)
                  (finally (sql! (str "REVOKE " reader " FROM idp_cli_operator")
                                 (str "REVOKE EXECUTE ON FUNCTION " signature " FROM " reader))))
                (let [reach #(str "leitura OAuth ao alcance de " %)
                      set-only " WITH INHERIT FALSE, SET TRUE"]
                  (doseq [[label grants revokes finding]
                          (concat
                           [["runtime lê a tabela do cliente"
                             ["GRANT SELECT ON application_clients TO idp_runtime"]
                             ["REVOKE SELECT ON application_clients FROM idp_runtime"]
                             client-gap]
                            ["runtime lê uma coluna do cliente"
                             ["GRANT SELECT (redirect_uri) ON application_clients TO idp_runtime"]
                             ["REVOKE SELECT (redirect_uri) ON application_clients FROM idp_runtime"]
                             client-gap]
                            ["PUBLIC lê uma coluna do cliente"
                             ["GRANT SELECT (id) ON application_clients TO PUBLIC"]
                             ["REVOKE SELECT (id) ON application_clients FROM PUBLIC"]
                             :public-client]
                            ["runtime assume, sem herança, quem lê o cliente"
                             [(str "GRANT SELECT (redirect_uri) ON application_clients TO " reader)
                              (str "GRANT " reader " TO idp_runtime" set-only)]
                             [(str "REVOKE " reader " FROM idp_runtime")
                              (str "REVOKE SELECT (redirect_uri) ON application_clients FROM " reader)]
                             client-gap]
                            ["outro login assume o runtime, sem herança"
                             [(str "GRANT idp_runtime TO idp_admin_like" set-only)]
                             ["REVOKE idp_runtime FROM idp_admin_like"]
                             (reach "idp_admin_like")]
                            ["terceiro herda o runtime, sem poder assumi-lo"
                             [(str "GRANT idp_runtime TO " third-party " WITH INHERIT TRUE, SET FALSE")]
                             [(str "REVOKE idp_runtime FROM " third-party)]
                             (reach third-party)]
                            ["terceiro assume quem tem EXECUTE"
                             [(str "GRANT EXECUTE ON FUNCTION " signature " TO " reader)
                              (str "GRANT " reader " TO " third-party set-only)]
                             [(str "REVOKE " reader " FROM " third-party)
                              (str "REVOKE EXECUTE ON FUNCTION " signature " FROM " reader)]
                             (reach third-party)]
                            ["terceiro com EXECUTE direto"
                             [(str "GRANT EXECUTE ON FUNCTION " signature " TO " third-party)]
                             [(str "REVOKE EXECUTE ON FUNCTION " signature " FROM " third-party)]
                             (reach third-party)]]
                             ;; MAINTAIN existe desde o PostgreSQL 17.
                           (when (<= 170000 (:version (first (d/query root "SELECT current_setting('server_version_num')::int AS version"))))
                             [["runtime com MAINTAIN no cliente"
                               ["GRANT MAINTAIN ON application_clients TO idp_runtime"]
                               ["REVOKE MAINTAIN ON application_clients FROM idp_runtime"]
                               client-gap]
                              ["PUBLIC com MAINTAIN no cliente"
                               ["GRANT MAINTAIN ON application_clients TO PUBLIC"]
                               ["REVOKE MAINTAIN ON application_clients FROM PUBLIC"]
                               :public-client]
                              ["runtime assume pg_maintain, sem herança"
                               [(str "GRANT pg_maintain TO idp_runtime" set-only)]
                               ["REVOKE pg_maintain FROM idp_runtime"]
                               client-gap]
                              ["dono da API com MAINTAIN no cliente"
                               ["GRANT MAINTAIN ON application_clients TO idp_api_owner"]
                               ["REVOKE MAINTAIN ON application_clients FROM idp_api_owner"]
                               "application_clients:MAINTAIN"]]))]
                    (apply sql! grants)
                    (try
                      (refused! label finding paths)
                      (finally (apply sql! revokes)))
                    (doseq [[path run] paths]
                      (let [refusal-result (refusal run)
                            accepted? (nil? refusal-result)]
                        (testing (str label " / sem desvio " path)
                          (is (true? accepted?) "sem recusa após retirar o desvio")))))
                  (testing "o operador continua lendo o cadastro do cliente"
                    (is (= 1 (count (d/query operator "SELECT id, redirect_uri FROM application_clients"))))))
                (is (= installed (catalog)) "desfeitos os desvios, o catálogo volta")
                (testing "a reversão devolve o catálogo da V015 e a V016 volta a aplicar"
                  (jdbc/with-transaction [tx migrator]
                    (doseq [statement revert-statements]
                      (jdbc/execute! tx [statement])))
                  (is (= baseline (catalog)))
                  (is (= populated (data)))
                  (with-redefs [migrations/migrations (vec (take 15 migrations/migrations))]
                    (is (:applied (migrations/migrate! migrator))))
                  (is (:applied (migrate-v016! migrator)))
                  (sql! (fixture "grants.sql"))
                  (is (= installed (catalog)))))))))
      (finally
        (with-open [superuser (d/superuser)]
          (doseq [statement [(str "DROP DATABASE " database " WITH (FORCE)")
                             (str "DROP ROLE " third-party)
                             (str "DROP ROLE " reader)]]
            (jdbc/execute! superuser [statement])))))))
