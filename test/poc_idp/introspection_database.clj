(ns poc-idp.introspection-database
  "Apoio dos testes das credenciais de introspecção: banco próprio e fixtures, leitura de estado, catálogo, desvios
  de estrutura e de alcance, e snapshots. Não tem deftest nem asserção; o derivado só é comparado, nunca devolvido ao
  relatório."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [poc-idp.client-credential-test :as client-credential-test]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-structure-test :as structure-test]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources])
  (:import [java.sql Connection]
           [java.util UUID]
           [javax.sql DataSource]))

(def ^:private with-isolated-database @#'redemption-test/with-isolated-database)
(def sql! @#'client-credential-test/sql!)
(def ^:private refresh-data-queries @#'structure-test/data-queries)
(def ^:private refresh-catalog-queries @#'structure-test/catalog-queries)
(def ^:private require-database! @#'redemption-test/require-database!)
(def ^:private matrix-sql @#'redemption-test/matrix-sql)

(defn require-silent!
  "Devolve a conexão só depois de conferir que o handle não registra parâmetros. Recusa e falha da própria conferência
  viram a mesma falha fixa, sem causa nem dado. Não fecha: quem adquiriu fecha."
  [connection]
  (if (try (nil? (db/parameter-exposure connection))
           (catch Throwable _ false))
    connection
    (throw (ex-info "Conexão recusada pela conferência de log" {}))))

(defn guarded
  "DataSource que só entrega conexão conferida: o comando que leva o parâmetro vai nessa mesma conexão. A que não passa
  é fechada aqui, antes de a falha seguir."
  [pool]
  (reify DataSource
    (getConnection [_]
      (let [^Connection connection (jdbc/get-connection pool)]
        (try
          (require-silent! connection)
          (catch Throwable failure
            (try
              (.close connection)
              (catch Throwable _ nil))
            (throw failure)))))))

(defn require-silent-superuser!
  "Ajusta somente a sessão física de superusuário descartável e confirma a mesma conexão antes de receber parâmetros."
  [connection]
  (jdbc/execute! connection ["SET log_parameter_max_length = 0"])
  (jdbc/execute! connection ["SET log_parameter_max_length_on_error = 0"])
  (require-silent! connection))

;; Gatilhos, desvios, concessões e ajustes de log destes testes só alcançam este banco: with-isolated-database exige
;; as conexões nele antes de qualquer escrita.
(def database "poc_idp_introspection_test")

(defn with-database
  "Fixture do namespace de teste: banco próprio, conferido e removido na saída."
  [run]
  (with-isolated-database
    database
    (fn []
      (logging/with-current-database-limits database 0 run))))

(def table "oauth_introspection_credentials")
(def ^:private active-index "oauth_introspection_credentials_active_unique")
(def ^:private resource-fk "oauth_introspection_credentials_resource_fk")
(def secret-unique "oauth_introspection_credentials_secret_unique")

(def adding "idp_api.add_oauth_introspection_credential(uuid, uuid, uuid, bytea, uuid)")
(def retiring "idp_api.retire_oauth_introspection_credential(uuid, uuid, uuid, uuid)")

(defn resource! [admin-ds realm resource-key environment]
  (str (:id (resources/create! admin-ds realm resource-key environment
                               (str "https://" resource-key "-" environment ".api.example.test")))))

(defn fixture!
  "Realm sintético com a API lena no ambiente prod."
  [admin-ds label]
  (let [realm-id (:id (realms/create! admin-ds (str label " " (UUID/randomUUID))))
        realm (str realm-id)]
    {:realm-id realm-id :realm realm :resource (resource! admin-ds realm "lena" "prod")}))

(defn with-fixture
  "Pool de administração, uma API nova e um diretório privado."
  [label run]
  (with-open [admin-ds (db/datasource :admin)]
    (files/with-private-directory
      #(run admin-ds (fixture! admin-ds label) %))))

(defn rows
  "As credenciais do realm, sem o derivado, com a transação que escreveu cada linha."
  [{:keys [realm]}]
  (it/independent-query
   (str "SELECT id, resource_id, slot, retired_at IS NULL AS active, xmin::text AS version FROM " table
        " WHERE realm_id = ?::uuid ORDER BY created_at, id")
   realm))

(defn total [fx]
  (count (rows fx)))

(defn active-total [fx]
  (count (filter :active (rows fx))))

(defn digest-stored? [credential secret]
  (let [row (first (it/independent-query (str "SELECT secret_hash FROM " table " WHERE id = ?::uuid")
                                         (str credential)))]
    (java.util.Arrays/equals ^bytes (:secret_hash row) (client-secret/digest secret))))

;; Logins do operador, só neste banco.
(defn- alter-operators! [clause]
  (doseq [role ["idp_admin" "idp_cli_operator"]]
    (sql! (str "ALTER ROLE " role " IN DATABASE " database " " clause))))

(defn with-operators [change restore run]
  (try
    (alter-operators! change)
    (run)
    (finally (alter-operators! restore))))

(defn blocked?
  "Espera, com prazo, todas as tentativas ficarem bloqueadas por holder neste banco; desiste se alguma terminar antes."
  [observer holder-pid attempts]
  (let [deadline (+ (System/nanoTime) 60000000000)]
    (loop []
      (cond
        (= (count attempts)
           (:total (first (d/query observer
                                   (str "SELECT count(*) AS total FROM pg_stat_activity WHERE datname = "
                                        "current_database() AND ? = ANY(pg_blocking_pids(pid))")
                                   holder-pid))))
        true
        (or (some realized? attempts) (>= (System/nanoTime) deadline)) false
        :else (do (Thread/sleep 100) (recur))))))

(defn backend-pid [connection]
  (:pid (first (d/query connection "SELECT pg_backend_pid() AS pid"))))

(def column-shape
  (str "SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull AS required "
       "FROM pg_attribute a WHERE a.attrelid = ?::text::regclass AND a.attnum > 0 AND NOT a.attisdropped"))

(def function-definition
  (str "SELECT p.proowner::regrole::text AS owner, p.prosecdef AS definer, "
       "array_to_string(p.proconfig, ';') AS config, "
       "ARRAY(SELECT a.grantee::regrole::text FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a "
       "ORDER BY 1)::text AS grantees FROM pg_proc p WHERE p.oid = to_regprocedure(?)"))

(def ^:private column-grants
  (str "SELECT NULL::text AS column_name, a.privilege_type AS privilege, a.is_grantable AS grantable FROM pg_class c "
       "CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid = ?::text::regclass "
       "AND a.grantee = ?::text::regrole UNION ALL "
       "SELECT t.attname::text, a.privilege_type, a.is_grantable FROM pg_attribute t "
       "CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE t.attrelid = ?::text::regclass "
       "AND a.grantee = ?::text::regrole"))

(defn grants-of [root role]
  (set (map (juxt :column_name :privilege :grantable) (d/query root column-grants table role table role))))

(defn grant-set [privilege columns]
  (set (for [column columns] [column privilege false])))

;; Gerações e credenciais com a transação que escreveu cada linha: regravar o mesmo valor também aparece.
(def data-queries
  (into refresh-data-queries
        ["SELECT g.intent_id, g.generation, g.xmin::text AS version FROM oauth_refresh_generations g ORDER BY 1, 2"
         "SELECT row_to_json(k)::text AS row, k.xmin::text AS version FROM oauth_client_credentials k ORDER BY k.id"
         "SELECT row_to_json(k)::text AS row, k.xmin::text AS v FROM oauth_introspection_credentials k ORDER BY k.id"]))

(def catalog-queries
  (into refresh-catalog-queries
        [(str "SELECT a.attnum, a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull, "
              "a.atthasdef FROM pg_attribute a WHERE a.attrelid = 'public.oauth_introspection_credentials'::regclass "
              "AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum")
         (str "SELECT conname::text AS name, contype::text AS type, convalidated, pg_get_constraintdef(oid) AS def "
              "FROM pg_constraint WHERE conrelid = 'public.oauth_introspection_credentials'::regclass ORDER BY conname")
         (str "SELECT pg_get_indexdef(i.indexrelid) AS def, i.indisunique, i.indisvalid FROM pg_index i "
              "WHERE i.indrelid = 'public.oauth_introspection_credentials'::regclass ORDER BY 1")
         (str "SELECT pg_get_triggerdef(t.oid) AS def, t.tgenabled::text AS enabled FROM pg_trigger t "
              "WHERE t.tgrelid = 'public.oauth_introspection_credentials'::regclass AND NOT t.tgisinternal "
              "ORDER BY 1")]))

(defn snapshot [root queries]
  (mapv #(d/query root %) queries))

(defn- constraint-definition [root constraint]
  (:def (first (d/query root
                        (str "SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint "
                             "WHERE conrelid = ?::text::regclass AND conname = ?")
                        table constraint))))

(defn structure-drifts
  "Um desvio por vez, restaurado com a definição lida do catálogo. definition nil: o objeto não está instalado."
  [root]
  (let [index (:def (first (d/query root "SELECT pg_get_indexdef(to_regclass(?)) AS def" active-index)))
        missing (fn [label constraint]
                  (let [definition (constraint-definition root constraint)]
                    {:label label :reason (str "restrição " constraint " ausente ou divergente")
                     :definition definition
                     :apply [(str "ALTER TABLE " table " DROP CONSTRAINT " constraint)]
                     :restore [(str "ALTER TABLE " table " ADD CONSTRAINT " constraint " " definition)]}))]
    [{:label "índice homônimo não único" :reason (str "índice " active-index " ausente ou divergente")
      :definition index
      :apply [(str "DROP INDEX " active-index)
              (str "CREATE INDEX " active-index " ON " table " (resource_id, slot) WHERE retired_at IS NULL")]
      :restore [(str "DROP INDEX " active-index) index]}
     (missing "FK ausente" resource-fk)
     (missing "unicidade do verificador ausente" secret-unique)]))

;; Autoridade indireta de idp_runtime. Papéis são do contêiner: o nome sorteado garante que só sai o que entrou aqui.
(defn with-assumable-role
  "Cria um papel NOLOGIN exclusivo, chama run com o nome e, mesmo se a prova falhar, tira as concessões dele neste
  banco e o remove; o DROP ROLE leva junto os vínculos."
  [run]
  (let [role (str "idp_introspection_reach_" (str/replace (str (UUID/randomUUID)) "-" ""))]
    (sql! (str "CREATE ROLE " role " NOLOGIN"))
    (try
      (run role)
      (finally
        (try
          (sql! (str "DROP OWNED BY " role))
          (finally (sql! (str "DROP ROLE " role))))))))

(def role-graph
  ["SELECT rolname::text AS role FROM pg_roles ORDER BY 1"
   (str "SELECT roleid::regrole::text AS role, member::regrole::text AS member, inherit_option, set_option, "
        "admin_option FROM pg_auth_members ORDER BY 1, 2, 3, 4, 5")])

(def membership-of
  (str "SELECT m.member::regrole::text AS member, r.rolcanlogin, m.inherit_option, m.set_option, m.admin_option "
       "FROM pg_roles r JOIN pg_auth_members m ON m.roleid = r.oid WHERE r.rolname = ?"))

(defn reach-drifts
  "Um alcance por vez. probe pergunta pelo privilégio do papel corrente a partir do catálogo: não lê linha, não chama a
  função e não pede USAGE de schema, que seria um segundo desvio."
  [role]
  [{:label "SELECT de coluna"
    :grant (str "GRANT SELECT (secret_hash) ON " table " TO " role)
    :revoke (str "REVOKE SELECT (secret_hash) ON " table " FROM " role)
    :probe (str "SELECT has_column_privilege(c.oid, 'secret_hash', 'SELECT') AS held FROM pg_class c "
                "WHERE c.relname = '" table "' AND c.relnamespace = "
                "(SELECT n.oid FROM pg_namespace n WHERE n.nspname = 'public')")
    :reason "credencial de introspecção: acesso direto de idp_runtime"}
   {:label "EXECUTE de gestão"
    :grant (str "GRANT EXECUTE ON FUNCTION " adding " TO " role)
    :revoke (str "REVOKE EXECUTE ON FUNCTION " adding " FROM " role)
    :probe (str "SELECT has_function_privilege(p.oid, 'EXECUTE') AS held FROM pg_proc p WHERE p.proname = "
                "'add_oauth_introspection_credential' AND p.pronamespace = "
                "(SELECT n.oid FROM pg_namespace n WHERE n.nspname = 'idp_api')")
    :reason "credencial de introspecção: gestão ao alcance de idp_runtime"}])

(defn runtime-reach
  "[sem assumir, depois de SET ROLE], numa conexão runtime própria."
  [role probe]
  (with-open [runtime (d/connect "RUNTIME")]
    (let [held #(:held (first (d/query runtime probe)))
          before (held)]
      (jdbc/execute! runtime [(str "SET ROLE " role)])
      [before (held)])))

(defn reapply-paths
  "Bootstrap, migrate e matriz no banco próprio. Conexão nova a cada vez: a recusa deixa a transação abortada."
  []
  [["bootstrap" #(with-open [connection (d/superuser)]
                   (require-database! "superusuário" connection database)
                   (jdbc/execute! connection [(slurp "test/fixtures/api-bootstrap.sql")]))]
   ["migrate" #(with-open [connection (d/connect "MIGRATION")]
                 (migrations/migrate! connection))]
   ["matriz" #(with-open [connection (d/superuser)]
                (jdbc/execute! connection [(matrix-sql database)]))]])
