(ns poc-idp.oauth-refresh-structure-test
  "V022: a reaplicação recusa estrutura divergente das gerações sem mudar dados nem catálogo, e as funções abortam
  quando uma escrita obrigatória é dispensada. Usa o mesmo contêiner da integração, em bancos descartáveis, e só dados
  sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as policy-test])
  (:import [java.util UUID]))

;; Token, código, digest e linha não podem aparecer no relatório de uma falha: a comparação é avaliada antes do is.
;; O que fica em is direto é status, SQLSTATE ou contagem.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(def ^:private redirect @#'redemption-test/redirect)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private secret @#'redemption-test/secret)
(def ^:private sql-failure @#'redemption-test/sql-failure)
(def ^:private with-isolated-database @#'redemption-test/with-isolated-database)
(def ^:private require-database! @#'redemption-test/require-database!)
(def ^:private setup! @#'policy-test/setup!)
(def ^:private enable! @#'policy-test/enable!)
(def ^:private browser! @#'policy-test/browser!)
(def ^:private prepare-v2! @#'policy-test/prepare-v2!)

(defn- code!
  "Código de um pedido novo, aprovado pela decisão v2."
  [runtime-ds {:keys [realm-id] :as fx}]
  (let [{:keys [intent-id cookie proof session]} (prepare-v2! runtime-ds fx (browser! runtime-ds fx))
        code (secret)
        status (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                 (:decision_status
                  (first (d/query tx
                                  (str "SELECT decision_status FROM idp_api.decide_oauth_consent_v2("
                                       "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, TRUE, ?::bytea)")
                                  realm-id intent-id (it/token-hash cookie) (it/token-hash proof)
                                  (it/token-hash session) (it/token-hash code)))))]
    (is (= "approved" status))
    code))

(defn- redeem!
  "Resgate confirmado pela V4 com digest de refresh, que aplica a V3: [status indicador-de-refresh]."
  [runtime-ds {:keys [realm-id client] :as fx} code refresh]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (-> (d/query tx
                 (str "SELECT redemption_status, refresh_created FROM idp_api.redeem_oauth_code_v4("
                      "?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, ?::text, NULL, ?::bytea)")
                 realm-id client (it/token-hash (:secret fx)) redirect (it/token-hash code) challenge
                 (it/token-hash refresh))
        first
        ((juxt :redemption_status :refresh_created)))))

(defn- rotate!
  "Rotação confirmada: o status."
  [runtime-ds {:keys [realm-id client] :as fx} presented successor]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (:redemption_status
     (first (d/query tx
                     (str "SELECT redemption_status FROM idp_api.rotate_oauth_refresh("
                          "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, NULL, NULL, ?::uuid)")
                     realm-id client (it/token-hash (:secret fx)) (it/token-hash presented)
                     (it/token-hash successor) (UUID/randomUUID))))))

(def ^:private data-queries
  ["SELECT row_to_json(i)::text AS row FROM oauth_intents i ORDER BY i.id"
   "SELECT row_to_json(c)::text AS row FROM oauth_consents c ORDER BY c.intent_id"
   "SELECT row_to_json(r)::text AS row FROM oauth_redemptions r ORDER BY r.intent_id"
   "SELECT row_to_json(g)::text AS row FROM oauth_refresh_generations g ORDER BY g.intent_id, g.generation"
   "SELECT row_to_json(s)::text AS row FROM client_scope_sets s ORDER BY s.id"])

;; ACL de funções, tabelas e colunas, mais a definição das gerações e os corpos de idp_api.
(def ^:private catalog-queries
  (into @#'redemption-test/catalog-queries
        [(str "SELECT a.attnum, a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull, "
              "a.atthasdef, a.attidentity::text AS identity, a.attgenerated::text AS generated FROM pg_attribute a "
              "WHERE a.attrelid = 'public.oauth_refresh_generations'::regclass AND a.attnum > 0 "
              "AND NOT a.attisdropped ORDER BY a.attnum")
         (str "SELECT d.adnum, pg_get_expr(d.adbin, d.adrelid) AS expression FROM pg_attrdef d "
              "WHERE d.adrelid = 'public.oauth_refresh_generations'::regclass ORDER BY d.adnum")
         (str "SELECT conname::text AS name, contype::text AS type, convalidated, pg_get_constraintdef(oid) AS def "
              "FROM pg_constraint WHERE conrelid = 'public.oauth_refresh_generations'::regclass ORDER BY conname")
         (str "SELECT c.relname::text AS name, pg_get_indexdef(i.indexrelid) AS def, i.indisunique, i.indisvalid "
              "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
              "WHERE i.indrelid = 'public.oauth_refresh_generations'::regclass ORDER BY 1")
         (str "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
              "WHERE oid = 'public.oauth_refresh_generations'::regclass")
         (str "SELECT p.proname::text AS name, p.oid::bigint AS id, md5(p.prosrc) AS body FROM pg_proc p "
              "WHERE p.pronamespace = 'idp_api'::regnamespace ORDER BY p.proname, p.oid")]))

(defn- snapshot [root queries]
  (mapv #(d/query root %) queries))

;; Recriar uma função troca o oid; o resto do catálogo tem de voltar igual.
(defn- without-ids [catalog]
  (mapv (fn [rows] (mapv #(dissoc % :id) rows)) catalog))

(def ^:private rotate-signature
  "idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)")

(def ^:private rotate-definition
  (str "SELECT pg_get_functiondef(p.oid) AS definition, p.proowner::regrole::text AS owner, p.proacl::text AS acl "
       "FROM pg_proc p WHERE p.oid = to_regprocedure('" rotate-signature "')"))

(defn- with-two-families
  "Banco descartável com a política ligada, duas famílias criadas pelo resgate e a primeira rotacionada uma vez: f
  recebe o ambiente, com o token já usado e o vivo de cada família."
  [database f]
  (with-isolated-database
    database
    (fn []
      (logging/with-current-database-limits
        database 0
        (fn []
          (with-open [admin-ds (db/datasource :admin)
                      runtime-ds (db/datasource :runtime)
                      operator (d/connect "OPERATOR")
                      migrator (d/connect "MIGRATION")
                      root (d/superuser)]
            (let [_ (doseq [[label connectable] [["root" root] ["migrador" migrator] ["operador" operator]
                                                 ["pool admin" admin-ds] ["pool runtime" runtime-ds]]]
                      (require-database! label connectable database))
                  fx (setup! admin-ds runtime-ds "Estrutura")
                  _ (enable! operator fx)
                  [used second-live] (mapv (fn [_]
                                             (let [token (secret)]
                                               (is (= ["ok" true] (redeem! runtime-ds fx (code! runtime-ds fx) token)))
                                               token))
                                           (range 2))
                  first-live (secret)]
              (is (= "ok" (rotate! runtime-ds fx used first-live)))
              (f {:fx fx :runtime-ds runtime-ds :migrator migrator :root root
                  :used used :first-live first-live :second-live second-live}))))))))

(def ^:private live-index "public.oauth_refresh_generations_live_unique")

(defn- create-live-index [unique predicate]
  (str "CREATE " unique "INDEX oauth_refresh_generations_live_unique ON public.oauth_refresh_generations (intent_id) "
       "WHERE " predicate))

(def ^:private restore-live-index
  [(str "DROP INDEX " live-index) (create-live-index "UNIQUE " "used_at IS NULL")])

(defn- redefine [constraint definition]
  (str "ALTER TABLE public.oauth_refresh_generations DROP CONSTRAINT " constraint
       ", ADD CONSTRAINT " constraint " " definition))

(defn- constraint-drift
  "Troca a definição de uma restrição, sob o mesmo nome."
  [label suffix drifted original]
  (let [constraint (str "oauth_refresh_generations_" suffix)]
    {:label label
     :apply [(redefine constraint drifted)]
     :restore [(redefine constraint original)]
     :reason (str "restrição " constraint " ausente ou divergente")}))

(def ^:private drifts
  (let [index-reason "índice oauth_refresh_generations_live_unique ausente ou divergente"
        foreign-key "FOREIGN KEY (intent_id) REFERENCES public.oauth_redemptions (intent_id)"]
    [{:label "índice homônimo não único"
      :apply [(str "DROP INDEX " live-index) (create-live-index "" "used_at IS NULL")]
      :restore restore-live-index
      :reason index-reason}
     {:label "índice único restrito à geração zero"
      :apply [(str "DROP INDEX " live-index) (create-live-index "UNIQUE " "used_at IS NULL AND generation = 0")]
      :restore restore-live-index
      :reason index-reason}
     {:label "default em used_at"
      :apply ["ALTER TABLE public.oauth_refresh_generations ALTER COLUMN used_at SET DEFAULT now()"]
      :restore ["ALTER TABLE public.oauth_refresh_generations ALTER COLUMN used_at DROP DEFAULT"]
      :reason "coluna used_at divergente"}
     (constraint-drift "CHECK inócuo" "generation_check" "CHECK (true)" "CHECK (generation >= 0)")
     (constraint-drift "CHECK sob o nome da unicidade" "digest_unique" "CHECK (true)" "UNIQUE (digest)")
     (constraint-drift "unicidade do digest composta" "digest_unique" "UNIQUE (digest, intent_id)" "UNIQUE (digest)")
     (constraint-drift "unicidade da emissão adiável" "issuance_unique" "UNIQUE (issuance_id) DEFERRABLE"
                       "UNIQUE (issuance_id)")
     (constraint-drift "chave estrangeira em cascata" "redemption_fk" (str foreign-key " ON DELETE CASCADE")
                       foreign-key)
     (constraint-drift "chave estrangeira não validada" "redemption_fk" (str foreign-key " NOT VALID")
                       foreign-key)
     {:label "segurança por linha habilitada"
      :apply ["ALTER TABLE public.oauth_refresh_generations ENABLE ROW LEVEL SECURITY"]
      :restore ["ALTER TABLE public.oauth_refresh_generations DISABLE ROW LEVEL SECURITY"]
      :reason "segurança por linha habilitada ou forçada"}
     {:label "segurança por linha forçada"
      :apply ["ALTER TABLE public.oauth_refresh_generations FORCE ROW LEVEL SECURITY"]
      :restore ["ALTER TABLE public.oauth_refresh_generations NO FORCE ROW LEVEL SECURITY"]
      :reason "segurança por linha habilitada ou forçada"}]))

(deftest reapplication-refuses-structural-drift-without-changing-data-or-catalog
  (with-two-families
    "poc_idp_structure_test"
    (fn [{:keys [fx runtime-ds migrator root first-live second-live]}]
      (let [migrate #(migrations/migrate! migrator)
            execute! (fn [statements] (run! #(jdbc/execute! root [%]) statements))
            installed (snapshot root catalog-queries)
            populated (snapshot root data-queries)]
        (testing "reaplicar com a política ligada, duas famílias e geração usada"
          (is (:applied (migrate)))
          (check "catálogo" (= installed (snapshot root catalog-queries)))
          (check "dados" (= populated (snapshot root data-queries))))
        (doseq [{:keys [label apply restore reason]} drifts]
          (testing label
            (execute! apply)
            (try
              (let [drifted (snapshot root catalog-queries)
                    [state message] (sql-failure migrate)
                    summary (first (str/split-lines (str message)))]
                (is (= "55000" state))
                (check reason (str/ends-with? (str summary) (str "V022: estrutura divergente: " reason)))
                (check "catálogo intacto na falha" (= drifted (snapshot root catalog-queries)))
                (check "dados intactos na falha" (= populated (snapshot root data-queries))))
              (finally (execute! restore)))
            (check "catálogo restaurado" (= installed (snapshot root catalog-queries)))
            (is (:applied (migrate)))
            (check "catálogo depois de reaplicar" (= installed (snapshot root catalog-queries)))
            (check "dados depois de reaplicar" (= populated (snapshot root data-queries)))))
        (testing "instalação parcial: só a rotação retirada, com a política ligada"
          (let [original (d/query root rotate-definition)]
            (is (= ["idp_api_owner"] (mapv :owner original)))
            (execute! [(str "DROP FUNCTION " rotate-signature)])
            (try
              (let [dropped (snapshot root catalog-queries)
                    [state message] (sql-failure migrate)
                    summary (first (str/split-lines (str message)))]
                (is (= "55000" state))
                (check "motivo" (str/ends-with? (str summary) "V022: instalação parcial: 2 de 3 funções"))
                (is (= [] (d/query root rotate-definition)) "nada recriado")
                (check "catálogo intacto na falha" (= dropped (snapshot root catalog-queries)))
                (check "dados intactos na falha" (= populated (snapshot root data-queries))))
              (finally
                (execute! ["SET ROLE idp_api_owner"
                           (:definition (first original))
                           (str "REVOKE ALL ON FUNCTION " rotate-signature " FROM PUBLIC")
                           (str "GRANT EXECUTE ON FUNCTION " rotate-signature " TO idp_runtime")
                           "RESET ROLE"])))
            (check "definição, dono e grants originais" (= original (d/query root rotate-definition)))
            (check "catálogo restaurado" (= (without-ids installed) (without-ids (snapshot root catalog-queries))))
            (is (:applied (migrate)))
            (check "catálogo depois de reaplicar"
                   (= (without-ids installed) (without-ids (snapshot root catalog-queries))))
            (check "dados depois de reaplicar" (= populated (snapshot root data-queries)))))
        (testing "as famílias continuam rotacionando"
          (is (= "ok" (rotate! runtime-ds fx first-live (secret))))
          (is (= "ok" (rotate! runtime-ds fx second-live (secret)))))))))

(deftest a-silenced-mandatory-write-aborts-and-the-retry-succeeds
  (with-two-families
    "poc_idp_silenced_test"
    (fn [{:keys [fx runtime-ds root used first-live second-live]}]
      (let [data #(snapshot root data-queries)
            silenced (fn [event table condition f]
                       (jdbc/execute! root [(str "CREATE TRIGGER fixture_skip BEFORE " event " ON public." table
                                                 " FOR EACH ROW WHEN (" condition ") "
                                                 "EXECUTE FUNCTION public.fixture_skip_row()")])
                       (try (f)
                            (finally (jdbc/execute! root [(str "DROP TRIGGER fixture_skip ON public." table)]))))
            refused (fn [event table condition write call]
                      (let [before (data)
                            [state message] (silenced event table condition #(sql-failure call))]
                        (is (= "55000" state) write)
                        (check write (str/includes? (str message) (str "escrita obrigatória sem efeito: " write)))
                        (check (str "nada gravado: " write) (= before (data)))))
            annotation ["UPDATE" "oauth_refresh_generations" "NEW.reused_at IS DISTINCT FROM OLD.reused_at"]
            revocation ["UPDATE" "oauth_redemptions" "NEW.revoked_at IS DISTINCT FROM OLD.revoked_at"]
            replay #(rotate! runtime-ds fx used (secret))]
        (jdbc/execute! root [(str "CREATE FUNCTION public.fixture_skip_row() RETURNS trigger LANGUAGE plpgsql "
                                  "AS 'BEGIN RETURN NULL; END'")])
        (testing "sucessora: a marca de uso é desfeita e o mesmo token rotaciona depois"
          (let [successor (secret)
                call #(rotate! runtime-ds fx second-live successor)]
            (refused "INSERT" "oauth_refresh_generations" "NEW.generation > 0" "geração sucessora" call)
            (is (= "ok" (call)))))
        (testing "marca de uso"
          (let [successor (secret)
                call #(rotate! runtime-ds fx first-live successor)]
            (refused "UPDATE" "oauth_refresh_generations" "NEW.used_at IS DISTINCT FROM OLD.used_at" "marca de uso"
                     call)
            (is (= "ok" (call)))))
        (testing "geração inicial: o código não é consumido"
          (let [code (code! runtime-ds fx)
                token (secret)
                call #(redeem! runtime-ds fx code token)]
            (refused "INSERT" "oauth_refresh_generations" "NEW.generation = 0" "geração inicial" call)
            (is (= ["ok" true] (call)))))
        (testing "reuso: sem a anotação ou sem a revogação, nada é confirmado"
          (let [[event table condition] annotation]
            (refused event table condition "anotação do reuso" replay))
          (let [[event table condition] revocation]
            (refused event table condition "revogação da raiz" replay))
          (is (= "invalid_grant" (replay)))
          (is (= [{:revoked 1 :annotated 1}]
                 (d/query root (str "SELECT (SELECT count(*) FROM oauth_redemptions WHERE revoked_at IS NOT NULL) "
                                    "AS revoked, (SELECT count(*) FROM oauth_refresh_generations "
                                    "WHERE reused_at IS NOT NULL) AS annotated")))))
        (testing "com a raiz já revogada, nenhuma linha é o esperado e não há erro"
          (let [before (data)]
            (doseq [[event table condition] [annotation revocation]]
              (is (= "invalid_grant" (silenced event table condition replay))))
            (check "nada gravado" (= before (data)))))))))
