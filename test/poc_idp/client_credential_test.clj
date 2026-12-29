(ns poc-idp.client-credential-test
  "Cliente confidencial e credenciais pela CLI e pela operação, com a V020. Usa o mesmo contêiner da integração.
  Todo segredo é sintético, só existe em diretório temporário e é conferido por comparação booleana."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.client-credential-unit-test :as files :refer [child code present?]]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.lost-commit-proxy :as proxy]
            [poc-idp.protection-test :as protection]
            [poc-idp.realms :as realms])
  (:import [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.util HexFormat UUID]))

(def ^:private uri "https://app.example.test/cb")

(def ^:private metadata
  #{"id" "realm_id" "application_id" "client_id" "slot" "actor_role" "connection_role" "correlation" "created_at"
    "retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"})

(def ^:private first-retirement
  [:retired_at :retired_actor_role :retired_connection_role :retire_correlation])

(defn- sql! [& statements]
  (with-open [connection (d/superuser)]
    (doseq [statement statements]
      (jdbc/execute! connection [statement]))))

(defn- fixture! [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        app (str (:id (applications/create! admin-ds realm "Portal" (str user-id))))]
    {:realm-id realm-id :user-id user-id :realm realm :app app
     :client (str (:id (clients/create-confidential! admin-ds realm app uri)))}))

(defn- with-fixture
  "Log seguro, pools novos, um cliente confidencial e um diretório privado."
  [label run]
  (logging/with-limits 0
    (fn []
      (with-open [admin-ds (db/datasource :admin)
                  runtime-ds (db/datasource :runtime)]
        (files/with-private-directory
          #(run admin-ds runtime-ds (fixture! admin-ds runtime-ds label) %))))))

(defn- stored [realm-id]
  (:total (first (it/independent-query "SELECT count(*) AS total FROM oauth_client_credentials WHERE realm_id = ?"
                                       realm-id))))

(defn- digest-stored? [credential-id secret]
  (let [row (first (it/independent-query "SELECT secret_hash FROM oauth_client_credentials WHERE id = ?" credential-id))]
    (java.util.Arrays/equals ^bytes (:secret_hash row) (client-secret/digest secret))))

(defn- leaks? [result secret]
  (let [text (str (:stdout result) (:stderr result))]
    (or (str/includes? text secret)
        (str/includes? (str/lower-case text) (.formatHex (HexFormat/of) (client-secret/digest secret))))))

(deftest operator-registers-rotates-and-retires-through-the-cli
  (with-fixture "Credencial CLI"
    (fn [admin-ds _ {:keys [realm app]} directory]
      (let [run (fn [& args] (apply it/cli-with it/alternative-operator "client" args))
            public (run "create" realm app uri)
            public-id (get-in public [:json "data" "id"])
            created (run "create-confidential" realm app uri)
            data (get-in created [:json "data"])
            client (get data "id")
            file (child directory "primeiro")]
        (is (= [0 0] [(:status public) (:status created)]) (str (:stderr public) (:stderr created)))
        (is (= #{"id" "realm_id" "application_id" "redirect_uri" "created_at" "correlation"}
               (set (keys data)) (set (keys (get-in public [:json "data"]))))
            "os dois cadastros respondem os mesmos campos")
        (is (= (get data "correlation") (get-in created [:json "correlation"])))
        (is (= ["public" "confidential"]
               (mapv #(:client_type (first (it/independent-query "SELECT client_type FROM application_clients WHERE id = ?"
                                                                 (parse-uuid %))))
                     [public-id client])))
        (testing "cliente público não recebe credencial"
          (it/denied-without-data (run "add-credential" realm app public-id (str file)) "not_found")
          (is (false? (present? file))))
        (let [added (run "add-credential" realm app client (str file))
              credential (get-in added [:json "data"])
              id (get credential "id")
              secret (Files/readString file)]
          (is (= 0 (:status added)) (:stderr added))
          (is (= (conj metadata "secret_file") (set (keys credential))))
          (is (= [client (str file) "idp_cli_operator" nil]
                 [(get credential "client_id") (get credential "secret_file") (get credential "actor_role")
                  (get credential "retired_at")]))
          (is (= (get credential "correlation") (get-in added [:json "correlation"])))
          (is (= "rw-------" (files/permissions file)))
          (is (true? (some? (re-matches #"[A-Za-z0-9_-]{43}" secret))))
          (is (true? (digest-stored? (parse-uuid id) secret)))
          (is (false? (leaks? added secret)))
          (let [listed (run "list-credentials" realm app client)
                items (get-in listed [:json "data" "credentials"])]
            (is (= 0 (:status listed)) (:stderr listed))
            (is (= [1 [id] metadata]
                   [(get-in listed [:json "data" "count"]) (mapv #(get % "id") items) (set (keys (first items)))]))
            (is (false? (leaks? listed secret))))
          (let [retired (run "retire-credential" realm app client id)
                repeated (run "retire-credential" realm app client id)
                after (get-in retired [:json "data"])]
            (is (= [0 0] [(:status retired) (:status repeated)]) (str (:stderr retired) (:stderr repeated)))
            (is (= (conj metadata "changed") (set (keys after))))
            (is (= [true false] [(get after "changed") (get-in repeated [:json "data" "changed"])]))
            (is (= (get after "retire_correlation") (get after "correlation") (get-in retired [:json "correlation"])))
            (is (false? (= (get credential "correlation") (get after "correlation"))))
            (is (= (dissoc after "changed") (dissoc (get-in repeated [:json "data"]) "changed")))
            (is (false? (leaks? retired secret))))
          (is (= public-id (str (:id (clients/get-by-id admin-ds realm app public-id))))
              "client get continua como estava"))))))

(deftest two-active-credentials-overlap-and-retirement-frees-a-place
  (with-fixture "Credencial giro"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [add (fn [name] (clients/add-credential! ds realm app client (str (child directory name))))
            retire (fn [credential] (clients/retire-credential! ds realm app client (str (:id credential))))
            older (add "a")
            newer (add "b")
            [first-secret second-secret] (mapv #(Files/readString (child directory %)) ["a" "b"])]
        (is (= #{1 2} (set (map :slot [older newer]))))
        (is (false? (= first-secret second-secret)))
        (is (true? (and (digest-stored? (:id older) first-secret) (digest-stored? (:id newer) second-secret))))
        (testing "a terceira vigente é recusada sem criar arquivo"
          (is (= :credential-limit (code #(add "c"))))
          (is (false? (present? (child directory "c"))))
          (is (= 2 (stored realm-id))))
        (let [retired (retire older)
              repeated (retire older)]
          (is (= [true false] (mapv :changed [retired repeated])))
          (is (= (select-keys retired first-retirement) (select-keys repeated first-retirement))
              "a repetição mantém a primeira auditoria")
          (is (= (:slot older) (:slot (add "c"))))
          (let [items (:credentials (clients/list-credentials ds realm app client))]
            (is (= [3 2] [(count items) (count (remove :retired_at items))]))))))))

(deftest credentials-are-scoped-to-the-realm-application-and-client
  (with-fixture "Credencial escopo"
    (fn [ds runtime-ds {:keys [user-id realm app client]} directory]
      (let [other (fixture! ds runtime-ds "Credencial vizinha")
            sibling (str (:id (applications/create! ds realm "Irmã" (str user-id))))
            peer (str (:id (clients/create-confidential! ds realm app uri)))
            public (str (:id (clients/create! ds realm app uri)))
            credential (str (:id (clients/add-credential! ds realm app client (str (child directory "a")))))
            refused (child directory "recusado")]
        (doseq [[label realm app client] [["realm vizinho" (:realm other) app client]
                                          ["aplicação irmã" realm sibling client]
                                          ["aplicação vizinha" realm (:app other) client]
                                          ["cliente vizinho" realm app (:client other)]
                                          ["cliente público" realm app public]
                                          ["cliente ausente" realm app (str (UUID/randomUUID))]]]
          (is (= (repeat 3 :catalog-not-found)
                 [(code #(clients/add-credential! ds realm app client (str refused)))
                  (code #(clients/list-credentials ds realm app client))
                  (code #(clients/retire-credential! ds realm app client credential))])
              label))
        (testing "credencial de outro cliente da mesma aplicação"
          (is (= :catalog-not-found (code #(clients/retire-credential! ds realm app peer credential))))
          (is (= [nil] (mapv :retired_at (:credentials (clients/list-credentials ds realm app client))))))
        (testing "login sem idp_operator não lê, cria arquivo nem retira"
          (doseq [args [["add-credential" realm app client (str refused)]
                        ["list-credentials" realm app client]
                        ["retire-credential" realm app client credential]]]
            (it/denied-without-data (apply it/cli-with it/grants-without-membership "client" args)
                                    "operator_required" client)))
        (is (false? (present? refused)))))))

(deftest inactive-realm-allows-listing-and-retirement-but-no-new-credential
  (with-fixture "Credencial inativo"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [credential (str (:id (clients/add-credential! ds realm app client (str (child directory "a")))))
            retire #(clients/retire-credential! ds realm app client credential)
            refused (child directory "recusado")
            add #(clients/add-credential! ds realm app client (str refused))]
        (realms/set-active! ds realm false)
        (is (= :realm-unavailable (code add)))
        (is (false? (present? refused)))
        (is (= 1 (:count (clients/list-credentials ds realm app client))))
        (is (= :realm-unavailable (code #(clients/get-by-id ds realm app client))) "client get não muda")
        (let [retired (retire)
              repeated (retire)]
          (is (= [true false] (mapv :changed [retired repeated])))
          (is (= (select-keys retired first-retirement) (select-keys repeated first-retirement)))
          (realms/set-active! ds realm true)
          (testing "reativar o realm não reativa a credencial"
            (let [items (:credentials (clients/list-credentials ds realm app client))]
              (is (= [(select-keys retired first-retirement)] (mapv #(select-keys % first-retirement) items))))
            (is (false? (:changed (retire))))))
        (is (= 1 (stored realm-id)))))))

(deftest realm-is-checked-again-after-waiting-for-its-lock
  (with-fixture "Credencial trava"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [file (child directory "a")]
        (with-open [holder (d/superuser)
                    observer (d/superuser)]
          (.setAutoCommit holder false)
          (auth/lock-realm! holder realm-id)
          (jdbc/execute! holder ["UPDATE realms SET active = FALSE WHERE id = ?" realm-id])
          (let [pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
                attempt (future (code #(clients/add-credential! ds realm app client (str file))))
                blocked? (fn [] (seq (d/query observer
                                              "SELECT pid FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))"
                                              pid)))]
            (is (true? (loop [attempts 0]
                         (cond
                           (blocked?) true
                           (< attempts 200) (do (Thread/sleep 25) (recur (inc attempts)))
                           :else false))))
            (.commit holder)
            (is (= :realm-unavailable (deref attempt 15000 ::timeout)))))
        (is (false? (present? file)))
        (is (zero? (stored realm-id)))))))

(deftest refused-destination-and-failed-delivery-leave-no-credential
  (with-fixture "Credencial entrega"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [add (fn [file] (code #(clients/add-credential! ds realm app client (str file))))
            existing (child directory "existente")
            link (child directory "atalho")
            shared (child directory "grupo")
            incomplete (child directory "parcial")]
        (Files/writeString existing "conteúdo de terceiro" (make-array java.nio.file.OpenOption 0))
        (Files/createSymbolicLink link existing (make-array FileAttribute 0))
        (Files/createDirectory shared (make-array FileAttribute 0))
        (files/permissions! shared "rwxr-x---")
        (is (= [:secret-file-exists :secret-file-exists :secret-destination]
               (mapv add [existing link (child shared "segredo")])))
        (is (= "conteúdo de terceiro" (Files/readString existing)))
        (testing "falha depois de gravar parte do arquivo desfaz a credencial e não apaga"
          (with-redefs [client-secret/deliver! (fn [destination _]
                                                 (Files/writeString destination "incompleto"
                                                                    (make-array java.nio.file.OpenOption 0))
                                                 (throw (ex-info "sintético" {:code :secret-delivery-failed})))]
            (is (= :secret-delivery-failed (add incomplete))))
          (is (true? (present? incomplete))))
        (is (zero? (stored realm-id)))))))

(deftest unconfirmed-commit-keeps-the-file-and-names-the-credential
  (with-fixture "Credencial commit"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [kept (str (:id (clients/add-credential! ds realm app client (str (child directory "a")))))
            file (child directory "b")
            doubt (fn [f]
                    (try (f) nil
                         (catch clojure.lang.ExceptionInfo exception (ex-data exception))))]
        (try
          (sql! "CREATE FUNCTION public.fixture_refuse_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture: commit recusado'; END $$"
                "CREATE CONSTRAINT TRIGGER fixture_refuse_commit AFTER INSERT OR UPDATE ON public.oauth_client_credentials DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fixture_refuse_commit()")
          (let [added (doubt #(clients/add-credential! ds realm app client (str file)))
                retired (doubt #(clients/retire-credential! ds realm app client kept))]
            (is (= :credential-add-unknown (:code added)))
            (is (true? (uuid? (:credential added))))
            (is (= {:code :credential-retire-unknown :credential (parse-uuid kept)} retired)))
          (finally
            (sql! "DROP TRIGGER IF EXISTS fixture_refuse_commit ON public.oauth_client_credentials"
                  "DROP FUNCTION IF EXISTS public.fixture_refuse_commit()")))
        (is (true? (present? file)) "o arquivo fica: só a conciliação diz se o segredo vale")
        (is (= [[(parse-uuid kept) nil]]
               (mapv (juxt :id :retired_at) (:credentials (clients/list-credentials ds realm app client))))
            "aqui o commit não aconteceu")
        (is (= 1 (stored realm-id)))))))

(def ^:private shadow-tables
  ["realms" "applications" "application_clients" "application_client_registrations" "oauth_client_credentials"])

;; Cópias sem restrições, graváveis pelo operador: um nome sem public cairia nelas sem erro.
(defn- with-shadow-schema [run]
  (try
    (apply sql! "CREATE SCHEMA sombra_cli" "GRANT USAGE ON SCHEMA sombra_cli TO idp_operator"
           (concat (for [table shadow-tables]
                     (str "CREATE TABLE sombra_cli." table " (LIKE public." table " INCLUDING DEFAULTS)"))
                   ["GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA sombra_cli TO idp_operator"]))
    (run)
    (finally (sql! "DROP SCHEMA IF EXISTS sombra_cli CASCADE"))))

(defn- shadow-rows []
  (mapv #(:total (first (it/independent-query (str "SELECT count(*) AS total FROM sombra_cli." %)))) shadow-tables))

(deftest writes-reach-only-public-tables-under-a-foreign-search-path
  (with-fixture "Credencial caminho"
    (fn [_ _ {:keys [realm-id realm app]} directory]
      (with-shadow-schema
        (fn []
          (let [ds (jdbc/get-datasource {:jdbcUrl (System/getProperty "IDP_ADMIN_DATABASE_URL")
                                         :user (System/getProperty "IDP_ADMIN_DATABASE_USER")
                                         :password (System/getProperty "IDP_ADMIN_DATABASE_PASSWORD")
                                         :currentSchema "sombra_cli,public"})]
            (with-open [probe (jdbc/get-connection ds)]
              (is (= "sombra_cli" (:schema (first (d/query probe "SELECT current_schema() AS schema"))))
                  "controle: sem public, o nome cairia na sombra"))
            (let [client (str (:id (clients/create-confidential! ds realm app uri)))
                  credential (:id (clients/add-credential! ds realm app client (str (child directory "a"))))]
              (clients/create! ds realm app uri)
              (is (= [(parse-uuid client)]
                     (mapv :id (it/independent-query "SELECT id FROM public.application_clients WHERE id = ? AND client_type = 'confidential'"
                                                     (parse-uuid client)))))
              (is (= [credential] (mapv :id (:credentials (clients/list-credentials ds realm app client)))))
              (is (true? (:changed (clients/retire-credential! ds realm app client (str credential)))))
              (is (= (repeat (count shadow-tables) 0) (shadow-rows)))
              (testing "um realm forjado como ativo não reabre o realm desativado"
                (sql! "INSERT INTO sombra_cli.realms SELECT * FROM public.realms")
                (it/independent-query "UPDATE public.realms SET active = FALSE WHERE id = ?" realm-id)
                (is (= :realm-unavailable (code #(clients/create-confidential! ds realm app uri))))
                (is (= :realm-unavailable
                       (code #(clients/add-credential! ds realm app client (str (child directory "b"))))))
                (is (false? (present? (child directory "b"))))))))))))

(defn- with-row-trigger
  "Gatilho de teste que, sem erro, descarta ou troca a linha antes de ela ser gravada."
  [table event body run]
  (try
    (sql! (str "CREATE FUNCTION public.fixture_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN " body " END $$")
          (str "CREATE TRIGGER fixture_row BEFORE " event " ON public." table
               " FOR EACH ROW EXECUTE FUNCTION public.fixture_row()"))
    (run)
    (finally
      (sql! (str "DROP TRIGGER IF EXISTS fixture_row ON public." table)
            "DROP FUNCTION IF EXISTS public.fixture_row()"))))

(deftest a-row-the-database-did-not-keep-is-refused-before-answering-or-delivering
  (with-fixture "Credencial releitura"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (let [clients-of #(:total (first (it/independent-query "SELECT count(*) AS total FROM application_clients WHERE realm_id = ?" realm-id)))
            before (clients-of)
            file (child directory "descartada")]
        (doseq [body ["NEW.redirect_uri := 'https://troca.example.test/cb'; RETURN NEW;"
                      "NEW.client_type := 'public'; RETURN NEW;"]]
          (with-row-trigger "application_clients" "INSERT" body
            #(is (= :unconfirmed-record (code (fn [] (clients/create-confidential! ds realm app uri)))) body)))
        (is (= before (clients-of)) "nada fica gravado")
        (testing "credencial descartada sem erro: nenhum arquivo"
          (with-row-trigger "oauth_client_credentials" "INSERT" "RETURN NULL;"
            #(is (= :unconfirmed-record (code (fn [] (clients/add-credential! ds realm app client (str file)))))))
          (is (false? (present? file)))
          (is (zero? (stored realm-id))))
        (testing "retirada descartada sem erro não responde como feita"
          (let [kept (str (:id (clients/add-credential! ds realm app client (str (child directory "a")))))]
            (with-row-trigger "oauth_client_credentials" "UPDATE" "RETURN NULL;"
              #(is (= :unconfirmed-record (code (fn [] (clients/retire-credential! ds realm app client kept))))))
            (is (= [nil] (mapv :retired_at (:credentials (clients/list-credentials ds realm app client)))))))))))

(deftest a-committed-write-whose-response-is-lost-is-reported-with-its-id
  (with-fixture "Credencial resposta"
    (fn [ds _ {:keys [realm-id realm app client]} directory]
      (proxy/with-lost-commits
        (System/getProperty "IDP_ADMIN_DATABASE_URL")
        (fn [url dropped]
          (let [lossy (fn [& args]
                        (apply it/cli-with (assoc it/alternative-operator "IDP_ADMIN_DATABASE_URL" url) "client" args))
                doubt (fn [result]
                        (is (= [5 "" "commit_unknown"]
                               [(:status result) (:stdout result) (get-in result [:json "error" "code"])])
                            (:stderr result))
                        (re-find #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                                 (str (get-in result [:json "error" "message"]))))
                items #(:credentials (clients/list-credentials ds realm app %))
                file (child directory "a")]
            (testing "cadastro: o ID informado concilia"
              (let [registered (doubt (lossy "create-confidential" realm app uri))]
                (is (= [] (items registered)) "o cliente foi gravado")))
            (testing "emissão: o ID está na lista e o arquivo tem o segredo dele"
              (let [result (lossy "add-credential" realm app client (str file))
                    id (doubt result)
                    secret (Files/readString file)]
                (is (= [[(parse-uuid id) nil]] (mapv (juxt :id :retired_at) (items client))))
                (is (true? (digest-stored? (parse-uuid id) secret)))
                (is (false? (leaks? result secret)))
                (testing "retirada: o commit valeu"
                  (is (= id (doubt (lossy "retire-credential" realm app client id))))
                  (is (= [true] (mapv (comp some? :retired_at) (items client)))))))
            (is (= 3 @dropped) "três confirmações descartadas depois do commit")
            (is (= 1 (stored realm-id)))))))))

(def ^:private log-segment @#'protection/log-segment)
(def ^:private logged? @#'protection/logged?)

;; log_statement em all nos logins do operador, só neste banco: todo comando deles vai ao log do servidor.
(defn- with-every-statement-logged [run]
  (let [alter! (fn [change]
                 (doseq [role ["idp_admin" "idp_cli_operator"]]
                   (sql! (str "ALTER ROLE " role " IN DATABASE poc_idp_local_test " change))))]
    (try
      (alter! "SET log_statement = 'all'")
      (run)
      (finally (alter! "RESET log_statement")))))

(defn- exposed? [segment secret]
  (or (logged? segment secret)
      (logged? segment (.formatHex (HexFormat/of) (client-secret/digest secret)))))

(defn- refused-call
  "A chamada da função com o derivado de secret, para um cliente que não existe. Sem credential, a função recusa."
  [realm-id credential secret]
  ["SELECT idp_api.add_oauth_client_credential(?, ?, ?, ?, ?)"
   realm-id (UUID/randomUUID) credential (client-secret/digest secret) (UUID/randomUUID)])

(deftest the-server-log-holds-neither-the-secret-nor-its-digest
  (with-every-statement-logged
    (fn []
      (with-fixture "Credencial log real"
        (fn [ds _ {:keys [realm-id realm app client]} directory]
          (with-open [root (d/superuser)]
            (let [secrets (atom [])
                  generate client-secret/generate
                  add (fn [name] (clients/add-credential! ds realm app client (str (child directory name))))
                  segment (log-segment
                           root
                           (fn []
                             (with-redefs [client-secret/generate (fn []
                                                                    (let [secret (generate)]
                                                                      (swap! secrets conj secret)
                                                                      secret))]
                               (let [older (add "a")]
                                 (add "b")
                                 (is (= :credential-limit (code #(add "c"))))
                                 (clients/retire-credential! ds realm app client (str (:id older)))
                                 (with-row-trigger "oauth_client_credentials" "INSERT"
                                   "RAISE EXCEPTION 'fixture: gravação recusada';"
                                   #(is (= "P0001" (d/sql-state (fn [] (add "d"))))))))
                             (let [file (child directory "e")]
                               (is (= 0 (:status (it/cli-with it/alternative-operator
                                                              "client" "add-credential" realm app client (str file)))))
                               (swap! secrets conj (Files/readString file)))))]
              (is (true? (str/includes? segment "idp_api.add_oauth_client_credential($")) "os comandos estão no log")
              (is (true? (str/includes? segment "fixture: gravação recusada")) "o erro está no log")
              (is (<= 4 (count @secrets)))
              (is (false? (boolean (some #(exposed? segment %) @secrets))) "nem segredo nem derivado")
              (testing "controle positivo: sem o limite, o mesmo comando deixa o derivado no log"
                (let [sentinel (client-secret/generate)
                      control (logging/with-limits -1
                                (fn []
                                  (log-segment root
                                               #(with-open [connection (d/connect "ADMIN")]
                                                  (jdbc/execute! connection (refused-call realm-id (UUID/randomUUID) sentinel))
                                                  (jdbc/execute! connection ["SELECT length(?::text)" sentinel])))))]
                  (is (true? (logged? control sentinel)) "parâmetro de texto")
                  (is (true? (logged? control (.formatHex (HexFormat/of) (client-secret/digest sentinel)))) "derivado")))
              (testing "controle positivo do limite em erro"
                (let [sentinel (client-secret/generate)
                      control (log-segment root
                                           #(with-open [connection (d/connect "ADMIN")]
                                              (jdbc/execute! connection ["SET log_parameter_max_length_on_error = -1"])
                                              (is (= "22023" (d/sql-state
                                                              (fn [] (jdbc/execute! connection (refused-call realm-id nil sentinel))))))))]
                  (is (true? (exposed? control sentinel))))))))))))

(deftest unsafe-parameter-logging-refuses-the-credential-before-any-effect
  (let [before (logging/stored)]
    (logging/with-limits -1
      (fn []
        (with-open [ds (db/datasource :admin)
                    runtime-ds (db/datasource :runtime)]
          (files/with-private-directory
            (fn [directory]
              (let [{:keys [realm-id realm app client]} (fixture! ds runtime-ds "Credencial log")
                    file (child directory "a")]
                (is (= :unsafe-operator-logging
                       (code #(clients/add-credential! ds realm app client (str file)))))
                (is (false? (present? file)))
                (is (zero? (stored realm-id)))
                (is (zero? (:count (clients/list-credentials ds realm app client)))
                    "consulta não envia segredo")))))))
    (is (= before (logging/stored)) "os logins voltam ao que tinham")))
