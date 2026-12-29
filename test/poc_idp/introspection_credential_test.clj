(ns poc-idp.introspection-credential-test
  "Credenciais de introspecção de uma API (V023, OAuth-15), pela CLI e pelas funções. Usa o contêiner da integração,
  pelo seletor --oauth-introspection-credential-cli-tests do test_runner, num banco próprio que é criado, conferido e
  removido por poc-idp.introspection-database. Todo segredo é sintético, só existe em diretório temporário e é
  conferido por comparação booleana."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.application-test :as app-test]
            [poc-idp.auth :as auth]
            [poc-idp.client-credential-test :as client-credential-test]
            [poc-idp.client-credential-unit-test :as files :refer [child present?]]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :refer
             [active-total adding backend-pid blocked? catalog-queries column-shape data-queries database
              digest-stored? fixture! function-definition grant-set grants-of membership-of reach-drifts
              reapply-paths resource! retiring role-graph rows runtime-reach secret-unique snapshot sql!
              structure-drifts table total with-assumable-role with-database with-fixture with-operators]]
            [poc-idp.login-logging :as logging]
            [poc-idp.lost-commit-proxy :as proxy]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as policy-test]
            [poc-idp.oauth-refresh-structure-test :as structure-test]
            [poc-idp.protection-test :as protection]
            [poc-idp.realms :as realms])
  (:import [java.nio.file Files OpenOption]
           [java.nio.file.attribute FileAttribute]
           [java.sql SQLException]
           [java.util HexFormat UUID]
           [org.postgresql.util PSQLException]))

;; Segredo, derivado e linha não podem aparecer no relatório de uma falha. check e expect recebem o valor já avaliado;
;; a exceção inesperada sai só com a classe e o SQLSTATE (safely).
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- expect
  "Só para status, código de erro, SQLSTATE, contagem e nomes de catálogo, que podem ser impressos."
  [label expected actual]
  (is (= expected actual) label))

(defn- unexpected! [^Throwable failure]
  (let [sql (first (filter #(instance? SQLException %) (take-while some? (iterate ex-cause failure))))]
    (is false (str "exceção inesperada " (.getSimpleName (class failure))
                   " SQLSTATE " (if sql (.getSQLState ^SQLException sql) "-")))))

(defmacro ^:private safely [& body]
  `(try ~@body
        (catch Exception failure#
          (unexpected! failure#))))

(def ^:private require-database! @#'redemption-test/require-database!)
(def ^:private matrix-sql @#'redemption-test/matrix-sql)
(def ^:private redirect @#'redemption-test/redirect)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private audience @#'redemption-test/audience)
(def ^:private setup! @#'policy-test/setup!)
(def ^:private enable! @#'policy-test/enable!)
(def ^:private code! @#'structure-test/code!)
(def ^:private redeem! @#'structure-test/redeem!)
(def ^:private rotate! @#'structure-test/rotate!)
(def ^:private with-row-trigger @#'client-credential-test/with-row-trigger)
(def ^:private leaks? @#'client-credential-test/leaks?)
(def ^:private exposed? @#'client-credential-test/exposed?)
(def ^:private log-segment @#'protection/log-segment)
(def ^:private logged? @#'protection/logged?)

(use-fixtures :once with-database)

(def ^:private repeated-verifier
  (str "add_oauth_introspection_credential: escrita recusada por " secret-unique))

(def ^:private metadata
  #{"id" "realm_id" "resource_id" "slot" "actor_role" "connection_role" "correlation" "created_at" "retired_at"
    "retired_actor_role" "retired_connection_role" "retire_correlation"})

(def ^:private retirement ["retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"])

;; CLI real, no login do operador.
(defn- cli [& args]
  (apply it/cli-with it/alternative-operator "resource" args))

(defn- add [{:keys [realm resource]} file]
  (cli "add-introspection-credential" realm resource (str file)))

(defn- list-of [{:keys [realm resource]}]
  (cli "list-introspection-credentials" realm resource))

(defn- retire [{:keys [realm resource]} credential]
  (cli "retire-introspection-credential" realm resource (str credential)))

(def ^:private done [0 nil])

(defn- outcome
  "Só o status de saída e o código do erro: a saída não vai para o relatório."
  [result]
  [(:status result) (get-in result [:json "error" "code"])])

(defn- data [result]
  (get-in result [:json "data"]))

(defn- listed [fx]
  (get (data (list-of fx)) "credentials"))

(defn- secret-shaped?
  "Algo com a forma de um segredo ou de um derivado, quando o teste não conhece o que a CLI gerou."
  [result]
  (some? (re-find #"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])|[0-9a-fA-F]{64}"
                  (str (:stdout result) (:stderr result)))))

(defn- new-digest []
  (it/token-hash (client-secret/generate)))

;; As funções, como o operador as alcança sem a CLI.
(defn- add-row
  "Acréscimo na transação corrente de connectable."
  [connectable {:keys [realm resource]} credential ^bytes digest]
  (:status (first (d/query connectable
                           (str "SELECT idp_api.add_oauth_introspection_credential(?::uuid, ?::uuid, ?::uuid, "
                                "?::bytea, ?::uuid) AS status")
                           realm resource credential digest (UUID/randomUUID)))))

(defn- retire-row
  ([connectable fx credential] (retire-row connectable fx credential (UUID/randomUUID)))
  ([connectable {:keys [realm resource]} credential correlation]
   (:status (first (d/query connectable
                            (str "SELECT idp_api.retire_oauth_introspection_credential(?::uuid, ?::uuid, ?::uuid, "
                                 "?::uuid) AS status")
                            realm resource credential correlation)))))

(defn- as-operator [f]
  (with-open [connection (d/connect "OPERATOR")]
    (jdbc/with-transaction [tx connection {:isolation :read-committed}]
      (f tx))))

(defn- add!
  ([fx] (add! fx (UUID/randomUUID)))
  ([fx credential] (add! fx credential (new-digest)))
  ([fx credential digest] (as-operator #(add-row % fx credential digest))))

(defn- retire!
  ([fx credential] (retire! fx credential (UUID/randomUUID)))
  ([fx credential correlation] (as-operator #(retire-row % fx credential correlation))))

(defn- refusal
  "SQLSTATE, mensagem do banco e se veio sem DETAIL. O texto só é comparado, nunca impresso."
  [f]
  (try
    (f)
    {}
    (catch PSQLException exception
      (let [server (.getServerErrorMessage exception)]
        {:sqlstate (.getSQLState exception)
         :message (str (some-> server .getMessage))
         :without-detail? (boolean (and server (nil? (.getDetail server))))}))))

(defn- refused
  "Exige o SQLSTATE, a mensagem exata e nenhum DETAIL."
  [label state reason f]
  (let [seen (refusal f)]
    (expect label state (:sqlstate seen))
    (check (str label ": motivo") (= reason (:message seen)))
    (check (str label ": sem DETAIL") (:without-detail? seen))))

(defn- refused-like
  "Para mensagem composta ou do próprio PostgreSQL: o SQLSTATE, um trecho do motivo e nenhum DETAIL."
  [label state reason f]
  (let [seen (refusal f)]
    (expect label state (:sqlstate seen))
    (check (str label ": motivo") (str/includes? (str (:message seen)) reason))
    (check (str label ": sem DETAIL") (:without-detail? seen))))

(def ^:private userinfo-guard "oauth_introspection_credentials_userinfo_guard")

(defn- without-userinfo-guard
  "Recusa de sql-params com a guarda do UserInfo desligada só nesta transação, sempre desfeita. O operador não
  insere nesta tabela: a escrita sai pela manutenção, como na recusa da guarda."
  [sql-params]
  (with-open [root (d/superuser)]
    (app-test/violation
     #(jdbc/with-transaction [tx root {:rollback-only true}]
        (jdbc/execute! tx [(str "ALTER TABLE " table " DISABLE TRIGGER " userinfo-guard)])
        (jdbc/execute! tx sql-params)))))

(defn- userinfo-guard-state []
  (:state (first (it/independent-query
                  "SELECT tgenabled::text AS state FROM pg_trigger WHERE tgrelid = ?::regclass AND tgname = ?"
                  table userinfo-guard))))

(deftest two-places-with-final-audited-retirement-through-the-cli
  (safely
   (with-fixture "Introspecção giro"
     (fn [_ {:keys [realm resource] :as fx} directory]
       (let [[a b c e] (mapv #(child directory %) ["a" "b" "c" "e"])
             added (add fx a)
             other (add fx b)]
         (expect "duas inclusões" [done done] (mapv outcome [added other]))
         (let [older (data added)
               id (get older "id")
               [first-secret second-secret] (mapv #(Files/readString %) [a b])]
           (check "metadados e arquivo" (= (conj metadata "secret_file") (set (keys older))))
           (check "API, arquivo e ator"
                  (= [realm resource (str a) "idp_cli_operator" "idp_cli_operator" nil]
                     (mapv older ["realm_id" "resource_id" "secret_file" "actor_role" "connection_role" "retired_at"])))
           (check "correlação no envelope" (= (get older "correlation") (get-in added [:json "correlation"])))
           (expect "um em cada lugar" #{1 2} (set (map #(get (data %) "slot") [added other])))
           (check "arquivos 0600" (every? #(= "rw-------" (files/permissions %)) [a b]))
           (check "43 caracteres" (re-matches #"[A-Za-z0-9_-]{43}" first-secret))
           (check "segredos distintos" (not= first-secret second-secret))
           (check "só o derivado no banco"
                  (and (digest-stored? id first-secret) (digest-stored? (get (data other) "id") second-secret)))
           (check "saída sem segredo" (not (or (leaks? added first-secret) (leaks? other second-secret))))
           (testing "a terceira vigente é recusada sem arquivo nem linha"
             (expect "limite" [4 "credential_limit"] (outcome (add fx c)))
             (check "sem arquivo" (not (present? c)))
             (expect "duas linhas" 2 (total fx)))
           (testing "retirada final, auditada e idempotente"
             (let [retired (retire fx id)
                   written (rows fx)
                   repeated (retire fx id)
                   after (data retired)]
               (expect "retirada e repetição" [done done] (mapv outcome [retired repeated]))
               (check "metadados" (= (conj metadata "changed") (set (keys after))))
               (expect "muda só na primeira" [true false] (mapv #(get (data %) "changed") [retired repeated]))
               (check "quem, quando e correlação" (every? #(some? (get after %)) retirement))
               (expect "ator e login" ["idp_cli_operator" "idp_cli_operator"]
                       (mapv after ["retired_actor_role" "retired_connection_role"]))
               (check "correlação da retirada"
                      (= (get after "retire_correlation") (get after "correlation")
                         (get-in retired [:json "correlation"])))
               (check "outra correlação" (not= (get older "correlation") (get after "correlation")))
               (check "criação preservada" (= (get older "created_at") (get after "created_at")))
               (check "a primeira retirada fica" (= (mapv after retirement) (mapv (data repeated) retirement)))
               (check "repetição não reescreve a linha" (= written (rows fx)))
               (expect "uma vigente" 1 (active-total fx))
               (expect "pela função" "unchanged" (retire! fx id))
               (check "saída sem segredo" (not (leaks? retired first-secret)))
               (testing "nem a manutenção desfaz"
                 (refused "definitiva" "55000" "alteração recusada: a retirada da credencial é definitivo"
                          #(it/independent-query
                            (str "UPDATE " table " SET retired_at = NULL, retired_actor_role = NULL, "
                                 "retired_connection_role = NULL, retire_correlation = NULL WHERE id = ?::uuid")
                            id)))))
           (testing "o lugar retirado volta a valer"
             (let [reused (add fx e)]
               (expect "inclusão" done (outcome reused))
               (expect "mesmo lugar" (get older "slot") (get (data reused) "slot"))
               (expect "histórico preservado" [3 2] [(total fx) (active-total fx)])))
           (let [result (list-of fx)
                 items (get (data result) "credentials")]
             (expect "lista" done (outcome result))
             (expect "três" [3 3] [(get (data result) "count") (count items)])
             (check "só metadados" (every? #(= metadata (set (keys %))) items))
             (check "lista sem segredo" (not (leaks? result first-secret))))))))))

(defn- redeem-status
  "Status da troca de um código inexistente pela entrada que autentica o cliente, no login do runtime."
  [runtime-ds {:keys [realm-id client]} secret-text]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (:redemption_status
     (first (d/query tx
                     (str "SELECT redemption_status FROM idp_api.redeem_oauth_code_v4("
                          "?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, ?::text, ?::text, NULL)")
                     realm-id client (it/token-hash secret-text) redirect (new-digest) challenge audience)))))

(defn- client-add!
  "Acréscimo de credencial de cliente (V020) para o identificador dado."
  [realm client]
  (as-operator
   #(:status (first (d/query % (str "SELECT idp_api.add_oauth_client_credential(?::uuid, ?::uuid, ?::uuid, ?::bytea, "
                                    "?::uuid) AS status")
                             realm client (UUID/randomUUID) (new-digest) (UUID/randomUUID))))))

(deftest credentials-are-separated-by-realm-environment-resource-and-client
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)]
     (files/with-private-directory
       (fn [directory]
         (let [base (setup! admin-ds runtime-ds "Introspecção escopo")
               realm (str (:realm-id base))
               prod {:realm realm :resource (str (:api base))}
               staging (assoc prod :resource (resource! admin-ds realm "lena" "staging"))
               sibling (assoc prod :resource (resource! admin-ds realm "tutor" "prod"))
               neighbour (fixture! admin-ds "Introspecção vizinha")
               targets [["prod" prod] ["staging" staging] ["outra API" sibling] ["outro realm" neighbour]]
               credential (UUID/randomUUID)
               introspection (client-secret/generate)]
           (expect "primeira de prod" "ok" (add! prod credential (it/token-hash introspection)))
           (expect "segunda de prod" "ok" (add! prod))
           (doseq [[label fx] (rest targets)]
             (expect (str label ": dois lugares próprios") ["ok" "ok" "limit"] [(add! fx) (add! fx) (add! fx)]))
           (doseq [[label fx] targets]
             (let [result (list-of fx)]
               (expect label done (outcome result))
               (check (str label ": só as dele")
                      (= [(:resource fx) (:resource fx)]
                         (mapv #(get % "resource_id") (get (data result) "credentials"))))))
           (let [before [(rows prod) (rows neighbour)]
                 refused-file (child directory "recusado")]
             (doseq [[label fx] [["realm vizinho com API daqui" (assoc prod :realm (:realm neighbour))]
                                 ["API do realm vizinho" (assoc prod :resource (:resource neighbour))]
                                 ["API ausente" (assoc prod :resource (str (UUID/randomUUID)))]
                                 ["cliente no lugar da API" (assoc prod :resource (str (:client base)))]]]
               (expect label (repeat 3 [4 "not_found"])
                       (mapv outcome [(add fx refused-file) (list-of fx) (retire fx credential)]))
               (expect (str label ": funções") ["not_found" "not_found"] [(add! fx) (retire! fx credential)]))
             (testing "a credencial de uma API não sai por outro ambiente nem por outra API"
               (doseq [[label fx] [["staging" staging] ["outra API" sibling]]]
                 (expect label [4 "not_found"] (outcome (retire fx credential)))
                 (expect (str label ": função") "not_found" (retire! fx credential))))
             (check "sem arquivo" (not (present? refused-file)))
             (check "nada muda" (= before [(rows prod) (rows neighbour)])))
           (testing "cliente e API têm lugares, funções e autenticação separados"
             (expect "API não é cliente" "not_found" (client-add! realm (:resource prod)))
             (expect "o cliente ainda recebe a segunda" "ok" (client-add! realm (:client base)))
             (expect "segredo de introspecção não autentica cliente" "invalid_client"
                     (redeem-status runtime-ds base introspection))
             (expect "controle: o segredo do cliente passa da autenticação" "invalid_grant"
                     (redeem-status runtime-ds base (:secret base))))
           (testing "o banco recusa o vínculo cruzado e o terceiro lugar, também para a manutenção"
             (let [empty-one (assoc prod :resource (resource! admin-ds realm "vazia" "prod"))
                   row (fn [realm resource slot size]
                         [(str "INSERT INTO " table " (id, realm_id, resource_id, slot, secret_hash, actor_role, "
                               "connection_role, correlation, created_at) VALUES (gen_random_uuid(), ?::uuid, "
                               "?::uuid, ?, ?, 'fixture', 'fixture', gen_random_uuid(), clock_timestamp())")
                          realm resource (short slot) (byte-array size)])
                   insert (fn [realm resource slot size]
                            (d/sql-state #(apply it/independent-query (row realm resource slot size))))
                   crossed (row (:realm neighbour) (:resource empty-one) 1 32)]
               (expect "API de outro realm: guarda do UserInfo" ["23503" userinfo-guard]
                       (app-test/violation #(apply it/independent-query crossed)))
               (expect "API de outro realm: sem a guarda, a própria FK"
                       ["23503" "oauth_introspection_credentials_resource_fk"]
                       (without-userinfo-guard crossed))
               (expect "a guarda segue ligada" "O" (userinfo-guard-state))
               (expect "lugar ocupado" "23505" (insert realm (:resource prod) 1 32))
               (expect "terceiro lugar" "23514" (insert realm (:resource empty-one) 3 32))
               (expect "derivado curto" "23514" (insert realm (:resource empty-one) 1 31))))))))))

(deftest an-inactive-realm-refuses-a-new-credential-but-lists-and-retires
  (safely
   (with-fixture "Introspecção inativo"
     (fn [admin-ds {:keys [realm] :as fx} directory]
       (let [[a refused-file again] (mapv #(child directory %) ["a" "recusado" "depois"])
             added (add fx a)
             id (get (data added) "id")]
         (expect "inclusão" done (outcome added))
         (realms/set-active! admin-ds realm false)
         (expect "inclusão negada" [4 "realm_unavailable"] (outcome (add fx refused-file)))
         (check "sem arquivo" (not (present? refused-file)))
         (expect "função" "not_found" (add! fx))
         (expect "uma linha" 1 (total fx))
         (let [result (list-of fx)
               retired (retire fx id)
               repeated (retire fx id)]
           (expect "lista e retiradas" [done done done] (mapv outcome [result retired repeated]))
           (expect "uma" 1 (get (data result) "count"))
           (expect "muda só na primeira" [true false] (mapv #(get (data %) "changed") [retired repeated])))
         (realms/set-active! admin-ds realm true)
         (testing "reativar o realm não reativa a credencial"
           (expect "nenhuma vigente" 0 (active-total fx))
           (expect "nova inclusão" done (outcome (add fx again)))))))))

(defn- operator-properties []
  (into {} (map (fn [k] [k (System/getProperty k)])) (keys it/alternative-operator)))

(defn- with-cli-operator
  "Define o login do operador uma vez para CLIs concorrentes e restaura na saída: it/cli-with trocaria as propriedades
  globais em duas threads, e a restauração de uma alcançaria a outra."
  [run]
  (let [before (operator-properties)]
    (try
      (doseq [[k v] it/alternative-operator] (System/setProperty k v))
      (run)
      (finally
        (doseq [[k v] before]
          (if v (System/setProperty k v) (System/clearProperty k)))))))

(deftest the-command-waits-for-the-commit-that-takes-the-last-place
  (safely
   (with-fixture "Introspecção espera"
     (fn [_ fx directory]
       (let [refused-file (child directory "a")]
         (expect "primeira" "ok" (add! fx))
         (with-open [holder (d/connect "OPERATOR")
                     observer (d/superuser)]
           (.setAutoCommit holder false)
           (expect "segunda, ainda aberta" "ok" (add-row holder fx (UUID/randomUUID) (new-digest)))
           (let [pid (backend-pid holder)
                 attempt (future (add fx refused-file))]
             (try
               (check "CLI bloqueada pela trava do realm" (blocked? observer pid [attempt]))
               (.commit holder)
               (finally (.rollback holder)))
             (expect "a que esperou vê o limite" [4 "credential_limit"]
                     (outcome (deref attempt 60000 {:status ::timeout})))))
         (check "sem arquivo" (not (present? refused-file)))
         (expect "duas vigentes" [2 2] [(total fx) (active-total fx)]))))))

(deftest two-commands-dispute-the-last-place
  (safely
   (with-fixture "Introspecção disputa"
     (fn [_ {:keys [realm-id realm resource] :as fx} directory]
       (let [targets (mapv #(child directory %) ["a" "b"])
             original (operator-properties)
             _ (expect "primeira" "ok" (add! fx))
             results
             (with-cli-operator
               (fn []
                 (with-open [holder (d/superuser)
                             observer (d/superuser)]
                   (.setAutoCommit holder false)
                   (auth/lock-realm! holder realm-id)
                   (let [pid (backend-pid holder)
                         attempts (mapv (fn [file]
                                          (future (it/cli "resource" "add-introspection-credential" realm resource
                                                          (str file))))
                                        targets)]
                     (try
                       (check "as duas bloqueadas pela trava do realm" (blocked? observer pid attempts))
                       (finally
                         (.rollback holder)
                         (run! #(deref % 60000 nil) attempts)))
                     (mapv #(deref % 0 {:status ::timeout}) attempts)))))
             outcomes (mapv outcome results)
             winners (filter (fn [[result _]] (= done (outcome result))) (map vector results targets))]
         (check "propriedades originais na saída" (= original (operator-properties)))
         (expect "um sucesso e um limite" {done 1 [4 "credential_limit"] 1} (frequencies outcomes))
         (check "arquivo só de quem venceu" (= (mapv #(= done %) outcomes) (mapv present? targets)))
         (doseq [[result file] winners]
           (check "0600" (= "rw-------" (files/permissions file)))
           (check "a entrega vale" (digest-stored? (get (data result) "id") (Files/readString file))))
         (expect "duas vigentes" [2 2] [(total fx) (active-total fx)]))))))

(deftest refused-destination-and-failed-delivery-leave-no-credential
  (safely
   (with-fixture "Introspecção entrega"
     (fn [_ fx directory]
       (let [existing (child directory "existente")
             link (child directory "atalho")
             shared (child directory "grupo")
             inserted? #(:is_called (first (it/independent-query "SELECT is_called FROM public.fixture_inserts")))]
         (Files/writeString existing "conteúdo de terceiro" (make-array OpenOption 0))
         (Files/createSymbolicLink link existing (make-array FileAttribute 0))
         (Files/createDirectory shared (make-array FileAttribute 0))
         (files/permissions! shared "rwxr-x---")
         ;; A sequência não volta no rollback: mostra se o INSERT aconteceu.
         (try
           (sql! "CREATE SEQUENCE public.fixture_inserts"
                 "GRANT USAGE ON SEQUENCE public.fixture_inserts TO idp_api_owner")
           (with-row-trigger table "INSERT" "PERFORM nextval('public.fixture_inserts'); RETURN NEW;"
             (fn []
               (doseq [[label file expected]
                       [["arquivo existente" existing [4 "secret_file_exists"]]
                        ["link" link [4 "secret_file_exists"]]
                        ["diretório do grupo" (child shared "segredo") [3 "secret_destination_error"]]]]
                 (expect label expected (outcome (add fx file))))
               (check "destino recusado antes do INSERT" (false? (inserted?)))
               ;; O nome longo passa pela conferência do destino e falha só na criação, já na entrega.
               (let [result (add fx (child directory (str/join (repeat 300 "x"))))]
                 (expect "falha na entrega" [5 "secret_delivery_error"] (outcome result))
                 (check "o INSERT aconteceu" (true? (inserted?)))
                 (check "saída sem material" (not (secret-shaped? result)))
                 (expect "rollback" 0 (total fx)))))
           (finally (sql! "DROP SEQUENCE IF EXISTS public.fixture_inserts")))
         (check "arquivo de terceiro intacto" (= "conteúdo de terceiro" (Files/readString existing)))
         (let [added (add fx (child directory "depois"))]
           (expect "nada ficou reservado" done (outcome added))
           (expect "primeiro lugar" 1 (get (data added) "slot"))))))))

(deftest a-write-without-effect-is-refused-by-both-functions-and-by-the-cli
  (safely
   (with-fixture "Introspecção sem efeito"
     (fn [_ fx directory]
       (let [credential (UUID/randomUUID)
             file (child directory "a")]
         (with-row-trigger table "INSERT" "RETURN NULL;"
           (fn []
             (refused "acréscimo" "55000"
                      "add_oauth_introspection_credential: escrita obrigatória sem efeito: credencial"
                      #(add! fx))
             (let [result (add fx file)]
               (expect "CLI no acréscimo" [5 "database_error"] (outcome result))
               (check "sem dados" (nil? (data result)))
               (check "sem arquivo" (not (present? file)))
               (check "saída sem material" (not (secret-shaped? result))))))
         (expect "nada gravado" 0 (total fx))
         (expect "preparo" "ok" (add! fx credential))
         (let [written (rows fx)]
           (with-row-trigger table "UPDATE" "RETURN NULL;"
             (fn []
               (refused "retirada" "55000"
                        "retire_oauth_introspection_credential: escrita obrigatória sem efeito: retirada"
                        #(retire! fx credential))
               (let [result (retire fx credential)]
                 (expect "CLI na retirada" [5 "database_error"] (outcome result))
                 (check "sem dados na retirada" (nil? (data result))))))
           (check "a credencial continua vigente e intacta" (= written (rows fx))))
         (expect "sem o gatilho a retirada vale" done (outcome (retire fx credential)))
         (expect "nenhuma vigente" 0 (active-total fx)))))))

(deftest a-lost-confirmation-is-reconciled-by-the-id
  (safely
   (with-fixture "Introspecção resposta"
     (fn [_ {:keys [realm resource] :as fx} directory]
       (proxy/with-lost-commits
         (System/getProperty "IDP_ADMIN_DATABASE_URL")
         (fn [url dropped]
           (let [lossy (fn [& args]
                         (apply it/cli-with (assoc it/alternative-operator "IDP_ADMIN_DATABASE_URL" url)
                                "resource" args))
                 named (fn [result]
                         (check "commit_unknown sem saída"
                                (= [5 "" "commit_unknown"]
                                   [(:status result) (:stdout result) (get-in result [:json "error" "code"])]))
                         (re-find #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                                  (str (get-in result [:json "error" "message"]))))
                 file (child directory "a")
                 result (lossy "add-introspection-credential" realm resource (str file))
                 id (named result)
                 secret (Files/readString file)]
             (check "uma credencial vigente, a do ID informado"
                    (= [[id nil]] (mapv (juxt #(get % "id") #(get % "retired_at")) (listed fx))))
             (check "o arquivo tem o segredo dela" (digest-stored? id secret))
             (check "arquivo 0600" (= "rw-------" (files/permissions file)))
             (check "saída sem segredo" (not (leaks? result secret)))
             (check "a retirada informa o mesmo ID"
                    (= id (named (lossy "retire-introspection-credential" realm resource (str id)))))
             (check "a retirada valeu" (= [true] (mapv #(some? (get % "retired_at")) (listed fx))))
             (expect "duas confirmações descartadas" 2 @dropped)
             (expect "sem segunda linha" 1 (total fx)))))))))

(deftest the-exposure-guard-refuses-only-a-new-credential-and-keeps-the-check-order
  (safely
   (with-fixture "Introspecção log inseguro"
     (fn [admin-ds {:keys [realm] :as fx} directory]
       (let [existing (child directory "existente")
             refused-file (child directory "recusado")
             full (assoc fx :resource (resource! admin-ds realm "tutor" "prod"))
             unknown (assoc fx :resource (str (UUID/randomUUID)))
             inactive (fixture! admin-ds "Introspecção desativada")
             credential (UUID/randomUUID)]
         (Files/writeString existing "conteúdo de terceiro" (make-array OpenOption 0))
         (realms/set-active! admin-ds (:realm inactive) false)
         (expect "preparo" ["ok" "ok" "ok"] [(add! fx credential) (add! full) (add! full)])
         (doseq [parameter ["log_parameter_max_length" "log_parameter_max_length_on_error"]]
           (with-operators (str "SET " parameter " = -1") (str "SET " parameter " = 0")
             (fn []
               (doseq [[label target file expected]
                       [["destino ocupado" fx existing [4 "secret_file_exists"]]
                        ["realm inativo" inactive refused-file [4 "realm_unavailable"]]
                        ["API ausente" unknown refused-file [4 "not_found"]]
                        ["com vaga" fx refused-file [5 "unsafe_database_logging"]]
                        ["sem vaga" full refused-file [5 "unsafe_database_logging"]]]]
                 (expect (str parameter ": " label) expected (outcome (add target file))))
               (expect (str parameter ": a lista segue") done (outcome (list-of fx))))))
         (check "sem arquivo" (not (present? refused-file)))
         (expect "nada novo" 3 (total fx))
         (testing "a retirada vale mesmo com o log inseguro"
           (with-operators "SET log_parameter_max_length = -1" "SET log_parameter_max_length = 0"
             #(expect "retirada" done (outcome (retire fx credential))))
           (expect "só as duas da outra API" 2 (active-total fx))))))))

(deftest the-verifier-is-never-accepted-twice
  (safely
   (with-operators "SET log_statement = 'all'" "RESET log_statement"
     (fn []
       (with-fixture "Introspecção unicidade"
         (fn [admin-ds {:keys [realm] :as fx} _]
           (with-open [root (d/superuser)]
             (let [digest (new-digest)
                   credential (UUID/randomUUID)
                   targets [["mesma API" fx]
                            ["outro ambiente" (assoc fx :resource (resource! admin-ds realm "lena" "staging"))]
                            ["outro realm" (fixture! admin-ds "Introspecção unicidade vizinha")]]
                   repeat! (fn [phase]
                             (doseq [[label target] targets]
                               (refused (str phase ", " label) "23505" repeated-verifier
                                        #(add! target (UUID/randomUUID) digest))))
                   segment (log-segment
                            root
                            (fn []
                              (expect "primeira" "ok" (add! fx credential digest))
                              (repeat! "vigente")
                              (expect "segunda" "ok" (add! fx))
                              (expect "sem vaga continua o limite" "limit" (add! fx (UUID/randomUUID) digest))
                              (expect "retirada" "ok" (retire! fx credential))
                              (repeat! "retirada")))]
               (check "a recusa está no log" (str/includes? segment secret-unique))
               (check "o log não tem o derivado"
                      (not (logged? segment (.formatHex (HexFormat/of) ^bytes digest))))
               (expect "só as duas linhas legítimas" [2 0]
                       [(total fx) (total (second (last targets)))])))))))))

(deftest concurrent-realms-cannot-both-register-the-same-verifier
  (safely
   (with-fixture "Introspecção concorrente"
     (fn [admin-ds fx _]
       (let [neighbour (fixture! admin-ds "Introspecção concorrente vizinha")
             digest (new-digest)]
         ;; Cada realm tem a sua trava: a segunda escrita só espera na unicidade, pela transação da primeira.
         (with-open [holder (d/connect "OPERATOR")
                     observer (d/superuser)]
           (.setAutoCommit holder false)
           (expect "primeira, ainda aberta" "ok" (add-row holder fx (UUID/randomUUID) digest))
           (let [pid (backend-pid holder)
                 attempt (future (refusal #(add! neighbour (UUID/randomUUID) digest)))]
             (try
               (check "a segunda espera a primeira" (blocked? observer pid [attempt]))
               (.commit holder)
               (finally (.rollback holder)))
             (let [seen (deref attempt 60000 {:sqlstate ::timeout})]
               (expect "uma só recusa" "23505" (:sqlstate seen))
               (check "motivo" (= repeated-verifier (:message seen)))
               (check "sem DETAIL" (:without-detail? seen)))))
         (expect "uma gravação confirmada" [1 0] [(total fx) (total neighbour)])
         (check "e é a do verificador"
                (= 1 (count (it/independent-query (str "SELECT id FROM " table " WHERE secret_hash = ?")
                                                  digest)))))))))

(deftest the-server-log-holds-neither-the-secret-nor-its-digest
  (safely
   (with-operators "SET log_statement = 'all'" "RESET log_statement"
     (fn []
       (with-fixture "Introspecção log real"
         (fn [_ fx directory]
           (with-open [root (d/superuser)]
             (let [[a b] (mapv #(child directory %) ["a" "b"])
                   segment (log-segment
                            root
                            (fn []
                              (let [added (add fx a)]
                                (expect "inclusões" [done done] (mapv outcome [added (add fx b)]))
                                (expect "limite" [4 "credential_limit"] (outcome (add fx (child directory "c"))))
                                (expect "retirada" done (outcome (retire fx (get (data added) "id")))))
                              (with-row-trigger table "INSERT" "RAISE EXCEPTION 'fixture: gravação recusada';"
                                #(expect "gravação recusada" [5 "database_error"]
                                         (outcome (add fx (child directory "d")))))))
                   secrets (mapv #(Files/readString %) [a b])]
               (check "os comandos estão no log"
                      (str/includes? segment "idp_api.add_oauth_introspection_credential($"))
               (check "o erro está no log" (str/includes? segment "fixture: gravação recusada"))
               (check "sem arquivo da recusada" (not (present? (child directory "d"))))
               (check "nem segredo nem derivado" (not-any? #(exposed? segment %) secrets))
               (testing "violação na gravação não leva o derivado em DETAIL nem ao log"
                 (with-row-trigger table "INSERT" "NEW.slot := 3; RETURN NEW;"
                   #(let [sentinel (client-secret/generate)
                          control (log-segment
                                   root
                                   (fn []
                                     (refused "violação" "23514"
                                              (str "add_oauth_introspection_credential: escrita recusada por "
                                                   "oauth_introspection_credentials_slot_check")
                                              (fn [] (add! fx (UUID/randomUUID) (it/token-hash sentinel))))))]
                      (check "log sem derivado" (not (exposed? control sentinel))))))
               (testing "controle positivo: sem o limite, o mesmo comando deixa o derivado no log"
                 (let [sentinel (client-secret/generate)
                       control (with-operators "SET log_parameter_max_length = -1" "SET log_parameter_max_length = 0"
                                 (fn []
                                   (log-segment
                                    root
                                    #(add! (assoc fx :resource (str (UUID/randomUUID))) (UUID/randomUUID)
                                           (it/token-hash sentinel)))))]
                   (check "derivado no log"
                          (logged? control (.formatHex (HexFormat/of) (client-secret/digest sentinel))))))))))))))

(deftest the-functions-keep-the-v020-states-and-the-check-order
  (safely
   (with-fixture "Introspecção funções"
     (fn [admin-ds {:keys [realm] :as fx} _]
       (let [credential (UUID/randomUUID)
             spare (assoc fx :resource (resource! admin-ds realm "tutor" "prod"))
             unknown (assoc fx :realm (str (UUID/randomUUID)))
             digest (new-digest)
             add-name "add_oauth_introspection_credential"
             retire-name "retire_oauth_introspection_credential"
             repeatable (fn [role call]
                          #(with-open [connection (d/connect role)]
                             (jdbc/with-transaction [tx connection {:isolation :repeatable-read}]
                               (call tx))))]
         (expect "acréscimos" ["ok" "ok" "limit"] [(add! fx credential) (add! fx) (add! fx)])
         (expect "o limite vem antes do ID repetido" "limit" (add! fx credential))
         (refused "ID repetido com vaga" "23505"
                  (str add-name ": escrita recusada por oauth_introspection_credentials_pkey")
                  #(add! spare credential))
         (expect "retiradas" ["ok" "unchanged" "not_found"]
                 [(retire! fx credential) (retire! fx credential) (retire! fx (UUID/randomUUID))])
         (testing "sem EXECUTE vem antes do isolamento"
           (refused-like "runtime" "42501" add-name
                         (repeatable "RUNTIME" #(add-row % fx (UUID/randomUUID) digest))))
         (testing "isolamento vem antes dos argumentos"
           (refused "acréscimo" "25000" (str add-name " exige READ COMMITTED")
                    (repeatable "OPERATOR" #(add-row % fx nil digest)))
           (refused "retirada" "25000" (str retire-name " exige READ COMMITTED")
                    (repeatable "OPERATOR" #(retire-row % fx nil))))
         (testing "argumentos vêm antes da consulta"
           (doseq [[label target id value] [["realm nulo" (assoc fx :realm nil) (UUID/randomUUID) digest]
                                            ["API nula" (assoc unknown :resource nil) (UUID/randomUUID) digest]
                                            ["credencial nula" unknown nil digest]
                                            ["derivado nulo" unknown (UUID/randomUUID) nil]
                                            ["derivado curto" unknown (UUID/randomUUID) (byte-array 31)]]]
             (refused label "22023" (str "argumento invalido em " add-name)
                      #(as-operator (fn [tx] (add-row tx target id value)))))
           (doseq [[label target id] [["realm nulo" (assoc fx :realm nil) credential]
                                      ["API nula" (assoc unknown :resource nil) credential]
                                      ["credencial nula" unknown nil]]]
             (refused (str "retirada, " label) "22023" (str "argumento invalido em " retire-name)
                      #(as-operator (fn [tx] (retire-row tx target id))))))
         (expect "recusas não gravam" 2 (total fx))
         (testing "o ator é o papel assumido e o login é o da conexão"
           (let [assumed (UUID/randomUUID)]
             (with-open [connection (d/connect "OPERATOR")]
               (jdbc/execute! connection ["SET ROLE idp_operator"])
               (jdbc/with-transaction [tx connection {:isolation :read-committed}]
                 (expect "acréscimo" "ok" (add-row tx spare assumed (new-digest))))
               (jdbc/with-transaction [tx connection {:isolation :read-committed}]
                 (expect "retirada" "ok" (retire-row tx spare assumed))))
             (expect "auditoria"
                     [{:actor_role "idp_operator" :connection_role "idp_cli_operator"
                       :retired_actor_role "idp_operator" :retired_connection_role "idp_cli_operator"}]
                     (it/independent-query
                      (str "SELECT actor_role, connection_role, retired_actor_role, retired_connection_role FROM "
                           table " WHERE id = ?")
                      assumed)))))))))

(deftest only-the-operator-reaches-the-metadata-and-the-management-functions
  (safely
   (with-open [root (d/superuser)
               runtime (d/connect "RUNTIME")
               operator (d/connect "OPERATOR")]
     (testing "colunas da credencial de cliente, com resource_id no lugar de application_id e client_id"
       (let [shape (fn [relation]
                     (set (map (juxt :name :type :required) (d/query root column-shape relation))))]
         (expect "colunas"
                 (-> (shape "public.oauth_client_credentials")
                     (disj ["application_id" "uuid" true] ["client_id" "uuid" true])
                     (conj ["resource_id" "uuid" true]))
                 (shape (str "public." table)))))
     (testing "funções do dono da API, com search_path fixo, e EXECUTE só do operador"
       (doseq [signature [adding retiring]]
         (expect signature [{:owner "idp_api_owner" :definer true :config "search_path=pg_catalog, pg_temp"
                             :grantees "{idp_api_owner,idp_operator}"}]
                 (d/query root function-definition signature))))
     (testing "o dono das funções lê o verificador para a introspecção e nada além do listado"
       (expect "concessões ao dono"
               (into (grant-set "SELECT" ["id" "realm_id" "resource_id" "slot" "retired_at" "secret_hash"])
                     (concat (grant-set "INSERT" ["id" "realm_id" "resource_id" "slot" "secret_hash" "actor_role"
                                                  "connection_role" "correlation" "created_at"])
                             (grant-set "UPDATE" retirement)))
               (grants-of root "idp_api_owner")))
     (testing "o operador só lê metadados"
       (expect "concessões ao operador" (grant-set "SELECT" metadata) (grants-of root "idp_operator"))
       (expect "metadados" nil
               (d/sql-state #(d/query operator (str "SELECT " (str/join ", " (sort metadata)) " FROM " table))))
       (doseq [statement [(str "SELECT secret_hash FROM " table)
                          (str "SELECT * FROM " table)
                          (str "INSERT INTO " table " (id) VALUES (gen_random_uuid())")
                          (str "UPDATE " table " SET retired_at = clock_timestamp()")
                          (str "DELETE FROM " table)]]
         (expect statement "42501" (d/sql-state #(d/query operator statement)))))
     (testing "PUBLIC não aparece em tabela, coluna nem função"
       (expect "concessões a PUBLIC" 0
               (:total (first (d/query root
                                       (str "SELECT count(*) AS total FROM ("
                                            "SELECT a.grantee FROM pg_class c "
                                            "CROSS JOIN LATERAL aclexplode(c.relacl) a "
                                            "WHERE c.oid = ?::text::regclass UNION ALL "
                                            "SELECT a.grantee FROM pg_attribute t CROSS JOIN LATERAL "
                                            "aclexplode(t.attacl) a WHERE t.attrelid = ?::text::regclass UNION ALL "
                                            "SELECT a.grantee FROM pg_proc p CROSS JOIN LATERAL "
                                            "aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a "
                                            "WHERE p.oid IN (to_regprocedure(?), to_regprocedure(?))) g "
                                            "WHERE g.grantee = 0")
                                       table table adding retiring)))))
     (testing "papéis sem a gestão não têm privilégio algum"
       (doseq [role ["idp_runtime" "idp_mailer_login" "idp_recovery_login" "idp_admin_like"]]
         (expect role [{:relation false :management false}]
                 (d/query root
                          (str "SELECT has_table_privilege(?::text, ?::text, "
                               "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN') "
                               "OR has_any_column_privilege(?::text, ?::text, 'SELECT, INSERT, UPDATE, REFERENCES') "
                               "AS relation, has_function_privilege(?::text, ?::text, 'EXECUTE') "
                               "OR has_function_privilege(?::text, ?::text, 'EXECUTE') AS management")
                          role table role table role adding role retiring))))
     (testing "o runtime não lê nem chama a gestão"
       (let [fx {:realm (str (UUID/randomUUID)) :resource (str (UUID/randomUUID))}]
         (expect "tabela" "42501" (d/sql-state #(d/query runtime (str "SELECT id FROM " table))))
         (expect "acréscimo" "42501" (d/sql-state #(add-row runtime fx (UUID/randomUUID) (new-digest))))
         (expect "retirada" "42501" (d/sql-state #(retire-row runtime fx (UUID/randomUUID)))))))))

(deftest a-login-without-the-operator-role-is-refused-by-the-cli
  (safely
   (with-fixture "Introspecção sem gestão"
     (fn [_ {:keys [realm resource] :as fx} directory]
       (let [credential (UUID/randomUUID)
             existing (child directory "existente")
             refused-file (child directory "recusado")]
         (Files/writeString existing "conteúdo de terceiro" (make-array OpenOption 0))
         (expect "preparo" "ok" (add! fx credential))
         (doseq [args [["add-introspection-credential" realm resource (str refused-file)]
                       ["add-introspection-credential" realm resource (str existing)]
                       ["list-introspection-credentials" realm resource]
                       ["retire-introspection-credential" realm resource (str credential)]]]
           (expect (first args) [4 "operator_required"]
                   (outcome (apply it/cli-with it/grants-without-membership "resource" args))))
         (check "sem arquivo" (not (present? refused-file)))
         (expect "nada muda" [true] (mapv :active (rows fx))))))))

(deftest reapplies-populated-and-refuses-drift-and-undue-reach
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               operator (d/connect "OPERATOR")
               migrator (d/connect "MIGRATION")
               root (d/superuser)]
     (check "V023 na lista de migrações" (some #(str/includes? % "V023__") migrations/migrations))
     (let [base (setup! admin-ds runtime-ds "Introspecção reaplicação")
           fx {:realm (str (:realm-id base)) :resource (str (:api base))}
           _ (enable! operator base)
           token (client-secret/generate)
           _ (expect "resgate com refresh" ["ok" true] (redeem! runtime-ds base (code! runtime-ds base) token))
           _ (expect "rotação" "ok" (rotate! runtime-ds base token (client-secret/generate)))
           [retired kept newer] (repeatedly 3 #(UUID/randomUUID))
           correlation (UUID/randomUUID)
           _ (expect "duas vigentes e uma retirada" ["ok" "ok" "ok" "ok"]
                     [(add! fx retired) (add! fx kept) (retire! fx retired correlation) (add! fx newer)])
           migrate #(migrations/migrate! migrator)
           matrix #(with-open [connection (d/superuser)]
                     (jdbc/execute! connection [(matrix-sql database)]))
           installed (snapshot root catalog-queries)
           populated (snapshot root data-queries)
           intact (fn [label]
                    (check (str label ": catálogo") (= installed (snapshot root catalog-queries)))
                    (check (str label ": dados") (= populated (snapshot root data-queries))))]
       (check "estado exato"
              (= [[retired false] [kept true] [newer true]] (mapv (juxt :id :active) (rows fx))))
       (check "auditoria exata"
              (= [{:retired_actor_role "idp_cli_operator" :retired_connection_role "idp_cli_operator"
                   :retire_correlation correlation}]
                 (it/independent-query
                  (str "SELECT retired_actor_role, retired_connection_role, retire_correlation FROM " table
                       " WHERE id = ?")
                  retired)))
       (expect "duas gerações" 2
               (:total (first (d/query root
                                       (str "SELECT count(*) AS total FROM oauth_refresh_generations g "
                                            "JOIN oauth_redemptions r ON r.intent_id = g.intent_id "
                                            "WHERE r.realm_id = ?")
                                       (:realm-id base)))))
       (testing "migrate e matriz, duas vezes, não mudam catálogo nem dados"
         (dotimes [_ 2]
           (check "migrate" (:applied (migrate)))
           (matrix))
         (intact "reaplicação"))
       (testing "a V023 recusa reaplicar fora de READ COMMITTED"
         ;; Pelo script dela: no migrate! a V022 recusa antes, com a própria mensagem.
         (let [script (slurp (io/resource (first (filter #(str/includes? % "V023__") migrations/migrations))))]
           (with-open [connection (d/connect "MIGRATION")]
             (refused "isolamento" "25000" "V023: a instalação e a reaplicação exigem READ COMMITTED"
                      #(jdbc/with-transaction [tx connection {:isolation :repeatable-read}]
                         (jdbc/execute! tx [script])))))
         (intact "isolamento"))
       (testing "estrutura divergente é recusada sem tocar em nada"
         (doseq [{:keys [label reason definition] :as drift} (structure-drifts root)]
           (check (str label ": objeto instalado") definition)
           (when definition
             (apply sql! (:apply drift))
             (try
               (let [drifted (snapshot root catalog-queries)
                     seen (refusal migrate)]
                 (expect label "55000" (:sqlstate seen))
                 (check (str label ": motivo")
                        (= (str "V023: estrutura divergente: " reason) (:message seen)))
                 (check (str label ": sem DETAIL") (:without-detail? seen))
                 (check (str label ": catálogo como estava") (= drifted (snapshot root catalog-queries)))
                 (check (str label ": dados") (= populated (snapshot root data-queries))))
               (finally (apply sql! (:restore drift))))
             (check (str label ": volta a aplicar") (:applied (migrate)))
             (intact label))))
       (testing "alcance indevido é recusado"
         (let [column (fn [role & [attribute]]
                        (let [target (str "SELECT (" (or attribute "secret_hash") ") ON " table)]
                          [(str "GRANT " target " TO " role) (str "REVOKE " target " FROM " role)]))]
           (doseq [[label [grant revoke] reason paths]
                   [["runtime" (column "idp_runtime")
                     "credencial de introspecção: acesso direto de idp_runtime" [migrate matrix]]
                    ["operador" (column "idp_operator")
                     "credencial de introspecção: acesso direto de" [migrate matrix]]
                    ["dono da API" (column "idp_api_owner" "actor_role")
                     "privilégio excessivo: oauth_introspection_credentials.actor_role:SELECT" [migrate]]
                    ["login alheio" (column "idp_admin_like") "V023: ACL incompatível" [migrate]]
                    ["gestão" [(str "GRANT EXECUTE ON FUNCTION " adding " TO idp_runtime")
                               (str "REVOKE EXECUTE ON FUNCTION " adding " FROM idp_runtime")]
                     "credencial de introspecção: gestão ao alcance de idp_runtime" [migrate matrix]]]]
             (sql! grant)
             (try
               (doseq [path paths]
                 (refused-like label "42501" reason path))
               (finally (sql! revoke)))))
         (check "volta a aplicar" (:applied (migrate)))
         (intact "depois das recusas"))
       (testing "coluna fora da lista do operador é acesso indevido"
         (let [records (rows fx)
               ;; O bootstrap tem transação própria e repete os ajustes de log do runtime só neste banco; os papéis
               ;; do contêiner já existem. Conexão nova a cada vez: a recusa deixa a transação abortada.
               bootstrap #(with-open [connection (d/superuser)]
                            (require-database! "superusuário" connection database)
                            (jdbc/execute! connection [(slurp "test/fixtures/api-bootstrap.sql")])
                            true)
               limits (logging/stored)]
           (try
             (sql! (str "ALTER TABLE " table " ADD COLUMN fixture_extra text"))
             (check "sem a concessão o bootstrap aplica" (bootstrap))
             (sql! (str "GRANT SELECT (fixture_extra) ON " table " TO idp_operator"))
             (doseq [[label path] [["bootstrap" bootstrap] ["migrate" migrate] ["matriz" matrix]]]
               (refused-like label "42501" "credencial de introspecção: acesso direto de" path))
             (check "registros intactos" (= records (rows fx)))
             (sql! (str "REVOKE SELECT (fixture_extra) ON " table " FROM idp_operator"))
             (check "retirada a concessão o bootstrap volta" (bootstrap))
             (finally
               (sql! (str "ALTER TABLE " table " DROP COLUMN IF EXISTS fixture_extra"))))
           (check "volta a aplicar" (:applied (migrate)))
           (matrix)
           (check "limites de log dos operadores" (= limits (logging/stored)))
           (intact "sem a coluna extra")))
       (expect "a retirada continua definitiva" "unchanged" (retire! fx retired))))))

(deftest the-runtime-reach-through-an-assumable-role-is-refused-by-every-path
  (safely
   (with-fixture "Introspecção alcance indireto"
     (fn [_ fx _]
       (expect "preparo" "ok" (add! fx))
       (with-open [root (d/superuser)]
         (let [roles (snapshot root role-graph)
               installed (snapshot root catalog-queries)
               populated (snapshot root data-queries)
               paths (reapply-paths)
               preserved (fn [label catalog]
                           (check (str label ": catálogo") (= catalog (snapshot root catalog-queries)))
                           (check (str label ": dados") (= populated (snapshot root data-queries))))]
           (with-assumable-role
             (fn [role]
               (doseq [{:keys [label grant revoke probe reason]} (reach-drifts role)
                       :let [leave (str "REVOKE " role " FROM idp_runtime")]]
                 (testing label
                   (try
                     (sql! grant (str "GRANT " role " TO idp_runtime WITH INHERIT FALSE, SET TRUE"))
                     (expect (str label ": vínculo mínimo, só do runtime")
                             [{:member "idp_runtime" :rolcanlogin false :inherit_option false :set_option true
                               :admin_option false}]
                             (d/query root membership-of role))
                     (expect (str label ": só assumindo") [false true] (runtime-reach role probe))
                     (let [drifted (snapshot root catalog-queries)]
                       (check (str label ": o desvio está no catálogo") (not= installed drifted))
                       (doseq [[path run] paths]
                         (refused-like (str label ", " path) "42501" reason run)
                         (preserved (str label ", " path) drifted)))
                     (expect (str label ": o desvio continua") [false true] (runtime-reach role probe))
                     (finally (sql! leave revoke)))
                   (with-open [runtime (d/connect "RUNTIME")]
                     (expect (str label ": já não dá para assumir") "42501"
                             (d/sql-state #(jdbc/execute! runtime [(str "SET ROLE " role)]))))
                   (doseq [[path run] paths]
                     (expect (str label ", sem o desvio: " path) nil (:sqlstate (refusal run))))
                   (preserved (str label ", sem o desvio") installed)))))
           (check "papéis e vínculos como antes" (= roles (snapshot root role-graph)))))))))
