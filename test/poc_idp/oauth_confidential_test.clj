(ns poc-idp.oauth-confidential-test
  "Cliente confidencial e credenciais pelas funções da V020, sem refresh, introspecção ou M2M. Usa o mesmo contêiner da
  integração, pelo seletor --oauth-confidential-tests do test_runner, e só dados sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth.intent :as intent])
  (:import [java.sql Connection SQLException]
           [java.util UUID]))

;; Segredo, verificador, código, sessão e linha não podem aparecer no relatório de uma falha. check e expect recebem o
;; valor já avaliado; a exceção inesperada sai só com a classe e o SQLSTATE (safely).
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- expect
  "Só para status, SQLSTATE e contagem, que podem ser impressos."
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

;; Preparo comum com o teste do resgate: realm, cliente público, API e consentimento.
(def ^:private redirect @#'redemption-test/redirect)
(def ^:private audience @#'redemption-test/audience)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private permit! @#'redemption-test/permit!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private backend-pid @#'redemption-test/backend-pid)
(def ^:private holding @#'redemption-test/holding)
(def ^:private commit! @#'redemption-test/commit!)
(def ^:private catalog-queries @#'redemption-test/catalog-queries)
(def ^:private sql-failure @#'redemption-test/sql-failure)

(defn- register-rows!
  "As duas linhas do cadastro, na transação do chamador. Sem client-type, a coluna é omitida, como no cadastro atual."
  [tx {:keys [realm-id app]} client client-type]
  (jdbc/execute-one!
   tx
   (if client-type
     [(str "INSERT INTO application_clients (id, realm_id, application_id, redirect_uri, client_type) "
           "VALUES (?, ?, ?, ?, ?)")
      client realm-id app redirect client-type]
     ["INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
      client realm-id app redirect]))
  (jdbc/execute-one!
   tx
   [(str "INSERT INTO application_client_registrations (realm_id, application_id, client_id, correlation) "
         "VALUES (?, ?, ?, ?)")
    realm-id app client (UUID/randomUUID)]))

(defn- register!
  "Cliente novo da aplicação de fx, pelo operador, sob a trava do realm."
  [admin-ds {:keys [realm-id] :as fx} client-type]
  (let [client (UUID/randomUUID)]
    (jdbc/with-transaction [tx admin-ds {:isolation :read-committed}]
      (auth/lock-realm! tx realm-id)
      (register-rows! tx fx client client-type))
    client))

(defn- add-row
  "A função de acréscimo na transação corrente de connectable. secret-text vira o verificador."
  [connectable {:keys [realm-id client]} credential secret-text]
  (:status (first (d/query connectable
                           (str "SELECT idp_api.add_oauth_client_credential(?::uuid, ?::uuid, ?::uuid, ?::bytea, "
                                "?::uuid) AS status")
                           realm-id client credential (some-> secret-text it/token-hash) (UUID/randomUUID)))))

(defn- retire-row
  [connectable {:keys [realm-id client]} credential correlation]
  (:status (first (d/query connectable
                           (str "SELECT idp_api.retire_oauth_client_credential(?::uuid, ?::uuid, ?::uuid, ?::uuid) "
                                "AS status")
                           realm-id client credential correlation))))

(defn- add! [connectable fx credential secret-text]
  (jdbc/with-transaction [tx connectable {:isolation :read-committed}]
    (add-row tx fx credential secret-text)))

(defn- retire!
  ([connectable fx credential] (retire! connectable fx credential (UUID/randomUUID)))
  ([connectable fx credential correlation]
   (jdbc/with-transaction [tx connectable {:isolation :read-committed}]
     (retire-row tx fx credential correlation))))

(defn- confidential!
  "fx com um cliente confidencial novo da mesma aplicação, os escopos de fx e uma credencial vigente."
  [admin-ds fx]
  (let [client (register! admin-ds fx "confidential")
        fx (assoc fx :client client :credential (UUID/randomUUID) :secret (secret))]
    (permit! admin-ds fx client "cursos:ler" "cursos:escrever")
    (expect "credencial criada" "ok" (add! admin-ds fx (:credential fx) (:secret fx)))
    fx))

(defn- redeem-v2
  "Troca pela entrada do runtime, a V4 sem digest de refresh, que aplica a V2, numa transação confirmada. secret-text
  nil é pedido sem autenticação."
  [connectable {:keys [realm-id]} {:keys [client-id redirect-uri code resource]} secret-text]
  (jdbc/with-transaction [tx connectable {:isolation :read-committed}]
    (first (d/query tx
                    (str "SELECT * FROM idp_api.redeem_oauth_code_v4(?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, "
                         "?::text, ?::text, NULL)")
                    realm-id client-id (some-> secret-text it/token-hash) redirect-uri (it/token-hash code) challenge
                    resource))))

(defn- v2 [connectable fx grant secret-text]
  (:redemption_status (redeem-v2 connectable fx grant secret-text)))

(defn- old-state
  "SQLSTATE da assinatura antiga, a do servidor anterior, chamada pelo runtime direto no banco."
  [runtime-ds {:keys [realm-id]} {:keys [client-id redirect-uri code resource]}]
  (d/sql-state
   #(jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
      (d/query tx
               (str "SELECT redemption_status FROM idp_api.redeem_oauth_code("
                    "?::uuid, ?::uuid, ?::text, ?::bytea, ?::text, ?::text)")
               realm-id client-id redirect-uri (it/token-hash code) challenge resource))))

(defn- effects
  "O que uma recusa não pode tocar: resgates com revoked_at e versão da linha, auditoria e credenciais do realm."
  [{:keys [realm-id]}]
  (mapv #(it/independent-query % realm-id)
        [(str "SELECT intent_id, issuance_id, redeemed_at, revoked_at, xmin::text AS version FROM oauth_redemptions "
              "WHERE realm_id = ? ORDER BY intent_id")
         "SELECT count(*) AS audits FROM oauth_grant_revocations WHERE realm_id = ?"
         (str "SELECT id, slot, retired_at, xmin::text AS version FROM oauth_client_credentials WHERE realm_id = ? "
              "ORDER BY id")]))

(defn- revoked? [intent-id]
  (some? (:revoked_at (first (it/independent-query "SELECT revoked_at FROM oauth_redemptions WHERE intent_id = ?"
                                                   intent-id)))))

(defn- redemption-count [{:keys [realm-id]}]
  (:redemptions (first (it/independent-query "SELECT count(*) AS redemptions FROM oauth_redemptions WHERE realm_id = ?"
                                             realm-id))))

(defn- refused-without-effect
  "Cada tentativa [rótulo fx mudanças segredo] responde invalid_client, com código certo ou errado e qualquer resource,
  e nada muda."
  [runtime-ds fx grant attempts]
  (let [before (effects fx)]
    (doseq [[label realm changes secret-text] attempts
            resource [nil "https://api.example.test/outra"]
            code [(:code grant) (secret)]]
      (expect label "invalid_client"
              (v2 runtime-ds realm (merge grant changes {:resource resource :code code}) secret-text)))
    (check "recusas sem efeito" (= before (effects fx)))))

(defn- old-refused-without-effect
  "A assinatura antiga é negada ao runtime desde o corte, e nada muda."
  [runtime-ds fx grant]
  (let [before (effects fx)]
    (expect "assinatura antiga" "42501" (old-state runtime-ds fx grant))
    (check "assinatura antiga sem efeito" (= before (effects fx)))))

;; O operador envia o verificador como parâmetro. O runtime já vem protegido pelo bootstrap.
(use-fixtures :once (fn [run] (logging/with-limits 0 run)))

(deftest connections-that-send-a-verifier-log-no-parameter
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               pooled-admin (jdbc/get-connection admin-ds)
               pooled-runtime (jdbc/get-connection runtime-ds)
               admin (d/connect "ADMIN")
               operator (d/connect "OPERATOR")
               runtime (d/connect "RUNTIME")]
     (check "sem parâmetro no log"
            (every? nil? (mapv db/parameter-exposure [pooled-admin pooled-runtime admin operator runtime]))))))

(deftest confidential-authentication-precedes-the-code-before-and-after-consumption
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)]
     (let [base (fixture! admin-ds runtime-ds "Confidencial")
           a (confidential! admin-ds base)
           b (confidential! admin-ds base)
           neighbour (confidential! admin-ds (fixture! admin-ds runtime-ds "Confidencial vizinho"))
           retired (secret)
           retired-id (UUID/randomUUID)
           _ (expect "segunda credencial" "ok" (add! admin-ds a retired-id retired))
           _ (expect "retirada" "ok" (retire! admin-ds a retired-id))
           {:keys [grant intent-id]} (issue! runtime-ds a)
           attempts [["sem autenticação" a {} nil]
                     ["segredo errado" a {} (secret)]
                     ["credencial retirada" a {} retired]
                     ["segredo de outro cliente" a {} (:secret b)]
                     ["segredo de outro realm" a {} (:secret neighbour)]
                     ["cliente inexistente" a {:client-id (UUID/randomUUID)} (:secret a)]
                     ["realm vizinho" neighbour {} (:secret a)]
                     ["cliente público com segredo" a {:client-id (:client base)} (:secret a)]]]
       (testing "antes do primeiro uso"
         (refused-without-effect runtime-ds a grant attempts)
         (old-refused-without-effect runtime-ds a grant)
         (expect "autenticado, outro código" "invalid_grant"
                 (v2 runtime-ds a (assoc grant :code (secret)) (:secret a)))
         (expect "autenticado, outro destino" "invalid_grant"
                 (v2 runtime-ds a (assoc grant :redirect-uri (str redirect "/")) (:secret a)))
         (expect "autenticado, outro alvo" "invalid_target"
                 (v2 runtime-ds a (assoc grant :resource "https://api.example.test/outra") (:secret a)))
         (expect "nada consumido" 0 (redemption-count a)))
       (testing "troca autenticada"
         (let [row (redeem-v2 runtime-ds a grant (:secret a))]
           (expect "troca" "ok" (:redemption_status row))
           (check "dados de assinatura"
                  (and (= intent-id (:redemption_intent row)) (= (:user-id a) (:redemption_subject row))
                       (= (:client a) (:redemption_client row)) (= audience (:redemption_audience row))
                       (uuid? (:redemption_issuance row)) (some? (:redemption_issued_at row))
                       (false? (:redemption_openid row)) (nil? (:redemption_nonce row))
                       (= ["cursos:ler"] (vec (.getArray ^java.sql.Array (:redemption_scopes row))))))))
       (testing "depois de usado, sem autenticação não revoga"
         (refused-without-effect runtime-ds a grant attempts)
         (old-refused-without-effect runtime-ds a grant)
         (check "sem revogação" (not (revoked? intent-id))))
       (testing "o replay autenticado, com outra credencial vigente, revoga uma vez"
         (let [other (secret)]
           (expect "nova credencial" "ok" (add! admin-ds a (UUID/randomUUID) other))
           (expect "replay" "invalid_grant" (v2 runtime-ds a grant other))
           (check "revogado" (revoked? intent-id))
           (let [after (effects a)]
             (expect "replay repetido" "invalid_grant" (v2 runtime-ds a grant (:secret a)))
             (check "a marca não é reescrita" (= after (effects a))))
           (refused-without-effect runtime-ds a grant attempts)))))))

(deftest public-clients-redeem-only-by-the-runtime-entry-and-refuse-a-secret
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)]
     (let [fx (fixture! admin-ds runtime-ds "Público")
           neighbour (fixture! admin-ds runtime-ds "Público vizinho")
           first-one (issue! runtime-ds fx)
           second-one (issue! runtime-ds fx)
           with-secret [["público com segredo" fx {} (secret)]]
           unknown [["cliente inexistente" fx {:client-id (UUID/randomUUID)} nil]
                    ["cliente de outro realm" fx {:client-id (:client neighbour)} nil]]]
       (testing "segredo em público é recusado antes do código"
         (refused-without-effect runtime-ds fx (:grant first-one) (into with-secret unknown)))
       (testing "nova sem segredo, replay pela nova"
         (expect "alvo" "invalid_target"
                 (v2 runtime-ds fx (assoc (:grant first-one) :resource "https://api.example.test/outra") nil))
         (expect "troca" "ok" (v2 runtime-ds fx (:grant first-one) nil))
         (refused-without-effect runtime-ds fx (:grant first-one) (into with-secret unknown))
         (check "sem revogação" (not (revoked? (:intent-id first-one))))
         (expect "replay" "invalid_grant" (v2 runtime-ds fx (:grant first-one) nil))
         (check "revogado" (revoked? (:intent-id first-one))))
       (testing "a antiga é negada antes do uso, e o código continua trocável"
         (old-refused-without-effect runtime-ds fx (:grant second-one))
         (expect "troca" "ok" (v2 runtime-ds fx (:grant second-one) nil)))
       (testing "a antiga é negada depois do uso, e não revoga"
         (old-refused-without-effect runtime-ds fx (:grant second-one))
         (check "sem revogação" (not (revoked? (:intent-id second-one)))))))))

(deftest the-type-is-chosen-at-registration-and-is-final
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               operator (d/connect "OPERATOR")
               root (d/superuser)]
     (let [fx (fixture! admin-ds runtime-ds "Tipo")
           confidential (register! admin-ds fx "confidential")
           type-of #(:client_type (first (d/query root "SELECT client_type FROM application_clients WHERE id = ?" %)))]
       (expect "padrão público" "public" (type-of (:client fx)))
       (expect "confidencial" "confidential" (type-of confidential))
       (expect "outro tipo" "23514" (d/sql-state #(register! admin-ds fx "misto")))
       (doseq [[target client-type] [[(:client fx) "confidential"] [confidential "public"]]]
         (expect "tipo definitivo, mesmo para a manutenção" "55000"
                 (d/sql-state #(jdbc/execute! root ["UPDATE application_clients SET client_type = ? WHERE id = ?"
                                                    client-type target]))))
       (expect "público não se suspende" "23514"
               (d/sql-state #(jdbc/execute! root ["UPDATE application_clients SET suspended_at = now() WHERE id = ?"
                                                  (:client fx)])))
       (doseq [statement ["UPDATE application_clients SET client_type = 'public' WHERE FALSE"
                          "UPDATE application_clients SET suspended_at = NULL WHERE FALSE"]]
         (expect "o operador não altera" "42501" (d/sql-state #(jdbc/execute! operator [statement]))))))))

(deftest at-most-two-credentials-retired-one-by-one-with-attribution
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               operator (d/connect "OPERATOR")
               root (d/superuser)]
     (let [base (fixture! admin-ds runtime-ds "Credenciais")
           neighbour (confidential! admin-ds (fixture! admin-ds runtime-ds "Credenciais vizinho"))
           fx (confidential! admin-ds base)
           second-id (UUID/randomUUID)
           correlation (UUID/randomUUID)
           row (fn [id]
                 (first (d/query root
                                 (str "SELECT slot, actor_role, connection_role, retired_at, retired_actor_role, "
                                      "retired_connection_role, retire_correlation, xmin::text AS version "
                                      "FROM oauth_client_credentials WHERE id = ?")
                                 id)))]
       (testing "quem não é confidencial deste realm"
         (expect "público" "not_found" (add! admin-ds base (UUID/randomUUID) (secret)))
         (expect "inexistente" "not_found" (add! admin-ds (assoc fx :client (UUID/randomUUID)) (UUID/randomUUID)
                                                 (secret)))
         (expect "outro realm" "not_found" (add! admin-ds (assoc fx :client (:client neighbour)) (UUID/randomUUID)
                                                 (secret))))
       (testing "duas vigentes, a terceira não"
         (expect "segunda" "ok" (add! admin-ds fx second-id (secret)))
         (expect "terceira" "limit" (add! admin-ds fx (UUID/randomUUID) (secret)))
         (expect "slots" #{1 2} (set [(int (:slot (row (:credential fx)))) (int (:slot (row second-id)))]))
         (check "criação atribuída"
                (= ["idp_admin" "idp_admin"] ((juxt :actor_role :connection_role) (row second-id))))
         (expect "índice, fora das funções" "23505"
                 (d/sql-state #(jdbc/execute!
                                root
                                [(str "INSERT INTO oauth_client_credentials (id, realm_id, application_id, client_id, "
                                      "slot, secret_hash, actor_role, connection_role, correlation, created_at) "
                                      "SELECT gen_random_uuid(), realm_id, application_id, client_id, slot, "
                                      "secret_hash, actor_role, connection_role, correlation, created_at "
                                      "FROM oauth_client_credentials WHERE id = ?")
                                 second-id])))
         (expect "não são do cliente" "not_found" (retire! admin-ds neighbour second-id))
         (expect "de outro realm" "not_found"
                 (retire! admin-ds (assoc neighbour :client (:client fx)) second-id))
         (expect "inexistente" "not_found" (retire! admin-ds fx (UUID/randomUUID))))
       (testing "a retirada é individual, atribuída ao papel assumido e definitiva"
         (jdbc/execute! operator ["SET ROLE idp_operator"])
         (expect "retirada" "ok" (retire! operator fx second-id correlation))
         (let [retired (row second-id)]
           (check "ator, login e correlação"
                  (= ["idp_operator" "idp_cli_operator" correlation]
                     ((juxt :retired_actor_role :retired_connection_role :retire_correlation) retired)))
           (check "a outra segue vigente" (nil? (:retired_at (row (:credential fx)))))
           (expect "repetida" "unchanged" (retire! admin-ds fx second-id))
           (check "a primeira retirada fica" (= retired (row second-id))))
         (expect "sem reativação" "55000"
                 (d/sql-state
                  #(jdbc/execute! root [(str "UPDATE oauth_client_credentials SET retired_at = NULL, "
                                             "retired_actor_role = NULL, retired_connection_role = NULL, "
                                             "retire_correlation = NULL WHERE id = ?")
                                        second-id]))))
       (testing "o identificador não se repete, e a recusa não traz a linha"
         (let [[state message] (sql-failure #(add! admin-ds fx second-id (secret)))]
           (expect "repetido" "23505" state)
           (check "sem DETAIL" (not (str/includes? (str message) "Detail"))))
         (expect "slot liberado" "ok" (add! admin-ds fx (UUID/randomUUID) (secret))))
       (testing "argumentos e isolamento"
         (expect "sem verificador" "22023" (d/sql-state #(add! admin-ds fx (UUID/randomUUID) nil)))
         (expect "verificador curto" "22023"
                 (d/sql-state
                  #(jdbc/execute! operator [(str "SELECT idp_api.add_oauth_client_credential(gen_random_uuid(), "
                                                 "gen_random_uuid(), gen_random_uuid(), '\\x00'::bytea, "
                                                 "gen_random_uuid())")])))
         (expect "repeatable read" "25000"
                 (d/sql-state #(jdbc/with-transaction [tx admin-ds {:isolation :repeatable-read}]
                                 (add-row tx fx (UUID/randomUUID) (secret))))))))))

(deftest an-inactive-realm-authenticates-no-confidential-client
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)]
     (let [base (fixture! admin-ds runtime-ds "Inativo")
           fx (confidential! admin-ds base)
           confidential (issue! runtime-ds fx)
           public (issue! runtime-ds base)]
       (it/independent-query "UPDATE realms SET active = false WHERE id = ?" (:realm-id fx))
       (let [before (effects fx)]
         (expect "confidencial" "invalid_client" (v2 runtime-ds fx (:grant confidential) (:secret fx)))
         (expect "público, como na V018" "invalid_grant" (v2 runtime-ds base (:grant public) nil))
         (expect "acréscimo" "not_found" (add! admin-ds fx (UUID/randomUUID) (secret)))
         (check "sem efeito" (= before (effects fx))))
       (expect "a retirada vale" "ok" (retire! admin-ds fx (:credential fx)))))))

(defn- blocked-call
  "holder já tem a trava numa transação aberta. Executa f numa conexão nova do papel, espera o bloqueio, chama release,
  que encerra a transação de holder, e devolve o resultado de f."
  [^Connection holder observer role f release]
  (with-open [waiter (d/connect role)]
    (let [holder-pid (backend-pid holder)
          waiter-pid (backend-pid waiter)
          result (future (f waiter))]
      (try
        (check "bloqueado na trava" (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000))
        (release holder)
        (deref result 5000 ::timeout)
        (finally (future-cancel result))))))

(deftest retirement-and-limit-are-decided-under-the-realm-lock
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               observer (d/superuser)]
     (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds "Trava"))
           {:keys [grant]} (issue! runtime-ds fx)]
       (testing "a troca que esperava a retirada não autentica"
         (holding "ADMIN"
                  (fn [holder]
                    (expect "retirada aberta" "ok" (retire-row holder fx (:credential fx) (UUID/randomUUID)))
                    (expect "troca" "invalid_client"
                            (blocked-call holder observer "RUNTIME" #(v2 % fx grant (:secret fx)) commit!))))
         (expect "nada consumido" 0 (redemption-count fx)))
       (testing "o acréscimo que esperava vê o limite"
         (expect "uma" "ok" (add! admin-ds fx (UUID/randomUUID) (secret)))
         (holding "ADMIN"
                  (fn [holder]
                    (expect "duas, aberta" "ok" (add-row holder fx (UUID/randomUUID) (secret)))
                    (expect "a terceira" "limit"
                            (blocked-call holder observer "ADMIN" #(add! % fx (UUID/randomUUID) (secret))
                                          commit!)))))))))

(defn- guide-block
  "O bloco do guia marcado com <!-- v020:nome -->."
  [marker]
  (or (second (re-find (re-pattern (str "(?s)<!-- v020:" marker " -->\\s*```sql\\n(.*?)```"))
                       (slurp "docs/oauth-confidencial.md")))
      (throw (ex-info "Bloco ausente no guia" {}))))

(defn- run-guide!
  "O roteiro do guia como idp_migrator, numa transação única."
  [marker]
  (with-open [migrator (d/connect "MIGRATION")]
    (jdbc/with-transaction [tx migrator]
      (jdbc/execute! tx [(guide-block marker)]))))

(defn- pending!
  "Pedido aberto, ainda sem prova nem decisão. :status é a resposta da abertura."
  [runtime-ds {:keys [realm-id app client api session]}]
  (let [browser {:cookie (secret) :proof (secret) :session session}
        request {:client-id client :redirect-uri redirect :state "estado-sintetico" :openid? false :nonce nil
                 :code-challenge challenge :scopes #{"cursos:ler"}}]
    (merge browser
           (select-keys (intent/open! runtime-ds realm-id (:cookie browser) request
                                      {:client {:application_id app} :resource {:id api}})
                        [:status :intent-id]))))

(defn- decide [runtime-ds {:keys [realm-id]} browser approve?]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (:status (if approve?
               (intent/approve! tx realm-id browser (secret))
               (intent/deny! tx realm-id browser)))))

(defn- pending-state
  "Da intenção, por consulta independente: se guarda o digest desta prova, a decisão e se há consentimento."
  [{:keys [intent-id proof]}]
  (first (it/independent-query
          (str "SELECT COALESCE(i.proof_hash = ?, FALSE) AS current, i.decision, c.intent_id IS NOT NULL AS consented "
               "FROM oauth_intents i LEFT JOIN oauth_consents c ON c.intent_id = i.id WHERE i.id = ?")
          (it/token-hash proof) intent-id)))

(defn- decided-marks
  "Do consentimento da intenção: se as marcas são as vigentes e se autoriza renovação."
  [{:keys [intent-id]}]
  (it/independent-query
   (str "SELECT c.access_mark = (SELECT max(e.id) FROM application_access_events e "
        "WHERE e.realm_id = c.realm_id AND e.application_id = o.application_id AND e.user_id = c.user_id) AS access, "
        "c.scope_mark = (SELECT max(s.id) FROM client_scope_sets s WHERE s.realm_id = c.realm_id "
        "AND s.client_id = o.client_id AND s.resource_id = o.resource_id) AS scope, c.refresh_authorized AS renewal "
        "FROM oauth_consents c JOIN oauth_intents o ON o.id = c.intent_id WHERE c.intent_id = ?")
   intent-id))

(defn- listed? [runtime-ds {:keys [realm-id session]} intent-id]
  (boolean (some #(= intent-id (:grant-id %)) (:grants (grants/list-grants runtime-ds realm-id session)))))

(deftest suspension-stops-pending-requests-and-decisions-of-confidential-clients-only
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)]
     (try
       (let [{:keys [realm-id] :as base} (fixture! admin-ds runtime-ds "Suspensão")
             fx (confidential! admin-ds base)
             granted (issue! runtime-ds fx)
             _ (expect "concessão" "ok" (v2 runtime-ds fx (:grant granted) (:secret fx)))
             waiting (issue! runtime-ds fx)
             opened (pending! runtime-ds fx)
             login (pending! runtime-ds fx)
             _ (expect "prova de login" :ok (:status (intent/prepare-login! runtime-ds realm-id login)))
             consent (pending! runtime-ds fx)
             _ (expect "prova de consentimento" :ok
                       (:status (intent/prepare-consent! runtime-ds realm-id consent)))]
         (check "listada antes" (listed? runtime-ds fx (:intent-id granted)))
         (testing "a retomada devolve o que a suspensão escondeu"
           (run-guide! "suspender")
           (check "fora da lista" (not (listed? runtime-ds fx (:intent-id granted))))
           (run-guide! "retomar")
           (check "de volta" (listed? runtime-ds fx (:intent-id granted))))
         (run-guide! "suspender")
         (run-guide! "suspender")
         (testing "pedidos e decisões pendentes"
           (expect "abertura" :unavailable (:status (pending! runtime-ds fx)))
           (expect "prova nova" :unavailable
                   (:status (intent/prepare-login! runtime-ds realm-id (assoc opened :proof (secret)))))
           (check "login pendente" (false? (intent/consume-login-proof! runtime-ds realm-id login)))
           (expect "aprovação" :unavailable (decide runtime-ds fx consent true))
           (expect "recusa" :unavailable (decide runtime-ds fx consent false))
           (let [before (effects fx)]
             (expect "primeiro uso" "invalid_grant" (v2 runtime-ds fx (:grant waiting) (:secret fx)))
             (check "sem efeito" (= before (effects fx)))))
         (testing "o público não muda"
           (let [public (issue! runtime-ds base)]
             (expect "troca" "ok" (v2 runtime-ds base (:grant public) nil))
             (check "listada" (listed? runtime-ds base (:intent-id public)))))
         (testing "escopo retirado e reposto não reabre"
           (permit! admin-ds fx (:client fx))
           (permit! admin-ds fx (:client fx) "cursos:ler" "cursos:escrever")
           (expect "abertura" :unavailable (:status (pending! runtime-ds fx)))
           (check "login pendente" (false? (intent/consume-login-proof! runtime-ds realm-id login)))
           (expect "aprovação" :unavailable (decide runtime-ds fx consent true))
           (expect "primeiro uso" "invalid_grant" (v2 runtime-ds fx (:grant waiting) (:secret fx))))
         (testing "o replay autenticado segue revogando"
           (expect "sem autenticação" "invalid_client" (v2 runtime-ds fx (:grant granted) nil))
           (check "sem revogação" (not (revoked? (:intent-id granted))))
           (expect "replay" "invalid_grant" (v2 runtime-ds fx (:grant granted) (:secret fx)))
           (check "revogado" (revoked? (:intent-id granted))))
         (testing "a retomada só tira a suspensão"
           (run-guide! "retomar")
           (expect "abertura" :ok (:status (pending! runtime-ds fx)))
           ;; Os escopos foram retirados e repostos: a prova apresentada antes é de outra versão.
           (check "prova vigente até aqui"
                  (= {:current true :decision nil :consented false} (pending-state consent)))
           (expect "versão antiga" :consent-changed (decide runtime-ds fx consent true))
           (check "prova inutilizada, sem decisão, consentimento ou código"
                  (= {:current false :decision nil :consented false} (pending-state consent)))
           (expect "a prova anterior não aprova" :unavailable (decide runtime-ds fx consent true))
           (expect "nem recusa" :unavailable (decide runtime-ds fx consent false))
           (let [again (assoc consent :proof (secret))]
             (expect "nova apresentação" :ok (:status (intent/prepare-consent! runtime-ds realm-id again)))
             (check "a mesma intenção guarda agora a prova nova" (:current (pending-state again)))
             (expect "decisão pendente" :approved (decide runtime-ds fx again true))
             (check "marcas da decisão, sem autorização de renovação"
                    (= [{:access true :scope true :renewal false}] (decided-marks again))))
           (check "a revogação fica" (revoked? (:intent-id granted)))))
       (finally (run-guide! "retomar"))))))

(deftest only-the-intended-role-reaches-each-object
  (safely
   (with-open [runtime (d/connect "RUNTIME")
               operator (d/connect "OPERATOR")
               mailer (d/connect "MAILER")
               recovery (d/connect "RECOVERY")]
     (let [uuids (str/join ", " (repeat 2 "gen_random_uuid()"))
           v2-call (str "SELECT * FROM idp_api.redeem_oauth_code_v2(" uuids ", NULL, 'https://a.example.test/cb', "
                        "sha256('a'), 'c', NULL)")
           entry-call (str "SELECT * FROM idp_api.redeem_oauth_code_v4(" uuids ", NULL, 'https://a.example.test/cb', "
                           "sha256('a'), 'c', NULL, NULL)")
           core-call (str "SELECT * FROM idp_api.redeem_oauth_code_core(" uuids ", 'https://a.example.test/cb', "
                          "sha256('a'), 'c', NULL)")
           add-call (str "SELECT idp_api.add_oauth_client_credential(" uuids ", gen_random_uuid(), sha256('a'), "
                         "gen_random_uuid())")
           retire-call (str "SELECT idp_api.retire_oauth_client_credential(" uuids
                            ", gen_random_uuid(), gen_random_uuid())")
           reads ["SELECT secret_hash FROM public.oauth_client_credentials WHERE FALSE"
                  "SELECT * FROM public.oauth_client_credentials WHERE FALSE"]
           writes ["INSERT INTO public.oauth_client_credentials DEFAULT VALUES"
                   "UPDATE public.oauth_client_credentials SET retired_at = NULL WHERE FALSE"
                   "DELETE FROM public.oauth_client_credentials WHERE FALSE"]
           metadata (str "SELECT id, realm_id, application_id, client_id, slot, actor_role, connection_role, "
                         "correlation, created_at, retired_at, retired_actor_role, retired_connection_role, "
                         "retire_correlation FROM public.oauth_client_credentials WHERE FALSE")
           state (fn [connection statement] (d/sql-state #(jdbc/execute! connection [statement])))]
       (expect "runtime executa a entrada nova" nil (state runtime entry-call))
       (expect "operador lê o cadastro" nil (state operator metadata))
       (doseq [statement (concat reads writes [metadata v2-call core-call add-call retire-call])]
         (expect "runtime" "42501" (state runtime statement)))
       (doseq [statement (concat reads writes [entry-call v2-call core-call])]
         (expect "operador" "42501" (state operator statement)))
       (doseq [connection [mailer recovery]
               statement (concat reads writes [metadata entry-call v2-call core-call add-call retire-call])]
         (expect "emissor" "42501" (state connection statement)))
       (testing "argumentos e isolamento do resgate"
         (expect "nulos" "22023"
                 (state runtime (str "SELECT * FROM idp_api.redeem_oauth_code_v4(NULL, NULL, NULL, NULL, NULL, NULL, "
                                     "NULL, NULL)")))
         (expect "verificador curto" "22023"
                 (state runtime (str/replace entry-call "NULL, 'https" "'\\x00'::bytea, 'https")))
         (jdbc/execute! runtime ["SET default_transaction_isolation = 'serializable'"])
         (expect "serializable" "25000" (state runtime entry-call)))))))

(def ^:private data-queries
  ["SELECT row_to_json(c)::text AS row FROM application_clients c ORDER BY c.id"
   "SELECT row_to_json(k)::text AS row FROM oauth_client_credentials k ORDER BY k.id"
   "SELECT row_to_json(r)::text AS row FROM oauth_redemptions r ORDER BY r.intent_id"])

(deftest reapplies-populated-and-refuses-undue-reach
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               migrator (d/connect "MIGRATION")
               root (d/superuser)]
     (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds "Reaplicação V020"))
           _ (expect "resgate" "ok" (v2 runtime-ds fx (:grant (issue! runtime-ds fx)) (:secret fx)))
           catalog #(mapv (partial d/query root) catalog-queries)
           data #(mapv (partial d/query root) data-queries)
           migrate #(migrations/migrate! migrator)
           matrix #(with-open [connection (d/superuser)]
                     (jdbc/execute! connection [(slurp "test/fixtures/grants.sql")]))
           installed (catalog)
           populated (data)
           table "oauth_client_credentials"
           core "idp_api.redeem_oauth_code_core(uuid, uuid, text, bytea, text, text)"
           entry "idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text)"
           adding "idp_api.add_oauth_client_credential(uuid, uuid, uuid, bytea, uuid)"
           column (fn [privilege role finding paths]
                    [(str "GRANT " privilege " ON " table " TO " role)
                     (str "REVOKE " privilege " ON " table " FROM " role) finding paths])
           execute (fn [signature role finding paths]
                     [(str "GRANT EXECUTE ON FUNCTION " signature " TO " role)
                      (str "REVOKE EXECUTE ON FUNCTION " signature " FROM " role) finding paths])]
       (testing "reaplicar migrate e matriz não muda catálogo, clientes nem credenciais"
         (dotimes [_ 2]
           (check "migrate" (:applied (migrate)))
           (matrix))
         (check "catálogo" (= installed (catalog)))
         (check "dados" (= populated (data))))
       (testing "alcance indevido é recusado"
         (doseq [[grant revoke finding paths]
                 [(column "SELECT (secret_hash)" "idp_operator" "credencial OAuth: acesso direto de"
                          [migrate matrix])
                  (column "SELECT (id)" "idp_runtime" "credencial OAuth: acesso direto de idp_runtime"
                          [migrate matrix])
                  (column "DELETE" "idp_operator" "credencial OAuth: acesso direto de" [migrate matrix])
                  (column "SELECT (actor_role)" "idp_api_owner"
                          "privilégio excessivo: oauth_client_credentials.actor_role:SELECT" [migrate])
                  (column "SELECT (id)" "idp_admin_like" "V020: ACL incompatível" [migrate])
                  (execute adding "idp_runtime" "credencial OAuth: gestão ao alcance de idp_runtime"
                           [migrate matrix])
                  (execute entry "idp_admin_like" "resgate OAuth ao alcance de idp_admin_like" [matrix])
                  ["GRANT SELECT (client_type) ON application_clients TO idp_runtime"
                   "REVOKE SELECT (client_type) ON application_clients FROM idp_runtime"
                   "cliente: acesso direto do runtime" [migrate matrix]]]]
           (jdbc/execute! root [grant])
           (try
             (doseq [path paths]
               (let [[state message] (sql-failure path)]
                 (expect finding "42501" state)
                 (check (str "motivo: " finding) (str/includes? (str message) finding))))
             (finally (jdbc/execute! root [revoke]))))
         (check "catálogo" (= installed (catalog)))
         (check "dados" (= populated (data))))
       (testing "EXECUTE no núcleo: migrate, bootstrap e matriz recusam, cada um; retirado, os três aplicam"
         (let [bootstrap #(with-open [connection (d/superuser)]
                            (jdbc/execute! connection [(slurp "test/fixtures/api-bootstrap.sql")]))
               boundary "ACL inesperada em redeem_oauth_code_core: idp_runtime"
               guard "núcleo do resgate: EXECUTE além do dono: idp_runtime"]
           (jdbc/execute! root [(str "GRANT EXECUTE ON FUNCTION " core " TO idp_runtime")])
           (try
             (let [granted (catalog)]
               (doseq [[label path finding] [["migrate" migrate boundary]
                                             ["bootstrap" bootstrap boundary]
                                             ["matriz" matrix guard]]]
                 (let [[state message] (sql-failure path)]
                   (expect label "42501" state)
                   (check (str label ": motivo") (str/includes? (str message) finding))
                   (check (str label ": catálogo intacto") (= granted (catalog))))))
             (finally (jdbc/execute! root [(str "REVOKE EXECUTE ON FUNCTION " core " FROM idp_runtime")])))
           (bootstrap)
           (check "migrate aplica" (:applied (migrate)))
           (matrix)
           (check "catálogo" (= installed (catalog)))
           (check "dados" (= populated (data)))))))))

(deftest the-schema-rollback-refuses-any-confidential-client-before-removing-anything
  (safely
   (with-open [admin-ds (db/datasource :admin)
               runtime-ds (db/datasource :runtime)
               root (d/superuser)]
     (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds "Recuo recusado"))
           catalog #(mapv (partial d/query root) catalog-queries)
           refused (fn [label]
                     (let [installed (catalog)
                           before (effects fx)
                           [state message] (sql-failure #(run-guide! "recuo"))]
                       (expect label "P0001" state)
                       (check (str label ": motivo")
                              (str/includes? (str message) "recuo da V020 recusado"))
                       (check (str label ": nada removido") (= installed (catalog)))
                       (check (str label ": dados") (= before (effects fx)))))]
       (refused "confidencial ativo")
       (expect "sem credencial vigente" "ok" (retire! admin-ds fx (:credential fx)))
       (try
         (run-guide! "suspender")
         (it/independent-query "UPDATE realms SET active = false WHERE id = ?" (:realm-id fx))
         (refused "suspenso, de realm inativo e sem credencial")
         (finally (run-guide! "retomar")))))))
