(ns poc-idp.oauth-grants-test
  "RES-08, RES-09 e parte de OAuth-12: concessões do titular pelas funções da V019. Usa o mesmo contêiner da integração
  e só dados sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth.redemption :as redemption]
            [poc-idp.realms :as realms])
  (:import [java.sql Connection Timestamp]
           [java.util UUID]
           [javax.sql DataSource]))

;; Sessão, código, digest e linhas da auditoria ou das concessões não podem aparecer no relatório de uma falha: a
;; comparação é avaliada antes do is.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

;; Preparo comum com o teste do resgate: realm, cliente, API, consentimento e troca do código.
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private permit! @#'redemption-test/permit!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private redeem @#'redemption-test/redeem)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private revoked-at @#'redemption-test/revoked-at)
(def ^:private row-version @#'redemption-test/row-version)
(def ^:private backend-pid @#'redemption-test/backend-pid)
(def ^:private holding @#'redemption-test/holding)
(def ^:private commit! @#'redemption-test/commit!)
(def ^:private catalog-queries @#'redemption-test/catalog-queries)
(def ^:private sql-failure @#'redemption-test/sql-failure)

(defn- concede!
  "Consentimento aprovado e código trocado: a concessão começa aqui. Devolve a intenção e o que o cliente enviou."
  ([runtime-ds fx] (concede! runtime-ds fx {}))
  ([runtime-ds fx overrides]
   (let [issued (issue! runtime-ds fx overrides)]
     (check "código trocado" (= :ok (:status (redeem runtime-ds fx (:grant issued)))))
     issued)))

(defn- listed
  "Ids das concessões listadas, na ordem, ou o status da recusa."
  [runtime-ds realm-id session]
  (let [{:keys [status] :as result} (grants/list-grants runtime-ds realm-id session)]
    (if (= :ok status)
      (mapv :grant-id (:grants result))
      status)))

(defn- revoke!
  ([runtime-ds fx grant-id] (revoke! runtime-ds fx grant-id (UUID/randomUUID)))
  ([runtime-ds {:keys [realm-id session]} grant-id correlation]
   (:status (grants/revoke! runtime-ds realm-id session grant-id correlation))))

(defn- audit [{:keys [realm-id]}]
  (it/independent-query
   (str "SELECT intent_id, user_id, reason, changed, correlation, connection_role, occurred_at "
        "FROM oauth_grant_revocations WHERE realm_id = ? ORDER BY occurred_at")
   realm-id))

(defn- audit-of [fx intent-id]
  (filterv #(= intent-id (:intent_id %)) (audit fx)))

(defn- login-state
  "O que a revogação de uma concessão não pode tocar: sessões, acesso (V009) e consentimentos do realm."
  [{:keys [realm-id]}]
  (mapv #(it/independent-query % realm-id)
        ["SELECT count(*) AS sessions FROM realm_sessions WHERE realm_id = ?"
         "SELECT id, action FROM application_access_events WHERE realm_id = ? ORDER BY id"
         "SELECT intent_id, code_expires_at FROM oauth_consents WHERE realm_id = ? ORDER BY intent_id"]))

(deftest lists-own-grants-of-every-session-and-revokes-one-keeping-the-sibling
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id session other-session app client] :as fx} (fixture! admin-ds runtime-ds "Irmãs")]
      (testing "sem concessão a lista é vazia"
        (check "lista vazia" (= {:status :ok :grants []} (grants/list-grants runtime-ds realm-id session))))
      (issue! runtime-ds fx)
      (testing "código aprovado e não trocado ainda não é concessão"
        (check "nenhuma concessão" (= [] (listed runtime-ds realm-id session))))
      (let [first-grant (:intent-id (concede! runtime-ds fx))
            second-grant (:intent-id (concede! runtime-ds (assoc fx :session other-session)
                                               {:openid? true :nonce "nonce"
                                                :scopes #{"cursos:ler" "cursos:escrever"}}))
            granted-at (into {} (map (juxt :intent_id #(.toInstant ^Timestamp (:redeemed_at %)))) (redemptions fx))
            entry (fn [grant-id scopes openid?]
                    {:grant-id grant-id :client-id client :application-id app :application-name "Lena"
                     :resource-key "lena" :environment "prod" :audience "https://api.example.test/lena"
                     :scopes scopes :openid? openid? :granted-at (granted-at grant-id)})]
        (testing "as duas sessões veem as duas, sem digest nem sessão, da mais nova para a mais antiga"
          (doseq [current [session other-session]]
            (check "lista"
                   (= {:status :ok :grants [(entry second-grant #{"cursos:ler" "cursos:escrever"} true)
                                            (entry first-grant #{"cursos:ler"} false)]}
                      (grants/list-grants runtime-ds realm-id current)))))
        (testing "revogar uma preserva a irmã, o login, o acesso e a repetição é igual"
          (let [before (login-state fx)
                sibling (row-version second-grant)
                correlation (UUID/randomUUID)]
            (is (= :ok (revoke! runtime-ds (assoc fx :session other-session) first-grant correlation)))
            (let [instant (revoked-at fx first-grant)]
              (check "revogada" (some? instant))
              (is (= :ok (revoke! runtime-ds fx first-grant)))
              (check "mesmo instante" (= instant (revoked-at fx first-grant)))
              (check "uma linha, do primeiro pedido"
                     (= [{:intent_id first-grant :user_id user-id :reason "owner_request" :changed true
                          :correlation correlation :connection_role "idp_runtime" :occurred_at instant}]
                        (audit fx))))
            (check "login e V009 intactos" (= before (login-state fx)))
            (check "irmã sem escrita" (= sibling (row-version second-grant)))
            (check "irmã sem revogação" (nil? (revoked-at fx second-grant)))
            (doseq [current [session other-session]]
              (check "só a irmã" (= [second-grant] (listed runtime-ds realm-id current))))))))))

(deftest another-holder-or-realm-sees-nothing-and-cannot-tell-a-grant-exists
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id session app] :as fx} (fixture! admin-ds runtime-ds "Titular")
          foreign (fixture! admin-ds runtime-ds "Outro realm")
          beto (d/account! admin-ds realm-id "beto")
          beto-fx (assoc fx :user-id (:id beto) :session (d/login runtime-ds beto))
          _ (access/grant! admin-ds (str realm-id) (str app) (str (:id beto)))
          own (:intent-id (concede! runtime-ds fx))
          pending (:intent-id (issue! runtime-ds fx))
          beto-grant (:intent-id (concede! runtime-ds beto-fx))
          foreign-grant (:intent-id (concede! runtime-ds foreign))]
      (check "cada um vê a sua"
             (= [[own] [beto-grant] [foreign-grant]]
                (mapv #(listed runtime-ds (:realm-id %) (:session %)) [fx beto-fx foreign])))
      (testing "alheia, de outro realm, inexistente e ainda não trocada respondem igual"
        (doseq [[label holder grant-id] [["outro titular" beto-fx own]
                                         ["outro realm" foreign own]
                                         ["inexistente" fx (UUID/randomUUID)]
                                         ["de outro realm, neste" fx foreign-grant]
                                         ["não trocada" fx pending]]]
          (is (= {:status :not-found}
                 (grants/revoke! runtime-ds (:realm-id holder) (:session holder) grant-id (UUID/randomUUID)))
              label))
        (check "nenhum resgate revogado"
               (every? #(nil? (:revoked_at %)) (concat (redemptions fx) (redemptions foreign))))
        (check "auditoria vazia" (empty? (concat (audit fx) (audit foreign)))))
      (testing "sessão que não vale é recusada antes de olhar a concessão"
        (doseq [[label current] [["desconhecida" (secret)]
                                 ["de outro realm" (:session foreign)]
                                 ["ausente" nil]]]
          (check label (= {:status :session-invalid} (grants/list-grants runtime-ds realm-id current)))
          (doseq [grant-id [own (UUID/randomUUID)]]
            (is (= {:status :session-invalid}
                   (grants/revoke! runtime-ds realm-id current grant-id (UUID/randomUUID)))
                label))))
      (testing "token fora da forma não vai ao banco"
        (is (= {:status :session-invalid} (grants/list-grants nil realm-id "curto")))
        (is (= {:status :session-invalid} (grants/revoke! nil realm-id "curto" own (UUID/randomUUID)))))
      (check "sessão do titular intacta" (= [own] (listed runtime-ds realm-id session))))))

(deftest code-replay-and-owner-request-keep-the-first-instant-and-correlation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Repetição")]
      (testing "repetição do código antes do pedido: a marca é dela e a auditoria não a atribui ao titular"
        (let [{:keys [intent-id grant]} (concede! runtime-ds fx)]
          (is (= :invalid-grant (:status (redeem runtime-ds fx grant))))
          (let [instant (revoked-at fx intent-id)
                version (row-version intent-id)
                correlation (UUID/randomUUID)]
            (check "saiu da lista" (= [] (listed runtime-ds realm-id session)))
            (is (= :ok (revoke! runtime-ds fx intent-id correlation)))
            (check "instante da repetição" (= instant (revoked-at fx intent-id)))
            (check "sem nova escrita" (= version (row-version intent-id)))
            (let [[row] (audit-of fx intent-id)]
              (check "pedido sem efeito"
                     (and (false? (:changed row)) (= correlation (:correlation row))
                          (.after ^Timestamp (:occurred_at row) instant)))
              (is (= :ok (revoke! runtime-ds fx intent-id)))
              (check "primeira correlação" (= [row] (audit-of fx intent-id)))))))
      (testing "pedido antes da repetição do código: a repetição não troca a marca nem a auditoria"
        (let [{:keys [intent-id grant]} (concede! runtime-ds fx)
              correlation (UUID/randomUUID)]
          (is (= :ok (revoke! runtime-ds fx intent-id correlation)))
          (let [instant (revoked-at fx intent-id)
                version (row-version intent-id)
                rows (audit-of fx intent-id)]
            (check "pedido com efeito"
                   (= [[true correlation instant]] (mapv (juxt :changed :correlation :occurred_at) rows)))
            (is (= :invalid-grant (:status (redeem runtime-ds fx grant))))
            (is (= :ok (revoke! runtime-ds fx intent-id)))
            (check "primeiro instante" (= instant (revoked-at fx intent-id)))
            (check "sem nova escrita" (= version (row-version intent-id)))
            (check "primeira correlação" (= rows (audit-of fx intent-id)))))))))

(deftest the-list-follows-session-access-scopes-and-realm
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (testing "o logout da sessão que aprovou tira da lista só as dela, e o titular ainda pode revogar"
      (let [{:keys [realm-id session other-session] :as fx} (fixture! admin-ds runtime-ds "Saída")
            kept (:intent-id (concede! runtime-ds fx))
            gone (:intent-id (concede! runtime-ds (assoc fx :session other-session)))]
        (auth/revoke-session! runtime-ds realm-id other-session)
        (check "só a da sessão viva" (= [kept] (listed runtime-ds realm-id session)))
        (check "sessão encerrada" (= :session-invalid (listed runtime-ds realm-id other-session)))
        (is (= :ok (revoke! runtime-ds fx gone)))
        (check "marca gravada" (some? (revoked-at fx gone)))))
    (doseq [[label withdraw! restore!]
            [["acesso retirado e reposto"
              (fn [{:keys [realm-id app user-id]}]
                (access/revoke! admin-ds (str realm-id) (str app) (str user-id)))
              (fn [{:keys [realm-id app user-id]}]
                (access/grant! admin-ds (str realm-id) (str app) (str user-id)))]
             ["escopo retirado e reposto"
              (fn [{:keys [client] :as fx}] (permit! admin-ds fx client))
              (fn [{:keys [client] :as fx}] (permit! admin-ds fx client "cursos:ler" "cursos:escrever"))]]]
      (testing label
        (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds label)
              grant-id (:intent-id (concede! runtime-ds fx))]
          (withdraw! fx)
          (check label (= [] (listed runtime-ds realm-id session)))
          (restore! fx)
          (check label (= [] (listed runtime-ds realm-id session)))
          (check "sem marca" (nil? (revoked-at fx grant-id)))
          (check "a concessão nova vale" (= [(:intent-id (concede! runtime-ds fx))]
                                            (listed runtime-ds realm-id session))))))
    (testing "realm desativado e reativado"
      (let [{:keys [realm-id user-id session email password] :as fx} (fixture! admin-ds runtime-ds "Realm")
            grant-id (:intent-id (concede! runtime-ds fx))]
        (realms/set-active! admin-ds (str realm-id) false)
        (check "realm desativado" (= :session-invalid (listed runtime-ds realm-id session)))
        (is (= :session-invalid (revoke! runtime-ds fx grant-id)))
        (realms/set-active! admin-ds (str realm-id) true)
        (check "sessão antiga" (= :session-invalid (listed runtime-ds realm-id session)))
        (let [renewed (d/login runtime-ds {:realm realm-id :id user-id :email email :password password})]
          (check "não volta" (= [] (listed runtime-ds realm-id renewed))))
        (check "sem marca" (nil? (revoked-at fx grant-id)))))))

(def ^:private wrapper-options [{} {:rollback-only true}])

(defn- refused
  "O :code da recusa dos dois casos de uso, ou o que cada um devolveu."
  [ds {:keys [realm-id session]} grant-id]
  (mapv (fn [attempt]
          (try (:status (attempt))
               (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
        [#(grants/list-grants ds realm-id session)
         #(grants/revoke! ds realm-id session grant-id (UUID/randomUUID))]))

;; Sem banco: o DataSource e a Connection de mentira só sabem o que está escrito; qualquer outra chamada lançaria.
(deftest a-wrapper-is-refused-before-any-command
  (let [touched (atom 0)
        datasource (reify DataSource (getConnection [_] (swap! touched inc) (throw (IllegalStateException.))))
        idle (reify Connection)
        holder {:realm-id (random-uuid) :session (apply str (repeat 43 "a"))}
        both #(refused % holder (random-uuid))]
    (doseq [connectable [datasource idle]
            options wrapper-options]
      (is (= [:unsupported-connectable :unsupported-connectable] (both (jdbc/with-options connectable options)))))
    (is (= [:unsupported-connectable :unsupported-connectable] (both {:dbtype "postgresql"})))
    (is (= [:transaction-open :transaction-open] (both (reify Connection (getAutoCommit [_] false)))))
    (is (zero? @touched) "nenhuma conexão pedida")))

(deftest a-wrapper-or-an-open-transaction-changes-nothing-and-commits-no-caller-work
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              caller (d/connect "RUNTIME")]
    (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Transação do chamador")
          grant-id (:intent-id (concede! runtime-ds fx))
          transaction #(:id (first (d/query caller "SELECT pg_current_xact_id()::text AS id")))
          untouched (fn []
                      (check "concessão intacta" (nil? (revoked-at fx grant-id)))
                      (check "auditoria vazia" (empty? (audit fx))))]
      (testing "embrulho de conexão em autocommit e de DataSource, sem transação aberta"
        (doseq [connectable [caller runtime-ds]
                options wrapper-options]
          (is (= [:unsupported-connectable :unsupported-connectable]
                 (refused (jdbc/with-options connectable options) fx grant-id)))
          (is (true? (.getAutoCommit caller))))
        (untouched))
      (.setAutoCommit caller false)
      (let [before (transaction)]
        (testing "conexão em transação, direta ou embrulhada"
          (is (= [:transaction-open :transaction-open] (refused caller fx grant-id)))
          (doseq [options wrapper-options]
            (is (= [:unsupported-connectable :unsupported-connectable]
                   (refused (jdbc/with-options caller options) fx grant-id)))))
        (is (false? (.getAutoCommit caller)))
        (is (= before (transaction)) "a transação do chamador segue aberta: nem confirmada nem desfeita"))
      (.rollback caller)
      (untouched)
      (testing "o DataSource válido revoga, e outra conexão vê a marca confirmada"
        (is (= :ok (revoke! runtime-ds fx grant-id)))
        (check "marca" (some? (revoked-at fx grant-id)))
        (is (= 1 (count (audit fx))))
        (check "fora da lista" (= [] (listed runtime-ds realm-id session)))))))

(defn- while-locked
  "holder já tem a trava do realm numa transação aberta. Executa call numa conexão do runtime, observa o bloqueio,
  chama release, que encerra a transação de holder, e devolve o resultado de call."
  [^Connection holder observer call release]
  (with-open [waiter (d/connect "RUNTIME")]
    (let [holder-pid (backend-pid holder)
          waiter-pid (backend-pid waiter)
          result (future (call waiter))]
      (try
        (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000))
        (release holder)
        (deref result 5000 ::timeout)
        (finally (future-cancel result))))))

(defn- held-revoke!
  "Pedido do titular deixado sem commit na transação de holder, que fica com a trava."
  [holder {:keys [realm-id session]} grant-id correlation]
  (:status (first (d/query holder
                           "SELECT idp_api.revoke_oauth_grant(?::uuid, ?::bytea, ?::uuid, ?::uuid) AS status"
                           realm-id (it/token-hash session) grant-id correlation))))

(deftest waiting-on-the-realm-lock-sees-what-committed-meanwhile
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (testing "logout durante a espera: a sessão é conferida depois"
      (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Espera com logout")
            grant-id (:intent-id (concede! runtime-ds fx))]
        (holding "ADMIN"
                 (fn [holder]
                   (auth/lock-realm! holder realm-id)
                   (jdbc/execute! holder ["DELETE FROM realm_sessions WHERE realm_id = ? AND token_hash = ?"
                                          realm-id (it/token-hash session)])
                   (is (= :session-invalid
                          (while-locked holder observer #(revoke! % fx grant-id) commit!)))))
        (check "sem marca" (nil? (revoked-at fx grant-id)))
        (check "auditoria vazia" (empty? (audit fx)))))
    (testing "dois pedidos: uma linha, com a correlação do primeiro"
      (let [fx (fixture! admin-ds runtime-ds "Dois pedidos")
            grant-id (:intent-id (concede! runtime-ds fx))
            correlation (UUID/randomUUID)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= "ok" (held-revoke! holder fx grant-id correlation)))
                   (is (= :ok (while-locked holder observer #(revoke! % fx grant-id) commit!)))))
        (check "primeiro pedido"
               (= [[true correlation (revoked-at fx grant-id)]]
                  (mapv (juxt :changed :correlation :occurred_at) (audit fx))))))
    (testing "o pedido espera a repetição do código"
      (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Repetição em curso")
            {:keys [intent-id grant]} (concede! runtime-ds fx)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= :invalid-grant (:status (redemption/redeem! holder realm-id grant))))
                   (is (= :ok (while-locked holder observer #(revoke! % fx intent-id) commit!)))))
        (let [[row] (audit fx)]
          (check "marca da repetição"
                 (and (false? (:changed row))
                      (.after ^Timestamp (:occurred_at row) (revoked-at fx intent-id)))))))
    (testing "a repetição do código espera o pedido"
      (let [fx (fixture! admin-ds runtime-ds "Pedido em curso")
            {:keys [intent-id grant]} (concede! runtime-ds fx)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= "ok" (held-revoke! holder fx intent-id (UUID/randomUUID))))
                   (is (= :invalid-grant (:status (while-locked holder observer #(redeem % fx grant) commit!))))))
        (let [[row] (audit fx)]
          (check "marca do pedido" (and (:changed row) (= (:occurred_at row) (revoked-at fx intent-id)))))))
    (testing "a lista espera o resgate em curso e o enxerga"
      (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Resgate em curso")
            {:keys [intent-id grant]} (issue! runtime-ds fx)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= :ok (:status (redemption/redeem! holder realm-id grant))))
                   (check "concessão listada"
                          (= [intent-id]
                             (while-locked holder observer #(listed % realm-id session) commit!)))))))))

(def ^:private list-call "SELECT * FROM idp_api.list_oauth_grants(gen_random_uuid(), sha256('a'))")
(def ^:private revoke-call
  "SELECT idp_api.revoke_oauth_grant(gen_random_uuid(), sha256('a'), gen_random_uuid(), gen_random_uuid())")
(def ^:private eligible-call
  "SELECT idp_api.oauth_grant_eligible(gen_random_uuid(), gen_random_uuid(), now())")

(deftest only-a-runtime-read-committed-transaction-reaches-the-grants
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              runtime (d/connect "RUNTIME")]
    (let [{:keys [realm-id session]} (fixture! admin-ds runtime-ds "Alcance")]
      (testing "o runtime executa as duas e não alcança a tabela nem a função interna"
        (is (nil? (d/sql-state #(jdbc/execute! runtime [list-call]))))
        (is (nil? (d/sql-state #(jdbc/execute! runtime [revoke-call]))))
        (doseq [statement [eligible-call
                           "SELECT intent_id FROM public.oauth_grant_revocations WHERE FALSE"
                           "UPDATE public.oauth_grant_revocations SET changed = TRUE WHERE FALSE"
                           "DELETE FROM public.oauth_grant_revocations WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
      (testing "operador, provisionador e emissores não executam nem leem a auditoria"
        (doseq [role ["OPERATOR" "ADMIN" "MAILER" "RECOVERY"]]
          (with-open [connection (d/connect role)]
            (doseq [statement [list-call revoke-call eligible-call
                               "SELECT intent_id FROM public.oauth_grant_revocations WHERE FALSE"]]
              (is (= "42501" (d/sql-state #(jdbc/execute! connection [statement]))) (str role ": " statement))))))
      (testing "argumentos inválidos"
        (doseq [statement ["SELECT * FROM idp_api.list_oauth_grants(NULL, NULL)"
                           "SELECT * FROM idp_api.list_oauth_grants(gen_random_uuid(), '\\x00'::bytea)"
                           "SELECT idp_api.revoke_oauth_grant(NULL, NULL, NULL, NULL)"
                           (str "SELECT idp_api.revoke_oauth_grant(gen_random_uuid(), sha256('a'), "
                                "gen_random_uuid(), NULL)")]]
          (is (= "22023" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
      (testing "fora de READ COMMITTED as funções recusam"
        (doseq [isolation [:repeatable-read :serializable]
                statement [list-call revoke-call]]
          (is (= "25000" (d/sql-state #(jdbc/with-transaction [tx runtime-ds {:isolation isolation}]
                                         (jdbc/execute! tx [statement]))))
              (str (name isolation) ": " statement))))
      (testing "conexão que pode registrar parâmetros não os envia"
        (jdbc/execute! runtime ["SET debug_print_plan = on"])
        (doseq [attempt [#(grants/list-grants runtime realm-id session)
                         #(grants/revoke! runtime realm-id session (UUID/randomUUID) (UUID/randomUUID))]]
          (is (= :unsafe-database-logging
                 (try (attempt) nil
                      (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))))))

(def ^:private data-queries
  ["SELECT row_to_json(c)::text AS row FROM oauth_consents c ORDER BY c.intent_id"
   "SELECT row_to_json(r)::text AS row FROM oauth_redemptions r ORDER BY r.intent_id"
   "SELECT row_to_json(a)::text AS row FROM oauth_grant_revocations a ORDER BY a.intent_id"])

;; O recuo à revisão anterior precisa da árvore dela e é provado fora do produto (docs/oauth-concessoes.md).
(deftest reapplies-populated-and-refuses-undue-reach
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migrator (d/connect "MIGRATION")
              root (d/superuser)]
    (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Recuo")
          revoked (concede! runtime-ds fx)
          replayed (concede! runtime-ds fx)
          kept (concede! runtime-ds fx)
          _ (is (= :ok (revoke! runtime-ds fx (:intent-id revoked))))
          _ (is (= :invalid-grant (:status (redeem runtime-ds fx (:grant replayed)))))
          catalog #(mapv (partial d/query root) catalog-queries)
          data #(mapv (partial d/query root) data-queries)
          migrate #(migrations/migrate! migrator)
          matrix #(with-open [connection (d/superuser)]
                    (jdbc/execute! connection [(slurp "test/fixtures/grants.sql")]))
          installed (catalog)
          populated (data)]
      (testing "reaplicar migrate e matriz não muda catálogo nem dados, e nenhuma revogação é dispensada"
        (is (:applied (migrate)))
        (matrix)
        (check "catálogo" (= installed (catalog)))
        (check "dados" (= populated (data)))
        (check "só a vigente" (= [(:intent-id kept)] (listed runtime-ds realm-id session))))
      (testing "alcance indevido é recusado"
        (let [listing "idp_api.list_oauth_grants(uuid, bytea)"
              internal "idp_api.oauth_grant_eligible(uuid, uuid, timestamptz)"]
          (doseq [[grant revoke finding paths]
                  [["GRANT SELECT ON oauth_grant_revocations TO idp_runtime"
                    "REVOKE SELECT ON oauth_grant_revocations FROM idp_runtime"
                    "concessão OAuth: acesso direto de idp_runtime" [migrate matrix]]
                   ["GRANT MAINTAIN ON oauth_grant_revocations TO idp_runtime"
                    "REVOKE MAINTAIN ON oauth_grant_revocations FROM idp_runtime"
                    "concessão OAuth: acesso direto de idp_runtime" [migrate matrix]]
                   ["GRANT SELECT (changed) ON oauth_grant_revocations TO idp_api_owner"
                    "REVOKE SELECT (changed) ON oauth_grant_revocations FROM idp_api_owner"
                    "privilégio excessivo: oauth_grant_revocations.changed:SELECT" [migrate]]
                   ["GRANT SELECT (reason) ON oauth_grant_revocations TO idp_admin_like"
                    "REVOKE SELECT (reason) ON oauth_grant_revocations FROM idp_admin_like"
                    "V019: ACL incompatível" [migrate]]
                   [(str "GRANT EXECUTE ON FUNCTION " listing " TO idp_admin_like")
                    (str "REVOKE EXECUTE ON FUNCTION " listing " FROM idp_admin_like")
                    "ACL inesperada em list_oauth_grants: idp_admin_like" [migrate]]
                   [(str "GRANT EXECUTE ON FUNCTION " listing " TO idp_admin_like")
                    (str "REVOKE EXECUTE ON FUNCTION " listing " FROM idp_admin_like")
                    "concessão OAuth ao alcance de idp_admin_like" [matrix]]
                   [(str "GRANT EXECUTE ON FUNCTION " internal " TO idp_runtime")
                    (str "REVOKE EXECUTE ON FUNCTION " internal " FROM idp_runtime")
                    "ACL inesperada em oauth_grant_eligible: idp_runtime" [migrate]]]]
            (jdbc/execute! root [grant])
            (try
              (doseq [path paths]
                (let [[state message] (sql-failure path)]
                  (is (= "42501" state) finding)
                  (check (str "motivo: " finding) (str/includes? (str message) finding))))
              (finally (jdbc/execute! root [revoke])))))
        (check "catálogo" (= installed (catalog)))
        (check "dados" (= populated (data)))))))
