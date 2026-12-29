(ns poc-idp.oauth-refresh-policy-test
  "OAuth-09 e OAuth-10 parciais: política de refresh por vínculo e consentimento que a apresenta, pelas funções da V021.
  Usa o mesmo contêiner da integração e só dados sintéticos. Nada emite refresh token."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.resources :as resources])
  (:import [java.sql Connection SQLException]
           [java.util UUID]))

;; Sessão, prova, cookie, digest e linha não podem aparecer no relatório de uma falha: a comparação é avaliada antes do
;; is. O que fica em is direto é status, SQLSTATE, marca ou contagem.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(def ^:private redirect @#'redemption-test/redirect)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private permit! @#'redemption-test/permit!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private backend-pid @#'redemption-test/backend-pid)
(def ^:private catalog-queries @#'redemption-test/catalog-queries)
(def ^:private sql-failure @#'redemption-test/sql-failure)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private register! @#'confidential-test/register!)

(defn- setup!
  "Realm sintético com um cliente confidencial e os escopos cursos:ler e cursos:escrever. :public é o cliente público da
  mesma aplicação."
  [admin-ds runtime-ds label]
  (let [base (fixture! admin-ds runtime-ds label)]
    (assoc (confidential! admin-ds base) :public (:client base))))

(defn- versions
  "O histórico do vínculo, com a transação que escreveu cada linha."
  [{:keys [realm-id client api]}]
  (it/independent-query
   (str "SELECT id, changed, refresh_enabled, actor_role, connection_role, correlation, xmin::text AS version, "
        "ARRAY(SELECT i.scope FROM client_scope_set_items i WHERE i.set_id = s.id ORDER BY i.scope)::text AS scopes "
        "FROM client_scope_sets s WHERE realm_id = ? AND client_id = ? AND resource_id = ? ORDER BY id")
   realm-id client api))

(defn- latest [fx]
  (:id (last (versions fx))))

(defn- policy
  "set_client_refresh na transação corrente de connectable: [status marca indicador]."
  ([connectable fx enabled mark] (policy connectable fx enabled mark (UUID/randomUUID)))
  ([connectable {:keys [realm-id app client api]} enabled mark correlation]
   (let [result (d/query connectable
                         (str "SELECT policy_status, scope_mark, refresh_enabled FROM idp_api.set_client_refresh("
                              "?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::boolean, ?::bigint, ?::uuid)")
                         realm-id app client api enabled mark correlation)]
     (is (= 1 (count result)) "uma linha")
     ((juxt :policy_status :scope_mark :refresh_enabled) (first result)))))

(defn- enable! [operator fx]
  (let [[status mark] (policy operator fx true (latest fx))]
    (is (= "ok" status))
    mark))

(def ^:private header
  (str "INSERT INTO client_scope_sets (realm_id, application_id, client_id, resource_id, changed, correlation) "
       "VALUES (?, ?, ?, ?, FALSE, ?) RETURNING id"))

(defn- insert-header! [connectable {:keys [realm-id app client api]}]
  (:id (first (d/query connectable header realm-id app client api (UUID/randomUUID)))))

(defn- browser!
  "Pedido novo do cliente de fx, com o que o navegador guarda dele."
  [runtime-ds {:keys [realm-id app client api session]}]
  (let [cookie (secret)
        opened (intent/open! runtime-ds realm-id cookie
                             {:client-id client :redirect-uri redirect :state "estado-sintetico" :openid? false
                              :nonce nil :code-challenge challenge :scopes #{"cursos:ler"}}
                             {:client {:application_id app} :resource {:id api}})]
    (is (= :ok (:status opened)))
    {:intent-id (:intent-id opened) :cookie cookie :session session}))

(defn- prepare-v2!
  "Preparação v2 confirmada. Devolve o navegador com a prova nova, o status e o indicador."
  [runtime-ds {:keys [realm-id]} {:keys [intent-id cookie session] :as browser}]
  (let [proof (secret)
        row (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
              (first (d/query tx
                              (str "SELECT intent_status, intent_refresh_enabled FROM idp_api.prepare_oauth_consent_v2("
                                   "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea)")
                              realm-id intent-id (it/token-hash cookie) (it/token-hash proof)
                              (some-> session it/token-hash))))]
    (assoc browser :proof proof :status (:intent_status row) :refresh (:intent_refresh_enabled row))))

(defn- decide-v2
  "Decisão v2 na transação do chamador: status e se veio destino."
  [connectable {:keys [realm-id]} {:keys [intent-id cookie proof session]} approve?]
  (let [row (first (d/query connectable
                            (str "SELECT decision_status, decision_redirect_uri FROM idp_api.decide_oauth_consent_v2("
                                 "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, ?::boolean, ?::bytea)")
                            realm-id intent-id (it/token-hash cookie) (it/token-hash proof) (it/token-hash session)
                            approve? (when approve? (it/token-hash (secret)))))]
    [(:decision_status row) (some? (:decision_redirect_uri row))]))

(defn- decide-v2! [runtime-ds fx browser approve?]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (decide-v2 tx fx browser approve?)))

(defn- stored-intent [{:keys [intent-id]}]
  (first (it/independent-query
          (str "SELECT step, presented_scope_mark AS mark, proof_hash IS NULL AS no_proof, decision FROM oauth_intents "
               "WHERE id = ?")
          intent-id)))

(defn- consent [{:keys [intent-id]}]
  (first (it/independent-query "SELECT scope_mark, refresh_authorized FROM oauth_consents WHERE intent_id = ?"
                               intent-id)))

(defn- outcome [f]
  (try {:value (f)}
       (catch SQLException exception {:state (.getSQLState exception)})))

(defn- while-blocked
  "holder está numa transação aberta com a trava do realm. Roda f em waiter, observa o bloqueio por holder, confirma
  holder e devolve {:value _} ou {:state sqlstate}."
  [^Connection holder observer waiter f]
  (let [holder-pid (backend-pid holder)
        waiter-pid (backend-pid waiter)
        result (future (outcome #(f waiter)))]
    (try
      (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000) "espera observada")
      (.commit holder)
      (deref result 10000 ::timeout)
      (finally (future-cancel result)))))

(defn- in-transaction [^Connection connection f]
  (jdbc/with-transaction [tx connection {:isolation :read-committed}]
    (f tx)))

(deftest the-policy-copies-the-current-scopes-into-a-new-version-and-never-rewrites-history
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              admin (d/connect "ADMIN")]
    (let [fx (setup! admin-ds runtime-ds "Política")
          first-mark (latest fx)
          _ (permit! admin-ds fx (:client fx) "cursos:ler" "cursos:escrever")
          mark (latest fx)
          history (versions fx)]
      (testing "desligado por padrão"
        (is (not-any? :refresh_enabled history))
        (is (= ["unchanged" mark false] (policy operator fx false nil))))
      (testing "ligar exige a última marca do próprio vínculo"
        (is (= ["stale" nil nil] (policy operator fx true first-mark)))
        (is (= history (versions fx))))
      (let [correlation (UUID/randomUUID)
            [status enabled-mark enabled] (policy operator fx true mark correlation)
            added (last (versions fx))]
        (testing "versão nova com os mesmos itens, changed=false, ator, conexão e correlação"
          (is (= ["ok" true] [status enabled]))
          (is (< mark enabled-mark))
          (is (= {:id enabled-mark :changed false :refresh_enabled true :actor_role "idp_cli_operator"
                  :connection_role "idp_cli_operator" :correlation correlation :scopes (:scopes (last history))}
                 (dissoc added :version)))
          (is (= history (vec (butlast (versions fx)))) "o histórico não muda"))
        (testing "repetir não insere, e a marca antiga é recusada antes de unchanged"
          (is (= ["unchanged" enabled-mark true] (policy operator fx true enabled-mark)))
          (is (= ["stale" nil nil] (policy operator fx true mark)))
          (is (= enabled-mark (latest fx)))))
      (testing "qualquer set-scopes, até idêntico, desliga"
        (permit! admin-ds fx (:client fx) "cursos:ler" "cursos:escrever")
        (is (= [false false] ((juxt :changed :refresh_enabled) (last (versions fx))))))
      (testing "desligar vale sobre o estado mais recente, sem marca"
        (enable! operator fx)
        (let [[status off-mark enabled] (policy operator fx false nil)]
          (is (= ["ok" false] [status enabled]))
          (is (= ["unchanged" off-mark false] (policy operator fx false nil)))))
      (testing "o ator é o papel assumido; a conexão, o login"
        (is (= "ok" (first (policy admin fx true (latest fx)))))
        (is (= ["idp_admin" "idp_admin"] ((juxt :actor_role :connection_role) (last (versions fx)))))
        (jdbc/execute! admin ["SET ROLE idp_operator"])
        (try
          (is (= "ok" (first (policy admin fx false nil))))
          (is (= ["idp_operator" "idp_admin"] ((juxt :actor_role :connection_role) (last (versions fx)))))
          (finally (jdbc/execute! admin ["RESET ROLE"]))))
      (testing "argumentos fora do contrato"
        (doseq [[enabled expected] [[true nil] [true 0] [true -1] [false 1] [false 0] [false -1] [nil nil]]]
          (is (= "22023" (d/sql-state #(policy operator fx enabled expected))) (str [enabled expected])))))))

(deftest absent-public-and-ineligible-links-are-unavailable
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [fx (setup! admin-ds runtime-ds "Indisponível")
          neighbour (setup! admin-ds runtime-ds "Indisponível vizinho")
          refused ["unavailable" nil nil]]
      (testing "vínculo ausente ou público"
        (doseq [other [(assoc fx :client (:public fx))
                       (assoc fx :client (UUID/randomUUID))
                       (assoc fx :app (:app neighbour))
                       (assoc fx :api (:api neighbour))]]
          (is (= refused (policy operator other false nil)))
          (is (= refused (policy operator other true (latest fx))))))
      (testing "sem versão"
        (let [bare (assoc fx :client (register! admin-ds fx "confidential"))]
          (is (= ["unchanged" nil false] (policy operator bare false nil)))
          (is (= refused (policy operator bare true 1)))
          (is (empty? (versions bare)))))
      (testing "versão vazia"
        (permit! admin-ds fx (:client fx))
        (is (= refused (policy operator fx true (latest fx))))
        (is (= ["unchanged" (latest fx) false] (policy operator fx false nil)))
        (permit! admin-ds fx (:client fx) "cursos:ler"))
      (testing "suspenso ou realm inativo: não liga, mas desliga"
        (doseq [[label break restore]
                [["suspenso" "UPDATE application_clients SET suspended_at = now() WHERE id = ?"
                  "UPDATE application_clients SET suspended_at = NULL WHERE id = ?"]
                 ["inativo" "UPDATE realms SET active = false WHERE id = ?"
                  "UPDATE realms SET active = true WHERE id = ?"]]
                :let [target (if (= "inativo" label) (:realm-id fx) (:client fx))]]
          (enable! operator fx)
          (it/independent-query break target)
          (try
            (is (= refused (policy operator fx true (latest fx))) label)
            (let [[status _ enabled] (policy operator fx false nil)]
              (is (= ["ok" false] [status enabled]) label))
            (finally (it/independent-query restore target))))))))

(deftest only-the-operator-changes-the-policy-and-direct-writes-are-closed
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              runtime (d/connect "RUNTIME")]
    (let [{:keys [realm-id app client api] :as fx} (setup! admin-ds runtime-ds "Escrita direta")
          mark (latest fx)
          item (str "INSERT INTO client_scope_set_items (set_id, realm_id, resource_id, scope) "
                    "VALUES (?, ?, ?, 'cursos:apagar')")]
      (testing "o operador não informa nem reescreve a política"
        (is (= "42501" (d/sql-state
                        #(jdbc/execute! operator [(str "INSERT INTO client_scope_sets (realm_id, application_id, "
                                                       "client_id, resource_id, changed, correlation, refresh_enabled) "
                                                       "VALUES (?, ?, ?, ?, FALSE, ?, TRUE)")
                                                  realm-id app client api (UUID/randomUUID)]))))
        (is (= "42501" (d/sql-state #(jdbc/execute! operator ["UPDATE client_scope_sets SET refresh_enabled = TRUE WHERE FALSE"])))))
      (testing "nenhum item entra na versão ligada, nem na própria transação da cópia"
        (is (= "42501" (d/sql-state
                        #(in-transaction operator
                                         (fn [tx]
                                           (let [[_ copied] (policy tx fx true mark)]
                                             (jdbc/execute! tx [item copied realm-id api])))))))
        (is (= "42501" (d/sql-state
                        #(jdbc/execute!
                          operator
                          [(str "WITH p AS (SELECT scope_mark FROM idp_api.set_client_refresh(?::uuid, ?::uuid, "
                                "?::uuid, ?::uuid, TRUE, ?::bigint, ?::uuid)) "
                                "INSERT INTO client_scope_set_items (set_id, realm_id, resource_id, scope) "
                                "SELECT p.scope_mark, ?::uuid, ?::uuid, 'cursos:apagar' FROM p")
                           realm-id app client api mark (UUID/randomUUID) realm-id api]))))
        (is (= mark (latest fx)) "as duas transações voltaram")
        (let [enabled (enable! operator fx)]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [item enabled realm-id api]))))))
      (testing "quem executa o quê"
        (doseq [statement ["SELECT refresh_enabled FROM public.client_scope_sets WHERE FALSE"
                           "SELECT * FROM idp_api.set_client_refresh(NULL, NULL, NULL, NULL, FALSE, NULL, NULL)"
                           "SELECT * FROM idp_api.prepare_oauth_consent_core(NULL, NULL, NULL, NULL, NULL, TRUE)"
                           "SELECT * FROM idp_api.decide_oauth_consent_core(NULL, NULL, NULL, NULL, NULL, TRUE, NULL, TRUE)"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement))
        (doseq [statement ["SELECT * FROM idp_api.prepare_oauth_consent_v2(NULL, NULL, NULL, NULL, NULL)"
                           "SELECT * FROM idp_api.decide_oauth_consent_v2(NULL, NULL, NULL, NULL, NULL, FALSE, NULL)"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! operator [statement]))) statement)
          (is (= "22023" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
      (testing "fora de READ COMMITTED"
        (doseq [level [Connection/TRANSACTION_REPEATABLE_READ Connection/TRANSACTION_SERIALIZABLE]]
          (with-open [isolated-operator (d/connect "OPERATOR")
                      isolated-runtime (d/connect "RUNTIME")]
            (.setTransactionIsolation isolated-operator level)
            (.setTransactionIsolation isolated-runtime level)
            (is (= "25000" (d/sql-state #(policy isolated-operator fx false nil))) (str level))
            (is (= "25000" (d/sql-state #(insert-header! isolated-operator fx))) (str level))
            (doseq [statement ["SELECT * FROM idp_api.prepare_oauth_consent_v2(NULL, NULL, NULL, NULL, NULL)"
                               "SELECT * FROM idp_api.decide_oauth_consent_v2(NULL, NULL, NULL, NULL, NULL, FALSE, NULL)"]]
              (is (= "25000" (d/sql-state #(jdbc/execute! isolated-runtime [statement]))) (str level)))))))))

;; Limite aceito: a proteção dos itens cobre a versão ligada, não a desligada. A cópia exata do off é a do comando.
(deftest the-direct-writer-can-extend-a-disabled-copy-before-committing
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              reader (d/connect "OPERATOR")]
    (let [{:keys [realm-id api] :as fx} (setup! admin-ds runtime-ds "Cópia desligada")
          enabled-mark (enable! operator fx)
          history (versions fx)
          pending (prepare-v2! runtime-ds fx (browser! runtime-ds fx))]
      (is (= ["ok" true] ((juxt :status :refresh) pending)) "aprovação pendente na versão ligada")
      (is (= enabled-mark (:mark (stored-intent pending))))
      (let [off-mark (in-transaction
                      operator
                      (fn [tx]
                        (let [[status mark enabled] (policy tx fx false nil)]
                          (is (= ["ok" false] [status enabled]))
                          ;; cursos:apagar é do catálogo da API e não está no conjunto do cliente.
                          (jdbc/execute! tx [(str "INSERT INTO client_scope_set_items (set_id, realm_id, resource_id, "
                                                  "scope) VALUES (?, ?, ?, 'cursos:apagar')")
                                             mark realm-id api])
                          mark)))]
        (testing "confirmado e visto por outra conexão"
          (is (< enabled-mark off-mark))
          (is (= ["cursos:apagar" "cursos:escrever" "cursos:ler"]
                 (mapv :scope (d/query reader
                                       (str "SELECT scope FROM client_scope_set_items WHERE set_id = ? "
                                            "ORDER BY scope COLLATE \"C\"")
                                       off-mark))))
          (is (= [false] (mapv :refresh_enabled
                               (d/query reader "SELECT refresh_enabled FROM client_scope_sets WHERE id = ?"
                                        off-mark)))))
        (testing "a versão anterior fica intacta"
          (is (= off-mark (latest fx)))
          (is (= history (vec (butlast (versions fx))))))
        (testing "a marca anterior venceu"
          (is (= ["stale" nil nil] (policy operator fx true enabled-mark)))
          (is (= off-mark (latest fx))))
        (testing "a aprovação pendente não vale: sem destino, código nem consentimento"
          (is (= ["consent_changed" false] (decide-v2! runtime-ds fx pending true)))
          (is (= {:step nil :mark nil :no_proof true :decision nil} (stored-intent pending)))
          (is (nil? (consent pending))))))))

(deftest a-version-number-allocated-before-the-wait-is-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "OPERATOR")
              waiter (d/connect "OPERATOR")
              observer (d/superuser)]
    (let [{:keys [realm-id] :as fx} (setup! admin-ds runtime-ds "Prealocação")]
      (.setAutoCommit holder false)
      (testing "quem alocou antes e esperou é recusado"
        (jdbc/execute! holder ["SELECT pg_advisory_xact_lock(hashtextextended(?::text, 0))" (str realm-id)])
        (let [later (atom nil)
              holder-pid (backend-pid holder)
              waiter-pid (backend-pid waiter)
              result (future (outcome #(insert-header! waiter fx)))]
          (try
            (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000) "espera observada")
            (reset! later (insert-header! holder fx))
            (.commit holder)
            (is (= {:state "40001"} (deref result 10000 ::timeout)))
            (is (= @later (latest fx)))
            (finally (future-cancel result)))))
      (testing "quem alocou depois passa, e a ordem dos números segue a dos commits"
        (let [earlier (insert-header! holder fx)
              {:keys [value]} (while-blocked holder observer waiter #(insert-header! % fx))]
          (is (< earlier value))
          (is (= value (latest fx))))))))

(deftest the-policy-and-set-scopes-serialize-in-both-orders
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              holder (d/connect "OPERATOR")
              waiter (d/connect "OPERATOR")
              admin (d/connect "ADMIN")
              observer (d/superuser)]
    (let [{:keys [realm-id app client api] :as fx} (setup! admin-ds runtime-ds "Cruzamento de cadastro")]
      (.setAutoCommit holder false)
      (testing "cadastro primeiro: a marca vista ficou velha"
        (let [seen (latest fx)]
          (insert-header! holder fx)
          (is (= {:value ["stale" nil nil]} (while-blocked holder observer waiter #(policy % fx true seen))))))
      (testing "política primeiro: o set-scopes que esperou desliga"
        (permit! admin-ds fx client "cursos:ler")
        (let [[status enabled] (policy holder fx true (latest fx))]
          (is (= "ok" status))
          (is (contains? (while-blocked holder observer admin
                                        #(resources/set-client-scopes! % (str realm-id) (str app) (str client)
                                                                       (str api) ["cursos:ler"]))
                         :value))
          (is (< enabled (latest fx)))
          (is (false? (:refresh_enabled (last (versions fx))))))))))

(defn- prepare-legacy!
  "Preparo de consentimento pela assinatura SQL da V017, confirmado em transação própria: o status de cada linha."
  [runtime-ds {:keys [realm-id]} {:keys [intent-id cookie proof session]}]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (mapv :intent_status
          (d/query tx
                   (str "SELECT intent_status FROM idp_api.prepare_oauth_intent("
                        "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea)")
                   realm-id intent-id (it/token-hash cookie) (it/token-hash proof) (it/token-hash session)))))

(defn- approve-legacy!
  "Aprovação pela assinatura SQL da V017, confirmada em transação própria: [status veio-destino] de cada linha."
  [runtime-ds {:keys [realm-id]} {:keys [intent-id cookie proof session]}]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (mapv (juxt :decision_status (comp some? :decision_redirect_uri))
          (d/query tx
                   (str "SELECT decision_status, decision_redirect_uri FROM idp_api.decide_oauth_intent("
                        "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, TRUE, ?::bytea)")
                   realm-id intent-id (it/token-hash cookie) (it/token-hash proof) (it/token-hash session)
                   (it/token-hash (secret))))))

(deftest only-the-v2-approval-of-the-presented-enabled-version-authorizes-refresh
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id user-id app client] :as fx} (setup! admin-ds runtime-ds "Telas")
          prepared #(prepare-v2! runtime-ds fx (browser! runtime-ds fx))
          off! #(is (= "ok" (first (policy operator fx false nil))))]
      (testing "versão desligada"
        (let [browser (prepared)]
          (is (= ["ok" false] ((juxt :status :refresh) browser)))
          (is (= (latest fx) (:mark (stored-intent browser))))
          (is (= ["approved" true] (decide-v2! runtime-ds fx browser true)))
          (is (= {:scope_mark (latest fx) :refresh_authorized false} (consent browser)))
          (is (nil? (:mark (stored-intent browser))) "decisão terminal limpa a marca")))
      (enable! operator fx)
      (testing "versão ligada apresentada e gravada"
        (let [browser (prepared)]
          (is (true? (:refresh browser)))
          (is (= ["approved" true] (decide-v2! runtime-ds fx browser true)))
          (is (= {:scope_mark (latest fx) :refresh_authorized true} (consent browser)))))
      (testing "rollback do chamador devolve a prova e a marca"
        (let [browser (prepared)]
          (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed :rollback-only true}]
            (is (= ["approved" true] (decide-v2 tx fx browser true))))
          (is (= (latest fx) (:mark (stored-intent browser))))
          (is (nil? (consent browser)))
          (is (= ["approved" true] (decide-v2! runtime-ds fx browser true)))))
      (testing "a política mudou: aprovar não vale, sem decisão nem consentimento"
        (let [browser (prepared)]
          (off!)
          (is (= ["consent_changed" false] (decide-v2! runtime-ds fx browser true)))
          (is (= {:step nil :mark nil :no_proof true :decision nil} (stored-intent browser)))
          (is (nil? (consent browser)))
          (is (= ["unavailable" false] (decide-v2! runtime-ds fx browser true)) "a prova foi gasta")
          (let [again (prepare-v2! runtime-ds fx browser)]
            (is (false? (:refresh again)))
            (is (= ["approved" true] (decide-v2! runtime-ds fx again true)))
            (is (false? (:refresh_authorized (consent again)))))))
      (testing "versão equivalente também é outra; recusar continua valendo"
        (let [approving (prepared)
              denying (prepared)]
          (permit! admin-ds fx client "cursos:ler" "cursos:escrever")
          (is (= ["consent_changed" false] (decide-v2! runtime-ds fx approving true)))
          (is (= ["denied" true] (decide-v2! runtime-ds fx denying false)))))
      (enable! operator fx)
      (testing "preparo antigo substitui a prova e limpa a marca"
        (let [old (prepared)
              proof (secret)
              legacy (assoc old :proof proof)]
          (is (= ["ok"] (prepare-legacy! runtime-ds fx legacy)))
          (is (= {:step "consent" :mark nil :no_proof false :decision nil} (stored-intent old)))
          (is (= ["unavailable" false] (decide-v2! runtime-ds fx old true)) "prova substituída")
          (is (= ["consent_changed" false] (decide-v2! runtime-ds fx legacy true)) "versão ausente")))
      (testing "aprovação antiga nunca habilita"
        (let [browser (prepared)]
          (is (true? (:refresh browser)) "a versão apresentada pela v2 está ligada")
          (is (= [["approved" true]] (approve-legacy! runtime-ds fx browser)))
          (is (= {:scope_mark (latest fx) :refresh_authorized false} (consent browser)))
          (is (nil? (:mark (stored-intent browser))))))
      (testing "preparo de login limpa a marca"
        (let [browser (prepared)]
          (is (= :ok (:status (intent/prepare-login! runtime-ds realm-id (assoc browser :proof (secret))))))
          (is (= ["login" nil] ((juxt :step :mark) (stored-intent browser))))
          (let [login (prepare-v2! runtime-ds fx (assoc browser :session nil))]
            (is (= "ok" (:status login)))
            (is (nil? (:refresh login))))))
      (testing "perda de escopo e de acesso mantêm as respostas da V017"
        (let [narrowed (prepared)
              revoked (prepared)]
          (permit! admin-ds fx client "cursos:escrever")
          (is (= ["unavailable" false] (decide-v2! runtime-ds fx narrowed true)))
          (permit! admin-ds fx client "cursos:ler")
          (access/revoke! admin-ds (str realm-id) (str app) (str user-id))
          (is (= ["access_denied" false] (decide-v2! runtime-ds fx revoked true))))))))

(deftest the-decision-and-the-policy-serialize-in-both-orders
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              operator-holder (d/connect "OPERATOR")
              runtime-holder (d/connect "RUNTIME")
              runtime-waiter (d/connect "RUNTIME")
              observer (d/superuser)]
    (let [fx (setup! admin-ds runtime-ds "Cruzamento de decisão")]
      (.setAutoCommit operator-holder false)
      (.setAutoCommit runtime-holder false)
      (testing "política primeiro: a aprovação que esperou não vale"
        (enable! operator fx)
        (let [browser (prepare-v2! runtime-ds fx (browser! runtime-ds fx))]
          (is (= "ok" (first (policy operator-holder fx false nil))))
          (is (= {:value ["consent_changed" false]}
                 (while-blocked operator-holder observer runtime-waiter
                                (fn [connection] (in-transaction connection #(decide-v2 % fx browser true))))))
          (is (nil? (consent browser)))))
      (testing "decisão primeiro: vale o que foi apresentado, e a política muda depois"
        (enable! operator fx)
        (let [browser (prepare-v2! runtime-ds fx (browser! runtime-ds fx))
              presented (latest fx)]
          (is (= ["approved" true] (decide-v2 runtime-holder fx browser true)))
          (let [{[status mark enabled] :value} (while-blocked runtime-holder observer operator
                                                              #(policy % fx false nil))]
            (is (= ["ok" false] [status enabled]))
            (is (< presented mark)))
          (is (= {:scope_mark presented :refresh_authorized true} (consent browser))))))))

(def ^:private data-queries
  ["SELECT row_to_json(s)::text AS row FROM client_scope_sets s ORDER BY s.id"
   "SELECT row_to_json(i)::text AS row FROM client_scope_set_items i ORDER BY i.set_id, i.scope"
   "SELECT row_to_json(i)::text AS row FROM oauth_intents i ORDER BY i.id"
   "SELECT row_to_json(c)::text AS row FROM oauth_consents c ORDER BY c.intent_id"
   "SELECT tgrelid::regclass::text AS relation, tgname::text, tgenabled::text AS enabled FROM pg_trigger WHERE tgrelid IN ('public.client_scope_sets'::regclass, 'public.client_scope_set_items'::regclass) AND NOT tgisinternal ORDER BY 1, 2"])

(deftest reapplies-over-data-and-refuses-undue-reach
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              migrator (d/connect "MIGRATION")
              root (d/superuser)]
    (let [fx (setup! admin-ds runtime-ds "Reaplicação da política")
          _ (enable! operator fx)
          approved (prepare-v2! runtime-ds fx (browser! runtime-ds fx))
          _ (is (= ["approved" true] (decide-v2! runtime-ds fx approved true)))
          _ (prepare-v2! runtime-ds fx (browser! runtime-ds fx))
          snapshot #(mapv (partial d/query root) (concat catalog-queries data-queries))
          migrate #(migrations/migrate! migrator)
          matrix #(with-open [connection (d/superuser)]
                    (jdbc/execute! connection [(slurp "test/fixtures/grants.sql")]))
          installed (snapshot)
          ;; A política da V022 lê a coluna: o dono da API precisa do SELECT, e o runtime continua sem ele.
          authorized-reach
          (fn []
            (is (= [{:owner true :repass false :runtime false}]
                   (d/query root "SELECT has_column_privilege('idp_api_owner', 'public.oauth_consents', 'refresh_authorized', 'SELECT') AS owner, has_column_privilege('idp_api_owner', 'public.oauth_consents', 'refresh_authorized', 'SELECT WITH GRANT OPTION') AS repass, has_column_privilege('idp_runtime', 'public.oauth_consents', 'refresh_authorized', 'SELECT') AS runtime")))
            (is (= "42501"
                   (d/sql-state #(jdbc/execute! runtime-ds ["SELECT refresh_authorized FROM public.oauth_consents WHERE FALSE"])))))]
      (testing "migrar e aplicar a matriz de novo não muda catálogo nem dados"
        (is (:applied (migrate)))
        (matrix)
        (check "catálogo e dados" (= installed (snapshot))))
      (testing "o dono da API lê a autorização do refresh, e o runtime não"
        (authorized-reach))
      (testing "alcance indevido é recusado na reaplicação"
        (doseq [[target finding paths]
                [["SELECT (refresh_enabled) ON client_scope_sets TO idp_runtime"
                  "client_scope_sets.refresh_enabled SELECT para idp_runtime" [migrate]]
                 ["SELECT (refresh_enabled) ON client_scope_sets TO PUBLIC"
                  "emissor com acesso direto: idp_mailer em client_scope_sets" [migrate]]
                 ["INSERT (refresh_enabled) ON client_scope_sets TO idp_operator"
                  "client_scope_sets.refresh_enabled INSERT para idp_operator" [migrate]]
                 ["UPDATE (refresh_authorized) ON oauth_consents TO idp_api_owner"
                  "privilégio excessivo: oauth_consents.refresh_authorized:UPDATE" [migrate]]
                 ["EXECUTE ON FUNCTION idp_api.set_client_refresh(uuid, uuid, uuid, uuid, boolean, bigint, uuid) TO idp_runtime"
                  "ACL inesperada em set_client_refresh: idp_runtime" [migrate]]
                 ["EXECUTE ON FUNCTION idp_api.set_client_refresh(uuid, uuid, uuid, uuid, boolean, bigint, uuid) TO idp_runtime"
                  "política de refresh: gestão ao alcance de idp_runtime" [matrix]]
                 ["EXECUTE ON FUNCTION idp_api.decide_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean, bytea, boolean) TO idp_runtime"
                  "ACL inesperada em decide_oauth_consent_core: idp_runtime" [migrate]]
                 ["EXECUTE ON FUNCTION idp_api.decide_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean, bytea, boolean) TO idp_runtime"
                  "núcleo do consentimento" [matrix]]]
                :let [revoke (str "REVOKE " (str/replace-first target " TO " " FROM "))]]
          (jdbc/execute! root [(str "GRANT " target)])
          (try
            (doseq [path paths]
              (let [[state message] (sql-failure path)]
                (is (= "42501" state) finding)
                (check (str "motivo: " finding) (str/includes? (str message) finding))))
            (finally (jdbc/execute! root [revoke]))))
        (authorized-reach)
        (check "catálogo e dados" (= installed (snapshot)))))))

(def ^:private sets-trigger
  "CREATE OR REPLACE TRIGGER client_scope_sets_version_order %s INSERT ON client_scope_sets FOR EACH ROW %sEXECUTE FUNCTION %s()")

(def ^:private items-trigger
  "CREATE OR REPLACE TRIGGER client_scope_set_items_refresh_closed BEFORE INSERT ON client_scope_set_items FOR EACH %s EXECUTE FUNCTION %s()")

(def ^:private drifts
  "Cada deriva: rótulo, como é feita e como o DBA a desfaz depois de auditar."
  (let [order "public.order_client_scope_set"
        closed "public.refuse_refresh_scope_item"
        noop "public.fixture_noop_trigger"
        sets-on "ALTER TABLE client_scope_sets ENABLE TRIGGER client_scope_sets_version_order"
        items-on "ALTER TABLE client_scope_set_items ENABLE TRIGGER client_scope_set_items_refresh_closed"
        sets-back (format sets-trigger "BEFORE" "" order)
        items-back (format items-trigger "ROW" closed)]
    [["versão desligado" ["ALTER TABLE client_scope_sets DISABLE TRIGGER client_scope_sets_version_order"] [sets-on]]
     ["versão só em réplica" ["ALTER TABLE client_scope_sets ENABLE REPLICA TRIGGER client_scope_sets_version_order"] [sets-on]]
     ["versão ausente" ["DROP TRIGGER client_scope_sets_version_order ON client_scope_sets"] [sets-back]]
     ["versão depois da escrita" [(format sets-trigger "AFTER" "" order)] [sets-back]]
     ["versão com condição" [(format sets-trigger "BEFORE" "WHEN (NEW.changed) " order)] [sets-back]]
     ["versão em outra função" [(format sets-trigger "BEFORE" "" noop)] [sets-back]]
     ["itens desligado" ["ALTER TABLE client_scope_set_items DISABLE TRIGGER client_scope_set_items_refresh_closed"] [items-on]]
     ["itens ausente" ["DROP TRIGGER client_scope_set_items_refresh_closed ON client_scope_set_items"] [items-back]]
     ["itens por comando" [(format items-trigger "STATEMENT" closed)] [items-back]]
     ["função ausente pelo nome" ["ALTER FUNCTION public.order_client_scope_set() RENAME TO order_client_scope_set_kept"]
      ["ALTER FUNCTION public.order_client_scope_set_kept() RENAME TO order_client_scope_set"]]]))

(def ^:private trigger-catalog
  (str "SELECT t.tgrelid::regclass::text AS relation, t.tgname::text, t.tgtype::int AS kind, t.tgenabled::text AS enabled, "
       "p.proname::text AS routine, t.tgqual IS NULL AS unconditional, md5(p.prosrc) AS body "
       "FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid WHERE NOT t.tgisinternal AND t.tgrelid IN "
       "('public.client_scope_sets'::regclass, 'public.client_scope_set_items'::regclass) ORDER BY 1, 2"))

(deftest a-drifted-trigger-stops-the-reapplication-until-it-is-restored
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              migrator (d/connect "MIGRATION")
              root (d/superuser)]
    (let [fx (setup! admin-ds runtime-ds "Deriva de gatilho")
          _ (enable! operator fx)
          snapshot #(mapv (partial d/query root) (concat catalog-queries data-queries [trigger-catalog]))
          migrate #(migrations/migrate! migrator)
          run! (fn [statements]
                 (doseq [statement statements]
                   (jdbc/execute! root [statement])))]
      (is (:applied (migrate)))
      (jdbc/execute! root [(str "CREATE FUNCTION public.fixture_noop_trigger() RETURNS trigger LANGUAGE plpgsql "
                                "AS 'BEGIN RETURN NEW; END'")])
      (try
        (let [installed (snapshot)]
          (doseq [[label break restore] drifts]
            (testing label
              (run! break)
              (try
                (let [drifted (snapshot)
                      [state message] (sql-failure migrate)]
                  (is (= "55000" state))
                  (check "motivo" (str/includes? (str message) "V021: gatilho ausente, desligado ou alterado"))
                  (check "catálogo e dados inalterados" (= drifted (snapshot))))
                (finally (run! restore)))
              (is (:applied (migrate)) "restabelecido")
              (check "catálogo e dados como antes" (= installed (snapshot))))))
        (finally (jdbc/execute! root ["DROP FUNCTION public.fixture_noop_trigger()"]))))))
