(ns poc-idp.installation-policy-oauth
  "OAuth-05, 06, 07, 09 e 10 diante do aperto da política de instalação (V033), numa composição só. Não tem deftest: a
  suíte chamadora envolve check-grants! num banco sintético exclusivo, já migrado, sem realm nem master, com as URLs dos
  logins apontadas para ele e os limites de log em 0, e devolve tudo na saída. As contas, o mandato e a aptidão são
  preparados aqui, só nesse banco, sem alterar papel nem configuração. O OAuth passa só pelos serviços internos, que
  recebem o digest do segredo do cliente: nem a rota /token nem o cabeçalho de client_secret_basic são exercitados.
  Senha, segredo, códigos, tokens, sessões, digests e linhas só entram em asserção como booleano."
  (:require [clojure.test :refer [is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.installation :as installation]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.mfa-login-integration-test :as mfa-login]
            [poc-idp.mfa-operator :as mfa-operator]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as refresh-policy-test]
            [poc-idp.oauth-refresh-rotation-test :as rotation-test]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.oauth.redemption :as redemption]
            [poc-idp.oauth.refresh :as refresh]
            [poc-idp.oauth.request :as request]
            [poc-idp.realms :as realms])
  (:import [java.security MessageDigest]
           [java.sql Connection SQLException]
           [java.time Clock]
           [java.util UUID]
           [java.util.concurrent Executor]))

(def ^:private safely @#'mfa-login/safely)
(def ^:private mfa-env @#'mfa-login/mfa-env)
(def ^:private member! @#'mfa-login/member!)
(def ^:private confirmed-factor! @#'mfa-login/confirmed-factor!)
(def ^:private main-database @#'redemption-test/main-database)
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private redirect @#'redemption-test/redirect)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private backend-pid @#'redemption-test/backend-pid)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private latest-refresh-policy @#'refresh-policy-test/latest)
(def ^:private change-refresh-policy! @#'refresh-policy-test/policy)
(def ^:private redemption-count @#'rotation-test/redemption-count)
(def ^:private family-state @#'rotation-test/family-state)
;; Formas e digest do código como o produto os aplica antes de ir ao banco.
(def ^:private code-pattern @#'redemption/code-pattern)
(def ^:private code-digest @#'redemption/digest)
(def ^:private token-pattern @#'refresh/token-pattern)

(def ^:private console "https://console.example.test/cb")

(defmacro ^:private check
  "Só o booleano chega ao relatório."
  [label form]
  `(let [held# (boolean ~form)]
     (is held# ~label)))

;; Contas, mandato e aptidão.

(defn- require-clean-base!
  "Antes de qualquer escrita: banco próprio, o mesmo para administração e runtime, sem realm e sem master."
  []
  (let [found (first (it/independent-query
                      (str "SELECT current_database() AS database, (SELECT count(*) FROM realms) AS realms, "
                           "(SELECT count(*) FROM idp_installation.master) AS masters")))
        database (fn [login]
                   (with-open [connection (delegation/connect login)]
                     (:database (first (delegation/query connection "SELECT current_database() AS database")))))]
    (when-not (and (not= main-database (:database found))
                   (= [0 0] [(:realms found) (:masters found)])
                   (= (:database found) (database "ADMIN") (database "RUNTIME")))
      (throw (ex-info "Base fora do contrato desta prova" {:code :unclean-fixture})))))

(defn- enroll!
  "Autorização emitida agora pelo operador e inscrição pelo adaptador real."
  [{:keys [admin runtime verifier]} {:keys [realm-id user-id] :as account}]
  (confirmed-factor! runtime verifier account
                     (:authorization (enrollment/authorize! admin realm-id user-id :enrollment (UUID/randomUUID)))))

(defn- mandate!
  "Realm master com console dedicado, titular com acesso, mandato pelo adaptador do operador e só então o fator dele.
  Devolve o UUID da instalação."
  [{:keys [admin] :as world}]
  (let [realm-id (:id (realms/create! admin (str "Master " (UUID/randomUUID))))
        realm (str realm-id)
        holder (member! admin realm-id "titular")
        user (str (:user-id holder))
        application (str (:id (applications/create! admin realm "Console dedicado" user)))
        client (str (:id (clients/create! admin realm application console)))
        _ (access/grant! admin realm application user)
        master-id (:master_id (installation/initialize! admin realm application client console user))]
    (enroll! world holder)
    master-id))

(defn- strong!
  "fx apontado para outra conta do mesmo realm, com acesso, fator e a sessão do login com segundo fator."
  [{:keys [admin runtime verifier] :as world} {:keys [realm-id app] :as fx}]
  (let [{:keys [user-id email ^String password] :as account} (member! admin realm-id "forte")
        _ (access/grant! admin (str realm-id) (str app) (str user-id))
        {:keys [code ^Clock clock]} (enroll! world account)
        login (auth/login-session! runtime realm-id email (.toCharArray password) (UUID/randomUUID)
                                   {:code code :verifier verifier :clock #(.millis clock)})]
    (check "sessão forte aberta" (string? (:session login)))
    (assoc fx :user-id user-id :session (:session login))))

;; OAuth pelos serviços internos, com o digest do segredo do cliente.

(defn- secret-digest [fx]
  (client-secret/digest (:secret fx)))

(defn- exchange!
  "Troca o código de issued na transação tx do chamador. :refresh só vem quando o banco o criou."
  [tx {:keys [realm-id] :as fx} {:keys [grant]}]
  (let [{:keys [token digest]} (refresh/new-token)
        result (redemption/redeem-with-refresh! tx realm-id (assoc grant :secret-hash (secret-digest fx)) digest)]
    {:status (:status result) :refresh (when (:refresh-created result) token)}))

(defn- renew!
  "Gira token na transação tx do chamador. :refresh só vem com o giro aceito."
  [tx {:keys [realm-id client] :as fx} token]
  (let [{successor :token digest :digest} (refresh/new-token)
        result (refresh/rotate! tx realm-id {:client-id client :secret-hash (secret-digest fx) :refresh-token token
                                             :correlation (UUID/randomUUID)}
                                digest)]
    {:status (:status result) :refresh (when (= :ok (:status result)) successor)}))

(defn- committed
  "step numa transação confirmada do runtime."
  [{:keys [runtime]} step]
  (jdbc/with-transaction [tx runtime {:isolation :read-committed}]
    (step tx)))

(defn- session-deadline
  "Até quando vale a sessão que sustenta o consentimento de intent-id. O refresh não tem outro prazo."
  [intent-id]
  (:deadline (first (it/independent-query
                     (str "SELECT LEAST(s.idle_expires_at, s.absolute_expires_at) AS deadline FROM oauth_consents k "
                          "JOIN realm_sessions s ON s.realm_id = k.realm_id AND s.token_hash = k.session_hash "
                          "WHERE k.intent_id = ?")
                     intent-id))))

(defn- ahead? [deadline]
  (true? (:live (first (it/independent-query "SELECT ?::timestamptz > clock_timestamp() AS live" deadline)))))

(defn- family!
  "Consentimento, código e troca: a concessão com refresh da sessão de fx, com o prazo dela."
  [{:keys [runtime] :as world} fx]
  (let [issued (issue! runtime fx)
        result (committed world #(exchange! % fx issued))]
    (check "código trocado e família criada" (and (= :ok (:status result)) (string? (:refresh result))))
    {:intent-id (:intent-id issued) :refresh (:refresh result) :deadline (session-deadline (:intent-id issued))}))

(defn- open-consent!
  "Tela de consentimento apresentada à sessão de fx, ainda sem decisão."
  [{:keys [runtime]} {:keys [realm-id app client api session]}]
  (let [browser {:cookie (secret) :proof (secret) :session session}
        request {:client-id client :redirect-uri redirect :state "estado-sintetico" :openid? false :nonce nil
                 :code-challenge challenge :scopes #{"cursos:ler"}}
        {:keys [intent-id]} (intent/open! runtime realm-id (:cookie browser) request
                                          {:client {:application_id app} :resource {:id api}})
        browser (assoc browser :intent-id intent-id)]
    (check "consentimento apresentado" (= :ok (:status (intent/prepare-consent! runtime realm-id browser))))
    browser))

;; Observações e recusas. Toda chamada ao banco é avaliada antes do is: uma exceção chega a safely, que só imprime
;; classe, SQLSTATE e código, e não ao relatório do clojure.test, com a mensagem do banco.

(defn- weak-sessions []
  (:total (first (it/independent-query
                  "SELECT count(*) AS total FROM realm_sessions WHERE mfa_credential_id IS NULL"))))

(defn- submitted-code?
  "O código de issued é o do consentimento desse intent, na forma e no digest que o produto leva ao banco, com o
  cliente, o destino e o desafio PKCE gravados e ainda no prazo. A recusa dele não vem de valor desconhecido nem de
  divergência."
  [{:keys [intent-id grant]}]
  (let [{:keys [client-id redirect-uri code code-verifier]} grant
        row (first (it/independent-query
                    (str "SELECT k.code_hash, o.client_id, o.redirect_uri, o.code_challenge, "
                         "k.code_expires_at > clock_timestamp() AS live "
                         "FROM oauth_consents k JOIN oauth_intents o ON o.realm_id = k.realm_id AND o.id = k.intent_id "
                         "WHERE k.intent_id = ?")
                    intent-id))]
    (and (string? code)
         (some? (re-matches code-pattern code))
         (some? row)
         (MessageDigest/isEqual (:code_hash row) (code-digest code))
         (= [client-id redirect-uri (request/s256-challenge code-verifier)]
            [(:client_id row) (:redirect_uri row) (:code_challenge row)])
         (true? (:live row)))))

(defn- refused-within-deadline?
  "O código submetido é o do intent, segue no prazo e não tem resgate: a recusa não é repetição nem vencimento."
  [{:keys [intent-id] :as issued}]
  (and (submitted-code? issued)
       (zero? (redemption-count intent-id))))

(defn- unused-latest?
  "token é, na forma e no digest que o produto leva ao banco, o da última geração de intent-id, ainda sem uso."
  [intent-id token]
  (let [row (last (it/independent-query
                   "SELECT digest, used_at FROM oauth_refresh_generations WHERE intent_id = ? ORDER BY generation"
                   intent-id))]
    (and (string? token)
         (some? (re-matches token-pattern token))
         (some? row)
         (nil? (:used_at row))
         (MessageDigest/isEqual (:digest row) (client-secret/digest token)))))

(defn- refused-untouched!
  "O giro de token, o da última geração sem uso da família, é recusado dentro do prazo da sessão dela, e a família fica
  como estava: a recusa não é valor desconhecido, vencimento nem reuso."
  [world fx {:keys [intent-id deadline]} token label]
  (check (str label ": o token é o da última geração, sem uso") (unused-latest? intent-id token))
  (let [before (family-state intent-id)
        status (:status (committed world #(renew! % fx token)))
        untouched? (= before (family-state intent-id))]
    (is (= :invalid-grant status) label)
    (check (str label ": recusado antes do prazo da sessão") (ahead? deadline))
    (check (str label ": sem consumo, revogação nem marca de reuso")
           (and untouched?
                (some? (:redemption before))
                (nil? (:revoked_at (:redemption before)))
                (every? (comp nil? :reused_at) (:generations before))))))

;; Política e concorrência.

(defn- policy! [connectable master-id required]
  (select-keys (mfa-operator/set-login-policy! connectable "installation" master-id required)
               [:state :policy_changed :sessions_removed]))

(defn- applied [changed removed]
  {:state "applied" :policy_changed changed :sessions_removed removed})

(defn- async
  "run em outro fio. A falha volta só com classe, SQLSTATE e código, sem mensagem nem dados."
  [run]
  (future
    (try (run)
         (catch Throwable failure
           {:failure (.getSimpleName (class failure))
            :sqlstate (when (instance? SQLException failure) (.getSQLState ^SQLException failure))
            :code (:code (ex-data failure))}))))

(def ^:private direct-executor
  (reify Executor
    (execute [_ command] (.run command))))

(defn- finished? [task]
  (not= ::pending (deref task 10000 ::pending)))

(defn- settled
  "Resultado da tarefa. Sem ele no prazo a prova para aqui: a conexão ainda está com o outro fio, e confirmar ou seguir
  usando-a sobreporia chamadas JDBC."
  [task]
  (when-not (finished? task)
    (throw (ex-info "Tarefa sem resposta no prazo" {:code :task-unsettled})))
  @task)

(defn- release!
  "Desfaz a transação de connection se o fio de task, quando há um, terminou. Senão aborta a conexão, a saída do JDBC
  para outro fio. true só quando desfez. Uma falha aqui não impede soltar a seguinte."
  [^Connection connection task]
  (try
    (if (or (nil? task) (finished? task))
      (do (.rollback connection) true)
      (do (.abort connection direct-executor) false))
    (catch Throwable _ false)))

(defn- require-outcome!
  "Afirma o resultado e, se for outro, interrompe antes do passo seguinte. actual chega avaliado, fora do is: o is
  captura o que a forma dele lança, e a prova seguiria pela conexão ainda em uso."
  [expected actual code label]
  (is (= expected actual) label)
  (when-not (= expected actual)
    (throw (ex-info "Resultado inesperado: a prova para aqui" {:code code}))))

(defn- tighten-under-load!
  "O giro real fica sem commit, com a trava do realm, e o aperto espera por ele. Aplicado e ainda sem commit, o aperto
  segura o resgate do código pendente. As duas esperas são lidas em pg_blocking_pids por outra conexão, com prazo abaixo
  do orçamento da função. Devolve o refresh sucessor entregue pelo giro."
  [{:keys [master-id]} fx rotating pending]
  (with-open [observer (delegation/superuser)
              ^Connection rotation (delegation/connect "RUNTIME")
              ^Connection tightening (delegation/connect "ADMIN")
              ^Connection redeeming (delegation/connect "RUNTIME")]
    ;; Nenhuma leitura no socket espera sem limite, inclusive commit e rollback.
    (doseq [^Connection connection [observer rotation tightening redeeming]]
      (.setNetworkTimeout connection direct-executor 15000))
    (doseq [^Connection connection [rotation tightening redeeming]]
      (.setAutoCommit connection false))
    (let [policy-task (atom nil)
          redeem-task (atom nil)
          expected (weak-sessions)]
      (try
        (let [[rotation-pid policy-pid redeem-pid] (mapv backend-pid [rotation tightening redeeming])
              rotated (renew! rotation fx (:refresh rotating))]
          (check "giro aceito, ainda sem commit" (= :ok (:status rotated)))
          (reset! policy-task (async #(policy! tightening master-id true)))
          (check "o aperto espera o giro" (it/wait-for-blocked-backend observer policy-pid rotation-pid 1500))
          (.commit rotation)
          (require-outcome! (applied true expected) (settled @policy-task) :unexpected-policy
                            "o aperto conclui depois do giro")
          (reset! redeem-task (async #(exchange! redeeming fx pending)))
          (check "o resgate espera o aperto sem commit"
                 (it/wait-for-blocked-backend observer redeem-pid policy-pid 1500))
          (check "antes do commit, a remoção não é visível" (and (pos? expected) (= expected (weak-sessions))))
          (.commit tightening)
          (let [outcome (settled @redeem-task)]
            (require-outcome! [:invalid-grant nil] [(:status outcome) (:failure outcome)] :unexpected-redemption
                              "resgate negado depois do commit"))
          (.commit redeeming)
          (:refresh rotated))
        (finally
          ;; Primeiro quem segura a trava; cada seguinte depois que o fio que a usa termina.
          (let [released [(release! rotation nil)
                          (release! tightening @policy-task)
                          (release! redeeming @redeem-task)]]
            (check "as três transações próprias foram desfeitas" (every? true? released))))))))

(defn- after-tightening!
  "Com o aperto confirmado. Devolve o refresh vigente da sessão forte."
  [{:keys [runtime] :as world} {:keys [weak strong consent pending rotating successor strong-family]}]
  (testing "os artefatos da sessão fraca não valem"
    (check "nenhuma sessão só de senha resta" (zero? (weak-sessions)))
    (check "o resgate recusado não é repetição nem vencimento" (refused-within-deadline? pending))
    (let [decision (:status (committed world #(intent/approve! % (:realm-id weak) consent (secret))))]
      (is (= :session-invalid decision) "consentimento antigo"))
    (refused-untouched! world weak rotating successor "giro da sucessora"))
  (testing "a sessão forte segue utilizável"
    (check "sessão forte viva" (some? (auth/session-user runtime (:realm-id strong) (:session strong))))
    (let [renewed (committed world #(renew! % strong (:refresh strong-family)))
          status (:status renewed)]
      (is (= :ok status) "giro da sessão forte")
      (family! world strong)
      (:refresh renewed))))

(defn- access-mark
  "Último evento de acesso da conta na aplicação, o que a V018 consulta para manter a concessão."
  [{:keys [realm-id app user-id]}]
  (first (it/independent-query
          (str "SELECT id, action FROM application_access_events "
               "WHERE realm_id = ? AND application_id = ? AND user_id = ? ORDER BY id DESC LIMIT 1")
          realm-id app user-id)))

(defn- after-relaxing!
  [{:keys [admin runtime master-id] :as world}
   {:keys [weak strong idle unused rotating successor mark idle-state]} strong-refresh]
  (testing "relaxar não devolve os artefatos da sessão fraca"
    (let [relaxed (policy! admin master-id false)]
      (is (= (applied true 0) relaxed) "relaxamento"))
    (check "a marca de acesso da conta fraca é a mesma, ainda grant" (= mark (access-mark weak)))
    ;; Um só login por senha, sem segundo fator, pelo adaptador real e sem tocar a cota de tentativas.
    (let [{:keys [realm-id user-id email ^String password]} weak
          session (:session (auth/login-session! runtime realm-id email (.toCharArray password) (UUID/randomUUID)))
          account (:id (auth/session-user runtime realm-id session))]
      (check "a senha volta a abrir sessão, da mesma conta" (= user-id account))
      (check "a sessão é outra" (and (string? session) (not= (:session weak) session)))
      (check "a família sem uso não mudou desde antes do aperto" (= idle-state (family-state (:intent-id idle))))
      (refused-untouched! world weak idle (:refresh idle) "família sem uso no intervalo")
      (refused-untouched! world weak rotating successor "sucessora depois de relaxar")
      (let [late (:status (committed world #(exchange! % weak unused)))]
        (is (= :invalid-grant late) "código sem uso no intervalo"))
      (check "o código sem uso é o do intent, não venceu nem foi trocado" (refused-within-deadline? unused))
      ;; Só a sessão muda: conta, acesso, cliente e segredo são os das recusas acima.
      (family! world (assoc weak :session session)))
    (let [accepted (:status (committed world #(renew! % strong strong-refresh)))]
      (is (= :ok accepted) "a mesma credencial segue aceita"))))

(defn- scenario! [world]
  (let [{:keys [admin runtime] :as world} (assoc world :master-id (mandate! world))
        weak (confidential! admin (fixture! admin runtime "Instalação OAuth"))
        [status _ enabled] (change-refresh-policy! admin weak true (latest-refresh-policy weak))
        _ (check "política de refresh ligada" (and (= "ok" status) (true? enabled)))
        strong (strong! world weak)
        strong-family (family! world strong)
        rotating (family! world weak)
        idle (family! world weak)
        consent (open-consent! world weak)
        ;; Os códigos pendentes por último: valem 60 s, e a recusa deles tem de chegar dentro desse prazo.
        pending (issue! runtime weak)
        unused (issue! runtime weak)
        mark (access-mark weak)
        _ (check "acesso da conta fraca concedido antes do aperto" (= "grant" (:action mark)))
        idle-state (family-state (:intent-id idle))
        successor (tighten-under-load! world weak rotating pending)
        artifacts {:weak weak :strong strong :strong-family strong-family :rotating rotating :idle idle
                   :consent consent :pending pending :unused unused :successor successor :mark mark
                   :idle-state idle-state}]
    (after-relaxing! world artifacts (after-tightening! world artifacts))))

(defn check-grants!
  "Uma vez por banco, no contrato descrito no namespace."
  []
  (safely
   (fn []
     (require-clean-base!)
     (with-open [admin (db/datasource :admin)
                 runtime (db/datasource :runtime)]
       (let [verifier (pool/open! runtime nil (mfa-env))]
         (try (scenario! {:admin admin :runtime runtime :verifier verifier})
              (finally (pool/close! verifier))))))))
