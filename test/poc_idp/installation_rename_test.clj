(ns poc-idp.installation-rename-test
  "Troca do nome de um realm pela rota real, sobre a V034. A autoridade é a do titular do mandato, com sessão forte: o
  grant comum ao console não basta, e sem ele o titular também não troca. A trilha realm_rename_events tem de guardar
  só os pedidos autorizados. A disputa com a CLI chama a função SQL direto: o comando Clojure é provado à parte.
  Usa o banco sintético exclusivo de installation-policy-test/with-installation. Sem a V034 na base a rota não chega
  a esperar trava e a prova para no primeiro passo. Senha, tokens, cookies, digests e linhas só entram em asserção
  como booleano. A segunda var prova a recência da V036 (mfa policy rename_realm) sobre a mesma rota."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.installation :as installation]
            [poc-idp.installation-policy-test :as installation-policy]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.mfa-login-integration-test :as mfa-login]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.nio.charset StandardCharsets]
           [java.sql Connection]
           [java.util UUID]
           [java.util.concurrent Executor]))

(def ^:private safely @#'mfa-login/safely)
(def ^:private send! @#'mfa-login/send!)
(def ^:private member! @#'mfa-login/member!)
(def ^:private proven @#'mfa-login/proven)
(def ^:private issue! @#'mfa-login/issue!)
(def ^:private only-session? @#'mfa-login/only-session?)
(def ^:private mfa-env @#'mfa-login/mfa-env)
(def ^:private set-policy! @#'mfa-login/set-policy!)
(def ^:private answer @#'mfa-login/answer)

(def ^:private origin "https://idp.example.test")

(def ^:private forbidden [403 {"error" {"code" "forbidden"}}])
(def ^:private unauthenticated [401 {"error" {"code" "unauthenticated"}}])
(def ^:private not-found [404 {"error" {"code" "not_found"}}])
(defn- renamed [changed] [200 {"changed" changed}])

(defn- check
  "Só o booleano chega ao relatório. held chega avaliado, fora do is."
  [held label]
  (let [held (boolean held)]
    (is held label)
    held))

(defn- require!
  "Afirma e, se falhar, para a prova antes do passo que depende disso."
  [held label]
  (when-not (check held label)
    (throw (ex-info "Prova interrompida" {:code :proof-halted :signal label}))))

;; Pedido pelo handler real.

(defn- post-rename!
  "POST real com o token dado. Devolve status, corpo, presença de Set-Cookie e correlação, e guarda esta em seen."
  [{:keys [app master seen]} token target new-name]
  (let [csrf (mfa/new-token)
        response (send! app {:request-method :post
                             :uri (str "/realms/" master "/installation/realms/" target "/rename")
                             :headers {"host" "idp.example.test" "origin" origin "x-csrf-token" csrf
                                       "cookie" (str "idp_session_" master "=" token "; idp_csrf_" master "=" csrf)
                                       "content-type" "application/json"}
                             :body (-> ^String (json/write-str {"name" new-name})
                                       (.getBytes StandardCharsets/UTF_8)
                                       (ByteArrayInputStream.))})
        correlation (get-in response [:headers "x-correlation-id"])]
    (swap! seen conj correlation)
    {:status (:status response)
     :body (json/read-str (str (:body response)))
     :cookie? (boolean (some #(= "set-cookie" (str/lower-case %)) (keys (:headers response))))
     :correlation correlation}))

(defn- answered?
  "O status e o corpo esperados, sem Set-Cookie e com correlação."
  [[status body] response]
  (and (= status (:status response))
       (= body (:body response))
       (not (:cookie? response))
       (some? (parse-uuid (str (:correlation response))))))

;; Leituras independentes, em conexão própria.

(defn- realm-name [realm-id]
  (:display_name (first (it/independent-query "SELECT display_name FROM public.realms WHERE id = ?" realm-id))))

(defn- untouched
  "Mandato, sessões dos dois realms com todos os prazos e gerações deles e das contas. Só se compara por igualdade."
  [master target]
  [(it/independent-query "SELECT to_jsonb(m)::text AS linha FROM idp_installation.master m ORDER BY m.id")
   (it/independent-query (str "SELECT to_jsonb(s)::text AS linha FROM public.realm_sessions s "
                              "WHERE s.realm_id IN (?, ?) ORDER BY s.token_hash")
                         master target)
   (it/independent-query (str "SELECT r.id, r.session_epoch, u.id AS user_id, u.auth_epoch FROM public.realms r "
                              "JOIN public.realm_users u ON u.realm_id = r.id WHERE r.id IN (?, ?) ORDER BY r.id, u.id")
                         master target)])

(defn- token-session
  "A sessão guardada para o digest do token. O token é sensível: quem chama só afirma booleanos."
  [token]
  (it/independent-query
   (str "SELECT realm_id, user_id, mfa_credential_id, "
        "(idle_expires_at > now() AND absolute_expires_at > now()) AS vigente "
        "FROM public.realm_sessions WHERE token_hash = ?")
   (it/token-hash token)))

;; Trilha.

(defn- trail
  "A trilha inteira, na ordem de gravação, sem o instante."
  []
  (it/independent-query
   (str "SELECT actor_realm_id, actor_user_id, actor_role, connection_role, target_realm_id, result, changed, "
        "correlation FROM idp_installation.realm_rename_events ORDER BY id")))

(defn- web-event
  "A linha que um pedido autorizado deixa: ator derivado da sessão e a correlação devolvida no cabeçalho."
  [{:keys [master holder]} response target result changed]
  (let [runtime (System/getProperty "IDP_RUNTIME_DATABASE_USER")]
    {:actor_realm_id master :actor_user_id (:user-id holder) :actor_role runtime :connection_role runtime
     :target_realm_id target :result result :changed changed
     :correlation (parse-uuid (str (:correlation response)))}))

(defn- cli-event
  "A linha que a troca pela função da CLI deixa: só o papel SQL, sem ator."
  [correlation target]
  (let [admin (System/getProperty "IDP_ADMIN_DATABASE_USER")]
    {:actor_realm_id nil :actor_user_id nil :actor_role admin :connection_role admin
     :target_realm_id target :result "ok" :changed true :correlation correlation}))

(defn- authorized!
  "POST do titular que a autoridade atende. Exige o desfecho e anota em events a linha que a trilha tem de ter."
  [{:keys [events holder] :as context} target new-name expected [result changed] label]
  (let [response (post-rename! context (:token holder) target new-name)]
    (require! (answered? expected response) label)
    (swap! events conj (web-event context response target result changed))))

;; Transação aberta contra o pedido.

(def ^:private direct-executor
  (reify Executor
    (execute [_ command] (.run command))))

(defn- finished? [task]
  (not= ::pending (deref task 10000 ::pending)))

(defn- settled
  "Resultado da tarefa. Sem ele no prazo a prova para aqui."
  [task]
  (when-not (finished? task)
    (throw (ex-info "Pedido sem resposta no prazo" {:code :task-unsettled})))
  @task)

(defn- blocked-logins
  "Os logins que esperam trava consultiva atrás de holder-pid. Desiste quando o pedido já respondeu ou no prazo, menor
  que o lock_timeout de 2 s do pool do runtime, para a espera não virar erro antes do commit."
  [observer holder-pid attempt]
  (let [deadline (+ (System/nanoTime) 1500000000)]
    (loop []
      (let [found (mapv :login (delegation/query
                                observer
                                (str "SELECT usename::text AS login FROM pg_stat_activity "
                                     "WHERE datname = current_database() AND wait_event_type = 'Lock' "
                                     "AND wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))")
                                holder-pid))]
        (if (or (seq found) (realized? attempt) (< deadline (System/nanoTime)))
          found
          (do (Thread/sleep 10) (recur)))))))

(defn- post-behind!
  "hold! escreve numa transação ADMIN em READ COMMITTED, ainda sem commit. O POST real do titular, em outro fio e
  noutra conexão, tem de esperar atrás dela; só então a transação é confirmada. Devolve a resposta do pedido."
  [{:keys [holder] :as context} target new-name whose hold!]
  (let [attempt (atom nil)]
    (try
      (with-open [^Connection observer (delegation/superuser)
                  ^Connection holding (delegation/connect "ADMIN")]
        (.setNetworkTimeout observer direct-executor 15000)
        (.setNetworkTimeout holding direct-executor 15000)
        (jdbc/with-transaction [tx holding {:isolation :read-committed}]
          (let [pid (:pid (first (delegation/query tx "SELECT pg_backend_pid() AS pid")))]
            (hold! tx)
            (reset! attempt (future
                              (try (post-rename! context (:token holder) target new-name)
                                   (catch Throwable failure {:failure (.getSimpleName (class failure))}))))
            (require! (= [(System/getProperty "IDP_RUNTIME_DATABASE_USER")] (blocked-logins observer pid @attempt))
                      (str "o pedido espera a trava atrás " whose))
            (require! (not (realized? @attempt)) "sem resposta antes do commit"))))
      (settled @attempt)
      (finally
        (when-let [task @attempt]
          ;; A transação já confirmou ou desfez: espera o fim do pedido e só cancela se nem assim ele voltar.
          (when-not (finished? task)
            (future-cancel task)))))))

;; Cenário.

(defn- seed-password-session!
  "Sessão só de senha do titular como a de antes da V032, gravada como manutenção pelo superusuário da fixture. Os
  gatilhos admitem essa escrita: nenhuma guarda é desligada e nada é concedido ao produto. Devolve o token."
  [{:keys [realm-id user-id]}]
  (let [token (mfa/new-token)]
    (with-open [root (delegation/superuser)]
      (jdbc/execute-one! root [(str "INSERT INTO public.realm_sessions (token_hash, realm_id, user_id, "
                                    "idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, "
                                    "now() + interval '30 minutes', now() + interval '8 hours')")
                               (it/token-hash token) realm-id user-id]))
    token))

(defn- refused-both!
  "O mesmo desfecho para o alvo existente e o ausente, sem trocar nome nem mexer em mandato, sessões ou gerações."
  [{:keys [master] :as context} token {:keys [target absent]} expected label]
  (let [before (untouched master target)
        current (realm-name target)
        attempted (str "Recusado " (UUID/randomUUID))]
    (require! (answered? expected (post-rename! context token target attempted)) (str label ": alvo existente"))
    (require! (answered? expected (post-rename! context token absent attempted)) (str label ": alvo ausente"))
    (check (and (= current (realm-name target)) (nil? (realm-name absent))) (str label ": nomes intactos"))
    (check (= before (untouched master target)) (str label ": mandato, sessões e gerações intactos"))))

(defn- revoke-console-access!
  "Retira, sem commit, só o acesso do titular ao console."
  [{:keys [master application holder]} tx]
  (let [revoked (access/write! tx master application (:user-id holder) "revoke" (UUID/randomUUID))]
    (require! (and (:changed revoked) (not (:granted revoked))) "o acesso vigente foi revogado sem commit")))

(defn- console-grant-decides!
  "Sem o grant, o titular forte é recusado; com ele de volta, o mesmo token troca."
  [{:keys [admin]} {:keys [master application holder] :as context} {:keys [target absent]}]
  (let [token (:token holder)
        original (realm-name target)
        new-name (str "Renomeado " (UUID/randomUUID))
        before (untouched master target)]
    (testing "revogado só o acesso ao console, com mandato e sessão forte vigentes"
      (require! (answered? forbidden (post-behind! context target new-name "do revogador"
                                                   #(revoke-console-access! context %)))
                "alvo existente: 403 depois da revogação confirmada")
      (require! (answered? forbidden (post-rename! context token absent new-name)) "alvo ausente: o mesmo 403")
      (check (and (= original (realm-name target)) (nil? (realm-name absent))) "nome intacto, ausente não criado")
      (check (= before (untouched master target)) "mesmo mandato, sessões com prazos e gerações"))
    (testing "grant reposto, o mesmo token"
      (require! (:changed (access/grant! admin (str master) (str application) (str (:user-id holder))))
                "o grant voltou")
      (authorized! context target new-name (renamed true) ["ok" true] "primeira troca: changed true")
      (require! (= new-name (realm-name target)) "o nome gravado é o pedido")
      (authorized! context target new-name (renamed false) ["ok" false] "repetição: changed false")
      (authorized! context absent new-name not-found ["not_found" false] "autorizado vê o alvo ausente: 404")
      (check (and (= new-name (realm-name target)) (nil? (realm-name absent))) "só o alvo mudou de nome")
      (check (= before (untouched master target)) "a troca não toca mandato, sessões nem gerações"))))

(defn- grant-and-factor-are-not-enough!
  "Outro administrador local com grant e sessão forte, e o titular em sessão só de senha."
  [{:keys [admin] :as world} {:keys [master application holder] :as context} targets]
  (testing "administrador local com grant ao console e sessão forte, sem mandato"
    (let [delegate (member! admin master "delegado")
          _ (auth/operator-write! admin master (:user-id delegate) "grant_admin")
          _ (require! (:changed (access/grant! admin (str master) (str application) (str (:user-id delegate))))
                      "o delegado recebeu o grant")
          factor (installation-policy/enroll! world delegate)
          token (installation-policy/strong-login! world delegate factor)]
      (require! (and (string? token) (only-session? delegate (:credential factor) token))
                "controle: o delegado entrou com fator")
      (refused-both! context token targets forbidden "sem mandato")))
  (testing "titular em sessão só de senha anterior à V032"
    (let [token (seed-password-session! holder)]
      (require! (= 1 (count (remove :mfa_credential_id (mfa/sessions holder))))
                "controle: há uma sessão sem fator do titular")
      (refused-both! context token targets forbidden "sessão sem fator"))))

(defn- cli-and-web-serialize!
  "A função SQL da CLI troca o nome sem commit. O POST do titular sobre o mesmo alvo espera atrás dela e grava
  depois."
  [{:keys [master events] :as context} {:keys [target]}]
  (testing "disputa entre a entrada da CLI e o POST pelo mesmo alvo"
    (let [before (untouched master target)
          original (realm-name target)
          cli-name (str "Pela CLI " (UUID/randomUUID))
          web-name (str "Pela web " (UUID/randomUUID))
          correlation (UUID/randomUUID)
          response (post-behind!
                    context target web-name "da CLI"
                    (fn [tx]
                      (require! (= [{:id target :display_name cli-name}]
                                   (delegation/query tx (str "SELECT id, display_name FROM "
                                                             "idp_installation.rename_realm(?::uuid, ?::text, ?::uuid)")
                                                     target cli-name correlation))
                                "a CLI trocou o nome sem commit")
                      (require! (= original (realm-name target)) "fora da transação o nome ainda é o anterior")))]
      (require! (answered? (renamed true) response) "o POST grava depois da CLI: changed true")
      (swap! events conj (cli-event correlation target) (web-event context response target "ok" true))
      (check (= web-name (realm-name target)) "o nome final é o do POST")
      (check (= before (untouched master target)) "disputa: mandato, sessões com prazos e gerações intactos")
      (check (= @events (trail)) "trilha: uma linha por ação autorizada, na ordem, e nenhuma outra"))))

(defn- prove!
  [{:keys [admin runtime master-id holder] :as world}]
  (let [master (:realm-id holder)
        application (:console_application_id
                     (first (it/independent-query
                             "SELECT console_application_id FROM idp_installation.master WHERE id = ?" master-id)))
        target (:id (realms/create! admin (str "Alvo " (UUID/randomUUID))))
        resident (member! admin target "residente")
        _ (require! (string? (issue! runtime resident (proven runtime resident))) "controle: o realm alvo tem sessão")
        context {:app (server/handler runtime origin true) :master master :application application
                 :holder holder :seen (atom []) :events (atom [])}
        targets {:target target :absent (UUID/randomUUID)}
        master-name (realm-name master)]
    (console-grant-decides! world context targets)
    (grant-and-factor-are-not-enough! world context targets)
    (cli-and-web-serialize! context targets)
    (testing "retirado o mandato depois do sucesso, a sessão antiga deixa de valer"
      (require! (= [{:realm_id master :user_id (:user-id holder) :mfa_credential_id (:credential holder)
                     :vigente true}]
                   (token-session (:token holder)))
                "controle: a sessão forte do token está vigente antes da retirada")
      (require! (:changed (installation/revoke! admin master-id)) "o mandato foi retirado")
      (require! (empty? (token-session (:token holder))) "a retirada apagou a sessão do token")
      (refused-both! context (:token holder) targets unauthenticated "sessão anterior à retirada"))
    (check (= @(:events context) (trail)) "trilha final: nenhum pedido sem autoridade deixou linha")
    (check (= master-name (realm-name master)) "o realm master não mudou de nome")
    (check (= (count @(:seen context)) (count (set @(:seen context)))) "cada pedido teve correlação própria")))

(deftest rename-authority-comes-from-the-mandate-and-not-from-the-console-grant
  (safely #(installation-policy/with-installation prove!)))

;; Recência na renomeação web (V036).

(def ^:private console "https://console.example.test/callback")
(def ^:private reauthentication [403 {"error" {"code" "reauthentication_required"}}])
(def ^:private alien-rejected {:code :mfa-policy-rejected :state "not_applied"})
(def ^:private window-ms 300000)

(defn- seed-strong-session!
  "Sessão forte sintética do titular e do fator real, com a abertura e o prazo ocioso a tantos minutos do relógio do
  banco (negativo é passado). Escrita de manutenção pelo superusuário da fixture, como a de senha. Devolve o token."
  [{:keys [realm-id user-id credential]} opened idle]
  (let [token (mfa/new-token)]
    (with-open [root (delegation/superuser)]
      (jdbc/execute-one! root [(str "INSERT INTO public.realm_sessions (token_hash, realm_id, user_id, "
                                    "mfa_credential_id, created_at, idle_expires_at, absolute_expires_at) "
                                    "VALUES (?, ?, ?, ?, now() + make_interval(mins => ?), "
                                    "now() + make_interval(mins => ?), now() + interval '8 hours')")
                               (it/token-hash token) realm-id user-id credential (int opened) (int idle)]))
    token))

(defn- age!
  "Recoloca a abertura da sessão a age-ms do relógio do banco. Só a fixture muda created_at."
  [token age-ms]
  (with-open [root (delegation/superuser)]
    (require! (= 1 (:next.jdbc/update-count
                    (jdbc/execute-one! root [(str "UPDATE public.realm_sessions SET created_at = clock_timestamp() - "
                                                  "make_interval(secs => ?) WHERE token_hash = ?")
                                             (/ age-ms 1000.0) (it/token-hash token)])))
              "a fixture ajustou a abertura de uma sessão")))

(defn- window-state
  "Pelo relógio do banco: abertura dentro dos cinco minutos e os dois prazos da sessão vivos."
  [connectable token]
  (first (delegation/query
          connectable
          (str "SELECT created_at <= clock_timestamp() AND clock_timestamp() < created_at + interval '5 minutes' "
               "AS recente, idle_expires_at > clock_timestamp() AND absolute_expires_at > clock_timestamp() AS vigente "
               "FROM public.realm_sessions WHERE token_hash = ?")
          (it/token-hash token))))

(defn- deadlines [token]
  (first (it/independent-query "SELECT created_at, idle_expires_at FROM public.realm_sessions WHERE token_hash = ?"
                               (it/token-hash token))))

(defn- lock-target-row! [tx target]
  (require! (= 1 (count (delegation/query tx "SELECT id FROM public.realms WHERE id = ? FOR NO KEY UPDATE" target)))
            "a linha do alvo está presa"))

(defn- row-waiters
  "Os logins parados atrás de holder-pid dentro de idp_api.rename_realm, à espera da linha: transactionid ou tuple, não
  trava consultiva. Desiste se o pedido responder ou no prazo, menor que o que falta para o limite."
  [observer holder-pid attempt]
  (let [deadline (+ (System/nanoTime) 1000000000)]
    (loop []
      (let [found (mapv :login (delegation/query
                                observer
                                (str "SELECT usename::text AS login FROM pg_stat_activity "
                                     "WHERE datname = current_database() AND wait_event_type = 'Lock' "
                                     "AND wait_event IN ('transactionid', 'tuple') "
                                     "AND query LIKE '%idp_api.rename_realm%' AND ? = ANY(pg_blocking_pids(pid))")
                                holder-pid))]
        (if (or (seq found) (realized? attempt) (< deadline (System/nanoTime)))
          found
          (do (Thread/sleep 10) (recur)))))))

(defn- lapsed?
  "Espera, com prazo, o relógio do banco passar dos cinco minutos da sessão."
  [observer token]
  (let [deadline (+ (System/nanoTime) 3000000000)]
    (loop []
      (cond
        (false? (:recente (window-state observer token))) true
        (< deadline (System/nanoTime)) false
        :else (do (Thread/sleep 10) (recur))))))

(defn- post-across-limit!
  "Outra transação segura a linha do alvo. O POST entra com a sessão ainda recente, espera essa linha e só é liberado
  depois que o relógio do banco passa dos cinco minutos. Devolve a resposta."
  [{:keys [holder] :as context} target new-name]
  (let [token (:token holder)
        attempt (atom nil)]
    (try
      (with-open [^Connection observer (delegation/superuser)
                  ^Connection holding (delegation/superuser)]
        (.setNetworkTimeout observer direct-executor 15000)
        (.setNetworkTimeout holding direct-executor 15000)
        (jdbc/with-transaction [tx holding {:isolation :read-committed}]
          (let [pid (:pid (first (delegation/query tx "SELECT pg_backend_pid() AS pid")))]
            (lock-target-row! tx target)
            (reset! attempt (future
                              (try (post-rename! context token target new-name)
                                   (catch Throwable failure {:failure (.getSimpleName (class failure))}))))
            (require! (= [(System/getProperty "IDP_RUNTIME_DATABASE_USER")] (row-waiters observer pid @attempt))
                      "o pedido espera a linha do alvo")
            (require! (= {:recente true :vigente true} (window-state observer token))
                      "a espera começou dentro dos cinco minutos")
            (require! (lapsed? observer token) "o limite passou com o pedido ainda na espera")
            (require! (not (realized? @attempt)) "sem resposta enquanto a linha está presa")
            (require! (= {:recente false :vigente true} (window-state observer token))
                      "venceu só a recência: os dois prazos da sessão seguem vivos"))))
      (settled @attempt)
      (finally
        (when-let [task @attempt]
          (when-not (finished? task)
            (future-cancel task)))))))

(defn- post-behind-activation!
  "post-behind! com a linha do alvo presa por uma terceira conexão durante toda a espera. A resposta tem de sair com a
  linha ainda presa: quem recusa é a leitura que segue as travas da instalação e dos realms, não a que segue a espera
  pela linha. A transação que prende a linha termina em qualquer saída."
  [context target new-name hold!]
  (with-open [^Connection occupying (delegation/superuser)]
    (.setNetworkTimeout occupying direct-executor 15000)
    (jdbc/with-transaction [tx occupying {:isolation :read-committed}]
      (lock-target-row! tx target)
      (let [response (post-behind! context target new-name "da ativação" hold!)]
        (require! (empty? (it/independent-query
                           "SELECT id FROM public.realms WHERE id = ? FOR NO KEY UPDATE SKIP LOCKED" target))
                  "a resposta saiu com a linha do alvo ainda presa")
        response))))

(defn- rename-policy!
  "mfa policy rename_realm pelo comando real. Devolve os dados do comando ou, na recusa, código e estado."
  [target requirement]
  (try (cli/execute ["mfa" "policy" "rename_realm" (str target) requirement])
       (catch clojure.lang.ExceptionInfo exception
         (select-keys (ex-data exception) [:code :state]))))

(defn- rule-events []
  (it/independent-query
   (str "SELECT target_id, result, required, changed, sessions_removed, correlation "
        "FROM idp_installation.login_policy_events WHERE scope = 'rename_realm' ORDER BY event_id")))

(defn- rule-event [target result required changed]
  {:target_id target :result result :required required :changed changed :sessions_removed 0})

(defn- applied!
  "A troca de regra aplicada pelo comando, sem sessão retirada, com o evento da mesma correlação."
  [target requirement label]
  (let [required (= "require" requirement)
        result (rename-policy! target requirement)]
    (require! (= {:state "applied" :scope "rename_realm" :target target :policy_required required
                  :policy_changed true :sessions_removed 0}
                 (dissoc result :correlation))
              label)
    (check (= (assoc (rule-event target "applied" required true) :correlation (:correlation result))
              (last (rule-events)))
           (str label ": evento correlacionado"))))

(defn- renames!
  "Troca aceita para um nome novo, gravado e com a linha da trilha anotada."
  [context target label]
  (let [new-name (str "Renomeado " (UUID/randomUUID))]
    (authorized! context target new-name (renamed true) ["ok" true] label)
    (require! (= new-name (realm-name target)) (str label ": nome gravado"))))

(defn- with-unused-code
  "A master de with-installation sem o login forte do titular: o código de enroll! fica por consumir para o login novo.
  Chama run com :admin, :runtime, :verifier, :master-id, :application, :holder (conta e :credential) e :factor."
  [run]
  (installation-policy/with-exclusive-database
    (fn []
      (with-open [admin (db/datasource :admin)
                  runtime (db/datasource :runtime)]
        (let [verifier (pool/open! runtime nil (mfa-env))]
          (try
            (let [realm-id (:id (realms/create! admin (str "Master " (UUID/randomUUID))))
                  realm (str realm-id)
                  holder (member! admin realm-id "titular")
                  user (str (:user-id holder))
                  application (str (:id (applications/create! admin realm "Console dedicado" user)))
                  client (str (:id (clients/create! admin realm application console)))
                  _ (access/grant! admin realm application user)
                  master-id (:master_id (installation/initialize! admin realm application client console
                                                                  (:user-id holder)))
                  world {:admin admin :runtime runtime :verifier verifier}
                  factor (installation-policy/enroll! world holder)]
              (run (assoc world :master-id master-id :application application :factor factor
                          :holder (assoc holder :credential (:credential factor)))))
            (finally (pool/close! verifier))))))))

(defn- prove-recency!
  [{:keys [admin runtime master-id application holder factor] :as world}]
  (let [master (:realm-id holder)
        old (seed-strong-session! holder -60 10)
        password (seed-password-session! holder)
        expired (seed-strong-session! holder -60 -1)
        target (:id (realms/create! admin (str "Alvo " (UUID/randomUUID))))
        targets {:target target :absent (UUID/randomUUID)}
        context {:app (server/handler runtime origin true) :master master :application application
                 :holder (assoc holder :token old) :seen (atom []) :events (atom [])}
        events (:events context)
        strong [{:realm_id master :user_id (:user-id holder) :mfa_credential_id (:credential holder) :vigente true}]
        master-name (realm-name master)]
    (testing "sem a regra, sessão forte aberta há uma hora troca"
      (renames! context target "controle sem regra"))
    (testing "id da master e realm que não é a origem não ligam a regra"
      (require! (not= master master-id) "controle: o id da master não é o realm de origem")
      (require! (= alien-rejected (rename-policy! master-id "require")) "id da master: recusa confirmada")
      (require! (= alien-rejected (rename-policy! target "require")) "realm alheio: recusa confirmada")
      (renames! context target "depois das recusas, a mesma sessão ainda troca"))
    ;; Daqui ao login novo nada espera passo: o código guardado só vale no passo dele e no seguinte.
    (testing "aperto no realm de origem, contra sessão anterior à regra"
      (applied! master "require" "regra ligada")
      (check (and (= strong (token-session old)) (= 1 (count (token-session password))))
             "o aperto não retirou sessão")
      (require! (= [{:rename_status "reauthentication_required" :name_changed false}]
                   (delegation/query runtime
                                     (str "SELECT rename_status, name_changed "
                                          "FROM idp_api.rename_realm(?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)")
                                     master target (str "Direto " (UUID/randomUUID)) old (UUID/randomUUID)))
                "SQL: reauthentication_required, sem mudança")
      (refused-both! context old targets reauthentication "fora dos cinco minutos")
      (check (= @events (trail)) "as recusas não deixaram linha na trilha de nomes"))
    (testing "recência que vence durante a espera pela linha do alvo"
      (age! old (- window-ms 1500))
      (let [before (untouched master target)
            current (realm-name target)
            response (post-across-limit! context target (str "Na espera " (UUID/randomUUID)))]
        (require! (answered? reauthentication response) "403 reauthentication_required depois da espera")
        (check (= current (realm-name target)) "o nome não mudou")
        (check (= before (untouched master target)) "mandato, sessões e gerações intactos")
        (check (= @events (trail)) "nenhuma linha de rename"))
      (refused-both! context old targets reauthentication "recém-vencida"))
    (testing "login novo por senha e TOTP, com código ainda não usado"
      (require! (<= (:step (first (it/independent-query
                                   "SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint AS step")))
                    (inc (:step factor)))
                "controle: o código guardado ainda está na janela do banco")
      (let [fresh (installation-policy/strong-login! world holder factor)]
        (require! (and (string? fresh) (not= old fresh)) "sessão nova distinta")
        (require! (= strong (token-session fresh)) "a sessão nova é forte e vigente")
        (renames! (assoc-in context [:holder :token] fresh) target "sessão nova: uma troca")
        (check (= @events (trail)) "um só evento para a ação refeita, sem reenvio das recusadas"))
      (require! (= strong (token-session old)) "a sessão antiga segue vigente")
      (refused-both! context old targets reauthentication "antiga depois do login novo"))
    (testing "o toque renova o prazo ocioso e não a abertura"
      (let [before (deadlines old)]
        (require! (= (:user-id holder) (:id (auth/session-user runtime master old))) "session-user reconhece a antiga")
        (let [after (deadlines old)]
          (check (pos? (compare (:idle_expires_at after) (:idle_expires_at before))) "prazo ocioso renovado")
          (check (= (:created_at before) (:created_at after)) "abertura intacta")))
      (refused-both! context old targets reauthentication "tocada"))
    (testing "sessão anterior à regra, aberta há quatro minutos: várias ações na janela"
      (age! old 240000)
      (renames! context target "primeira na janela")
      (renames! context target "segunda na janela")
      (age! old 3600000))
    (testing "sessão e autoridade são conferidas antes da recência"
      (refused-both! context password targets forbidden "sem fator, com a regra")
      (refused-both! context expired targets unauthenticated "vencida, com a regra")
      (require! (:changed (access/revoke! admin (str master) application (str (:user-id holder)))) "acesso retirado")
      (refused-both! context old targets forbidden "sem acesso ao console, com a regra")
      (require! (:changed (access/grant! admin (str master) application (str (:user-id holder)))) "acesso reposto")
      (refused-both! context old targets reauthentication "acesso reposto"))
    (testing "relax volta à V034, que continua exigindo o fator"
      (applied! master "relax" "regra desligada")
      (renames! context target "a sessão antiga volta a trocar")
      (refused-both! context password targets forbidden "sem fator, depois do relax"))
    (testing "ativação confirmada enquanto o pedido espera, com a linha do alvo presa"
      (let [before (untouched master target)
            current (realm-name target)
            response (post-behind-activation!
                      context target (str "Na ativação " (UUID/randomUUID))
                      (fn [tx]
                        (require! (= (answer "applied" true 0) (set-policy! tx "rename_realm" master true))
                                  "regra ligada sem commit")))]
        (require! (answered? reauthentication response) "o pedido relê a regra recém-ligada antes da linha do alvo")
        (check (= current (realm-name target)) "o nome não mudou")
        (check (= before (untouched master target)) "mandato, sessões e gerações intactos")))
    (check (= @events (trail)) "trilha final: uma linha por troca aceita e nenhuma das recusas")
    (check (= [(rule-event master-id "rejected" true false)
               (rule-event target "rejected" true false)
               (rule-event master "applied" true true)
               (rule-event master "applied" false true)
               (rule-event master "applied" true true)]
              (mapv #(dissoc % :correlation) (rule-events)))
           "eventos da regra, na ordem e sem sessão retirada")
    (check (= master-name (realm-name master)) "o realm master não mudou de nome")
    (check (= (count @(:seen context)) (count (set @(:seen context)))) "cada pedido teve correlação própria")))

(deftest rename-recency-refuses-only-the-web-rename-and-keeps-the-session
  (safely #(with-unused-code prove-recency!)))
