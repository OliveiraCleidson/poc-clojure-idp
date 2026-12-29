(ns poc-idp.invitation-test
  "ACC-04: convite do operador e aceite pela sessão do destinatário, no handler real. Usa o mesmo contêiner e
  as mesmas fixtures da integração."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.application-test :as app-test]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.util UUID]))

(def ^:private mutation {:csrf "synthetic-csrf" :csrf-header "synthetic-csrf" :request-origin d/origin})

(defn- accept
  "Pede o aceite ao handler. options substitui o que a requisição legítima levaria."
  ([app realm token invitation] (accept app realm token invitation mutation))
  ([app realm token invitation {:keys [csrf csrf-header request-origin method] :or {method :post}}]
   (let [cookies (cond-> []
                   token (conj (str "idp_session_" realm "=" token))
                   csrf (conj (str "idp_csrf_" realm "=" csrf)))
         response (app {:request-method method
                        :uri (str "/realms/" realm "/invitations/" invitation "/accept")
                        :headers (cond-> {}
                                   (seq cookies) (assoc "cookie" (str/join "; " cookies))
                                   request-origin (assoc "origin" request-origin)
                                   csrf-header (assoc "x-csrf-token" csrf-header))})]
     (cond-> response
       (str/starts-with? (get-in response [:headers "content-type"] "") "application/json")
       (assoc :json (json/read-str (:body response)))))))

(defn- public [response]
  (select-keys response [:status :body]))

(defn- error-code [response]
  [(:status response) (get-in response [:json "error" "code"])])

(defn- runtime-datasource
  "Conexões do runtime sem os prazos do pool: a espera pela trava não vira timeout durante o ensaio."
  []
  (jdbc/get-datasource {:jdbcUrl (System/getProperty "IDP_RUNTIME_DATABASE_URL")
                        :user (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                        :password (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")}))

(defn- world!
  "Realm A com duas contas e duas aplicações; realm B com uma conta e uma aplicação. Todas com sessão."
  [admin-ds runtime-ds label]
  (let [realm! #(str (:id (realms/create! admin-ds (str label " " % " " (UUID/randomUUID)))))
        a (realm! "A")
        b (realm! "B")
        person! (fn [realm person]
                  (let [account (d/account! admin-ds (parse-uuid realm) person)]
                    (assoc account :user (str (:id account)) :token (d/login runtime-ds account))))
        ana (person! a "ana")
        carla (person! b "carla")
        application! (fn [realm name owner]
                       (str (:id (applications/create! admin-ds realm name (:user owner)))))]
    {:a a :b b :ana ana :bruno (person! a "bruno") :carla carla
     :portal (application! a "Portal" ana)
     :painel (application! a "Painel" ana)
     :externa (application! b "Externa" carla)}))

(defn- invite! [admin-ds realm application {:keys [user]}]
  (str (:invitation_id (access/invite! admin-ds realm application user))))

(defn- events [realm]
  (it/independent-query "SELECT application_id, user_id, action, changed, actor_role, connection_role, correlation, invitation_id FROM application_access_events WHERE realm_id = ? ORDER BY id"
                        (parse-uuid realm)))

(defn- granted [admin-ds realm application {:keys [user]}]
  (:effective (access/get-access admin-ds realm application user)))

(defn- account-state [realm {:keys [user]}]
  (app-test/authority (parse-uuid realm) (parse-uuid user)))

(deftest operator-invites-and-only-the-recipient-session-accepts-once
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana bruno portal painel]} (world! admin-ds runtime-ds "Convite")
          app (server/handler runtime-ds d/origin false)
          before (mapv (partial account-state a) [ana bruno])
          issued (it/cli-with it/alternative-operator "access" "invite" a portal (:user ana))
          data (get-in issued [:json "data"])
          invitation (get data "invitation_id")
          correlation (parse-uuid (get data "correlation"))]
      (testing "a emissão registra destinatário, emissor, correlação, marca e prazo pelo banco"
        (is (= 0 (:status issued)) (:stderr issued))
        (is (= {"realm_id" a "application_id" portal "user_id" (:user ana)}
               (select-keys data ["realm_id" "application_id" "user_id"])))
        (is (= (get data "correlation") (get-in issued [:json "correlation"])))
        (is (= [{:access_mark 0 :actor_role "idp_cli_operator" :connection_role "idp_cli_operator"
                 :correlation correlation :ttl true}]
               (it/independent-query "SELECT access_mark, actor_role, connection_role, correlation, expires_at - created_at = interval '72 hours' AS ttl FROM application_invitations WHERE id = ?"
                                     (parse-uuid invitation))))
        (is (= (java.time.Instant/parse (get data "expires_at"))
               (.toInstant ^java.sql.Timestamp (:expires_at (first (it/independent-query "SELECT expires_at FROM application_invitations WHERE id = ?" (parse-uuid invitation)))))))
        (is (false? (granted admin-ds a portal ana)) "convidar não concede")
        (is (= [] (events a))))
      (testing "o destinatário aceita: concessão, consumo e auditoria num registro"
        (let [response (accept app a (:token ana) invitation)
              request-correlation (get-in response [:headers "x-correlation-id"])]
          (is (= 200 (:status response)) (:body response))
          (is (= "no-store" (get-in response [:headers "cache-control"])))
          (is (= {"realm_id" a "application_id" portal "user_id" (:user ana) "granted" true "changed" true
                  "correlation" request-correlation}
                 (:json response)))
          (is (= [{:application_id (parse-uuid portal) :user_id (parse-uuid (:user ana)) :action "grant" :changed true
                   :actor_role "idp_runtime" :connection_role "idp_runtime"
                   :correlation (parse-uuid request-correlation) :invitation_id (parse-uuid invitation)}]
                 (events a)))))
      (testing "só o trio convidado muda; conta e sessões seguem como estavam"
        (is (true? (granted admin-ds a portal ana)))
        (is (false? (granted admin-ds a painel ana)))
        (is (false? (granted admin-ds a portal bruno)))
        (is (= before (mapv (partial account-state a) [ana bruno])))
        (is (some? (auth/session-user runtime-ds a (:token ana)))))
      (testing "repetir responde como convite inexistente e não grava outro evento"
        (let [reference (accept app a (:token ana) (str (UUID/randomUUID)))]
          (is (= [404 "not_found"] (error-code reference)))
          (is (= (public reference) (public (accept app a (:token ana) invitation))))
          (is (= 1 (count (events a)))))))))

(deftest acceptance-refusals-are-indistinguishable-and-leave-no-effect
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a b ana bruno carla portal painel externa]} (world! admin-ds runtime-ds "Recusa")
          app (server/handler runtime-ds d/origin false)
          invitation (invite! admin-ds a portal ana)
          foreign (invite! admin-ds b externa carla)
          expired (invite! admin-ds a painel ana)
          _ (it/independent-query "UPDATE application_invitations SET (created_at, expires_at) = (SELECT t, t + interval '72 hours' FROM (SELECT clock_timestamp() - interval '72 hours 1 second' AS t) s) WHERE id = ?"
                                  (parse-uuid expired))
          before [(account-state a ana) (account-state a bruno) (account-state b carla)]
          reference (accept app a (:token ana) (str (UUID/randomUUID)))]
      (testing "outra conta, outro realm, vencido e malformado respondem como inexistente"
        (is (= [404 "not_found"] (error-code reference)))
        (doseq [[label realm token target] [["outra conta do mesmo realm" a (:token bruno) invitation]
                                            ["conta de outro realm, na rota dela" b (:token carla) invitation]
                                            ["convite de outro realm" a (:token ana) foreign]
                                            ["convite vencido" a (:token ana) expired]
                                            ["não é UUID" a (:token ana) "nao-e-uuid"]]]
          (let [response (accept app realm token target)]
            (is (= (public reference) (public response)) label)
            (is (= "no-store" (get-in response [:headers "cache-control"])) label)))
        (is (= (public reference) (public (accept app (str (UUID/randomUUID)) (:token ana) invitation))) "realm ausente")
        (is (= (public reference) (public (accept app a (:token ana) invitation (assoc mutation :method :get)))) "GET"))
      (testing "sem sessão válida do realm da rota: 401, sem revelar o convite"
        (let [stored (:hash (first (it/independent-query "SELECT encode(token_hash, 'hex') AS hash FROM realm_sessions WHERE realm_id = ? AND user_id = ?"
                                                         (parse-uuid a) (parse-uuid (:user ana)))))]
          (doseq [[label realm token] [["sem cookie" a nil]
                                       ["hash armazenado" a stored]
                                       ["token inventado" a (str/join (repeat 43 "A"))]
                                       ["sessão de B em A" a (:token carla)]
                                       ["sessão de A em B" b (:token ana)]]
                  target [invitation (str (UUID/randomUUID))]]
            (is (= [401 "unauthenticated"] (error-code (accept app realm token target))) label))))
      (testing "Origin e CSRF como na API administrativa"
        (doseq [[label options] [["sem origin" (dissoc mutation :request-origin)]
                                 ["outra origem" (assoc mutation :request-origin "http://evil.example")]
                                 ["origem null" (assoc mutation :request-origin "null")]
                                 ["sem cookie csrf" (dissoc mutation :csrf)]
                                 ["sem cabeçalho" (dissoc mutation :csrf-header)]
                                 ["divergente" (assoc mutation :csrf-header "outro")]
                                 ["ambos vazios" (assoc mutation :csrf "" :csrf-header "")]
                                 ["só espaços" (assoc mutation :csrf "   " :csrf-header "   ")]]]
          (is (= [403 "request_rejected"] (error-code (accept app a (:token ana) invitation options))) label)))
      (is (= [] (events a)) "nenhuma recusa grava")
      (is (= [] (events b)))
      (is (= before [(account-state a ana) (account-state a bruno) (account-state b carla)]))
      (testing "os convites alcançados pelas recusas continuam válidos para o destinatário"
        (is (= 200 (:status (accept app a (:token ana) invitation))))
        (is (= 200 (:status (accept app b (:token carla) foreign))))))))

(deftest suspension-and-realm-deactivation-close-the-acceptance
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana portal]} (world! admin-ds runtime-ds "Desativação")
          app (server/handler runtime-ds d/origin false)
          invitation (invite! admin-ds a portal ana)]
      (testing "conta suspensa: sem sessão, sem convite novo"
        (auth/operator-write! admin-ds a (:user ana) "suspend")
        (is (= [401 "unauthenticated"] (error-code (accept app a (:token ana) invitation))))
        (is (= :account-unavailable
               (try (invite! admin-ds a portal ana) nil
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
        (auth/operator-write! admin-ds a (:user ana) "reactivate"))
      (testing "realm desativado"
        (let [token (d/login runtime-ds ana)]
          (realms/set-active! admin-ds a false)
          (is (= [401 "unauthenticated"] (error-code (accept app a token invitation))))
          (it/denied-without-data (it/cli "access" "invite" a portal (:user ana)) "realm_unavailable" a portal)
          (realms/set-active! admin-ds a true)))
      (is (= [] (events a)))
      (is (= 200 (:status (accept app a (d/login runtime-ds ana) invitation)))))))

(deftest invitation-is-refused-for-foreign-scope-and-operators-without-membership
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana carla portal externa]} (world! admin-ds runtime-ds "Emissão")
          count-invitations #(it/independent-query "SELECT count(*) AS total FROM application_invitations")
          before (count-invitations)]
      (it/denied-without-data (it/cli-with it/grants-without-membership "access" "invite" a portal (:user ana))
                              "operator_required" a portal (:user ana))
      (doseq [[application account] [[externa (:user ana)]
                                     [portal (:user carla)]
                                     [portal (str (UUID/randomUUID))]
                                     [(str (UUID/randomUUID)) (:user ana)]]]
        (it/denied-without-data (it/cli "access" "invite" a application account) "not_found" application account))
      (is (= before (count-invitations))))))

(deftest revocation-after-the-invitation-cancels-it-even-without-change
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana bruno portal painel]} (world! admin-ds runtime-ds "Revogação")
          app (server/handler runtime-ds d/origin false)
          first-invitation (invite! admin-ds a portal ana)
          reference (accept app a (:token ana) (str (UUID/randomUUID)))]
      (testing "revogar quem ainda não tem acesso já anula o convite, e conceder depois não o devolve"
        (is (false? (:changed (access/revoke! admin-ds a portal (:user ana)))))
        (is (= (public reference) (public (accept app a (:token ana) first-invitation))))
        (access/grant! admin-ds a portal (:user ana))
        (is (= (public reference) (public (accept app a (:token ana) first-invitation))))
        (is (= ["revoke" "grant"] (mapv :action (events a)))))
      (testing "um convite novo vale e é consumido uma vez mesmo com o acesso já concedido"
        (let [second-invitation (invite! admin-ds a portal ana)
              response (accept app a (:token ana) second-invitation)]
          (is (= [200 true false] [(:status response) (get-in response [:json "granted"]) (get-in response [:json "changed"])]))
          (is (= [false (parse-uuid second-invitation)] ((juxt :changed :invitation_id) (last (events a)))))
          (is (= (public reference) (public (accept app a (:token ana) second-invitation))))
          (is (= 3 (count (events a))))))
      (testing "revogação anterior ao convite ou de outro trio não o afeta"
        (access/revoke! admin-ds a painel (:user ana))
        (let [invitation (invite! admin-ds a painel ana)]
          (access/revoke! admin-ds a portal (:user ana))
          (access/revoke! admin-ds a painel (:user bruno))
          (let [response (accept app a (:token ana) invitation)]
            (is (= [200 true] [(:status response) (get-in response [:json "changed"])]))))))))

(deftest acceptance-is-undone-when-the-event-insert-fails
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [a ana portal]} (world! admin-ds runtime-ds "Aceite sem auditoria")
          app (server/handler runtime-ds d/origin false)
          invitation (invite! admin-ds a portal ana)
          session #(it/independent-query "SELECT encode(token_hash, 'hex') AS token, last_seen_at, idle_expires_at FROM realm_sessions WHERE realm_id = ? ORDER BY 1"
                                         (parse-uuid a))
          before (session)]
      (try
        (jdbc/execute! migration-ds ["ALTER TABLE application_access_events ADD CONSTRAINT fixture_no_audit CHECK (FALSE) NOT VALID"])
        (let [response (accept app a (:token ana) invitation)]
          (is (= 503 (:status response)))
          (is (= "no-store" (get-in response [:headers "cache-control"]))))
        (is (= [] (events a)))
        (is (false? (granted admin-ds a portal ana)))
        (is (= before (session)))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE application_access_events DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (testing "o convite não foi consumido"
        (is (= 200 (:status (accept app a (:token ana) invitation))))
        (is (= 1 (count (events a))))))))

(defn- waiting
  "Quantos backends aguardam a trava consultiva atrás de holder-pid."
  [observer holder-pid]
  (:total (first (d/query observer "SELECT count(*) AS total FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))"
                          holder-pid))))

(defn- wait-until [condition]
  (let [deadline (+ (System/currentTimeMillis) 10000)]
    (loop []
      (cond (condition) true
            (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
            :else false))))

(defn- queued
  "Segura a trava do realm, enfileira os pedidos, roda before-release na transação que segura a trava e libera."
  [realm requests before-release]
  (with-open [holder (d/superuser)
              observer (d/superuser)]
    (.setAutoCommit holder false)
    (auth/lock-realm! holder (parse-uuid realm))
    (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
          results (mapv #(future (%)) requests)]
      (try
        (is (wait-until #(= (count requests) (waiting observer holder-pid))) "todos aguardam a trava do realm")
        (before-release holder observer)
        (.commit holder)
        (mapv #(it/await-signal! % 10000 "aceite enfileirado") results)
        (finally
          (.rollback holder)
          (run! future-cancel results))))))

(deftest concurrent-acceptances-record-a-single-event
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana portal]} (world! admin-ds runtime-ds "Aceite concorrente")
          app (server/handler (runtime-datasource) d/origin false)
          invitation (invite! admin-ds a portal ana)
          other-session (d/login runtime-ds ana)
          responses (queued a
                            [#(accept app a (:token ana) invitation) #(accept app a other-session invitation)]
                            (fn [_ _]))]
      (is (= [200 404] (sort (map :status responses))))
      (is (= [(parse-uuid invitation)] (mapv :invitation_id (events a))))
      (is (true? (granted admin-ds a portal ana))))))

(deftest acceptance-revalidates-after-the-realm-lock-wait
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [app (server/handler (runtime-datasource) d/origin false)
          wait-expiry (fn [observer sql id]
                        (let [valid? #(:valid (first (d/query observer sql id)))]
                          (is (true? (valid?)) "o pedido entrou na fila ainda dentro do prazo")
                          (is (wait-until #(not (valid?))) "o prazo venceu durante a espera")))
          attempt (fn [label prepare before-release expected]
                    (testing label
                      (let [{:keys [a ana portal] :as world} (world! admin-ds runtime-ds "Espera")
                            invitation (invite! admin-ds a portal ana)
                            context (assoc world :invitation invitation)]
                        (prepare context)
                        (is (= [expected]
                               (mapv :status (queued a [#(accept app a (:token ana) invitation)]
                                                     (fn [holder observer] (before-release context holder observer))))))
                        (is (not-any? :invitation_id (events a))))))]
      (attempt "convite vence na fila"
               (fn [{:keys [invitation]}]
                 (it/independent-query "UPDATE application_invitations SET (created_at, expires_at) = (SELECT t, t + interval '72 hours' FROM (SELECT clock_timestamp() - interval '72 hours' + interval '2 seconds' AS t) s) WHERE id = ?"
                                       (parse-uuid invitation)))
               (fn [{:keys [invitation]} _ observer]
                 (wait-expiry observer "SELECT expires_at > clock_timestamp() AS valid FROM application_invitations WHERE id = ?"
                              (parse-uuid invitation)))
               404)
      (doseq [column ["idle_expires_at" "absolute_expires_at"]]
        (attempt (str "sessão vence na fila por " column)
                 (fn [{:keys [ana]}]
                   (it/independent-query (str "UPDATE realm_sessions SET " column " = clock_timestamp() + interval '2 seconds' WHERE user_id = ?")
                                         (parse-uuid (:user ana))))
                 (fn [{:keys [ana]} _ observer]
                   (wait-expiry observer (str "SELECT " column " > clock_timestamp() AS valid FROM realm_sessions WHERE user_id = ?")
                                (parse-uuid (:user ana))))
                 401))
      (attempt "conta suspensa na fila"
               (fn [_])
               (fn [{:keys [a ana]} holder _]
                 (d/query holder "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, 'suspend', NULL, gen_random_uuid())"
                          (parse-uuid a) (parse-uuid (:user ana))))
               401)
      (attempt "acesso revogado na fila"
               (fn [_])
               (fn [{:keys [a ana portal]} holder _]
                 (access/write! holder (parse-uuid a) (parse-uuid portal) (parse-uuid (:user ana)) "revoke" (UUID/randomUUID)))
               404))))

(deftest acceptance-log-carries-no-invitation-or-credential
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana bruno portal]} (world! admin-ds runtime-ds "Sigilo")
          app (server/handler runtime-ds d/origin false)
          invitation (invite! admin-ds a portal ana)
          logged (fn [request]
                   (let [log (with-out-str (request))]
                     [log (json/read-str log)]))]
      (doseq [[label status csrf-match request]
              [["CSRF divergente" 403 false #(accept app a (:token ana) invitation (assoc mutation :csrf-header "outro"))]
               ["CSRF vazio" 403 false #(accept app a (:token ana) invitation (assoc mutation :csrf "" :csrf-header ""))]
               ["sem sessão" 401 true #(accept app a nil invitation)]
               ["outra conta" 404 true #(accept app a (:token bruno) invitation)]
               ["aceite" 200 true #(accept app a (:token ana) invitation)]]]
        (let [[log entry] (logged request)]
          (is (= ["http_request" status csrf-match true] (mapv entry ["event" "status" "csrf_match" "origin_match"])) label)
          (doseq [secret [invitation (:token ana) (:token bruno) "synthetic-csrf" (:email ana)]]
            (is (not (str/includes? log secret)) label)))))))

(deftest database-restricts-invitations-and-the-accept-function
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              runtime (d/connect "RUNTIME")
              root (d/superuser)]
    (let [{:keys [a ana bruno portal painel]} (world! admin-ds runtime-ds "Banco do convite")
          realm (parse-uuid a)
          invitation (parse-uuid (invite! admin-ds a portal ana))
          call "SELECT accept_status FROM idp_api.accept_invite(?::uuid, ?::uuid, ?::text, ?::uuid)"
          status (fn [connectable realm-id token]
                   (:accept_status (first (d/query connectable call realm-id invitation token (UUID/randomUUID)))))
          refused (fn [connection statements]
                    (doseq [statement statements]
                      (is (= "42501" (d/sql-state #(jdbc/execute! connection [statement]))) statement)))]
      (testing "o runtime só executa a função"
        (refused runtime ["SELECT id FROM application_invitations WHERE FALSE"
                          "INSERT INTO application_invitations (realm_id) SELECT realm_id FROM application_invitations WHERE FALSE"
                          "UPDATE application_invitations SET user_id = user_id WHERE FALSE"
                          "DELETE FROM application_invitations WHERE FALSE"
                          "SELECT id FROM application_access_events WHERE FALSE"
                          "INSERT INTO application_access_events (correlation) SELECT correlation FROM application_access_events WHERE FALSE"
                          "UPDATE application_access_events SET action = action WHERE FALSE"
                          "DELETE FROM application_access_events WHERE FALSE"]))
      (testing "o operador não consome convite, não escolhe emissor ou prazo e não executa o aceite"
        (refused operator (concat
                           (for [column ["id" "actor_role" "connection_role" "created_at" "expires_at"]]
                             (str "INSERT INTO application_invitations (" column ") SELECT " column " FROM application_invitations WHERE FALSE"))
                           ["INSERT INTO application_access_events (invitation_id) SELECT invitation_id FROM application_access_events WHERE FALSE"
                            "UPDATE application_invitations SET user_id = user_id WHERE FALSE"
                            "DELETE FROM application_invitations WHERE FALSE"]))
        (is (= "42501" (d/sql-state #(status operator realm (:token ana))))))
      (testing "isolamento, argumentos e token nulo"
        (doseq [level [java.sql.Connection/TRANSACTION_REPEATABLE_READ java.sql.Connection/TRANSACTION_SERIALIZABLE]]
          (with-open [connection (d/connect "RUNTIME")]
            (.setTransactionIsolation connection level)
            (is (= "25000" (d/sql-state #(status connection realm (:token ana)))))))
        (is (= "22023" (d/sql-state #(status runtime nil (:token ana)))))
        (is (= "session_invalid" (status runtime realm nil)) "nulo nunca é operador")
        (is (= "session_invalid" (status root realm nil)) "nem para superusuário"))
      (testing "o vínculo do consumo é preso ao trio, é único e só existe em concessão"
        (let [insert (fn [application account action]
                       (app-test/violation
                        #(jdbc/execute! root ["INSERT INTO application_access_events (realm_id, application_id, user_id, action, changed, correlation, invitation_id) VALUES (?, ?, ?, ?, TRUE, ?, ?)"
                                              realm (parse-uuid application) (parse-uuid (:user account)) action (UUID/randomUUID) invitation])))]
          (is (= ["23503" "application_access_events_invitation_fk"] (insert painel ana "grant")))
          (is (= ["23503" "application_access_events_invitation_fk"] (insert portal bruno "grant")))
          (is (= ["23514" "application_access_events_invitation_check"] (insert portal ana "revoke")))
          (is (= [] (events a)))
          (testing "ator é o papel assumido e a conexão é o login, como na V006"
            (jdbc/execute! root ["SET ROLE idp_runtime"])
            (is (= "ok" (status root realm (:token ana))))
            (jdbc/execute! root ["RESET ROLE"])
            (is (= [["idp_runtime" (System/getProperty "POC_IDP_SUPERUSER")]]
                   (mapv (juxt :actor_role :connection_role) (events a)))))
          (is (= ["23505" "application_access_events_invitation_unique"] (insert portal ana "grant"))))))))

;; V009 povoada, matriz de grants aplicada antes e depois da V010 e reaplicação com convites usado e pendente.
(deftest populated-v009-upgrades-and-reapplies-preserving-invitations
  (let [database "poc_idp_acc04_test"
        url #(str/replace (System/getProperty (str "IDP_" % "_DATABASE_URL")) "/poc_idp_local_test" (str "/" database))
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database)
                     (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" ""))]
    (with-open [superuser (d/superuser)]
      (jdbc/execute! superuser [(str "CREATE DATABASE " database)]))
    (try
      (with-open [root (d/superuser (url "ADMIN"))]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator, idp_runtime"
                           (fixture "api-bootstrap.sql")]]
          (jdbc/execute! root [statement]))
        (with-open [migrator (d/connect "MIGRATION" (url "MIGRATION"))
                    operator (d/connect "OPERATOR" (url "OPERATOR"))]
          (doseq [migration (take 9 migrations/migrations)]
            (jdbc/execute! migrator [(slurp (io/resource migration))]))
          (testing "a matriz continua aplicável ao schema anterior"
            (jdbc/execute! root [(fixture "grants.sql")]))
          (let [realm (str (UUID/randomUUID))
                user (str (UUID/randomUUID))
                token (str/join (repeat 43 "s"))]
            (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V009')" (parse-uuid realm)])
            (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'convidada@example.test', 'synthetic-hash')" (parse-uuid user) (parse-uuid realm)])
            (let [application (str (:id (applications/create! operator realm "Populada" user)))
                  _ (access/grant! operator realm application user)
                  _ (access/revoke! operator realm application user)
                  old-events #(d/query root "SELECT id, realm_id, application_id, user_id, action, changed, actor_role, connection_role, correlation, occurred_at FROM application_access_events ORDER BY id")
                  before-upgrade (old-events)]
              (is (:applied (migrations/migrate! migrator)))
              (jdbc/execute! root [(fixture "grants.sql")])
              (is (= before-upgrade (old-events)))
              (is (= [{:total 0}] (d/query root "SELECT count(invitation_id) AS total FROM application_access_events")))
              (jdbc/execute! root ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, now() + interval '5 minutes', now() + interval '1 hour')"
                                   (it/token-hash token) (parse-uuid realm) (parse-uuid user)])
              (with-open [runtime (d/connect "RUNTIME" (url "RUNTIME"))]
                (let [app (server/handler runtime d/origin false)
                      issue #(str (:invitation_id (access/invite! operator realm application user)))
                      used (issue)
                      pending (issue)
                      snapshot #(vector (d/query root "SELECT * FROM application_invitations ORDER BY created_at, id")
                                        (d/query root "SELECT * FROM application_access_events ORDER BY id")
                                        (d/query root "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                                        (d/query root "SELECT attrelid::regclass::text AS relation, attname::text, attacl::text FROM pg_attribute WHERE attacl IS NOT NULL ORDER BY 1, 2")
                                        (d/query root "SELECT relname::text, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1"))]
                  (is (= [{:access_mark (:id (last before-upgrade))}]
                         (d/query root "SELECT DISTINCT access_mark FROM application_invitations")))
                  (is (= 200 (:status (accept app realm token used))))
                  (let [before (snapshot)]
                    (is (:applied (migrations/migrate! migrator)))
                    (is (:applied (migrations/migrate! migrator)))
                    (jdbc/execute! root [(fixture "grants.sql")])
                    (is (= before (snapshot)) "convites, eventos, consumo e ACLs inalterados"))
                  (is (= 404 (:status (accept app realm token used))) "consumido continua consumido")
                  (is (= 200 (:status (accept app realm token pending))) "pendente continua válido")))))))
      (finally
        (with-open [superuser (d/superuser)]
          (jdbc/execute! superuser [(str "DROP DATABASE " database " WITH (FORCE)")]))))))
