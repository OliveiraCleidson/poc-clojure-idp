(ns poc-idp.delegation-test
  "V006: administrador fixo do realm (TEN-04, ID-09). Usa o mesmo contêiner e as mesmas fixtures da integração."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.list-realm-users-examples :as list-examples]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.sql Connection DriverManager SQLException]
           [java.util UUID]))

(def origin "http://127.0.0.1:8080")
(def ^:private rows {:builder-fn rs/as-unqualified-lower-maps})

(defn connect
  ([role] (connect role (System/getProperty (str "IDP_" role "_DATABASE_URL"))))
  ([role url]
   (DriverManager/getConnection url
                                (System/getProperty (str "IDP_" role "_DATABASE_USER"))
                                (System/getProperty (str "IDP_" role "_DATABASE_PASSWORD")))))

(defn superuser
  ([] (superuser (System/getProperty "IDP_ADMIN_DATABASE_URL")))
  ([url] (DriverManager/getConnection url (System/getProperty "POC_IDP_SUPERUSER")
                                      (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))))

(defn query [ds & sql-params]
  (jdbc/execute! ds (vec sql-params) rows))

(defn sql-state [f]
  (try (f) nil
       (catch SQLException exception (.getSQLState exception))))

(defn- refusal
  "Resultado de uma ação: o :outcome gravado ou o :code da recusa."
  [f]
  (try (:outcome (f))
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn account! [admin-ds realm label]
  (let [suffix (str (UUID/randomUUID))
        email (str label "-" realm "@example.test")
        password (str "Synthetic-" suffix "!")]
    {:realm realm :email email :password password
     :id (:id (auth/provision! admin-ds realm email (.toCharArray password)))}))

(defn- authenticate
  "Zera o limite de tentativas da conta sintética, que não está em teste aqui."
  [runtime-ds {:keys [realm email password]}]
  (it/independent-query "DELETE FROM login_attempts WHERE realm_id = ? AND email = ?" realm email)
  (auth/authenticate! runtime-ds realm email (.toCharArray ^String password)))

(defn login [runtime-ds {:keys [realm id] :as account}]
  (let [user (authenticate runtime-ds account)]
    (auth/issue-session! runtime-ds realm id (:session_epoch user) (:auth_epoch user))))

(defn- grant! [admin-ds {:keys [realm id]}]
  (auth/operator-write! admin-ds realm id "grant_admin"))

(defn- operator! [ds {:keys [realm id]} action]
  (auth/operator-write! ds realm id action))

(defn- delegate! [ds token {:keys [realm id]} action]
  (auth/delegated-write! ds realm token (str id) action (UUID/randomUUID)))

(defn- state [{:keys [realm id]}]
  (merge (it/account-state realm id)
         (first (it/independent-query
                 "SELECT suspension_protection AS protection, (SELECT count(*) FROM realm_administrators a WHERE a.realm_id = u.realm_id AND a.user_id = u.id) AS mandates FROM realm_users u WHERE u.realm_id = ? AND u.id = ?"
                 realm id))))

(defn- epoch [account]
  (get-in (state account) [:account :auth_epoch]))

(defn- last-event [{:keys [realm id]}]
  (last (it/independent-query "SELECT actor_user_id, actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? ORDER BY occurred_at"
                              realm id)))

(defn- request [app method realm path {:keys [token csrf csrf-header request-origin query-string headers]}]
  (let [cookies (cond-> []
                  token (conj (str "idp_session_" realm "=" token))
                  csrf (conj (str "idp_csrf_" realm "=" csrf)))
        response (app (cond-> {:request-method method
                               :uri (str "/realms/" realm "/admin/users" path)
                               :headers (cond-> (or headers {})
                                          (seq cookies) (assoc "cookie" (str/join "; " cookies))
                                          request-origin (assoc "origin" request-origin)
                                          csrf-header (assoc "x-csrf-token" csrf-header))}
                        query-string (assoc :query-string query-string)))]
    (cond-> response
      (str/starts-with? (get-in response [:headers "content-type"] "") "application/json")
      (assoc :json (json/read-str (:body response))))))

(defn- api-get
  ([app realm token] (api-get app realm token "" nil))
  ([app realm token path] (api-get app realm token path nil))
  ([app realm token path query-string]
   (request app :get realm path {:token token :query-string query-string})))

(def ^:private valid-mutation {:csrf "synthetic-csrf" :csrf-header "synthetic-csrf" :request-origin origin})

(defn api-post
  ([app realm token target action] (api-post app realm token target action valid-mutation))
  ([app realm token target action options]
   (request app :post realm (str "/" target "/" action) (assoc options :token token))))

(defn- error-code [response]
  [(:status response) (get-in response [:json "error" "code"])])

(defn- world! [admin-ds label]
  (let [suffix (str (UUID/randomUUID))
        realm-a (:id (realms/create! admin-ds (str label " A " suffix)))
        realm-b (:id (realms/create! admin-ds (str label " B " suffix)))
        world {:realm-a realm-a
               :realm-b realm-b
               :chief (account! admin-ds realm-a "chefe")
               :deputy (account! admin-ds realm-a "vice")
               :ana (account! admin-ds realm-a "ana")
               :bruno (account! admin-ds realm-a "bruno")
               :chief-b (account! admin-ds realm-b "chefe")
               ;; mesmo e-mail da ana de A, em outro realm
               :ana-b (let [password (str "Synthetic-b-" suffix "!")
                            email (str "ana-" realm-a "@example.test")]
                        {:realm realm-b :email email :password password
                         :id (:id (auth/provision! admin-ds realm-b email (.toCharArray password)))})}]
    (doseq [k [:chief :deputy :chief-b]]
      (grant! admin-ds (world k)))
    world))

(deftest delegated-reads-and-targets-are-confined-to-common-accounts-of-the-own-realm
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-a realm-b chief deputy ana bruno chief-b ana-b]} (world! admin-ds "Alcance")
          app (server/handler runtime-ds origin false)
          token (login runtime-ds chief)
          token-b (login runtime-ds chief-b)
          ana-token (login runtime-ds ana)
          ids (fn [response] (mapv #(get % "id") (get-in response [:json "users"])))
          page (fn [query-string] (api-get app realm-a token "" query-string))
          others [ana bruno chief deputy chief-b ana-b]
          before (mapv state others)]
      (list-examples/assert-examples! app runtime-ds realm-a token ana ana-token bruno)
      (testing "página, ordem estável, teto e total, inclusive página vazia"
        (let [all (page nil)]
          (is (= 200 (:status all)))
          (is (= [(str (:id ana)) (str (:id bruno))] (ids all)))
          (is (= [2 20 0] (mapv #(get-in all [:json %]) ["total" "limit" "offset"])))
          (is (= #{"id" "email" "active" "created_at"} (set (keys (first (get-in all [:json "users"])))))))
        (is (= [[(str (:id ana))] 2] [(ids (page "limit=1")) (get-in (page "limit=1") [:json "total"])]))
        (is (= [(str (:id bruno))] (ids (page "limit=1&offset=1"))))
        (is (= [[] 2] [(ids (page "offset=5")) (get-in (page "offset=5") [:json "total"])]))
        (is (= 100 (get-in (page "limit=100000") [:json "limit"])))
        (doseq [invalid ["limit=0" "limit=-1" "limit=x" "offset=-1" "limit=1&limit=2" "q=a&q=b"]]
          (is (= [400 "invalid_request"] (error-code (page invalid))) invalid)))
      (testing "pesquisa usa o mesmo alcance; mesmo e-mail em B não aparece"
        (let [listed (first (get-in (page "q=ANA-") [:json "users"]))
              detail (api-get app realm-a token (str "/" (:id ana)))
              user (get-in detail [:json "user"])]
          (is (= 200 (:status detail)) "GET de detalhe do próprio alvo autorizado")
          (is (= (str (:id ana)) (get user "id")) "o detalhe retorna o mesmo ID da pesquisa")
          (is (= (select-keys listed ["id" "email" "active" "created_at"])
                 (select-keys user ["id" "email" "active" "created_at"]))
              "os campos do detalhe preservam os valores retornados na lista")
          (is (= #{"id" "email" "active" "created_at"} (set (keys user)))
              "o detalhe não expõe campos adicionais"))
        (is (= [(str (:id ana))] (ids (page "q=ANA-"))))
        (is (= [] (ids (page "q=chefe"))))
        (is (= 0 (get-in (page "q=inexistente") [:json "total"])))
        (is (= 0 (get-in (page "q=%25") [:json "total"])) "curinga não amplia a pesquisa"))
      (testing "identidade, realm e privilégio enviados pelo cliente são ignorados"
        (let [forged (request app :get realm-a "" {:token token
                                                   :query-string (str "realm_id=" realm-b "&user_id=" (:id chief-b) "&role=operator")
                                                   :headers {"x-user-id" (str (:id chief-b))}})]
          (is (= [(str (:id ana)) (str (:id bruno))] (ids forged)))))
      (testing "ausente, de outro realm e administrativa são indistinguíveis, na leitura e na mutação"
        (let [absent (str (UUID/randomUUID))
              hidden [absent "nao-e-uuid" (str (:id ana-b)) (str (:id chief-b)) (str (:id chief)) (str (:id deputy))]
              reference (api-get app realm-a token (str "/" absent))]
          (is (= [404 "not_found"] (error-code reference)))
          (doseq [target hidden]
            (doseq [response [(api-get app realm-a token (str "/" target))
                              (api-post app realm-a token target "suspend")
                              (api-post app realm-a token target "reactivate")]]
              (is (= (select-keys reference [:status :body]) (select-keys response [:status :body])) target)))
          (is (= before (mapv state others)) "nenhum efeito, nem cruzado")))
      (testing "quem não é administrador deste realm não passa"
        (let [stored-hash (:token (first (it/independent-query "SELECT encode(token_hash, 'hex') AS token FROM realm_sessions WHERE realm_id = ? AND user_id = ?" realm-a (:id chief))))]
          (is (= [401 "unauthenticated"] (error-code (api-get app realm-a nil))))
          (is (= [403 "forbidden"] (error-code (api-get app realm-a ana-token))))
          (is (= [403 "forbidden"] (error-code (api-post app realm-a ana-token (:id bruno) "suspend"))))
          (doseq [[label realm credential] [["sessão de B em A" realm-a token-b]
                                            ["sessão de A em B" realm-b token]
                                            ["hash armazenado" realm-a stored-hash]
                                            ["token inventado" realm-a (str/join (repeat 43 "A"))]]]
            (is (= [401 "unauthenticated"] (error-code (api-get app realm credential))) label)
            (is (= [401 "unauthenticated"] (error-code (api-post app realm credential (:id ana) "suspend"))) label))
          (is (= before (mapv state others)))))
      (testing "Origin e CSRF nas mutações; GET não muda nada"
        (doseq [[label options] [["sem origin" (dissoc valid-mutation :request-origin)]
                                 ["outra origem" (assoc valid-mutation :request-origin "http://evil.example")]
                                 ["origem null" (assoc valid-mutation :request-origin "null")]
                                 ["sem cookie csrf" (dissoc valid-mutation :csrf)]
                                 ["sem cabeçalho" (dissoc valid-mutation :csrf-header)]
                                 ["divergente" (assoc valid-mutation :csrf-header "outro")]
                                 ["ambos vazios" (assoc valid-mutation :csrf "" :csrf-header "")]]]
          (is (= [403 "request_rejected"] (error-code (api-post app realm-a token (:id ana) "suspend" options))) label))
        (is (= 404 (:status (api-get app realm-a token (str "/" (:id ana) "/suspend")))))
        (is (= 404 (:status (request app :post realm-a "" (assoc valid-mutation :token token)))))
        (is (= 404 (:status (api-get app (UUID/randomUUID) token))))
        (is (= before (mapv state others))))
      (testing "no-store inclusive em erros e nenhum segredo no log"
        (let [responses (atom [])
              log (with-out-str
                    (reset! responses [(api-get app realm-a token)
                                       (api-get app realm-a nil)
                                       (api-get app realm-a ana-token)
                                       (api-get app realm-a token (str "/" (UUID/randomUUID)))
                                       (page "limit=0")
                                       (api-post app realm-a token (:id ana) "suspend" {})
                                       (api-get app realm-a token "/x/y/z")
                                       (request app :post realm-a (str "/" (:id ana) "/suspend")
                                                (assoc valid-mutation :token token
                                                       :headers {"content-type" "application/x-www-form-urlencoded"}))]))]
          (is (every? #(= "no-store" (get-in % [:headers "cache-control"])) @responses))
          (is (every? #(some? (get-in % [:headers "x-correlation-id"])) @responses))
          (doseq [secret [token ana-token "synthetic-csrf" (:email ana)]]
            (is (not (str/includes? log secret))))))
      (testing "realm inativo derruba o delegado"
        (realms/set-active! admin-ds (str realm-a) false)
        (is (= [401 "unauthenticated"] (error-code (api-get app realm-a token))))))))

(deftest mandates-are-operator-only-explicit-and-revoke-only-the-holder
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-a realm-b chief ana bruno ana-b]} (world! admin-ds "Mandato")
          app (server/handler runtime-ds origin false)
          a (str realm-a)
          target (str (:id ana))
          cli (fn [& args] (apply it/cli-with it/alternative-operator "user" args))
          data (fn [result]
                 (is (= 0 (:status result)) (:stderr result))
                 (get-in result [:json "data"]))
          call (fn [connectable action token account]
                 (:write_status (first (query connectable
                                              "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)"
                                              (:realm account) (:id account) action token (UUID/randomUUID)))))]
      (testing "o provisionamento e o primeiro login não concedem mandato"
        (is (= 0 (:mandates (state ana)))))
      (let [chief-token (login runtime-ds chief)
            ana-tokens [(login runtime-ds ana) (login runtime-ds ana)]
            stale-authentication (authenticate runtime-ds ana)
            neighbors (mapv state [bruno ana-b])
            untouched (state ana)]
        (testing "somente o operador gerencia vínculos, pela CLI ou pela função"
          (doseq [credentials [{"IDP_ADMIN_DATABASE_USER" (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                                "IDP_ADMIN_DATABASE_PASSWORD" (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")}
                               it/grants-without-membership]
                  operation ["grant-admin" "revoke-admin"]]
            (it/denied-without-data (it/cli-with credentials "user" operation a target) "operator_required" a target))
          (is (= "operator_required" (call runtime-ds "grant_admin" nil ana)) "runtime sem token não é operador")
          (is (= "operator_required" (call runtime-ds "grant_admin" chief-token ana)) "delegado não nomeia")
          (is (= "operator_required" (call runtime-ds "revoke_admin" chief-token chief)) "delegado não remove")
          (is (= "session_invalid" (call runtime-ds "suspend" "" ana)))
          (jdbc/execute! migration-ds ["GRANT SELECT ON realm_sessions TO idp_admin_like"])
          (with-open [root (superuser)]
            (jdbc/execute! root ["GRANT USAGE ON SCHEMA idp_api TO idp_admin_like"])
            (jdbc/execute! root ["GRANT EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) TO idp_admin_like"])
            (try
              (with-open [lookalike (DriverManager/getConnection (System/getProperty "IDP_ADMIN_DATABASE_URL")
                                                                 "idp_admin_like" "synthetic-admin-like-only")]
                (is (= "operator_required" (call lookalike "grant_admin" nil ana)) "EXECUTE sem membership não basta")
                (is (= "operator_required" (call lookalike "suspend" nil ana))))
              (finally
                (jdbc/execute! root ["REVOKE EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) FROM idp_admin_like"])
                (jdbc/execute! root ["REVOKE USAGE ON SCHEMA idp_api FROM idp_admin_like"])
                (jdbc/execute! root ["REVOKE SELECT ON realm_sessions FROM idp_admin_like"]))))
          (is (= untouched (state ana))))
        (testing "nomear exige alvo do próprio realm"
          (it/denied-without-data (cli "grant-admin" a (str (:id ana-b))) "not_found" a)
          (it/denied-without-data (cli "grant-admin" a (str (UUID/randomUUID))) "not_found" a))
        (testing "mudança real avança a geração e revoga só as sessões do titular"
          (let [result (cli "grant-admin" a target)
                granted (data result)]
            (is (= ["state_changed" true 2] (mapv granted ["outcome" "changed" "sessions_revoked"])))
            (is (= (get granted "correlation") (get-in result [:json "correlation"])))
            (is (= [1 [] (inc (:events untouched))] [(:mandates (state ana)) (:sessions (state ana)) (:events (state ana))]))
            (is (= (inc (get-in untouched [:account :auth_epoch])) (epoch ana)))
            (is (= {:actor_user_id nil :actor_role "idp_cli_operator" :connection_role "idp_cli_operator"
                    :action "grant_admin" :result "changed" :changed true :outcome "state_changed"
                    :sessions_revoked 2 :correlation (parse-uuid (get granted "correlation"))}
                   (last-event ana)))
            (is (every? nil? (mapv #(auth/session-user runtime-ds realm-a %) ana-tokens)))
            (is (= neighbors (mapv state [bruno ana-b])))
            (is (= :account-unavailable
                   (refusal #(auth/issue-session! runtime-ds realm-a (:id ana)
                                                  (:session_epoch stale-authentication) (:auth_epoch stale-authentication))))
                "autenticação anterior à nomeação não emite sessão")))
        (testing "repetir não altera geração nem sessões"
          (let [delegate-token (login runtime-ds ana)
                before (state ana)
                repeated (data (cli "grant-admin" a target))]
            (is (= ["no_change" false 0] (mapv repeated ["outcome" "changed" "sessions_revoked"])))
            (is (= (update before :events inc) (state ana)))
            (is (= 200 (:status (api-get app realm-a delegate-token))))
            (testing "perder e recuperar o vínculo não ressuscita sessão"
              (is (= "state_changed" (get (data (cli "revoke-admin" a target)) "outcome")))
              (is (= [401 "unauthenticated"] (error-code (api-get app realm-a delegate-token))))
              (let [revoked (state ana)]
                (is (= "no_change" (get (data (cli "revoke-admin" a target)) "outcome")))
                (is (= (update revoked :events inc) (state ana))))
              (is (= [403 "forbidden"] (error-code (api-get app realm-a (login runtime-ds ana)))))
              (is (= "state_changed" (get (data (cli "grant-admin" a target)) "outcome")))
              (is (= [401 "unauthenticated"] (error-code (api-get app realm-a delegate-token))))
              (is (= 200 (:status (api-get app realm-a (login runtime-ds ana))))))))
        (testing "suspender o administrador mantém o mandato; o poder volta só com novo login"
          (let [other-token (login runtime-ds chief)]
            (operator! admin-ds chief "suspend")
            (is (= 1 (:mandates (state chief))))
            (it/denied-without-data (cli "grant-admin" a (str (:id chief))) "account_unavailable" a)
            (operator! admin-ds chief "reactivate")
            (is (= [401 "unauthenticated"] (error-code (api-get app realm-a other-token))))
            (is (= [401 "unauthenticated"] (error-code (api-get app realm-a chief-token))))))
        (testing "em realm inativo só é possível retirar"
          (realms/set-active! admin-ds a false)
          (it/denied-without-data (cli "grant-admin" a (str (:id bruno))) "realm_unavailable" a)
          (it/denied-without-data (cli "suspend" a (str (:id bruno))) "realm_unavailable" a)
          (is (= "state_changed" (get (data (cli "revoke-admin" a (str (:id chief)))) "outcome")))
          (is (= 0 (:mandates (state chief))))
          (is (= 0 (:mandates (state bruno))))
          (is (= realm-b (:realm ana-b))))))))

(deftest suspension-protection-is-durable-and-only-the-operator-lifts-it
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-a chief ana bruno ana-b]} (world! admin-ds "Proteção")
          app (server/handler runtime-ds origin false)
          a (str realm-a)
          target (str (:id ana))
          token (login runtime-ds chief)
          ana-tokens [(login runtime-ds ana) (login runtime-ds ana)]
          neighbors (mapv state [bruno ana-b])
          cli (fn [operation] (get-in (it/cli-with it/alternative-operator "user" operation a target) [:json "data"]))
          outcome (fn [response] [(:status response) (get-in response [:json "outcome"])])]
      (testing "delegado suspende: proteção delegada, auditoria com o delegado e a correlação HTTP"
        (let [response (api-post app realm-a token target "suspend")]
          (is (= [200 "state_changed"] (outcome response)))
          (is (= 2 (get-in response [:json "sessions_revoked"])))
          (is (= (get-in response [:headers "x-correlation-id"]) (get-in response [:json "correlation"])))
          (is (= "delegated" (:protection (state ana))))
          (is (= {:actor_user_id (:id chief) :actor_role "idp_runtime" :connection_role "idp_runtime"
                  :action "suspend" :result "changed" :changed true :outcome "state_changed"
                  :sessions_revoked 2 :correlation (parse-uuid (get-in response [:json "correlation"]))}
                 (last-event ana)))
          (is (every? nil? (mapv #(auth/session-user runtime-ds realm-a %) ana-tokens)))
          (is (nil? (authenticate runtime-ds ana)))
          (is (= neighbors (mapv state [bruno ana-b])))))
      (testing "delegado desfaz o que é delegado"
        (is (= [200 "state_changed"] (outcome (api-post app realm-a token target "reactivate"))))
        (is (nil? (:protection (state ana))))
        (is (= [200 "no_change"] (outcome (api-post app realm-a token target "reactivate")))))
      (testing "operador confirma a suspensão delegada sem novo efeito"
        (api-post app realm-a token target "suspend")
        (let [before (state ana)
              confirmed (cli "suspend")]
          (is (= ["suspension_confirmed" false 0] (mapv #(get confirmed %) ["outcome" "changed" "sessions_revoked"])))
          (is (= (-> before (assoc :protection "operator_required") (update :events inc)) (state ana)))
          (is (= ["suspend" "unchanged" false "suspension_confirmed"]
                 ((juxt :action :result :changed :outcome) (last-event ana))))))
      (testing "nenhuma repetição, mandato ou realm reduz a proteção"
        (let [protected (state ana)]
          (is (= [403 "protected_by_operator"] (error-code (api-post app realm-a token target "reactivate"))))
          (is (= protected (state ana)) "recusa sem efeito nem evento"))
        (is (= [200 "no_change"] (outcome (api-post app realm-a token target "suspend"))))
        (is (= "no_change" (get (cli "suspend") "outcome")))
        (operator! admin-ds chief "revoke_admin")
        (grant! admin-ds chief)
        (realms/set-active! admin-ds a false)
        (realms/set-active! admin-ds a true)
        (let [fresh (login runtime-ds chief)]
          (is (= "operator_required" (:protection (state ana))))
          (is (= [403 "protected_by_operator"] (error-code (api-post app realm-a fresh target "reactivate"))))
          (is (= "state_changed" (get (cli "reactivate") "outcome")))
          (is (nil? (:protection (state ana))))
          (testing "suspensão iniciada pelo operador nasce reservada"
            (is (= "state_changed" (get (cli "suspend") "outcome")))
            (is (= "operator_required" (:protection (state ana))))
            (is (= [200 "no_change"] (outcome (api-post app realm-a fresh target "suspend"))))
            (is (= [403 "protected_by_operator"] (error-code (api-post app realm-a fresh target "reactivate"))))
            (is (false? (get-in (state ana) [:account :active])))))))))

(defn- queued
  "Segura a trava do realm e enfileira as ações na ordem dada, cada uma comprovadamente bloqueada.
  `before-release` roda com um observador antes de liberar. Devolve os resultados na mesma ordem."
  [realm actions & [before-release]]
  (with-open [holder (superuser)
              observer (superuser)]
    (.setAutoCommit holder false)
    (auth/lock-realm! holder realm)
    (let [pid (fn [connectable] (:pid (first (query connectable "SELECT pg_backend_pid() AS pid"))))
          holder-pid (pid holder)
          started (atom [])]
      (try
        (doseq [[role action] actions]
          (let [^Connection connection (connect role)
                waiter-pid (pid connection)]
            (swap! started conj {:connection connection
                                 :result (future (refusal #(action connection)))})
            (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000)
                (str role " aguarda a trava do realm"))))
        (when before-release (before-release observer))
        (.commit holder)
        (mapv #(it/await-signal! (:result %) 10000 "ação enfileirada") @started)
        (finally
          (.rollback holder)
          (doseq [{:keys [^Connection connection result]} @started]
            (future-cancel result)
            (.close connection)))))))

(defn- pair! [admin-ds runtime-ds label]
  (let [realm (:id (realms/create! admin-ds (str label " " (UUID/randomUUID))))
        chief (account! admin-ds realm "chefe")
        ana (account! admin-ds realm "ana")]
    (grant! admin-ds chief)
    {:realm realm :chief chief :ana ana :token (login runtime-ds chief)}))

(deftest suspension-and-confirmation-serialize-in-both-orders
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [suspend-by-delegate (fn [{:keys [token ana]}] ["RUNTIME" #(delegate! % token ana "suspend")])
          reactivate-by-delegate (fn [{:keys [token ana]}] ["RUNTIME" #(delegate! % token ana "reactivate")])
          suspend-by-operator (fn [{:keys [ana]}] ["OPERATOR" #(operator! % ana "suspend")])
          run (fn [label prepare first-action second-action expected final-protection epochs]
                (testing label
                  (let [{:keys [realm ana] :as fixture} (pair! admin-ds runtime-ds label)
                        _ (prepare fixture)
                        start (epoch ana)]
                    (is (= expected (queued realm [(first-action fixture) (second-action fixture)])))
                    (is (= [false final-protection (+ start epochs)]
                           [(get-in (state ana) [:account :active]) (:protection (state ana)) (epoch ana)])))))
          nothing (fn [_])
          already-delegated (fn [{:keys [token ana]}] (delegate! runtime-ds token ana "suspend"))]
      (run "delegado, depois operador" nothing suspend-by-delegate suspend-by-operator
           ["state_changed" "suspension_confirmed"] "operator_required" 1)
      (run "operador, depois delegado" nothing suspend-by-operator suspend-by-delegate
           ["state_changed" "no_change"] "operator_required" 1)
      (run "confirmação, depois reativação delegada" already-delegated suspend-by-operator reactivate-by-delegate
           ["suspension_confirmed" :protected] "operator_required" 0)
      (run "reativação delegada, depois operador" already-delegated reactivate-by-delegate suspend-by-operator
           ["state_changed" "state_changed"] "operator_required" 2))))

(deftest mandate-removal-and-delegated-action-serialize-in-both-orders
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [remove-mandate (fn [{:keys [chief]}] ["OPERATOR" #(operator! % chief "revoke_admin")])
          suspend (fn [{:keys [token ana]}] ["RUNTIME" #(delegate! % token ana "suspend")])
          listing (fn [{:keys [realm token]}]
                    ["RUNTIME" #(assoc (auth/delegated-list % realm token {:search "" :limit 10 :offset 0}) :outcome :listed)])]
      (testing "retirada primeiro: a ação não tem efeito"
        (let [{:keys [realm ana] :as fixture} (pair! admin-ds runtime-ds "Retirada antes")
              before (state ana)]
          (is (= ["state_changed" :session-invalid] (queued realm [(remove-mandate fixture) (suspend fixture)])))
          (is (= before (state ana)))))
      (testing "ação primeiro: conclui e a retirada encerra o poder"
        (let [{:keys [realm chief ana token] :as fixture} (pair! admin-ds runtime-ds "Ação antes")]
          (is (= ["state_changed" "state_changed"] (queued realm [(suspend fixture) (remove-mandate fixture)])))
          (is (= ["delegated" 0 []] [(:protection (state ana)) (:mandates (state chief)) (:sessions (state chief))]))
          (is (= :session-invalid (refusal #(delegate! runtime-ds token ana "reactivate"))))))
      (testing "leitura nas duas ordens"
        (let [{:keys [realm] :as fixture} (pair! admin-ds runtime-ds "Leitura depois")]
          (is (= ["state_changed" :session-invalid] (queued realm [(remove-mandate fixture) (listing fixture)]))))
        (let [{:keys [realm] :as fixture} (pair! admin-ds runtime-ds "Leitura antes")]
          (is (= [:listed "state_changed"] (queued realm [(listing fixture) (remove-mandate fixture)]))))))))

(deftest session-expiring-while-queued-is-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (doseq [column ["idle_expires_at" "absolute_expires_at"]
            [label action] [["escrita" (fn [{:keys [token ana]}] #(delegate! % token ana "suspend"))]
                            ["leitura" (fn [{:keys [realm token]}]
                                         #(auth/delegated-list % realm token {:search "" :limit 10 :offset 0}))]]]
      (testing (str label " com " column)
        (let [{:keys [realm chief ana] :as fixture} (pair! admin-ds runtime-ds "Fila")
              before (state ana)
              valid? (fn [connectable]
                       (:valid (first (query connectable
                                             (str "SELECT " column " > clock_timestamp() AS valid FROM realm_sessions WHERE realm_id = ? AND user_id = ?")
                                             realm (:id chief)))))]
          (with-open [root (superuser)]
            (jdbc/execute! root [(str "UPDATE realm_sessions SET " column " = clock_timestamp() + interval '2 seconds' WHERE realm_id = ? AND user_id = ?")
                                 realm (:id chief)]))
          (is (= [:session-invalid]
                 (queued realm [["RUNTIME" (action fixture)]]
                         (fn [observer]
                           (is (true? (valid? observer)) "o pedido entrou na fila com a sessão válida")
                           (loop [attempt 0]
                             (when (and (valid? observer) (< attempt 500))
                               (Thread/sleep 20)
                               (recur (inc attempt))))
                           (is (false? (valid? observer)) "a sessão venceu durante a espera")))))
          (is (= before (state ana))))))))

(deftest injected-audit-failure-rolls-back-state-mandate-sessions-and-protection
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [realm-a chief deputy ana bruno]} (world! admin-ds "Falha")
          app (server/handler runtime-ds origin false)
          token (login runtime-ds chief)
          _ (login runtime-ds deputy)
          _ (login runtime-ds ana)
          _ (delegate! runtime-ds token bruno "suspend")
          accounts [chief deputy ana bruno]
          before (mapv state accounts)
          attempts [["suspensão pelo operador" #(operator! admin-ds ana "suspend")]
                    ["suspensão delegada" #(delegate! runtime-ds token ana "suspend")]
                    ["reativação delegada" #(delegate! runtime-ds token bruno "reactivate")]
                    ["confirmação" #(operator! admin-ds bruno "suspend")]
                    ["nomeação" #(operator! admin-ds ana "grant_admin")]
                    ["retirada" #(operator! admin-ds deputy "revoke_admin")]]]
      (is (= [1 1 1 0] (mapv (comp count :sessions) before)))
      ;; A auditoria é o último comando: a violação prova que estado, mandato e sessões já tinham sido escritos.
      (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events ADD CONSTRAINT fixture_no_audit CHECK (false) NOT VALID"])
      (try
        (doseq [[label attempt] attempts]
          (let [failure (try (attempt) nil (catch SQLException exception exception))]
            (is (= "23514" (some-> ^SQLException failure .getSQLState)) label)
            (is (str/includes? (str (some-> ^SQLException failure .getMessage)) "fixture_no_audit") label)
            (is (= before (mapv state accounts)) label)))
        (let [response (api-post app realm-a token (:id ana) "suspend")]
          (is (= 503 (:status response)))
          (is (= "no-store" (get-in response [:headers "cache-control"])))
          (is (= before (mapv state accounts))))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (is (= "state_changed" (:outcome (delegate! runtime-ds token ana "suspend"))) "sem a falha, aplica"))))

(def userinfo-routines
  "Rotinas de public e idp_api: dono, modo, configuração, corpo e ACL sem depender da ordem."
  (str "SELECT n.nspname || '.' || p.proname AS routine, oidvectortypes(p.proargtypes) AS args, "
       "p.proowner::regrole::text AS owner, p.prosecdef, p.provolatile::text, "
       "coalesce(array_to_string(p.proconfig, ';'), '') AS config, md5(p.prosrc) AS body, "
       "coalesce((SELECT string_agg(x::text, ',' ORDER BY x::text) FROM unnest(p.proacl) x), '') AS acl "
       "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname IN ('public', 'idp_api') "
       "ORDER BY 1, 2"))

(def userinfo-privileges
  "Privilégios nominais de schema, relação e coluna, que a V025 não altera."
  (str "SELECT 'schema:' || n.nspname AS object, a.grantee::regrole::text AS grantee, a.privilege_type, "
       "a.is_grantable FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a "
       "WHERE n.nspname IN ('public', 'idp_api') "
       "UNION ALL SELECT c.relname::text, a.grantee::regrole::text, a.privilege_type, a.is_grantable "
       "FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.relnamespace = 'public'::regnamespace "
       "UNION ALL SELECT t.attrelid::regclass::text || '.' || t.attname, a.grantee::regrole::text, "
       "a.privilege_type, a.is_grantable FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a "
       "ORDER BY 1, 2, 3, 4"))

(def userinfo-grantees
  "Quem, além do dono, executa as três rotinas da V025."
  (str "SELECT p.proname::text AS routine, a.grantee::regrole::text AS grantee, a.is_grantable "
       "FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a "
       "WHERE p.proname IN ('guard_userinfo_resource', 'guard_userinfo_dependency', 'read_oauth_userinfo') "
       "AND a.grantee <> p.proowner ORDER BY 1, 2"))

(def userinfo-triggers
  "SELECT tgname::text, tgenabled::text FROM pg_trigger WHERE tgname LIKE '%userinfo_guard' ORDER BY 1")

(def userinfo-drifts
  "Rótulo, SQLSTATE e trecho esperados, e o par que desvia e restabelece."
  (let [reading "idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid)"
        dependency "public.guard_userinfo_dependency()"
        sets "ALTER TABLE public.client_scope_sets "
        granted #(vector (str "GRANT EXECUTE ON FUNCTION " %1 " TO " %2)
                         (str "REVOKE EXECUTE ON FUNCTION " %1 " FROM " %2))]
    [["leitura a PUBLIC" "42501" "ACL inesperada em read_oauth_userinfo: PUBLIC" (granted reading "PUBLIC")]
     ["leitura ao operador" "42501" "ACL inesperada em read_oauth_userinfo: idp_operator"
      (granted reading "idp_operator")]
     ["leitura com repasse" "42501" "ACL inesperada em read_oauth_userinfo: idp_runtime"
      [(str "GRANT EXECUTE ON FUNCTION " reading " TO idp_runtime WITH GRANT OPTION")
       (str "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION " reading " FROM idp_runtime")]]
     ["guarda ao runtime" "42501" "V025: ACL incompatível: guard_userinfo_dependency para idp_runtime"
      (granted dependency "idp_runtime")]
     ["guarda a PUBLIC" "42501" "V025: ACL incompatível: guard_userinfo_resource para PUBLIC"
      (granted "public.guard_userinfo_resource()" "PUBLIC")]
     ["guarda como definer" "55000" "função guard_userinfo_dependency ausente ou divergente"
      [(str "ALTER FUNCTION " dependency " SECURITY DEFINER")
       (str "ALTER FUNCTION " dependency " SECURITY INVOKER")]]
     ["leitura com outra volatilidade" "55000" "função read_oauth_userinfo ausente ou divergente"
      [(str "ALTER FUNCTION " reading " STABLE") (str "ALTER FUNCTION " reading " VOLATILE")]]
     ["gatilho desligado" "55000" "gatilho client_scope_sets_userinfo_guard ausente ou divergente"
      [(str sets "DISABLE TRIGGER client_scope_sets_userinfo_guard")
       (str sets "ENABLE TRIGGER client_scope_sets_userinfo_guard")]]]))

(def ^:private acl-of
  "SELECT c.relname || ':' || a.privilege_type AS grant_name, a.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE a.grantee = ?::regrole UNION ALL SELECT c.relname || '.' || t.attname || ':' || a.privilege_type, a.is_grantable FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE a.grantee = ?::regrole")

(defn- columns [table privilege names]
  (set (map #(str table "." % ":" privilege) names)))

(deftest effective-database-privileges-allow-only-the-function
  (with-open [root (superuser)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [granted (fn [role] (query root acl-of role role))]
      (testing "o dono da função tem só o necessário, sem posse de tabela nem repasse"
        (is (= (reduce into #{"realm_sessions:DELETE" "realm_administrators:INSERT" "realm_administrators:DELETE"
                              "user_admin_events:INSERT" "oauth_intents:DELETE"
                              "service_identities:SELECT" "service_credentials:SELECT"
                              "service_tokens:SELECT" "service_tokens:INSERT" "service_tokens:DELETE"
                              "service_events:INSERT" "service_events:SELECT"
                              "applications.name:UPDATE" "service_credentials.last_used_at:UPDATE"
                              "application_invitations.cancelled_at:SELECT" "application_invitations.cancelled_at:UPDATE"}
                       [(columns "application_invitations" "INSERT"
                                 ["realm_id" "application_id" "user_id" "access_mark" "correlation"])
                        (columns "oauth_intents" "SELECT"
                                 ["id" "realm_id" "application_id" "client_id" "resource_id" "redirect_uri" "state"
                                  "openid" "scopes" "cookie_hash" "expires_at" "step" "proof_hash" "session_hash"
                                  "user_id" "decision" "nonce" "code_challenge" "presented_scope_mark"])
                        (columns "oauth_consents" "SELECT"
                                 ["intent_id" "realm_id" "user_id" "session_hash" "access_mark" "scope_mark"
                                  "code_hash" "code_expires_at" "refresh_authorized"])
                        (columns "oauth_refresh_generations" "SELECT"
                                 ["intent_id" "generation" "digest" "used_at" "issuance_id" "issued_at"])
                        (columns "oauth_refresh_generations" "INSERT"
                                 ["intent_id" "generation" "digest" "issuance_id" "issued_at"])
                        (columns "oauth_refresh_generations" "UPDATE" ["used_at" "reused_at" "reuse_correlation"])
                        (columns "oauth_redemptions" "SELECT" ["intent_id" "issuance_id" "revoked_at" "redeemed_at"])
                        (columns "oauth_grant_revocations" "INSERT"
                                 ["intent_id" "realm_id" "user_id" "reason" "changed" "correlation" "occurred_at"])
                        (columns "oauth_redemptions" "INSERT" ["intent_id" "realm_id" "redeemed_at"])
                        (columns "oauth_redemptions" "UPDATE" ["revoked_at"])
                        (columns "oauth_intents" "INSERT"
                                 ["realm_id" "application_id" "client_id" "resource_id" "redirect_uri" "state"
                                  "openid" "nonce" "code_challenge" "scopes" "cookie_hash" "created_at" "expires_at"])
                        (columns "oauth_intents" "UPDATE"
                                 ["step" "proof_hash" "session_hash" "user_id" "decision" "decided_at"
                                  "presented_scope_mark"])
                        (columns "oauth_consents" "INSERT"
                                 ["intent_id" "realm_id" "user_id" "session_hash" "access_mark" "scope_mark"
                                  "code_hash" "code_expires_at" "approved_at" "refresh_authorized"])
                        (columns "realms" "SELECT" ["id" "active" "display_name" "session_epoch"])
                        (columns "password_recoveries" "SELECT"
                                 ["recovery_id" "realm_id" "address_key" "user_id" "auth_epoch" "session_epoch"
                                  "created_at" "expires_at" "digest" "verifications" "verified_at" "consumed_at" "status"
                                  "attempts" "next_attempt_at" "attempt_id" "lease_expires_at"])
                        (columns "password_recoveries" "INSERT"
                                 ["realm_id" "address_key" "user_id" "auth_epoch" "session_epoch" "created_at"
                                  "expires_at" "status"])
                        (columns "password_recoveries" "UPDATE"
                                 ["expires_at" "digest" "verifications" "verified_at" "consumed_at" "status" "attempts"
                                  "next_attempt_at" "attempt_id" "lease_expires_at" "last_outcome" "last_stage"
                                  "last_code"])
                        (columns "realm_users" "SELECT" ["id" "realm_id" "active" "auth_epoch" "suspension_protection" "email"])
                        (columns "applications" "SELECT" ["id" "realm_id" "name"])
                        (columns "invitation_deliveries" "SELECT"
                                 ["delivery_id" "invitation_id" "realm_id" "application_id" "user_id" "status" "attempts"
                                  "max_attempts" "next_attempt_at" "attempt_id" "lease_expires_at" "last_attempt_at"])
                        (columns "invitation_deliveries" "UPDATE"
                                 ["status" "attempts" "next_attempt_at" "attempt_id" "lease_expires_at" "last_attempt_at"
                                  "last_outcome" "last_stage" "last_code" "reprocessed_at" "reprocessed_by"
                                  "reprocess_correlation"])
                        (columns "realm_users" "UPDATE" ["active" "auth_epoch" "suspension_protection" "password_hash"])
                        (columns "realm_sessions" "SELECT" ["token_hash" "realm_id" "user_id" "idle_expires_at" "absolute_expires_at"])
                        (columns "realm_administrators" "SELECT" ["realm_id" "user_id"])
                        (columns "application_invitations" "SELECT"
                                 ["id" "realm_id" "application_id" "user_id" "access_mark" "expires_at"])
                        (columns "application_access_events" "SELECT"
                                 ["id" "realm_id" "application_id" "user_id" "action" "invitation_id"])
                        (columns "application_access_events" "INSERT"
                                 ["realm_id" "application_id" "user_id" "action" "changed" "actor_role"
                                  "connection_role" "correlation" "invitation_id"])
                        (columns "application_clients" "SELECT"
                                 ["id" "realm_id" "application_id" "redirect_uri" "client_type" "suspended_at"])
                        (columns "oauth_client_credentials" "SELECT"
                                 ["id" "realm_id" "application_id" "client_id" "slot" "secret_hash" "retired_at"])
                        (columns "oauth_client_credentials" "INSERT"
                                 ["id" "realm_id" "application_id" "client_id" "slot" "secret_hash" "actor_role"
                                  "connection_role" "correlation" "created_at"])
                        (columns "oauth_client_credentials" "UPDATE"
                                 ["retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"])
                        (columns "oauth_introspection_credentials" "SELECT"
                                 ["id" "realm_id" "resource_id" "slot" "retired_at" "secret_hash"])
                        (columns "oauth_introspection_credentials" "INSERT"
                                 ["id" "realm_id" "resource_id" "slot" "secret_hash" "actor_role" "connection_role"
                                  "correlation" "created_at"])
                        (columns "oauth_introspection_credentials" "UPDATE"
                                 ["retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"])
                        (columns "api_resources" "SELECT" ["id" "realm_id" "resource_key" "environment" "audience_uri"])
                        (columns "client_scope_sets" "SELECT"
                                 ["id" "realm_id" "application_id" "client_id" "resource_id" "refresh_enabled"])
                        (columns "client_scope_sets" "INSERT"
                                 ["realm_id" "application_id" "client_id" "resource_id" "changed" "refresh_enabled"
                                  "actor_role" "connection_role" "correlation"])
                        (columns "client_scope_set_items" "SELECT" ["set_id" "realm_id" "resource_id" "scope"])
                        (columns "client_scope_set_items" "INSERT" ["set_id" "realm_id" "resource_id" "scope"])])
               (set (map :grant_name (granted "idp_api_owner")))))
        (is (= [{:rolsuper false :rolcreaterole false :rolcreatedb false :rolbypassrls false :rolcanlogin false :rolreplication false}]
               (query root "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolcanlogin, rolreplication FROM pg_roles WHERE rolname = 'idp_api_owner'")))
        (is (= [{:owned 0}] (query root "SELECT count(*) AS owned FROM pg_class WHERE relowner = 'idp_api_owner'::regrole")))
        (is (= [{:member "idp_migrator" :inherit_option false :set_option true :admin_option false}]
               (query root "SELECT member::regrole::text AS member, inherit_option, set_option, admin_option FROM pg_auth_members WHERE roleid = 'idp_api_owner'::regrole"))))
      (testing "o operador perdeu a escrita direta e conserva o restante"
        (is (= (reduce into #{"realms:SELECT" "realm_users:SELECT" "realm_sessions:DELETE" "user_admin_events:SELECT"
                              "applications:SELECT" "application_clients:SELECT"
                              "application_access_events:SELECT" "application_invitations:SELECT"
                              "api_resources:SELECT" "api_resource_scopes:SELECT"
                              "client_scope_sets:SELECT" "client_scope_set_items:SELECT"
                              "service_identities:SELECT" "service_identities.suspended_at:UPDATE"
                              "service_credentials.revoked_at:UPDATE"}
                       [(columns "service_identities" "INSERT" ["id" "realm_id" "application_id" "scopes"])
                        (columns "service_credentials" "INSERT" ["id" "service_id" "digest"])
                        (columns "service_credentials" "SELECT" ["id" "service_id" "created_at" "last_used_at" "revoked_at"])
                        (columns "service_events" "SELECT" ["correlation" "service_id" "actor" "action" "target" "occurred_at"])
                        (columns "service_events" "INSERT" ["correlation" "service_id" "action" "target"])
                        (columns "realm_sessions" "SELECT" ["realm_id" "user_id"])
                        (columns "applications" "INSERT" ["id" "realm_id" "name" "responsible_user_id"])
                        (columns "application_registrations" "INSERT" ["realm_id" "application_id" "correlation"])
                        (columns "application_clients" "INSERT"
                                 ["id" "realm_id" "application_id" "redirect_uri" "client_type"])
                        (columns "oauth_client_credentials" "SELECT"
                                 ["id" "realm_id" "application_id" "client_id" "slot" "actor_role" "connection_role"
                                  "correlation" "created_at" "retired_at" "retired_actor_role"
                                  "retired_connection_role" "retire_correlation"])
                        (columns "oauth_introspection_credentials" "SELECT"
                                 ["id" "realm_id" "resource_id" "slot" "actor_role" "connection_role" "correlation"
                                  "created_at" "retired_at" "retired_actor_role" "retired_connection_role"
                                  "retire_correlation"])
                        (columns "application_client_registrations" "INSERT" ["realm_id" "application_id" "client_id" "correlation"])
                        (columns "application_access_events" "INSERT"
                                 ["realm_id" "application_id" "user_id" "action" "changed" "correlation"])
                        (columns "api_resources" "INSERT" ["id" "realm_id" "resource_key" "environment" "audience_uri"])
                        (columns "api_resource_registrations" "INSERT" ["realm_id" "resource_id" "correlation"])
                        (columns "api_resource_scopes" "INSERT" ["realm_id" "resource_id" "scope" "correlation"])
                        (columns "client_scope_sets" "INSERT"
                                 ["realm_id" "application_id" "client_id" "resource_id" "changed" "correlation"])
                        (columns "client_scope_set_items" "INSERT" ["set_id" "realm_id" "resource_id" "scope"])
                        (columns "application_invitations" "INSERT"
                                 ["realm_id" "application_id" "user_id" "access_mark" "correlation"])
                        (columns "invitation_deliveries" "SELECT"
                                 ["delivery_id" "realm_id" "application_id" "user_id" "status" "attempts" "max_attempts"
                                  "next_attempt_at" "last_attempt_at" "last_outcome" "last_stage" "last_code"
                                  "reprocessed_at" "reprocessed_by" "reprocess_correlation" "created_at"])])
               (set (map :grant_name (granted "idp_operator"))))))
      (testing "nenhum papel de aplicação tem repasse ou chega ao dono"
        (doseq [role ["idp_api_owner" "idp_operator" "idp_runtime" "idp_mailer" "idp_recovery_issuer"]]
          (is (not-any? :is_grantable (granted role)) role))
        (is (= #{} (set (map :grant_name (granted "idp_mailer")))) "o emissor não recebe tabela nem coluna")
        (is (= #{} (set (map :grant_name (granted "idp_recovery_issuer")))) "nem o da recuperação")
        (doseq [role ["idp_runtime" "idp_admin" "idp_cli_operator"]]
          (is (= [{:owner false}] (query root "SELECT pg_has_role(?, 'idp_api_owner', 'MEMBER') AS owner" role)) role))
        (is (= [{:operator false}] (query root "SELECT pg_has_role('idp_runtime', 'idp_operator', 'MEMBER') AS operator"))))
      (testing "só as funções privilegiadas, sem PUBLIC e com search_path fixo"
        (is (= (mapv (fn [name] {:proname name :owner "idp_api_owner" :prosecdef true
                                 :provolatile (if (= "authenticate_oauth_resource" name) "s" "v")
                                 :config "search_path=pg_catalog, pg_temp"})
                     ["accept_invite" "account_write" "add_oauth_client_credential"
                      "add_oauth_introspection_credential" "authenticate_oauth_resource" "change_password"
                      "check_password_recovery"
                      "claim_invitation_delivery" "claim_password_recovery" "consume_oauth_login_proof"
                      "consume_password_recovery" "decide_oauth_consent_core" "decide_oauth_consent_v2"
                      "decide_oauth_intent" "finish_invitation_delivery"
                      "finish_password_recovery" "introspect_oauth_access" "issue_service_access"
                      "list_oauth_grants" "logout_all" "manage_application"
                      "oauth_grant_eligible"
                      "oauth_refresh_policy" "oauth_scope_mark" "open_oauth_intent"
                      "prepare_oauth_consent_core" "prepare_oauth_consent_v2"
                      "prepare_oauth_intent" "prepare_password_recovery" "read_oauth_client" "read_oauth_userinfo"
                      "redeem_oauth_code" "redeem_oauth_code_core" "redeem_oauth_code_v2" "redeem_oauth_code_v3"
                      "request_password_recovery"
                      "retire_oauth_client_credential"
                      "retire_oauth_introspection_credential" "retry_invitation_delivery" "revoke_oauth_grant"
                      "rotate_oauth_refresh" "set_client_refresh"])
               (query root "SELECT proname::text, proowner::regrole::text AS owner, prosecdef, provolatile::text, array_to_string(proconfig, ';') AS config FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")))
        (is (= {"account_write" #{"idp_api_owner" "idp_operator" "idp_runtime"}
                "accept_invite" #{"idp_api_owner" "idp_runtime"}
                "change_password" #{"idp_api_owner" "idp_runtime"}
                "logout_all" #{"idp_api_owner" "idp_runtime"}
                "claim_invitation_delivery" #{"idp_api_owner" "idp_mailer"}
                "finish_invitation_delivery" #{"idp_api_owner" "idp_mailer"}
                "retry_invitation_delivery" #{"idp_api_owner" "idp_operator"}
                "request_password_recovery" #{"idp_api_owner" "idp_runtime"}
                "check_password_recovery" #{"idp_api_owner" "idp_runtime"}
                "consume_password_recovery" #{"idp_api_owner" "idp_runtime"}
                "claim_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
                "prepare_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
                "finish_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
                "read_oauth_client" #{"idp_api_owner" "idp_runtime"}
                "issue_service_access" #{"idp_api_owner" "idp_runtime"}
                "manage_application" #{"idp_api_owner" "idp_runtime"}
                "read_oauth_userinfo" #{"idp_api_owner" "idp_runtime"}
                "oauth_scope_mark" #{"idp_api_owner"}
                "open_oauth_intent" #{"idp_api_owner" "idp_runtime"}
                "prepare_oauth_intent" #{"idp_api_owner" "idp_runtime"}
                "consume_oauth_login_proof" #{"idp_api_owner" "idp_runtime"}
                "decide_oauth_intent" #{"idp_api_owner" "idp_runtime"}
                "redeem_oauth_code" #{"idp_api_owner" "idp_runtime"}
                "oauth_grant_eligible" #{"idp_api_owner"}
                "list_oauth_grants" #{"idp_api_owner" "idp_runtime"}
                "revoke_oauth_grant" #{"idp_api_owner" "idp_runtime"}
                "redeem_oauth_code_core" #{"idp_api_owner"}
                "redeem_oauth_code_v2" #{"idp_api_owner" "idp_runtime"}
                "add_oauth_client_credential" #{"idp_api_owner" "idp_operator"}
                "retire_oauth_client_credential" #{"idp_api_owner" "idp_operator"}
                "add_oauth_introspection_credential" #{"idp_api_owner" "idp_operator"}
                "retire_oauth_introspection_credential" #{"idp_api_owner" "idp_operator"}
                "set_client_refresh" #{"idp_api_owner" "idp_operator"}
                "prepare_oauth_consent_core" #{"idp_api_owner"}
                "decide_oauth_consent_core" #{"idp_api_owner"}
                "prepare_oauth_consent_v2" #{"idp_api_owner" "idp_runtime"}
                "decide_oauth_consent_v2" #{"idp_api_owner" "idp_runtime"}
                "oauth_refresh_policy" #{"idp_api_owner"}
                "redeem_oauth_code_v3" #{"idp_api_owner" "idp_runtime"}
                "rotate_oauth_refresh" #{"idp_api_owner" "idp_runtime"}
                "authenticate_oauth_resource" #{"idp_api_owner" "idp_runtime"}
                "introspect_oauth_access" #{"idp_api_owner" "idp_runtime"}}
               (update-vals (group-by :proname (query root "SELECT p.proname::text, CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.pronamespace = 'idp_api'::regnamespace"))
                            #(set (map :grantee %))))))
      (testing "escrita direta e SET ROLE negados"
        (doseq [role ["RUNTIME" "ADMIN" "OPERATOR"]
                statement ["UPDATE realm_users SET active = FALSE WHERE FALSE"
                           "UPDATE realm_users SET auth_epoch = 0 WHERE FALSE"
                           "UPDATE realm_users SET suspension_protection = NULL WHERE FALSE"
                           "INSERT INTO realm_administrators (realm_id, user_id) SELECT realm_id, id FROM realm_users WHERE FALSE"
                           "UPDATE realm_administrators SET created_at = now() WHERE FALSE"
                           "DELETE FROM realm_administrators WHERE FALSE"
                           "INSERT INTO user_admin_events (id, realm_id, user_id, actor_role, connection_role, action, result, changed, correlation) SELECT id, realm_id, id, 'x', 'x', 'suspend', 'changed', TRUE, id FROM realm_users WHERE FALSE"
                           "UPDATE user_admin_events SET changed = TRUE WHERE FALSE"
                           "DELETE FROM user_admin_events WHERE FALSE"
                           "SELECT intent_id FROM public.oauth_refresh_generations WHERE FALSE"
                           "INSERT INTO public.oauth_refresh_generations DEFAULT VALUES"
                           "UPDATE public.oauth_refresh_generations SET used_at = NULL WHERE FALSE"
                           "DELETE FROM public.oauth_refresh_generations WHERE FALSE"
                           "SET ROLE idp_api_owner"]]
          (with-open [connection (connect role)]
            (is (= "42501" (sql-state #(jdbc/execute! connection [statement]))) (str role ": " statement))))
        (with-open [connection (connect "RUNTIME")]
          (is (= "42501" (sql-state #(jdbc/execute! connection ["SET ROLE idp_operator"]))))))
      (testing "isolamento diferente de READ COMMITTED é recusado antes de qualquer leitura"
        (doseq [level [Connection/TRANSACTION_REPEATABLE_READ Connection/TRANSACTION_SERIALIZABLE]]
          (with-open [connection (connect "RUNTIME")]
            (.setTransactionIsolation connection level)
            (is (= "25000" (sql-state #(jdbc/execute! connection ["SELECT * FROM idp_api.account_write(gen_random_uuid(), gen_random_uuid(), 'suspend', 'x', gen_random_uuid())"])))))))
      (testing "prontidão acompanha os privilégios efetivos, sem exigir EXECUTE"
        (let [app (server/handler runtime-ds origin false)
              ready #(:status (app {:request-method :get :uri "/api/health/ready" :headers {}}))]
          (is (= 200 (ready)))
          (doseq [[break restore] [["GRANT UPDATE (active) ON realm_users TO idp_runtime" "REVOKE UPDATE (active) ON realm_users FROM idp_runtime"]
                                   ["GRANT INSERT (realm_id, user_id) ON realm_administrators TO idp_runtime" "REVOKE INSERT (realm_id, user_id) ON realm_administrators FROM idp_runtime"]
                                   ["GRANT DELETE ON realm_administrators TO idp_runtime" "REVOKE DELETE ON realm_administrators FROM idp_runtime"]
                                   ["GRANT INSERT ON user_admin_events TO idp_runtime" "REVOKE INSERT ON user_admin_events FROM idp_runtime"]
                                   ["REVOKE SELECT ON realm_administrators FROM idp_runtime" "GRANT SELECT ON realm_administrators TO idp_runtime"]]]
            (jdbc/execute! migration-ds [break])
            (try (is (= 503 (ready)) break)
                 (finally (jdbc/execute! migration-ds [restore]))))
          (doseq [role ["idp_operator" "idp_api_owner"]]
            (jdbc/execute! root [(str "GRANT " role " TO idp_runtime WITH INHERIT FALSE")])
            (try (is (= 503 (ready)) (str "membership em " role))
                 (finally (jdbc/execute! root [(str "REVOKE " role " FROM idp_runtime")]))))
          (is (= 200 (ready))))))))

(deftest revoking-runtime-execute-disables-only-delegated-writes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm chief ana token]} (pair! admin-ds runtime-ds "Desligamento")
          app (server/handler runtime-ds origin false)
          signature "idp_api.account_write(uuid, uuid, text, text, uuid)"]
      (with-open [root (superuser)]
        (jdbc/execute! root [(str "REVOKE EXECUTE ON FUNCTION " signature " FROM idp_runtime")])
        (try
          (is (= 503 (:status (api-post app realm token (:id ana) "suspend"))))
          (is (true? (get-in (state ana) [:account :active])))
          (is (= 200 (:status (api-get app realm token))))
          (is (= 200 (:status (app {:request-method :get :uri "/api/health/ready" :headers {}}))))
          (is (= "state_changed" (:outcome (operator! admin-ds chief "revoke_admin"))))
          (finally
            (jdbc/execute! root [(str "GRANT EXECUTE ON FUNCTION " signature " TO idp_runtime")])))))))

(deftest populated-v005-upgrades-atomically-and-reapplies-without-reclassifying
  (let [database "poc_idp_v005_test"
        main-url (System/getProperty "IDP_ADMIN_DATABASE_URL")
        on (fn [property] (str/replace (System/getProperty property) "/poc_idp_local_test" (str "/" database)))
        url (str/replace main-url "/poc_idp_local_test" (str "/" database))
        fixture (fn [path] (-> (slurp path)
                               (str/replace "poc_idp_local_test" database)
                               (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" "")))]
    (with-open [root (superuser)]
      (jdbc/execute! root [(str "CREATE DATABASE " database)]))
    (try
      (with-open [root (superuser url)
                  migrator (connect "MIGRATION" (on "IDP_MIGRATION_DATABASE_URL"))
                  operator (connect "OPERATOR" (on "IDP_OPERATOR_DATABASE_URL"))]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator, idp_runtime"]]
          (jdbc/execute! root [statement]))
        (doseq [migration (take 5 migrations/migrations)]
          (jdbc/execute! migrator [(slurp (io/resource migration))]))
        (let [realm (UUID/randomUUID)
              [active-id suspended-id] [(UUID/randomUUID) (UUID/randomUUID)]
              snapshot #(vector (query root "SELECT id, active, auth_epoch FROM realm_users ORDER BY id")
                                (query root "SELECT encode(token_hash, 'hex') AS token, user_id FROM realm_sessions ORDER BY 1")
                                (query root "SELECT id, user_id, action, result, changed, sessions_revoked, correlation, occurred_at FROM user_admin_events ORDER BY occurred_at"))
              protections #(into {} (map (juxt :id :suspension_protection))
                                 (query root "SELECT id, suspension_protection FROM realm_users"))
              operator-update #(sql-state (fn [] (jdbc/execute! operator ["UPDATE realm_users SET active = active WHERE FALSE"])))]
          (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V005')" realm])
          (doseq [[id email] [[active-id "ativa@example.test"] [suspended-id "suspensa@example.test"]]]
            (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, ?, 'synthetic-hash')" id realm email]))
          (jdbc/execute! root ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, now() + interval '5 minutes', now() + interval '1 hour')"
                               (byte-array 32) realm active-id])
          ;; A suspensão como a V005 a gravava, com o login do operador.
          (jdbc/execute! operator ["UPDATE realm_users SET active = FALSE, auth_epoch = auth_epoch + 1 WHERE realm_id = ? AND id = ?" realm suspended-id])
          (jdbc/execute! operator ["INSERT INTO user_admin_events (id, realm_id, user_id, actor_role, connection_role, action, result, changed, sessions_revoked, correlation) VALUES (?, ?, ?, current_user, session_user, 'suspend', 'changed', TRUE, 0, ?)"
                                   (UUID/randomUUID) realm suspended-id (UUID/randomUUID)])
          (let [before (snapshot)]
            (testing "sem o bootstrap a migração falha inteira e o banco continua V005"
              (is (= "3F000" (sql-state #(migrations/migrate! migrator))))
              (is (= before (snapshot)))
              (is (= [{:absent true}] (query root "SELECT to_regclass('public.realm_administrators') IS NULL AS absent")))
              (is (nil? (operator-update)) "grants da V005 intactos"))
            (jdbc/execute! root [(fixture "test/fixtures/api-bootstrap.sql")])
            (testing "migrador sem superusuário nem posse de public"
              (is (:applied (migrations/migrate! migrator)))
              (is (= before (snapshot)) "estado, geração, sessões e histórico preservados")
              (is (= {active-id nil suspended-id "operator_required"} (protections)))
              (is (= [{:outcome nil :actor_user_id nil}] (query root "SELECT outcome, actor_user_id FROM user_admin_events")))
              (is (= "42501" (operator-update)))
              (is (= [{:owner "pg_database_owner"}]
                     (query root "SELECT nspowner::regrole::text AS owner FROM pg_namespace WHERE nspname = 'public'"))))
            (testing "SQL antigo que desativa sem proteção é recusado"
              (is (= "23514" (sql-state #(jdbc/execute! root ["UPDATE realm_users SET active = FALSE WHERE id = ?" active-id])))))
            (jdbc/execute! root [(fixture "test/fixtures/grants.sql")])
            (testing "reaplicar V001 a V006 não reclassifica nem reabre grants"
              ;; Conexão aberta depois do bootstrap: os limites de log valem para conexões novas.
              (with-open [runtime (connect "RUNTIME" (on "IDP_RUNTIME_DATABASE_URL"))]
                (let [chief (account! root realm "chefe")
                      common (account! root realm "comum")
                      _ (auth/operator-write! operator realm (:id chief) "grant_admin")
                      token (login runtime chief)]
                  (is (= "state_changed" (:outcome (delegate! runtime token common "suspend"))))
                  (let [reapply-before [(snapshot) (protections) (query root "SELECT realm_id, user_id, created_at FROM realm_administrators")]]
                    (is (:applied (migrations/migrate! migrator)))
                    (is (:applied (migrations/migrate! migrator)))
                    (is (= reapply-before [(snapshot) (protections) (query root "SELECT realm_id, user_id, created_at FROM realm_administrators")])))
                  (is (= "delegated" ((protections) (:id common))))
                  (is (= "42501" (operator-update)))
                  (is (= "state_changed" (:outcome (delegate! runtime token common "reactivate"))))))))))
      (finally
        (with-open [root (superuser)]
          (jdbc/execute! root [(str "DROP DATABASE " database " WITH (FORCE)")]))))))
