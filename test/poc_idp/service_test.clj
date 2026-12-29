(ns poc-idp.service-test
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as apps]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.server :as server]
            [poc-idp.services :as services])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.util Base64 UUID]))

(defn- bytes-of [^String value] (.getBytes value StandardCharsets/UTF_8))
(defn- call [handler method uri authorization body key]
  (let [[path query] (str/split uri #"\?" 2)
        result (handler {:request-method method :uri path :query-string query
                         :headers (cond-> {"authorization" authorization
                                           "content-type" (if (.endsWith path "/token")
                                                            "application/x-www-form-urlencoded" "application/json")}
                                    key (assoc "idempotency-key" (str key)))
                         :body (ByteArrayInputStream. (bytes-of body))})]
    (is (some? (get-in result [:headers "x-correlation-id"])))
    [(:status result) (json/read-str (:body result))]))

(defn- refusal [[status body]]
  (let [error (get body "error")]
    [status (if (map? error) (get error "code") error)]))

(defn- invitation-refusal [accept!]
  (try (accept!) :accepted
       (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))

(defn- sql-refusal [ds statement]
  (try (jdbc/execute! ds statement) :accepted
       (catch SQLException e [(.getSQLState e) (first (str/split-lines (.getMessage e)))])))

(defn- recorded
  "Auditoria gravada, lida por outra conexão depois do commit."
  [service]
  (frequencies
   (map (juxt :action :actor :actor_role :connection_role :target)
        (it/independent-query
         "SELECT action, actor, actor_role, connection_role, target::text AS target
            FROM public.service_events WHERE service_id = ?"
         (parse-uuid service)))))

(defn- attribution [events]
  (frequencies (map (juxt #(get % "action") #(get % "actor") #(get % "target")) events)))

(defn- audit-rows
  "Eventos das identidades criadas por este teste, por correlação."
  [& services]
  (into {}
        (map (juxt :correlation identity))
        (mapcat #(it/independent-query
                  "SELECT correlation, actor, actor_role, connection_role, action, target, occurred_at
                     FROM public.service_events WHERE service_id = ?"
                  (parse-uuid %))
                services)))

(defn- blank-authorship!
  "Simula uma linha anterior à autoria somente no create deste teste, sem alterar o esquema."
  [service correlation]
  (it/independent-query
   "UPDATE public.service_events SET actor = NULL, actor_role = NULL, connection_role = NULL
     WHERE correlation = ? AND service_id = ? AND action = 'create' RETURNING correlation"
   correlation (parse-uuid service)))

(defn- linked
  "Registros de convite ou de acesso ligados pela correlação ao evento do serviço, lidos após o commit.
  Os papéis são os do evento seguidos dos do registro."
  [table record service]
  (frequencies
   (map (juxt :action :actor :target :record :account :roles)
        (it/independent-query
         (str "SELECT e.action, e.actor, e.target::text AS target, r." record "::text AS record,
                      r.user_id::text AS account,
                      concat_ws(' ', e.actor_role, e.connection_role, r.actor_role, r.connection_role) AS roles
                 FROM public." table " r JOIN public.service_events e USING (correlation)
                WHERE e.service_id = ?")
         (parse-uuid service)))))

(defn- with-assumed-operator
  "Troca o papel efetivo para idp_operator sem trocar o login. O pool do operador tem uma só conexão."
  [ds use-connection]
  (with-open [connection (jdbc/get-connection ds)]
    (jdbc/execute! connection ["SET ROLE idp_operator"])
    (try (use-connection connection)
         (finally (jdbc/execute! connection ["RESET ROLE"])))))

(defn- exercise! [directory]
  (with-open [admin (db/datasource :admin)
              operator (db/datasource :operator)
              runtime (db/datasource :runtime)]
    (let [{:keys [realm-id user-id tokens]} (it/account-fixture! admin runtime "Serviço")
          realm (str realm-id)
          person (str user-id)
          app #(str (:id (apps/create! admin realm % person)))
          a (app "Primeira")
          b (app "Segunda")
          scope "app:read users:read access:grant access:revoke invites:create invites:read invites:cancel invites:resend events:read app:rename"
          created (cli/execute ["service" "create" realm a scope])
          id (str (:service_id created))
          neighbor (str (:service_id (cli/execute ["service" "create" realm b "app:read"])))
          _ (testing "simula a linha anterior à autoria somente no create deste serviço"
              (let [correlation (:correlation created)
                    before (audit-rows id neighbor)]
                (is (= {["create" "cli:operator" "idp_admin" "idp_admin" id] 1} (recorded id)))
                (is (= [{:correlation correlation}] (blank-authorship! id correlation)))
                (let [after (audit-rows id neighbor)]
                  (is (= [correlation] (filterv #(not= (before %) (after %)) (keys (merge before after))))))
                (is (= {["create" nil nil nil id] 1} (recorded id)))
                (is (= {["create" "cli:operator" "idp_admin" "idp_admin" neighbor] 1} (recorded neighbor)))))
          service (fn [op & args] (cli/execute (into ["service" op realm id] args)))
          rotate (fn [name] (let [path (str (files/child directory name))]
                              [(str (:credential_id (service "rotate" path))) (slurp path)]))
          origin "https://issuer.example"
          handler (server/handler runtime origin true)
          url (str "/realms/" realm)
          issue (fn [secret scopes]
                  (call handler :post (str url "/token")
                        (str "Basic " (.encodeToString (Base64/getEncoder) (bytes-of (str id ":" secret))))
                        (str "grant_type=client_credentials&resource=" (services/audience origin realm-id)
                             "&scope=" (URLEncoder/encode scopes "UTF-8")) nil))
          [credential first-key] (rotate "first")
          [status reply] (issue first-key scope)
          bearer (str "Bearer " (get reply "access_token"))
          endpoint (str url "/management/" a)
          other (str url "/management/" b)
          read! #(call handler :get (str endpoint %) bearer "" nil)
          write! #(call handler :post (str endpoint %1) bearer "" %2)
          events! #(get (second (read! "/events?limit=100")) "items")
          user (str "/users/" person)
          accept! (fn [invitation]
                    (auth/accept-invite! runtime realm-id (first tokens) invitation (UUID/randomUUID)))
          invitations (atom {})
          key (UUID/randomUUID)]
      (is (= 200 status))
      (is (= #{"token_type" "scope" "expires_in" "access_token"} (set (keys reply))))
      (is (= [400 "invalid_scope"] (refusal (issue first-key "realm:admin"))))
      (is (= [403 "forbidden"] (refusal (call handler :get other bearer "" nil))))
      (is (= [401 "unauthenticated"]
             (refusal (call handler :get (str "/realms/" (UUID/randomUUID) "/management/" a) bearer "" nil))))
      (let [read-only (str "Bearer " (get (second (issue first-key "app:read")) "access_token"))]
        (is (= [403 "forbidden"]
               (refusal (call handler :post (str endpoint user "/grant") read-only "" key))))
        (is (= 200 (first (call handler :get endpoint read-only "" nil)))))
      (is (= 0 (get (second (read! "/users")) "total")))
      (testing "uma chave por intenção, inclusive depois de remover o acesso"
        (let [grant (write! (str user "/grant") key)]
          (is (= [200 {"changed" true}] grant))
          (is (= 1 (get (second (read! "/users?limit=1")) "total")))
          (testing "operador, serviço e legado na mesma leitura, sem papéis do banco"
            (let [expected {["create" "legacy:unknown" id] 1
                            ["rotate" "cli:operator" credential] 1
                            ["issue" id credential] 2
                            ["access:grant" id person] 1}
                  visible (events!)
                  history (get (service "history") "events")]
              (is (= expected (attribution visible)))
              (is (every? #(= #{"action" "actor" "target" "occurred" "correlation" "service"} (set (keys %)))
                          visible))
              (is (every? #(= id (get % "service")) visible))
              (is (= expected (attribution history)))
              (is (every? #(= #{"action" "actor" "target" "occurred_at" "correlation"} (set (keys %))) history))
              (is (= {["create" nil nil nil id] 1
                      ["rotate" "cli:operator" "idp_admin" "idp_admin" credential] 1
                      ["issue" id "idp_runtime" "idp_runtime" credential] 2
                      ["access:grant" id "idp_runtime" "idp_runtime" person] 1}
                     (recorded id)))))
          (is (= [409 "idempotency_conflict"] (refusal (write! (str user "/revoke") key))))
          (is (= [200 {"changed" true}] (write! (str user "/revoke") (UUID/randomUUID))))
          (is (= grant (write! (str user "/grant") key)))
          (is (= 0 (get (second (read! "/users")) "total")))))
      (testing "reenviar substitui um convite e cancelar não reabre o vínculo"
        (let [k (UUID/randomUUID)
              invite #(write! (str user "/invite") k)
              old (get (second (invite)) "invitation")
              resend (write! (str "/invitations/" old "/resend") (UUID/randomUUID))
              new (get (second resend) "invitation")]
          (reset! invitations {:old old :new new})
          (is (some? old))
          (is (= old (get (second (invite)) "invitation")))
          (is (and new (not= old new)))
          (is (= 200 (first (write! (str "/invitations/" new "/cancel") (UUID/randomUUID)))))
          (doseq [invitation [old new]]
            (is (= :invalid-invitation (invitation-refusal #(accept! invitation)))))
          (is (= ["cancelled" "cancelled"] (mapv #(get % "status") (get (second (read! "/invitations")) "items"))))))
      (testing "revogação sem mudança invalida o convite anterior e o replay preserva o posterior"
        (let [revoke-key (UUID/randomUUID)
              invite! #(get (second (write! (str user "/invite") (UUID/randomUUID))) "invitation")
              status-of (fn [invitation]
                          (some #(when (= invitation (get % "id")) (get % "status"))
                                (get (second (read! "/invitations?limit=100")) "items")))
              revoke! #(write! (str user "/revoke") revoke-key)
              earlier (invite!)]
          (is (= "pending" (status-of earlier)))
          (is (= [200 {"changed" false}] (revoke!)))
          (is (= "revoked" (status-of earlier)))
          (swap! invitations assoc :earlier earlier)
          (is (= :invalid-invitation (invitation-refusal #(accept! earlier))))
          (let [later (invite!)]
            (swap! invitations assoc :later later)
            (is (= [200 {"changed" false}] (revoke!)))
            (is (= "pending" (status-of later)))
            (accept! later)
            (is (= "accepted" (status-of later))))))
      (testing "administrador vinculado aparece na aplicação, sem expor nem criar mandato"
        (let [suffix (UUID/randomUUID)
              email (str "chefia-" suffix "@example.test")
              password (str "Synthetic-boss-" suffix "!")
              boss (:id (auth/provision! admin realm-id email (.toCharArray password)))
              _ (auth/operator-write! admin realm-id boss "grant_admin")
              outsider (:id (auth/provision! admin realm-id (str "sem-vinculo-" suffix "@example.test")
                                             (.toCharArray password)))
              mandates #(mapv :user_id (it/independent-query
                                        "SELECT user_id FROM public.realm_administrators WHERE realm_id = ?"
                                        realm-id))
              before (it/account-state realm-id boss)]
          ;; O usuário comum ficou vinculado pelo aceite. A revogação isola o administrador na lista.
          (is (= [200 {"changed" true}] (write! (str user "/revoke") (UUID/randomUUID))))
          (is (= [200 {"changed" true}] (write! (str "/users/" boss "/grant") (UUID/randomUUID))))
          (let [[_ page] (read! "/users?limit=1")]
            (is (= 1 (get page "total")))
            (is (= [(str boss)] (mapv #(get % "id") (get page "items"))))
            (is (= #{"id" "email" "active"} (set (keys (first (get page "items")))))))
          (is (= {"items" [] "total" 1 "limit" 1 "offset" 1} (second (read! "/users?limit=1&offset=1"))))
          (is (= [403 "forbidden"] (refusal (call handler :get (str other "/users") bearer "" nil))))
          (is (= [403 "forbidden"]
                 (refusal (call handler :post (str other "/users/" outsider "/grant") bearer "" (UUID/randomUUID)))))
          (is (= [boss] (mandates)))
          (is (= before (it/account-state realm-id boss)))
          (let [signed (auth/authenticate! runtime realm-id email (.toCharArray password))
                session (auth/issue-session! runtime realm-id boss (:session_epoch signed) (:auth_epoch signed))
                listing #(auth/delegated-list runtime realm-id session
                                              (merge {:search "" :limit 10 :offset 0} %))]
            (is (= [#{user-id outsider} 2] ((juxt #(set (map :id (:users %))) :total) (listing {}))))
            (is (= [1 2] ((juxt #(count (:users %)) :total) (listing {:limit 1 :offset 1}))))
            (is (= [[] 0] ((juxt :users :total) (listing {:search email}))))
            (is (= :not-found (invitation-refusal #(auth/delegated-get runtime realm-id session (str boss))))))
          (swap! invitations assoc :boss (str boss))))
      (testing "convite da CLI guarda o papel efetivo do operador, com ou sem SET ROLE"
        (let [direct (cli/execute ["access" "invite" realm b person])
              assumed (with-assumed-operator operator #(access/invite! % realm b person))]
          (is (= #{[(:correlation direct) "idp_admin" "idp_admin" 0]
                   [(:correlation assumed) "idp_operator" "idp_cli_operator" 0]}
                 (set (map (juxt :correlation :actor_role :connection_role :events)
                           (it/independent-query
                            "SELECT r.correlation, r.actor_role, r.connection_role,
                                    (SELECT count(*) FROM public.service_events e
                                      WHERE e.correlation = r.correlation) AS events
                               FROM public.application_invitations r
                              WHERE r.realm_id = ? AND r.application_id = ?"
                            realm-id (parse-uuid b))))))))
      (is (= [400 "invalid_request"]
             (refusal (call handler :patch endpoint bearer "{\"name\":\"x\",\"scopes\":[]}" (UUID/randomUUID)))))
      (is (= 200 (first (call handler :patch endpoint bearer "{\"name\":\"Novo\"}" (UUID/randomUUID)))))
      (is (= "Novo" (get (second (read! "")) "name")))
      (let [[second-credential second-key] (rotate "second")
            token (get (second (issue second-key scope)) "access_token")
            as-token (str "Bearer " token)]
        (is (= 200 (first (read! ""))))
        (with-assumed-operator operator #(services/operate! % ["revoke" realm id credential]))
        (is (= [401 "invalid_client"] (refusal (issue first-key scope))))
        (is (= [401 "unauthenticated"] (refusal (read! ""))))
        (is (= 200 (first (call handler :get endpoint as-token "" nil))))
        (service "suspend")
        (is (= [401 "unauthenticated"] (refusal (call handler :get endpoint as-token "" nil))))
        (is (= [401 "invalid_client"] (refusal (issue second-key scope))))
        (let [history (service "history")
              {:keys [old new boss]} @invitations]
          (is (= 2 (count (get history "credentials"))))
          (is (= {["create" "legacy:unknown" id] 1
                  ["rotate" "cli:operator" credential] 1
                  ["rotate" "cli:operator" second-credential] 1
                  ["revoke" "cli:operator" credential] 1
                  ["suspend" "cli:operator" id] 1
                  ["issue" id credential] 2
                  ["issue" id second-credential] 1
                  ["access:grant" id person] 1
                  ["access:grant" id boss] 1
                  ["access:revoke" id person] 3
                  ["invites:create" id person] 3
                  ["invites:resend" id old] 1
                  ["invites:cancel" id new] 1
                  ["app:rename" id a] 1}
                 (attribution (get history "events"))))
          (testing "papel efetivo e conexão são derivados no banco"
            (let [rows (keys (recorded id))]
              (is (= #{["create" nil nil nil]
                       ["rotate" "cli:operator" "idp_admin" "idp_admin"]
                       ["revoke" "cli:operator" "idp_operator" "idp_cli_operator"]
                       ["suspend" "cli:operator" "idp_admin" "idp_admin"]}
                     (set (map #(subvec % 0 4) (remove #(= id (second %)) rows)))))
              (is (= #{["idp_runtime" "idp_runtime"]}
                     (set (map #(subvec % 2 4) (filter #(= id (second %)) rows)))))))))
      (testing "convite e acesso escritos pelo serviço se ligam ao evento, com o papel efetivo"
        (let [{:keys [old new earlier later boss]} @invitations
              roles "idp_runtime idp_runtime idp_runtime idp_runtime"]
          (is (= {["invites:create" id person old person roles] 1
                  ["invites:resend" id old new person roles] 1
                  ["invites:create" id person earlier person roles] 1
                  ["invites:create" id person later person roles] 1}
                 (linked "application_invitations" "id" id)))
          (is (= {["access:grant" id person "grant" person roles] 1
                  ["access:revoke" id person "revoke" person roles] 3
                  ["access:grant" id boss "grant" boss roles] 1}
                 (linked "application_access_events" "action" id)))))
      (testing "o operador não escolhe o autor nem os papéis, e não lê os papéis"
        (let [denied ["42501" "ERROR: permission denied for table service_events"]]
          (doseq [column ["actor" "actor_role" "connection_role"]]
            (is (= denied
                   (sql-refusal operator
                                [(str "INSERT INTO public.service_events(correlation,service_id,action,target,"
                                      column ") VALUES(?,?,'rotate',?,'forjado')")
                                 (UUID/randomUUID) (parse-uuid id) (parse-uuid id)]))
                column)
            (is (= denied
                   (sql-refusal operator [(str "UPDATE public.service_events SET " column "='forjado' WHERE false")]))
                column))
          (doseq [column ["actor_role" "connection_role"]]
            (is (= denied (sql-refusal operator [(str "SELECT " column " FROM public.service_events")]))
                column)))))))

(deftest management-requires-live-delegation
  (logging/with-limits 0 #(files/with-private-directory exercise!)))
