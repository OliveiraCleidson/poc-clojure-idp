(ns poc-idp.password-test
  "AUTH-05: troca da própria senha no handler real. Usa o mesmo contêiner e as mesmas fixtures da integração.
  Senhas e hashes nunca entram em asserção que os imprima: comparações saem como booleano."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.util UUID]
           [java.util.concurrent CountDownLatch TimeUnit]))

(defn- encode [pairs]
  (str/join "&" (for [[k v] pairs]
                  (str (URLEncoder/encode ^String k "UTF-8") "=" (URLEncoder/encode ^String v "UTF-8")))))

(defn- form [current new-password]
  [["csrf" "synthetic-csrf"] ["current_password" current] ["new_password" new-password]])

(defn- change
  "POST da troca. options substitui o que o formulário legítimo levaria."
  ([app realm token pairs] (change app realm token pairs {}))
  ([app realm token pairs options]
   (let [{:keys [csrf request-origin method query]} (merge {:csrf "synthetic-csrf" :request-origin d/origin :method :post}
                                                           options)
         cookies (cond-> []
                   token (conj (str "idp_session_" realm "=" token))
                   csrf (conj (str "idp_csrf_" realm "=" csrf)))]
     (app (cond-> {:request-method method
                   :uri (str "/realms/" realm "/password")
                   :headers (cond-> {"content-type" "application/x-www-form-urlencoded"}
                              (seq cookies) (assoc "cookie" (str/join "; " cookies))
                              request-origin (assoc "origin" request-origin))
                   :body (ByteArrayInputStream. (.getBytes ^String (encode pairs) "UTF-8"))}
            query (assoc :query-string (encode query)))))))

(defn- new-secret []
  (str "Synthetic-new-" (UUID/randomUUID) "!"))

(defn- clear-attempts! [& accounts]
  (doseq [{:keys [realm email]} accounts]
    (it/independent-query "DELETE FROM login_attempts WHERE realm_id = ? AND email = ?" realm email)))

(defn- attempts
  "Contador compartilhado, lido por outra conexão."
  [{:keys [realm email]}]
  (or (:attempts (first (it/independent-query "SELECT attempts FROM login_attempts WHERE realm_id = ? AND email = ?"
                                              realm email)))
      0))

(defn- snapshot
  "Conta, geração, sessões com os prazos e auditoria."
  [{:keys [realm id]}]
  {:account (first (it/independent-query "SELECT active, auth_epoch, password_hash FROM realm_users WHERE realm_id = ? AND id = ?"
                                         realm id))
   :sessions (it/independent-query "SELECT encode(token_hash, 'hex') AS token, last_seen_at, idle_expires_at, absolute_expires_at FROM realm_sessions WHERE realm_id = ? AND user_id = ? ORDER BY 1"
                                   realm id)
   :events (:total (first (it/independent-query "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND user_id = ?"
                                                realm id)))})

(defn- unchanged? [before account]
  (= before (snapshot account)))

(defn- password-events [{:keys [realm id]}]
  (it/independent-query "SELECT actor_user_id, actor_role, connection_role, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'change_password' ORDER BY occurred_at"
                        realm id))

(defn- signs-in?
  "Autenticação pelo produto. Consome uma tentativa do limite."
  [runtime-ds {:keys [realm email]} password]
  (boolean (auth/authenticate! runtime-ds realm email (.toCharArray ^String password))))

(defn- logout-all-request
  ([app realm token] (logout-all-request app realm token {}))
  ([app realm token options]
   (let [{:keys [csrf cookie-csrf request-origin method pairs]} options
         csrf (if (contains? options :csrf) csrf "synthetic-csrf")
         cookie-csrf (if (contains? options :cookie-csrf) cookie-csrf csrf)
         request-origin (if (contains? options :request-origin) request-origin d/origin)
         cookies (cond-> []
                   token (conj (str "idp_session_" realm "=" token))
                   cookie-csrf (conj (str "idp_csrf_" realm "=" cookie-csrf)))
         pairs (or pairs [["csrf" csrf]])]
     (app {:request-method (or method :post)
           :uri (str "/realms/" realm "/logout-all")
           :headers (cond-> {"content-type" "application/x-www-form-urlencoded"}
                      (seq cookies) (assoc "cookie" (str/join "; " cookies))
                      request-origin (assoc "origin" request-origin))
           :body (ByteArrayInputStream. (.getBytes ^String (encode pairs) "UTF-8"))}))))

(defn- attempt-row [{:keys [realm email]}]
  (first (it/independent-query "SELECT attempts, window_started_at FROM login_attempts WHERE realm_id = ? AND email = ?"
                               realm email)))

(defn- realm-epoch [realm]
  (:session_epoch (first (it/independent-query "SELECT session_epoch FROM realms WHERE id = ?" realm))))

(defn- login-post [app realm account]
  (app {:request-method :post
        :uri (str "/realms/" realm "/login")
        :headers {"origin" d/origin
                  "cookie" (str "idp_csrf_" realm "=synthetic-csrf")
                  "content-type" "application/x-www-form-urlencoded"}
        :body (ByteArrayInputStream.
               (.getBytes ^String (encode [["csrf" "synthetic-csrf"] ["email" (:email account)]
                                           ["password" (:password account)]]) "UTF-8"))}))

(defn- world!
  "Realm A com duas contas; realm B com o mesmo e-mail e a mesma senha da ana. Uma sessão para cada."
  [admin-ds runtime-ds label]
  (let [suffix (str (UUID/randomUUID))
        a (:id (realms/create! admin-ds (str label " A " suffix)))
        b (:id (realms/create! admin-ds (str label " B " suffix)))
        ana (d/account! admin-ds a "ana")
        bruno (d/account! admin-ds a "bruno")
        ana-b (assoc ana :realm b
                     :id (:id (auth/provision! admin-ds b (:email ana) (.toCharArray ^String (:password ana)))))
        with-token #(assoc % :token (d/login runtime-ds %))
        world {:a a :b b :ana (with-token ana) :bruno (with-token bruno) :ana-b (with-token ana-b)}]
    (clear-attempts! ana bruno ana-b)
    world))

(deftest the-account-of-the-session-changes-its-password-and-loses-every-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a b ana bruno ana-b]} (world! admin-ds runtime-ds "Troca")
          app (server/handler runtime-ds d/origin false)
          other-token (d/login runtime-ds ana)
          ;; Login iniciado com a senha antiga, ainda sem sessão emitida.
          pending (auth/authenticate! runtime-ds a (:email ana) (.toCharArray ^String (:password ana)))
          _ (clear-attempts! ana)
          old-password (:password ana)
          new-password (new-secret)
          before (snapshot ana)
          others (mapv snapshot [bruno ana-b])
          response (atom nil)
          log (with-out-str
                (reset! response (change app a (:token ana)
                                         (into (form old-password new-password)
                                               ;; identificadores no corpo não escolhem a conta
                                               [["email" (:email bruno)] ["user_id" (str (:id bruno))]
                                                ["realm_id" (str b)]]))))
          correlation (get-in @response [:headers "x-correlation-id"])
          after (snapshot ana)]
      (testing "resposta: volta ao login e expira o cookie de sessão"
        (is (= 303 (:status @response)))
        (is (= (str "/realms/" a "/login") (get-in @response [:headers "location"])))
        (is (= "no-store" (get-in @response [:headers "cache-control"])))
        (is (= (str "idp_session_" a "=; Path=/realms/" a "/; HttpOnly; SameSite=Lax; Max-Age=0")
               (get-in @response [:headers "set-cookie"]))))
      (testing "hash, geração, sessões e auditoria no mesmo resultado"
        (is (true? (not= (get-in before [:account :password_hash]) (get-in after [:account :password_hash]))))
        (is (true? (str/starts-with? (get-in after [:account :password_hash]) "$argon2id$")))
        (is (= (inc (get-in before [:account :auth_epoch])) (get-in after [:account :auth_epoch])))
        (is (= [] (:sessions after)) "todas, inclusive a usada")
        (is (= [{:actor_user_id (:id ana) :actor_role "idp_runtime" :connection_role "idp_runtime" :result "changed"
                 :changed true :outcome "state_changed" :sessions_revoked 2 :correlation (parse-uuid correlation)}]
               (password-events ana))))
      (testing "outra conta e o mesmo e-mail em B não mudam"
        (is (true? (= others (mapv snapshot [bruno ana-b]))))
        (is (some? (auth/session-user runtime-ds b (:token ana-b)))))
      (testing "sessões antigas e emissão tardia são recusadas"
        (is (nil? (auth/session-user runtime-ds a (:token ana))))
        (is (nil? (auth/session-user runtime-ds a other-token)))
        (is (= 401 (:status (change app a other-token (form new-password (new-secret))))))
        (is (= :account-unavailable
               (try (auth/issue-session! runtime-ds a (:id ana) (:session_epoch pending) (:auth_epoch pending))
                    nil
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
        (is (= [] (:sessions (snapshot ana)))))
      (testing "ainda dentro do limite: a antiga falha e a nova entra"
        (is (= 1 (attempts ana)) "a troca certa também conta")
        (is (false? (signs-in? runtime-ds ana old-password)))
        (is (true? (signs-in? runtime-ds ana new-password)))
        (is (= 3 (attempts ana)))
        (is (true? (signs-in? runtime-ds ana-b old-password)) "a senha de B segue a mesma"))
      (testing "log HTTP com origem e CSRF conferidos, sem credenciais"
        (let [entry (json/read-str (str/trim log))]
          (is (= ["http_request" 303 true true] (mapv entry ["event" "status" "origin_match" "csrf_match"]))))
        (doseq [[label secret] [["senha antiga" old-password] ["senha nova" new-password] ["token" (:token ana)]
                                ["csrf" "synthetic-csrf"] ["e-mail" (:email ana)] ["hash" "$argon2"]]]
          (is (false? (str/includes? log secret)) label)))
      (testing "o operador lê o evento pela CLI existente"
        (let [events (get-in (it/cli "user" "events" (str a)) [:json "data" "events"])]
          (is (= ["change_password"]
                 (keep #(when (= (str (:id ana)) (get % "user_id")) (get % "action")) events))))))))

(deftest wrong-current-password-consumes-an-attempt-and-changes-nothing
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Errada")
          app (server/handler runtime-ds d/origin false)
          wrong (new-secret)
          new-password (new-secret)
          before (snapshot ana)
          response (atom nil)
          log (with-out-str (reset! response (change app a (:token ana) (form wrong new-password))))]
      (is (= 403 (:status @response)))
      (is (str/includes? (:body @response) "Senha atual inválida."))
      (is (nil? (get-in @response [:headers "set-cookie"])) "a sessão continua no navegador")
      (is (= 1 (attempts ana)))
      (is (true? (unchanged? before ana)) "hash, geração, prazos da sessão e auditoria")
      (is (= [403 true] ((juxt #(get % "status") #(get % "csrf_match")) (json/read-str (str/trim log)))))
      (is (false? (str/includes? log wrong)))
      (is (false? (str/includes? log new-password))))))

(deftest the-shared-limit-bars-the-right-password-before-verification
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Limite")
          app (server/handler runtime-ds d/origin false)
          right (:password ana)
          before (snapshot ana)
          refused (do (is (false? (signs-in? runtime-ds ana (new-secret))) "uma tentativa de login")
                      (vec (repeatedly 4 #(change app a (:token ana) (form (new-secret) (new-secret))))))
          calls (atom [])]
      (is (= 5 (attempts ana)) "login e troca somam na mesma janela")
      (is (= [403 403 403 403] (mapv :status refused)))
      (with-redefs [auth/hash-password (fn [_] (swap! calls conj :hash) "nao-usado")
                    password-hash-provider/verify-result
                    (fn [& _] (swap! calls conj :verify) {:valid? true})]
        (let [response (change app a (:token ana) (form right (new-secret)))]
          (is (= ((juxt :status :body) (first refused)) ((juxt :status :body) response))
              "mesma resposta da senha errada")))
      (is (= [] @calls) "o limite barra antes de qualquer Argon2id")
      (is (= 6 (attempts ana)))
      (is (true? (unchanged? before ana)))
      (testing "o login com a senha certa fica barrado pelas tentativas da troca"
        (is (false? (signs-in? runtime-ds ana right)))))))

(defn- window [{:keys [realm email]}]
  (first (it/independent-query "SELECT attempts, window_started_at FROM login_attempts WHERE realm_id = ? AND email = ?"
                               realm email)))

(deftest the-fifth-attempt-still-changes-and-the-new-password-waits-for-the-window
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Quinta")
          app (server/handler runtime-ds d/origin false)
          other-token (d/login runtime-ds ana)
          _ (clear-attempts! ana)
          new-password (new-secret)
          _ (dotimes [_ 4] (is (false? (signs-in? runtime-ds ana (new-secret)))))
          started (:window_started_at (window ana))]
      (is (= 4 (attempts ana)))
      (testing "a troca certa passa na quinta, encerra as sessões e não abre janela nova"
        (is (= 303 (:status (change app a (:token ana) (form (:password ana) new-password)))))
        (is (= [] (:sessions (snapshot ana))))
        (is (nil? (auth/session-user runtime-ds a other-token)))
        (is (= {:attempts 5 :window_started_at started} (window ana))))
      (testing "a entrada imediata com a senha nova é a sexta"
        (is (false? (signs-in? runtime-ds ana new-password)))
        (is (= {:attempts 6 :window_started_at started} (window ana))))
      (testing "vencida a janela só desta conta, a mesma senha entra e a contagem recomeça"
        (it/independent-query "UPDATE login_attempts SET window_started_at = now() - interval '16 minutes' WHERE realm_id = ? AND email = ?"
                              a (:email ana))
        (is (true? (signs-in? runtime-ds ana new-password)))
        (is (= 1 (attempts ana)))))))

(deftest argon2-runs-after-the-attempt-is-reserved-and-outside-the-realm-lock
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Fora da trava")
          app (server/handler runtime-ds d/origin false)
          current (:password ana)
          new-password (new-secret)
          seen (atom [])
          observe! (fn [step]
                     (swap! seen conj
                            {:step step
                             :attempts (attempts ana)
                             :lock-free (:free (first (d/query observer "SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0)) AS free"
                                                               (str a))))}))
          verify @#'password-hash-provider/verify-result
          hash-password auth/hash-password]
      (with-redefs [password-hash-provider/verify-result
                    (fn [encoded password rehash?] (observe! :verify) (verify encoded password rehash?))
                    auth/hash-password (fn [password] (observe! :hash) (hash-password password))]
        (is (= 303 (:status (change app a (:token ana) (form current new-password))))))
      (is (= [{:step :verify :attempts 1 :lock-free true}
              {:step :hash :attempts 1 :lock-free true}]
             @seen)))))

(deftest password-arrays-are-zeroed-on-success-and-on-every-early-exit
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Vetores")
          zeroed? (fn [& arrays] (every? (fn [^chars array] (every? #(= \u0000 %) array)) arrays))
          attempt (fn [token current new-password]
                    (let [current-array (.toCharArray ^String current)
                          new-array (.toCharArray ^String new-password)
                          outcome (try (auth/change-password! runtime-ds a token current-array new-array (UUID/randomUUID))
                                       :changed
                                       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))]
                      [outcome (zeroed? current-array new-array)]))]
      (is (= [:password-policy true] (attempt (:token ana) (:password ana) "curta")))
      (is (= [:session-invalid true] (attempt (str/join (repeat 43 "A")) (:password ana) (new-secret))))
      (is (= [:current-password-refused true] (attempt (:token ana) (new-secret) (new-secret))))
      (is (= [:current-password-refused true]
             (do (dotimes [_ 5] (attempt (:token ana) (new-secret) (new-secret)))
                 (attempt (:token ana) (:password ana) (new-secret))))
          "limite")
      (clear-attempts! ana)
      (is (= [:changed true] (attempt (:token ana) (:password ana) (new-secret)))))))

(deftest invalid-form-and-untrusted-requests-consume-no-attempt
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Formulário")
          app (server/handler runtime-ds d/origin false)
          current (:password ana)
          new-password (new-secret)
          before (snapshot ana)
          valid (form current new-password)
          without (fn [field] (vec (remove #(= field (first %)) valid)))
          blank (fn [field] (mapv (fn [[k v]] [k (if (= field k) "" v)]) valid))]
      (testing "ausente, vazia ou repetida: 400"
        (doseq [[label pairs] [["sem senha atual" (without "current_password")]
                               ["sem senha nova" (without "new_password")]
                               ["senha atual vazia" (blank "current_password")]
                               ["senha nova vazia" (blank "new_password")]
                               ["senha atual repetida" (conj valid ["current_password" current])]
                               ["senha nova repetida" (conj valid ["new_password" new-password])]]]
          (is (= 400 (:status (change app a (:token ana) pairs))) label)))
      (testing "senha na query não é lida"
        (is (= 400 (:status (change app a (:token ana) [["csrf" "synthetic-csrf"]]
                                    {:query [["current_password" current] ["new_password" new-password]]})))))
      (testing "Origin e CSRF"
        (doseq [[label pairs options]
                [["sem origin" valid {:request-origin nil}]
                 ["outra origem" valid {:request-origin "http://evil.example"}]
                 ["origem null" valid {:request-origin "null"}]
                 ["sem cookie csrf" valid {:csrf nil}]
                 ["sem campo csrf" (without "csrf") {}]
                 ["campo divergente" (conj (without "csrf") ["csrf" "outro"]) {}]
                 ["campo repetido" (conj valid ["csrf" "synthetic-csrf"]) {}]
                 ["ambos vazios" (conj (without "csrf") ["csrf" ""]) {:csrf ""}]
                 ["só espaços" (conj (without "csrf") ["csrf" "   "]) {:csrf "   "}]]]
          (is (= 403 (:status (change app a (:token ana) pairs options))) label)))
      (testing "outro método e realm inexistente"
        (is (= 404 (:status (change app a (:token ana) valid {:method :get}))))
        (is (= 404 (:status (change app (UUID/randomUUID) (:token ana) valid)))))
      (is (= 0 (attempts ana)))
      (is (true? (unchanged? before ana))))))

(deftest invalid-session-context-is-refused-without-renewal
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a b ana bruno ana-b]} (world! admin-ds runtime-ds "Contexto")
          app (server/handler runtime-ds d/origin false)
          valid (form (:password ana) (new-secret))
          idle (d/login runtime-ds ana)
          absolute (d/login runtime-ds ana)
          _ (it/independent-query "UPDATE realm_sessions SET idle_expires_at = now() - interval '1 second' WHERE token_hash = ?"
                                  (it/token-hash idle))
          _ (it/independent-query "UPDATE realm_sessions SET absolute_expires_at = now() - interval '1 second' WHERE token_hash = ?"
                                  (it/token-hash absolute))
          _ (clear-attempts! ana bruno ana-b)
          before (mapv snapshot [ana bruno ana-b])
          stored (:token (first (:sessions (first before))))
          refused (fn [realm token] (change app realm token valid))]
      (doseq [[label realm token] [["sem cookie" a nil]
                                   ["token inventado" a (str/join (repeat 43 "A"))]
                                   ["hash armazenado" a stored]
                                   ["sessão de B em A" a (:token ana-b)]
                                   ["sessão de A em B, mesmo e-mail e senha" b (:token ana)]
                                   ["prazo ocioso vencido" a idle]
                                   ["prazo absoluto vencido" a absolute]]]
        (let [response (refused realm token)]
          (is (= 401 (:status response)) label)
          (is (nil? (get-in response [:headers "set-cookie"])) label)))
      (is (true? (= before (mapv snapshot [ana bruno ana-b]))))
      (is (= [0 0 0] (mapv attempts [ana bruno ana-b])))
      (testing "conta suspensa"
        (auth/operator-write! admin-ds a (:id bruno) "suspend")
        (is (= 401 (:status (change app a (:token bruno) (form (:password bruno) (new-secret))))))
        (is (= 0 (attempts bruno))))
      (testing "realm inativo"
        (realms/set-active! admin-ds (str a) false)
        (is (= 403 (:status (refused a (:token ana)))))
        (is (= 0 (attempts ana)))
        (is (= :session-invalid
               (try (auth/change-password! runtime-ds a (:token ana) (.toCharArray ^String (:password ana))
                                           (.toCharArray "Synthetic-never-used!") (UUID/randomUUID))
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
            "o caso de uso recusa mesmo sem a guarda da rota")))))

(defn- runtime-datasource
  "Conexões do runtime sem os prazos do pool: a espera pela trava não vira timeout durante o ensaio."
  []
  (jdbc/get-datasource {:jdbcUrl (System/getProperty "IDP_RUNTIME_DATABASE_URL")
                        :user (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                        :password (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")}))

(defn- wait-until [condition]
  (let [deadline (+ (System/currentTimeMillis) 10000)]
    (loop []
      (cond (condition) true
            (< (System/currentTimeMillis) deadline) (do (Thread/sleep 20) (recur))
            :else false))))

(defn- queued
  "Segura a trava do realm, enfileira os pedidos já com o Argon2id feito, roda before-release na transação que
  segura a trava e libera."
  [realm requests before-release]
  (with-open [holder (d/superuser)
              observer (d/superuser)]
    (.setAutoCommit holder false)
    (auth/lock-realm! holder realm)
    (let [holder-pid (:pid (first (d/query holder "SELECT pg_backend_pid() AS pid")))
          results (mapv #(future (%)) requests)]
      (try
        (is (wait-until #(= (count requests)
                            (:total (first (d/query observer "SELECT count(*) AS total FROM pg_stat_activity WHERE wait_event = 'advisory' AND ? = ANY(pg_blocking_pids(pid))"
                                                    holder-pid)))))
            "todos aguardam a trava do realm")
        (before-release holder observer)
        (.commit holder)
        (mapv #(it/await-signal! % 10000 "troca enfileirada") results)
        (finally
          (.rollback holder)
          (run! future-cancel results))))))

(deftest two-sessions-changing-at-once-record-a-single-change
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Concorrência")
          app (server/handler (runtime-datasource) d/origin false)
          other-token (d/login runtime-ds ana)
          _ (clear-attempts! ana)
          current (:password ana)
          candidates [(new-secret) (new-secret)]
          before (snapshot ana)
          statuses (mapv :status (queued a
                                         (mapv (fn [token new-password]
                                                 #(change app a token (form current new-password)))
                                               [(:token ana) other-token]
                                               candidates)
                                         (fn [_ _])))
          winner (first (keep (fn [[status candidate]] (when (= 303 status) candidate))
                              (map vector statuses candidates)))]
      (is (= [303 401] (sort statuses)))
      (is (= (inc (get-in before [:account :auth_epoch])) (get-in (snapshot ana) [:account :auth_epoch])))
      (is (= 1 (count (password-events ana))))
      (is (= 2 (attempts ana)) "as duas conferências contam")
      (is (true? (signs-in? runtime-ds ana winner))))))

(deftest change-revalidates-after-the-realm-lock-wait
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [app (server/handler (runtime-datasource) d/origin false)
          attempt
          (fn [label prepare before-release]
            (testing label
              (let [{:keys [a ana] :as world} (world! admin-ds runtime-ds "Espera")
                    current (:password ana)
                    new-password (new-secret)
                    hash-of #(get-in (snapshot ana) [:account :password_hash])
                    before (hash-of)]
                (prepare world)
                (is (= [401]
                       (mapv :status (queued a [#(change app a (:token ana) (form current new-password))]
                                             (fn [holder observer] (before-release world holder observer))))))
                (is (true? (= before (hash-of))))
                (is (= [] (password-events ana)))
                (is (= 1 (attempts ana))))))
          nothing (fn [_])]
      (attempt "conta suspensa na fila" nothing
               (fn [{:keys [a ana]} holder _]
                 (d/query holder "SELECT write_status FROM idp_api.account_write(?::uuid, ?::uuid, 'suspend', NULL, gen_random_uuid())"
                          a (:id ana))))
      (attempt "sessão encerrada na fila" nothing
               (fn [{:keys [ana]} holder _]
                 (d/query holder "DELETE FROM realm_sessions WHERE token_hash = ?" (it/token-hash (:token ana)))))
      ;; Só a geração muda e a sessão fica: isola a conferência de auth_epoch.
      (attempt "geração mudou na fila" nothing
               (fn [{:keys [ana]} holder _]
                 (d/query holder "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?" (:id ana))))
      (attempt "realm desativado na fila" nothing
               (fn [{:keys [a]} holder _]
                 (d/query holder "UPDATE realms SET active = FALSE WHERE id = ?" a)))
      (doseq [column ["idle_expires_at" "absolute_expires_at"]]
        (attempt (str "sessão vence na fila por " column)
                 (fn [{:keys [ana]}]
                   (it/independent-query (str "UPDATE realm_sessions SET " column " = clock_timestamp() + interval '4 seconds' WHERE user_id = ?")
                                         (:id ana)))
                 (fn [{:keys [ana]} _ observer]
                   (let [valid? #(:valid (first (d/query observer (str "SELECT " column " > clock_timestamp() AS valid FROM realm_sessions WHERE user_id = ?")
                                                         (:id ana))))]
                     (is (true? (valid?)) "o pedido entrou na fila ainda dentro do prazo")
                     (is (wait-until #(not (valid?))) "o prazo venceu durante a espera"))))))))

(deftest a-late-audit-failure-rolls-back-hash-epoch-and-sessions
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Falha na troca")
          app (server/handler runtime-ds d/origin false)
          current (:password ana)
          new-password (new-secret)
          before (snapshot ana)]
      ;; A auditoria é o último comando: a violação prova que hash, geração e sessões já tinham sido escritos.
      (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events ADD CONSTRAINT fixture_no_audit CHECK (action <> 'change_password') NOT VALID"])
      (try
        (let [response (change app a (:token ana) (form current new-password))]
          (is (= 503 (:status response)))
          (is (nil? (get-in response [:headers "set-cookie"]))))
        (is (true? (unchanged? before ana)))
        (is (= 1 (attempts ana)) "a reserva fica fora da transação desfeita")
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events DROP CONSTRAINT IF EXISTS fixture_no_audit"])))
      (is (some? (auth/session-user runtime-ds a (:token ana))))
      (is (= 303 (:status (change app a (:token ana) (form current new-password)))) "sem a falha, aplica"))))

(deftest database-restricts-the-password-function
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              admin (d/connect "ADMIN")
              runtime (d/connect "RUNTIME")
              root (d/superuser)]
    (let [{:keys [a ana bruno]} (world! admin-ds runtime-ds "Banco da troca")
          call "SELECT change_status FROM idp_api.change_password(?::uuid, ?::text, ?::uuid, ?::bigint, ?::text, ?::uuid)"
          new-hash "$argon2id$synthetic-not-a-real-hash"
          epoch (get-in (snapshot ana) [:account :auth_epoch])
          status (fn [connectable {:keys [realm token user auth-epoch encoded]
                                   :or {realm a token (:token ana) user (:id ana) auth-epoch epoch encoded new-hash}}]
                   (:change_status (first (d/query connectable call realm token user auth-epoch encoded (UUID/randomUUID)))))
          before (mapv snapshot [ana bruno])]
      (testing "o runtime não escreve o hash nem a auditoria; só executa a função"
        (doseq [statement ["UPDATE realm_users SET password_hash = password_hash WHERE FALSE"
                           "INSERT INTO user_admin_events (correlation) SELECT correlation FROM user_admin_events WHERE FALSE"
                           "UPDATE user_admin_events SET action = action WHERE FALSE"
                           "DELETE FROM user_admin_events WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement))
        (is (= [{:owner_reads false :owner_writes true :runtime_writes false}]
               (d/query root "SELECT has_column_privilege('idp_api_owner', 'public.realm_users', 'password_hash', 'SELECT') AS owner_reads, has_column_privilege('idp_api_owner', 'public.realm_users', 'password_hash', 'UPDATE') AS owner_writes, has_column_privilege('idp_runtime', 'public.realm_users', 'password_hash', 'UPDATE') AS runtime_writes"))))
      (testing "operador e administrador SQL não executam"
        (doseq [connection [operator admin]]
          (is (= "42501" (d/sql-state #(status connection {}))))))
      (testing "isolamento e argumentos"
        (doseq [level [java.sql.Connection/TRANSACTION_REPEATABLE_READ java.sql.Connection/TRANSACTION_SERIALIZABLE]]
          (with-open [connection (d/connect "RUNTIME")]
            (.setTransactionIsolation connection level)
            (is (= "25000" (d/sql-state #(status connection {}))))))
        (doseq [[label arguments] [["realm nulo" {:realm nil}] ["conta nula" {:user nil}] ["geração nula" {:auth-epoch nil}]
                                   ["hash nulo" {:encoded nil}] ["texto que não é Argon2id" {:encoded "senha-em-claro"}]]]
          (is (= "22023" (d/sql-state #(status runtime arguments))) label)))
      (testing "token nulo, outra conta e outra geração não casam com a sessão"
        (is (= "session_invalid" (status runtime {:token nil})))
        (is (= "session_invalid" (status root {:token nil})) "nem para superusuário")
        (is (= "session_invalid" (status runtime {:user (:id bruno)})))
        (is (= "session_invalid" (status runtime {:auth-epoch (inc epoch)}))))
      (is (true? (= before (mapv snapshot [ana bruno]))))
      (testing "ator é o papel assumido e a conexão é o login, como na V006"
        (jdbc/execute! root ["SET ROLE idp_runtime"])
        (is (= "ok" (status root {})))
        (jdbc/execute! root ["RESET ROLE"])
        (is (= [["idp_runtime" (System/getProperty "POC_IDP_SUPERUSER")]]
               (mapv (juxt :actor_role :connection_role) (password-events ana))))))))

;; V010 povoada: V011 acrescenta change_password; V012 preserva o histórico e acrescenta logout_all.
(deftest populated-v010-upgrades-and-reapplies-keeping-the-audit
  (let [database "poc_idp_auth05_test"
        url #(str/replace (System/getProperty (str "IDP_" % "_DATABASE_URL")) "/poc_idp_local_test" (str "/" database))
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database)
                     (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" ""))
        action-check "SELECT conname::text, pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass AND conname LIKE 'user_admin_events_action%'"]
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
                    operator (d/connect "OPERATOR" (url "OPERATOR"))
                    runtime (d/connect "RUNTIME" (url "RUNTIME"))]
          (doseq [migration (take 10 migrations/migrations)]
            (jdbc/execute! migrator [(slurp (io/resource migration))]))
          (jdbc/execute! root [(fixture "grants.sql")])
          (let [realm (UUID/randomUUID)
                user (UUID/randomUUID)
                token (str/join (repeat 43 "s"))
                first-password (new-secret)
                second-password (new-secret)
                third-password (new-secret)
                events #(d/query root "SELECT * FROM user_admin_events ORDER BY occurred_at, id")
                acls #(vector (d/query root "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                              (d/query root "SELECT attrelid::regclass::text AS relation, attname::text, attacl::text FROM pg_attribute WHERE attacl IS NOT NULL ORDER BY 1, 2")
                              (d/query root "SELECT relname::text, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1"))
                session! #(jdbc/execute! root ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, now() + interval '5 minutes', now() + interval '1 hour')"
                                               (it/token-hash token) realm user])
                app (server/handler runtime d/origin false)]
            (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V010')" realm])
            (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'troca@example.test', ?)"
                                 user realm (auth/hash-password (.toCharArray ^String first-password))])
            (doseq [action ["suspend" "reactivate" "grant_admin" "revoke_admin"]]
              (auth/operator-write! operator realm user action))
            (let [history (events)]
              (is (= ["suspend" "reactivate" "grant_admin" "revoke_admin"] (mapv :action history)))
              (jdbc/execute! migrator [(slurp (io/resource "migrations/V011__password_change.sql"))])
              (jdbc/execute! root [(fixture "grants.sql")])
              (is (true? (= history (events))) "o histórico não é reescrito")
              (session!)
              (is (= 303 (:status (change app realm token (form first-password second-password)))))
              (let [v011-history (events)]
                (is (= 5 (count v011-history)))
                (is (:applied (migrations/migrate! migrator)))
                (jdbc/execute! root [(fixture "grants.sql")])
                (is (true? (= v011-history (events))) "V012 mantém o histórico V011")
                (let [old-cookie (logout-all-request app realm token)]
                  (is (= 401 (:status old-cookie)) "a senha já revogou o cookie antes de logout_all")
                  (is (nil? (get-in old-cookie [:headers "set-cookie"]))))
                (session!)
                (is (= 303 (:status (logout-all-request app realm token))) "logout_all depois da V012")
                (let [audited (events)
                      constraint (d/query root action-check)
                      granted (acls)]
                  (is (= 6 (count audited)))
                  (is (= ["user_admin_events_action_v006_check"] (mapv :conname constraint)))
                  (is (every? #(str/includes? (:definition (first constraint)) (str "'" % "'"))
                              ["suspend" "reactivate" "grant_admin" "revoke_admin" "change_password" "logout_all"]))
                  (is (:applied (migrations/migrate! migrator)))
                  (is (:applied (migrations/migrate! migrator)))
                  (with-open [bootstrap (d/superuser (url "ADMIN"))]
                    (jdbc/execute! bootstrap [(fixture "api-bootstrap.sql")]))
                  (jdbc/execute! root [(fixture "grants.sql")])
                  (is (true? (= audited (events))) "auditoria preservada")
                  (is (= constraint (d/query root action-check)))
                  (is (= granted (acls)))
                  (testing "logout_all e segunda troca depois das reaplicações"
                    (session!)
                    (is (= 303 (:status (logout-all-request app realm token))))
                    (is (= 7 (count (events))))
                    (session!)
                    (is (= 303 (:status (change app realm token (form second-password third-password)))))
                    (is (= 8 (count (events)))))))))))
      (finally
        (with-open [superuser (d/superuser)]
          (jdbc/execute! superuser [(str "DROP DATABASE " database " WITH (FORCE)")]))))))

(deftest logout-all-preserves-authentication-state-and-refuses-old-cookies
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a b ana bruno ana-b]} (world! admin-ds runtime-ds "Logout todas")
          app (server/handler runtime-ds d/origin false)
          page (app {:request-method :get :uri (str "/realms/" a "/session")
                     :headers {"cookie" (str "idp_session_" a "=" (:token ana)
                                             "; idp_csrf_" a "=synthetic-csrf")}})
          second-token (d/login runtime-ds ana)
          pending-ana (auth/authenticate! runtime-ds a (:email ana) (.toCharArray ^String (:password ana)))
          pending-bruno (auth/authenticate! runtime-ds a (:email bruno) (.toCharArray ^String (:password bruno)))
          _ (auth/authenticate! runtime-ds b (:email ana-b) (.toCharArray ^String (:password ana-b)))
          _ (it/independent-query "UPDATE login_attempts SET attempts = 3, window_started_at = statement_timestamp() - interval '5 minutes' WHERE realm_id = ? AND email = ?"
                                  a (:email ana))
          _ (it/independent-query "UPDATE login_attempts SET attempts = 3, window_started_at = statement_timestamp() - interval '5 minutes' WHERE realm_id = ? AND email = ?"
                                  a (:email bruno))
          _ (it/independent-query "UPDATE login_attempts SET attempts = 3, window_started_at = statement_timestamp() - interval '5 minutes' WHERE realm_id = ? AND email = ?"
                                  b (:email ana-b))
          attempt-before (attempt-row ana)
          bruno-attempt-before (attempt-row bruno)
          homonym-attempt-before (attempt-row ana-b)
          ana-before (snapshot ana)
          bruno-before (snapshot bruno)
          homonym-before (snapshot ana-b)
          a-epoch-before (realm-epoch a)
          b-epoch-before (realm-epoch b)
          response (logout-all-request app a (:token ana))
          after (snapshot ana)
          event (last (it/independent-query "SELECT action, user_id, actor_user_id, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'logout_all' ORDER BY occurred_at, id"
                                            a (:id ana)))
          correlation (get-in response [:headers "x-correlation-id"])]
      (is (every? #(and (= 3 (:attempts %)) (some? (:window_started_at %)))
                  [attempt-before bruno-attempt-before homonym-attempt-before]))
      (is (str/includes? (:body page) (str "/realms/" a "/logout")))
      (is (str/includes? (:body page) (str "/realms/" a "/logout-all")))
      (is (not (str/includes? (:body page) "name=\"password\"")))
      (is (not (str/includes? (:body page) "name=\"user_id\"")))
      (is (= 303 (:status response)))
      (is (= (str "idp_session_" a "=; Path=/realms/" a "/; HttpOnly; SameSite=Lax; Max-Age=0")
             (get-in response [:headers "set-cookie"])))
      (is (= (inc (get-in ana-before [:account :auth_epoch])) (get-in after [:account :auth_epoch])))
      (is (true? (= (get-in ana-before [:account :password_hash]) (get-in after [:account :password_hash]))))
      (is (= [] (:sessions after)))
      (is (= 2 (:sessions_revoked event)))
      (is (= "logout_all" (:action event)))
      (is (= (:id ana) (:user_id event) (:actor_user_id event)))
      (is (= correlation (str (:correlation event))))
      (is (= a-epoch-before (realm-epoch a)))
      (is (= b-epoch-before (realm-epoch b)))
      (is (true? (= bruno-before (snapshot bruno))))
      (is (true? (= homonym-before (snapshot ana-b))))
      (is (= 3 (:attempts attempt-before)))
      (is (= 3 (:attempts bruno-attempt-before)))
      (is (= 3 (:attempts homonym-attempt-before)))
      (is (true? (= attempt-before (attempt-row ana))))
      (is (true? (= bruno-attempt-before (attempt-row bruno))))
      (is (true? (= homonym-attempt-before (attempt-row ana-b))))
      (is (= :account-unavailable
             (try (auth/issue-session! runtime-ds a (:id pending-ana) (:session_epoch pending-ana) (:auth_epoch pending-ana))
                  (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
      (is (string? (auth/issue-session! runtime-ds a (:id pending-bruno)
                                        (:session_epoch pending-bruno) (:auth_epoch pending-bruno))))
      (let [login (login-post app a ana)
            new-cookie (second (re-find #"idp_session_[^=]+=([^;]+)" (get-in login [:headers "set-cookie"])))
            after-login (attempt-row ana)
            deadlines (first (it/independent-query "SELECT idle_expires_at > statement_timestamp() AS idle_valid, absolute_expires_at > statement_timestamp() AS absolute_valid FROM realm_sessions WHERE token_hash = ?"
                                                   (it/token-hash new-cookie)))
            user-after-login (auth/session-user runtime-ds a new-cookie)
            before-stale (snapshot ana)
            event-count (:total (first (it/independent-query "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'logout_all'"
                                                             a (:id ana))))
            stale (logout-all-request app a second-token)
            after-stale (snapshot ana)]
        (is (= 303 (:status login)))
        (is (= 4 (:attempts after-login)))
        (is (= (:window_started_at attempt-before) (:window_started_at after-login)))
        (is (= (:id ana) (:id user-after-login)))
        (is (true? (:idle_valid deadlines)))
        (is (true? (:absolute_valid deadlines)))
        (is (= 401 (:status stale)))
        (is (nil? (get-in stale [:headers "set-cookie"])))
        (is (true? (= before-stale after-stale)))
        (is (= 1 event-count))
        (is (= event-count (:total (first (it/independent-query "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'logout_all'"
                                                                a (:id ana))))))))))

(deftest logout-all-origin-csrf-and-log-guards
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Logout guards")
          app (server/handler runtime-ds d/origin false)
          bad-origin (logout-all-request app a (:token ana) {:request-origin "https://elsewhere.example"})
          bad-csrf-response (atom nil)
          bad-csrf-output (with-out-str
                            (reset! bad-csrf-response
                                    (logout-all-request app a (:token ana)
                                                        {:csrf "wrong" :cookie-csrf "synthetic-csrf"})))]
      (is (= 403 (:status bad-origin)))
      (is (= 403 (:status @bad-csrf-response)) "CSRF divergente")
      (is (str/includes? bad-csrf-output "\"csrf_match\":false"))
      (is (= (:id ana) (:id (auth/session-user runtime-ds a (:token ana)))) "a sessão permanece válida após as recusas")
      (let [response (atom nil)
            output (with-out-str (reset! response (logout-all-request app a (:token ana))))]
        (is (= 303 (:status @response)))
        (is (str/includes? output "\"csrf_match\":true"))
        (is (not (str/includes? output (:token ana))))))))

(deftest concurrent-logout-all-revokes-once-and-rechecks-expiry-after-the-lock
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [app (server/handler (runtime-datasource) d/origin false)
          {:keys [a ana]} (world! admin-ds runtime-ds "Logout concorrente")
          second-token (d/login runtime-ds ana)
          before (snapshot ana)
          responses (mapv :status (queued a [#(logout-all-request app a (:token ana))
                                             #(logout-all-request app a second-token)] (fn [_ _])))]
      (is (= [303 401] (sort responses)))
      (is (= (inc (get-in before [:account :auth_epoch])) (get-in (snapshot ana) [:account :auth_epoch])))
      (is (= [] (:sessions (snapshot ana))))
      (is (= 1 (count (it/independent-query "SELECT id FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'logout_all'"
                                            a (:id ana)))))
      (let [fresh-token (d/login runtime-ds ana)
            epoch (get-in (snapshot ana) [:account :auth_epoch])
            response (first (map :status
                                 (queued a [#(logout-all-request app a fresh-token)]
                                         (fn [_ _]
                                           (it/independent-query "UPDATE realm_sessions SET idle_expires_at = statement_timestamp() - interval '1 second' WHERE token_hash = ?"
                                                                 (it/token-hash fresh-token))))))]
        (is (= 401 response))
        (is (= epoch (get-in (snapshot ana) [:account :auth_epoch])))
        (is (= 1 (count (it/independent-query "SELECT id FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'logout_all'"
                                              a (:id ana)))))))))

(deftest logout-all-late-audit-failure-rolls-back-epoch-and-sessions
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              migration-ds (db/datasource :migration)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Logout rollback")
          app (server/handler runtime-ds d/origin false)
          before (snapshot ana)
          attempt-before (attempt-row ana)]
      (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events ADD CONSTRAINT fixture_no_logout CHECK (action <> 'logout_all') NOT VALID"])
      (try
        (let [response (logout-all-request app a (:token ana))]
          (is (= 503 (:status response)))
          (is (nil? (get-in response [:headers "set-cookie"]))))
        (is (true? (unchanged? before ana)))
        (is (true? (= attempt-before (attempt-row ana))))
        (finally
          (jdbc/execute! migration-ds ["ALTER TABLE user_admin_events DROP CONSTRAINT IF EXISTS fixture_no_logout"])))
      (is (= 303 (:status (logout-all-request app a (:token ana)))) "sem a falha, aplica"))))

(deftest logout-all-function-validates-context-and-isolation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")
              admin (d/connect "ADMIN")
              runtime (d/connect "RUNTIME")]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Logout contexto")
          call "SELECT logout_status FROM idp_api.logout_all(?::uuid, ?::text, ?::uuid)"
          status (fn [connection realm token correlation]
                   (:logout_status (first (d/query connection call realm token correlation))))]
      (is (= "42501" (d/sql-state #(status operator a (:token ana) (UUID/randomUUID)))))
      (is (= "42501" (d/sql-state #(status admin a (:token ana) (UUID/randomUUID)))))
      (is (= "22023" (d/sql-state #(status runtime nil (:token ana) (UUID/randomUUID)))))
      (is (= "22023" (d/sql-state #(status runtime a (:token ana) nil))))
      (is (= "session_invalid" (status runtime a nil (UUID/randomUUID))))
      (with-open [connection (d/connect "RUNTIME")]
        (.setTransactionIsolation connection java.sql.Connection/TRANSACTION_SERIALIZABLE)
        (is (= "25000" (d/sql-state #(status connection a (:token ana) (UUID/randomUUID)))))))))

(deftest login-rehash-is-audited-once-and-password-change-wins-after-verification
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [realm (:id (realms/create! admin-ds (str "Rehash " (UUID/randomUUID))))
          weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
          account (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                    #(d/account! admin-ds realm "rehash"))
          old-hash (:password_hash (first (it/independent-query
                                           "SELECT password_hash FROM realm_users WHERE realm_id = ? AND id = ?"
                                           realm (:id account))))
          prior-token (d/login runtime-ds account)
          invalid-login (auth/login-session! runtime-ds realm (:email account)
                                             (.toCharArray "Synthetic-invalid-rehash-password") (UUID/randomUUID))
          entered (CountDownLatch. 2)
          release (CountDownLatch. 1)
          correlations [(UUID/randomUUID) (UUID/randomUUID)]
          candidates (atom {})
          correlation (ThreadLocal.)
          verify password-hash-provider/verify-result
          login auth/login-session!
          safe-login (fn [& args]
                       (.set correlation (last args))
                       (try (if (login (first args) (second args) (nth args 2) (nth args 3) (last args))
                              :session :refused)
                            (finally (.remove correlation))))
          safe-verify (fn [& args]
                        (let [result (apply verify args)
                              id (.get correlation)]
                          (when (and id (:password-hash-update result))
                            (swap! candidates assoc id (:password-hash-update result))
                            (.countDown entered)
                            (when-not (.await release 30 TimeUnit/SECONDS)
                              (throw (ex-info "barreira de rehash não liberada" {:code :test-timeout}))))
                          result))
          results (with-redefs [password-hash-provider/verify-result safe-verify]
                    (let [a (future (safe-login runtime-ds realm (:email account)
                                                (.toCharArray ^String (:password account)) (first correlations)))
                          b (future (safe-login runtime-ds realm (:email account)
                                                (.toCharArray ^String (:password account)) (second correlations)))]
                      (try
                        (let [both? (.await entered 30 TimeUnit/SECONDS)
                              _ (.countDown release)
                              outcomes (mapv (fn [pending]
                                               (try (deref pending 30000 :timeout)
                                                    (catch Throwable error error))) [a b])]
                          (when-let [error (first (filter #(instance? Throwable %) outcomes))]
                            (throw error))
                          {:both? both? :results outcomes})
                        (finally
                          (.countDown release)
                          (doseq [pending [a b]]
                            (when (= :timeout (deref pending 30000 :timeout))
                              (future-cancel pending)))))))
          state (snapshot account)
          rehash-events (it/independent-query
                         "SELECT actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'rehash_password'"
                         realm (:id account))
          winner (:correlation (first rehash-events))
          exact-winner? (= (get @candidates winner) (get-in state [:account :password_hash]))]
      (is (nil? invalid-login) "senha inválida não recebe sessão nem candidato de rehash")
      (is (true? (:both? results)) "os dois logins chegaram à barreira depois de gerar candidato")
      (is (= [:session :session] (:results results)))
      (is (true? (not= old-hash (get-in state [:account :password_hash])))
          "a comparação do PHC ocorre sem expor o valor em falha")
      (is (true? exact-winner?) "o PHC persistido corresponde ao candidato da correlação auditada")
      (is (= 0 (get-in state [:account :auth_epoch])))
      (is (= 3 (count (:sessions state))) "a sessão anterior e as duas novas continuam válidas")
      (is (= 1 (count rehash-events)))
      (is (= {:actor_role "idp_runtime" :connection_role "idp_runtime" :action "rehash_password"
              :result "changed" :changed true :outcome "state_changed" :sessions_revoked 0}
             (dissoc (first rehash-events) :correlation)))
      (is (contains? (set correlations) winner))
      (is (some? (auth/session-user runtime-ds realm prior-token)))
      (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
        #(is (true? (:valid? (password-hash-provider/verify-result
                              (get-in state [:account :password_hash])
                              (.toCharArray ^String (:password account)))))))
      (is (true? (:valid? (password-hash-provider/verify-result
                           (get-in state [:account :password_hash])
                           (.toCharArray ^String (:password account))))))))
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [realm (:id (realms/create! admin-ds (str "Rehash troca " (UUID/randomUUID))))
          weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
          account (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                    #(d/account! admin-ds realm "rehash-change"))
          token (d/login runtime-ds account)
          entered (CountDownLatch. 1)
          release (CountDownLatch. 1)
          verify password-hash-provider/verify-result
          login auth/login-session!
          first-candidate? (atom false)
          safe-login (fn [& args]
                       (try (if (login (first args) (second args) (nth args 2) (nth args 3) (last args))
                              :session :refused)
                            (catch clojure.lang.ExceptionInfo error
                              (if (= :account-unavailable (:code (ex-data error)))
                                :stale-generation
                                (throw error)))))
          safe-verify (fn [& args]
                        (let [result (apply verify args)]
                          (when (and (:password-hash-update result)
                                     (compare-and-set! first-candidate? false true))
                            (.countDown entered)
                            (when-not (.await release 30 TimeUnit/SECONDS)
                              (throw (ex-info "barreira de troca não liberada" {:code :test-timeout}))))
                          result))
          login-result (with-redefs [password-hash-provider/verify-result safe-verify]
                         (let [pending (future (safe-login runtime-ds realm (:email account)
                                                           (.toCharArray ^String (:password account)) (UUID/randomUUID)))]
                           (try
                             (let [reached? (.await entered 30 TimeUnit/SECONDS)]
                               (when-not reached? (.countDown release))
                               (when reached?
                                 (auth/change-password! runtime-ds realm token
                                                        (.toCharArray ^String (:password account))
                                                        (.toCharArray "Synthetic-recovery-wins-2026") (UUID/randomUUID)))
                               (.countDown release)
                               {:reached? reached? :outcome (deref pending 30000 :timeout)})
                             (finally
                               (.countDown release)
                               (when (= :timeout (deref pending 30000 :timeout))
                                 (future-cancel pending))))))
          winner (password-hash-provider/verify-result
                  (:password_hash (first (it/independent-query
                                          "SELECT password_hash FROM realm_users WHERE realm_id = ? AND id = ?"
                                          realm (:id account))))
                  (.toCharArray "Synthetic-recovery-wins-2026"))
          events (it/independent-query
                  "SELECT action FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND action = 'rehash_password'"
                  realm (:id account))
          remaining-sessions (it/independent-query
                              "SELECT count(*) AS n FROM realm_sessions WHERE realm_id = ? AND user_id = ?"
                              realm (:id account))]
      (is (true? (:reached? login-result)))
      (is (= :stale-generation (:outcome login-result)))
      (is (zero? (:n (first remaining-sessions))) "a geração alterada não deixa uma sessão obsoleta")
      (is (true? (:valid? winner)) "a senha gravada pela troca continua válida")
      (is (= 1 (count (password-events account))))
      (is (empty? events) "a troca não é seguida por rehash obsoleto"))))
(deftest rehash-function-reapplies-with-only-runtime-execute
  (let [correlation (UUID/randomUUID)
        event-query "SELECT actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? AND correlation = ?"
        [realm account] (with-open [admin-ds (db/datasource :admin)
                                    runtime-ds (db/datasource :runtime)]
                          (let [weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
                                realm (:id (realms/create! admin-ds (str "Rehash reapply " (UUID/randomUUID))))
                                account (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                                          #(d/account! admin-ds realm "rehash-reapply"))]
                            (auth/login-session! runtime-ds realm (:email account)
                                                 (.toCharArray ^String (:password account)) correlation)
                            [realm account]))
        before (it/independent-query event-query realm (:id account) correlation)]
    (with-open [migration-ds (db/datasource :migration)]
      (is (true? (:applied (migrations/migrate! migration-ds)))))
    (with-open [root (d/superuser)]
      (jdbc/execute! root [(slurp "test/fixtures/grants.sql")]))
    (let [signature "idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid)"
          privileges (first (it/independent-query
                             "SELECT has_function_privilege('idp_runtime', ?::regprocedure, 'EXECUTE') AS runtime_execute, has_function_privilege('idp_operator', ?::regprocedure, 'EXECUTE') AS operator_execute, has_column_privilege('idp_api_owner', 'realm_users', 'password_hash', 'SELECT') AS owner_reads_hash, has_column_privilege('idp_runtime', 'realm_users', 'password_hash', 'UPDATE') AS runtime_updates_hash, (SELECT count(*) FROM pg_proc p, LATERAL aclexplode(p.proacl) a WHERE p.oid = ?::regprocedure AND a.grantee = 0) AS public_execute"
                             signature signature signature))
          action-check (:definition (first (it/independent-query
                                            "SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE conname = 'user_admin_events_action_v006_check'")))
          after (it/independent-query event-query realm (:id account) correlation)]
      (is (= 1 (count before)) "login atual registrou um rehash com correlação conhecida antes da reaplicação")
      (is (= before after) "reaplicar migração preserva o evento correlacionado anterior")
      (is (= "rehash_password" (:action (first before))))
      (is (true? (:runtime_execute privileges)))
      (is (false? (:operator_execute privileges)))
      (is (false? (:owner_reads_hash privileges)))
      (is (false? (:runtime_updates_hash privileges)))
      (is (zero? (:public_execute privileges)))
      (is (str/includes? action-check "rehash_password")))))
