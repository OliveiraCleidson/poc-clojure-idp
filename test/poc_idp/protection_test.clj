(ns poc-idp.protection-test
  "V006: token fora do log do PostgreSQL, fronteira idp_api preexistente e INSERT por coluna.
  Bancos descartáveis no contêiner da integração. Nenhuma asserção imprime token, marcador ou log."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.sql SQLException]
           [java.util UUID]))

;; O runner preenche com a leitura do log do contêiner descartável.
(def server-log (atom nil))

;; Capturada na carga, antes de o runner redefinir db/datasource.
(def ^:private pool db/datasource)

(def ^:private main-database "poc_idp_local_test")

(defn- url-of
  ([database] (str/replace (System/getProperty "IDP_ADMIN_DATABASE_URL") (str "/" main-database) (str "/" database)))
  ([database parameter]
   (let [url (url-of database)]
     (str url (if (str/includes? url "?") "&" "?") parameter))))

(defn- credentials [role url]
  {:url url
   :user (System/getProperty (str "IDP_" role "_DATABASE_USER"))
   :password (System/getProperty (str "IDP_" role "_DATABASE_PASSWORD"))})

(defn- fixture [path database login]
  (-> (slurp path)
      (str/replace main-database database)
      (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" "")
      (str/replace "idp_runtime" login)))

(defn- sql! [root & statements]
  (doseq [statement statements]
    (jdbc/execute! root [statement])))

(defn- with-database [database f]
  (with-open [root (d/superuser)]
    (sql! root (str "CREATE DATABASE " database)))
  (try
    (with-open [root (d/superuser (url-of database))]
      (sql! root
            "REVOKE ALL ON SCHEMA public FROM PUBLIC"
            "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
            "GRANT USAGE ON SCHEMA public TO idp_operator")
      (f root))
    (finally
      (with-open [root (d/superuser)]
        (sql! root (str "DROP DATABASE " database " WITH (FORCE)"))))))

(defn- bootstrap!
  "Conexão nova a cada aplicação: a recusa deixa a transação abortada."
  [database login]
  (with-open [root (d/superuser (url-of database))]
    (sql! root (str "SET idp.runtime_login = '" login "'") (slurp "test/fixtures/api-bootstrap.sql"))))

(defn- migrate!
  ([database] (migrate! database (url-of database)))
  ([_ url]
   (with-open [migrator (d/connect "MIGRATION" url)]
     (:applied (migrations/migrate! migrator)))))

(defn- install! [root database login]
  (bootstrap! database login)
  (migrate! database (url-of database (str "options=-c%20idp.runtime_login%3D" login)))
  (sql! root (str "GRANT USAGE ON SCHEMA public TO " login) (fixture "test/fixtures/grants.sql" database login)))

(defn- people!
  "Realm sintético com um administrador já autenticado e duas contas comuns."
  [database runtime-credentials]
  (with-open [admin-ds (pool :admin (credentials "ADMIN" (url-of database)))
              runtime-ds (pool :runtime runtime-credentials)]
    (let [realm (:id (realms/create! admin-ds (str "Proteção " (UUID/randomUUID))))
          [chief ana bruno] (mapv #(d/account! admin-ds realm %) ["chefe" "ana" "bruno"])]
      (auth/operator-write! admin-ds realm (:id chief) "grant_admin")
      {:realm realm :chief chief :ana ana :bruno bruno :token (d/login runtime-ds chief)})))

(defn- account-row [root {:keys [realm id]}]
  (d/query root "SELECT active, auth_epoch, suspension_protection, (SELECT count(*) FROM user_admin_events e WHERE e.user_id = u.id) AS events FROM realm_users u WHERE realm_id = ? AND id = ?" realm id))

(defn- log-segment
  "Trecho do log do banco produzido por f, delimitado por sentinelas que passam pelo mesmo coletor."
  [root f]
  (let [[begin end] (repeatedly 2 #(str "sentinela-" (UUID/randomUUID)))
        mark! #(sql! root (str "DO $$ BEGIN RAISE LOG '" % "'; END $$"))]
    (mark! begin)
    (f)
    (mark! end)
    (loop [attempt 0]
      (let [log (@server-log)]
        (cond
          (str/includes? log end) (subs log (str/index-of log begin) (str/index-of log end))
          (< attempt 200) (do (Thread/sleep 50) (recur (inc attempt)))
          :else (throw (ex-info "Sentinela ausente no log do banco descartável" {})))))))

(defn- logged?
  "Procura o valor em texto e em bytes decimais, a forma que debug_print_plan usa. A impressão formatada
  quebra a linha no meio de um número: a comparação dos bytes ignora todo espaço."
  [segment secret]
  (or (str/includes? segment secret)
      (str/includes? (str/replace segment #"\s+" "") (str/join (map int secret)))))

(defn- delegate! [ds {:keys [realm token]} target action]
  (auth/delegated-write! ds realm token (str (:id target)) action (UUID/randomUUID)))

(defn- refusal-reason [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo exception
         (let [{:keys [code reason]} (ex-data exception)]
           (when (= :unsafe-database-logging code) reason)))))

(defn- send-raw!
  "Controle: chama a função sem o preflight, com um marcador que não é credencial."
  [ds {:keys [realm ana]} marker action]
  (try (jdbc/execute! ds ["SELECT * FROM idp_api.account_write(?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)"
                          realm (:id ana) action marker (UUID/randomUUID)])
       (catch SQLException _ nil)))

(def ^:private connection-settings
  "SELECT pg_backend_pid() AS pid, current_setting('log_parameter_max_length') AS normal, current_setting('log_parameter_max_length_on_error') AS on_error")

(defn- assert-protected-connections
  "Duas conexões físicas do pool, simultâneas, e uma nova fora dele."
  [runtime-credentials]
  (with-open [runtime-ds (pool :runtime runtime-credentials)
              first-pooled (jdbc/get-connection runtime-ds)
              second-pooled (jdbc/get-connection runtime-ds)
              direct (jdbc/get-connection {:jdbcUrl (:url runtime-credentials)}
                                          (:user runtime-credentials) (:password runtime-credentials))]
    (let [observed (mapv #(first (d/query % connection-settings)) [first-pooled second-pooled direct])]
      (is (= 3 (count (set (map :pid observed)))) "PIDs distintos")
      (is (= #{["0" "0"]} (set (map (juxt :normal :on_error) observed))))
      (is (every? nil? (map db/parameter-exposure [first-pooled second-pooled direct]))))))

(deftest effective-pool-and-new-physical-connections-have-both-limits-at-zero
  (assert-protected-connections (credentials "RUNTIME" (url-of main-database))))

(deftest database-log-shows-success-and-late-failure-without-the-token
  (let [database "poc_idp_log_test"]
    (with-database database
      (fn [root]
        (install! root database "idp_runtime")
        ;; Observabilidade ampliada só neste banco, para conexões novas, com dados artificiais.
        (sql! root (str "ALTER DATABASE " database " SET log_statement = 'all'"))
        (let [runtime (credentials "RUNTIME" (url-of database))
              {:keys [ana bruno token] :as people} (people! database runtime)]
          (with-open [runtime-ds (pool :runtime runtime)
                      logged-root (d/superuser (url-of database))]
            (testing "sucesso: o comando consta do log e o valor não"
              (let [outcome (atom nil)
                    segment (log-segment logged-root #(reset! outcome (:outcome (delegate! runtime-ds people ana "suspend"))))]
                (is (= "state_changed" @outcome))
                (is (str/includes? segment "idp_api.account_write($1") "protocolo estendido observado")
                (is (false? (logged? segment token)))))
            (testing "falha tardia na auditoria: comando e erro constam do log e o valor não"
              (sql! logged-root "ALTER TABLE user_admin_events ADD CONSTRAINT fixture_no_audit CHECK (false) NOT VALID")
              (let [app (server/handler runtime-ds d/origin false)
                    before (account-row root bruno)
                    response (atom nil)
                    app-log (atom nil)
                    segment (log-segment logged-root
                                         #(reset! app-log (with-out-str (reset! response (d/api-post app (:realm people) token (:id bruno) "suspend")))))]
                (is (= 503 (:status @response)))
                (is (= "text/plain; charset=utf-8" (get-in @response [:headers "content-type"])))
                (is (= before (account-row root bruno)))
                (is (str/includes? segment "idp_api.account_write($1"))
                (is (str/includes? segment "ERROR:"))
                (is (str/includes? segment "fixture_no_audit"))
                (is (false? (logged? segment token)))
                (is (str/includes? @app-log "database_failure"))
                (is (false? (str/includes? @app-log token))))
              (sql! logged-root "ALTER TABLE user_admin_events DROP CONSTRAINT fixture_no_audit"))
            (testing "configuração específica do banco não supera a do login no banco"
              (sql! logged-root
                    (str "ALTER DATABASE " database " SET log_parameter_max_length = -1")
                    (str "ALTER DATABASE " database " SET log_parameter_max_length_on_error = -1"))
              (assert-protected-connections runtime))))))))

(deftest unsafe-logging-refuses-before-the-token-is-sent
  (let [database "poc_idp_unsafe_log_test"]
    (with-database database
      (fn [root]
        (install! root database "idp_runtime")
        (sql! root (str "ALTER DATABASE " database " SET log_statement = 'all'"))
        (let [runtime (credentials "RUNTIME" (url-of database))
              {:keys [ana token] :as people} (people! database runtime)
              role (str "ALTER ROLE idp_runtime IN DATABASE " database " ")
              protect (str role "SET log_parameter_max_length = 0")
              protect-errors (str role "SET log_parameter_max_length_on_error = 0")]
          (with-open [logged-root (d/superuser (url-of database))]
            (doseq [{:keys [label reason url break restore action]
                     :or {url (url-of database) action "suspend"}}
                    [{:label "modo simples pela URL" :reason :simple-query-mode
                      :url (url-of database "preferQueryMode=simple")}
                     {:label "limite de comando" :reason :parameter-logging
                      :break [(str role "SET log_parameter_max_length = -1")] :restore [protect]}
                     {:label "limite de erro" :reason :parameter-logging-on-error :action "invalido"
                      :break [(str role "SET log_parameter_max_length_on_error = -1")] :restore [protect-errors]}
                     {:label "limite de erro pela URL" :reason :parameter-logging-on-error :action "invalido"
                      :url (url-of database "options=-c%20log_parameter_max_length_on_error%3D-1")}
                     {:label "debug_print_plan pela URL" :reason :plan-logging
                      :url (url-of database "options=-c%20debug_print_plan%3Don")}
                     {:label "auto_explain" :reason :auto-explain
                      :break [(str role "SET session_preload_libraries = 'auto_explain'")
                              (str role "SET auto_explain.log_min_duration = 0")]
                      :restore [(str role "RESET session_preload_libraries")
                                (str role "RESET auto_explain.log_min_duration")]}]]
              (testing label
                (apply sql! logged-root break)
                (try
                  (with-open [runtime-ds (pool :runtime (assoc runtime :url url))]
                    (let [before (account-row root ana)
                          observed (atom nil)
                          marker (str "marcador-" (UUID/randomUUID))
                          refused (log-segment logged-root #(reset! observed (refusal-reason (fn [] (delegate! runtime-ds people ana "suspend")))))
                          control (log-segment logged-root #(send-raw! runtime-ds people marker action))]
                      (is (= reason @observed))
                      (is (= before (account-row root ana)))
                      (is (false? (logged? refused token)))
                      (is (false? (str/includes? refused "idp_api.account_write(")) "a função não foi chamada")
                      (let [logout-refused (log-segment logged-root
                                                        #(reset! observed
                                                                 (refusal-reason
                                                                  (fn [] (auth/logout-all! runtime-ds (:realm people) token
                                                                                           (UUID/randomUUID))))))]
                        (is (= reason @observed) "logout-all também exige parâmetros silenciosos")
                        (is (false? (logged? logout-refused token)))
                        (is (false? (str/includes? logout-refused "idp_api.logout_all(")) "a função não foi chamada"))
                      (is (true? (logged? control marker)) "o coletor enxerga o vazamento desta configuração")))
                  (finally (apply sql! logged-root restore)))))
            (testing "resposta e log da aplicação na recusa"
              (with-open [runtime-ds (pool :runtime (assoc runtime :url (url-of database "preferQueryMode=simple")))]
                (let [app (server/handler runtime-ds d/origin false)
                      response (atom nil)
                      app-log (with-out-str (reset! response (d/api-post app (:realm people) token (:id ana) "suspend")))]
                  (is (= 503 (:status @response)))
                  (is (= "text/plain; charset=utf-8" (get-in @response [:headers "content-type"])))
                  (is (= "no-store" (get-in @response [:headers "cache-control"])))
                  (is (str/includes? app-log "delegated_write_refused"))
                  (is (str/includes? app-log "simple-query-mode"))
                  (is (false? (str/includes? app-log token))))))
            (testing "restaurada a proteção, a escrita volta"
              (with-open [runtime-ds (pool :runtime runtime)]
                (is (= "state_changed" (:outcome (delegate! runtime-ds people ana "suspend"))))))))))))

(deftest database-log-shows-acceptance-without-token-or-invitation
  (let [database "poc_idp_invite_log_test"]
    (with-database database
      (fn [root]
        (install! root database "idp_runtime")
        (sql! root (str "ALTER DATABASE " database " SET log_statement = 'all'"))
        (let [runtime (credentials "RUNTIME" (url-of database))
              {:keys [realm chief ana]} (people! database runtime)]
          (with-open [admin-ds (pool :admin (credentials "ADMIN" (url-of database)))
                      runtime-ds (pool :runtime runtime)
                      simple-ds (pool :runtime (assoc runtime :url (url-of database "preferQueryMode=simple")))
                      logged-root (d/superuser (url-of database))]
            (let [application (str (:id (applications/create! admin-ds (str realm) "Portal" (str (:id chief)))))
                  invite! #(str (:invitation_id (access/invite! admin-ds (str realm) application (str (:id ana)))))
                  token (d/login runtime-ds ana)
                  accept (fn [ds invitation]
                           (let [app (server/handler ds d/origin false)
                                 response (atom nil)
                                 app-log (with-out-str
                                           (reset! response (app {:request-method :post
                                                                  :uri (str "/realms/" realm "/invitations/" invitation "/accept")
                                                                  :headers {"origin" d/origin
                                                                            "x-csrf-token" "synthetic-csrf"
                                                                            "cookie" (str "idp_csrf_" realm "=synthetic-csrf; idp_session_" realm "=" token)}})))]
                             [(:status @response) app-log]))
                  observed (fn [ds invitation]
                             (let [result (atom nil)
                                   segment (log-segment logged-root #(reset! result (accept ds invitation)))]
                               (conj @result segment)))
                  secret-free (fn [invitation app-log segment]
                                (doseq [secret [token invitation]]
                                  (is (false? (logged? segment secret)))
                                  (is (false? (str/includes? app-log secret)))))]
              (testing "modo que registra parâmetros é recusado antes do envio"
                (let [invitation (invite!)
                      [status app-log segment] (observed simple-ds invitation)]
                  (is (= 503 status))
                  (is (str/includes? app-log "simple-query-mode"))
                  (is (false? (str/includes? segment "idp_api.accept_invite(")) "a função não foi chamada")
                  (secret-free invitation app-log segment)))
              (testing "sucesso"
                (let [invitation (invite!)
                      [status app-log segment] (observed runtime-ds invitation)]
                  (is (= 200 status))
                  (is (str/includes? segment "idp_api.accept_invite($1") "protocolo estendido observado")
                  (secret-free invitation app-log segment)))
              (testing "falha no INSERT: o banco registra o erro sem o convite"
                (let [invitation (invite!)]
                  (sql! logged-root "ALTER TABLE application_access_events ADD CONSTRAINT fixture_no_audit CHECK (false) NOT VALID")
                  (let [[status app-log segment] (observed runtime-ds invitation)]
                    (is (= 503 status))
                    (is (str/includes? segment "ERROR:"))
                    (is (str/includes? segment "fixture_no_audit"))
                    (secret-free invitation app-log segment))
                  (sql! logged-root "ALTER TABLE application_access_events DROP CONSTRAINT fixture_no_audit"))))))))))

(deftest database-log-shows-password-change-without-password-hash-or-token
  (let [database "poc_idp_password_log_test"]
    (with-database database
      (fn [root]
        (install! root database "idp_runtime")
        (sql! root (str "ALTER DATABASE " database " SET log_statement = 'all'"))
        (let [runtime (credentials "RUNTIME" (url-of database))
              {:keys [realm ana]} (people! database runtime)]
          (with-open [runtime-ds (pool :runtime runtime)
                      simple-ds (pool :runtime (assoc runtime :url (url-of database "preferQueryMode=simple")))
                      logged-root (d/superuser (url-of database))]
            (let [token (d/login runtime-ds ana)
                  current (:password ana)
                  new-password (str "Synthetic-new-" (UUID/randomUUID) "!")
                  produced (atom nil)
                  hash-password auth/hash-password
                  stored #(:password_hash (first (d/query root "SELECT password_hash FROM realm_users WHERE id = ?" (:id ana))))
                  observed (fn [ds]
                             (let [app (server/handler ds d/origin false)
                                   response (atom nil)
                                   app-log (atom nil)
                                   body (str "csrf=synthetic-csrf&current_password=" current "&new_password=" new-password)
                                   segment (with-redefs [auth/hash-password (fn [password]
                                                                              (reset! produced (hash-password password)))]
                                             (log-segment
                                              logged-root
                                              #(reset! app-log
                                                       (with-out-str
                                                         (reset! response
                                                                 (app {:request-method :post
                                                                       :uri (str "/realms/" realm "/password")
                                                                       :headers {"origin" d/origin
                                                                                 "content-type" "application/x-www-form-urlencoded"
                                                                                 "cookie" (str "idp_csrf_" realm "=synthetic-csrf; idp_session_" realm "=" token)}
                                                                       :body (java.io.ByteArrayInputStream. (.getBytes body "UTF-8"))}))))))]
                               {:status (:status @response) :app-log @app-log :segment segment}))
                  ;; O salt sozinho: o PostgreSQL trunca cada valor do DETAIL, e o hash inteiro não apareceria.
                  salt #(nth (str/split % #"\$") 4)
                  secret-free (fn [{:keys [app-log segment]}]
                                (doseq [[label secret] (cond-> [["token" token] ["senha atual" current] ["senha nova" new-password]]
                                                         @produced (conj ["salt novo" (salt @produced)])
                                                         true (conj ["salt atual" (salt (stored))]))]
                                  (is (false? (logged? segment secret)) label)
                                  (is (false? (str/includes? app-log secret)) label)))
                  before (stored)]
              (testing "modo que registra parâmetros é recusado antes do envio"
                (let [result (observed simple-ds)]
                  (is (= 503 (:status result)))
                  (is (true? (str/includes? (:app-log result) "simple-query-mode")))
                  (is (false? (str/includes? (:segment result) "idp_api.change_password(")) "a função não foi chamada")
                  (is (true? (= before (stored))))
                  (secret-free result)))
              (testing "violação no UPDATE: erro registrado sem a linha recusada"
                (sql! logged-root "ALTER TABLE realm_users ADD CONSTRAINT fixture_no_hash CHECK (false) NOT VALID")
                (try
                  (let [result (observed runtime-ds)
                        segment (:segment result)]
                    (is (= 503 (:status result)))
                    (is (true? (str/includes? segment "idp_api.change_password($1")) "protocolo estendido observado")
                    (is (true? (str/includes? segment "change_password: escrita recusada por fixture_no_hash")))
                    (is (false? (str/includes? segment "Failing row contains")))
                    (is (true? (= before (stored))))
                    (secret-free result))
                  (testing "controle: a mesma violação fora da função leva o salt ao log pelo DETAIL"
                    (with-open [control (d/superuser (url-of database))]
                      (sql! control "SET log_statement = 'none'" "SET log_parameter_max_length = 0"
                            "SET log_parameter_max_length_on_error = 0" "SET ROLE idp_api_owner")
                      (let [segment (log-segment
                                     logged-root
                                     #(try (jdbc/execute! control ["UPDATE realm_users SET password_hash = ? WHERE id = ?"
                                                                   @produced (:id ana)])
                                           (catch SQLException _ nil)))]
                        (is (true? (str/includes? segment "Failing row contains")))
                        (is (true? (str/includes? segment (salt @produced))))
                        (is (false? (str/includes? segment @produced)) "o hash inteiro aparece truncado"))))
                  (finally
                    (sql! logged-root "ALTER TABLE realm_users DROP CONSTRAINT fixture_no_hash"))))
              (testing "sucesso"
                (let [result (observed runtime-ds)]
                  (is (= 303 (:status result)))
                  (is (true? (str/includes? (:segment result) "idp_api.change_password($1")))
                  (is (true? (= @produced (stored))))
                  (secret-free result))))))))))

(defn- failure [f]
  (try (f) nil
       (catch SQLException exception
         [(.getSQLState exception) (.getMessage exception)])))

(def ^:private legacy-redemption
  ["idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)"
   "idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text)"
   "idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea)"])

(defn- executes? [root role routine]
  (:allowed (first (d/query root "SELECT has_function_privilege(?, ?, 'EXECUTE') AS allowed" role routine))))

(deftest alternative-runtime-login-is-protected-only-after-bootstrap
  (let [database "poc_idp_alt_login_test"
        login "idp_web_alt"
        password "synthetic-web-alt-only"]
    (with-open [root (d/superuser)]
      (sql! root (str "CREATE ROLE " login " LOGIN PASSWORD '" password "'")))
    (try
      (with-database database
        (fn [root]
          (install! root database login)
          (sql! root (str "ALTER DATABASE " database " SET log_statement = 'all'"))
          (let [runtime {:url (url-of database) :user login :password password}
                {:keys [ana bruno token] :as people} (people! database runtime)]
            (is (= [{:allowed true}]
                   (d/query root "SELECT has_schema_privilege(?, 'idp_installation', 'USAGE') AS allowed" login)))
            (is (= [{:allowed false}]
                   (d/query root "SELECT has_schema_privilege('idp_runtime', 'idp_installation', 'USAGE') AS allowed")))
            (is (= [{:allowed true}]
                   (d/query root "SELECT has_function_privilege(?, 'idp_installation.is_installation_admin(uuid, uuid)', 'EXECUTE') AS allowed" login)))
            (is (= [{:allowed false}]
                   (d/query root "SELECT has_function_privilege('idp_runtime', 'idp_installation.is_installation_admin(uuid, uuid)', 'EXECUTE') AS allowed")))
            (assert-protected-connections runtime)
            (with-open [logged-root (d/superuser (url-of database))]
              (with-open [runtime-ds (pool :runtime runtime)]
                (let [segment (log-segment logged-root #(delegate! runtime-ds people ana "suspend"))]
                  (is (str/includes? segment "idp_api.account_write($1"))
                  (is (false? (logged? segment token)))))
              (testing "reaplicar bootstrap e migração aceita o login configurado"
                (bootstrap! database login)
                (is (migrate! database (url-of database (str "options=-c%20idp.runtime_login%3D" login))))
                (is (= [{:allowed true}]
                       (d/query root "SELECT has_function_privilege(?, 'idp_api.accept_invite(uuid, uuid, text, uuid)', 'EXECUTE') AS allowed" login)))
                (is (= [{:allowed true}]
                       (d/query root "SELECT has_function_privilege(?, 'idp_api.prepare_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea)', 'EXECUTE') AS allowed" login)))
                (is (= [{:allowed true}]
                       (d/query root "SELECT has_function_privilege(?, 'idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea)', 'EXECUTE') AS allowed" login)))
                (doseq [routine ["idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)"
                                 "idp_api.authenticate_oauth_resource(uuid, uuid, bytea)"
                                 "idp_api.introspect_oauth_access(uuid, uuid, bytea, text, uuid)"
                                 "idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid)"
                                 "idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)"
                                 "idp_api.issue_service_access(uuid, uuid, bytea, text, text, bytea, uuid)"
                                 "idp_api.manage_application(uuid, uuid, bytea, text, text, uuid, text, uuid, integer, integer, uuid)"
                                 "idp_api.read_active_assertion_key(uuid, uuid, text)"]]
                  (is (= [{:allowed true}]
                         (d/query root "SELECT has_function_privilege(?, ?, 'EXECUTE') AS allowed" login routine))
                      routine)
                  (is (= [{:allowed false}]
                         (d/query root "SELECT has_function_privilege('idp_runtime', ?, 'EXECUTE') AS allowed" routine))
                      routine))
                (doseq [routine legacy-redemption]
                  (is (false? (executes? root login routine)) routine)))
              (testing "sem a configuração, os parâmetros de log não bastam para o aceite"
                (let [[state message] (failure #(migrate! database))]
                  (is (= "42501" state))
                  (is (str/includes? (str message) (str "ACL inesperada em accept_invite: " login)))))
              (testing "sem a configuração do login, a do banco não basta e a escrita é recusada"
                (sql! logged-root
                      (str "ALTER ROLE " login " IN DATABASE " database " RESET ALL")
                      (str "ALTER DATABASE " database " SET log_parameter_max_length = -1"))
                (with-open [runtime-ds (pool :runtime runtime)]
                  (let [before (account-row root bruno)]
                    (is (= :parameter-logging (refusal-reason #(delegate! runtime-ds people bruno "suspend"))))
                    (is (= before (account-row root bruno))))))))))
      (finally
        (with-open [root (d/superuser)]
          (sql! root (str "DROP ROLE " login)))))))

(def ^:private boundary-state
  "Catálogo que bootstrap, V006 e grants alteram, com os vínculos e permissões de terceiros, para provar
  que uma recusa não mudou nada."
  (str "SELECT 'schema' AS kind, nspname || ':' || nspowner::regrole::text || ':' || coalesce(nspacl::text, '') AS item FROM pg_namespace WHERE nspname IN ('public', 'idp_api') "
       "UNION ALL SELECT 'member', roleid::regrole::text || '>' || member::regrole::text || ':' || inherit_option || set_option || admin_option FROM pg_auth_members "
       "UNION ALL SELECT 'database', coalesce(datacl::text, '') FROM pg_database WHERE datname = current_database() "
       "UNION ALL SELECT 'setting', setrole::text || ':' || array_to_string(setconfig, ',') FROM pg_db_role_setting WHERE setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()) "
       "UNION ALL SELECT 'function', proname || ':' || proowner::regrole::text || ':' || coalesce(proacl::text, '') FROM pg_proc WHERE pronamespace = to_regnamespace('idp_api') "
       "UNION ALL SELECT 'table', relname || ':' || relowner::regrole::text || ':' || coalesce(relacl::text, '') FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' "
       "UNION ALL SELECT 'column', attrelid::regclass::text || '.' || attname || ':' || attacl::text FROM pg_attribute WHERE attacl IS NOT NULL "
       "ORDER BY 1, 2"))

(defn- with-synthetic-dba
  "Superusuário sintético próprio: o PostgreSQL não deixa revogar o ADMIN do superusuário inicial."
  [f]
  (let [dba "idp_dba_sintetico"]
    (with-open [root (d/superuser)]
      (sql! root (str "CREATE ROLE " dba " SUPERUSER NOLOGIN")))
    (try (f dba)
         (finally
           (with-open [root (d/superuser)]
             (sql! root (str "DROP ROLE " dba)))))))

(deftest incompatible-preexisting-state-is-refused-without-partial-grants
  (let [database "poc_idp_boundary_test"]
    (with-synthetic-dba
      (fn [dba]
        (with-database database
          (fn [root]
            (testing "schema preexistente de outro dono, antes do primeiro bootstrap"
              (sql! root "CREATE SCHEMA idp_api AUTHORIZATION idp_migrator")
              (let [before (d/query root boundary-state)]
                (dotimes [_ 2]
                  (let [[state message] (failure #(bootstrap! database "idp_runtime"))]
                    (is (= "42501" state))
                    (is (str/includes? (str message) "schema idp_api com outro dono"))
                    (is (= before (d/query root boundary-state))))))
              (sql! root "DROP SCHEMA idp_api"))
            (testing "erro no último passo desfaz as concessões anteriores"
              (let [before (d/query root boundary-state)]
                (is (= "42704" (first (failure #(bootstrap! database "idp_login_ausente")))))
                (is (= before (d/query root boundary-state)))))
            (testing "sem nenhuma função legítima, objeto alheio no schema é recusado"
              (bootstrap! database "idp_runtime")
              (doseq [signature ["idp_api.fixture_extra()" "idp_api.accept_invite(text)"]]
                (with-open [breaking (d/superuser (url-of database))]
                  (sql! breaking (str "CREATE FUNCTION " signature " RETURNS int LANGUAGE sql AS 'SELECT 1'")))
                (let [before (d/query root boundary-state)]
                  (doseq [apply! [#(bootstrap! database "idp_runtime") #(migrate! database)]]
                    (let [[state message] (failure apply!)]
                      (is (= "42501" state) signature)
                      (is (str/includes? (str message) "objeto inesperado em idp_api") signature)
                      (is (= before (d/query root boundary-state)) signature))))
                (sql! root (str "DROP FUNCTION " signature))))
            (testing "instalação e reaplicação válidas"
              (install! root database "idp_runtime")
              (let [installed (d/query root boundary-state)]
                (bootstrap! database "idp_runtime")
                (is (migrate! database))
                (bootstrap! database "idp_runtime")
                (is (= installed (d/query root boundary-state)))))
            (let [signature "idp_api.account_write(uuid, uuid, text, text, uuid)"
                  accept "idp_api.accept_invite(uuid, uuid, text, uuid)"
                  change "idp_api.change_password(uuid, text, uuid, bigint, text, uuid)"
                  logout "idp_api.logout_all(uuid, text, uuid)"]
              (doseq [[label finding break restore]
                      [["atributo administrativo" "atributo administrativo"
                        "ALTER ROLE idp_api_owner CREATEROLE" "ALTER ROLE idp_api_owner NOCREATEROLE"]
                       ["vínculo herdado" "dono herda pg_read_all_data"
                        "GRANT pg_read_all_data TO idp_api_owner" "REVOKE pg_read_all_data FROM idp_api_owner"]
                       ["membro inesperado" "membro indevido do dono: idp_admin_like"
                        "GRANT idp_api_owner TO idp_admin_like" "REVOKE idp_api_owner FROM idp_admin_like"]
                       ["migrador passa a herdar" "membro indevido do dono: idp_migrator"
                        "GRANT idp_api_owner TO idp_migrator WITH INHERIT TRUE" "GRANT idp_api_owner TO idp_migrator WITH INHERIT FALSE"]
                       ["posse inesperada" "posse inesperada"
                        "CREATE SCHEMA fixture_owned AUTHORIZATION idp_api_owner" "DROP SCHEMA fixture_owned"]
                       ["concessão fora do IdP" "concessão inesperada ao dono"
                        "CREATE SCHEMA fixture_grant; GRANT USAGE ON SCHEMA fixture_grant TO idp_api_owner" "DROP SCHEMA fixture_grant"]
                       ["coluna excessiva" "privilégio excessivo: realm_users.password_hash:SELECT"
                        "GRANT SELECT (password_hash) ON realm_users TO idp_api_owner" "REVOKE SELECT (password_hash) ON realm_users FROM idp_api_owner"]
                       ["tabela excessiva via PUBLIC" "privilégio excessivo: realm_users:TRUNCATE"
                        "GRANT TRUNCATE ON realm_users TO PUBLIC" "REVOKE TRUNCATE ON realm_users FROM PUBLIC"]
                       ["ACL nominal na função" "ACL inesperada em account_write: idp_admin_like"
                        (str "GRANT EXECUTE ON FUNCTION " signature " TO idp_admin_like") (str "REVOKE EXECUTE ON FUNCTION " signature " FROM idp_admin_like")]
                       ["PUBLIC na função" "ACL inesperada em account_write: PUBLIC"
                        (str "GRANT EXECUTE ON FUNCTION " signature " TO PUBLIC") (str "REVOKE EXECUTE ON FUNCTION " signature " FROM PUBLIC")]
                       ["CREATE no schema da API" "ACL inesperada no schema idp_api: idp_admin_like:CREATE"
                        "GRANT CREATE ON SCHEMA idp_api TO idp_admin_like" "REVOKE CREATE ON SCHEMA idp_api FROM idp_admin_like"]
                       ["outro objeto no schema" "objeto inesperado em idp_api"
                        "CREATE FUNCTION idp_api.fixture_extra() RETURNS int LANGUAGE sql AS 'SELECT 1'" "DROP FUNCTION idp_api.fixture_extra()"]
                       ["função com outro dono" "função account_write com outro dono"
                        (str "ALTER FUNCTION " signature " OWNER TO idp_migrator") (str "ALTER FUNCTION " signature " OWNER TO idp_api_owner")]
                       ["operador no aceite" "ACL inesperada em accept_invite: idp_operator"
                        (str "GRANT EXECUTE ON FUNCTION " accept " TO idp_operator") (str "REVOKE EXECUTE ON FUNCTION " accept " FROM idp_operator")]
                       ["PUBLIC no aceite" "ACL inesperada em accept_invite: PUBLIC"
                        (str "GRANT EXECUTE ON FUNCTION " accept " TO PUBLIC") (str "REVOKE EXECUTE ON FUNCTION " accept " FROM PUBLIC")]
                       ["repasse no aceite" "ACL inesperada em accept_invite: idp_runtime"
                        (str "GRANT EXECUTE ON FUNCTION " accept " TO idp_runtime WITH GRANT OPTION") (str "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION " accept " FROM idp_runtime")]
                       ["aceite com outro dono" "função accept_invite com outro dono"
                        (str "ALTER FUNCTION " accept " OWNER TO idp_migrator") (str "ALTER FUNCTION " accept " OWNER TO idp_api_owner")]
                       ["operador na troca de senha" "ACL inesperada em change_password: idp_operator"
                        (str "GRANT EXECUTE ON FUNCTION " change " TO idp_operator") (str "REVOKE EXECUTE ON FUNCTION " change " FROM idp_operator")]
                       ["PUBLIC na troca de senha" "ACL inesperada em change_password: PUBLIC"
                        (str "GRANT EXECUTE ON FUNCTION " change " TO PUBLIC") (str "REVOKE EXECUTE ON FUNCTION " change " FROM PUBLIC")]
                       ["operador no logout-all" "ACL inesperada em logout_all: idp_operator"
                        (str "GRANT EXECUTE ON FUNCTION " logout " TO idp_operator")
                        (str "REVOKE EXECUTE ON FUNCTION " logout " FROM idp_operator")]
                       ["PUBLIC no logout-all" "ACL inesperada em logout_all: PUBLIC"
                        (str "GRANT EXECUTE ON FUNCTION " logout " TO PUBLIC")
                        (str "REVOKE EXECUTE ON FUNCTION " logout " FROM PUBLIC")]
                       ["repasse no logout-all" "ACL inesperada em logout_all: idp_runtime"
                        (str "GRANT EXECUTE ON FUNCTION " logout " TO idp_runtime WITH GRANT OPTION")
                        (str "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION " logout " FROM idp_runtime")]
                       ["logout-all com outro dono" "função logout_all com outro dono"
                        (str "ALTER FUNCTION " logout " OWNER TO idp_migrator")
                        (str "ALTER FUNCTION " logout " OWNER TO idp_api_owner")]
                       ["recuperação legível por PUBLIC" "recuperação de senha: acesso indevido de PUBLIC"
                        "GRANT SELECT (user_id) ON password_recoveries TO PUBLIC" "REVOKE SELECT (user_id) ON password_recoveries FROM PUBLIC"]
                       ["recuperação legível pelo operador" "recuperação de senha: acesso indevido de idp_operator"
                        "GRANT SELECT (recovery_id) ON password_recoveries TO idp_operator" "REVOKE SELECT (recovery_id) ON password_recoveries FROM idp_operator"]
                       ["recuperação alcançada só por SET ROLE" "recuperação de senha: acesso indevido de idp_runtime"
                        "GRANT SELECT (digest) ON password_recoveries TO idp_admin_like; GRANT idp_admin_like TO idp_runtime WITH INHERIT FALSE, SET TRUE"
                        "REVOKE idp_admin_like FROM idp_runtime; REVOKE SELECT (digest) ON password_recoveries FROM idp_admin_like"]
                       ["recuperação gravável pelo emissor" "recuperação de senha: acesso indevido de idp_mailer"
                        "GRANT UPDATE (digest) ON password_recoveries TO idp_mailer" "REVOKE UPDATE (digest) ON password_recoveries FROM idp_mailer"]
                       ["identidade da emissão gravável pelo dono" "privilégio excessivo: password_recoveries.recovery_id:INSERT"
                        "GRANT INSERT (recovery_id) ON password_recoveries TO idp_api_owner" "REVOKE INSERT (recovery_id) ON password_recoveries FROM idp_api_owner"]
                       ["operador no pedido de recuperação" "ACL inesperada em request_password_recovery: idp_operator"
                        "GRANT EXECUTE ON FUNCTION idp_api.request_password_recovery(uuid, text) TO idp_operator"
                        "REVOKE EXECUTE ON FUNCTION idp_api.request_password_recovery(uuid, text) FROM idp_operator"]
                       ["PUBLIC no consumo da recuperação" "ACL inesperada em consume_password_recovery: PUBLIC"
                        "GRANT EXECUTE ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) TO PUBLIC"
                        "REVOKE EXECUTE ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) FROM PUBLIC"]
                       ["web no preparo da recuperação" "ACL inesperada em prepare_password_recovery: idp_runtime"
                        "GRANT EXECUTE ON FUNCTION idp_api.prepare_password_recovery(uuid, uuid, bytea) TO idp_runtime"
                        "REVOKE EXECUTE ON FUNCTION idp_api.prepare_password_recovery(uuid, uuid, bytea) FROM idp_runtime"]
                       ["emissor no consumo da recuperação" "ACL inesperada em consume_password_recovery: idp_mailer"
                        "GRANT EXECUTE ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) TO idp_mailer"
                        "REVOKE EXECUTE ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) FROM idp_mailer"]
                       ["coluna excessiva no convite" "privilégio excessivo: application_invitations.correlation:SELECT"
                        "GRANT SELECT (correlation) ON application_invitations TO idp_api_owner" "REVOKE SELECT (correlation) ON application_invitations FROM idp_api_owner"]
                       ["horário do evento gravável" "privilégio excessivo: application_access_events.occurred_at:INSERT"
                        "GRANT INSERT (occurred_at) ON application_access_events TO idp_api_owner" "REVOKE INSERT (occurred_at) ON application_access_events FROM idp_api_owner"]
                       ["convite gravável via PUBLIC" "privilégio excessivo: application_invitations.id:INSERT"
                        "GRANT INSERT (id) ON application_invitations TO PUBLIC" "REVOKE INSERT (id) ON application_invitations FROM PUBLIC"]
                       ["evento apagável" "privilégio excessivo: application_access_events:DELETE"
                        "GRANT DELETE ON application_access_events TO idp_api_owner" "REVOKE DELETE ON application_access_events FROM idp_api_owner"]
                       ["terceiro só com ADMIN" "membro indevido do dono: idp_admin_like"
                        "GRANT idp_api_owner TO idp_admin_like WITH ADMIN TRUE, INHERIT FALSE, SET FALSE" "REVOKE idp_api_owner FROM idp_admin_like"]
                       ["superusuário com ADMIN" (str "membro indevido do dono: " dba)
                        (str "GRANT idp_api_owner TO " dba " WITH ADMIN TRUE, INHERIT FALSE, SET FALSE") (str "REVOKE idp_api_owner FROM " dba)]
                       ["migrador com ADMIN" "membro indevido do dono: idp_migrator"
                        "GRANT idp_api_owner TO idp_migrator WITH ADMIN TRUE" "REVOKE ADMIN OPTION FOR idp_api_owner FROM idp_migrator"]
                       ["operador chega ao dono pelo migrador" "papel do serviço alcança o dono: idp_cli_operator"
                        "GRANT idp_migrator TO idp_cli_operator WITH INHERIT FALSE, SET TRUE" "REVOKE idp_migrator FROM idp_cli_operator"]
                       ["runtime chega ao dono por dois vínculos" "papel do serviço alcança o dono: idp_runtime"
                        "GRANT idp_migrator TO idp_admin_like WITH INHERIT FALSE, SET TRUE; GRANT idp_admin_like TO idp_runtime WITH INHERIT FALSE, SET TRUE"
                        "REVOKE idp_admin_like FROM idp_runtime; REVOKE idp_migrator FROM idp_admin_like"]]]
                (testing label
                  (with-open [breaking (d/superuser (url-of database))]
                    (sql! breaking break))
                  (try
                    (let [before (d/query root boundary-state)]
                      (doseq [apply! [#(bootstrap! database "idp_runtime") #(migrate! database)]]
                        (let [[state message] (failure apply!)]
                          (is (= "42501" state))
                          (is (str/includes? (str message) finding))
                          (is (= before (d/query root boundary-state))))))
                    (finally (sql! root restore))))))
            (testing "desfeitas as alterações sintéticas, volta a aplicar"
              (bootstrap! database "idp_runtime")
              (is (migrate! database)))
            (testing "superusuário com vínculo sem ADMIN é manutenção confiável"
              (sql! root (str "GRANT idp_api_owner TO " dba " WITH INHERIT FALSE, SET TRUE"))
              (try
                (bootstrap! database "idp_runtime")
                (is (migrate! database))
                (finally (sql! root (str "REVOKE idp_api_owner FROM " dba)))))))))))

(deftest silent-logging-does-not-authorize-a-third-party-to-accept-invitations
  (let [database "poc_idp_third_party_test"
        third-party "idp_terceiro_sintetico"
        accept "idp_api.accept_invite(uuid, uuid, text, uuid)"]
    (with-open [root (d/superuser)]
      (sql! root (str "CREATE ROLE " third-party " LOGIN")))
    (try
      (with-database database
        (fn [root]
          (install! root database "idp_runtime")
          (sql! root
                (str "ALTER ROLE " third-party " IN DATABASE " database " SET log_parameter_max_length = 0")
                (str "ALTER ROLE " third-party " IN DATABASE " database " SET log_parameter_max_length_on_error = 0")
                (str "GRANT USAGE ON SCHEMA idp_api TO " third-party)
                (str "GRANT EXECUTE ON FUNCTION " accept " TO " third-party))
          (let [before (d/query root boundary-state)]
            (doseq [[label apply!] [["migração" #(migrate! database)]
                                    ["bootstrap" #(bootstrap! database "idp_runtime")]]]
              (let [[state message] (failure apply!)]
                (is (= "42501" state) label)
                (is (str/includes? (str message) (str "ACL inesperada em accept_invite: " third-party)) label)
                (is (= before (d/query root boundary-state)) label))))
          (testing "sem a concessão alheia, volta a aplicar"
            (sql! root (str "REVOKE EXECUTE ON FUNCTION " accept " FROM " third-party))
            (is (migrate! database))
            (bootstrap! database "idp_runtime"))))
      (finally
        (with-open [root (d/superuser)]
          (sql! root (str "DROP ROLE " third-party)))))))

(deftest accept-invite-acl-allows-only-a-configured-login
  (let [database "poc_idp_v010_runtime_acl_test"
        no-login "idp_runtime_nologin_synthetic"
        alternate "idp_runtime_alt_synthetic"
        secret "synthetic-alternate-login"
        accept "idp_api.accept_invite(uuid, uuid, text, uuid)"
        change "idp_api.change_password(uuid, text, uuid, bigint, text, uuid)"
        logout "idp_api.logout_all(uuid, text, uuid)"
        rehash "idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid)"
        renewal [rehash
                 "idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)"
                 "idp_api.authenticate_oauth_resource(uuid, uuid, bytea)"
                 "idp_api.introspect_oauth_access(uuid, uuid, bytea, text, uuid)"
                 "idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid)"
                 "idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)"
                 "idp_api.issue_service_access(uuid, uuid, bytea, text, text, bytea, uuid)"
                 "idp_api.manage_application(uuid, uuid, bytea, text, text, uuid, text, uuid, integer, integer, uuid)"
                 "idp_api.read_active_assertion_key(uuid, uuid, text)"
                 "idp_installation.is_installation_admin(uuid, uuid)"
                 ;; V030: intenção, tentativa de login e prompt=none.
                 "idp_api.open_oauth_intent_v2(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea, text[], integer, text[])"
                 "idp_api.consume_oauth_login_attempt(uuid, uuid, bytea, bytea)" "idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)" "idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea)"
                 "idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer)"
                 ;; V034: renomeação pela web; a entrada da CLI é do idp_admin e não entra na troca.
                 "idp_api.rename_realm(uuid, uuid, text, text, uuid)"]
        acl-state "SELECT proacl::text AS acl FROM pg_proc WHERE oid = 'idp_api.accept_invite(uuid, uuid, text, uuid)'::regprocedure"
        configured-url (fn [login]
                         (url-of database (str "options=-c%20idp.runtime_login%3D" login)))]
    (with-open [root (d/superuser)]
      (sql! root
            "ALTER ROLE idp_operator LOGIN PASSWORD 'synthetic-operator-login'"
            (str "CREATE ROLE " no-login " NOLOGIN")
            (str "CREATE ROLE " alternate " LOGIN PASSWORD '" secret "'")))
    (try
      (with-database database
        (fn [root]
          (install! root database "idp_runtime")
          ;; Trocar o login configurado exige retirar do anterior as funções restritas ao runtime: as três do aceite, da
          ;; senha e do logout, as anteriores abaixo e tudo o que o alternativo recebe adiante.
          (apply sql! root
                 "REVOKE USAGE ON SCHEMA idp_installation FROM idp_runtime"
                 (for [routine (concat [accept change logout] renewal
                                       ["idp_api.request_password_recovery(uuid, text)" "idp_api.check_password_recovery(uuid, text)"
                                        "idp_api.consume_password_recovery(uuid, text, text, uuid)" "idp_api.read_oauth_client(uuid, uuid, text)"
                                        "idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea)" "idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea)"
                                        "idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea)" "idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea)"
                                        "idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)" "idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text)"
                                        "idp_api.list_oauth_grants(uuid, bytea)" "idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid)"
                                        "idp_api.prepare_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea)" "idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea)"
                                        "idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea)"])]
                   (str "REVOKE EXECUTE ON FUNCTION " routine " FROM idp_runtime")))
          (doseq [[label login bootstrap-state migrate-state]
                  [["operador configurado" "idp_operator" "42501" "42501"]
                   ["papel sem login" no-login "42501" "42501"]]]
            (sql! root (str "GRANT EXECUTE ON FUNCTION " accept " TO " login))
            (let [before (d/query root boundary-state)]
              (doseq [[path expected apply!]
                      [["bootstrap" bootstrap-state #(bootstrap! database login)]
                       ["migrate" migrate-state #(migrate! database (configured-url login))]]]
                (let [[state message] (failure apply!)
                      pela-acl? (str/includes? (str message) (str "ACL inesperada em accept_invite: " login))]
                  (is (= expected state) (str label ", " path))
                  (is pela-acl? (str label ", " path ", recusa pela ACL do aceite"))
                  (is (= before (d/query root boundary-state)) (str label ", " path ", catálogo preservado"))))
              (sql! root (str "REVOKE EXECUTE ON FUNCTION " accept " FROM " login))))
          (testing "login alternativo com ACL própria permanece válido após os dois caminhos"
            (sql! root (str "GRANT EXECUTE ON FUNCTION " accept " TO " alternate))
            (doseq [routine renewal]
              (sql! root (str "GRANT EXECUTE ON FUNCTION " routine " TO " alternate)))
            (let [installed (d/query root acl-state)]
              (bootstrap! database alternate)
              (is (= installed (d/query root acl-state)) "bootstrap preserva ACL válida")
              (is (migrate! database (configured-url alternate)))
              (is (= installed (d/query root acl-state)) "migrate preserva ACL válida")
              (doseq [[role allowed] [[alternate true] ["idp_runtime" false]]]
                (is (= [{:allowed allowed}]
                       (d/query root "SELECT has_schema_privilege(?, 'idp_installation', 'USAGE') AS allowed" role))
                    role))
              (doseq [[grant revoke expected]
                      [["GRANT CREATE ON SCHEMA idp_installation TO idp_api_owner"
                        "REVOKE CREATE ON SCHEMA idp_installation FROM idp_api_owner"
                        "ACL inesperada no schema idp_installation"]
                       ["GRANT EXECUTE ON FUNCTION idp_installation.is_installation_admin(uuid, uuid) TO idp_api_owner WITH GRANT OPTION"
                        "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION idp_installation.is_installation_admin(uuid, uuid) FROM idp_api_owner"
                        "ACL inesperada no predicado de titular"]]]
                (sql! root grant)
                (let [[state message] (failure #(migrate! database (configured-url alternate)))]
                  (is (= "42501" state))
                  (is (str/includes? (str message) expected)))
                (sql! root revoke))
              ;; Na mesma base, a matriz do novo login e uma operação real por conexão dele. A intenção não existe.
              (sql! root (fixture "test/fixtures/grants.sql" database alternate))
              (with-open [runtime (pool :runtime {:url (url-of database) :user alternate :password secret})]
                (is (= [{:login alternate :usage_ok true :login_consumed false :login_attempt nil}]
                       (d/query runtime (str "SELECT session_user::text AS login, "
                                             "has_schema_privilege('idp_api', 'USAGE') AS usage_ok, "
                                             "login_consumed, login_attempt FROM idp_api.consume_oauth_login_attempt("
                                             "gen_random_uuid(), gen_random_uuid(), "
                                             "decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))"))))
                (is (= [{:login_consumed false :login_attempt nil :target_mfa_required nil}]
                       (d/query runtime "SELECT * FROM idp_api.consume_oauth_login_attempt_v2(gen_random_uuid(), gen_random_uuid(), decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))"))))
              (doseq [routine (concat [accept change logout] renewal)]
                (is (true? (executes? root alternate routine)) routine)
                (is (false? (executes? root "idp_runtime" routine)) routine))
              (doseq [routine legacy-redemption
                      role ["idp_runtime" alternate]]
                (is (false? (executes? root role routine)) (str role ", " routine)))
              (is (false? (executes? root alternate "idp_api.oauth_refresh_policy(uuid, uuid)"))
                  "a política continua só do dono")))))
      (finally
        (with-open [root (d/superuser)]
          (sql! root
                (str "DROP ROLE " no-login)
                (str "DROP ROLE " alternate)
                "ALTER ROLE idp_operator NOLOGIN PASSWORD NULL"))))))

(deftest bootstrap-and-migration-check-the-same-boundary
  (let [block #(re-find #"(?s)-- >>> fronteira idp_api.*-- <<< fronteira idp_api" (slurp %))]
    (is (some? (block "test/fixtures/api-bootstrap.sql")))
    (is (= (block "test/fixtures/api-bootstrap.sql")
           (block "resources/migrations/V006__realm_administrators.sql")))))

(def ^:private admin-insert-columns
  "SELECT attname::text AS name FROM pg_attribute WHERE attrelid = 'public.realm_users'::regclass AND attnum > 0 AND NOT attisdropped AND has_column_privilege('idp_admin', attrelid, attnum, 'INSERT') ORDER BY 1")

(defn- assert-provisioning-by-column [root database]
  (is (= ["email" "id" "password_hash" "realm_id"] (mapv :name (d/query root admin-insert-columns))))
  (with-open [admin-ds (pool :admin (credentials "ADMIN" (url-of database)))]
    (let [realm (:id (realms/create! admin-ds (str "Colunas " (UUID/randomUUID))))]
      (is (some? (:id (d/account! admin-ds realm "provisionada"))))
      (doseq [[column value] [["active" "TRUE"] ["auth_epoch" "0"] ["suspension_protection" "NULL"]]]
        (is (= "42501" (d/sql-state #(jdbc/execute! admin-ds [(str "INSERT INTO realm_users (id, realm_id, email, password_hash, " column ") VALUES (?, ?, ?, 'synthetic-hash', " value ")")
                                                              (UUID/randomUUID) realm (str (UUID/randomUUID) "@example.test")])))
            column)))))

(defn- apply-grants! [connection database]
  (sql! connection (fixture "test/fixtures/grants.sql" database "idp_runtime")))

(deftest admin-insert-is-restricted-to-provisioning-columns
  (let [database "poc_idp_columns_test"]
    (with-database database
      (fn [root]
        (install! root database "idp_runtime")
        (testing "instalação e reaplicação válidas"
          (assert-provisioning-by-column root database)
          (apply-grants! root database)
          (assert-provisioning-by-column root database))
        (testing "o grant amplo nominal anterior é retirado na reaplicação"
          (sql! root "GRANT INSERT ON realm_users TO idp_admin" "GRANT INSERT (active) ON realm_users TO idp_admin")
          (is (= 8 (count (d/query root admin-insert-columns))))
          (dotimes [_ 2]
            (apply-grants! root database))
          (assert-provisioning-by-column root database))))))

(def ^:private excessive-insert
  [["herdado do operador" "active"
    ["GRANT INSERT (active) ON realm_users TO idp_operator"]
    ["REVOKE INSERT (active) ON realm_users FROM idp_operator"]]
   ["via PUBLIC" "created_at, active, auth_epoch, suspension_protection"
    ["GRANT INSERT ON realm_users TO PUBLIC"]
    ["REVOKE INSERT ON realm_users FROM PUBLIC"]]
   ["assumível sem herança" "suspension_protection"
    ["GRANT INSERT (suspension_protection) ON realm_users TO idp_admin_like"
     "GRANT idp_admin_like TO idp_admin WITH INHERIT FALSE, SET TRUE"]
    ["REVOKE idp_admin_like FROM idp_admin"
     "REVOKE INSERT (suspension_protection) ON realm_users FROM idp_admin_like"]]])

(deftest excessive-effective-insert-refuses-the-whole-matrix
  (let [database "poc_idp_excess_test"]
    (with-database database
      (fn [root]
        (bootstrap! database "idp_runtime")
        (migrate! database)
        ;; Preparo anterior com o grant amplo nominal: a recusa também não pode retirá-lo pela metade.
        (sql! root "GRANT INSERT ON realm_users TO idp_admin")
        (doseq [[label columns break restore] excessive-insert]
          (testing label
            (apply sql! root break)
            (try
              (let [before (d/query root boundary-state)
                    [state message] (failure #(apply-grants! root database))]
                (is (= "42501" state))
                (is (str/includes? (str message) (str "diverge nas colunas: " columns)))
                (is (= before (d/query root boundary-state)) "autocommit: nada aplicado")
                (testing "dentro de transação externa, o trabalho anterior também não é confirmado"
                  (with-open [outer (d/superuser (url-of database))]
                    (.setAutoCommit outer false)
                    (sql! outer "CREATE TABLE public.fixture_outer (x int)")
                    (is (= "42501" (first (failure #(apply-grants! outer database)))))
                    (.rollback outer))
                  (is (= before (d/query root boundary-state)))))
              (finally (apply sql! root restore)))))
        (testing "matriz válida dentro de transação externa não confirma nada"
          (let [before (d/query root boundary-state)]
            (with-open [outer (d/superuser (url-of database))]
              (.setAutoCommit outer false)
              (sql! outer "CREATE TABLE public.fixture_outer (x int)")
              (apply-grants! outer database)
              (.rollback outer))
            (is (= before (d/query root boundary-state)))))
        (testing "corrigido só o que era incompatível, o preparo vale e provisiona"
          (apply-grants! root database)
          (assert-provisioning-by-column root database)
          (apply-grants! root database)
          (assert-provisioning-by-column root database))))))

(deftest userinfo-migration-adds-only-its-routines-and-refuses-drift
  (let [database "poc_idp_userinfo_acl_test"]
    (with-database database
      (fn [root]
        (with-redefs [migrations/migrations (vec (take 24 migrations/migrations))]
          (install! root database "idp_runtime"))
        (testing "a V025 só acrescenta três rotinas, sem privilégio de relação e sem mudar as anteriores"
          (let [routines (d/query root d/userinfo-routines)
                privileges (d/query root d/userinfo-privileges)]
            (with-redefs [migrations/migrations (vec (take 25 migrations/migrations))]
              (is (migrate! database)))
            (let [upgraded (d/query root d/userinfo-routines)]
              (is (= #{"public.guard_userinfo_resource" "public.guard_userinfo_dependency"
                       "idp_api.read_oauth_userinfo"}
                     (set (map :routine (remove (set routines) upgraded)))))
              (is (empty? (remove (set upgraded) routines)) "rotinas anteriores intactas"))
            (is (= privileges (d/query root d/userinfo-privileges)))
            (is (= [] (d/query root d/userinfo-grantees)) "antes da matriz, só o dono")
            (apply-grants! root database)
            (is (= [{:routine "read_oauth_userinfo" :grantee "idp_runtime" :is_grantable false}]
                   (d/query root d/userinfo-grantees)))))
        (let [state #(mapv (partial d/query root) [boundary-state d/userinfo-routines d/userinfo-triggers])]
          (doseq [[label expected finding [break restore]] d/userinfo-drifts]
            (testing label
              (sql! root break)
              (try
                (let [before (state)
                      [code message] (failure #(migrate! database))]
                  (is (= expected code))
                  (is (str/includes? (str message) finding))
                  (is (= before (state)) "recusa sem reparo"))
                (finally (sql! root restore)))
              (is (migrate! database) "restabelecido"))))))))

(deftest effective-password-hash-write-by-a-service-role-is-refused
  (let [database "poc_idp_hash_write_test"
        login "idp_web_hash"
        carrier "idp_hash_writer_synthetic"
        grant-column "GRANT UPDATE (password_hash) ON realm_users TO "
        revoke-column "REVOKE UPDATE (password_hash) ON realm_users FROM "]
    (with-open [root (d/superuser)]
      (sql! root (str "CREATE ROLE " login " LOGIN PASSWORD 'synthetic-web-hash-only'")
            (str "CREATE ROLE " carrier " NOLOGIN")))
    (try
      (with-synthetic-dba
        (fn [dba]
          (with-database database
            (fn [root]
              (install! root database login)
              (let [configured (url-of database (str "options=-c%20idp.runtime_login%3D" login))
                    matrix (fixture "test/fixtures/grants.sql" database login)
                    paths [["bootstrap" #(bootstrap! database login)]
                           ["migrate" #(migrate! database configured)]
                           ["grants" #(with-open [connection (d/superuser (url-of database))]
                                        (sql! connection matrix))]]
                    apply-all! (fn [label]
                                 (doseq [[path apply!] paths]
                                   (is (nil? (failure apply!)) (str label ", " path))))]
                (apply-all! "instalação limpa")
                (doseq [[label who break restore]
                        [["coluna a PUBLIC" "PUBLIC" [(str grant-column "PUBLIC")] [(str revoke-column "PUBLIC")]]
                         ["tabela ao runtime" login
                          [(str "GRANT UPDATE ON realm_users TO " login)] [(str "REVOKE UPDATE ON realm_users FROM " login)]]
                         ["coluna ao operador" "idp_operator"
                          [(str grant-column "idp_operator")] [(str revoke-column "idp_operator")]]
                         ["coluna ao provisionador" "idp_admin"
                          [(str grant-column "idp_admin")] [(str revoke-column "idp_admin")]]
                         ["herdada por login de operador" "idp_cli_operator"
                          [(str grant-column carrier) (str "GRANT " carrier " TO idp_cli_operator")]
                          [(str "REVOKE " carrier " FROM idp_cli_operator") (str revoke-column carrier)]]
                         ["assumível pelo runtime sem herança" login
                          [(str grant-column carrier) (str "GRANT " carrier " TO " login " WITH INHERIT FALSE, SET TRUE")]
                          [(str "REVOKE " carrier " FROM " login) (str revoke-column carrier)]]
                         ["operador assume o dono da tabela pela manutenção" "idp_cli_operator"
                          ["GRANT idp_migrator TO idp_cli_operator WITH INHERIT FALSE, SET TRUE"]
                          ["REVOKE idp_migrator FROM idp_cli_operator"]]]]
                  (testing label
                    (apply sql! root break)
                    (try
                      (let [before (d/query root boundary-state)]
                        (doseq [[path apply!] paths]
                          (let [[state message] (failure apply!)]
                            (is (= "42501" state) path)
                            (is (str/includes? (str message) "escrita direta do hash de senha") path)
                            (is (str/includes? (str message) who) path)
                            (is (= before (d/query root boundary-state)) (str path ", catálogo intacto")))))
                      (finally (apply sql! root restore)))
                    (apply-all! "retirado só o desvio")))
                (testing "superusuário com o papel de operador é manutenção confiável"
                  (sql! root (str "GRANT idp_operator TO " dba))
                  (try (apply-all! "superusuário")
                       (finally (sql! root (str "REVOKE idp_operator FROM " dba))))))))))
      (finally
        (with-open [root (d/superuser)]
          (sql! root (str "DROP ROLE " login) (str "DROP ROLE " carrier)))))))

(deftest administrative-413-and-503-stay-plain-text
  (with-open [runtime-ds (db/datasource :runtime)]
    (let [app (server/handler runtime-ds d/origin false)
          response (atom nil)]
      (with-out-str
        (reset! response (app {:request-method :post
                               :uri (str "/realms/" (UUID/randomUUID) "/admin/users/" (UUID/randomUUID) "/suspend")
                               :headers {}
                               :body (ByteArrayInputStream. (byte-array 8193))})))
      (is (= 413 (:status @response)))
      (is (= "text/plain; charset=utf-8" (get-in @response [:headers "content-type"])))
      (is (= "no-store" (get-in @response [:headers "cache-control"]))))))
