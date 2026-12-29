(ns poc-idp.cli
  (:require [clojure.data.json :as json]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.time Instant]
           [java.util UUID]))

(def usage "Uso:
  clojure -M -m poc-idp.cli migrate
  clojure -M -m poc-idp.cli realm create <nome>
  clojure -M -m poc-idp.cli realm get <uuid>
  clojure -M -m poc-idp.cli realm list
  clojure -M -m poc-idp.cli realm rename <uuid> <nome>
  clojure -M -m poc-idp.cli realm deactivate <uuid>
  clojure -M -m poc-idp.cli realm activate <uuid>
  clojure -M -m poc-idp.cli user provision <realm-uuid> <email>
  clojure -M -m poc-idp.cli user list <realm-uuid>
  clojure -M -m poc-idp.cli user get <realm-uuid> <user-uuid|email>
  clojure -M -m poc-idp.cli user suspend <realm-uuid> <user-uuid>
  clojure -M -m poc-idp.cli user reactivate <realm-uuid> <user-uuid>
  clojure -M -m poc-idp.cli user grant-admin <realm-uuid> <user-uuid>
  clojure -M -m poc-idp.cli user revoke-admin <realm-uuid> <user-uuid>
  clojure -M -m poc-idp.cli user events <realm-uuid>
  clojure -M -m poc-idp.cli user event <realm-uuid> <event-uuid>
  clojure -M -m poc-idp.cli app create <realm-uuid> <nome> <responsavel-uuid>
  clojure -M -m poc-idp.cli app get <realm-uuid> <app-uuid>
  clojure -M -m poc-idp.cli client create <realm-uuid> <app-uuid> <redirect-uri>
  clojure -M -m poc-idp.cli client get <realm-uuid> <app-uuid> <client-uuid>
  clojure -M -m poc-idp.cli serve")

(def ^:private account-writes #{"suspend" "reactivate" "grant-admin" "revoke-admin"})

(defn json-value [value]
  (cond
    (instance? UUID value) (str value)
    (instance? Instant value) (str value)
    (map? value) (into {} (map (fn [[k v]] [(name k) (json-value v)]) value))
    (sequential? value) (mapv json-value value)
    :else value))

(defn- provision [ds args]
  (let [[operation realm-id email] args]
    (when-not (and (= operation "provision") (= 3 (count args)))
      (throw (ex-info "Uso inválido" {:code :usage})))
    (let [_ (auth/normalize-email email)
          console (System/console)
          _ (when-not console (throw (ex-info "Provisionamento requer terminal" {:code :configuration})))
          password (.readPassword console "Senha: " (object-array 0))
          confirmation (.readPassword console "Confirme a senha: " (object-array 0))]
      (try
        (when (or (nil? password) (nil? confirmation) (zero? (alength password))
                  (not (java.util.Arrays/equals password confirmation)))
          (throw (ex-info "As senhas não coincidem" {:code :invalid-password})))
        (auth/provision! ds realm-id email password)
        (finally
          (when password (java.util.Arrays/fill password \u0000))
          (when confirmation (java.util.Arrays/fill confirmation \u0000)))))))

(defn- validate-command! [args]
  (case (first args)
    "migrate" (when-not (= 1 (count args)) (throw (ex-info "Uso inválido" {:code :usage})))
    "realm" (let [[_ operation & values] args]
              (case operation
                "create" (if (= 1 (count values)) (realms/validate-name (first values))
                             (throw (ex-info "Uso inválido" {:code :usage})))
                "get" (if (= 1 (count values)) (realms/parse-id (first values))
                          (throw (ex-info "Uso inválido" {:code :usage})))
                "list" (when (seq values) (throw (ex-info "Uso inválido" {:code :usage})))
                "rename" (if (= 2 (count values))
                           (do (realms/parse-id (first values)) (realms/validate-name (second values)))
                           (throw (ex-info "Uso inválido" {:code :usage})))
                ("deactivate" "activate") (if (= 1 (count values)) (realms/parse-id (first values))
                                              (throw (ex-info "Uso inválido" {:code :usage})))
                (throw (ex-info "Uso inválido" {:code :usage}))))
    "user" (let [[operation realm-id target & extra] (rest args)]
             (case operation
               "provision" (if (and (= 3 (count (rest args))) (empty? extra))
                             (do (realms/parse-id realm-id) (auth/normalize-email target))
                             (throw (ex-info "Uso inválido" {:code :usage})))
               "list" (if (and (= 2 (count (rest args))) (nil? target))
                        (realms/parse-id realm-id)
                        (throw (ex-info "Uso inválido" {:code :usage})))
               "get" (if (and (= 3 (count (rest args))) (empty? extra))
                       (do (realms/parse-id realm-id)
                           (when-not (auth/valid-email? target)
                             (try (realms/parse-id target)
                                  (catch clojure.lang.ExceptionInfo _
                                    (throw (ex-info "E-mail ou UUID inválido" {:code :invalid-uuid}))))))
                       (throw (ex-info "Uso inválido" {:code :usage})))
               ("suspend" "reactivate" "grant-admin" "revoke-admin" "event") (if (and (= 3 (count (rest args))) (empty? extra))
                                                                               (do (realms/parse-id realm-id) (realms/parse-id target))
                                                                               (throw (ex-info "Uso inválido" {:code :usage})))
               "events" (if (and (= 2 (count (rest args))) (nil? target))
                          (realms/parse-id realm-id)
                          (throw (ex-info "Uso inválido" {:code :usage})))
               (throw (ex-info "Uso inválido" {:code :usage}))))
    "app" (let [[_ operation & [realm-id target responsible-id :as values]] args]
            (case operation
              "create" (if (= 3 (count values))
                         (do (realms/parse-id realm-id) (realms/validate-name target) (realms/parse-id responsible-id))
                         (throw (ex-info "Uso inválido" {:code :usage})))
              "get" (if (= 2 (count values))
                      (do (realms/parse-id realm-id) (realms/parse-id target))
                      (throw (ex-info "Uso inválido" {:code :usage})))
              (throw (ex-info "Uso inválido" {:code :usage}))))
    "client" (let [[_ operation & [realm-id application-id target :as values]] args]
               (when-not (and (#{"create" "get"} operation) (= 3 (count values)))
                 (throw (ex-info "Uso inválido" {:code :usage})))
               (realms/parse-id realm-id)
               (realms/parse-id application-id)
               (if (= "create" operation)
                 (clients/validate-redirect-uri target)
                 (realms/parse-id target)))
    (throw (ex-info "Uso inválido" {:code :usage}))))

(defn- require-operator! [ds]
  (let [authority (jdbc/execute-one! ds
                                     ["SELECT COALESCE((SELECT pg_has_role(current_user, oid, 'USAGE') FROM pg_roles WHERE rolname = 'idp_operator'), FALSE) AS is_operator, has_table_privilege(current_user, 'realms', 'SELECT') AS can_read_realms, has_table_privilege(current_user, 'realm_users', 'SELECT') AS can_read_users, has_table_privilege(current_user, 'user_admin_events', 'SELECT') AS can_read_events, (SELECT has_schema_privilege(current_user, n.oid, 'USAGE') AND has_function_privilege(current_user, p.oid, 'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'idp_api' AND p.proname = 'account_write') AS can_write_accounts"]
                                     {:builder-fn rs/as-unqualified-lower-maps})]
    ;; Função ausente é schema sem V006, não falta de autoridade.
    (when (nil? (:can_write_accounts authority))
      (throw (ex-info "Schema sem a função de escrita de conta" {:code :database-schema})))
    (when-not (every? authority [:is_operator :can_read_realms :can_read_users :can_read_events :can_write_accounts])
      (throw (ex-info "Operador não autorizado" {:code :operator-required})))
    true))

(defn execute [args]
  (validate-command! args)
  (let [purpose (if (= "migrate" (first args)) :migration :admin)
        ds (db/datasource purpose)]
    (try
      (when (#{"user" "app" "client"} (first args)) (require-operator! ds))
      (case (first args)
        "migrate" (if (= 1 (count args)) (migrations/migrate! ds) (throw (ex-info "Uso inválido" {:code :usage})))
        "realm" (let [[_ operation & values] args]
                  (case operation
                    "create" (if (= 1 (count values)) (realms/create! ds (first values)) (throw (ex-info "Uso inválido" {:code :usage})))
                    "get" (if (= 1 (count values)) (realms/get-by-id ds (first values)) (throw (ex-info "Uso inválido" {:code :usage})))
                    "list" (if (empty? values) (realms/list-all ds) (throw (ex-info "Uso inválido" {:code :usage})))
                    "rename" (if (= 2 (count values)) (realms/rename! ds (first values) (second values)) (throw (ex-info "Uso inválido" {:code :usage})))
                    "deactivate" (if (= 1 (count values)) (realms/set-active! ds (first values) false) (throw (ex-info "Uso inválido" {:code :usage})))
                    "activate" (if (= 1 (count values)) (realms/set-active! ds (first values) true) (throw (ex-info "Uso inválido" {:code :usage})))
                    (throw (ex-info "Uso inválido" {:code :usage}))))
        "user" (let [[_ operation realm-id target] args]
                 (case operation
                   "provision" (provision ds (rest args))
                   "list" (let [users (auth/list-users ds realm-id)]
                            {:realm_id (realms/parse-id realm-id) :users users :count (count users)})
                   "get" (auth/get-user ds realm-id target)
                   "suspend" (auth/set-user-active! ds realm-id target false)
                   "reactivate" (auth/set-user-active! ds realm-id target true)
                   "grant-admin" (auth/operator-write! ds realm-id target "grant_admin")
                   "revoke-admin" (auth/operator-write! ds realm-id target "revoke_admin")
                   "events" (let [events (auth/list-user-events ds realm-id)]
                              {:realm_id (realms/parse-id realm-id) :events events :count (count events)})
                   "event" (auth/get-user-event ds realm-id target)
                   (throw (ex-info "Uso inválido" {:code :usage}))))
        "app" (let [[_ operation realm-id target responsible-id] args]
                (case operation
                  "create" (applications/create! ds realm-id target responsible-id)
                  "get" (applications/get-by-id ds realm-id target)))
        "client" (let [[_ operation realm-id application-id target] args]
                   (case operation
                     "create" (clients/create! ds realm-id application-id target)
                     "get" (clients/get-by-id ds realm-id application-id target)))
        (throw (ex-info "Uso inválido" {:code :usage})))
      (finally (db/close! ds)))))

(defn- error-info [exception]
  (let [code (or (:code (ex-data exception)) (db/failure-kind exception))]
    (case code
      :configuration {:code "configuration_error" :message "Confira a configuração e use um terminal para provisionar contas." :exit 5}
      :invalid-uuid {:code "invalid_uuid" :message "UUID inválido." :exit 3}
      :invalid-name {:code "invalid_name" :message "O nome deve ser uma string não vazia." :exit 3}
      :invalid-email {:code "invalid_email" :message "E-mail inválido." :exit 3}
      :invalid-redirect-uri {:code "invalid_redirect_uri" :message "A URI de redirecionamento deve ser HTTPS absoluta, com host, sem credenciais, fragmento ou curinga." :exit 3}
      :realm-unavailable {:code "realm_unavailable" :message "Realm desativado durante a autenticação." :exit 4}
      :account-unavailable {:code "account_unavailable" :message "Conta suspensa ou autenticação obsoleta." :exit 4}
      :operator-required {:code "operator_required" :message "A role SQL não tem autoridade operacional." :exit 4}
      :database-credentials {:code "database_credentials_error" :message "As credenciais do banco foram recusadas." :exit 5}
      :database-permission {:code "database_permission_error" :message "O papel do banco não tem as permissões necessárias." :exit 5}
      :database-access-policy {:code "database_access_policy_error" :message "A política do banco recusou a conexão." :exit 5}
      :authentication-overloaded {:code "authentication_overloaded" :message "O serviço está ocupado; tente novamente." :exit 5}
      :database-tls {:code "database_tls_error" :message "A validação TLS do banco falhou." :exit 5}
      :database-schema {:code "database_schema_error" :message "O schema do banco é incompatível ou não está migrado." :exit 5}
      :database-unavailable {:code "database_unavailable" :message "O banco está indisponível." :exit 5}
      :invalid-password {:code "invalid_password" :message "As senhas não coincidem." :exit 3}
      :not-found {:code "not_found" :message "Realm não encontrado ou inativo." :exit 4}
      :usage {:code "usage_error" :message usage :exit 2}
      {:code "database_error" :message "Falha ao acessar o banco de dados." :exit 5})))

(defn- emit! [level event values]
  (db/log-json! (json/write-str
                 (merge {"timestamp" (str (Instant/now))
                         "level" level
                         "source" "poc-idp.cli"
                         "event" event
                         "correlation" (str (UUID/randomUUID))}
                        values))))

(defn -main [& args]
  (try
    (if (= ["serve"] args)
      (let [ds (db/datasource :runtime)
            instance (server/start! ds)]
        (emit! "info" "server_started" {})
        (.addShutdownHook (Runtime/getRuntime)
                          (Thread. (fn []
                                     (server/begin-draining!)
                                     (try
                                       (.stop instance)
                                       (catch Exception _
                                         (emit! "warn" "server_drain_deadline" {"deadline_ms" 5000}))
                                       (finally
                                         (db/close! ds))))))
        (.join instance))
      (let [data (json-value (execute args))]
        (emit! "info" "command_complete"
               (cond-> {"ok" true "data" data}
                 ;; Só a escrita publica no envelope a correlação gravada; consulta tem a própria.
                 (or (and (= "user" (first args)) (account-writes (second args)))
                     (contains? #{["app" "create"] ["client" "create"]} (vec (take 2 args))))
                 (assoc "correlation" (get data "correlation"))))))
    (catch Exception exception
      (let [{:keys [code message exit]} (error-info exception)]
        (binding [*out* *err*]
          (emit! "error" "command_failed" {"ok" false "error" {"code" code "message" message}}))
        (System/exit exit)))))
