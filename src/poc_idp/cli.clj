(ns poc-idp.cli
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.assertion-pool :as assertion-pool]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delivery :as delivery]
            [poc-idp.introspection-credentials :as introspection]
            [poc-idp.installation :as installation]
            [poc-idp.migrations :as migrations]
            [poc-idp.mfa-operator :as mfa-operator]
            [poc-idp.mfa-pool :as mfa-pool]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.services :as services]
            [poc-idp.smtp :as smtp])
  (:import [java.time Instant]
           [java.util UUID]))

(def usage "Uso:
  clojure -M -m poc-idp.cli migrate
  clojure -M -m poc-idp.cli master initialize <realm-uuid> <console-app-uuid> <client-uuid> <callback-exato> <user-uuid>
  clojure -M -m poc-idp.cli master revoke <master-uuid>
  clojure -M -m poc-idp.cli master recover <master-uuid> <user-uuid>
  clojure -M -m poc-idp.cli mfa authorize <realm-uuid> <user-uuid> <enrollment|replacement> <arquivo-novo>
  clojure -M -m poc-idp.cli mfa policy <realm|master|installation|application|client|rename_realm> <uuid> <require|relax>
  clojure -M -m poc-idp.cli service create <realm> <app> <escopos>
  clojure -M -m poc-idp.cli service rotate <realm> <service> <arquivo-novo>
  clojure -M -m poc-idp.cli service add-key <realm> <service> <arquivo-jwk-publico>
  clojure -M -m poc-idp.cli service revoke <realm> <service> <credencial>
  clojure -M -m poc-idp.cli service suspend <realm> <service>
  clojure -M -m poc-idp.cli service history <realm> <service>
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
  clojure -M -m poc-idp.cli client create-confidential <realm-uuid> <app-uuid> <redirect-uri>
  clojure -M -m poc-idp.cli client add-credential <realm-uuid> <app-uuid> <client-uuid> <arquivo-novo>
  clojure -M -m poc-idp.cli client list-credentials <realm-uuid> <app-uuid> <client-uuid>
  clojure -M -m poc-idp.cli client retire-credential <realm-uuid> <app-uuid> <client-uuid> <credencial-uuid>
  clojure -M -m poc-idp.cli resource create <realm-uuid> <chave> <ambiente> <audiencia-uri>
  clojure -M -m poc-idp.cli resource get <realm-uuid> <recurso-uuid>
  clojure -M -m poc-idp.cli resource find <realm-uuid> <chave> <ambiente>
  clojure -M -m poc-idp.cli resource add-scope <realm-uuid> <recurso-uuid> <escopo>
  clojure -M -m poc-idp.cli resource add-introspection-credential <realm-uuid> <recurso-uuid> <arquivo-novo>
  clojure -M -m poc-idp.cli resource list-introspection-credentials <realm-uuid> <recurso-uuid>
  clojure -M -m poc-idp.cli resource retire-introspection-credential <realm-uuid> <recurso-uuid> <credencial-uuid>
  clojure -M -m poc-idp.cli client set-scopes <realm-uuid> <app-uuid> <client-uuid> <recurso-uuid> [<escopo>...]
  clojure -M -m poc-idp.cli client get-scopes <realm-uuid> <app-uuid> <client-uuid> <recurso-uuid>
  clojure -M -m poc-idp.cli client get-refresh <realm-uuid> <app-uuid> <client-uuid> <recurso-uuid>
  clojure -M -m poc-idp.cli client set-refresh <realm-uuid> <app-uuid> <client-uuid> <recurso-uuid> on <marca>
  clojure -M -m poc-idp.cli client set-refresh <realm-uuid> <app-uuid> <client-uuid> <recurso-uuid> off
  clojure -M -m poc-idp.cli access grant <realm-uuid> <app-uuid> <user-uuid>
  clojure -M -m poc-idp.cli access get <realm-uuid> <app-uuid> <user-uuid>
  clojure -M -m poc-idp.cli access revoke <realm-uuid> <app-uuid> <user-uuid>
  clojure -M -m poc-idp.cli access invite <realm-uuid> <app-uuid> <user-uuid>
  clojure -M -m poc-idp.cli delivery list <realm-uuid>
  clojure -M -m poc-idp.cli delivery retry <realm-uuid> <delivery-uuid>
  clojure -M -m poc-idp.cli mailer run
  clojure -M -m poc-idp.cli serve

mfa policy recebe o UUID do alvo indicado: realm recebe um realm; master e installation, uma instalação;
application e client, a própria aplicação ou cliente; rename_realm, o UUID do realm de origem da master vigente, diferente de master.id.
rename_realm afeta somente RenameRealm web: com require, além de toda a V034, exige sessão forte criada há menos de cinco minutos;
o toque não renova essa idade. O comando CLI realm rename é independente desta política. relax só remove o limite de recência e
nunca enfraquece V034. As políticas são independentes: master vale para o realm master;
installation vale para todos os realms, inclusive os futuros; application alcança o uso humano OAuth de seus clientes atuais e futuros;
client afeta só o cliente indicado, não os irmãos. relax desliga só a política indicada: mesmo bem-sucedido, não garante
login só com senha, não desliga outras causas nem reativa sessões ou concessões invalidadas.
Todo client set-scopes desliga a renovação do vínculo, mesmo repetindo o conjunto.
client set-refresh grava a política. Mantenha off até toda a frota ser compatível.
A renovação exige nova habilitação e novo consentimento.
A credencial de introspecção é da API e não serve como credencial de cliente.
A API a usa em POST /realms/<realm-uuid>/introspect.
O cliente confidencial usa outra credencial, em POST /realms/<realm-uuid>/token.")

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
    "service" (services/validate! (rest args))
    "mfa" (if (= "policy" (second args))
            (let [[_ _ scope target requirement] args]
              (when-not (and (= 5 (count args))
                             (mfa-operator/policy-scopes scope)
                             (contains? mfa-operator/policy-requirements requirement))
                (throw (ex-info "Uso inválido" {:code :usage})))
              ;; UUID/fromString completa grupos curtos: a política só aceita o alvo escrito por inteiro.
              (when-not (= (str/lower-case target) (str (realms/parse-id target)))
                (throw (ex-info "UUID inválido" {:code :invalid-uuid}))))
            (let [[_ operation realm-id user-id purpose] args]
              (when-not (and (= "authorize" operation) (= 6 (count args)) (mfa-operator/purposes purpose))
                (throw (ex-info "Uso inválido" {:code :usage})))
              ;; O quinto argumento é um caminho, conferido na operação.
              (realms/parse-id realm-id)
              (realms/parse-id user-id)))
    "master" (let [[_ operation & values] args]
               (case operation
                 "initialize" (if (= 5 (count values))
                                (do (run! realms/parse-id (take 3 values))
                                    (clients/validate-redirect-uri (nth values 3))
                                    (realms/parse-id (nth values 4)))
                                (throw (ex-info "Uso inválido" {:code :usage})))
                 "revoke" (if (= 1 (count values)) (realms/parse-id (first values))
                              (throw (ex-info "Uso inválido" {:code :usage})))
                 "recover" (if (= 2 (count values)) (run! realms/parse-id values)
                               (throw (ex-info "Uso inválido" {:code :usage})))
                 (throw (ex-info "Uso inválido" {:code :usage}))))
    "migrate" (when-not (= 1 (count args)) (throw (ex-info "Uso inválido" {:code :usage})))
    "realm" (let [[_ operation & values] args]
              (case operation
                "create" (if (= 1 (count values)) (realms/validate-name (first values))
                             (throw (ex-info "Uso inválido" {:code :usage})))
                "get" (if (= 1 (count values)) (realms/parse-id (first values))
                          (throw (ex-info "Uso inválido" {:code :usage})))
                "list" (when (seq values) (throw (ex-info "Uso inválido" {:code :usage})))
                "rename" (if (= 2 (count values))
                           (let [[target display-name] values]
                             ;; UUID/fromString completa grupos curtos: a troca de nome só aceita o UUID por inteiro.
                             (when-not (= (str/lower-case target) (str (realms/parse-id target)))
                               (throw (ex-info "UUID inválido" {:code :invalid-uuid})))
                             (realms/validate-name display-name))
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
               (when-not (case operation
                           ("create" "create-confidential" "get" "list-credentials") (= 3 (count values))
                           "set-scopes" (<= 4 (count values))
                           ("get-scopes" "get-refresh" "add-credential" "retire-credential") (= 4 (count values))
                           "set-refresh" (= ({"on" 6 "off" 5} (nth values 4 nil)) (count values))
                           false)
                 (throw (ex-info "Uso inválido" {:code :usage})))
               (realms/parse-id realm-id)
               (realms/parse-id application-id)
               (if (#{"create" "create-confidential"} operation)
                 (clients/validate-redirect-uri target)
                 (realms/parse-id target))
               (case operation
                 ("set-scopes" "get-scopes") (let [[resource-id & scopes] (drop 3 values)]
                                               (realms/parse-id resource-id)
                                               (run! resources/validate-scope scopes))
                 "get-refresh" (realms/parse-id (nth values 3))
                 "set-refresh" (let [[resource-id _ mark] (drop 3 values)]
                                 (realms/parse-id resource-id)
                                 (some-> mark resources/validate-scope-mark))
                 "retire-credential" (realms/parse-id (nth values 3))
                 ;; O quarto argumento de add-credential é um caminho, conferido na operação.
                 nil))
    "resource" (let [[_ operation & [realm-id a b c :as values]] args]
                 (when-not (= ({"create" 4 "get" 2 "find" 3 "add-scope" 3 "add-introspection-credential" 3
                                "list-introspection-credentials" 2 "retire-introspection-credential" 3} operation)
                              (count values))
                   (throw (ex-info "Uso inválido" {:code :usage})))
                 (realms/parse-id realm-id)
                 (case operation
                   "create" (do (resources/validate-resource-key a)
                                (resources/validate-environment b)
                                (resources/validate-audience-uri c))
                   "get" (realms/parse-id a)
                   "find" (do (resources/validate-resource-key a) (resources/validate-environment b))
                   "add-scope" (do (realms/parse-id a) (resources/validate-scope b))
                   ;; O terceiro argumento de add-introspection-credential é um caminho, conferido na operação.
                   ("add-introspection-credential" "list-introspection-credentials") (realms/parse-id a)
                   "retire-introspection-credential" (do (realms/parse-id a) (realms/parse-id b))))
    "access" (let [[_ operation & values] args]
               (when-not (and (#{"grant" "get" "revoke" "invite"} operation) (= 3 (count values)))
                 (throw (ex-info "Uso inválido" {:code :usage})))
               (run! realms/parse-id values))
    "delivery" (let [[_ operation & values] args]
                 (when-not (= ({"list" 1 "retry" 2} operation) (count values))
                   (throw (ex-info "Uso inválido" {:code :usage})))
                 (run! realms/parse-id values))
    "mailer" (when-not (= ["mailer" "run"] (vec args))
               (throw (ex-info "Uso inválido" {:code :usage})))
    (throw (ex-info "Uso inválido" {:code :usage}))))

;; A recuperação é do mesmo comando, com login e chave próprios. Sem nenhuma destas variáveis, não se aplica; sem a
;; credencial ou sem a chave, não é reservada e os convites seguem. Chave presente e inválida recusa o comando.
(defn- recovery-settings []
  (let [value #(let [v (System/getenv %)] (when-not (str/blank? v) v))
        url (db/configured-url :recovery)
        user (value "IDP_RECOVERY_DATABASE_USER")
        password (value "IDP_RECOVERY_DATABASE_PASSWORD")
        encoded (value "IDP_RECOVERY_CODE_KEY")]
    (cond
      (not (or (value "IDP_RECOVERY_DATABASE_URL") user password encoded)) {}
      (and user password encoded (not (str/blank? url))) {:recovery-key (delivery/recovery-key encoded)}
      :else {:recovery-incomplete true})))

;; Configuração do emissor, inteira validada antes de abrir o banco e de reservar qualquer entrega.
(defn- mailer-settings []
  (let [origin (System/getenv "IDP_PUBLIC_ORIGIN")
        port (System/getenv "IDP_SMTP_PORT")
        read-timeout (System/getenv "IDP_SMTP_READ_TIMEOUT_MS")
        smtp-settings (cond-> {:port (some-> port parse-long) :from (System/getenv "IDP_SMTP_FROM")}
                        read-timeout (assoc :read-timeout-ms (parse-long read-timeout)))]
    (when-not (server/valid-origin? origin)
      (throw (ex-info "IDP_PUBLIC_ORIGIN inválida" {:code :configuration})))
    (let [settings (merge (try
                            {:origin origin :smtp (smtp/config smtp-settings)}
                            (catch clojure.lang.ExceptionInfo _
                              (throw (ex-info "Configuração SMTP inválida" {:code :configuration}))))
                          (recovery-settings))]
      ;; As duas antes de qualquer conexão: uma recusa não reserva nenhuma das filas.
      (db/require-credential-free-url! (db/configured-url :mailer))
      (when (:recovery-key settings)
        (db/require-credential-free-url! (db/configured-url :recovery)))
      settings)))

;; Os convites vão primeiro e o pool da recuperação só abre depois: falha dela não os retém.
(defn- run-mailer! [ds {:keys [recovery-key recovery-incomplete] :as settings}]
  (let [invitations (delivery/deliver-pending! ds settings)]
    (cond
      recovery-incomplete (assoc invitations :recovery {:status "incomplete_configuration"})
      recovery-key (let [recovery-ds (db/datasource :recovery)]
                     (try (assoc invitations :recovery (delivery/deliver-recoveries! recovery-ds settings))
                          (finally (db/close! recovery-ds))))
      :else invitations)))

(declare emit!)

;; No mfa e no realm rename o resultado e a falha levam a correlação da operação: o fechamento não toma o lugar deles.
(defn- close-keeping-outcome! [ds]
  (try
    (db/close! ds)
    (catch Throwable _
      (try (binding [*out* *err*] (emit! "warn" "pool_close_failed" {"pool" "admin"}))
           (catch Throwable _ nil)))))

(defn execute [args]
  (validate-command! args)
  (let [mailer (when (= "mailer" (first args)) (mailer-settings))
        purpose (case (first args) "migrate" :migration "mailer" :mailer :admin)
        ds (db/datasource purpose)]
    (try
      (when (#{"user" "app" "client" "resource" "access" "delivery" "service" "master" "mfa"} (first args)) (db/require-operator! ds))
      (case (first args)
        "service" (services/operate! ds (rest args))
        "mfa" (if (= "policy" (second args))
                (let [[_ _ scope target requirement] args]
                  (mfa-operator/set-login-policy! ds scope (realms/parse-id target)
                                                  (mfa-operator/policy-requirements requirement)))
                (let [[_ _ realm-id user-id purpose file] args]
                  (mfa-operator/authorize! ds (realms/parse-id realm-id) (realms/parse-id user-id) purpose file)))
        "master" (let [[_ operation & values] args]
                   (case operation
                     "initialize" (let [[realm application client redirect target] values]
                                    (installation/initialize! ds realm application client redirect target))
                     "revoke" (installation/revoke! ds (first values))
                     "recover" (installation/recover! ds (first values) (second values))))
        "migrate" (if (= 1 (count args)) (migrations/migrate! ds) (throw (ex-info "Uso inválido" {:code :usage})))
        "realm" (let [[_ operation & values] args]
                  (case operation
                    "create" (if (= 1 (count values)) (realms/create! ds (first values)) (throw (ex-info "Uso inválido" {:code :usage})))
                    "get" (if (= 1 (count values)) (realms/get-by-id ds (first values)) (throw (ex-info "Uso inválido" {:code :usage})))
                    "list" (if (empty? values) (realms/list-all ds) (throw (ex-info "Uso inválido" {:code :usage})))
                    "rename" (if (= 2 (count values))
                               (realms/rename! ds (first values) (second values) (UUID/randomUUID))
                               (throw (ex-info "Uso inválido" {:code :usage})))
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
        "client" (let [[_ operation realm-id application-id target resource-id & scopes] args]
                   (case operation
                     "create" (clients/create! ds realm-id application-id target)
                     "get" (clients/get-by-id ds realm-id application-id target)
                     "set-scopes" (resources/set-client-scopes! ds realm-id application-id target resource-id scopes)
                     "get-scopes" (resources/get-client-scopes ds realm-id application-id target resource-id)
                     "get-refresh" (resources/get-client-refresh ds realm-id application-id target resource-id)
                     "set-refresh" (let [[state mark] scopes]
                                     (resources/set-client-refresh! ds realm-id application-id target resource-id
                                                                    (= "on" state) mark))
                     "create-confidential" (clients/create-confidential! ds realm-id application-id target)
                     "add-credential" (clients/add-credential! ds realm-id application-id target (nth args 5))
                     "list-credentials" (clients/list-credentials ds realm-id application-id target)
                     "retire-credential" (clients/retire-credential! ds realm-id application-id target (nth args 5))))
        "resource" (let [[_ operation realm-id a b c] args]
                     (case operation
                       "create" (resources/create! ds realm-id a b c)
                       "get" (resources/get-by-id ds realm-id a)
                       "find" (resources/find-by-key ds realm-id a b)
                       "add-scope" (resources/add-scope! ds realm-id a b)
                       "add-introspection-credential" (introspection/add-credential! ds realm-id a b)
                       "list-introspection-credentials" (introspection/list-credentials ds realm-id a)
                       "retire-introspection-credential" (introspection/retire-credential! ds realm-id a b)))
        "access" (let [[_ operation realm-id application-id user-id] args]
                   (case operation
                     "grant" (access/grant! ds realm-id application-id user-id)
                     "get" (access/get-access ds realm-id application-id user-id)
                     "revoke" (access/revoke! ds realm-id application-id user-id)
                     "invite" (access/invite! ds realm-id application-id user-id)))
        "delivery" (let [[_ operation realm-id delivery-id] args]
                     (case operation
                       "list" (delivery/list-deliveries ds realm-id)
                       "retry" (delivery/retry! ds realm-id delivery-id)))
        "mailer" (run-mailer! ds mailer)
        (throw (ex-info "Uso inválido" {:code :usage})))
      (finally
        (if (or (= "mfa" (first args)) (= ["realm" "rename"] (take 2 args)))
          (close-keeping-outcome! ds)
          (db/close! ds))))))

(defn- error-info [exception]
  (let [code (or (:code (ex-data exception)) (db/failure-kind exception))]
    (case code
      :configuration {:code "configuration_error" :message "Confira a configuração e use um terminal para provisionar contas." :exit 5}
      :mfa-authority {:code "mfa_authority_error" :message "A autoridade do verificador MFA não pôde ser conferida; o servidor não subiu." :exit 5}
      :invalid-uuid {:code "invalid_uuid" :message "UUID inválido." :exit 3}
      :invalid-name {:code "invalid_name" :message "O nome deve ser uma string não vazia." :exit 3}
      :invalid-email {:code "invalid_email" :message "E-mail inválido." :exit 3}
      :invalid-redirect-uri {:code "invalid_redirect_uri" :message "A URI de redirecionamento deve ser HTTPS absoluta, com host, sem credenciais, fragmento ou curinga." :exit 3}
      :invalid-resource-key {:code "invalid_resource_key" :message "A chave do recurso deve ter de 1 a 63 letras minúsculas, dígitos ou hífen, sem começar por hífen." :exit 3}
      :invalid-environment {:code "invalid_environment" :message "O ambiente deve ter de 1 a 63 letras minúsculas, dígitos ou hífen, sem começar por hífen." :exit 3}
      :invalid-audience-uri {:code "invalid_audience_uri" :message "A URI de audiência deve ser HTTPS absoluta, com host, sem credenciais, query, fragmento ou curinga, com até 2048 bytes." :exit 3}
      :invalid-service-scope {:code "invalid_scope" :message "Informe escopos de serviço conhecidos e sem repetições, separados por um espaço." :exit 3}
      :invalid-scope {:code "invalid_scope" :message "O escopo deve ter de 1 a 128 caracteres ASCII visíveis, sem espaço, aspas, barra invertida ou asterisco, e não ser openid, offline_access, profile, email, address ou phone." :exit 3}
      :resource-exists {:code "resource_exists" :message "Esta chave já tem cadastro neste ambiente." :exit 4}
      :audience-in-use {:code "audience_in_use" :message "A URI de audiência já está em uso no realm." :exit 4}
      :scope-exists {:code "scope_exists" :message "O escopo já está definido nesta API." :exit 4}
      :unknown-scope {:code "unknown_scope" :message "Há escopo não definido nesta API; nada foi alterado." :exit 4}
      :invalid-scope-mark {:code "invalid_scope_mark" :message "A marca deve ser o número inteiro positivo devolvido por client get-refresh." :exit 3}
      :stale-scope-mark {:code "stale_scope_mark" :message "A marca informada não é a versão vigente; nada foi alterado. Rode client get-refresh, confira os escopos e decida de novo." :exit 4}
      :refresh-unavailable {:code "refresh_unavailable" :message "Política de renovação indisponível para este vínculo: confira os identificadores; para ligar, o realm deve estar ativo e o cliente ser confidencial, não suspenso e com escopos. Nada foi alterado." :exit 4}
      :refresh-commit-unknown {:code "commit_unknown" :message "Commit sem confirmação da política: a mudança pode ter sido gravada. Com o realm ativo, consulte o estado atual com client get-refresh. Se o pedido era off e você ainda quer desligar, pode repetir o off, mesmo com o realm inativo." :exit 5}
      :realm-unavailable {:code "realm_unavailable" :message "Realm desativado durante a autenticação." :exit 4}
      :account-unavailable {:code "account_unavailable" :message "Conta suspensa ou autenticação obsoleta." :exit 4}
      :operator-required {:code "operator_required" :message "A role SQL não tem autoridade operacional." :exit 4}
      :installation-rejected {:code "installation_mandate_rejected" :message "A transição do mandato de instalação foi recusada; consulte a trilha administrativa." :exit 4}
      :database-credentials {:code "database_credentials_error" :message "As credenciais do banco foram recusadas." :exit 5}
      :database-permission {:code "database_permission_error" :message "O papel do banco não tem as permissões necessárias." :exit 5}
      :database-access-policy {:code "database_access_policy_error" :message "A política do banco recusou a conexão." :exit 5}
      :authentication-overloaded {:code "authentication_overloaded" :message "O serviço está ocupado; tente novamente." :exit 5}
      :database-tls {:code "database_tls_error" :message "A validação TLS do banco falhou." :exit 5}
      :database-schema {:code "database_schema_error" :message "O schema do banco é incompatível ou não está migrado." :exit 5}
      :database-unavailable {:code "database_unavailable" :message "O banco está indisponível." :exit 5}
      :password-policy {:code "password_policy" :message "A nova senha deve ter ao menos 15 caracteres Unicode e não pode ser comum." :exit 3}
      :invalid-password {:code "invalid_password" :message "As senhas não coincidem." :exit 3}
      :not-found {:code "not_found" :message "Realm não encontrado ou inativo." :exit 4}
      ;; O mesmo código público, sem atribuir a ausência ao realm.
      :catalog-not-found {:code "not_found" :message "Cadastro não encontrado no escopo informado." :exit 4}
      :unsafe-database-logging {:code "unsafe_database_logging" :message "Desative o log de parâmetros para o login do emissor." :exit 5}
      :unsafe-operator-logging {:code "unsafe_database_logging" :message "Desative o log de parâmetros para o login do operador. Nenhuma credencial foi criada." :exit 5}
      :unconfirmed-record {:code "unconfirmed_record" :message "A releitura não confirmou a gravação. Nada foi alterado." :exit 5}
      :credential-limit {:code "credential_limit" :message "O cliente já tem duas credenciais vigentes; retire uma antes. Nada foi alterado." :exit 4}
      :assertion-key {:code "invalid_key" :message "O arquivo deve ter até 8192 bytes com um JWK público RSA de 2048 bits ou mais e somente kty, use, alg, kid, n e e, sem repetição. Nada foi alterado." :exit 3}
      :assertion-key-exists {:code "key_id_in_use" :message "Este serviço já teve uma chave com o mesmo kid; use outro. Nada foi alterado." :exit 4}
      :assertion-authority {:code "assertion_authority_error" :message (str "Os logins do banco não isolam a emissão por asserção como exigido. O servidor não subiu. Motivo: " (some-> (:reason (ex-data exception)) name) ".") :exit 5}
      :secret-destination {:code "secret_destination_error" :message "Destino recusado: use um arquivo novo num diretório seu, modo 0700, sem link no caminho, sem ACL que conceda acesso a outros e com ancestrais que só você ou o root possam trocar. Nada foi alterado." :exit 3}
      :secret-file-exists {:code "secret_file_exists" :message "O arquivo do segredo já existe e não foi alterado. Nenhuma credencial foi criada; use um caminho novo." :exit 4}
      :secret-delivery-failed {:code "secret_delivery_error" :message "Falha ao gravar o segredo. Nenhuma credencial foi criada; se o arquivo ficou no destino, descarte-o." :exit 5}
      :client-commit-unknown {:code "commit_unknown" :message (str "Commit sem confirmação do cadastro do cliente " (:client (ex-data exception)) ". Rode client list-credentials com esse ID: se responder, o cadastro foi gravado; com not_found, não foi.") :exit 5}
      :credential-add-unknown {:code "commit_unknown" :message (str "Commit sem confirmação da credencial " (:credential (ex-data exception)) ". Guarde o arquivo e rode client list-credentials: o ID na lista confirma o registro, e o segredo só vale com retired_at vazio. Sem o ID, descarte o arquivo.") :exit 5}
      :credential-retire-unknown {:code "commit_unknown" :message (str "Commit sem confirmação da retirada da credencial " (:credential (ex-data exception)) ". Rode client list-credentials: com retired_at preenchido a retirada vale; vazio, repita client retire-credential.") :exit 5}
      ;; O mesmo código público de :realm-unavailable, com a mensagem do cadastro.
      :introspection-realm-unavailable {:code "realm_unavailable" :message "Realm inativo ou inexistente; a credencial de introspecção não foi cadastrada. Nada foi alterado." :exit 4}
      :introspection-credential-limit {:code "credential_limit" :message "A API já tem duas credenciais de introspecção vigentes; retire uma antes. Nada foi alterado." :exit 4}
      :introspection-add-unknown {:code "commit_unknown" :message (str "Commit sem confirmação da credencial " (:credential (ex-data exception)) ". Guarde o arquivo e rode resource list-introspection-credentials: o ID na lista confirma o registro, e o segredo só vale com retired_at vazio. Sem o ID, descarte o arquivo.") :exit 5}
      :introspection-retire-unknown {:code "commit_unknown" :message (str "Commit sem confirmação da retirada da credencial " (:credential (ex-data exception)) ". Rode resource list-introspection-credentials: com retired_at preenchido a retirada vale; vazio, repita resource retire-introspection-credential.") :exit 5}
      :mfa-account-unavailable {:code "account_unavailable" :message "Conta ou realm indisponível para o segundo fator. Nenhuma autorização foi emitida." :exit 4}
      :mfa-purpose-mismatch {:code "purpose_mismatch" :message "A finalidade não corresponde à conta: enrollment é para conta sem fator e replacement para conta com fator. Nenhuma autorização foi emitida." :exit 4}
      :mfa-unsafe-logging {:code "unsafe_database_logging" :message "Desative o log de parâmetros para o login do operador. Nenhuma autorização foi emitida." :exit 5}
      :mfa-authorization-unknown {:code "commit_unknown" :message "Sem confirmação da autorização: ela pode ter sido emitida, e nenhum token foi gravado. Antes de nova emissão, procure a correlação deste envelope em user events; emitir outra invalida a anterior e a inscrição pendente." :exit 5}
      :mfa-delivery-collision {:code "secret_delivery_error" :message "A autorização foi emitida e o token não foi entregue: o arquivo passou a existir durante a operação e não foi alterado. Ele não é deste comando; não o apague. Confira a correlação em user events; nova emissão é decisão explícita, em caminho novo, e invalida esta e a inscrição pendente." :exit 5}
      :mfa-delivery-failed {:code "secret_delivery_error" :message "A autorização foi emitida e a entrega do token falhou. Se este comando deixou arquivo no destino, ele pode estar incompleto: não o use e descarte só esse. Confira a correlação em user events; nova emissão é decisão explícita e invalida esta e a inscrição pendente." :exit 5}
      :mfa-policy-rejected {:code "mfa_policy_rejected" :message "Política recusada; a regra não mudou. Há mais de uma causa possível: confira se o UUID corresponde ao escopo e, para exigir, as condições dele, como realm ativo e conta ou titular ativo com fator confirmado." :exit 4}
      :mfa-policy-not-executed {:code "mfa_policy_error" :message "O banco não executou a política por argumento ou isolamento recusado. Nada foi alterado." :exit 5}
      :mfa-policy-lock-unavailable {:code "mfa_policy_lock_unavailable" :message "O banco não obteve a trava a tempo e a política não foi aplicada. O comando não repete; executar de novo é uma decisão sua." :exit 5}
      :mfa-policy-unknown {:code "commit_unknown" :message "Sem confirmação da política: a mudança pode ter sido gravada. O comando não repete. Realm, master e installation podem remover sessões; rename_realm só altera recência de RenameRealm web e não remove sessões. A CLI realm rename é independente desta regra; application e client podem invalidar concessões, sem remover sessões. Procure a correlação deste envelope na coluna correlation de idp_installation.login_policy_events e confira escopo, alvo e decisão; sem registro ou com mais de uma leitura possível, o resultado segue desconhecido." :exit 5}
      :delivery-not-found {:code "delivery_not_found" :message "Entrega não encontrada no realm." :exit 4}
      :delivery-not-failed {:code "delivery_not_failed" :message "Só uma entrega com falha pode ser reprocessada." :exit 4}
      :delivery-exhausted {:code "delivery_exhausted" :message "Sem tentativas restantes; emita um novo convite." :exit 4}
      :delivery-obsolete {:code "delivery_obsolete" :message "O convite venceu, foi usado ou revogado." :exit 4}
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

;; mfa e realm rename põem na falha a correlação da operação tentada; data só existe quando há estado.
(defn- failure-report [exception]
  (let [{:keys [code message exit]} (error-info exception)
        {:keys [operation-correlation state expires-at]} (ex-data exception)]
    {:exit exit
     :values (cond-> {"ok" false "error" {"code" code "message" message}}
               operation-correlation (assoc "correlation" (str operation-correlation))
               (and operation-correlation state)
               (assoc "data" (json-value (cond-> {:state state} expires-at (assoc :expires_at expires-at)))))}))

;; A abertura segue a ordem de dependência; falhas tentam fechar em ordem inversa sem ocultar a falha original.
(defn- close-serving-pool! [[kind value]]
  (try
    (case kind
      :mfa (mfa-pool/close! value)
      (:assertion :runtime) (db/close! value))
    (catch Throwable _
      (try (emit! "warn" "pool_close_failed" {"pool" (name kind)}) (catch Throwable _ nil)))))

(defn- start-serving! []
  (let [runtime (db/datasource :runtime)
        opened (atom [[:runtime runtime]])]
    (try
      (let [assertion (assertion-pool/open! runtime)]
        (when assertion (swap! opened conj [:assertion assertion]))
        (let [verifier (mfa-pool/open! runtime assertion)]
          (when verifier (swap! opened conj [:mfa verifier]))
          {:instance (server/start! runtime assertion verifier)
           :pools @opened}))
      (catch Throwable failure
        (doseq [pool (reverse @opened)] (close-serving-pool! pool))
        (throw failure)))))

(defn- stop-serving! [{:keys [instance pools]}]
  (server/begin-draining!)
  (try
    (server/stop! instance)
    (catch Throwable _
      (try (emit! "warn" "server_drain_deadline" {"deadline_ms" 5000}) (catch Throwable _ nil)))
    (finally
      (doseq [pool (reverse pools)] (close-serving-pool! pool)))))

(defn -main [& args]
  (try
    (if (= ["serve"] args)
      (let [{:keys [instance] :as serving} (start-serving!)]
        (emit! "info" "server_started" {})
        (.addShutdownHook (Runtime/getRuntime) (Thread. #(stop-serving! serving)))
        (server/join! instance))
      (let [result (execute args)
            operation-correlation (:operation-correlation (meta result))
            data (json-value result)]
        (emit! "info" "command_complete"
               (cond-> {"ok" true "data" data}
                 operation-correlation
                 (assoc "correlation" (str operation-correlation))
                 ;; Só a escrita publica no envelope a correlação gravada; consulta tem a própria.
                 (or (and (= "user" (first args)) (account-writes (second args)))
                     (and (= "service" (first args)) (get data "correlation"))
                     (contains? #{["mfa" "authorize"] ["mfa" "policy"] ["app" "create"] ["client" "create"] ["client" "create-confidential"] ["client" "add-credential"] ["client" "retire-credential"] ["client" "set-scopes"] ["resource" "create"] ["resource" "add-scope"] ["resource" "add-introspection-credential"] ["resource" "retire-introspection-credential"] ["access" "grant"] ["access" "revoke"] ["access" "invite"] ["delivery" "retry"] ["master" "initialize"] ["master" "revoke"] ["master" "recover"]}
                                (vec (take 2 args))))
                 (assoc "correlation" (get data "correlation"))
                 ;; Repetir a política vigente não grava nada e não traz correlação.
                 (and (= ["client" "set-refresh"] (take 2 args)) (get data "correlation"))
                 (assoc "correlation" (get data "correlation"))))))
    (catch Exception exception
      (let [{:keys [exit values]} (failure-report exception)]
        (binding [*out* *err*]
          (emit! "error" "command_failed" values))
        (System/exit exit)))))
