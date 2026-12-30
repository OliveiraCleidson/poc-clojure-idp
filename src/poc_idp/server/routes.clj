(ns poc-idp.server.routes
  "Reconhecimento das rotas pelo método e pelo URI cru, sem ler corpo, sessão ou banco. Cada política do servidor tem o
  próprio predicado: os conjuntos podem coincidir hoje, mas mudam por motivos diferentes."
  (:import [java.util UUID]))

(def ^:private token-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/token")

(def ^:private introspection-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/introspect")

(def ^:private userinfo-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/userinfo")

(def ^:private logout-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/end-session(?:/(confirm|cancel))?")

(def ^:private discovery-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/(jwks|\.well-known/openid-configuration)")

(def ^:private authorization-start-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/authorize")

(def ^:private mfa-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/mfa")

(defn mfa-realm
  "O realm de /realms/<uuid>/mfa, com qualquer método, ou nil."
  [uri]
  (some-> (re-matches mfa-path (str uri)) second parse-uuid))

(defn token-realm
  "O realm de um POST /realms/<uuid>/token, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (= :post request-method)
    (some-> (re-matches token-path (str uri)) second parse-uuid)))

(defn introspection-realm
  "O realm de um POST /realms/<uuid>/introspect, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (= :post request-method)
    (some-> (re-matches introspection-path (str uri)) second parse-uuid)))

(defn userinfo-realm
  "O realm de um GET ou POST /realms/<uuid>/userinfo, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (contains? #{:get :post} request-method)
    (some-> (re-matches userinfo-path (str uri)) second parse-uuid)))

(defn logout-route
  "[realm-id ação] de um dos três caminhos do logout, com qualquer método, ou nil. ação é :start, :confirm ou :cancel."
  [{:keys [uri]}]
  (when-let [[_ realm-id action] (re-matches logout-path (str uri))]
    [(parse-uuid realm-id) (if action (keyword action) :start)]))

(defn discovery-route
  "[realm-id endpoint] de um GET da leitura pública de um realm, ou nil."
  [{:keys [request-method uri]}]
  (when (= :get request-method)
    (when-let [[_ realm-id document] (re-matches discovery-path uri)]
      [(parse-uuid realm-id) (if (= "jwks" document) :jwks :discovery)])))

(defn authorization-route
  "[realm-id intent-id ação] das telas de um pedido de autorização, ou nil."
  [uri]
  (when-let [[_ realm-id intent-id action]
             (re-matches #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/authorize/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/(login|decision))?" uri)]
    [(UUID/fromString realm-id) (UUID/fromString intent-id) action]))

(defn- start-realm
  "O realm do caminho /realms/<uuid>/authorize, com qualquer método, ou nil."
  [uri]
  (some-> (re-matches authorization-start-path uri) second UUID/fromString))

(defn authorization-start-realm
  "O realm de um GET /realms/<uuid>/authorize, ou nil."
  [{:keys [request-method uri]}]
  (when (= :get request-method)
    (start-realm uri)))

(defn authorization-uri?
  "O URI é o do começo ou o de uma tela do pedido de autorização, com qualquer método?"
  [uri]
  (or (start-realm uri)
      (authorization-route uri)))

(defn grants-route
  "[realm-id grant-id] da lista (grant-id nil) ou da revogação, ou nil. Só UUIDs em minúsculas."
  [uri]
  (when-let [[_ realm-id grant-id]
             (re-matches #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/grants(?:/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/revoke)?"
                         uri)]
    [(UUID/fromString realm-id) (some-> grant-id UUID/fromString)]))

(defn fixed-get
  "O recurso fixo de um GET, ou nil: :login-script, :live ou :ready."
  [{:keys [request-method uri]}]
  (when (= :get request-method)
    (case uri
      "/assets/login.js" :login-script
      "/api/health/live" :live
      "/api/health/ready" :ready
      nil)))

(defn realm-action
  "[realm-id ação] das telas e formulários do realm, com qualquer método, ou nil. O realm ainda não foi conferido."
  [uri]
  (when-let [[_ id action]
             (re-matches #"/realms/([^/]+)/(login|session|logout|logout-all|password|recovery|recovery-consume)" uri)]
    [id action]))

(defn password-login?
  "O POST do login comum, cujo corpo é lido sem wrap-params."
  [{:keys [request-method uri]}]
  (boolean (and (= :post request-method)
                (= "login" (second (realm-action (str uri)))))))

(defn recovery-action?
  "A ação de realm-action é da recuperação de senha?"
  [action]
  (contains? #{"recovery" "recovery-consume"} action))

(defn admin-route
  "[realm-id alvo ação] da administração delegada, ou nil."
  [uri]
  (when-let [[_ id target action]
             (re-matches #"/realms/([^/]+)/admin/users(?:/([^/]+)(?:/(suspend|reactivate))?)?" uri)]
    [id target action]))

(defn invitation-route
  "[realm-id convite] do aceite de convite, ou nil."
  [uri]
  (when-let [[_ id invitation] (re-matches #"/realms/([^/]+)/invitations/([^/]+)/accept" uri)]
    [id invitation]))

(defn mutation-route
  "[realm-id rota] de um caminho cujo POST leva CSRF, para o log; mais largo que o das rotas atendidas."
  [uri]
  (when-let [[_ realm-id route]
             (re-matches #"/realms/([^/]+)/(login|logout|logout-all|password|recovery|recovery-consume|admin|invitations)(?:/.*)?"
                         uri)]
    [realm-id route]))

(defn management-route [{:keys [request-method uri]}]
  (when-let [[_ rid aid group tid verb]
             (re-matches #"/realms/([0-9a-f-]{36})/management/([0-9a-f-]{36})(?:/(users|invitations|events)(?:/([0-9a-f-]{36})/(grant|revoke|invite|cancel|resend))?)?" (str uri))]
    (let [realm (parse-uuid rid)
          app (parse-uuid aid)
          target (some-> tid parse-uuid)
          action ({[:get nil nil] "app:read"
                   [:patch nil nil] "app:rename"
                   [:get "users" nil] "users:read"
                   [:get "invitations" nil] "invites:read"
                   [:get "events" nil] "events:read"
                   [:post "users" "grant"] "access:grant"
                   [:post "users" "revoke"] "access:revoke"
                   [:post "users" "invite"] "invites:create"
                   [:post "invitations" "cancel"] "invites:cancel"
                   [:post "invitations" "resend"] "invites:resend"} [request-method group verb])]
      (when (and action (= rid (str realm)) (= aid (str app)) (or (nil? tid) (= tid (str target))))
        [realm app action target]))))

(defn installation-rename-route
  "[master alvo], como vieram no caminho, da troca de nome pela instalação, com qualquer método, ou nil."
  [{:keys [uri]}]
  (when-let [[_ master target] (re-matches #"/realms/([^/]+)/installation/realms/([^/]+)/rename" (str uri))]
    [master target]))

;; --- políticas --------------------------------------------------------------

(defn reads-own-body?
  "A rota aplica o próprio limite de corpo, e o limite comum não a alcança."
  [request]
  (boolean (or (token-realm request)
               (management-route request)
               (introspection-realm request)
               (userinfo-realm request)
               (logout-route request)
               (installation-rename-route request))))

(defn reads-own-form?
  "A rota lê query e corpo por conta própria, sem wrap-params."
  [{:keys [uri] :as request}]
  (boolean (or (authorization-uri? uri)
               (mfa-realm uri)
               (grants-route uri)
               (token-realm request)
               (management-route request)
               (introspection-realm request)
               (userinfo-realm request)
               (logout-route request)
               (installation-rename-route request))))

(defn csrf-match-omitted?
  "O log do pedido registra csrf_match nulo."
  [{:keys [uri] :as request}]
  (boolean (or (authorization-uri? uri)
               (mfa-realm uri)
               (grants-route uri)
               (token-realm request)
               (management-route request)
               (introspection-realm request)
               (userinfo-realm request)
               (logout-route request)
               (installation-rename-route request))))

(defn oversize-csrf-match-omitted?
  "O log da recusa por tamanho registra csrf_match nulo. Só as telas do pedido de autorização: a concessão grava false."
  [{:keys [uri]}]
  (boolean (authorization-uri? uri)))
