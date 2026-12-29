(ns poc-idp.server.authorization-endpoint
  "Telas do pedido de autorização: início, login, consentimento e decisão. Query e corpo são lidos aqui, sem wrap-params."
  (:require [clojure.string :as str]
            [poc-idp.clients :as clients]
            [poc-idp.oauth.authorization :as oauth-authorization]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages])
  (:import [java.net URI]
           [java.time Duration Instant]
           [java.util UUID]))

(defn- authorization-path [realm-id intent-id action]
  (str "/realms/" (UUID/fromString (str realm-id)) "/authorize/" (UUID/fromString (str intent-id)) "/" action))

(defn- authorization-login-page [realm-id intent-id {:keys [realm-name]} proof & [factor?]]
  (pages/authorization-html
   (str "<main><h1>Entrar em " (pages/escape-html realm-name) "</h1><form method=\"post\" action=\""
        (authorization-path realm-id intent-id "login") "\"><input type=\"hidden\" name=\"proof\" value=\"" (pages/escape-html proof)
        "\"><label for=\"authorization-email\">E-mail</label><input id=\"authorization-email\" name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required>"
        "<label for=\"authorization-password\">Senha</label><input id=\"authorization-password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>"
        (when factor? pages/second-factor-field)
        "<button type=\"submit\">Entrar</button></form></main>") ""))

(defn- registered-origin [registered-redirect-uri]
  (let [^URI uri (URI. (clients/validate-redirect-uri registered-redirect-uri))]
    (str (.getScheme uri) "://" (.getRawAuthority uri))))

(defn- authorization-decision-page
  [realm-id intent-id {:keys [realm-name subject-name application-name client-id api-name environment audience scopes openid? refresh-enabled? registered-redirect-uri]} proof]
  (pages/authorization-html
   (str "<main><h1>Autorizar acesso</h1><dl>"
        "<dt>Realm</dt><dd>" (pages/escape-html realm-name) "</dd>"
        "<dt>Titular</dt><dd>" (pages/escape-html subject-name) "</dd>"
        "<dt>Aplicação</dt><dd>" (pages/escape-html application-name) "</dd>"
        "<dt>Identificador de cliente</dt><dd>" (pages/escape-html client-id) "</dd>"
        "<dt>API</dt><dd>" (pages/escape-html api-name) "</dd>"
        "<dt>Ambiente</dt><dd>" (pages/escape-html environment) "</dd>"
        "<dt>Audiência</dt><dd>" (pages/escape-html audience) "</dd></dl>"
        "<h2>Escopos solicitados</h2><ul>"
        (apply str (map #(str "<li>" (pages/escape-html %) "</li>") scopes)) "</ul>"
        (when (= audience (oauth-request/userinfo-audience realm-id))
          "<p>O destino deste acesso é o UserInfo deste realm, o serviço do próprio IdP que identifica a conta. Com userinfo:read, a aplicação consulta nele somente o identificador da sua conta.</p>")
        (when openid? "<p>Esta solicitação também pede identificação da conta (openid).</p>")
        (when (true? refresh-enabled?)
          "<p>Enquanto sua sessão estiver ativa, esta aplicação poderá renovar o acesso a esta API sem pedir sua autorização novamente. A renovação não prolonga a sessão.</p>")
        "<form method=\"post\" action=\"" (authorization-path realm-id intent-id "decision") "\"><input type=\"hidden\" name=\"proof\" value=\"" (pages/escape-html proof) "\">"
        "<button type=\"submit\" name=\"decision\" value=\"allow\">Permitir</button>"
        "<button type=\"submit\" name=\"decision\" value=\"deny\">Recusar</button></form></main>")
   (str " " (registered-origin registered-redirect-uri))))

(defn- authorization-cookie-name [] "idp_oauth")

(defn- authorization-cookie-path [realm-id intent-id]
  (str "/realms/" realm-id "/authorize/" intent-id))

(defn- authorization-intent-cookie [realm-id intent-id cookie expires-at]
  (let [path (authorization-cookie-path realm-id intent-id)
        max-age (-> (Duration/between (Instant/now) expires-at) .getSeconds (max 0) (min 300))]
    (str (authorization-cookie-name) "=" cookie "; Path=" path "; Max-Age=" max-age
         "; HttpOnly; Secure; SameSite=Lax")))

(defn- authorization-local-page [realm-id intent-id message]
  (pages/authorization-html
   (str "<main><h1>IdP local</h1><p class=\"error\" role=\"alert\">" (pages/escape-html message) "</p>"
        (when realm-id
          (str "<a href=\"" (if intent-id
                              (str "/realms/" realm-id "/authorize/" intent-id)
                              (str "/realms/" realm-id "/login")) "\">Voltar</a>")) "</main>") ""))

(defn start
  "GET /realms/<uuid>/authorize. Sem HTTPS, ou com corpo de formulário, nada é consultado."
  [{:keys [ds origin secure?]} realm-id request]
  (if-not (and secure? (nil? (:form-params request)))
    (authorization-local-page nil nil "O pedido não pôde ser validado.")
    ;; A sessão só serve a prompt=none; cookie repetido vale como ausente.
    (let [session (cookies/cookie-state request (str "idp_session_" realm-id))
          result (oauth-authorization/start! ds origin realm-id (:query-string request)
                                             (when-not (:ambiguous? session) (:value session)))]
      (case (:outcome result)
        :intent (let [{:keys [intent-id cookie expires-at]} result
                      path (str "/realms/" realm-id "/authorize/" intent-id)]
                  (assoc-in (pages/redirect path) [:headers "set-cookie"]
                            (authorization-intent-cookie realm-id intent-id cookie expires-at)))
        :redirect (pages/redirect (:location result))
        (authorization-local-page nil nil "O pedido não pôde ser validado.")))))

(defn handle
  "Uma tela ou um POST do pedido; route é o retorno de routes/authorization-route."
  ([deps route request] (handle deps route request (str (UUID/randomUUID))))
  ([{:keys [ds origin secure? same-origin? factor]} [realm-id intent-id action] request correlation]
   (let [intent-cookie (cookies/cookie-state request (authorization-cookie-name))
         session-cookie (cookies/cookie-state request (str "idp_session_" realm-id))
         path (authorization-cookie-path realm-id intent-id)
         browser {:intent-id intent-id :cookie (:value intent-cookie) :session (:value session-cookie)}
         invalid #(authorization-local-page realm-id intent-id "A solicitação não pôde ser validada.")]
     (cond
       (not (and secure? (not (:ambiguous? intent-cookie)) (not (:ambiguous? session-cookie))
                 (string? (:value intent-cookie)) (not (str/blank? (:value intent-cookie)))))
       (authorization-local-page realm-id intent-id "A solicitação não pôde ser validada.")

       (and (= :get (:request-method request)) (nil? action)
            (some? (:query-string request)))
       (authorization-local-page realm-id intent-id "O pedido não pôde ser validado.")

       (and (= :get (:request-method request)) (nil? action))
       (let [result (oauth-authorization/show! ds realm-id browser)]
         (case (:outcome result)
           :login (authorization-login-page realm-id intent-id (:view result) (:proof result) (some? factor))
           :consent (authorization-decision-page realm-id intent-id (:view result) (:proof result))
           (authorization-local-page realm-id intent-id "Este pedido não está mais disponível.")))

       (and (= :post (:request-method request)) (= "login" action))
       (if-let [{:strs [email password proof totp]} (input/exact-form same-origin? origin request
                                                                      #{"email" "password" "proof"} #{"totp"})]
         (let [result (oauth-authorization/login! ds realm-id (assoc browser :proof proof) email
                                                  (.toCharArray ^String password) (UUID/fromString correlation)
                                                  (assoc factor :code totp))]
           (if (= :session (:outcome result))
             (assoc-in (pages/redirect path) [:headers "set-cookie"]
                       (cookies/set-cookie (str "idp_session_" realm-id) (:session result) (str "/realms/" realm-id "/") secure?))
             (authorization-local-page realm-id intent-id "A solicitação não pôde ser validada. Atualize a página e tente novamente.")))
         (invalid))

       (and (= :post (:request-method request)) (= "decision" action))
       (let [{:strs [decision proof]} (input/exact-form same-origin? origin request #{"decision" "proof"})]
         (if-not (#{"allow" "deny"} decision)
           (invalid)
           (let [result (oauth-authorization/decide! ds origin realm-id (assoc browser :proof proof) decision)]
             (case (:outcome result)
               :redirect (pages/redirect (:location result))
              ;; O GET do próprio pedido, montado só com os UUIDs da rota, apresenta o consentimento de novo.
               :consent-changed (pages/redirect path)
               (authorization-local-page realm-id intent-id "A decisão não pôde ser confirmada. Retome este pedido e tente novamente.")))))

       :else (invalid)))))
