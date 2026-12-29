(ns poc-idp.server
  (:require [clojure.string :as str]
            [clojure.java.io :as io]
            [clojure.data.json :as json]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.oauth.authorization :as oauth-authorization]
            [poc-idp.oauth.discovery :as oauth-discovery]
            [poc-idp.oauth.exchange :as oauth-exchange]
            [poc-idp.oauth.grants :as oauth-grants]
            [poc-idp.oauth.introspection :as oauth-introspection]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.oauth.signing :as oauth-signing]
            [poc-idp.oauth.userinfo :as oauth-userinfo]
            [poc-idp.realms :as realms]
            [poc-idp.server.introspection-endpoint :as introspection-endpoint]
            [poc-idp.server.logout-endpoint :as logout-endpoint]
            [poc-idp.server.token-endpoint :as token-endpoint]
            [poc-idp.server.userinfo-endpoint :as userinfo-endpoint]
            [ring.adapter.jetty :as jetty]
            [ring.middleware.params :refer [params-request]])
  (:import [jakarta.servlet.http HttpServletRequest HttpServletResponse]
           [org.eclipse.jetty.http HttpFields$Mutable HttpHeader]
           [org.eclipse.jetty.server Request Server]
           [org.eclipse.jetty.server.handler ErrorHandler HandlerWrapper StatisticsHandler]
           [java.io ByteArrayInputStream InputStream UnsupportedEncodingException]
           [java.nio ByteBuffer]
           [java.security MessageDigest SecureRandom]
           [java.sql SQLException]
           [java.time Duration Instant ZoneOffset]
           [java.time.format DateTimeFormatter]
           [java.net URI]
           [java.util Base64 Locale UUID]))

(def ^:private random (SecureRandom.))
(def ^:private draining? (atom false))
(def ^:private shutdown-grace-ms 5000)
(def ^:private max-request-body-bytes 8192)
(def ^:private default-page-size 20)
(def ^:private max-page-size 100)
(def ^:private page-style "body{font:16px system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#17212b}label{display:block;margin:.8rem 0}input{display:block;width:100%;padding:.6rem;box-sizing:border-box}button{padding:.6rem 1rem}main{border:1px solid #ccd5dd;border-radius:.6rem;padding:1.5rem}.error{color:#9e1b1b}")

(defn- html-document [body script?]
  (str "<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>IdP local</title><style>" page-style "</style>"
       (when script? "<script src=\"/assets/login.js\" defer></script>") "<body>" body "</body></html>"))

(defn- html [body]
  {:status 200 :headers {"content-type" "text/html; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff" "referrer-policy" "no-referrer" "content-security-policy" "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
   :body (html-document body true)})

(defn- authorization-html [body form-action]
  {:status 200 :headers {"content-type" "text/html; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff" "referrer-policy" "same-origin"
                         "content-security-policy" (str "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'" form-action "; base-uri 'none'; frame-ancestors 'none'")}
   :body (html-document body false)})

(defn- escape-html [s]
  (-> (str s) (str/replace "&" "&amp;") (str/replace "<" "&lt;")
      (str/replace ">" "&gt;") (str/replace "\"" "&quot;") (str/replace "'" "&#39;")))

(defn- token []
  (let [bytes (byte-array 32)]
    (.nextBytes random bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))

(defn- present
  "O próprio valor, ou nil quando ausente, vazio ou só com espaços."
  [value]
  (when-not (str/blank? value) value))

(defn- constant-equal?
  "Compara valores CSRF em tempo constante. Ausente, vazio ou só espaços nunca confere."
  [a b]
  (and (string? a) (string? b) (some? (present a))
       (MessageDigest/isEqual (.getBytes ^String a "UTF-8") (.getBytes ^String b "UTF-8"))))

(defn- header [request header-name]
  (some (fn [[key value]]
          (when (= header-name (str/lower-case key)) value))
        (:headers request)))

(defn- lower-root [^String value]
  (.toLowerCase value Locale/ROOT))

(defn- same-origin? [expected actual]
  (try
    (let [expected-uri (URI. expected)
          actual-uri (URI. actual)
          effective-port (fn [uri]
                           (if (neg? (.getPort uri))
                             (if (= "https" (lower-root (.getScheme uri))) 443 80)
                             (.getPort uri)))]
      (and (.getHost actual-uri)
           (nil? (.getUserInfo actual-uri))
           (or (empty? (.getRawPath actual-uri)) (= "/" (.getRawPath actual-uri)))
           (nil? (.getRawQuery actual-uri))
           (nil? (.getRawFragment actual-uri))
           (= (lower-root (.getScheme expected-uri)) (lower-root (.getScheme actual-uri)))
           (= (lower-root (.getHost expected-uri)) (lower-root (.getHost actual-uri)))
           (= (effective-port expected-uri) (effective-port actual-uri))))
    (catch Exception _ false)))

(defn valid-origin? [origin]
  (try
    (let [uri (URI. origin)]
      (and (contains? #{"http" "https"} (some-> (.getScheme uri) str/lower-case))
           (some? (.getHost uri))
           (nil? (.getUserInfo uri))
           (or (empty? (.getRawPath uri)) (= "/" (.getRawPath uri)))
           (nil? (.getRawQuery uri))
           (nil? (.getRawFragment uri))
           (or (neg? (.getPort uri)) (<= 1 (.getPort uri) 65535))))
    (catch Exception _ false)))

(defn- origin-settings [origin]
  (when (valid-origin? origin)
    {:origin origin
     :secure? (= "https" (some-> (URI. origin) .getScheme str/lower-case))}))

(defn- cookie [request name]
  (some (fn [part]
          (let [[k v] (str/split (str/trim part) #"=" 2)]
            (when (= k name) v)))
        (str/split (or (header request "cookie") "") #";")))

(defn- set-cookie [name value path secure? & [expired?]]
  (str name "=" value "; Path=" path "; HttpOnly" (when secure? "; Secure")
       "; SameSite=Lax" (when expired? "; Max-Age=0")))

(defn- csrf-cookie [name value path secure?]
  (str name "=" value "; Path=" path (when secure? "; Secure") "; SameSite=Lax"))

(defn- error-page [status realm-name message]
  (assoc (html (str "<main><h1>" (escape-html realm-name) "</h1><p class=\"error\" role=\"alert\">" (escape-html message) "</p><a href=\"login\">Voltar ao login</a></main>")) :status status))

(defn- realm-row [ds id]
  (when-let [uuid (parse-uuid id)]
    (realms/find-by-id ds uuid)))

(defn- response-cookie [response cookie-value]
  (assoc-in response [:headers "set-cookie"] cookie-value))

(defn- login-form [realm-name id csrf]
  (html (str "<main><h1>Entrar em " (escape-html realm-name)
             "</h1><form method=\"post\" action=\"/realms/" id
             "/login\"><input type=\"hidden\" name=\"csrf\" value=\"" (escape-html csrf)
             "\"><label>E-mail<input name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required></label>"
             "<label>Senha<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>"
             "<button>Entrar</button></form>"
             "<p>Após muitas tentativas, o limite de login pode continuar valendo por um tempo, mesmo depois de recuperar a senha.</p></main>")))

(defn- authorization-path [realm-id intent-id action]
  (str "/realms/" (UUID/fromString (str realm-id)) "/authorize/" (UUID/fromString (str intent-id)) "/" action))

(defn- authorization-login-page [realm-id intent-id {:keys [realm-name]} proof]
  (authorization-html
   (str "<main><h1>Entrar em " (escape-html realm-name) "</h1><form method=\"post\" action=\""
        (authorization-path realm-id intent-id "login") "\"><input type=\"hidden\" name=\"proof\" value=\"" (escape-html proof)
        "\"><label for=\"authorization-email\">E-mail</label><input id=\"authorization-email\" name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required>"
        "<label for=\"authorization-password\">Senha</label><input id=\"authorization-password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>"
        "<button type=\"submit\">Entrar</button></form></main>") ""))

(defn- registered-origin [registered-redirect-uri]
  (let [^URI uri (URI. (clients/validate-redirect-uri registered-redirect-uri))]
    (str (.getScheme uri) "://" (.getRawAuthority uri))))

(defn- authorization-decision-page
  [realm-id intent-id {:keys [realm-name subject-name application-name client-id api-name environment audience scopes openid? refresh-enabled? registered-redirect-uri]} proof]
  (authorization-html
   (str "<main><h1>Autorizar acesso</h1><dl>"
        "<dt>Realm</dt><dd>" (escape-html realm-name) "</dd>"
        "<dt>Titular</dt><dd>" (escape-html subject-name) "</dd>"
        "<dt>Aplicação</dt><dd>" (escape-html application-name) "</dd>"
        "<dt>Identificador de cliente</dt><dd>" (escape-html client-id) "</dd>"
        "<dt>API</dt><dd>" (escape-html api-name) "</dd>"
        "<dt>Ambiente</dt><dd>" (escape-html environment) "</dd>"
        "<dt>Audiência</dt><dd>" (escape-html audience) "</dd></dl>"
        "<h2>Escopos solicitados</h2><ul>"
        (apply str (map #(str "<li>" (escape-html %) "</li>") scopes)) "</ul>"
        (when openid? "<p>Esta solicitação também pede identificação da conta (openid).</p>")
        (when (true? refresh-enabled?)
          "<p>Enquanto sua sessão estiver ativa, esta aplicação poderá renovar o acesso a esta API sem pedir sua autorização novamente. A renovação não prolonga a sessão.</p>")
        "<form method=\"post\" action=\"" (authorization-path realm-id intent-id "decision") "\"><input type=\"hidden\" name=\"proof\" value=\"" (escape-html proof) "\">"
        "<button type=\"submit\" name=\"decision\" value=\"allow\">Permitir</button>"
        "<button type=\"submit\" name=\"decision\" value=\"deny\">Recusar</button></form></main>")
   (str " " (registered-origin registered-redirect-uri))))

(defn- authorization-route-match [uri]
  (when-let [[_ realm-id intent-id action]
             (re-matches #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/authorize/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/(login|decision))?" uri)]
    [(UUID/fromString realm-id) (UUID/fromString intent-id) action]))

(defn- authorization-start-path? [request]
  (and (= :get (:request-method request))
       (re-matches #"/realms/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/authorize" (:uri request))))

(defn- authorization-uri? [uri]
  (or (re-matches #"/realms/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/authorize" uri)
      (authorization-route-match uri)))

(defn- authorization-cookie-state [request name]
  (let [headers (for [[key value] (:headers request)
                      :when (= "cookie" (str/lower-case key))
                      entry (if (string? value) [value] (if (sequential? value) value []))]
                  entry)
        ;; Cada par com o nome conta antes de o valor ser lido: um par sem "=" não some ao lado de um válido.
        pairs (->> (mapcat #(str/split % #";") headers)
                   (map #(str/split (str/trim %) #"=" 2))
                   (filterv #(= name (first %))))]
    {:present? (seq pairs)
     ;; O servlet junta com vírgula os cabeçalhos Cookie repetidos, e valor de cookie não a contém (RFC 6265).
     :ambiguous? (or (> (count headers) 1)
                     (> (count pairs) 1)
                     (boolean (some #(= 1 (count %)) pairs))
                     (boolean (some #(str/includes? % ",") headers)))
     :value (when (= 1 (count pairs)) (second (first pairs)))}))

(defn- utf8-form-type? [request]
  (boolean (some->> (header request "content-type")
                    str/trim
                    lower-root
                    (re-matches #"application/x-www-form-urlencoded(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?"))))

(defn- authorization-form
  "Os campos exatos do POST de uma tela do pedido, ou nil. Origin, query e tipo são conferidos antes de o corpo ser
  lido. Estas rotas não passam por wrap-params, cujo codec descarta o par mal codificado."
  [origin request expected-fields]
  (when (and (same-origin? origin (header request "origin"))
             (nil? (:query-string request))
             (utf8-form-type? request))
    ;; ISO-8859-1 entrega os bytes como vieram; o UTF-8 é decodificado, estrito, por read-form.
    (let [fields (some-> (:body request) (slurp :encoding "ISO-8859-1") oauth-request/read-form)]
      (when (= expected-fields (set (keys fields)))
        fields))))

(defn- authorization-cookie-name [] "idp_oauth")

(defn- authorization-cookie-path [realm-id intent-id]
  (str "/realms/" realm-id "/authorize/" intent-id))

(defn- authorization-intent-cookie [realm-id intent-id cookie expires-at]
  (let [path (authorization-cookie-path realm-id intent-id)
        max-age (-> (Duration/between (Instant/now) expires-at) .getSeconds (max 0) (min 300))]
    (str (authorization-cookie-name) "=" cookie "; Path=" path "; Max-Age=" max-age
         "; HttpOnly; Secure; SameSite=Lax")))

(defn- authorization-redirect [location]
  {:status 303 :headers {"location" location "cache-control" "no-store" "referrer-policy" "no-referrer"} :body ""})

(defn- authorization-local-page [realm-id intent-id message]
  (authorization-html
   (str "<main><h1>IdP local</h1><p class=\"error\" role=\"alert\">" (escape-html message) "</p>"
        (when realm-id
          (str "<a href=\"" (if intent-id
                              (str "/realms/" realm-id "/authorize/" intent-id)
                              (str "/realms/" realm-id "/login")) "\">Voltar</a>")) "</main>") ""))

(defn- authorization-start-handler [ds origin secure? request realm-id]
  (if-not (and secure? (nil? (:form-params request)))
    (authorization-local-page nil nil "O pedido não pôde ser validado.")
    (let [result (oauth-authorization/start! ds origin realm-id (:query-string request))]
      (case (:outcome result)
        :intent (let [{:keys [intent-id cookie expires-at]} result
                      path (str "/realms/" realm-id "/authorize/" intent-id)]
                  (assoc-in (authorization-redirect path) [:headers "set-cookie"]
                            (authorization-intent-cookie realm-id intent-id cookie expires-at)))
        :redirect (authorization-redirect (:location result))
        (authorization-local-page nil nil "O pedido não pôde ser validado.")))))

(defn- authorization-route [ds origin secure? request realm-id intent-id action]
  (let [intent-cookie (authorization-cookie-state request (authorization-cookie-name))
        session-cookie (authorization-cookie-state request (str "idp_session_" realm-id))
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
          :login (authorization-login-page realm-id intent-id (:view result) (:proof result))
          :consent (authorization-decision-page realm-id intent-id (:view result) (:proof result))
          (authorization-local-page realm-id intent-id "Este pedido não está mais disponível.")))

      (and (= :post (:request-method request)) (= "login" action))
      (if-let [{:strs [email password proof]} (authorization-form origin request #{"email" "password" "proof"})]
        (let [result (oauth-authorization/login! ds realm-id (assoc browser :proof proof) email
                                                 (.toCharArray ^String password))]
          (if (= :session (:outcome result))
            (assoc-in (authorization-redirect path) [:headers "set-cookie"]
                      (set-cookie (str "idp_session_" realm-id) (:session result) (str "/realms/" realm-id "/") secure?))
            (authorization-local-page realm-id intent-id "A solicitação não pôde ser validada. Atualize a página e tente novamente.")))
        (invalid))

      (and (= :post (:request-method request)) (= "decision" action))
      (let [{:strs [decision proof]} (authorization-form origin request #{"decision" "proof"})]
        (if-not (#{"allow" "deny"} decision)
          (invalid)
          (let [result (oauth-authorization/decide! ds origin realm-id (assoc browser :proof proof) decision)]
            (case (:outcome result)
              :redirect (authorization-redirect (:location result))
              ;; O GET do próprio pedido, montado só com os UUIDs da rota, apresenta o consentimento de novo.
              :consent-changed (authorization-redirect path)
              (authorization-local-page realm-id intent-id "A decisão não pôde ser confirmada. Retome este pedido e tente novamente.")))))

      :else (invalid))))

(defn- login-post [ds realm realm-name base session-name secure? params]
  (let [email (get params "email" "")
        password (.toCharArray (get params "password" ""))
        user (auth/authenticate! ds (:id realm) email password)]
    (if-not user
      (error-page 401 realm-name "E-mail ou senha inválidos.")
      (try
        (let [session (auth/issue-session! ds (:id realm) (:id user) (:session_epoch user) (:auth_epoch user))]
          (response-cookie {:status 303 :headers {"location" (str base "session") "cache-control" "no-store"} :body ""}
                           (set-cookie session-name session base secure?)))
        (catch clojure.lang.ExceptionInfo exception
          (if (#{:realm-unavailable :account-unavailable} (:code (ex-data exception)))
            (error-page 403 realm-name "A conta ou o realm foi desativado. Atualize a página e tente novamente.")
            (throw exception)))))))

(def ^:private password-refusals
  {:invalid-password [400 "Informe a senha atual e a nova senha."]
   :session-invalid [401 "Sessão inválida. Entre novamente."]
   :current-password-refused [403 "Senha atual inválida."]})

(defn- password-post
  "Troca a senha do titular da sessão. Do corpo vêm só as senhas; a conta sai do cookie do realm."
  [ds realm-id realm-name base session-name secure? token params correlation]
  (let [current (get params "current_password")
        new-password (get params "new_password")]
    (if-not (and (string? current) (string? new-password))
      (error-page 400 realm-name "A solicitação contém campos inválidos.")
      (try
        (auth/change-password! ds realm-id token (.toCharArray ^String current) (.toCharArray ^String new-password)
                               correlation)
        (response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                         (set-cookie session-name "" base secure? true))
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status message] (password-refusals (:code (ex-data exception)))]
            (error-page status realm-name message)
            (throw exception)))))))

(defn- recovery-post
  "Pedido anônimo de recuperação. A resposta é a mesma para conta ativa, ausente, suspensa ou limitada."
  [ds realm-id realm-name params]
  (let [email (get params "email")]
    (if-not (and (string? email) (auth/valid-email? email))
      (error-page 400 realm-name "A solicitação contém campos inválidos.")
      (do (auth/request-recovery! ds realm-id email)
          (assoc (html (str "<main><h1>" (escape-html realm-name)
                            "</h1><p>Se houver uma conta ativa para este e-mail, um código de recuperação pode ser enviado. "
                            "Se ele não chegar em alguns minutos, tente pedir de novo mais tarde.</p>"
                            "<a href=\"login\">Voltar ao login</a></main>"))
                 :status 202)))))

(def ^:private recovery-refusals
  {:invalid-password [400 "Informe o código e a senha nova."]
   :recovery-refused [403 "Código inválido ou expirado."]})

(defn- recovery-consume-post
  "Senha nova a partir do código. Não cria sessão nem toca nos cookies de sessão do navegador."
  [ds realm-id realm-name base params correlation]
  (let [code (get params "code")
        new-password (get params "new_password")]
    (if-not (and (string? code) (string? new-password))
      (error-page 400 realm-name "A solicitação contém campos inválidos.")
      (try
        (auth/recover-password! ds realm-id code (.toCharArray ^String new-password) correlation)
        {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status message] (recovery-refusals (:code (ex-data exception)))]
            (error-page status realm-name message)
            (throw exception)))))))

;; --- concessões do titular (RES-08, RES-09) ---------------------------------

(def ^:private grant-time
  (.withZone (DateTimeFormatter/ofPattern "dd/MM/yyyy HH:mm:ss 'UTC'") ZoneOffset/UTC))

(defn- grants-route-match
  "[realm-id grant-id] da lista (grant-id nil) ou da revogação, ou nil. Só UUIDs em minúsculas."
  [uri]
  (when-let [[_ realm-id grant-id]
             (re-matches #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/grants(?:/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/revoke)?"
                         uri)]
    [(UUID/fromString realm-id) (some-> grant-id UUID/fromString)]))

(defn- grants-path [realm-id]
  (str "/realms/" realm-id "/grants"))

(defn- grants-page
  "Sem script: o formulário é enviado pelo navegador, e por isso a Referrer-Policy é a das telas do pedido, com a qual
  o POST leva a Origin."
  [status body]
  (assoc (authorization-html body "") :status status))

(defn- grants-refusal [status message href label]
  (grants-page status (str "<main><h1>IdP local</h1><p class=\"error\" role=\"alert\">" (escape-html message)
                           "</p><a href=\"" href "\">" label "</a></main>")))

(defn- grant-section [realm-id csrf {:keys [grant-id client-id application-name resource-key environment audience
                                            scopes openid? granted-at]}]
  (str "<section><h2>" (escape-html application-name) "</h2><dl>"
       ;; É o que separa duas concessões iguais; o botão o anuncia por aria-describedby.
       "<dt>Identificador da concessão</dt><dd id=\"grant-" grant-id "\">" grant-id "</dd>"
       (apply str (for [[label value] [["Aplicação" application-name]
                                       ["Identificador de cliente" client-id]
                                       ["Recurso (API)" resource-key]
                                       ["Ambiente" environment]
                                       ["Audiência" audience]
                                       ["Identificação da conta (openid)" (if openid? "Sim" "Não")]
                                       ["Concedida em" (.format ^DateTimeFormatter grant-time ^Instant granted-at)]]]
                    (str "<dt>" label "</dt><dd>" (escape-html value) "</dd>")))
       "</dl><h3>Escopos</h3><ul>"
       (apply str (map #(str "<li>" (escape-html %) "</li>") (sort scopes)))
       "</ul><form method=\"post\" action=\"" (grants-path realm-id) "/" grant-id "/revoke\">"
       "<input type=\"hidden\" name=\"csrf\" value=\"" (escape-html csrf) "\">"
       "<button type=\"submit\" aria-describedby=\"grant-" grant-id "\">Revogar</button></form></section>"))

(defn- grants-list-page [realm-id realm-name csrf grants]
  (grants-page
   200
   (str "<main><h1>Concessões em " (escape-html realm-name) "</h1>"
        "<p>Acessos que você concedeu a aplicações e que continuam vigentes. Revogar encerra só a concessão escolhida: "
        "você continua conectado e as outras concessões ficam. Tokens já emitidos podem continuar valendo até "
        "expirar.</p>"
        (if (seq grants)
          (apply str (map #(grant-section realm-id csrf %) grants))
          "<p>Nenhuma concessão vigente.</p>")
        "<p><a href=\"/realms/" realm-id "/session\">Voltar à sessão</a></p></main>")))

(defn- grants-cookies
  "Sessão e CSRF enviados pelo navegador, ou nil quando algum dos dois é ambíguo."
  [request realm-id]
  (let [session (authorization-cookie-state request (str "idp_session_" realm-id))
        csrf (authorization-cookie-state request (str "idp_csrf_" realm-id))]
    (when-not (or (:ambiguous? session) (:ambiguous? csrf))
      {:session (:value session) :csrf (present (:value csrf))})))

(defn- grants-invalid [realm-id]
  (grants-refusal 403 "A solicitação não pôde ser validada. Atualize a página de concessões e tente novamente."
                  (grants-path realm-id) "Voltar às concessões"))

(defn- grants-list
  "Só lê. Sem sessão válida vai ao login, sem dado algum."
  [ds secure? request realm-id realm-name]
  (let [{:keys [session csrf] :as cookies} (grants-cookies request realm-id)]
    (if-not (and cookies (nil? (:query-string request)))
      (grants-invalid realm-id)
      (let [{:keys [status grants]} (oauth-grants/list-grants ds realm-id session)]
        (if-not (= :ok status)
          {:status 303 :headers {"location" (str "/realms/" realm-id "/login") "cache-control" "no-store"} :body ""}
          (let [value (or csrf (token))
                response (grants-list-page realm-id realm-name value grants)]
            (if csrf
              response
              (response-cookie response (csrf-cookie (str "idp_csrf_" realm-id) value (str "/realms/" realm-id "/")
                                                     secure?)))))))))

(defn- grants-revoke
  "Origin, query, tipo e campos exatos do formulário, cookies sem ambiguidade e CSRF, nesta ordem, antes do banco. A
  sessão e o dono da concessão são conferidos por revoke!; alheia e inexistente saem iguais."
  [ds origin request realm-id grant-id correlation]
  (let [fields (authorization-form origin request #{"csrf"})
        {:keys [session csrf]} (grants-cookies request realm-id)]
    ;; Cookie ambíguo não deixa csrf para comparar, e constant-equal? recusa o ausente.
    (if-not (and fields (constant-equal? csrf (get fields "csrf")))
      (grants-invalid realm-id)
      (case (:status (oauth-grants/revoke! ds realm-id session grant-id correlation))
        :ok (authorization-redirect (grants-path realm-id))
        :not-found (grants-refusal 404 "Concessão não encontrada." (grants-path realm-id) "Voltar às concessões")
        :session-invalid (grants-refusal 401 "Sessão inválida. Entre novamente." (str "/realms/" realm-id "/login")
                                         "Voltar ao login")))))

(defn- grants-handler [ds origin secure? request correlation realm-id grant-id]
  (let [realm (realms/find-by-id ds realm-id)
        login (str "/realms/" realm-id "/login")
        method (:request-method request)]
    (cond
      (not realm) (grants-refusal 404 "Realm não encontrado." login "Voltar ao login")
      (not (:active realm)) (grants-refusal 403 "Este realm está inativo." login "Voltar ao login")
      (and (= :get method) (not grant-id)) (grants-list ds secure? request realm-id (:display_name realm))
      (and (= :post method) grant-id) (grants-revoke ds origin request realm-id grant-id
                                                     (UUID/fromString correlation))
      :else (grants-refusal 404 "Página não encontrada." (grants-path realm-id) "Voltar às concessões"))))

(defn- realm-handler [ds origin secure? request correlation id action]
  (if-let [realm (realm-row ds id)]
    (let [id (str (:id realm))
          realm-name (:display_name realm)
          base (str "/realms/" id "/")
          csrf-name (str "idp_csrf_" id)
          session-name (str "idp_session_" id)
          csrf-cookie-value (present (cookie request csrf-name))
          csrf (or csrf-cookie-value (token))
          params (or (:form-params request) {})
          scalar-form? (every? string? (keep params ["email" "password" "csrf"]))
          origin-ok (same-origin? origin (header request "origin"))
          csrf-ok (constant-equal? csrf (get params "csrf"))
          method (:request-method request)]
      (cond
        (not (:active realm)) (error-page 403 realm-name "Este realm está inativo.")
        (and (= :get method) (= "login" action))
        (response-cookie (login-form realm-name id csrf)
                         (csrf-cookie csrf-name csrf base secure?))
        (and (= :post method) (= "login" action))
        (if-not scalar-form?
          (error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (login-post ds realm realm-name base session-name secure? params)
            (error-page 403 realm-name "A solicitação não pôde ser validada. Atualize a página e tente novamente.")))
        (and (= :get method) (= "session" action))
        (if-let [session-user (auth/session-user ds (:id realm) (cookie request session-name))]
          (let [response (html (str "<main><h1>" (escape-html realm-name) "</h1><p>Você entrou como <strong>" (escape-html (:email session-user))
                                    "</strong>.</p><p><a href=\"/realms/" id "/grants\">Concessões a aplicações</a></p>"
                                    "<form method=\"post\" action=\"/realms/" id "/logout\"><input type=\"hidden\" name=\"csrf\" value=\""
                                    (escape-html csrf) "\"><button>Sair</button></form><form method=\"post\" action=\"/realms/" id
                                    "/logout-all\"><input type=\"hidden\" name=\"csrf\" value=\"" (escape-html csrf)
                                    "\"><button>Encerrar todas as minhas sessões</button></form></main>"))]
            (if csrf-cookie-value
              response
              (response-cookie response (csrf-cookie csrf-name csrf base secure?))))
          {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""})
        (and (= :post method) (= "logout" action))
        (if-not (string? (get params "csrf"))
          (error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (do (auth/revoke-session! ds (:id realm) (cookie request session-name))
                (response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                                 (set-cookie session-name "" base secure? true)))
            (error-page 403 realm-name "A solicitação não pôde ser validada.")))
        (and (= :post method) (= "logout-all" action))
        (if-not (string? (get params "csrf"))
          (error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (try
              (auth/logout-all! ds (:id realm) (cookie request session-name) (UUID/fromString correlation))
              (response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                               (set-cookie session-name "" base secure? true))
              (catch clojure.lang.ExceptionInfo exception
                (if (= :session-invalid (:code (ex-data exception)))
                  (error-page 401 realm-name "Sessão inválida. Entre novamente.")
                  (throw exception))))
            (error-page 403 realm-name "A solicitação não pôde ser validada.")))
        (and (= :post method) (= "password" action))
        (if (and origin-ok csrf-ok)
          (password-post ds (:id realm) realm-name base session-name secure? (cookie request session-name) params
                         (UUID/fromString correlation))
          (error-page 403 realm-name "A solicitação não pôde ser validada."))
        (and (= :post method) (= "recovery" action))
        (if (and origin-ok csrf-ok)
          (recovery-post ds (:id realm) realm-name params)
          (error-page 403 realm-name "A solicitação não pôde ser validada."))
        (and (= :post method) (= "recovery-consume" action))
        (if (and origin-ok csrf-ok)
          (recovery-consume-post ds (:id realm) realm-name base params (UUID/fromString correlation))
          (error-page 403 realm-name "A solicitação não pôde ser validada."))
        :else (error-page 404 realm-name "Página não encontrada.")))
    (error-page 404 "IdP" "Realm não encontrado.")))

(defn- json-response [status body]
  {:status status
   :headers {"content-type" "application/json; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff"}
   :body (json/write-str body)})

(defn- api-error [status code]
  (json-response status {:error {:code code}}))

;; Conta ausente, de outro realm ou administrativa saem pela mesma entrada :not-found.
(def ^:private delegated-refusals
  {:session-invalid [401 "unauthenticated"]
   :not-administrator [403 "forbidden"]
   :protected [403 "protected_by_operator"]
   :not-found [404 "not_found"]})

(defn- page-params
  "Lê q, limit e offset escalares, limitando a página ao teto; nil quando inválido."
  [params]
  (let [integer (fn [value default]
                  (cond (nil? value) default
                        (and (string? value) (re-matches #"[0-9]{1,9}" value)) (Long/parseLong value)))
        limit (integer (get params "limit") default-page-size)
        offset (integer (get params "offset") 0)
        search (get params "q" "")]
    (when (and limit offset (pos? limit) (string? search) (<= (count search) 254))
      {:search (lower-root (str/trim search)) :limit (min limit max-page-size) :offset offset})))

(defn- trusted-mutation?
  "Origin configurada e CSRF do cookie do realm repetido no cabeçalho."
  [origin request realm-id]
  (and (same-origin? origin (header request "origin"))
       (constant-equal? (cookie request (str "idp_csrf_" realm-id))
                        (header request "x-csrf-token"))))

(defn- admin-handler
  "API JSON do administrador delegado. A identidade vem somente do cookie de sessão do realm da URL."
  [ds origin request correlation id target action]
  (let [realm (realm-row ds id)]
    (cond
      (or (not realm) (not= (:request-method request) (if action :post :get)))
      (api-error 404 "not_found")

      (and action (not (trusted-mutation? origin request (:id realm))))
      (api-error 403 "request_rejected")

      :else
      (let [realm-id (:id realm)
            token (cookie request (str "idp_session_" realm-id))]
        (try
          (cond
            action (json-response 200 (auth/delegated-write! ds realm-id token target action (UUID/fromString correlation)))
            target (json-response 200 {:user (auth/delegated-get ds realm-id token target)})
            :else (if-let [page (page-params (:query-params request))]
                    (json-response 200 (auth/delegated-list ds realm-id token page))
                    (api-error 400 "invalid_request")))
          (catch clojure.lang.ExceptionInfo exception
            (if-let [[status code] (delegated-refusals (:code (ex-data exception)))]
              (api-error status code)
              (throw exception))))))))

(def ^:private invitation-refusals
  {:session-invalid [401 "unauthenticated"]
   :invalid-invitation [404 "not_found"]})

(defn- invitation-handler
  "Aceite de convite. A conta vem do cookie de sessão do realm da URL e a aplicação, do convite."
  [ds origin request correlation id invitation]
  (let [realm (realm-row ds id)]
    (cond
      (or (not realm) (not= :post (:request-method request))) (api-error 404 "not_found")
      (not (trusted-mutation? origin request (:id realm))) (api-error 403 "request_rejected")
      :else
      (try
        (json-response 200 (auth/accept-invite! ds (:id realm) (cookie request (str "idp_session_" (:id realm)))
                                                invitation (UUID/fromString correlation)))
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status code] (invitation-refusals (:code (ex-data exception)))]
            (api-error status code)
            (throw exception)))))))

(defn- load-signing-keys
  "As chaves de directory (IDP_SIGNING_KEYS_DIR), lidas só na subida; nil sem a variável. Declarada, ainda que vazia,
  exige origem HTTPS de emissor e chaves válidas, senão o servidor não sobe. A recusa não leva caminho nem causa."
  [directory origin]
  (when directory
    (or (when (oauth-request/issuer origin (UUID. 0 0))
          (try (oauth-signing/load-keys directory)
               (catch Exception _ nil)))
        (throw (ex-info "Configuração de assinatura inválida" {:code :configuration})))))

(defn- realm-signer
  "O issue! do realm, ou nil sem chaves carregadas ou sem chave deste realm: a troca responde 503 sem consumir."
  [signing-keys origin realm-id]
  (when signing-keys
    (try (oauth-signing/signer signing-keys origin realm-id)
         (catch clojure.lang.ExceptionInfo exception
           (when-not (= :signer-unavailable (:code (ex-data exception)))
             (throw exception))))))

(def ^:private discovery-path
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/(jwks|\.well-known/openid-configuration)")

(defn- discovery-route
  "[realm-id endpoint] de um GET da leitura pública de um realm, ou nil."
  [{:keys [request-method uri]}]
  (when (= :get request-method)
    (when-let [[_ realm-id document] (re-matches discovery-path uri)]
      [(parse-uuid realm-id) (if (= "jwks" document) :jwks :discovery)])))

(defn- wrap-request-body-limit [handler origin]
  (fn [request]
    ;; A troca, a introspecção e o UserInfo aplicam o próprio limite, para recusar em JSON. O logout também, porque sem
    ;; configuração ou método válidos responde sem ler o corpo.
    (if (and (instance? InputStream (:body request))
             (not (token-endpoint/realm-of request))
             (not (introspection-endpoint/realm-of request))
             (not (userinfo-endpoint/realm-of request))
             (not (logout-endpoint/route-of request)))
      (let [bytes (.readNBytes ^InputStream (:body request) (inc max-request-body-bytes))]
        (if (> (alength bytes) max-request-body-bytes)
          (let [correlation (str (java.util.UUID/randomUUID))
                response {:status 413 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                          :body "A solicitação é grande demais."}]
            (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "warn"
                                           "source" "poc-idp.http" "event" "http_request"
                                           "correlation" correlation "status" 413
                                           "origin_match" (or (not= :post (:request-method request))
                                                              (same-origin? origin (header request "origin")))
                                           "csrf_match" (when-not (authorization-uri? (:uri request))
                                                          (not= :post (:request-method request)))}))
            (assoc-in response [:headers "x-correlation-id"] correlation))
          (handler (assoc request :body (ByteArrayInputStream. bytes)))))
      (handler request))))

(defn- wrap-form-params
  "wrap-params, com o charset que a JVM não lê respondido como erro do cliente. Só a leitura fica no try: o que o
  handler lançar segue o tratamento de sempre."
  [handler origin]
  (fn [request]
    (if-let [parsed (try (params-request request)
                         (catch UnsupportedEncodingException _ nil))]
      (handler parsed)
      (let [correlation (str (java.util.UUID/randomUUID))]
        (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "warn"
                                       "source" "poc-idp.http" "event" "http_request"
                                       "correlation" correlation "status" 400
                                       "origin_match" (or (not= :post (:request-method request))
                                                          (same-origin? origin (header request "origin")))
                                       "csrf_match" (not= :post (:request-method request))}))
        {:status 400
         :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store" "x-correlation-id" correlation}
         :body "Requisição inválida."}))))

(defn handler
  "signing-keys é o retorno de signing/load-keys; sem ele a troca do código, a introspecção e o UserInfo ficam
  indisponíveis e a leitura pública responde 404. logout-key é o retorno de logout-proof/proof-key; sem ela, ou sem
  emissor HTTPS, as rotas do end-session respondem 404 e a descoberta não as anuncia."
  [ds origin secure? & [signing-keys logout-key]]
  (let [dispatch
        (fn [request]
          (let [correlation (str (java.util.UUID/randomUUID))
                response (try
                           (cond
                             (authorization-start-path? request)
                             (authorization-start-handler ds origin secure? request
                                                          (UUID/fromString (second (re-matches #"/realms/([0-9a-f-]+)/authorize" (:uri request)))))

                             ;; Sem cookie e sem wrap-params: quem autoriza é o código com o code_verifier.
                             (token-endpoint/realm-of request)
                             (token-endpoint/handle {:ds ds :origin origin
                                                     :signer-for (partial realm-signer signing-keys origin)
                                                     :exchange! oauth-exchange/exchange! :same-origin? same-origin?
                                                     :form-type? utf8-form-type? :max-body-bytes max-request-body-bytes}
                                                    (token-endpoint/realm-of request) request correlation)

                             ;; Sem cookie e sem wrap-params: a API que pergunta se autentica pelo Basic.
                             (introspection-endpoint/realm-of request)
                             (introspection-endpoint/handle {:ds ds :origin origin :signing-keys signing-keys
                                                             :introspect! oauth-introspection/introspect!
                                                             :form-type? utf8-form-type?}
                                                            (introspection-endpoint/realm-of request) request)

                             ;; Sem cookie e sem wrap-params: quem autoriza é o access token no Bearer.
                             (userinfo-endpoint/realm-of request)
                             (userinfo-endpoint/handle {:ds ds :origin origin :signing-keys signing-keys
                                                        :userinfo! oauth-userinfo/userinfo!}
                                                       (userinfo-endpoint/realm-of request) request)

                             ;; Sem wrap-params: o logout lê query e corpo por conta própria, com decodificação estrita.
                             (logout-endpoint/route-of request)
                             (logout-endpoint/handle
                              {:ds ds :origin origin :secure? secure? :signing-keys signing-keys :proof-key logout-key
                               :realm realms/find-by-id :session auth/logout-session
                               :end-session! auth/end-logout-session! :page grants-page :refusal grants-refusal
                               :redirect authorization-redirect :escape escape-html
                               :cookie-state authorization-cookie-state :form authorization-form
                               :form-type? utf8-form-type? :same-origin? same-origin?
                               :max-body-bytes max-request-body-bytes :csrf-cookie csrf-cookie :new-token token
                               :constant-equal? constant-equal?}
                              (logout-endpoint/route-of request) request)

                             (discovery-route request)
                             (let [[realm-id endpoint] (discovery-route request)]
                               ;; Sem a chave a chamada é a de sempre; com ela, o sexto argumento anuncia o logout.
                               (apply oauth-discovery/response ds signing-keys origin realm-id endpoint
                                      (when logout-key [true])))

                             (authorization-route-match (:uri request))
                             (let [[realm-id intent-id action] (authorization-route-match (:uri request))]
                               (authorization-route ds origin secure? request realm-id intent-id action))

                             (grants-route-match (:uri request))
                             (let [[realm-id grant-id] (grants-route-match (:uri request))]
                               (grants-handler ds origin secure? request correlation realm-id grant-id))

                             (and (= :get (:request-method request)) (= "/assets/login.js" (:uri request)))
                             {:status 200 :headers {"content-type" "text/javascript; charset=utf-8" "cache-control" "public, max-age=300" "x-content-type-options" "nosniff"}
                              :body (slurp (io/resource "public/login.js"))}

                             (and (= :get (:request-method request)) (= "/api/health/live" (:uri request)))
                             {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"live\"}"}

                             (and (= :get (:request-method request)) (= "/api/health/ready" (:uri request)))
                             (if @draining?
                               {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"draining\"}"}
                               (try
                                 (if (db/ready? ds)
                                   {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"ready\"}"}
                                   {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"})
                                 (catch Exception _ {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"})))

                             :else
                             (if-let [[_ id action] (re-matches #"/realms/([^/]+)/(login|session|logout|logout-all|password|recovery|recovery-consume)" (:uri request))]
                               (realm-handler ds origin secure? request correlation id action)
                               (if-let [[_ id target action] (re-matches #"/realms/([^/]+)/admin/users(?:/([^/]+)(?:/(suspend|reactivate))?)?" (:uri request))]
                                 (admin-handler ds origin request correlation id target action)
                                 (if-let [[_ id invitation] (re-matches #"/realms/([^/]+)/invitations/([^/]+)/accept" (:uri request))]
                                   (invitation-handler ds origin request correlation id invitation)
                                   (error-page 404 "IdP" "Página não encontrada.")))))
                           (catch SQLException exception
                             (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                            "source" "poc-idp.http" "event" "database_failure"
                                                            "correlation" correlation "reason" (name (db/failure-kind exception))}))
                             {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"} :body "Serviço temporariamente indisponível."})
                           (catch Exception exception
                             (let [category (if (db/idle-transaction-termination? exception)
                                              :database-unavailable
                                              (db/failure-kind exception))]
                               (cond
                                 (= :authentication-overloaded (:code (ex-data exception)))
                                 {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                                  :body "Serviço temporariamente indisponível."}

                                 (= :unsafe-database-logging (:code (ex-data exception)))
                                 (do
                                   (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                                  "source" "poc-idp.http" "event" "delegated_write_refused"
                                                                  "correlation" correlation "reason" (name (:reason (ex-data exception)))}))
                                   {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                                    :body "Serviço temporariamente indisponível."})

                                 (not= :database category)
                                 (do
                                   (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                                  "source" "poc-idp.http" "event" "database_failure"
                                                                  "correlation" correlation "reason" (name category)}))
                                   {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                                    :body "Serviço temporariamente indisponível."})

                                 :else
                                 (do
                                   (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                                  "source" "poc-idp.http" "event" "internal_error"
                                                                  "correlation" correlation}))
                                   (error-page 500 "IdP" "Ocorreu um erro interno."))))))]
            (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" (if (>= (:status response) 500) "error" (if (>= (:status response) 400) "warn" "info"))
                                           "source" "poc-idp.http" "event" "http_request"
                                           "correlation" correlation "status" (:status response)
                                           "origin_match" (or (not= :post (:request-method request))
                                                              (same-origin? origin (header request "origin")))
                                           "csrf_match" (when-not (or (authorization-uri? (:uri request))
                                                                      (grants-route-match (:uri request))
                                                                      (token-endpoint/realm-of request)
                                                                      (introspection-endpoint/realm-of request)
                                                                      (userinfo-endpoint/realm-of request)
                                                                      (logout-endpoint/route-of request))
                                                          (if (= :post (:request-method request))
                                                            (let [[_ realm-id route] (re-matches #"/realms/([^/]+)/(login|logout|logout-all|password|recovery|recovery-consume|admin|invitations)(?:/.*)?" (:uri request))]
                                                              (constant-equal? (cookie request (str "idp_csrf_" realm-id))
                                                                               (if (#{"admin" "invitations"} route)
                                                                                 (header request "x-csrf-token")
                                                                                 (get-in request [:form-params "csrf"]))))
                                                            true))}))
            (assoc-in response [:headers "x-correlation-id"] correlation)))
        parsed (wrap-form-params dispatch origin)]
    (wrap-request-body-limit
     (fn [request]
       ;; As rotas do pedido, a troca, a introspecção, o UserInfo e o logout leem query e corpo por conta própria, com
       ;; decodificação estrita.
       (if (or (authorization-uri? (:uri request))
               (grants-route-match (:uri request))
               (token-endpoint/realm-of request)
               (introspection-endpoint/realm-of request)
               (userinfo-endpoint/realm-of request)
               (logout-endpoint/route-of request))
         (dispatch request)
         (parsed request)))
     origin)))

(def ^:private container-error-type "text/plain;charset=utf-8")
(def ^:private container-error-body (.getBytes "Erro interno." "UTF-8"))

(defn- generic-error-handler
  "A página de erro do Jetty, para o que escapa da aplicação e para requisição malformada: corpo fixo, sem mensagem,
  causa, URI, detalhe nem pilha. O status é o que o Jetty já escolheu."
  []
  (proxy [ErrorHandler] []
    (handle [_target ^Request base-request _request ^HttpServletResponse response]
      (.setHeader response "cache-control" "no-store")
      (.setContentType response container-error-type)
      (.write (.getOutputStream response) ^bytes container-error-body)
      (.setHandled base-request true))
    (badMessageError [_status _reason ^HttpFields$Mutable fields]
      (.put fields HttpHeader/CACHE_CONTROL "no-store")
      (.put fields HttpHeader/CONTENT_TYPE ^String container-error-type)
      (ByteBuffer/wrap container-error-body))))

(defn- recased-introspection-post?
  "Método que não é o POST literal, mas que o Ring, ao passá-lo a minúsculas, entregaria como :post à introspecção. O
  caminho é o cru, o mesmo :uri que o Ring monta."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not= "POST" method)
         (= "post" (.toLowerCase method Locale/ENGLISH))
         (some? (introspection-endpoint/realm-of {:request-method :post :uri (.getRequestURI request)})))))

(defn- recased-userinfo-method?
  "Como recased-introspection-post?, para o UserInfo: só GET e POST literais chegam a ele."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not (contains? #{"GET" "POST"} method))
         (some? (userinfo-endpoint/realm-of {:request-method (keyword (.toLowerCase method Locale/ENGLISH))
                                             :uri (.getRequestURI request)})))))

(defn- recased-logout-method?
  "Como recased-introspection-post?, para os caminhos do logout: só GET e POST literais chegam a eles."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not (contains? #{"GET" "POST"} method))
         (contains? #{"get" "post"} (.toLowerCase method Locale/ENGLISH))
         (some? (logout-endpoint/route-of {:uri (.getRequestURI request)})))))

(defn- method-guard
  "Recusa o pedido que recased? aceitar com 404 vazio, sem ler o corpo. O resto segue para o handler seguinte."
  [recased?]
  (proxy [HandlerWrapper] []
    (handle [target ^Request base-request ^HttpServletRequest request ^HttpServletResponse response]
      (if (recased? request)
        (do (.setStatus response 404)
            (.setHeader response "cache-control" "no-store")
            (.setHandled base-request true))
        ;; Sem proxy-super, que não é seguro entre threads: um pedido concorrente passaria sem a recusa.
        (.handle (.getHandler ^HandlerWrapper this) target base-request request response)))))

(defn- introspection-method-guard
  "A guarda do recased-introspection-post?."
  []
  (method-guard recased-introspection-post?))

(defn- configure-jetty!
  "Ajustes do Jetty de start!: página de erro genérica, recusa dos métodos em outra caixa na introspecção, no UserInfo
  e no logout e drenagem."
  [^Server server]
  (.setErrorHandler server (generic-error-handler))
  (.setStopTimeout server shutdown-grace-ms)
  ;; insertHandler põe logo abaixo do servidor: o StatisticsHandler, por último, fica por fora e conta a recusa.
  (.insertHandler server (introspection-method-guard))
  (.insertHandler server (method-guard recased-userinfo-method?))
  (.insertHandler server (method-guard recased-logout-method?))
  (.insertHandler server (StatisticsHandler.)))

(defn start! [ds]
  (let [origin (System/getenv "IDP_PUBLIC_ORIGIN")
        host (or (System/getenv "IDP_HTTP_HOST") "127.0.0.1")
        port (Integer/parseInt (or (System/getenv "IDP_HTTP_PORT") "8080"))
        settings (origin-settings origin)]
    (when-not settings
      (throw (ex-info "IDP_PUBLIC_ORIGIN inválida" {:code :configuration})))
    (reset! draining? false)
    ;; Os argumentos são avaliados antes de run-jetty: chave recusada não expõe o servidor.
    (jetty/run-jetty (handler ds (:origin settings) (:secure? settings)
                              (load-signing-keys (System/getenv "IDP_SIGNING_KEYS_DIR") (:origin settings))
                              (logout-proof/proof-key (System/getenv "IDP_LOGOUT_PROOF_KEY")))
                     {:host host :port port :join? false :max-threads 16 :min-threads 2
                      :configurator configure-jetty!})))

(defn begin-draining! []
  (reset! draining? true))
