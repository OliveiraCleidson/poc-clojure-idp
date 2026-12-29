(ns poc-idp.server.session-endpoint
  "Sessão no navegador: login, tela da sessão, saída, saída de todas as sessões e troca de senha."
  (:require [poc-idp.auth :as auth]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.realm-request :as realm-request])
  (:import [java.util UUID]))

(defn- login-form [realm-name id csrf & [factor? enrollment?]]
  (pages/html (str "<main><h1>Entrar em " (pages/escape-html realm-name)
                   "</h1><form method=\"post\" action=\"/realms/" id
                   "/login\"><input type=\"hidden\" name=\"csrf\" value=\"" (pages/escape-html csrf)
                   "\"><label>E-mail<input name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required></label>"
                   "<label>Senha<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>"
                   (when factor? pages/second-factor-field)
                   "<button>Entrar</button></form>"
                   (when enrollment? "<p><a href=\"mfa\">Configurar ou recuperar o código de verificação</a></p>")
                   "<p>Após muitas tentativas, o limite de login pode continuar valendo por um tempo, mesmo depois de recuperar a senha.</p></main>")))

(defn- credential-refusal
  "A mesma resposta para toda credencial recusada: não diz o que faltou nem o estado da conta."
  [realm-name]
  (pages/error-page 401 realm-name "E-mail ou senha inválidos."))

(defn- login-post
  "factor, só quando há verificador, traz :verifier e :clock de auth/login-session!."
  [ds realm realm-name base session-name secure? params correlation & [factor]]
  (let [email (get params "email" "")
        password (.toCharArray (get params "password" ""))]
    (try
      (if-let [login (auth/login-session! ds (:id realm) email password (UUID/fromString correlation)
                                          (assoc factor :code (get params "totp")))]
        (cookies/response-cookie {:status 303 :headers {"location" (str base "session") "cache-control" "no-store"} :body ""}
                                 (cookies/set-cookie session-name (:session login) base secure?))
        (credential-refusal realm-name))
      (catch clojure.lang.ExceptionInfo exception
        (if (#{:realm-unavailable :account-unavailable} (:code (ex-data exception)))
          (credential-refusal realm-name)
          (throw exception))))))

(def ^:private password-refusals
  {:password-policy [400 "A nova senha deve ter ao menos 15 caracteres Unicode e não pode ser comum."]
   :invalid-password [400 "Informe a senha atual e a nova senha."]
   :session-invalid [401 "Sessão inválida. Entre novamente."]
   :current-password-refused [403 "Senha atual inválida."]})

(defn- password-post
  "Troca a senha do titular da sessão. Do corpo vêm só as senhas; a conta sai do cookie do realm."
  [ds realm-id realm-name base session-name secure? token params correlation]
  (let [current (get params "current_password")
        new-password (get params "new_password")]
    (if-not (and (string? current) (string? new-password))
      (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
      (try
        (auth/change-password! ds realm-id token (.toCharArray ^String current) (.toCharArray ^String new-password)
                               correlation)
        (cookies/response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                                 (cookies/set-cookie session-name "" base secure? true))
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status message] (password-refusals (:code (ex-data exception)))]
            (pages/error-page status realm-name message)
            (throw exception)))))))

(defn handle
  "Ações de sessão do realm; id é o texto do caminho e correlation, o do UUID do pedido."
  [{:keys [ds secure? factor enrollment?] :as deps} request correlation id action]
  (realm-request/with-realm-form
    deps request id
    (fn [{:keys [realm realm-name base csrf-name session-name csrf-cookie-value csrf params origin-ok csrf-ok method] id :id}]
      (cond
        (and (= :get method) (= "login" action))
        (cookies/response-cookie (login-form realm-name id csrf (some? factor) enrollment?)
                                 (cookies/csrf-cookie csrf-name csrf base secure?))
        (and (= :post method) (= "login" action))
        (cond
          ;; nil é o corpo que a leitura estrita recusou.
          (nil? (:form-params request)) (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
          (not (and origin-ok csrf-ok)) (pages/error-page 403 realm-name "A solicitação não pôde ser validada. Atualize a página e tente novamente.")
          ;; O formulário não usa query. Com ela, ou com outros campos, nada é autenticado.
          (not (and (nil? (:query-string request))
                    (input/fields-exactly? params #{"email" "password" "csrf"} #{"totp"}))) (credential-refusal realm-name)
          :else (login-post ds realm realm-name base session-name secure? params correlation factor))
        (and (= :get method) (= "session" action))
        (if-let [session-user (auth/session-user ds (:id realm) (cookies/cookie request session-name))]
          (let [response (pages/html (str "<main><h1>" (pages/escape-html realm-name) "</h1><p>Você entrou como <strong>" (pages/escape-html (:email session-user))
                                          "</strong>.</p><p><a href=\"/realms/" id "/grants\">Concessões a aplicações</a></p>"
                                          "<form method=\"post\" action=\"/realms/" id "/logout\"><input type=\"hidden\" name=\"csrf\" value=\""
                                          (pages/escape-html csrf) "\"><button>Sair</button></form><form method=\"post\" action=\"/realms/" id
                                          "/logout-all\"><input type=\"hidden\" name=\"csrf\" value=\"" (pages/escape-html csrf)
                                          "\"><button>Encerrar todas as minhas sessões</button></form></main>"))]
            (if csrf-cookie-value
              response
              (cookies/response-cookie response (cookies/csrf-cookie csrf-name csrf base secure?))))
          {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""})
        (and (= :post method) (= "logout" action))
        (if-not (string? (get params "csrf"))
          (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (do (auth/revoke-session! ds (:id realm) (cookies/cookie request session-name))
                (cookies/response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                                         (cookies/set-cookie session-name "" base secure? true)))
            (pages/error-page 403 realm-name "A solicitação não pôde ser validada.")))
        (and (= :post method) (= "logout-all" action))
        (if-not (string? (get params "csrf"))
          (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (try
              (auth/logout-all! ds (:id realm) (cookies/cookie request session-name) (UUID/fromString correlation))
              (cookies/response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                                       (cookies/set-cookie session-name "" base secure? true))
              (catch clojure.lang.ExceptionInfo exception
                (if (= :session-invalid (:code (ex-data exception)))
                  (pages/error-page 401 realm-name "Sessão inválida. Entre novamente.")
                  (throw exception))))
            (pages/error-page 403 realm-name "A solicitação não pôde ser validada.")))
        (and (= :post method) (= "password" action))
        (if (and origin-ok csrf-ok)
          (password-post ds (:id realm) realm-name base session-name secure? (cookies/cookie request session-name) params
                         (UUID/fromString correlation))
          (pages/error-page 403 realm-name "A solicitação não pôde ser validada."))
        :else (pages/error-page 404 realm-name "Página não encontrada.")))))
