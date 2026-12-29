(ns poc-idp.server.grants-endpoint
  "Concessões do titular (RES-08, RES-09): lista e revogação."
  (:require [poc-idp.oauth.grants :as oauth-grants]
            [poc-idp.realms :as realms]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages])
  (:import [java.time Instant ZoneOffset]
           [java.time.format DateTimeFormatter]
           [java.util UUID]))

(def ^:private grant-time
  (.withZone (DateTimeFormatter/ofPattern "dd/MM/yyyy HH:mm:ss 'UTC'") ZoneOffset/UTC))

(defn- grants-path [realm-id]
  (str "/realms/" realm-id "/grants"))

(defn- grant-section [realm-id csrf {:keys [grant-id client-id application-name resource-key environment audience
                                            scopes openid? granted-at]}]
  (str "<section><h2>" (pages/escape-html application-name) "</h2><dl>"
       ;; É o que separa duas concessões iguais; o botão o anuncia por aria-describedby.
       "<dt>Identificador da concessão</dt><dd id=\"grant-" grant-id "\">" grant-id "</dd>"
       (apply str (for [[label value] [["Aplicação" application-name]
                                       ["Identificador de cliente" client-id]
                                       ["Recurso (API)" resource-key]
                                       ["Ambiente" environment]
                                       ["Audiência" audience]
                                       ["Identificação da conta (openid)" (if openid? "Sim" "Não")]
                                       ["Concedida em" (.format ^DateTimeFormatter grant-time ^Instant granted-at)]]]
                    (str "<dt>" label "</dt><dd>" (pages/escape-html value) "</dd>")))
       "</dl><h3>Escopos</h3><ul>"
       (apply str (map #(str "<li>" (pages/escape-html %) "</li>") (sort scopes)))
       "</ul><form method=\"post\" action=\"" (grants-path realm-id) "/" grant-id "/revoke\">"
       "<input type=\"hidden\" name=\"csrf\" value=\"" (pages/escape-html csrf) "\">"
       "<button type=\"submit\" aria-describedby=\"grant-" grant-id "\">Revogar</button></form></section>"))

(defn- grants-list-page [realm-id realm-name csrf grants]
  (pages/native-page
   200
   (str "<main><h1>Concessões em " (pages/escape-html realm-name) "</h1>"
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
  (let [session (cookies/cookie-state request (str "idp_session_" realm-id))
        csrf (cookies/cookie-state request (str "idp_csrf_" realm-id))]
    (when-not (or (:ambiguous? session) (:ambiguous? csrf))
      {:session (:value session) :csrf (input/present (:value csrf))})))

(defn- grants-invalid [realm-id]
  (pages/native-refusal 403 "A solicitação não pôde ser validada. Atualize a página de concessões e tente novamente."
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
          (let [value (or csrf (cookies/new-token))
                response (grants-list-page realm-id realm-name value grants)]
            (if csrf
              response
              (cookies/response-cookie response (cookies/csrf-cookie (str "idp_csrf_" realm-id) value (str "/realms/" realm-id "/")
                                                                     secure?)))))))))

(defn- grants-revoke
  "Origin, query, tipo e campos exatos do formulário, cookies sem ambiguidade e CSRF, nesta ordem, antes do banco. A
  sessão e o dono da concessão são conferidos por revoke!; alheia e inexistente saem iguais."
  [ds same-origin? origin request realm-id grant-id correlation]
  (let [fields (input/exact-form same-origin? origin request #{"csrf"})
        {:keys [session csrf]} (grants-cookies request realm-id)]
    ;; Cookie ambíguo não deixa csrf para comparar, e constant-equal? recusa o ausente.
    (if-not (and fields (input/constant-equal? csrf (get fields "csrf")))
      (grants-invalid realm-id)
      (case (:status (oauth-grants/revoke! ds realm-id session grant-id correlation))
        :ok (pages/redirect (grants-path realm-id))
        :not-found (pages/native-refusal 404 "Concessão não encontrada." (grants-path realm-id) "Voltar às concessões")
        :session-invalid (pages/native-refusal 401 "Sessão inválida. Entre novamente." (str "/realms/" realm-id "/login")
                                               "Voltar ao login")))))

(defn handle
  "Lista ou revoga; route é o retorno de routes/grants-route e correlation, o texto do UUID do pedido."
  [{:keys [ds origin secure? same-origin?]} [realm-id grant-id] request correlation]
  (let [realm (realms/find-by-id ds realm-id)
        login (str "/realms/" realm-id "/login")
        method (:request-method request)]
    (cond
      (not realm) (pages/native-refusal 404 "Realm não encontrado." login "Voltar ao login")
      (not (:active realm)) (pages/native-refusal 403 "Este realm está inativo." login "Voltar ao login")
      (and (= :get method) (not grant-id)) (grants-list ds secure? request realm-id (:display_name realm))
      (and (= :post method) grant-id) (grants-revoke ds same-origin? origin request realm-id grant-id
                                                     (UUID/fromString correlation))
      :else (pages/native-refusal 404 "Página não encontrada." (grants-path realm-id) "Voltar às concessões"))))
