(ns poc-idp.server.logout-endpoint
  "Entrada HTTP do logout iniciado pelo RP (OAuth-14, primeiro marco): /realms/<uuid>/end-session, .../confirm e
  .../cancel. O começo não lê sessão nem banco e não escreve. Só o POST de confirmação encerra, e só a sessão do cookie
  do próprio pedido. Nenhuma resposta cria ou apaga cookie de sessão, nada do pedido volta nela e nada é registrado em
  log."
  (:require [clojure.string :as str]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth.request :as oauth-request])
  (:import [java.io ByteArrayInputStream IOException InputStream]
           [java.nio.charset StandardCharsets]
           [java.util Arrays]))

(def ^:private path-pattern
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/end-session(?:/(confirm|cancel))?")

;; 32 bytes em base64url sem padding, a forma do CSRF que logout-proof aceita. Outro valor de cookie é trocado.
(def ^:private csrf-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

(defn route-of
  "[realm-id ação] de um dos três caminhos do logout, com qualquer método, ou nil. ação é :start, :confirm ou :cancel."
  [{:keys [uri]}]
  (when-let [[_ realm-id action] (re-matches path-pattern (str uri))]
    [(parse-uuid realm-id) (if action (keyword action) :start)]))

;; --- respostas --------------------------------------------------------------

(defn- confirm-path [realm-id]
  (str "/realms/" realm-id "/end-session/confirm"))

(defn- no-referrer [response]
  (assoc-in response [:headers "referrer-policy"] "no-referrer"))

(defn- fixed-page
  "Tela sem formulário nem link, com texto fixo."
  [{:keys [page]} status message]
  (no-referrer (page status (str "<main><h1>IdP local</h1><p>" message "</p></main>"))))

(defn- not-found [deps]
  (fixed-page deps 404 "Página não encontrada."))

(defn- refused
  "Recusa local, sem Location, com o link limpo para a confirmação."
  [{:keys [refusal]} realm-id status message]
  (no-referrer (refusal status message (confirm-path realm-id) "Abrir a confirmação de saída")))

(defn- unavailable [deps realm-id]
  (refused deps realm-id 503
           "Não foi possível concluir agora e a saída não está confirmada. Abra a confirmação para ver a situação."))

(defn- no-session [deps]
  (fixed-page deps 200 "Não há sessão de login único ativa neste navegador neste realm."))

;; --- leitura do pedido ------------------------------------------------------

(defn- single-header
  "O valor do cabeçalho, ou nil se ele não aparece uma só vez, com o nome em qualquer caixa, como texto sem vírgula, com
  que o servlet junta as repetições. form e form-type? leem a primeira ocorrência: sem isto, outra passaria."
  [{:keys [headers]} ^String header-name]
  (let [values (for [[key value] headers
                     :when (.equalsIgnoreCase header-name (str key))]
                 value)
        value (first values)]
    (when (and (= 1 (count values)) (string? value) (not (str/includes? value ",")))
      value)))

(defn- form-post?
  "O que os dois POST conferem antes de o corpo ser lido: sem query e com um só Content-Type, de formulário em UTF-8."
  [{:keys [form-type?]} {:keys [query-string] :as request}]
  (boolean (and (nil? query-string) (single-header request "content-type") (form-type? request))))

(defn- with-body
  "(respond bytes) com o corpo, lido numa chamada só, até um byte além do teto, sem voltar ao stream depois desse byte.
  Excesso é 413 e leitura que falha é 400, sem chamar respond."
  [{:keys [max-body-bytes] :as deps} realm-id {:keys [body]} respond]
  (let [^bytes buffer (byte-array (inc max-body-bytes))
        size (try (if body (.readNBytes ^InputStream body buffer 0 (alength buffer)) 0)
                  (catch IOException _ nil))]
    (cond
      (nil? size) (refused deps realm-id 400 "O pedido não pôde ser lido.")
      (> size max-body-bytes) (fixed-page deps 413 "A solicitação é grande demais.")
      :else (respond (Arrays/copyOf buffer (int size))))))

;; --- começo -----------------------------------------------------------------

(defn- start-parameters
  "Os parâmetros do começo, sem os vazios; nil é recusa. Nome vazio e nome repetido são recusados antes de os vazios
  saírem. text é a query do GET ou o corpo do POST, até limit caracteres."
  [text limit]
  (some->> (oauth-request/read-introspection-form text limit)
           (into {} (remove (comp empty? val)))))

(defn- refused-start [deps realm-id]
  (refused deps realm-id 400 "O pedido de saída não pôde ser aceito."))

(defn- start
  "Confere o que o RP mandou e leva à confirmação sem transportar nada. O id_token_hint é só um indício: válido ou
  ausente, o destino é o mesmo, e ele não escolhe sessão."
  [{:keys [origin signing-keys redirect] :as deps} realm-id params]
  (let [{:strs [post_logout_redirect_uri id_token_hint client_id]} params]
    (if (or (nil? params) post_logout_redirect_uri)
      (refused-start deps realm-id)
      (case (if id_token_hint
              (introspection-token/verify-logout-hint signing-keys origin realm-id client_id id_token_hint)
              :verified)
        :verified (assoc-in (redirect (confirm-path realm-id))
                            [:headers "content-security-policy"] "default-src 'none'; frame-ancestors 'none'")
        :invalid (refused-start deps realm-id)
        (unavailable deps realm-id)))))

(defn- start-post
  "O POST do começo não exige Origin: pode vir do site do RP."
  [{:keys [max-body-bytes] :as deps} realm-id request]
  (if-not (form-post? deps request)
    (refused-start deps realm-id)
    (with-body deps realm-id request
      (fn [^bytes body]
        (let [text (String. body StandardCharsets/ISO_8859_1)]
          (start deps realm-id (start-parameters text max-body-bytes)))))))

;; --- confirmação ------------------------------------------------------------

(defn- confirmation-page
  "Formulário nativo, sem script. A Referrer-Policy é a de :page, com a qual o POST leva a Origin."
  [{:keys [page escape]} realm-id realm-name email csrf proof]
  (page 200 (str "<main><h1>Sair de " (escape realm-name) "</h1><dl><dt>Conta</dt><dd>" (escape email)
                 "</dd><dt>Realm</dt><dd>" (escape realm-name) "</dd></dl>"
                 "<p>Isto encerra somente o login único (SSO) deste navegador neste realm. Não sai das aplicações nem "
                 "encerra sessões em outros navegadores ou realms.</p>"
                 "<form method=\"post\" action=\"" (confirm-path realm-id) "\">"
                 "<input type=\"hidden\" name=\"csrf\" value=\"" (escape csrf) "\">"
                 "<input type=\"hidden\" name=\"proof\" value=\"" (escape proof) "\">"
                 "<button type=\"submit\">Sair</button></form>"
                 "<p><a href=\"/realms/" realm-id "/end-session/cancel\">Cancelar</a></p></main>")))

(defn- show
  "GET da confirmação: lê o realm e a sessão sem renová-la. Só aqui o CSRF é criado, quando falta um utilizável."
  [{:keys [ds origin secure? proof-key realm session cookie-state new-token csrf-cookie] :as deps} realm-id request]
  (let [row (when-not (:query-string request) (realm ds realm-id))
        session-cookie (cookie-state request (str "idp_session_" realm-id))
        csrf-name (str "idp_csrf_" realm-id)
        csrf (cookie-state request csrf-name)]
    (cond
      (:query-string request) (refused deps realm-id 400 "O pedido de saída não pôde ser aceito.")
      (not (:active row)) (not-found deps)
      (or (:ambiguous? session-cookie) (:ambiguous? csrf))
      (refused deps realm-id 400 "Os cookies deste navegador não puderam ser lidos.")
      :else
      (let [token (:value session-cookie)
            {:keys [status email issued-at]} (session ds realm-id token)]
        (case status
          :absent (no-session deps)
          :present (let [current (:value csrf)
                         value (if (and current (re-matches csrf-pattern current)) current (new-token))
                         proof (logout-proof/issue-proof proof-key {:public-origin origin :realm-id realm-id
                                                                    :session-token token :csrf value}
                                                         issued-at)
                         response (confirmation-page deps realm-id (:display_name row) email value proof)]
                     (if (= value current)
                       response
                       (assoc-in response [:headers "set-cookie"]
                                 (csrf-cookie csrf-name value (str "/realms/" realm-id "/") secure?))))
          (unavailable deps realm-id))))))

(defn- not-validated [deps realm-id]
  (refused deps realm-id 403 "A confirmação não pôde ser validada. Abra uma nova."))

(defn- end-confirmed
  "Campos, cookies sem ambiguidade, CSRF e a prova ligada ao cookie de sessão deste pedido vêm antes de end-session!,
  que decide prazo e existência sob a trava do realm. request traz o corpo já lido."
  [{:keys [ds origin proof-key form cookie-state constant-equal? end-session!] :as deps} realm-id request]
  (let [fields (form origin request #{"csrf" "proof"})
        session-cookie (cookie-state request (str "idp_session_" realm-id))
        csrf (cookie-state request (str "idp_csrf_" realm-id))
        issued-at (when (and fields
                             (not (:ambiguous? session-cookie))
                             (not (:ambiguous? csrf))
                             (constant-equal? (:value csrf) (get fields "csrf")))
                    (logout-proof/verify-proof proof-key {:public-origin origin :realm-id realm-id
                                                          :session-token (:value session-cookie) :csrf (:value csrf)}
                                               (get fields "proof")))]
    (if-not issued-at
      (not-validated deps realm-id)
      (case (:status (end-session! ds realm-id (:value session-cookie) issued-at))
        :ended (fixed-page deps 200 "O login único deste navegador neste realm foi encerrado.")
        :absent (no-session deps)
        :reconfirm (refused deps realm-id 403 "A confirmação venceu. Abra uma nova.")
        (unavailable deps realm-id)))))

(defn- confirm
  "O único caminho que encerra. Um só Origin, o local, e a forma do POST vêm antes da leitura do corpo; form o relê do
  que já está em memória."
  [{:keys [origin same-origin?] :as deps} realm-id request]
  (let [sent (single-header request "origin")]
    (if-not (and sent (same-origin? origin sent) (form-post? deps request))
      (not-validated deps realm-id)
      (with-body deps realm-id request
        (fn [^bytes body]
          (end-confirmed deps realm-id (assoc request :body (ByteArrayInputStream. body))))))))

;; --- entrada ----------------------------------------------------------------

(defn handle
  "Responde um pedido em que route-of deu route. Sem :proof-key ou sem emissor HTTPS, e em método fora do contrato, é
  404 sem ler o corpo. Nos demais o corpo tem o teto de :max-body-bytes, também no GET, que não o interpreta. deps:

  :ds :origin (IDP_PUBLIC_ORIGIN) :secure?
  :signing-keys     o retorno de signing/load-keys, ou nil; só o id_token_hint precisa dele
  :proof-key        o retorno de logout-proof/proof-key
  :realm            (fn [ds realm-id]) -> {:display_name texto :active boolean} ou nil
  :session          logout-session de poc-idp.auth
  :end-session!     end-logout-session! de poc-idp.auth
  :page             (fn [status corpo]) -> HTML sem script, sem cache nem enquadramento, Referrer-Policy same-origin
  :refusal          (fn [status mensagem href rótulo]) -> a mesma página, com a mensagem de erro e um link
  :redirect         (fn [location]) -> 303
  :escape           (fn [valor]) -> texto seguro em HTML
  :cookie-state     (fn [request nome]) -> {:value texto ou nil :ambiguous? boolean}
  :form             (fn [origin request campos]) -> os campos exatos do POST same-origin, ou nil
  :form-type?       (fn [request]) -> urlencoded em UTF-8
  :same-origin?     (fn [origin enviado]) -> boolean
  :max-body-bytes   teto do corpo e da query do começo
  :csrf-cookie      (fn [nome valor path secure?]) -> texto de Set-Cookie
  :new-token        (fn []) -> CSRF novo
  :constant-equal?  (fn [a b]) -> boolean

  VirtualMachineError e ThreadDeath sobem como vieram. Qualquer outra falha é 503, inclusive commit sem confirmação."
  [{:keys [origin proof-key max-body-bytes] :as deps} [realm-id action] request]
  (try
    (if-not (and proof-key (oauth-request/issuer origin realm-id))
      (not-found deps)
      (case [(:request-method request) action]
        [:get :start] (with-body deps realm-id request
                        (fn [_]
                          (let [query (or (:query-string request) "")]
                            (start deps realm-id (start-parameters query max-body-bytes)))))
        [:post :start] (start-post deps realm-id request)
        [:get :confirm] (with-body deps realm-id request (fn [_] (show deps realm-id request)))
        [:post :confirm] (confirm deps realm-id request)
        [:get :cancel] (with-body deps realm-id request
                         (fn [_] (fixed-page deps 200 "Você não saiu. Sua sessão não foi alterada.")))
        (not-found deps)))
    (catch VirtualMachineError failure
      (throw failure))
    (catch ThreadDeath failure
      (throw failure))
    ;; A exceção pode citar token, cookie ou parâmetro: não sai e não é registrada.
    (catch Throwable _
      (unavailable deps realm-id))))
