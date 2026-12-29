(ns poc-idp.server.mfa-endpoint
  "Inscrição, substituição e recuperação do TOTP pelo titular, em /realms/<uuid>/mfa e sem sessão. Cada POST tem um
  conjunto exato de campos. A autorização obtida por recuperação e a prova da inscrição vivem só em cookies do host,
  nunca em URL nem em campo. Toda recusa do adaptador é a mesma resposta."
  (:require [clojure.string :as str]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.realm-request :as realm-request])
  (:import [java.time Duration Instant]
           [java.util UUID]))

(def ^:private token-shape #"[A-Za-z0-9_-]{43}")

(def ^:private proof-shape
  "conta.tentativa.prova"
  (let [id "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"]
    (re-pattern (str id "\\." id "\\.([A-Za-z0-9_-]{43})"))))

(def ^:private contracts
  "Os campos de cada ação: nem mais nem menos."
  {"begin" #{"action" "csrf" "email" "password" "authorization"}
   "replace" #{"action" "csrf" "email" "password"}
   "recover" #{"action" "csrf" "email" "password" "code"}
   "confirm" #{"action" "csrf" "code"}
   "discard" #{"action" "csrf"}})

;; Os prazos da V029 e a folga para a diferença entre o relógio do banco e o da aplicação: o cookie não passa do banco.
(def ^:private recovery-seconds 900)
(def ^:private proof-seconds 600)
(def ^:private clock-margin-seconds 30)

(def ^:private invalid-request "A solicitação não pôde ser validada. Atualize a página e tente novamente.")
(def ^:private invalid-fields "A solicitação contém campos inválidos.")
(def ^:private not-completed
  "Não foi possível concluir. Confira os dados; se persistir, aguarde e peça nova autorização ao operador.")

;; Prazo sem duração útil: o adaptador já respondeu :ok, então o texto não diz que nada foi gravado.
(def ^:private expiring-begin
  (str "O prazo desta autorização está no fim e não dá para continuar aqui. Peça uma nova autorização ao operador. Se "
       "ela veio de um código de recuperação, também é possível aguardar até 15 minutos e usar outro código."))
(def ^:private expiring-recover
  (str "O prazo para continuar já não é suficiente, e o código de recuperação informado não vale de novo. Peça uma "
       "nova autorização ao operador ou aguarde até 15 minutos e use outro código."))

(def ^:private unavailable
  {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
   :body "Serviço temporariamente indisponível."})

;; Cookies: um nome por função e realm, só do host (__Host-: Secure, Path=/ e sem Domain).

(defn- cookie-name [function realm-id]
  (str "__Host-idp-mfa-" function "-" realm-id))

(defn- host-cookie [name value & [max-age]]
  (str name "=" value "; Path=/; Secure; HttpOnly; SameSite=Strict" (when max-age (str "; Max-Age=" max-age))))

(defn- expired [name]
  (host-cookie name "" 0))

(defn- max-age [^Instant expires-at ceiling]
  (-> (.getSeconds (Duration/between (Instant/now) expires-at))
      (- clock-margin-seconds)
      (min ceiling)
      (max 0)))

(defn- read-cookie
  "{:present? :value}: value só de um par único, sem ambiguidade e na forma de shape."
  [request name shape]
  (let [{:keys [present? ambiguous? value]} (cookies/cookie-state request name)]
    {:present? (boolean present?)
     :value (when (and value (not ambiguous?)) (re-matches shape value))}))

(defn- with-cookies [response & set-cookies]
  (assoc-in response [:headers "set-cookie"] (vec set-cookies)))

;; Telas, sem script.

(defn- page [{:keys [realm-name]} status body]
  (pages/native-page status (str "<main><h1>" (pages/escape-html realm-name) "</h1>" body "</main>")))

(defn- action-path [{:keys [realm-id]}]
  (str "/realms/" realm-id "/mfa"))

(defn- refusal [context status message]
  (page context status (str "<p class=\"error\" role=\"alert\">" (pages/escape-html message) "</p><a href=\""
                            (action-path context) "\">Voltar</a>")))

(defn- form [context csrf action fields button]
  (str "<form method=\"post\" action=\"" (action-path context) "\"><input type=\"hidden\" name=\"action\" value=\""
       action "\"><input type=\"hidden\" name=\"csrf\" value=\"" (pages/escape-html csrf) "\">" fields
       "<button>" button "</button></form>"))

(def ^:private account-fields
  (str "<label>E-mail<input name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required></label>"
       "<label>Senha<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>"))

(def ^:private authorization-field
  "<label>Autorização do operador<input name=\"authorization\" type=\"password\" autocomplete=\"off\" required></label>")

(def ^:private recovery-code-field
  "<label>Código de recuperação<input name=\"code\" type=\"text\" autocomplete=\"off\" required></label>")

(def ^:private totp-field
  (str "<label>Código de verificação<input name=\"code\" type=\"text\" inputmode=\"numeric\" "
       "autocomplete=\"one-time-code\" required></label>"))

(defn- confirm-form [context csrf]
  (str "<h2>Confirmar o autenticador</h2>" (form context csrf "confirm" totp-field "Confirmar")))

(defn- start-forms [context csrf]
  (str "<h2>Inscrever ou substituir o autenticador</h2>"
       (form context csrf "begin" (str account-fields authorization-field) "Começar")
       "<h2>Perdi o autenticador</h2>"
       (form context csrf "recover" (str account-fields recovery-code-field) "Usar código de recuperação")))

(defn- continuation-forms [context csrf]
  (str "<h2>Continuar a substituição</h2><p>Informe de novo a sua senha.</p>"
       (form context csrf "replace" account-fields "Começar")
       (form context csrf "discard" "" "Descartar a recuperação")))

(def ^:private lost-secret-typed
  (str "Se ela se perder antes da confirmação, comece de novo com a autorização do operador; se ela tiver vencido, "
       "peça outra."))

(def ^:private lost-secret-recovery
  (str "Se ela se perder antes da confirmação, a autorização já saiu deste navegador: peça uma nova ao operador ou "
       "aguarde até 15 minutos e use outro código de recuperação."))

(defn- secret-page [context csrf secret if-lost]
  (page context 200
        (str "<p>Cadastre no autenticador, por entrada manual, um código baseado em tempo (TOTP):</p>"
             "<dl><dt>Segredo (Base32)</dt><dd><code>" (pages/escape-html secret) "</code></dd>"
             "<dt>Algoritmo</dt><dd>SHA-256</dd><dt>Dígitos</dt><dd>8</dd><dt>Período</dt><dd>30 segundos</dd></dl>"
             "<p>O segredo aparece só nesta tela. " if-lost "</p>"
             (confirm-form context csrf))))

(defn- codes-page [{:keys [realm-id] :as context} codes]
  (page context 200
        (str "<p>Autenticador confirmado. Guarde agora os códigos de recuperação: eles não aparecem de novo e cada um "
             "vale uma vez.</p><ol>"
             (apply str (map #(str "<li><code>" (pages/escape-html %) "</code></li>") codes))
             "</ol><p>Para entrar, aguarde o autenticador mostrar o próximo código: o usado aqui não vale de novo.</p>"
             "<a href=\"/realms/" realm-id "/login\">Entrar</a>")))

(defn- show
  "A tela conforme o que o navegador guarda. O CSRF é o do cookie na forma certa, ou um novo."
  [{:keys [realm-id] :as context} request]
  (let [csrf-name (cookie-name "csrf" realm-id)
        current (:value (read-cookie request csrf-name token-shape))
        csrf (or current (cookies/new-token))
        response (page context 200
                       (if (:present? (read-cookie request (cookie-name "recovery" realm-id) token-shape))
                         (continuation-forms context csrf)
                         (str (when (:value (read-cookie request (cookie-name "proof" realm-id) proof-shape))
                                (confirm-form context csrf))
                              (start-forms context csrf))))]
    (if current
      response
      (with-cookies response (host-cookie csrf-name csrf)))))

;; Operações.

(defn- outcome
  "success só com o :ok do adaptador; recusa e indisponibilidade saem sempre iguais."
  [context {:keys [status] :as result} success]
  (case status
    :ok (success result)
    :refused (refusal context 403 not-completed)
    unavailable))

(defn- within-deadline
  "A duração sai uma só vez do prazo devolvido e vai para proceed. Sem duração útil não há próxima etapa: os cookies do
  fluxo saem, o CSRF fica."
  [{:keys [realm-id] :as context} expires-at ceiling message proceed]
  (let [seconds (max-age expires-at ceiling)]
    (if (pos? seconds)
      (proceed seconds)
      (with-cookies (refusal context 409 message)
        (expired (cookie-name "proof" realm-id))
        (expired (cookie-name "recovery" realm-id))))))

(defn- begin
  "A senha e uma única fonte de autorização. No sucesso, a recuperação sai do navegador e entra a prova."
  [{:keys [ds verifier]} {:keys [realm-id] :as context} {:strs [csrf email password]} authorization if-lost]
  (outcome context
           (enrollment/begin! verifier ds realm-id email (.toCharArray ^String password) authorization)
           (fn [{:keys [user-id attempt proof secret expires-at]}]
             (within-deadline context expires-at proof-seconds expiring-begin
                              (fn [seconds]
                                (with-cookies (secret-page context csrf secret if-lost)
                                  (host-cookie (cookie-name "proof" realm-id) (str user-id "." attempt "." proof)
                                               seconds)
                                  (expired (cookie-name "recovery" realm-id))))))))

(defn- recover
  "Só a autorização temporária, no cookie. A senha é pedida de novo na tela seguinte."
  [{:keys [ds verifier]} {:keys [realm-id] :as context} {:strs [email password code]} correlation]
  (outcome context
           (enrollment/recover! verifier ds realm-id email (.toCharArray ^String password) (str/trim code)
                                correlation)
           (fn [{:keys [authorization expires-at]}]
             (within-deadline context expires-at recovery-seconds expiring-recover
                              (fn [seconds]
                                (with-cookies (pages/redirect (action-path context))
                                  (host-cookie (cookie-name "recovery" realm-id) authorization seconds)
                                  (expired (cookie-name "proof" realm-id))))))))

(defn- confirm
  "A conta e a tentativa vêm do cookie, o realm da rota; o banco confere o conjunto. Os códigos só saem daqui."
  [{:keys [verifier clock]} {:keys [realm-id] :as context} [_ user-id attempt proof] code correlation]
  (outcome context
           (enrollment/confirm! verifier clock
                                {:realm-id realm-id :user-id (parse-uuid user-id) :attempt (parse-uuid attempt)
                                 :proof proof}
                                (str/trim code) correlation)
           (fn [{:keys [recovery-codes]}]
             (with-cookies (codes-page context recovery-codes)
               (expired (cookie-name "proof" realm-id))))))

(defn- perform
  "Fontes conflitantes e cookie fora da forma são recusados antes de qualquer operação."
  [deps {:keys [realm-id] :as context} request {:strs [action authorization code] :as fields} correlation]
  (let [recovery (read-cookie request (cookie-name "recovery" realm-id) token-shape)
        refused #(refusal context 403 not-completed)]
    (case action
      "begin" (if (:present? recovery)
                (refused)
                (begin deps context fields (str/trim authorization) lost-secret-typed))
      "replace" (if-let [token (:value recovery)]
                  (begin deps context fields token lost-secret-recovery)
                  (refused))
      "recover" (if (:present? recovery) (refused) (recover deps context fields correlation))
      "confirm" (let [pending (:value (read-cookie request (cookie-name "proof" realm-id) proof-shape))]
                  (if (or (:present? recovery) (nil? pending))
                    (refused)
                    (confirm deps context pending code correlation)))
      "discard" (with-cookies (pages/redirect (action-path context))
                  (expired (cookie-name "recovery" realm-id))))))

(defn- submit
  "Origin, corpo estrito e sem query, CSRF do realm e o conjunto exato da ação, nesta ordem."
  [{:keys [same-origin? origin] :as deps} {:keys [realm-id] :as context} request correlation]
  (if-not (same-origin? origin (input/header request "origin"))
    (refusal context 403 invalid-request)
    (let [fields (when (and (nil? (:query-string request)) (input/utf8-form-type? request))
                   (input/read-fields request))
          csrf (:value (read-cookie request (cookie-name "csrf" realm-id) token-shape))]
      (cond
        (nil? fields) (refusal context 400 invalid-fields)
        (not (input/constant-equal? csrf (get fields "csrf"))) (refusal context 403 invalid-request)
        (not= (get contracts (get fields "action")) (set (keys fields))) (refusal context 400 invalid-fields)
        :else (perform deps context request fields correlation)))))

(defn handle
  "GET e POST de /realms/<uuid>/mfa. O servidor só chama com origem pública HTTPS, secure? e verificador, e
  correlation é o texto do UUID do pedido, o mesmo das escritas auditadas."
  [{:keys [ds] :as deps} realm-id request correlation]
  (if-let [realm (realm-request/realm-row ds (str realm-id))]
    (let [context {:realm-id (:id realm) :realm-name (:display_name realm)}
          method (:request-method request)]
      (cond
        (not (:active realm)) (pages/error-page 403 (:display_name realm) "Este realm está inativo.")
        (= :get method) (show context request)
        (= :post method) (submit deps context request (UUID/fromString correlation))
        :else (pages/error-page 404 (:display_name realm) "Página não encontrada.")))
    (pages/error-page 404 "IdP" "Realm não encontrado.")))
