(ns poc-idp.server.token-endpoint
  "Entrada HTTP de POST /realms/<uuid>/token (OAuth-07 parcial): lê o pedido, decide CORS e traduz o resultado da troca.
  De client_secret_basic (RFC 6749 §2.3.1) tira só o client_id e o SHA-256 do segredo: quem autentica o cliente é o
  resgate, o giro ou a emissão de serviço. refresh_token e client_credentials exigem Basic e recusam Origin. Não lê cookie, não resgata, não gira
  e não assina. A troca e o assinador do realm chegam do chamador."
  (:require [clojure.data.json :as json]
            [poc-idp.db :as db]
            [poc-idp.oauth.client :as client]
            [poc-idp.oauth.client-assertion-exchange :as assertion-exchange]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.server.basic :as server-basic]
            [poc-idp.services :as services])
  (:import [java.io InputStream]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.time Instant]
           [java.util Locale UUID]))

;; RFC 9110 §11.4: esquema, espaços e um token68, a única forma das credenciais de Basic e de Bearer.
(def ^:private authorization-pattern #"(?i)(basic|bearer) +([A-Za-z0-9._~+/-]+=*)")
(def ^:private challenges {"basic" "Basic realm=\"poc-idp\"" "bearer" "Bearer realm=\"poc-idp\""})

;; client_secret_post continua recusado; assertions só entram no ramo dedicado de client_credentials.
(def ^:private credential-fields ["client_secret" "client_assertion" "client_assertion_type"])

;; --- respostas --------------------------------------------------------------

(defn- reply
  "Toda resposta: JSON, sem cache e variando por Origin. allowed é a origem já conferida, ou nil; nunca há credenciais."
  [status body allowed]
  {:status status
   :headers (cond-> {"content-type" "application/json" "cache-control" "no-store" "pragma" "no-cache" "vary" "Origin"}
              allowed (assoc "access-control-allow-origin" allowed))
   :body body})

(defn- refused
  "Erro só com o código: nenhum campo do pedido volta."
  [status error allowed]
  (reply status (json/write-str {"error" error}) allowed))

(defn- failure-reason
  "Classe da falha para o log, sem mensagem nem dados."
  [exception]
  (cond
    (= :unsafe-database-logging (:code (ex-data exception))) "unsafe_database_logging"
    (some #(instance? SQLException %) (take-while some? (iterate ex-cause exception)))
    (name (db/failure-kind exception))
    :else "internal"))

(defn- unavailable
  "503 sem detalhe. Só a classe da falha vai ao log: mensagem, causa e pilha podem trazer segredo."
  [correlation allowed failure]
  (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                 "source" "poc-idp.http" "event" "token_failure"
                                 "correlation" correlation "reason" (failure-reason failure)}))
  (refused 503 "temporarily_unavailable" allowed))

(defn- guarded
  "O resultado de produce, mantendo na falha a origem já conferida. Exception e Error comum viram 503 em JSON, com
  correlação. VirtualMachineError (memória, pilha ou falha interna da JVM) e ThreadDeath sobem como vieram."
  [correlation allowed produce]
  (try (produce)
       (catch VirtualMachineError failure
         (throw failure))
       (catch ThreadDeath failure
         (throw failure))
       (catch Error failure
         (unavailable correlation allowed failure))
       (catch Exception failure
         (unavailable correlation allowed failure))))

;; --- leitura do pedido ------------------------------------------------------

(defn- challenged
  "401 invalid_client com o desafio fixo do esquema (RFC 6749 §5.2)."
  [scheme allowed]
  (assoc-in (refused 401 "invalid_client" allowed) [:headers "www-authenticate"] (challenges scheme)))

(defn- authentication
  "{} sem Authorization, {:basic cliente} com Basic legível, ou a resposta de recusa. Bearer não autentica cliente.
  Outra forma, inclusive cabeçalhos repetidos (que o adaptador junta com vírgula), é 400, e nada do valor volta."
  [{:keys [headers]}]
  (if-not (contains? headers "authorization")
    {}
    (let [[_ scheme token68] (re-matches authorization-pattern (str (get headers "authorization")))]
      (case (some-> ^String scheme (.toLowerCase Locale/ROOT))
        nil (refused 400 "invalid_request" nil)
        "bearer" (challenged "bearer" nil)
        "basic" (if (contains? headers "origin")
                  ;; Cliente confidencial é de servidor: com Origin a credencial nem é lida, e não há CORS.
                  (refused 400 "invalid_request" nil)
                  (if-let [basic (server-basic/basic-client token68)]
                    {:basic basic}
                    (challenged "basic" nil)))))))

(defn- body-text
  "O corpo, lido uma vez, um caractere por byte; nil acima de limit."
  [{:keys [body]} limit]
  (if body
    (let [octets (.readNBytes ^InputStream body (inc limit))]
      (when (<= (alength octets) limit)
        (String. octets StandardCharsets/ISO_8859_1)))
    ""))

(defn- read-fields
  "{:fields campos-não-vazios}, ou a resposta de recusa. O corpo só é lido depois de query e tipo."
  [{:keys [form-type? max-body-bytes]} request]
  (if (or (some? (:query-string request)) (not (form-type? request)))
    (refused 400 "invalid_request" nil)
    (if-let [text (body-text request max-body-bytes)]
      ;; O leitor recusa o ambíguo antes de qualquer campo vazio ou desconhecido ser posto de lado.
      (if-let [details (oauth-request/read-token-form-details text)]
        details
        (refused 400 "invalid_request" nil))
      (refused 413 "invalid_request" nil))))

(defn- allowed-origin
  "A Origin recebida, se for uma só e a do cadastro deste cliente neste realm; senão nil."
  [{:keys [ds same-origin?]} realm-id client-id sent]
  ;; Cabeçalhos repetidos chegam juntos, com vírgula.
  (when (and client-id (not (re-find #"[,\s]" sent)))
    (when-let [registered (:client (client/read-client ds realm-id client-id nil))]
      (when (same-origin? (:redirect_uri registered) sent)
        sent))))

;; --- troca ------------------------------------------------------------------

(defn- refresh?
  "O pedido é de giro? Ele não é de navegador: a Origin o recusa antes de qualquer consulta de cadastro."
  [fields]
  (= "refresh_token" (fields "grant_type")))

(defn- grant-of
  "O grant do resgate. Com Basic, o client_id vem dele e o :secret-hash acompanha."
  [fields basic]
  (merge {:client-id (server-basic/client-uuid (fields "client_id"))
          :redirect-uri (fields "redirect_uri")
          :code (fields "code")
          :code-verifier (fields "code_verifier")
          :resource (fields "resource")}
         basic))

(defn- refresh-grant
  "O grant do giro, com o cliente e o :secret-hash do Basic. resource e scope seguem como chegaram: quem os julga é o
  banco, depois de reconhecer um reuso."
  [fields basic correlation]
  (merge {:grant-type :refresh-token
          :refresh-token (fields "refresh_token")
          :resource (fields "resource")
          :scope (fields "scope")
          :correlation (UUID/fromString correlation)}
         basic))

(defn- conflicting?
  "Um segundo método de autenticação no corpo, ou client_id diferente do Basic (RFC 6749 §2.3 e §5.2)."
  [fields basic]
  (boolean (or (some fields credential-fields)
               (some-> (fields "client_id") (not= (str (:client-id basic)))))))

(defn- realm-issue
  "O issue! do realm, ou nil sem origem HTTPS ou sem chave dele."
  [{:keys [origin signer-for]} realm-id]
  (when (oauth-request/issuer origin realm-id)
    (signer-for realm-id)))

(defn- deferred-issue
  "Um issue! que só busca o assinador quando chamado. No giro a troca vai ao banco antes de haver o que assinar: um
  reuso é revogado e confirmado mesmo sem chave, e numa geração viva a falta dela lança aqui e desfaz o giro."
  [deps realm-id]
  (fn [granted]
    (if-let [issue! (realm-issue deps realm-id)]
      (issue! granted)
      (throw (ex-info "Assinador indisponível" {:code :signer-unavailable})))))

(defn- trade
  "Chama a troca e traduz o resultado."
  [{:keys [ds exchange!]} realm-id grant issue! allowed]
  (let [{:keys [status body]} (exchange! ds realm-id grant issue!)]
    (case status
      :ok (reply 200 body allowed)
      :invalid-grant (refused 400 "invalid_grant" allowed)
      :invalid-target (refused 400 "invalid_target" allowed)
      :invalid-scope (refused 400 "invalid_scope" allowed)
      :invalid-client (challenged "basic" allowed))))

(defn- service-token [{:keys [ds origin]} realm fields basic correlation]
  (let [resource (services/audience origin realm)]
    (cond
      (not basic) (challenged "basic" nil)
      (or (conflicting? fields basic)
          (some fields ["code" "refresh_token" "redirect_uri" "code_verifier"])) (refused 400 "invalid_request" nil)
      (nil? resource) (refused 503 "temporarily_unavailable" nil)
      :else
      (let [grant (assoc basic :resource (when (= resource (fields "resource")) resource) :scope (fields "scope"))
            {:keys [error] :as result} (services/issue! ds realm grant (UUID/fromString correlation))]
        (case error
          nil (reply 200 (json/write-str result) nil)
          "invalid_client" (challenged "basic" nil)
          (refused 400 error nil))))))

(defn- assertion-service-token [deps realm-id fields present correlation]
  (let [{:keys [status body]} (assertion-exchange/issue! deps realm-id fields present correlation)]
    (case status
      :ok (reply 200 (json/write-str body) nil)
      :invalid-client (refused 400 "invalid_client" nil)
      :invalid-request (refused 400 "invalid_request" nil)
      :invalid-target (refused 400 "invalid_target" nil)
      :invalid-scope (refused 400 "invalid_scope" nil)
      :unavailable (refused 503 "temporarily_unavailable" nil)
      (refused 503 "temporarily_unavailable" nil))))

(defn- answer-refresh
  "O giro: só com client_secret_basic. authentication já recusou o Basic com Origin."
  [deps realm-id fields basic correlation]
  (cond
    (and basic (conflicting? fields basic)) (refused 400 "invalid_request" nil)
    (some fields credential-fields) (refused 400 "invalid_client" nil)
    (not basic) (challenged "basic" nil)
    (not (fields "refresh_token")) (refused 400 "invalid_request" nil)
    :else (trade deps realm-id (refresh-grant fields basic correlation) (deferred-issue deps realm-id) nil)))

(defn- answer
  [deps realm-id fields basic allowed]
  (let [{:keys [client-id redirect-uri code code-verifier] :as grant} (grant-of fields basic)
        grant-type (fields "grant_type")]
    (cond
      (and basic (conflicting? fields basic)) (refused 400 "invalid_request" allowed)
      (some fields credential-fields) (refused 400 "invalid_client" allowed)
      (nil? grant-type) (refused 400 "invalid_request" allowed)
      (not= "authorization_code" grant-type) (refused 400 "unsupported_grant_type" allowed)
      (not (and client-id redirect-uri code code-verifier)) (refused 400 "invalid_request" allowed)
      :else
      ;; Sem origem HTTPS ou sem chave do realm a troca não é chamada, e o código não é consumido.
      (if-let [issue! (realm-issue deps realm-id)]
        (trade deps realm-id grant issue! allowed)
        (refused 503 "temporarily_unavailable" allowed)))))

(defn handle
  "Responde um pedido em que routes/token-realm deu realm-id. deps:

  :ds :origin (IDP_PUBLIC_ORIGIN)
  :assertion-ds     DataSource privilegiado, separado de :ds; nil desabilita client_assertion
  :signer-for     (fn [realm-id]) -> issue! do realm, ou nil sem chave configurada
  :exchange!      (fn [ds realm-id grant issue!]) -> {:status :ok :body json} | {:status :invalid-grant}
                  | {:status :invalid-target} | {:status :invalid-scope} | {:status :invalid-client}
  :same-origin?   (fn [uri-cadastrada origin-recebida])
  :form-type?     (fn [request]) -> urlencoded em UTF-8
  :max-body-bytes limite do corpo

  :assertion-clock (fn [] Instant) opcional para relógio sintético nos testes da assertion

  correlation é o texto do UUID que o servidor deu ao pedido; o giro o leva como UUID."
  [deps realm-id request correlation]
  (guarded
   correlation nil
   (fn []
     (let [{:keys [basic] :as identified} (authentication request)]
       (if (:status identified)
         identified
         (let [{:keys [fields present] :as outcome} (read-fields deps request)
               sent (get-in request [:headers "origin"])]
           (cond
             (not fields) outcome
             (= "client_credentials" (fields "grant_type"))
             (if (contains? (:headers request) "origin")
               (refused 400 "invalid_request" nil)
               (if (and (not basic)
                        (or (contains? present "client_assertion")
                            (contains? present "client_assertion_type")))
                 (assertion-service-token deps realm-id fields present correlation)
                 (if (some present ["client_assertion" "client_assertion_type"])
                   (refused 400 "invalid_request" nil)
                   (service-token deps realm-id fields basic correlation))))
             (refresh? fields) (if sent
                                 (refused 400 "invalid_request" nil)
                                 (answer-refresh deps realm-id fields basic correlation))
             :else
             ;; Com Basic não há Origin: authentication já a recusou.
             (let [allowed (when sent
                             (allowed-origin deps realm-id (server-basic/client-uuid (fields "client_id")) sent))]
               (if (and sent (not allowed))
                 (refused 400 "invalid_request" nil)
                 (guarded correlation allowed #(answer deps realm-id fields basic allowed)))))))))))
