(ns poc-idp.server.token-endpoint
  "Entrada HTTP de POST /realms/<uuid>/token (OAuth-07 parcial): lê o pedido, decide CORS e traduz o resultado da troca.
  Não lê cookie, não autentica cliente, não resgata e não assina. A troca e o assinador do realm chegam do chamador."
  (:require [clojure.data.json :as json]
            [poc-idp.db :as db]
            [poc-idp.oauth.client :as client]
            [poc-idp.oauth.request :as oauth-request])
  (:import [java.io InputStream]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.time Instant]
           [java.util Locale UUID]))

(def ^:private path-pattern #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/token")
(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

;; RFC 9110 §11.4: esquema, espaços e um token68, a única forma das credenciais de Basic e de Bearer.
(def ^:private authorization-pattern #"(?i)(basic|bearer) +[A-Za-z0-9._~+/-]+=*")
(def ^:private challenges {"basic" "Basic realm=\"poc-idp\"" "bearer" "Bearer realm=\"poc-idp\""})

;; O cliente é público (V008): qualquer credencial no corpo é recusada.
(def ^:private credential-fields ["client_secret" "client_assertion" "client_assertion_type"])

(defn realm-of
  "O realm de um POST /realms/<uuid>/token, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (= :post request-method)
    (some-> (re-matches path-pattern (str uri)) second parse-uuid)))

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

(defn- refused-authorization
  "RFC 6749 §5.2: quem tentou Basic ou Bearer recebe 401 com o desafio do mesmo esquema. Outra forma, inclusive
  cabeçalhos repetidos (que o adaptador junta com vírgula), é 400. A credencial não é decodificada e nada volta."
  [value]
  (if-let [[_ scheme] (re-matches authorization-pattern (str value))]
    (assoc-in (refused 401 "invalid_client" nil) [:headers "www-authenticate"]
              (challenges (.toLowerCase ^String scheme Locale/ROOT)))
    (refused 400 "invalid_request" nil)))

(defn- body-text
  "O corpo, lido uma vez, um caractere por byte; nil acima de limit."
  [{:keys [body]} limit]
  (if body
    (let [octets (.readNBytes ^InputStream body (inc limit))]
      (when (<= (alength octets) limit)
        (String. octets StandardCharsets/ISO_8859_1)))
    ""))

(defn- read-fields
  "{:fields campos-não-vazios}, ou a resposta de recusa. O corpo só é lido depois de Authorization, query e tipo."
  [{:keys [form-type? max-body-bytes]} request]
  (cond
    (contains? (:headers request) "authorization")
    (refused-authorization (get (:headers request) "authorization"))

    (or (some? (:query-string request)) (not (form-type? request)))
    (refused 400 "invalid_request" nil)

    :else
    (if-let [text (body-text request max-body-bytes)]
      ;; read-form recusa o ambíguo antes de qualquer campo vazio ou desconhecido ser posto de lado.
      (if-let [fields (oauth-request/read-form text)]
        {:fields (into {} (remove (comp empty? val)) fields)}
        (refused 400 "invalid_request" nil))
      (refused 413 "invalid_request" nil))))

(defn- client-uuid [value]
  (when (and value (re-matches uuid-pattern value))
    (UUID/fromString value)))

(defn- allowed-origin
  "A Origin recebida, se for uma só e a do cadastro deste cliente neste realm; senão nil."
  [{:keys [ds same-origin?]} realm-id client-id sent]
  ;; Cabeçalhos repetidos chegam juntos, com vírgula.
  (when (and client-id (not (re-find #"[,\s]" sent)))
    (when-let [registered (:client (client/read-client ds realm-id client-id nil))]
      (when (same-origin? (:redirect_uri registered) sent)
        sent))))

;; --- troca ------------------------------------------------------------------

(defn- grant-of [fields]
  {:client-id (client-uuid (fields "client_id"))
   :redirect-uri (fields "redirect_uri")
   :code (fields "code")
   :code-verifier (fields "code_verifier")
   :resource (fields "resource")})

(defn- answer
  [{:keys [ds origin signer-for exchange!]} realm-id fields allowed]
  (let [{:keys [client-id redirect-uri code code-verifier] :as grant} (grant-of fields)
        grant-type (fields "grant_type")]
    (cond
      (some fields credential-fields) (refused 400 "invalid_client" allowed)
      (nil? grant-type) (refused 400 "invalid_request" allowed)
      (not= "authorization_code" grant-type) (refused 400 "unsupported_grant_type" allowed)
      (not (and client-id redirect-uri code code-verifier)) (refused 400 "invalid_request" allowed)
      :else
      ;; Sem origem HTTPS ou sem chave do realm a troca não é chamada, e o código não é consumido.
      (if-let [issue! (when (oauth-request/issuer origin realm-id)
                        (signer-for realm-id))]
        (let [{:keys [status body]} (exchange! ds realm-id grant issue!)]
          (case status
            :ok (reply 200 body allowed)
            :invalid-grant (refused 400 "invalid_grant" allowed)
            :invalid-target (refused 400 "invalid_target" allowed)))
        (refused 503 "temporarily_unavailable" allowed)))))

(defn handle
  "Responde um pedido em que realm-of deu realm-id. deps:

  :ds :origin (IDP_PUBLIC_ORIGIN)
  :signer-for     (fn [realm-id]) -> issue! do realm, ou nil sem chave configurada
  :exchange!      (fn [ds realm-id grant issue!]) -> {:status :ok :body json} | {:status :invalid-grant}
                  | {:status :invalid-target}
  :same-origin?   (fn [uri-cadastrada origin-recebida])
  :form-type?     (fn [request]) -> urlencoded em UTF-8
  :max-body-bytes limite do corpo"
  [deps realm-id request correlation]
  (guarded
   correlation nil
   (fn []
     (let [{:keys [fields] :as outcome} (read-fields deps request)]
       (if-not fields
         outcome
         (let [sent (get-in request [:headers "origin"])
               allowed (when sent
                         (allowed-origin deps realm-id (client-uuid (fields "client_id")) sent))]
           (if (and sent (not allowed))
             (refused 400 "invalid_request" nil)
             (guarded correlation allowed #(answer deps realm-id fields allowed)))))))))
