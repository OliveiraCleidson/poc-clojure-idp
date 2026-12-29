(ns poc-idp.server.introspection-endpoint
  "Entrada HTTP de POST /realms/<uuid>/introspect (OAuth-15): confere o pedido e traduz a decisão da introspecção. Do
  Basic saem só o UUID da instância da API e o SHA-256 do segredo: quem autentica e decide é introspect!, que chega do
  chamador. Não tem CORS nem cookie, não registra log e nada do pedido volta na resposta."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.server.token-endpoint :as token-endpoint])
  (:import [java.io IOException InputStream]
           [java.nio.charset StandardCharsets]))

(def ^:private path-pattern
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/introspect")

;; RFC 9110 §11.4: esquema, espaços e um token68. Só Basic autentica a API.
(def ^:private basic-pattern #"(?i)basic +([A-Za-z0-9._~+/-]+=*)")

;; Teto do corpo cru. O token não tem outro: o access token emitido não tem tamanho máximo.
(def ^:private max-body-bytes 65536)

;; A credencial só vem no Basic: um destes no corpo recusa o pedido, mesmo vazio.
(def ^:private credential-fields ["client_secret" "client_assertion" "client_assertion_type"])

(defn realm-of
  "O realm de um POST /realms/<uuid>/introspect, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (= :post request-method)
    (some-> (re-matches path-pattern (str uri)) second parse-uuid)))

;; --- respostas --------------------------------------------------------------

(defn- reply [status body]
  {:status status
   :headers {"content-type" "application/json" "cache-control" "no-store"}
   :body (json/write-str body)})

(defn- refused
  "Erro só com o código: nenhum campo do pedido volta."
  [status error]
  (reply status {"error" error}))

(defn- unavailable []
  (refused 503 "temporarily_unavailable"))

(defn- unauthorized []
  (assoc-in (refused 401 "invalid_client") [:headers "www-authenticate"] "Basic realm=\"poc-idp\""))

;; --- leitura do pedido ------------------------------------------------------

(defn- admissible?
  "O que se decide antes de ler o corpo. Authorization repetida chega junta, com vírgula."
  [form-type? {:keys [headers query-string] :as request}]
  (let [authorization (get headers "authorization" "")]
    (boolean (and (nil? query-string)
                  (not (contains? headers "origin"))
                  (not (contains? headers "content-encoding"))
                  (form-type? request)
                  (string? authorization)
                  (not (str/includes? authorization ","))))))

(defn- read-body
  "{:text corpo}, ou a resposta de recusa. Lê até um byte além do teto, sem olhar Content-Length, e não volta ao stream
  depois desse byte: readNBytes(int) ainda pediria zero bytes, e esse pedido pode esperar mais conteúdo."
  [{:keys [body]}]
  (try
    (if body
      (let [octets (byte-array (inc max-body-bytes))
            received (.readNBytes ^InputStream body octets 0 (alength octets))]
        (if (> received max-body-bytes)
          (refused 413 "invalid_request")
          {:text (String. octets 0 received StandardCharsets/ISO_8859_1)}))
      {:text ""})
    (catch IOException _
      (refused 400 "invalid_request"))))

(defn- presented-token
  "O token do formulário, ou nil se o corpo não for aceito. token_type_hint e extensões ficam de fora."
  [text]
  (when-let [fields (oauth-request/read-introspection-form text max-body-bytes)]
    (when-not (some #(contains? fields %) credential-fields)
      (not-empty (fields "token")))))

(defn- basic-credential
  "{:client-id uuid :secret-hash bytes} do Basic, ou nil. client-id é o UUID da instância da API."
  [{:keys [headers]}]
  (when-let [[_ token68] (re-matches basic-pattern (get headers "authorization" ""))]
    (token-endpoint/basic-client token68)))

;; --- decisão ----------------------------------------------------------------

(defn- decide
  "O retorno de introspect! só vale como o mapa exato {:status s}: com chave a mais é 503, mesmo de status conhecido."
  [{:keys [ds origin signing-keys introspect!]} realm-id {:keys [client-id secret-hash]} token]
  (condp = (introspect! ds signing-keys origin realm-id
                        {:resource-id client-id :secret-hash secret-hash :token token})
    {:status :active} (reply 200 {"active" true})
    {:status :inactive} (reply 200 {"active" false})
    {:status :invalid-client} (unauthorized)
    (unavailable)))

(defn- answer
  "A ordem das recusas é a do contrato: emissor, cabeçalhos e query, corpo e só então a credencial."
  [{:keys [origin form-type?] :as deps} realm-id request]
  (cond
    (not (oauth-request/issuer origin realm-id)) (unavailable)
    (not (admissible? form-type? request)) (refused 400 "invalid_request")
    :else
    (let [{:keys [text] :as outcome} (read-body request)]
      (if-not text
        outcome
        (if-let [token (presented-token text)]
          (if-let [basic (basic-credential request)]
            (decide deps realm-id basic token)
            (unauthorized))
          (refused 400 "invalid_request"))))))

(defn handle
  "Responde um pedido em que realm-of deu realm-id. deps:

  :ds :origin (IDP_PUBLIC_ORIGIN)
  :signing-keys  o retorno de signing/load-keys, ou nil
  :introspect!   introspect! de poc-idp.oauth.introspection
  :form-type?    (fn [request]) -> urlencoded em UTF-8

  VirtualMachineError e ThreadDeath sobem como vieram. Qualquer outra falha é 503."
  [deps realm-id request]
  (try (answer deps realm-id request)
       (catch VirtualMachineError failure
         (throw failure))
       (catch ThreadDeath failure
         (throw failure))
       ;; A exceção pode citar o texto recebido: não sai e não é registrada.
       (catch Throwable _
         (unavailable))))
