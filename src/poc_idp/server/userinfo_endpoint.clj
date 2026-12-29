(ns poc-idp.server.userinfo-endpoint
  "Entrada HTTP de GET e POST /realms/<uuid>/userinfo: confere o transporte e traduz a decisão do UserInfo. Do pedido só
  sai o token do Bearer; quem o verifica e decide é userinfo!, que chega do chamador. Não tem CORS nem cookie, não
  redireciona, não registra log e nada do pedido volta na resposta."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.oauth.request :as oauth-request])
  (:import [java.io IOException InputStream]))

(def ^:private path-pattern
  #"/realms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/userinfo")

(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

;; RFC 9110 §11.1: o esquema é o token do começo. RFC 6750 §2.1: "Bearer" 1*SP b64token, que não é decodificado aqui.
(def ^:private scheme-pattern #"[!#$%&'*+.^_`|~0-9A-Za-z-]*")
(def ^:private bearer-pattern #"(?i)bearer +([A-Za-z0-9._~+/-]+=*)")

(def ^:private challenge "Bearer realm=\"poc-idp\"")

(defn realm-of
  "O realm de um GET ou POST /realms/<uuid>/userinfo, ou nil em qualquer outro pedido."
  [{:keys [request-method uri]}]
  (when (contains? #{:get :post} request-method)
    (some-> (re-matches path-pattern (str uri)) second parse-uuid)))

;; --- respostas --------------------------------------------------------------

(defn- reply [status body]
  {:status status
   :headers {"content-type" "application/json" "cache-control" "no-store"}
   :body (json/write-str body)})

(defn- refused
  "400 ou 401 só com o código, no corpo e no desafio: nada do pedido volta."
  [status error]
  (assoc-in (reply status {"error" error})
            [:headers "www-authenticate"] (str challenge ", error=\"" error "\"")))

(defn- unauthenticated
  "Sem credencial Bearer: só o desafio, sem código nem corpo (RFC 6750 §3.1)."
  []
  {:status 401 :headers {"cache-control" "no-store" "www-authenticate" challenge} :body ""})

(defn- unavailable []
  (reply 503 {"error" "temporarily_unavailable"}))

;; --- leitura do pedido ------------------------------------------------------

(defn- admissible?
  "Cabeçalhos e query, antes do corpo. Authorization repetida chega junta, com vírgula."
  [{:keys [headers query-string]}]
  (let [authorization (get headers "authorization" "")]
    (and (nil? query-string)
         (not (contains? headers "origin"))
         (not (contains? headers "content-encoding"))
         (string? authorization)
         (not (str/includes? authorization ",")))))

(defn- empty-body?
  "Lê no máximo um byte, sem olhar Content-Length nem Content-Type. Corpo que não se lê não conta como vazio."
  [{:keys [body]}]
  (try (or (nil? body) (neg? (.read ^InputStream body)))
       (catch IOException _ false)))

;; --- decisão ----------------------------------------------------------------

(defn- decide
  "Sem emissor HTTPS ou sem chaves é 503, sem chamar userinfo!. O retorno dele só vale como um dos mapas exatos, e :sub
  tem de ser o texto canônico de um UUID; o resto é 503."
  [{:keys [ds origin signing-keys userinfo!]} realm-id token]
  (if-not (and signing-keys (oauth-request/issuer origin realm-id))
    (unavailable)
    (let [{:keys [sub] :as outcome} (userinfo! ds signing-keys origin realm-id token)]
      (cond
        (= {:status :invalid-token} outcome) (refused 401 "invalid_token")
        (and (string? sub) (re-matches uuid-pattern sub) (= {:status :ok :sub sub} outcome)) (reply 200 {"sub" sub})
        :else (unavailable)))))

(defn- answer
  "A ordem das recusas é a do contrato: cabeçalhos e query, corpo, credencial e só então as dependências."
  [deps realm-id request]
  (if-not (and (admissible? request) (empty-body? request))
    (refused 400 "invalid_request")
    (let [authorization (get-in request [:headers "authorization"] "")]
      (if-not (.equalsIgnoreCase "bearer" (re-find scheme-pattern authorization))
        (unauthenticated)
        (if-let [[_ token] (re-matches bearer-pattern authorization)]
          (decide deps realm-id token)
          (refused 400 "invalid_request"))))))

(defn handle
  "Responde um pedido em que realm-of deu realm-id. deps:

  :ds :origin (IDP_PUBLIC_ORIGIN)
  :signing-keys  o retorno de signing/load-keys, ou nil
  :userinfo!     (fn [ds signing-keys public-origin realm-id token]) -> {:status :ok :sub texto}
                 | {:status :invalid-token} | {:status :unavailable}

  VirtualMachineError e ThreadDeath sobem como vieram. Qualquer outra falha é 503."
  [deps realm-id request]
  (try (answer deps realm-id request)
       (catch VirtualMachineError failure
         (throw failure))
       (catch ThreadDeath failure
         (throw failure))
       ;; A exceção pode citar o token: não sai e não é registrada.
       (catch Throwable _
         (unavailable))))
