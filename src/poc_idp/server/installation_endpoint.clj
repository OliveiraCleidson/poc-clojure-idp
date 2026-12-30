(ns poc-idp.server.installation-endpoint
  "Nome de um realm trocado pelo titular da instalação, com a sessão dele no realm master. A autoridade é conferida no
  banco; aqui ficam a guarda do pedido, a leitura do corpo e a tradução do resultado. Não cria, renova nem apaga cookie,
  e nada do que o pedido trouxe vai ao log."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages])
  (:import [java.io InputStream]
           [java.nio ByteBuffer]
           [java.nio.charset CharacterCodingException StandardCharsets]
           [java.time Instant]
           [java.util UUID]))

(def ^:private canonical-uuid #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

;; 120 escalares escapados aos pares ocupam 1440 bytes.
(def ^:private max-body-bytes 2048)

(def ^:private content-type #"(?i)application/json(?:[ \t]*;[ \t]*charset=(?:utf-8|\"utf-8\"))?")

;; Um só campo "name" e nada depois do objeto, só com o espaço e os escapes que o JSON admite.
(def ^:private name-body
  #"[ \t\n\r]*\{[ \t\n\r]*(\"(?:[^\"\\\x00-\x1F]++|\\(?:[\"\\/bfnrt]|u[0-9a-fA-F]{4}))*+\")[ \t\n\r]*:[ \t\n\r]*(\"(?:[^\"\\\x00-\x1F]++|\\(?:[\"\\/bfnrt]|u[0-9a-fA-F]{4}))*+\")[ \t\n\r]*\}[ \t\n\r]*")

(def ^:private refusals
  {:invalid-request [400 "invalid_request"]
   :session-invalid [401 "unauthenticated"]
   :rejected [403 "request_rejected"]
   :forbidden [403 "forbidden"]
   :reauthentication-required [403 "reauthentication_required"]
   :not-found [404 "not_found"]
   :unavailable [503 "unavailable"]})

(defn- refused [reason]
  (apply pages/smithy-error (refusals reason)))

;; Guarda, sem banco.

(defn- header-values
  "Todos os valores do cabeçalho, com o nome em qualquer caixa: a repetição não some."
  [request header-name]
  (for [[key value] (:headers request)
        :when (= header-name (input/lower-root key))
        entry (if (sequential? value) value [value])]
    entry))

(defn- only-cookie
  "O valor do cookie name, em minúsculas, quando há um só par com esse nome em qualquer caixa e um só cabeçalho Cookie."
  [request name]
  (let [{:keys [ambiguous? value]} (cookies/cookie-state request name)
        names (for [header (header-values request "cookie")
                    pair (str/split header #";")]
                (input/lower-root (str/trim (first (str/split pair #"=" 2)))))]
    (when (and (not ambiguous?) (= 1 (count (filter #{name} names))))
      value)))

(defn- guarded-session
  "O token da sessão da master quando o pedido passa pela guarda, senão nil. A rota não aceita Authorization."
  [request master public-origin]
  (let [token (only-cookie request (str "idp_session_" master))
        csrf (only-cookie request (str "idp_csrf_" master))
        sent (header-values request "x-csrf-token")]
    (when (and (empty? (header-values request "authorization"))
               (= [public-origin] (header-values request "origin"))
               (input/present token)
               (= 1 (count sent))
               (input/constant-equal? csrf (first sent)))
      token)))

;; Corpo.

(defn- decode-utf8 [^bytes octets]
  (try (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))
       (catch CharacterCodingException _ nil)))

(defn- blank-point? [point]
  (or (Character/isWhitespace (int point)) (Character/isSpaceChar (int point))))

(defn- forbidden-point?
  "Controle, ou surrogate sem par: codePoints só entrega um valor dessa faixa quando ele está só."
  [point]
  (or (Character/isISOControl (int point)) (<= 0xD800 point 0xDFFF)))

(defn- valid-name? [^String value]
  (let [points (vec (.toArray (.codePoints value)))]
    (and (<= 1 (count points) 120)
         (not-any? forbidden-point? points)
         (not (every? blank-point? points)))))

(defn- requested-name
  "O name do corpo, sem normalizar, ou nil se tipo, codificação, forma, tamanho ou valor não servirem."
  [{:keys [body] :as request}]
  (let [types (header-values request "content-type")]
    (when (and body (= 1 (count types)) (re-matches content-type (str (first types))))
      (let [octets (.readNBytes ^InputStream body (inc max-body-bytes))]
        (when (<= (alength octets) max-body-bytes)
          (when-let [[_ key-literal value-literal]
                     (some->> (decode-utf8 octets) (re-matches name-body))]
            (when (= "name" (json/read-str key-literal))
              (let [value (json/read-str value-literal)]
                (when (valid-name? value)
                  value)))))))))

;; Chamada e tradução.

(defn- log-failure! [correlation exception]
  (let [{:keys [reason code]} (ex-data exception)]
    (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error" "source" "poc-idp.http"
                                   "event" "database_failure" "correlation" correlation
                                   "reason" (name (or reason code (db/failure-kind exception)))}))))

(defn- rename
  "Uma só chamada ao adaptador, sem repetição. Falha nunca vira sucesso."
  [ds master target new-name token correlation]
  (try
    (let [{:keys [status changed]} (auth/rename-realm! ds master target new-name token (UUID/fromString correlation))]
      (if (= :ok status)
        (pages/json-response 200 {:changed changed})
        (refused status)))
    (catch Exception exception
      (if (= :session-invalid (:code (ex-data exception)))
        (refused :session-invalid)
        (do (log-failure! correlation exception)
            (refused :unavailable))))))

(defn handle
  "route é o retorno de routes/installation-rename-route e correlation, o texto do UUID do pedido. A rota só existe com
  secure? e origem pública HTTPS sem caminho, e é essa origem, exata, que o pedido tem de trazer."
  [{:keys [ds origin secure?]} [master target] {:keys [request-method query-string] :as request} correlation]
  (let [public-origin (when (and secure? (oauth-request/issuer origin (UUID. 0 0)))
                        (str/replace origin #"/$" ""))]
    (cond
      (not (and public-origin (= :post request-method))) (refused :not-found)
      (not (and (re-matches canonical-uuid master) (re-matches canonical-uuid target) (not= master target)))
      (refused :invalid-request)
      :else
      (if-let [token (guarded-session request master public-origin)]
        (if-let [new-name (when-not query-string (requested-name request))]
          (rename ds (parse-uuid master) (parse-uuid target) new-name token correlation)
          (refused :invalid-request))
        (refused :rejected)))))
