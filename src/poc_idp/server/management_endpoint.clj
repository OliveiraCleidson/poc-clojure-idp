(ns poc-idp.server.management-endpoint
  "Gestão com Bearer de serviço. Nenhuma autenticação por cookie ou autoridade de realm."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.oauth.request :as request]
            [poc-idp.server.basic :as basic]
            [poc-idp.server.pages :as pages]
            [poc-idp.services :as services])
  (:import [java.io InputStream]
           [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.util UUID]))

(defn- refused [status]
  (cond-> (pages/smithy-error status ({400 "invalid_request" 401 "unauthenticated" 403 "forbidden"
                                       404 "not_found" 409 "idempotency_conflict" 503 "temporarily_unavailable"} status))
    (= 401 status) (assoc-in [:headers "www-authenticate"] "Bearer")))

(defn- page [query]
  (let [params (if query (request/read-token-form query) {})
        limit (get params "limit" "20")
        offset (get params "offset" "0")]
    (when (and params (every? #{"limit" "offset"} (keys params))
               (re-matches #"[0-9]{1,9}" limit) (re-matches #"[0-9]{1,9}" offset)
               (pos? (parse-long limit)))
      {:limit (min 100 (parse-long limit)) :offset (parse-long offset)})))

(defn- json-name [headers text]
  ;; Apenas o campo delegado. Recusa duplicações, chaves extras e texto após o objeto.
  (when (and (re-matches #"(?i)application/json(?:;\s*charset=utf-8)?" (get headers "content-type" ""))
             (re-matches #"(?s)\s*\{\s*\"name\"\s*:\s*\"(?:[^\"\\]++|\\.)*+\"\s*\}\s*" text))
    (try (get (json/read-str text) "name") (catch Exception _ nil))))

(defn- operation [{:keys [body headers query-string]} action target]
  (let [octets (if body (.readNBytes ^InputStream body 4097) (byte-array 0))
        key (basic/client-uuid (get headers "idempotency-key"))
        read? (str/ends-with? action ":read")
        pagination (if (#{"users:read" "events:read" "invites:read"} action)
                     (page query-string)
                     (when-not query-string {:limit 20 :offset 0}))
        rename? (= "app:rename" action)
        text (when (<= (alength octets) 4096)
               (try (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))
                    (catch java.nio.charset.CharacterCodingException _ nil)))
        name (when (and rename? text) (json-name headers text))]
    (when (and pagination (or read? key)
               (if rename? (and (string? name) (not (str/blank? name)) (<= (count name) 120))
                   (or (= "" text) (= "{}" text))))
      (assoc pagination :action action :target target :key key :name name))))

(defn handle [{:keys [ds origin]} [realm app action target] {:keys [headers] :as request} correlation]
  (let [token (second (re-matches #"(?i:Bearer) +([A-Za-z0-9_-]{43})" (get headers "authorization" "")))
        resource (services/audience origin realm)]
    (cond
      (contains? headers "origin") (refused 400)
      (not token) (refused 401)
      (not resource) (refused 503)
      :else
      (if-let [op (operation request action target)]
        (try
          (let [answer (services/manage! ds realm app token resource op (UUID/fromString correlation))]
            (if-let [status (get answer "status")]
              (refused status)
              (pages/json-response 200 answer)))
          (catch SQLException _ (refused 503))
          (catch clojure.lang.ExceptionInfo error
            (if (= :unsafe-database-logging (:code (ex-data error))) (refused 503) (throw error))))
        (refused 400)))))
