(ns poc-idp.server.cookies
  "Cookies do navegador: leitura, escrita, estado sem ambiguidade, valor novo e a dupla submissão do CSRF."
  (:require [clojure.string :as str]
            [poc-idp.server.input :as input])
  (:import [java.security SecureRandom]
           [java.util Base64]))

(def ^:private random (SecureRandom.))

(defn new-token []
  (let [bytes (byte-array 32)]
    (.nextBytes random bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))

(defn cookie [request name]
  (some (fn [part]
          (let [[k v] (str/split (str/trim part) #"=" 2)]
            (when (= k name) v)))
        (str/split (or (input/header request "cookie") "") #";")))

(defn set-cookie [name value path secure? & [expired?]]
  (str name "=" value "; Path=" path "; HttpOnly" (when secure? "; Secure")
       "; SameSite=Lax" (when expired? "; Max-Age=0")))

(defn csrf-cookie [name value path secure?]
  (str name "=" value "; Path=" path (when secure? "; Secure") "; SameSite=Lax"))

(defn response-cookie [response cookie-value]
  (assoc-in response [:headers "set-cookie"] cookie-value))

(defn cookie-state
  "{:present? :ambiguous? :value} do cookie name em request."
  [request name]
  (let [headers (for [[key value] (:headers request)
                      :when (= "cookie" (str/lower-case key))
                      entry (if (string? value) [value] (if (sequential? value) value []))]
                  entry)
        ;; Cada par com o nome conta antes de o valor ser lido: um par sem "=" não some ao lado de um válido.
        pairs (->> (mapcat #(str/split % #";") headers)
                   (map #(str/split (str/trim %) #"=" 2))
                   (filterv #(= name (first %))))]
    {:present? (seq pairs)
     ;; O servlet junta com vírgula os cabeçalhos Cookie repetidos, e valor de cookie não a contém (RFC 6265).
     :ambiguous? (or (> (count headers) 1)
                     (> (count pairs) 1)
                     (boolean (some #(= 1 (count %)) pairs))
                     (boolean (some #(str/includes? % ",") headers)))
     :value (when (= 1 (count pairs)) (second (first pairs)))}))

(defn trusted-mutation?
  "Origin configurada e CSRF do cookie do realm repetido no cabeçalho."
  [same-origin? origin request realm-id]
  (and (same-origin? origin (input/header request "origin"))
       (input/constant-equal? (cookie request (str "idp_csrf_" realm-id))
                              (input/header request "x-csrf-token"))))
