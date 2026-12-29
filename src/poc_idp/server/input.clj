(ns poc-idp.server.input
  "O que as rotas leem do pedido: cabeçalho, valor presente, comparação em tempo constante e formulário estrito."
  (:require [clojure.string :as str]
            [poc-idp.oauth.request :as oauth-request])
  (:import [java.security MessageDigest]
           [java.util Locale]))

(defn present
  "O próprio valor, ou nil quando ausente, vazio ou só com espaços."
  [value]
  (when-not (str/blank? value) value))

(defn constant-equal?
  "Compara valores CSRF em tempo constante. Ausente, vazio ou só espaços nunca confere."
  [a b]
  (and (string? a) (string? b) (some? (present a))
       (MessageDigest/isEqual (.getBytes ^String a "UTF-8") (.getBytes ^String b "UTF-8"))))

(defn header [request header-name]
  (some (fn [[key value]]
          (when (= header-name (str/lower-case key)) value))
        (:headers request)))

(defn lower-root [^String value]
  (.toLowerCase value Locale/ROOT))

(defn utf8-form-type? [request]
  (boolean (some->> (header request "content-type")
                    str/trim
                    lower-root
                    (re-matches #"application/x-www-form-urlencoded(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?"))))

(defn exact-form
  "Os campos exatos do POST de uma tela do pedido, ou nil. Origin, query e tipo são conferidos antes de o corpo ser
  lido. Estas rotas não passam por wrap-params, cujo codec descarta o par mal codificado."
  [same-origin? origin request expected-fields]
  (when (and (same-origin? origin (header request "origin"))
             (nil? (:query-string request))
             (utf8-form-type? request))
    ;; ISO-8859-1 entrega os bytes como vieram; o UTF-8 é decodificado, estrito, por read-form.
    (let [fields (some-> (:body request) (slurp :encoding "ISO-8859-1") oauth-request/read-form)]
      (when (= expected-fields (set (keys fields)))
        fields))))
