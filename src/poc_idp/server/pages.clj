(ns poc-idp.server.pages
  "Respostas comuns: documento HTML com as políticas do navegador, redirecionamento e JSON."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]))

(def ^:private page-style "body{font:16px system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#17212b}label{display:block;margin:.8rem 0}input{display:block;width:100%;padding:.6rem;box-sizing:border-box}button{padding:.6rem 1rem}main{border:1px solid #ccd5dd;border-radius:.6rem;padding:1.5rem}.error{color:#9e1b1b}")

(defn- html-document [body script?]
  (str "<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>IdP local</title><style>" page-style "</style>"
       (when script? "<script src=\"/assets/login.js\" defer></script>") "<body>" body "</body></html>"))

(def second-factor-field
  "Campo opcional do código do segundo fator, nos dois logins. Nunca leva valor de volta à tela."
  "<label>Código de verificação (opcional)<input name=\"totp\" type=\"text\" inputmode=\"numeric\" autocomplete=\"one-time-code\"></label>")

(defn html [body]
  {:status 200 :headers {"content-type" "text/html; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff" "referrer-policy" "no-referrer" "content-security-policy" "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
   :body (html-document body true)})

(defn authorization-html [body form-action]
  {:status 200 :headers {"content-type" "text/html; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff" "referrer-policy" "same-origin"
                         "content-security-policy" (str "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'" form-action "; base-uri 'none'; frame-ancestors 'none'")}
   :body (html-document body false)})

(defn escape-html [s]
  (-> (str s) (str/replace "&" "&amp;") (str/replace "<" "&lt;")
      (str/replace ">" "&gt;") (str/replace "\"" "&quot;") (str/replace "'" "&#39;")))

(defn error-page [status realm-name message]
  (assoc (html (str "<main><h1>" (escape-html realm-name) "</h1><p class=\"error\" role=\"alert\">" (escape-html message) "</p><a href=\"login\">Voltar ao login</a></main>")) :status status))

(defn redirect [location]
  {:status 303 :headers {"location" location "cache-control" "no-store" "referrer-policy" "no-referrer"} :body ""})

(defn native-page
  "Sem script, para concessões e logout: o formulário é enviado pelo navegador, e por isso a Referrer-Policy é a das
  telas do pedido, com a qual o POST leva a Origin."
  [status body]
  (assoc (authorization-html body "") :status status))

(defn native-refusal [status message href label]
  (native-page status (str "<main><h1>IdP local</h1><p class=\"error\" role=\"alert\">" (escape-html message)
                           "</p><a href=\"" href "\">" label "</a></main>")))

(defn json-response [status body]
  {:status status
   :headers {"content-type" "application/json; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff"}
   :body (json/write-str body)})

(defn api-error [status code]
  (json-response status {:error {:code code}}))

(defn smithy-error [status code]
  (let [kind ({400 "InvalidRequest" 401 "Unauthenticated" 403 "Forbidden"
               404 "NotFound" 409 "Conflict" 503 "Unavailable"} status)]
    (cond-> (api-error status code)
      kind (assoc-in [:headers "x-amzn-errortype"] kind))))
