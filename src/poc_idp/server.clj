(ns poc-idp.server
  (:require [clojure.string :as str]
            [clojure.java.io :as io]
            [clojure.data.json :as json]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [ring.adapter.jetty :as jetty]
            [ring.middleware.params :refer [wrap-params]])
  (:import [org.eclipse.jetty.server.handler StatisticsHandler]
           [java.io ByteArrayInputStream InputStream]
           [java.security MessageDigest SecureRandom]
           [java.sql SQLException]
           [java.time Instant]
           [java.net URI]
           [java.util Base64 Locale UUID]))

(def ^:private random (SecureRandom.))
(def ^:private draining? (atom false))
(def ^:private shutdown-grace-ms 5000)
(def ^:private max-request-body-bytes 8192)
(def ^:private default-page-size 20)
(def ^:private max-page-size 100)
(def ^:private page-style "body{font:16px system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#17212b}label{display:block;margin:.8rem 0}input{display:block;width:100%;padding:.6rem;box-sizing:border-box}button{padding:.6rem 1rem}main{border:1px solid #ccd5dd;border-radius:.6rem;padding:1.5rem}.error{color:#9e1b1b}")

(defn- html [body]
  {:status 200 :headers {"content-type" "text/html; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff" "referrer-policy" "no-referrer" "content-security-policy" "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
   :body (str "<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>IdP local</title><style>" page-style "</style><script src=\"/assets/login.js\" defer></script><body>" body "</body></html>")})

(defn- escape-html [s]
  (-> (str s) (str/replace "&" "&amp;") (str/replace "<" "&lt;")
      (str/replace ">" "&gt;") (str/replace "\"" "&quot;") (str/replace "'" "&#39;")))

(defn- token []
  (let [bytes (byte-array 32)]
    (.nextBytes random bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))

(defn- constant-equal? [a b]
  (and (string? a) (string? b)
       (MessageDigest/isEqual (.getBytes ^String a "UTF-8") (.getBytes ^String b "UTF-8"))))

(defn- header [request header-name]
  (some (fn [[key value]]
          (when (= header-name (str/lower-case key)) value))
        (:headers request)))

(defn- lower-root [^String value]
  (.toLowerCase value Locale/ROOT))

(defn- same-origin? [expected actual]
  (try
    (let [expected-uri (URI. expected)
          actual-uri (URI. actual)
          effective-port (fn [uri]
                           (if (neg? (.getPort uri))
                             (if (= "https" (lower-root (.getScheme uri))) 443 80)
                             (.getPort uri)))]
      (and (.getHost actual-uri)
           (nil? (.getUserInfo actual-uri))
           (or (empty? (.getRawPath actual-uri)) (= "/" (.getRawPath actual-uri)))
           (nil? (.getRawQuery actual-uri))
           (nil? (.getRawFragment actual-uri))
           (= (lower-root (.getScheme expected-uri)) (lower-root (.getScheme actual-uri)))
           (= (lower-root (.getHost expected-uri)) (lower-root (.getHost actual-uri)))
           (= (effective-port expected-uri) (effective-port actual-uri))))
    (catch Exception _ false)))

(defn- valid-origin? [origin]
  (try
    (let [uri (URI. origin)]
      (and (contains? #{"http" "https"} (some-> (.getScheme uri) str/lower-case))
           (some? (.getHost uri))
           (nil? (.getUserInfo uri))
           (or (empty? (.getRawPath uri)) (= "/" (.getRawPath uri)))
           (nil? (.getRawQuery uri))
           (nil? (.getRawFragment uri))
           (or (neg? (.getPort uri)) (<= 1 (.getPort uri) 65535))))
    (catch Exception _ false)))

(defn- origin-settings [origin]
  (when (valid-origin? origin)
    {:origin origin
     :secure? (= "https" (some-> (URI. origin) .getScheme str/lower-case))}))

(defn- cookie [request name]
  (some (fn [part]
          (let [[k v] (str/split (str/trim part) #"=" 2)]
            (when (= k name) v)))
        (str/split (or (header request "cookie") "") #";")))

(defn- set-cookie [name value path secure? & [expired?]]
  (str name "=" value "; Path=" path "; HttpOnly" (when secure? "; Secure")
       "; SameSite=Lax" (when expired? "; Max-Age=0")))

(defn- csrf-cookie [name value path secure?]
  (str name "=" value "; Path=" path (when secure? "; Secure") "; SameSite=Lax"))

(defn- error-page [status realm-name message]
  (assoc (html (str "<main><h1>" (escape-html realm-name) "</h1><p class=\"error\" role=\"alert\">" (escape-html message) "</p><a href=\"login\">Voltar ao login</a></main>")) :status status))

(defn- realm-row [ds id]
  (when-let [uuid (try (java.util.UUID/fromString id)
                       (catch IllegalArgumentException _ nil))]
    (jdbc/execute-one! ds ["SELECT id, display_name, active FROM realms WHERE id = ?" uuid]
                       {:builder-fn rs/as-unqualified-lower-maps})))

(defn- response-cookie [response cookie-value]
  (assoc-in response [:headers "set-cookie"] cookie-value))

(defn- login-form [realm-name id csrf]
  (html (str "<main><h1>Entrar em " (escape-html realm-name)
             "</h1><form method=\"post\" action=\"/realms/" id
             "/login\"><input type=\"hidden\" name=\"csrf\" value=\"" (escape-html csrf)
             "\"><label>E-mail<input name=\"email\" type=\"email\" maxlength=\"254\" autocomplete=\"username\" required></label>"
             "<label>Senha<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>"
             "<button>Entrar</button></form></main>")))

(defn- login-post [ds realm realm-name base session-name secure? params]
  (let [email (get params "email" "")
        password (.toCharArray (get params "password" ""))
        user (auth/authenticate! ds (:id realm) email password)]
    (if-not user
      (error-page 401 realm-name "E-mail ou senha inválidos.")
      (try
        (let [session (auth/issue-session! ds (:id realm) (:id user) (:session_epoch user) (:auth_epoch user))]
          (response-cookie {:status 303 :headers {"location" (str base "session") "cache-control" "no-store"} :body ""}
                           (set-cookie session-name session base secure?)))
        (catch clojure.lang.ExceptionInfo exception
          (if (#{:realm-unavailable :account-unavailable} (:code (ex-data exception)))
            (error-page 403 realm-name "A conta ou o realm foi desativado. Atualize a página e tente novamente.")
            (throw exception)))))))

(defn- realm-handler [ds origin secure? request id action]
  (if-let [realm (realm-row ds id)]
    (let [id (str (:id realm))
          realm-name (:display_name realm)
          base (str "/realms/" id "/")
          csrf-name (str "idp_csrf_" id)
          session-name (str "idp_session_" id)
          csrf-cookie-value (cookie request csrf-name)
          csrf (or csrf-cookie-value (token))
          params (or (:form-params request) {})
          scalar-form? (every? string? (keep params ["email" "password" "csrf"]))
          origin-ok (same-origin? origin (header request "origin"))
          csrf-ok (constant-equal? csrf (get params "csrf"))
          method (:request-method request)]
      (cond
        (not (:active realm)) (error-page 403 realm-name "Este realm está inativo.")
        (and (= :get method) (= "login" action))
        (response-cookie (login-form realm-name id csrf)
                         (csrf-cookie csrf-name csrf base secure?))
        (and (= :post method) (= "login" action))
        (if-not scalar-form?
          (error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (login-post ds realm realm-name base session-name secure? params)
            (error-page 403 realm-name "A solicitação não pôde ser validada. Atualize a página e tente novamente.")))
        (and (= :get method) (= "session" action))
        (if-let [session-user (auth/session-user ds (:id realm) (cookie request session-name))]
          (let [response (html (str "<main><h1>" (escape-html realm-name) "</h1><p>Você entrou como <strong>" (escape-html (:email session-user))
                                    "</strong>.</p><form method=\"post\" action=\"/realms/" id "/logout\"><input type=\"hidden\" name=\"csrf\" value=\""
                                    (escape-html csrf) "\"><button>Sair</button></form></main>"))]
            (if csrf-cookie-value
              response
              (response-cookie response (csrf-cookie csrf-name csrf base secure?))))
          {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""})
        (and (= :post method) (= "logout" action))
        (if-not (string? (get params "csrf"))
          (error-page 400 realm-name "A solicitação contém campos inválidos.")
          (if (and origin-ok csrf-ok)
            (do (auth/revoke-session! ds (:id realm) (cookie request session-name))
                (response-cookie {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
                                 (set-cookie session-name "" base secure? true)))
            (error-page 403 realm-name "A solicitação não pôde ser validada.")))
        :else (error-page 404 realm-name "Página não encontrada.")))
    (error-page 404 "IdP" "Realm não encontrado.")))

(defn- json-response [status body]
  {:status status
   :headers {"content-type" "application/json; charset=utf-8" "cache-control" "no-store" "x-content-type-options" "nosniff"}
   :body (json/write-str body)})

(defn- api-error [status code]
  (json-response status {:error {:code code}}))

;; Conta ausente, de outro realm ou administrativa saem pela mesma entrada :not-found.
(def ^:private delegated-refusals
  {:session-invalid [401 "unauthenticated"]
   :not-administrator [403 "forbidden"]
   :protected [403 "protected_by_operator"]
   :not-found [404 "not_found"]})

(defn- page-params
  "Lê q, limit e offset escalares, limitando a página ao teto; nil quando inválido."
  [params]
  (let [integer (fn [value default]
                  (cond (nil? value) default
                        (and (string? value) (re-matches #"[0-9]{1,9}" value)) (Long/parseLong value)))
        limit (integer (get params "limit") default-page-size)
        offset (integer (get params "offset") 0)
        search (get params "q" "")]
    (when (and limit offset (pos? limit) (string? search) (<= (count search) 254))
      {:search (lower-root (str/trim search)) :limit (min limit max-page-size) :offset offset})))

(defn- admin-handler
  "API JSON do administrador delegado. A identidade vem somente do cookie de sessão do realm da URL."
  [ds origin request correlation id target action]
  (let [realm (realm-row ds id)]
    (cond
      (or (not realm) (not= (:request-method request) (if action :post :get)))
      (api-error 404 "not_found")

      (and action (not (and (same-origin? origin (header request "origin"))
                            (constant-equal? (cookie request (str "idp_csrf_" (:id realm)))
                                             (header request "x-csrf-token")))))
      (api-error 403 "request_rejected")

      :else
      (let [realm-id (:id realm)
            token (cookie request (str "idp_session_" realm-id))]
        (try
          (cond
            action (json-response 200 (auth/delegated-write! ds realm-id token target action (UUID/fromString correlation)))
            target (json-response 200 {:user (auth/delegated-get ds realm-id token target)})
            :else (if-let [page (page-params (:query-params request))]
                    (json-response 200 (auth/delegated-list ds realm-id token page))
                    (api-error 400 "invalid_request")))
          (catch clojure.lang.ExceptionInfo exception
            (if-let [[status code] (delegated-refusals (:code (ex-data exception)))]
              (api-error status code)
              (throw exception))))))))

(defn- wrap-request-body-limit [handler origin]
  (fn [request]
    (if (instance? InputStream (:body request))
      (let [bytes (.readNBytes ^InputStream (:body request) (inc max-request-body-bytes))]
        (if (> (alength bytes) max-request-body-bytes)
          (let [correlation (str (java.util.UUID/randomUUID))
                response {:status 413 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                          :body "A solicitação é grande demais."}]
            (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "warn"
                                           "source" "poc-idp.http" "event" "http_request"
                                           "correlation" correlation "status" 413
                                           "origin_match" (or (not= :post (:request-method request))
                                                              (same-origin? origin (header request "origin")))
                                           "csrf_match" (not= :post (:request-method request))}))
            (assoc-in response [:headers "x-correlation-id"] correlation))
          (handler (assoc request :body (ByteArrayInputStream. bytes)))))
      (handler request))))

(defn handler [ds origin secure?]
  (wrap-request-body-limit
   (wrap-params
    (fn [request]
      (let [correlation (str (java.util.UUID/randomUUID))
            response (try
                       (cond
                         (and (= :get (:request-method request)) (= "/assets/login.js" (:uri request)))
                         {:status 200 :headers {"content-type" "text/javascript; charset=utf-8" "cache-control" "public, max-age=300" "x-content-type-options" "nosniff"}
                          :body (slurp (io/resource "public/login.js"))}

                         (and (= :get (:request-method request)) (= "/api/health/live" (:uri request)))
                         {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"live\"}"}

                         (and (= :get (:request-method request)) (= "/api/health/ready" (:uri request)))
                         (if @draining?
                           {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"draining\"}"}
                           (try
                             (let [ready (jdbc/execute-one! ds
                                                            ["SELECT to_regclass('public.realms') IS NOT NULL AS realms, to_regclass('public.realm_users') IS NOT NULL AS users, to_regclass('public.realm_sessions') IS NOT NULL AS sessions, to_regclass('public.login_attempts') IS NOT NULL AS attempts, NOT has_schema_privilege(current_user, 'public', 'CREATE') AS no_schema_create, has_table_privilege(current_user, 'public.realms', 'SELECT') AS realm_read, NOT has_table_privilege(current_user, 'public.realms', 'INSERT') AS no_realm_insert, NOT has_table_privilege(current_user, 'public.realms', 'UPDATE') AS no_realm_update, NOT has_table_privilege(current_user, 'public.realms', 'DELETE') AS no_realm_delete, has_table_privilege(current_user, 'public.realm_users', 'SELECT') AS user_read, NOT has_table_privilege(current_user, 'public.realm_users', 'INSERT') AS no_user_insert, NOT has_table_privilege(current_user, 'public.realm_users', 'UPDATE') AS no_user_update, NOT has_table_privilege(current_user, 'public.realm_users', 'DELETE') AS no_user_delete, has_table_privilege(current_user, 'public.realm_sessions', 'SELECT') AS session_read, has_table_privilege(current_user, 'public.realm_sessions', 'INSERT') AS session_insert, has_table_privilege(current_user, 'public.realm_sessions', 'UPDATE') AS session_update, has_table_privilege(current_user, 'public.realm_sessions', 'DELETE') AS session_delete, has_table_privilege(current_user, 'public.login_attempts', 'SELECT') AS attempt_read, has_table_privilege(current_user, 'public.login_attempts', 'INSERT') AS attempt_insert, has_table_privilege(current_user, 'public.login_attempts', 'UPDATE') AS attempt_update, to_regclass('public.realm_administrators') IS NOT NULL AS administrators, has_table_privilege(current_user, 'public.realm_administrators', 'SELECT') AS administrator_read, NOT has_any_column_privilege(current_user, 'public.realm_administrators', 'INSERT, UPDATE') AS no_administrator_write, NOT has_table_privilege(current_user, 'public.realm_administrators', 'DELETE') AS no_administrator_delete, NOT has_any_column_privilege(current_user, 'public.realm_users', 'INSERT, UPDATE') AS no_user_column_write, NOT has_any_column_privilege(current_user, 'public.user_admin_events', 'INSERT, UPDATE') AS no_event_write, NOT pg_has_role(current_user, 'idp_operator', 'MEMBER') AS not_operator, NOT pg_has_role(current_user, 'idp_api_owner', 'MEMBER') AS not_api_owner"]
                                                            {:builder-fn rs/as-unqualified-lower-maps})
                                   columns (jdbc/execute-one! ds
                                                              ["SELECT (SELECT count(*) = 1 FROM pg_attribute WHERE attrelid = to_regclass('public.realms') AND attname = 'session_epoch' AND NOT attisdropped) AS epoch, (SELECT count(*) = 1 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_users') AND attname = 'password_hash' AND NOT attisdropped) AS password_hash, (SELECT count(*) = 3 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_users') AND attname IN ('active', 'auth_epoch', 'suspension_protection') AND NOT attisdropped) AS user_lifecycle_columns, (SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = to_regclass('public.user_admin_events') AND attname IN ('actor_user_id', 'outcome') AND NOT attisdropped) AS event_columns, (SELECT count(*) = 3 FROM pg_attribute WHERE attrelid = to_regclass('public.realm_sessions') AND attname IN ('token_hash', 'idle_expires_at', 'absolute_expires_at') AND NOT attisdropped) AS session_columns, (SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = to_regclass('public.login_attempts') AND attname IN ('attempts', 'window_started_at') AND NOT attisdropped) AS attempt_columns, (SELECT count(*) = 1 FROM pg_constraint WHERE conrelid = to_regclass('public.realm_users') AND conname = 'realm_users_realm_id_id_unique' AND contype = 'u' AND convalidated) AS realm_user_unique, (SELECT count(*) = 1 FROM pg_constraint WHERE conrelid = to_regclass('public.realm_sessions') AND conname = 'realm_sessions_realm_user_fk' AND contype = 'f' AND convalidated) AS session_user_fk"]
                                                              {:builder-fn rs/as-unqualified-lower-maps})
                                   required (concat (vals ready)
                                                    (vals columns))]
                               (if (every? true? required)
                                 {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"ready\"}"}
                                 {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"}))
                             (catch Exception _ {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"})))

                         :else
                         (if-let [[_ id action] (re-matches #"/realms/([^/]+)/(login|session|logout)" (:uri request))]
                           (realm-handler ds origin secure? request id action)
                           (if-let [[_ id target action] (re-matches #"/realms/([^/]+)/admin/users(?:/([^/]+)(?:/(suspend|reactivate))?)?" (:uri request))]
                             (admin-handler ds origin request correlation id target action)
                             (error-page 404 "IdP" "Página não encontrada."))))
                       (catch SQLException exception
                         (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                        "source" "poc-idp.http" "event" "database_failure"
                                                        "correlation" correlation "reason" (name (db/failure-kind exception))}))
                         {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"} :body "Serviço temporariamente indisponível."})
                       (catch Exception exception
                         (let [category (if (db/idle-transaction-termination? exception)
                                          :database-unavailable
                                          (db/failure-kind exception))]
                           (cond
                             (= :authentication-overloaded (:code (ex-data exception)))
                             {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                              :body "Serviço temporariamente indisponível."}

                             (= :unsafe-database-logging (:code (ex-data exception)))
                             (do
                               (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                              "source" "poc-idp.http" "event" "delegated_write_refused"
                                                              "correlation" correlation "reason" (name (:reason (ex-data exception)))}))
                               {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                                :body "Serviço temporariamente indisponível."})

                             (not= :database category)
                             (do
                               (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                              "source" "poc-idp.http" "event" "database_failure"
                                                              "correlation" correlation "reason" (name category)}))
                               {:status 503 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                                :body "Serviço temporariamente indisponível."})

                             :else
                             (do
                               (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                                              "source" "poc-idp.http" "event" "internal_error"
                                                              "correlation" correlation}))
                               (error-page 500 "IdP" "Ocorreu um erro interno."))))))]
        (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" (if (>= (:status response) 500) "error" (if (>= (:status response) 400) "warn" "info"))
                                       "source" "poc-idp.http" "event" "http_request"
                                       "correlation" correlation "status" (:status response)
                                       "origin_match" (or (not= :post (:request-method request))
                                                          (same-origin? origin (header request "origin")))
                                       "csrf_match" (if (= :post (:request-method request))
                                                      (let [[_ realm-id route] (re-matches #"/realms/([^/]+)/(login|logout|admin)(?:/.*)?" (:uri request))]
                                                        (constant-equal? (cookie request (str "idp_csrf_" realm-id))
                                                                         (if (= "admin" route)
                                                                           (header request "x-csrf-token")
                                                                           (get-in request [:form-params "csrf"]))))
                                                      true)}))
        (assoc-in response [:headers "x-correlation-id"] correlation))))
   origin))

(defn start! [ds]
  (let [origin (System/getenv "IDP_PUBLIC_ORIGIN")
        host (or (System/getenv "IDP_HTTP_HOST") "127.0.0.1")
        port (Integer/parseInt (or (System/getenv "IDP_HTTP_PORT") "8080"))
        settings (origin-settings origin)]
    (when-not settings
      (throw (ex-info "IDP_PUBLIC_ORIGIN inválida" {:code :configuration})))
    (reset! draining? false)
    (jetty/run-jetty (handler ds (:origin settings) (:secure? settings))
                     {:host host :port port :join? false :max-threads 16 :min-threads 2
                      :configurator (fn [server]
                                      (.setStopTimeout server shutdown-grace-ms)
                                      (.insertHandler server (StatisticsHandler.)))})))

(defn begin-draining! []
  (reset! draining? true))
