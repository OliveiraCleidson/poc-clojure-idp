(ns poc-idp.server
  "Composição HTTP e ciclo de vida: Ring, despacho por rota, tratamento de falha, log do pedido, subida e drenagem."
  (:require [clojure.string :as str]
            [clojure.java.io :as io]
            [clojure.data.json :as json]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.oauth.discovery :as oauth-discovery]
            [poc-idp.oauth.exchange :as oauth-exchange]
            [poc-idp.oauth.introspection :as oauth-introspection]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth.request :as oauth-request]
            [poc-idp.oauth.signing :as oauth-signing]
            [poc-idp.oauth.userinfo :as oauth-userinfo]
            [poc-idp.realms :as realms]
            [poc-idp.server.admin-endpoint :as admin-endpoint]
            [poc-idp.server.authorization-endpoint :as authorization-endpoint]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.grants-endpoint :as grants-endpoint]
            [poc-idp.server.input :as input]
            [poc-idp.server.installation-endpoint :as installation-endpoint]
            [poc-idp.server.introspection-endpoint :as introspection-endpoint]
            [poc-idp.server.invitation-endpoint :as invitation-endpoint]
            [poc-idp.server.jetty :as server-jetty]
            [poc-idp.server.logout-endpoint :as logout-endpoint]
            [poc-idp.server.management-endpoint :as management-endpoint]
            [poc-idp.server.mfa-endpoint :as mfa-endpoint]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.recovery-endpoint :as recovery-endpoint]
            [poc-idp.server.routes :as routes]
            [poc-idp.server.session-endpoint :as session-endpoint]
            [poc-idp.server.token-endpoint :as token-endpoint]
            [poc-idp.server.userinfo-endpoint :as userinfo-endpoint]
            [ring.middleware.params :refer [params-request]])
  (:import [java.io ByteArrayInputStream InputStream UnsupportedEncodingException]
           [java.sql SQLException]
           [java.time Clock Instant]
           [java.net URI]
           [java.util UUID]))

(def ^:private draining? (atom false))
(def ^:private max-request-body-bytes 8192)

(defn- same-origin? [expected actual]
  (try
    (let [expected-uri (URI. expected)
          actual-uri (URI. actual)
          effective-port (fn [uri]
                           (if (neg? (.getPort uri))
                             (if (= "https" (input/lower-root (.getScheme uri))) 443 80)
                             (.getPort uri)))]
      (and (.getHost actual-uri)
           (nil? (.getUserInfo actual-uri))
           (or (empty? (.getRawPath actual-uri)) (= "/" (.getRawPath actual-uri)))
           (nil? (.getRawQuery actual-uri))
           (nil? (.getRawFragment actual-uri))
           (= (input/lower-root (.getScheme expected-uri)) (input/lower-root (.getScheme actual-uri)))
           (= (input/lower-root (.getHost expected-uri)) (input/lower-root (.getHost actual-uri)))
           (= (effective-port expected-uri) (effective-port actual-uri))))
    (catch Exception _ false)))

(defn valid-origin? [origin]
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

(defn- load-signing-keys
  "As chaves de directory (IDP_SIGNING_KEYS_DIR), lidas só na subida; nil sem a variável. Declarada, ainda que vazia,
  exige origem HTTPS de emissor e chaves válidas, senão o servidor não sobe. A recusa não leva caminho nem causa."
  [directory origin]
  (when directory
    (or (when (oauth-request/issuer origin (UUID. 0 0))
          (try (oauth-signing/load-keys directory)
               (catch Exception _ nil)))
        (throw (ex-info "Configuração de assinatura inválida" {:code :configuration})))))

(defn- realm-signer
  "O issue! do realm, ou nil sem chaves carregadas ou sem chave deste realm: a troca responde 503 sem consumir."
  [signing-keys origin realm-id]
  (when signing-keys
    (try (oauth-signing/signer signing-keys origin realm-id)
         (catch clojure.lang.ExceptionInfo exception
           (when-not (= :signer-unavailable (:code (ex-data exception)))
             (throw exception))))))

(defn- wrap-request-body-limit [handler origin]
  (fn [request]
    ;; A troca, a introspecção e o UserInfo aplicam o próprio limite, para recusar em JSON. O logout também, porque sem
    ;; configuração ou método válidos responde sem ler o corpo.
    (if (and (instance? InputStream (:body request))
             (not (routes/reads-own-body? request)))
      (let [bytes (.readNBytes ^InputStream (:body request) (inc max-request-body-bytes))]
        (if (> (alength bytes) max-request-body-bytes)
          (let [correlation (str (java.util.UUID/randomUUID))
                response {:status 413 :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
                          :body "A solicitação é grande demais."}]
            (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "warn"
                                           "source" "poc-idp.http" "event" "http_request"
                                           "correlation" correlation "status" 413
                                           "origin_match" (or (not= :post (:request-method request))
                                                              (same-origin? origin (input/header request "origin")))
                                           "csrf_match" (when-not (routes/oversize-csrf-match-omitted? request)
                                                          (not= :post (:request-method request)))}))
            (assoc-in response [:headers "x-correlation-id"] correlation))
          (handler (assoc request :body (ByteArrayInputStream. bytes)))))
      (handler request))))

(defn- unreadable-form
  "A recusa do corpo que a rota não lê, registrada como um pedido."
  [origin request]
  (let [correlation (str (java.util.UUID/randomUUID))]
    (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "warn"
                                   "source" "poc-idp.http" "event" "http_request"
                                   "correlation" correlation "status" 400
                                   "origin_match" (or (not= :post (:request-method request))
                                                      (same-origin? origin (input/header request "origin")))
                                   "csrf_match" (not= :post (:request-method request))}))
    {:status 400
     :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store" "x-correlation-id" correlation}
     :body "Requisição inválida."}))

(defn- wrap-form-params
  "wrap-params, com o charset que a JVM não lê respondido como erro do cliente. Só a leitura fica no try: o que o
  handler lançar segue o tratamento de sempre."
  [handler origin]
  (fn [request]
    (if-let [parsed (try (params-request request)
                         (catch UnsupportedEncodingException _ nil))]
      (handler parsed)
      (unreadable-form origin request))))

(defn- wrap-login-form
  "O login comum não passa por wrap-params, cujo codec descarta o par mal codificado e faria um código sumir: o corpo é
  lido uma vez, estrito. Formulário em charset que não é UTF-8 é recusado aqui; mal formado ou com nome repetido chega
  ao handler com :form-params nil; outro tipo de corpo não traz campo nenhum."
  [handler origin]
  (fn [request]
    (cond
      (input/utf8-form-type? request) (handler (assoc request :form-params (input/read-fields request)))
      (some-> (input/header request "content-type") input/lower-root
              (str/starts-with? "application/x-www-form-urlencoded")) (unreadable-form origin request)
      :else (handler (assoc request :form-params {})))))

(defn handler
  "signing-keys é o retorno de signing/load-keys; sem ele a troca do código, a introspecção e o UserInfo ficam
  indisponíveis e a leitura pública responde 404. logout-key é o retorno de logout-proof/proof-key; sem ela, ou sem
  emissor HTTPS, as rotas do end-session respondem 404 e a descoberta não as anuncia. assertion-ds é o pool já conferido
  de poc-idp.assertion-pool/open!, entregue só à rota de token; com ele a descoberta anuncia private_key_jwt. nil, ou o
  próprio ds, que a rota de token recusa, deixa a autenticação por chave desligada e sem anúncio. verifier é o mapa já
  conferido de poc-idp.mfa-pool/open!, entregue só aos dois logins, às telas deles e à rota do fator; sem ele, o
  segundo fator fica desligado. A rota /realms/<uuid>/mfa exige ainda secure? e origem pública HTTPS. clock é o
  java.time.Clock do código, por padrão o UTC do sistema. Quem abriu o pool continua responsável por fechá-lo."
  [ds origin secure? & [signing-keys logout-key assertion-ds verifier ^Clock clock]]
  (let [announce-assertion? (boolean (and assertion-ds (not (identical? ds assertion-ds))))
        factor (when verifier
                 (let [^Clock clock (or clock (Clock/systemUTC))]
                   {:verifier verifier :clock #(.millis clock)}))
        enrollment (when (and verifier secure? (oauth-request/issuer origin (UUID. 0 0)))
                     {:verifier verifier :clock (or clock (Clock/systemUTC))})
        dispatch
        (fn [request]
          (let [correlation (str (java.util.UUID/randomUUID))
                ;; Montado a cada pedido: os endpoints veem o que os vars valem agora.
                web {:ds ds :origin origin :secure? secure? :same-origin? same-origin?}
                ;; Aqui o verificador vai ao login comum e às telas de login do pedido; a rota do fator o recebe por enrollment.
                login-web (cond-> web factor (assoc :factor factor))
                response (try
                           (cond
                             (routes/management-route request)
                             (management-endpoint/handle web (routes/management-route request) request correlation)

                             (routes/installation-rename-route request)
                             (installation-endpoint/handle web (routes/installation-rename-route request) request
                                                           correlation)

                             (routes/authorization-start-realm request)
                             (authorization-endpoint/start web (routes/authorization-start-realm request) request)

                             ;; Sem cookie e sem wrap-params: quem autoriza é o código com o code_verifier.
                             (routes/token-realm request)
                             (token-endpoint/handle (cond-> {:ds ds :origin origin
                                                             :signer-for (partial realm-signer signing-keys origin)
                                                             :exchange! oauth-exchange/exchange! :same-origin? same-origin?
                                                             :form-type? input/utf8-form-type?
                                                             :max-body-bytes max-request-body-bytes}
                                                      assertion-ds (assoc :assertion-ds assertion-ds))
                                                    (routes/token-realm request) request correlation)

                             ;; Sem cookie e sem wrap-params: a API que pergunta se autentica pelo Basic.
                             (routes/introspection-realm request)
                             (introspection-endpoint/handle {:ds ds :origin origin :signing-keys signing-keys
                                                             :introspect! oauth-introspection/introspect!
                                                             :form-type? input/utf8-form-type?}
                                                            (routes/introspection-realm request) request)

                             ;; Sem cookie e sem wrap-params: quem autoriza é o access token no Bearer.
                             (routes/userinfo-realm request)
                             (userinfo-endpoint/handle {:ds ds :origin origin :signing-keys signing-keys
                                                        :userinfo! oauth-userinfo/userinfo!}
                                                       (routes/userinfo-realm request) request)

                             ;; Sem wrap-params: o logout lê query e corpo por conta própria, com decodificação estrita.
                             (routes/logout-route request)
                             (logout-endpoint/handle
                              {:ds ds :origin origin :secure? secure? :signing-keys signing-keys :proof-key logout-key
                               :realm realms/find-by-id :session auth/logout-session
                               :end-session! auth/end-logout-session! :page pages/native-page :refusal pages/native-refusal
                               :redirect pages/redirect :escape pages/escape-html
                               :cookie-state cookies/cookie-state
                               :form (partial input/exact-form same-origin?)
                               :form-type? input/utf8-form-type? :same-origin? same-origin?
                               :max-body-bytes max-request-body-bytes
                               :csrf-cookie cookies/csrf-cookie :new-token cookies/new-token
                               :constant-equal? input/constant-equal?}
                              (routes/logout-route request) request)

                             (routes/discovery-route request)
                             (let [[realm-id endpoint] (routes/discovery-route request)]
                               ;; Sem chave nem asserção a chamada é a de sempre; o sexto argumento anuncia o logout e o
                               ;; sétimo, a autenticação por chave.
                               (apply oauth-discovery/response ds signing-keys origin realm-id endpoint
                                      (cond announce-assertion? [(some? logout-key) true]
                                            logout-key [true])))

                             (routes/authorization-route (:uri request))
                             (let [[_ _ action :as route] (routes/authorization-route (:uri request))]
                               (authorization-endpoint/handle (if (= "decision" action) web login-web)
                                                              route request correlation))

                             (routes/grants-route (:uri request))
                             (grants-endpoint/handle web (routes/grants-route (:uri request)) request correlation)

                             (and enrollment (routes/mfa-realm (:uri request)))
                             (mfa-endpoint/handle (merge web enrollment) (routes/mfa-realm (:uri request)) request
                                                  correlation)

                             (= :login-script (routes/fixed-get request))
                             {:status 200 :headers {"content-type" "text/javascript; charset=utf-8" "cache-control" "public, max-age=300" "x-content-type-options" "nosniff"}
                              :body (slurp (io/resource "public/login.js"))}

                             (= :live (routes/fixed-get request))
                             {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"live\"}"}

                             (= :ready (routes/fixed-get request))
                             (if @draining?
                               {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"draining\"}"}
                               (try
                                 (if (db/ready? ds)
                                   {:status 200 :headers {"content-type" "application/json"} :body "{\"status\":\"ready\"}"}
                                   {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"})
                                 (catch Exception _ {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"unready\"}"})))

                             :else
                             (if-let [[id action] (routes/realm-action (:uri request))]
                               (if (routes/recovery-action? action)
                                 (recovery-endpoint/handle web request correlation id action)
                                 (session-endpoint/handle (if (= "login" action)
                                                            (cond-> login-web enrollment (assoc :enrollment? true))
                                                            web)
                                                          request correlation id action))
                               (if-let [[id target action] (routes/admin-route (:uri request))]
                                 (admin-endpoint/handle web request correlation id target action)
                                 (if-let [[id invitation] (routes/invitation-route (:uri request))]
                                   (invitation-endpoint/handle web request correlation id invitation)
                                   (pages/error-page 404 "IdP" "Página não encontrada.")))))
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
                                 ;; Fator ilegível ou verificador mal configurado também são indisponibilidade, e nada
                                 ;; da causa vai ao log.
                                 (#{:authentication-overloaded :factor-unreadable :mfa-configuration}
                                  (:code (ex-data exception)))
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
                                   (pages/error-page 500 "IdP" "Ocorreu um erro interno."))))))]
            (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" (if (>= (:status response) 500) "error" (if (>= (:status response) 400) "warn" "info"))
                                           "source" "poc-idp.http" "event" "http_request"
                                           "correlation" correlation "status" (:status response)
                                           "origin_match" (or (not= :post (:request-method request))
                                                              (same-origin? origin (input/header request "origin")))
                                           "csrf_match" (when-not (routes/csrf-match-omitted? request)
                                                          (if (= :post (:request-method request))
                                                            (let [[realm-id route] (routes/mutation-route (:uri request))]
                                                              (input/constant-equal?
                                                               (cookies/cookie request (str "idp_csrf_" realm-id))
                                                               (if (#{"admin" "invitations"} route)
                                                                 (input/header request "x-csrf-token")
                                                                 (get-in request [:form-params "csrf"]))))
                                                            true))}))
            (assoc-in response [:headers "x-correlation-id"] correlation)))
        parsed (wrap-form-params dispatch origin)
        login (wrap-login-form dispatch origin)]
    (wrap-request-body-limit
     (fn [request]
       ;; As rotas do pedido, a troca, a introspecção, o UserInfo e o logout leem query e corpo por conta própria, com
       ;; decodificação estrita. O POST do login comum também lê o corpo assim.
       (cond
         (routes/reads-own-form? request) (dispatch request)
         (routes/password-login? request) (login request)
         :else (parsed request)))
     origin)))

(defn stop!
  "Para o servidor devolvido por start!."
  [instance]
  (server-jetty/stop! instance))

(defn join!
  "Espera o servidor devolvido por start! terminar."
  [instance]
  (server-jetty/join! instance))

;; A asserção usa o emissor do realm como audiência: ligada, a origem pública precisa ser HTTPS.
(defn- usable-origin? [settings assertion-ds verifier]
  (boolean (and settings
                (or (and (nil? assertion-ds) (nil? verifier))
                    (oauth-request/issuer (:origin settings) (UUID. 0 0))))))

(defn start!
  "Sobe o servidor. Quem abriu os pools continua responsável por fechá-los."
  [ds & [assertion-ds verifier]]
  (let [origin (System/getenv "IDP_PUBLIC_ORIGIN")
        host (or (System/getenv "IDP_HTTP_HOST") "127.0.0.1")
        port (Integer/parseInt (or (System/getenv "IDP_HTTP_PORT") "8080"))
        settings (origin-settings origin)]
    (when-not (usable-origin? settings assertion-ds verifier)
      (throw (ex-info "IDP_PUBLIC_ORIGIN inválida" {:code :configuration})))
    (reset! draining? false)
    ;; Os argumentos são avaliados antes de serve: chave recusada não expõe o servidor.
    (server-jetty/serve (handler ds (:origin settings) (:secure? settings)
                                 (load-signing-keys (System/getenv "IDP_SIGNING_KEYS_DIR") (:origin settings))
                                 (logout-proof/proof-key (System/getenv "IDP_LOGOUT_PROOF_KEY"))
                                 assertion-ds verifier)
                        host port)))

(defn begin-draining! []
  (reset! draining? true))
