(ns poc-idp.server.jetty
  "Único uso direto do Jetty: subida, configurador, página de erro, guardas de método antes do Ring e parada."
  (:require [poc-idp.server.routes :as routes]
            [ring.adapter.jetty :as jetty])
  (:import [jakarta.servlet.http HttpServletRequest HttpServletResponse]
           [org.eclipse.jetty.http HttpFields$Mutable HttpHeader]
           [org.eclipse.jetty.server Request Server]
           [org.eclipse.jetty.server.handler ErrorHandler HandlerWrapper StatisticsHandler]
           [java.nio ByteBuffer]
           [java.util Locale]))

(def ^:private shutdown-grace-ms 5000)

(def ^:private container-error-type "text/plain;charset=utf-8")

(def ^:private container-error-body (.getBytes "Erro interno." "UTF-8"))

(defn- generic-error-handler
  "A página de erro do Jetty, para o que escapa da aplicação e para requisição malformada: corpo fixo, sem mensagem,
  causa, URI, detalhe nem pilha. O status é o que o Jetty já escolheu."
  []
  (proxy [ErrorHandler] []
    (handle [_target ^Request base-request _request ^HttpServletResponse response]
      (.setHeader response "cache-control" "no-store")
      (.setContentType response container-error-type)
      (.write (.getOutputStream response) ^bytes container-error-body)
      (.setHandled base-request true))
    (badMessageError [_status _reason ^HttpFields$Mutable fields]
      (.put fields HttpHeader/CACHE_CONTROL "no-store")
      (.put fields HttpHeader/CONTENT_TYPE ^String container-error-type)
      (ByteBuffer/wrap container-error-body))))

(defn- recased-introspection-post?
  "Método que não é o POST literal, mas que o Ring, ao passá-lo a minúsculas, entregaria como :post à introspecção. O
  caminho é o cru, o mesmo :uri que o Ring monta."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not= "POST" method)
         (= "post" (.toLowerCase method Locale/ENGLISH))
         (some? (routes/introspection-realm {:request-method :post :uri (.getRequestURI request)})))))

(defn- recased-userinfo-method?
  "Como recased-introspection-post?, para o UserInfo: só GET e POST literais chegam a ele."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not (contains? #{"GET" "POST"} method))
         (some? (routes/userinfo-realm {:request-method (keyword (.toLowerCase method Locale/ENGLISH))
                                        :uri (.getRequestURI request)})))))

(defn- recased-logout-method?
  "Como recased-introspection-post?, para os caminhos do logout: só GET e POST literais chegam a eles."
  [^HttpServletRequest request]
  (let [method (.getMethod request)]
    (and (not (contains? #{"GET" "POST"} method))
         (contains? #{"get" "post"} (.toLowerCase method Locale/ENGLISH))
         (some? (routes/logout-route {:uri (.getRequestURI request)})))))

(defn- method-guard
  "Recusa o pedido que recased? aceitar com 404 vazio, sem ler o corpo. O resto segue para o handler seguinte."
  [recased?]
  (proxy [HandlerWrapper] []
    (handle [target ^Request base-request ^HttpServletRequest request ^HttpServletResponse response]
      (if (recased? request)
        (do (.setStatus response 404)
            (.setHeader response "cache-control" "no-store")
            (.setHandled base-request true))
        ;; Sem proxy-super, que não é seguro entre threads: um pedido concorrente passaria sem a recusa.
        (.handle (.getHandler ^HandlerWrapper this) target base-request request response)))))

(defn- introspection-method-guard
  "A guarda do recased-introspection-post?."
  []
  (method-guard recased-introspection-post?))

(defn- configure-jetty!
  "Ajustes do Jetty de start!: página de erro genérica, recusa dos métodos em outra caixa na introspecção, no UserInfo
  e no logout e drenagem."
  [^Server server]
  (.setErrorHandler server (generic-error-handler))
  (.setStopTimeout server shutdown-grace-ms)
  ;; insertHandler põe logo abaixo do servidor: o StatisticsHandler, por último, fica por fora e conta a recusa.
  (.insertHandler server (introspection-method-guard))
  (.insertHandler server (method-guard recased-userinfo-method?))
  (.insertHandler server (method-guard recased-logout-method?))
  (.insertHandler server (StatisticsHandler.)))

(defn serve
  "Sobe app sem prender a thread que chama, com o configurador de start!. Devolve o servidor."
  [app host port]
  (jetty/run-jetty app {:host host :port port :join? false :max-threads 16 :min-threads 2
                        :configurator configure-jetty!}))

(defn stop!
  "Para o servidor devolvido por serve, dentro do prazo de drenagem do configurador."
  [^Server server]
  (.stop server))

(defn join!
  "Prende a thread que chama até o servidor devolvido por serve terminar."
  [^Server server]
  (.join server))
