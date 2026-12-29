(ns poc-idp.token-jetty-test
  "Error na troca sobre um Jetty local real (127.0.0.1, porta livre), sem banco: nem a resposta nem a saída do
  processo trazem mensagem, causa ou pilha. Valores sintéticos. Abre uma porta, por isso só roda no runner de
  integração."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.exchange :as oauth-exchange]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth.signing :as oauth-signing]
            [poc-idp.server :as server]
            [poc-idp.server.jetty :as server-jetty]
            [ring.adapter.jetty :as jetty])
  (:import [java.io ByteArrayOutputStream PrintStream PrintWriter]
           [java.net Socket URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.time Duration]
           [org.eclipse.jetty.server Server ServerConnector]
           [org.eclipse.jetty.server.handler StatisticsHandler]))

(def ^:private realm #uuid "00000000-0000-4000-8000-000000000001")
(def ^:private message "SENTINELA-mensagem")
(def ^:private cause "SENTINELA-causa")

(def ^:private form-body
  (str "grant_type=authorization_code&client_id=00000000-0000-4000-8000-0000000000aa"
       "&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb&code=codigo-sintetico&code_verifier=verifier-sintetico"))

(defn- failing [& _]
  (throw (Error. message (IllegalStateException. cause))))

(defn- send-post [port path]
  (let [request (-> (HttpRequest/newBuilder (URI. (str "http://127.0.0.1:" port path)))
                    (.timeout (Duration/ofSeconds 10))
                    (.header "content-type" "application/x-www-form-urlencoded")
                    (.POST (HttpRequest$BodyPublishers/ofString form-body))
                    (.build))
        response (.send (HttpClient/newHttpClient) request (HttpResponse$BodyHandlers/ofString))]
    {:status (.statusCode response)
     :body (.body response)
     :headers (into {} (map (fn [[header values]] [header (str/join "," values)])) (.map (.headers response)))}))

(defn- post [port]
  (send-post port (str "/realms/" realm "/token")))

(defn- raw
  "Envia texto como está e devolve tudo o que o servidor responder até fechar a conexão."
  [port ^String text]
  (with-open [socket (Socket. "127.0.0.1" (int port))]
    (.setSoTimeout socket 10000)
    (doto (.getOutputStream socket)
      (.write (.getBytes text "US-ASCII"))
      (.flush))
    (slurp (.getInputStream socket) :encoding "ISO-8859-1")))

(def ^:private local {:host "127.0.0.1" :port 0 :join? false})

(defn- serving
  "Chama (f porta) com app num Jetty local e devolve {:value retorno :output tudo o que o processo escreveu}. options
  completa as de run-jetty."
  ([app f] (serving app f {}))
  ([app f options]
   (let [output (ByteArrayOutputStream.)
         stream (PrintStream. output true "UTF-8")
         writer (PrintWriter. stream true)
         previous-out System/out
         previous-err System/err]
     (try
       (System/setOut stream)
       (System/setErr stream)
       ;; As threads do Jetty não herdam bindings: só a raiz de *out* e *err* as alcança.
       (with-redefs [*out* writer
                     *err* writer]
         (let [^Server server (jetty/run-jetty app (merge local options))]
           (try
             (let [value (f (.getLocalPort ^ServerConnector (first (.getConnectors server))))]
               (.flush writer)
               {:value value :output (.toString output "UTF-8")})
             (finally
               (.stop server)))))
       (finally
         (System/setOut previous-out)
         (System/setErr previous-err))))))

(defn- exposed? [text]
  (boolean (some #(str/includes? text %) [message cause "java.lang." "\tat "])))

(deftest an-error-in-the-exchange-never-reaches-the-jetty-error-page
  (doseq [[label redefined] [["no assinador" {#'oauth-signing/signer failing}]
                             ["na troca" {#'oauth-signing/signer (fn [& _] ::issue)
                                          #'oauth-exchange/exchange! failing}]]]
    (testing label
      (with-redefs-fn redefined
        (fn []
          (let [app (server/handler nil "https://idp.example.test" true ::keys)
                {:keys [value output]} (serving app (fn [port] [(post port) (post port)]))]
            (doseq [response value]
              (is (= 503 (:status response)))
              (is (= {"error" "temporarily_unavailable"} (json/read-str (:body response))))
              (is (= "application/json" (get (:headers response) "content-type")))
              (is (= "no-store" (get (:headers response) "cache-control")))
              (is (get (:headers response) "x-correlation-id"))
              (is (not (exposed? (str (:headers response) (:body response))))))
            (is (not (exposed? output)))
            (let [failures (->> (str/split-lines output)
                                (filter #(str/includes? % "\"token_failure\""))
                                (map json/read-str))]
              (is (= (map #(get (:headers %) "x-correlation-id") value)
                     (map #(get % "correlation") failures))))))))))
;; --- página de erro de start! ------------------------------------------------

(def ^:private fatal-message "SENTINELA-fatal-mensagem")
(def ^:private fatal-cause "SENTINELA-fatal-causa")
(def ^:private fatal-uri "SENTINELA-fatal-uri")

(def ^:private as-start {:configurator @#'server-jetty/configure-jetty!})

(defn- fatal [& _]
  (throw (InternalError. ^String fatal-message (IllegalStateException. ^String fatal-cause))))

(defn- detailed? [text]
  (boolean (some #(str/includes? text %)
                 [fatal-message fatal-cause fatal-uri "InternalError" "IllegalState" "java.lang." "\tat " "/realms/"])))

(defn- generic-answer
  "As asserções comparam booleanos: uma falha não imprime o corpo, os cabeçalhos nem a saída."
  [{:keys [value output]}]
  (is (= 500 (:status value)))
  (is (true? (= "Erro interno." (:body value))))
  (is (= "text/plain;charset=utf-8" (some-> (get (:headers value) "content-type") str/lower-case)))
  (is (= "no-store" (get (:headers value) "cache-control")))
  (is (false? (detailed? (str (:headers value) (:body value)))))
  (is (false? (detailed? output))))

(deftest a-jvm-error-leaves-the-application-and-the-server-answers-nothing-about-it
  (testing "da troca, pela entrada e pelo servidor"
    (with-redefs-fn {#'oauth-signing/signer (fn [& _] ::issue)
                     #'oauth-exchange/exchange! fatal}
      (fn []
        (let [app (server/handler nil "https://idp.example.test" true ::keys)]
          (generic-answer (serving app post as-start))))))
  (testing "de um handler qualquer, com sentinela na URI"
    (generic-answer (serving fatal #(send-post % (str "/" fatal-uri "?q=" fatal-uri)) as-start))))

;; O controle positivo manda esta mesma requisição sem o configurador e procura o mesmo diagnóstico.
(def ^:private bad-request
  (str "GET /" fatal-uri " HTTP/1.1\r\nHost: localhost\r\nContent-Length: " fatal-message "\r\n\r\n"))

(def ^:private parser-diagnostic "Invalid Content-Length Value")

(defn- parse-answer
  "Separa a resposta crua em linha de status, cabeçalhos (nome em minúsculas, todos os valores) e corpo."
  [^String text]
  (let [[head body] (str/split text #"\r\n\r\n" 2)
        [status-line & fields] (str/split-lines head)]
    {:status-line status-line
     :headers (reduce (fn [headers field]
                        (let [[header value] (str/split field #":\s*" 2)]
                          (update headers (str/lower-case header) (fnil conj []) value)))
                      {}
                      fields)
     :body body}))

(deftest a-malformed-request-gets-the-same-fixed-body
  (let [{:keys [value output]} (serving fatal #(raw % bad-request) as-start)
        {:keys [status-line headers body]} (parse-answer value)]
    (is (true? (str/starts-with? status-line "HTTP/1.1 400 ")))
    (is (true? (= ["no-store"] (get headers "cache-control"))))
    (is (true? (= ["text/plain;charset=utf-8"] (get headers "content-type"))))
    (is (true? (= "Erro interno." body)))
    (is (false? (str/includes? value parser-diagnostic)))
    (is (false? (str/includes? output parser-diagnostic)))
    (is (false? (str/includes? value "reason")))
    (is (false? (detailed? value)))
    (is (false? (detailed? output)))))

(deftest the-configurator-keeps-the-application-answers-and-the-draining
  (let [app (fn [_] {:status 503 :headers {"content-type" "application/json"} :body "{\"status\":\"draining\"}"})
        {:keys [value]} (serving app post as-start)
        ^Server started (jetty/run-jetty app (merge local as-start))]
    (try
      (is (= 503 (:status value)))
      (is (= "{\"status\":\"draining\"}" (:body value)))
      (is (= 5000 (.getStopTimeout started)))
      (is (instance? StatisticsHandler (.getHandler started)))
      (finally
        (.stop started)))))

;; --- uso do configurador por start! ------------------------------------------

(defn- lowercase-post
  "Pedido cru, sem corpo, com o método em minúsculas na rota <route> do realm."
  [route]
  (str "post /realms/" realm "/" route " HTTP/1.1\r\n"
       "Host: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))

(deftest a-lowercase-post-on-the-token-reaches-ring-under-the-configurator
  ;; As rotas com guarda são o controle: no mesmo servidor, a mesma caixa para no Jetty.
  (let [reached (atom [])
        app (fn [{:keys [request-method uri]}]
              (swap! reached conj [request-method uri])
              {:status 200 :headers {"content-type" "text/plain"} :body "ring"})
        routes ["token" "introspect" "userinfo" "end-session"]
        {:keys [value]} (serving app
                                 (fn [port] (mapv #(parse-answer (raw port (lowercase-post %))) routes))
                                 as-start)]
    (is (= ["HTTP/1.1 200" "HTTP/1.1 404" "HTTP/1.1 404" "HTTP/1.1 404"]
           (map #(subs (:status-line %) 0 12) value)))
    (is (= [[:post (str "/realms/" realm "/token")]] @reached))))

(defn- starting
  "server/start! sem servidor real: origem fixa, logout desligado, e trocados a carga das chaves e run-jetty."
  [load-keys run-jetty]
  (with-redefs-fn {#'server/origin-settings (fn [_] {:origin "https://idp.example.test" :secure? true})
                   #'server/load-signing-keys load-keys
                   #'logout-proof/proof-key (fn [_] nil)
                   #'jetty/run-jetty run-jetty}
    (fn [] (server/start! nil))))

(deftest start-hands-run-jetty-its-options-and-returns-what-it-returns
  (let [calls (atom [])
        started (Object.)
        returned (starting (fn [_ _] nil)
                           (fn [handler options]
                             (swap! calls conj [(fn? handler) options])
                             started))]
    (is (identical? started returned))
    (is (= [[true {:host (or (System/getenv "IDP_HTTP_HOST") "127.0.0.1")
                   :port (Integer/parseInt (or (System/getenv "IDP_HTTP_PORT") "8080"))
                   :join? false
                   :max-threads 16
                   :min-threads 2
                   :configurator (:configurator as-start)}]]
           @calls))))

(deftest a-refused-signing-key-stops-start-before-run-jetty
  (let [load-signing-keys @#'server/load-signing-keys
        calls (atom 0)
        ;; A recusa é a de verdade, como com IDP_SIGNING_KEYS_DIR declarada vazia.
        refusal (try
                  (starting (fn [_ origin] (load-signing-keys "" origin))
                            (fn [_ _] (swap! calls inc)))
                  nil
                  (catch clojure.lang.ExceptionInfo exception (ex-data exception)))]
    (is (= {:code :configuration} refusal))
    (is (zero? @calls))))
