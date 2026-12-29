(ns poc-idp.oauth-introspection-jetty-test
  "POST /realms/<uuid>/introspect sobre um Jetty local real (127.0.0.1, porta livre), montado como o de start!, sem
  banco: o que só o fio mostra (método, query, cabeçalhos repetidos, corpo sem tamanho) e nenhuma resposta ou saída do
  processo repete o que veio no pedido ou na falha. Só a decisão é trocada. Valores sintéticos. Abre uma porta, por
  isso só roda no runner de integração."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.introspection :as oauth-introspection]
            [poc-idp.server :as server]
            [poc-idp.server.jetty :as server-jetty]
            [ring.adapter.jetty :as jetty])
  (:import [java.io ByteArrayOutputStream PrintStream PrintWriter]
           [java.net Socket SocketTimeoutException]
           [java.security MessageDigest]
           [java.util Arrays Base64]
           [java.util.zip GZIPOutputStream]
           [org.eclipse.jetty.server Server ServerConnector]
           [org.eclipse.jetty.util.thread QueuedThreadPool]))

(def ^:private realm #uuid "abcdefab-0000-4000-8000-00000000000a")
(def ^:private resource #uuid "aaaaaaaa-0000-4000-8000-0000000000bb")
(def ^:private origin "https://idp.example.test")
(def ^:private path (str "/realms/" realm "/introspect"))

;; 43 caracteres, na forma do segredo emitido.
(def ^:private secret (str "SENTINELA-segredo-" (apply str (repeat 24 "x")) "A"))

(defn- base64 [^String text]
  (.encodeToString (Base64/getEncoder) (.getBytes text "US-ASCII")))

(def ^:private token68 (base64 (str resource ":" secret)))
(def ^:private basic (str "Basic " token68))
(def ^:private token "SENTINELA-token")
(def ^:private token-body (str "token=" token))
(def ^:private form-type "application/x-www-form-urlencoded")

(def ^:private message-sentinel "SENTINELA-mensagem")
(def ^:private cause-sentinel "SENTINELA-causa")

(def ^:private active [200 {"active" true}])
(def ^:private inactive [200 {"active" false}])
(def ^:private invalid-request [400 {"error" "invalid_request"}])
(def ^:private too-large [413 {"error" "invalid_request"}])
(def ^:private invalid-client [401 {"error" "invalid_client"}])
(def ^:private unavailable [503 {"error" "temporarily_unavailable"}])

;; --- relatório sem valores --------------------------------------------------

;; De uma falha só saem o rótulo e, numa exceção, a classe: nunca cabeçalho, corpo, log, argumento ou segredo.

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- class-name [^Throwable failure]
  (.getSimpleName (class failure)))

(defmacro ^:private safely [& body]
  `(try ~@body
        (catch Throwable failure#
          (is false (str "exceção inesperada " (class-name failure#))))))

(defn- wait-for
  "true quando (ready?) passa a valer, false se o prazo de 5 s vence."
  [ready?]
  (let [deadline (+ (System/nanoTime) 5000000000)]
    (loop []
      (cond
        (ready?) true
        (< deadline (System/nanoTime)) false
        :else (do (Thread/sleep 10) (recur))))))

;; --- o que vai pelo fio -----------------------------------------------------

(defn- request-text
  "O texto HTTP do pedido admissível com as trocas: :method, :target, :body, :set {nome valor-ou-nil} e
  :add [[nome valor]]. Sem trocas, é o pedido que chega à decisão."
  [{:keys [method target body] :or {method "POST" target path body token-body} replaced :set added :add}]
  (let [headers (merge {"Host" "localhost" "Content-Type" form-type "Authorization" basic
                        "Content-Length" (str (count body)) "Connection" "close"}
                       replaced)]
    (str method " " target " HTTP/1.1\r\n"
         (str/join (for [[header value] (concat headers added) :when value]
                     (str header ": " value "\r\n")))
         "\r\n"
         body)))

(defn- chunked
  "O corpo em pedaços, sem o último pedaço vazio: sozinho, o pedido fica incompleto."
  [body]
  (str/join (for [part (partition-all 16000 body)]
              (str (Integer/toHexString (count part)) "\r\n" (str/join part) "\r\n"))))

(def ^:private last-chunk "0\r\n\r\n")

(def ^:private chunked-headers {"Content-Length" nil "Transfer-Encoding" "chunked"})

;; Anuncia 100 bytes e manda um só. Sem nenhum, o Jetty nem despacha (delayDispatchUntilContent).
(defn- withheld [change]
  (-> change (assoc :body "t") (assoc-in [:set "Content-Length"] "100")))

(defn- gzipped
  "Os bytes gzip do texto, um caractere por byte."
  [^String text]
  (let [output (ByteArrayOutputStream.)]
    (with-open [gzip (GZIPOutputStream. output)]
      (.write gzip (.getBytes text "US-ASCII")))
    (.toString output "ISO-8859-1")))

(defn- sized
  "Um formulário válido com exatamente n bytes."
  [n]
  (str "token=" (apply str (repeat (- n 6) "a"))))

(defn- send-text [^Socket socket ^String text]
  (doto (.getOutputStream socket)
    (.write (.getBytes text "ISO-8859-1"))
    (.flush)))

(defn- parse-answer
  "Status, cabeçalhos (nome em minúsculas, todos os valores) e corpo; status nil se nada veio."
  [^String text]
  (let [[head body] (str/split text #"\r\n\r\n" 2)
        [status-line & fields] (str/split-lines head)]
    {:status (some-> (second (re-matches #"HTTP/1\.1 (\d{3}).*" (str status-line))) parse-long)
     :headers (reduce (fn [headers field]
                        (let [[header value] (str/split field #":\s*" 2)]
                          (update headers (str/lower-case header) (fnil conj []) value)))
                      {}
                      fields)
     :body (or body "")}))

(defn- read-answer [^Socket socket]
  (parse-answer (slurp (.getInputStream socket) :encoding "ISO-8859-1")))

(defn- connect ^Socket [port]
  (doto (Socket. "127.0.0.1" (int port))
    (.setSoTimeout 10000)))

(defn- answer
  "Envia o texto como está e devolve o que o servidor responder até fechar a conexão."
  [port text]
  (with-open [socket (connect port)]
    (send-text socket text)
    (read-answer socket)))

;; --- o servidor -------------------------------------------------------------

(defn- echoed?
  "Algo do pedido ou da falha aparece no texto."
  [text]
  (boolean (some #(str/includes? text %) ["SENTINELA" token68 (str resource) "java.lang." "\tat "])))

(def ^:private local {:host "127.0.0.1" :port 0 :join? false :configurator @#'server-jetty/configure-jetty!})

(defn- attempt
  "Roda f com a porta e para o servidor, falhe o que falhar. Devolve :value, ou a classe em :failure, e a classe de um
  erro da parada em :stop-failure."
  [^Server server f]
  (let [result (try {:value (f (.getLocalPort ^ServerConnector (first (.getConnectors server))))}
                    (catch Throwable failure {:failure (class-name failure)}))
        stopped (try (.stop server)
                     {}
                     (catch Throwable failure {:stop-failure (class-name failure)}))]
    (merge result stopped)))

(defn- serving
  "Chama (f porta) com app num Jetty local e devolve {:value retorno :output tudo o que o processo escreveu, da subida
  ao fim da parada}. A saída é restaurada e conferida mesmo que f ou a parada falhem. Sem started, falha de f reprova;
  com ele, que recebe o Server, a classe volta em :failure para quem a esperava."
  ([app f]
   (let [{:keys [failure] :as result} (serving app f (atom nil))]
     (check (str "o cliente falhou: " failure) (nil? failure))
     result))
  ([app f started]
   (let [output (ByteArrayOutputStream.)
         stream (PrintStream. output true "UTF-8")
         writer (PrintWriter. stream true)
         previous-out System/out
         previous-err System/err
         result (try
                  (System/setOut stream)
                  (System/setErr stream)
                  ;; As threads do Jetty não herdam bindings: só a raiz de *out* e *err* as alcança.
                  (with-redefs [*out* writer
                                *err* writer]
                    (let [server (jetty/run-jetty app local)]
                      (reset! started server)
                      (attempt server f)))
                  (finally
                    (System/setOut previous-out)
                    (System/setErr previous-err)))
         ;; Lida só depois da parada: o que ela escrever também conta.
         text (do (.flush writer)
                  (.toString output "UTF-8"))]
     (check (str "a parada falhou: " (:stop-failure result)) (nil? (:stop-failure result)))
     (check "nada do pedido ou da falha na saída, parada inclusive" (not (echoed? text)))
     (assoc result :output text))))

(defn- app
  ([] (app origin))
  ([public-origin] (server/handler nil public-origin true ::keys)))

(defn- deciding
  "Chama (f chamadas) com a decisão trocada por (result); chamadas acumula o que ela recebeu."
  [result f]
  (let [calls (atom [])]
    (with-redefs [oauth-introspection/introspect! (fn [_ _ public-origin realm-id presented]
                                                    (swap! calls conj {:origin public-origin :realm realm-id
                                                                       :presented presented})
                                                    (result))]
      (f calls))))

(def ^:private decided-active (constantly {:status :active}))

(defn- run-cases
  "Um servidor, um pedido por caso [rótulo trocas], em ordem. :value é [[rótulo resposta] ...]."
  [handler cases]
  (serving handler (fn [port]
                     (mapv (fn [[label change]] [label (answer port (request-text change))]) cases))))

;; --- conferências -----------------------------------------------------------

(defn- parsed [text]
  (try (json/read-str text) (catch Exception _ ::not-json)))

(defn- check-answer
  "O contrato de toda resposta da rota: status e corpo JSON fixos, no-store, correlação, desafio só no 401, sem CORS,
  cookie ou eco."
  [label {:keys [status headers body]} [expected-status expected-body]]
  (testing label
    (check (str "status " expected-status ", veio " status) (= expected-status status))
    (check "corpo fixo" (= expected-body (parsed body)))
    (check "content-type JSON" (= ["application/json"] (get headers "content-type")))
    (check "no-store" (= ["no-store"] (get headers "cache-control")))
    (check "uma correlação" (= 1 (count (get headers "x-correlation-id"))))
    (check "desafio só Basic, só no 401"
           (= (when (= 401 expected-status) ["Basic realm=\"poc-idp\""]) (get headers "www-authenticate")))
    (check "sem CORS, cookie ou pragma"
           (not-any? #(or (str/starts-with? % "access-control-") (#{"set-cookie" "pragma"} %)) (keys headers)))
    (check "resposta sem eco" (not (echoed? (str headers body))))))

(def ^:private log-keys
  #{"timestamp" "level" "source" "event" "correlation" "status" "origin_match" "csrf_match"})

(defn- check-log
  "A saída do processo é uma linha http_request por resposta, na ordem, sem reason nem outro campo, e sem eco."
  [output responses]
  (let [records (mapv parsed (remove str/blank? (str/split-lines output)))]
    (check "log sem eco" (not (echoed? output)))
    (check "só linhas http_request, com os campos de sempre"
           (every? #(and (map? %) (= log-keys (set (keys %))) (= "http_request" (get % "event"))) records))
    (check "um status no log por resposta, na ordem" (= (map :status responses) (map #(get % "status") records)))
    (check "a correlação do log é a da resposta"
           (= (map #(first (get (:headers %) "x-correlation-id")) responses)
              (map #(get % "correlation") records)))))

(defn- all-answered
  "Manda os casos [rótulo trocas] e confere cada resposta contra expected, e o log."
  [handler expected cases]
  (let [{:keys [value output]} (run-cases handler cases)]
    (doseq [[label response] value]
      (check-answer label response expected))
    (check-log output (map second value))))

(defn- released?
  "Servidor parado, porta fechada e nenhuma thread do pool viva."
  [^Server server]
  (let [^QueuedThreadPool pool (.getThreadPool server)
        prefix (str (.getName pool) "-")
        alive? (fn [] (some (fn [^Thread thread]
                              (and (.isAlive thread) (str/starts-with? (.getName thread) prefix)))
                            (keys (Thread/getAllStackTraces))))]
    (and (wait-for #(not (alive?)))
         (.isStopped server)
         (neg? (.getLocalPort ^ServerConnector (first (.getConnectors server)))))))

;; --- método e caminho -------------------------------------------------------

(deftest only-the-exact-post-on-the-exact-path-reaches-the-decision
  (safely
   (deciding
    decided-active
    (fn [calls]
      (testing "controle: o pedido exato"
        (all-answered (app) active [["POST" {}]])
        (check "o POST exato decide uma vez" (= 1 (count @calls))))
      (doseq [[label change] (concat
                              (for [method ["GET" "PUT" "DELETE" "PATCH" "OPTIONS"]]
                                [method {:method method}])
                              [["uuid em maiúsculas" {:target (str "/realms/" (str/upper-case (str realm))
                                                                   "/introspect")}]
                               ["segmento em maiúsculas" {:target (str "/realms/" realm "/Introspect")}]
                               ["barra no fim" {:target (str path "/")}]
                               ["letra em percent-encoding" {:target (str "/realms/" realm "/%69ntrospect")}]])]
        (testing label
          (reset! calls [])
          (let [{:keys [value output]} (run-cases (app) [[label change]])
                [_ response] (first value)]
            (check (str "não atendido, veio " (:status response)) (contains? #{400 404 405 501} (:status response)))
            (check "a decisão não é chamada" (zero? (count @calls)))
            (check "sem active" (not (str/includes? (str (:body response)) "\"active\"")))
            (check "resposta sem eco" (not (echoed? (str (:headers response) (:body response)))))
            (check "log sem eco" (not (echoed? output))))))
      ;; POST em outra caixa no caminho cru exato é recusado no Jetty, antes do Ring e sem ler o corpo.
      (doseq [[label change] [["post" {:method "post"}]
                              ["Post" {:method "Post"}]
                              ["pOST sem o fim do corpo" (withheld {:method "pOST"})]]]
        (testing label
          (reset! calls [])
          (let [{:keys [value output]} (run-cases (app) [[label change]])
                [_ {:keys [status headers body]}] (first value)]
            (check (str "404, veio " status) (= 404 status))
            (check "resposta vazia" (= "" body))
            (check "no-store" (= ["no-store"] (get headers "cache-control")))
            (check "sem CORS nem cookie"
                   (not-any? #(or (str/starts-with? % "access-control-") (= "set-cookie" %)) (keys headers)))
            (check "a decisão não é chamada" (zero? (count @calls)))
            (check "resposta sem eco" (not (echoed? (str headers body))))
            (check "nenhuma linha http_request do Ring" (not (str/includes? output "http_request")))
            (check "log sem eco" (not (echoed? output))))))))))

;; --- o que se decide antes do corpo -----------------------------------------

(def ^:private refused-before-the-body
  [["query vazia" {:target (str path "?")}]
   ["query" {:target (str path "?SENTINELA=1")}]
   ["Origin da própria origem" {:add [["Origin" origin]]}]
   ["Origin alheia" {:add [["Origin" "https://SENTINELA.example"]]}]
   ["Origin null" {:add [["Origin" "null"]]}]
   ["Origin vazia" {:add [["Origin" ""]]}]
   ["Content-Encoding gzip" {:add [["Content-Encoding" "gzip"]]}]
   ["Content-Encoding identity" {:add [["Content-Encoding" "identity"]]}]
   ["sem Content-Type" {:set {"Content-Type" nil}}]
   ["text/plain" {:set {"Content-Type" "text/plain"}}]
   ["JSON" {:set {"Content-Type" "application/json"}}]
   ["multipart" {:set {"Content-Type" "multipart/form-data; boundary=x"}}]
   ["charset que não é UTF-8" {:set {"Content-Type" (str form-type "; charset=ISO-8859-1")}}]
   ["Content-Type repetido" {:add [["Content-Type" form-type]]}]
   ["Authorization repetida igual" {:add [["Authorization" basic]]}]
   ["Authorization repetida com outra" {:add [["Authorization" "Bearer SENTINELA"]]}]
   ["Authorization repetida com outra caixa no nome" {:add [["AUTHORIZATION" basic]]}]
   ["Authorization vazia e outra" {:set {"Authorization" ""} :add [["Authorization" basic]]}]
   ["Authorization com vírgula" {:set {"Authorization" (str basic ", SENTINELA")}}]])

(deftest ambiguous-or-foreign-requests-are-refused-without-waiting-for-the-body
  (safely
   (deciding
    decided-active
    (fn [calls]
      ;; O resto do corpo nunca vem: só há resposta se o servidor não esperar por ele.
      (all-answered (app) invalid-request
                    (for [[label change] refused-before-the-body]
                      [label (withheld change)]))
      (testing "controle: o pedido admissível espera o corpo"
        (let [{:keys [value]} (serving (app)
                                       (fn [port]
                                         (with-open [socket (connect port)]
                                           (send-text socket (request-text
                                                              {:body (subs token-body 0 1)
                                                               :set {"Content-Length" (str (count token-body))}}))
                                           (.setSoTimeout socket 1000)
                                           (let [early (try (.read (.getInputStream socket))
                                                            (catch SocketTimeoutException _ ::waiting))]
                                             (.setSoTimeout socket 10000)
                                             (send-text socket (subs token-body 1))
                                             {:early early :response (read-answer socket)}))))]
          (check "nada antes do resto do corpo" (= ::waiting (:early value)))
          (check-answer "depois do corpo" (:response value) active)
          (check "uma decisão" (= 1 (count @calls)))))))))

(deftest a-compressed-or-empty-queried-request-never-reaches-the-decision
  (safely
   (deciding
    decided-active
    (fn [calls]
      (let [compressed (gzipped token-body)]
        (all-answered (app) invalid-request
                      [["corpo gzip" {:body compressed :add [["Content-Encoding" "gzip"]]}]
                       ["query vazia com corpo" {:target (str path "?")}]])
        (check "a decisão não é chamada" (zero? (count @calls))))))))

(deftest media-type-parameters-and-case-that-are-utf8-urlencoded-are-accepted
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) active
                    [["caixa e charset entre aspas"
                      {:set {"Content-Type" "Application/X-WWW-Form-Urlencoded; charset=\"UTF-8\""}}]
                     ["charset utf-8" {:set {"Content-Type" (str form-type ";charset=utf-8")}}]])
      (check "duas decisões" (= 2 (count @calls)))))))

;; --- o emissor --------------------------------------------------------------

(def ^:private forwarding
  [["Host" {:set {"Host" "SENTINELA-host.example"}}]
   ["Forwarded" {:add [["Forwarded" "for=192.0.2.1;host=SENTINELA-fwd.example;proto=http"]]}]
   ["X-Forwarded" {:add [["X-Forwarded-Host" "SENTINELA-xfh.example"] ["X-Forwarded-Proto" "http"]
                         ["X-Forwarded-Port" "80"]]}]])

(deftest host-and-forwarded-headers-do-not-change-the-issuer
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) active forwarding)
      (check "uma decisão por pedido" (= (count forwarding) (count @calls)))
      (check "emissor e realm são os configurados"
             (every? #(and (= origin (:origin %)) (= realm (:realm %))) @calls))))))

(deftest without-a-configured-https-issuer-the-answer-is-503-before-anything-else
  (safely
   (deciding
    decided-active
    (fn [calls]
      (let [claims-tls [["Host" "idp.example.test"] ["Forwarded" "proto=https;host=idp.example.test"]
                        ["X-Forwarded-Proto" "https"]]
            unread (withheld {:set {"Host" nil} :add claims-tls})]
        (doseq [public-origin [nil "http://idp.example.test"]]
          (testing (if public-origin "emissor http" "emissor ausente")
            (all-answered
             (app public-origin) unavailable
             [["pedido admissível que diz vir de TLS" {:set {"Host" nil} :add claims-tls}]
              ["sem credencial e sem corpo" (assoc-in unread [:set "Authorization"] nil)]
              ["com query, Origin e mídia indevida"
               (-> unread
                   (assoc :target (str path "?SENTINELA=1"))
                   (assoc-in [:set "Content-Type"] "text/plain")
                   (update :add conj ["Origin" "null"]))]])))
        (check "a decisão não é chamada" (zero? (count @calls))))))))

;; --- o corpo ----------------------------------------------------------------

(deftest a-chunked-body-without-length-is-bounded-at-65536-bytes
  (safely
   (deciding
    decided-active
    (fn [calls]
      (testing "65536 bytes, além do limite das outras rotas"
        (all-answered (app) active
                      [["chunked" {:body (str (chunked (sized 65536)) last-chunk) :set chunked-headers}]
                       ["com Content-Length" {:body (sized 65536)}]])
        (check "o token inteiro chega à decisão" (= [65530 65530] (map (comp count :token :presented) @calls))))
      (reset! calls [])
      (testing "65537 bytes"
        (all-answered (app) too-large
                      [["chunked" {:body (str (chunked (sized 65537)) last-chunk) :set chunked-headers}]
                       ["com Content-Length" {:body (sized 65537)}]
                       ["sem credencial" {:body (str (chunked (sized 65537)) last-chunk)
                                          :set (assoc chunked-headers "Authorization" nil)}]
                       ["sem o fim do corpo" {:body (chunked (sized 65537)) :set chunked-headers}]])
        (check "a decisão não é chamada" (zero? (count @calls))))))))

(deftest a-broken-body-is-neither-decided-nor-echoed
  (safely
   (deciding
    decided-active
    (fn [calls]
      (testing "tamanho de pedaço ilegível"
        (let [{:keys [value output]} (run-cases (app) [["chunk" {:body "SENTINELA\r\n" :set chunked-headers}]])
              [_ response] (first value)]
          (check (str "400 ou conexão fechada, veio " (:status response)) (contains? #{400 nil} (:status response)))
          (check "resposta sem eco" (not (echoed? (str (:headers response) (:body response)))))
          (check "log sem eco" (not (echoed? output)))))
      (testing "conexão encerrada antes do fim do corpo anunciado"
        (let [{:keys [value output]}
              (serving (app) (fn [port]
                               (with-open [socket (connect port)]
                                 (send-text socket (request-text {:set {"Content-Length" "100"}}))
                                 (.shutdownOutput socket)
                                 (read-answer socket))))]
          (check (str "400 ou conexão fechada, veio " (:status value)) (contains? #{400 nil} (:status value)))
          (check "resposta sem eco" (not (echoed? (str (:headers value) (:body value)))))
          (check "log sem eco" (not (echoed? output)))))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(def ^:private refused-forms
  [["vazio" ""]
   ["token ausente" "other=SENTINELA"]
   ["token vazio" "token="]
   ["token sem valor" "token"]
   ["token repetido" (str token-body "&" token-body)]
   ["repetido depois de decodificar" (str token-body "&%74oken=b")]
   ["outro nome repetido" (str token-body "&token_type_hint=a&token_type_hint=b")]
   ["nome vazio com valor" (str "=SENTINELA&" token-body)]
   ["só o sinal" (str "=&" token-body)]
   ["só o sinal no fim" (str token-body "&=")]
   ["client_secret" (str token-body "&client_secret=SENTINELA")]
   ["client_secret vazio" (str token-body "&client_secret=")]
   ["client_secret codificado" (str token-body "&client%5Fsecret=SENTINELA")]
   ["client_assertion vazio" (str token-body "&client_assertion=")]
   ["client_assertion_type vazio" (str token-body "&client_assertion_type=")]
   ["percent-encoding inválido" "token=SENTINELA%zz"]
   ["cerquilha" "token=SENTINELA#b"]])

(deftest a-refused-form-is-400-before-authentication
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) invalid-request
                    (for [[label body] refused-forms
                          [suffix authorization] [["" basic] [", sem Authorization" nil]]]
                      [(str label suffix) {:body body :set {"Authorization" authorization}}]))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(deftest the-hint-and-extensions-do-not-decide
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) active
                    [["pista e extensão" {:body (str token-body "&token_type_hint=refresh_token&extra=SENTINELA")}]
                     ["pista vazia" {:body (str token-body "&token_type_hint=")}]])
      (check "o token chega sem a pista" (every? #(= token (:token (:presented %))) @calls))
      (check "duas decisões" (= 2 (count @calls)))))))

;; --- credencial e decisão ---------------------------------------------------

(deftest a-missing-or-unreadable-basic-is-401-without-asking-the-decision
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) invalid-client
                    (for [[label authorization] [["ausente" nil]
                                                 ["vazia" ""]
                                                 ["Bearer" "Bearer SENTINELA"]
                                                 ["outro esquema" "Digest SENTINELA"]
                                                 ["Basic sem credencial" "Basic"]
                                                 ["fora do base64" "Basic !SENTINELA"]
                                                 ["cliente que não é UUID" (str "Basic " (base64 "SENTINELA:x"))]]]
                      [label {:set {"Authorization" authorization}}]))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(deftest the-decision-receives-only-the-instance-the-secret-hash-and-the-token
  (safely
   (deciding
    decided-active
    (fn [calls]
      (all-answered (app) active [["admissível" {}]])
      (let [{:keys [presented] :as call} (first @calls)
            expected (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String secret "US-ASCII"))]
        (check "uma decisão" (= 1 (count @calls)))
        (check "emissor configurado" (= origin (:origin call)))
        (check "realm do caminho" (= realm (:realm call)))
        (check "só três campos" (= #{:resource-id :secret-hash :token} (set (keys presented))))
        (check "instância do Basic" (= resource (:resource-id presented)))
        (check "hash do segredo" (Arrays/equals ^bytes expected ^bytes (:secret-hash presented)))
        (check "token do formulário" (= token (:token presented))))))))

(deftest only-an-exact-conclusive-result-becomes-an-answer
  (safely
   (doseq [[label result expected] [["ativo" {:status :active} active]
                                    ["inativo" {:status :inactive} inactive]
                                    ["vínculo recusado" {:status :invalid-client} invalid-client]
                                    ["indisponível" {:status :unavailable} unavailable]
                                    ["status desconhecido" {:status :SENTINELA} unavailable]
                                    ["status em texto" {:status "active"} unavailable]
                                    ["nil" nil unavailable]
                                    ["mapa vazio" {} unavailable]
                                    ["texto" "SENTINELA" unavailable]
                                    ["ativo com extra" {:status :active :sub "SENTINELA"} unavailable]
                                    ["inativo com extra" {:status :inactive :jti "SENTINELA"} unavailable]
                                    ["recusa com extra" {:status :invalid-client :reason "SENTINELA"} unavailable]]]
     (deciding
      (constantly result)
      (fn [calls]
        (all-answered (app) expected [[label {}]])
        (check "uma decisão" (= 1 (count @calls))))))))

(deftest the-real-decision-without-a-database-is-503
  (safely
   (all-answered (app) unavailable [["introspect! sem DataSource" {}]])))

;; --- falhas -----------------------------------------------------------------

(defn- cause []
  (IllegalStateException. ^String cause-sentinel))

(deftest a-failing-decision-is-503-with-nothing-about-the-failure
  (safely
   (doseq [[label failure] [["Error" #(Error. ^String message-sentinel (cause))]
                            ["AssertionError" #(AssertionError. ^Object message-sentinel)]
                            ["RuntimeException" #(RuntimeException. ^String message-sentinel (cause))]
                            ["ex-info com dados" #(ex-info message-sentinel {:token token :secret secret} (cause))]]]
     (deciding
      (fn [] (throw (failure)))
      (fn [calls]
        (all-answered (app) unavailable [[label {}]])
        (check "uma decisão" (= 1 (count @calls))))))))

(deftest a-jvm-error-leaves-the-route-and-the-server-answers-nothing-about-it
  (safely
   (deciding
    (fn [] (throw (InternalError. ^String message-sentinel (cause))))
    (fn [calls]
      (let [{:keys [value output]} (run-cases (app) [["InternalError" {}]])
            [_ {:keys [status headers body]}] (first value)]
        (check (str "status 500, veio " status) (= 500 status))
        (check "corpo genérico" (= "Erro interno." body))
        (check "no-store" (= ["no-store"] (get headers "cache-control")))
        (check "resposta sem eco" (not (echoed? (str headers body))))
        (check "log sem eco" (not (echoed? output)))
        (check "uma decisão" (= 1 (count @calls))))))))

(deftest the-server-and-the-output-are-released-even-when-the-proof-fails
  (safely
   (let [started (atom nil)
         client (atom nil)
         entered (promise)
         pending (promise)
         stopping (promise)
         previous-out System/out
         previous-err System/err]
     (try
       (with-redefs [oauth-introspection/introspect!
                     (fn [& _]
                       (deliver entered true)
                       ;; O pedido só sai daqui quando o servidor começa a parar, ou no prazo.
                       (deliver stopping (wait-for #(.isStopping ^Server @started)))
                       {:status :active})]
         (let [{:keys [failure output]}
               (serving (app)
                        (fn [port]
                          (let [socket (connect port)]
                            ;; Fora de with-open: o cliente continua conectado durante a parada.
                            (reset! client socket)
                            (send-text socket (request-text {}))
                            (deliver pending (and (deref entered 5000 false) (not (realized? stopping))))
                            (throw (AssertionError. "falha proposital"))))
                        started)]
           (check "sai a falha induzida" (= "AssertionError" failure))
           (check "o pedido tinha entrado e seguia pendente na falha" (deref pending 0 false))
           (check "seguia pendente quando a parada começou" (deref stopping 0 false))
           (check "a linha escrita durante a parada foi capturada" (str/includes? output "\"http_request\""))
           (check "o cliente, ainda conectado, recebe a resposta" (= 200 (:status (read-answer @client))))
           (check "servidor parado, porta fechada, sem thread" (released? @started))))
       (finally
         (some-> ^Socket @client .close)))
     (check "saída padrão restaurada" (identical? previous-out System/out))
     (check "saída de erro restaurada" (identical? previous-err System/err)))))
