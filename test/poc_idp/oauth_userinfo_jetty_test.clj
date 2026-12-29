(ns poc-idp.oauth-userinfo-jetty-test
  "GET e POST /realms/<uuid>/userinfo sobre o Jetty de start!, em 127.0.0.1 e porta livre, sem banco: o que só o fio
  mostra (caixa do método, query vazia, cabeçalhos repetidos, corpo sem tamanho e sem fim). Só a decisão é trocada, mais
  o que start! lê do ambiente. Valores sintéticos, e nenhuma falha imprime pedido, resposta ou saída. Abre uma porta,
  por isso só roda no runner de integração."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.userinfo :as oauth-userinfo]
            [poc-idp.server :as server]
            [poc-idp.server.jetty :as server-jetty]
            [ring.adapter.jetty :as jetty])
  (:import [java.io ByteArrayInputStream ByteArrayOutputStream InputStream PrintStream PrintWriter SequenceInputStream]
           [java.net Socket SocketTimeoutException]
           [org.eclipse.jetty.server Server ServerConnector]
           [org.eclipse.jetty.util.thread QueuedThreadPool]))

(def ^:private realm #uuid "abcdefab-0000-4000-8000-00000000000a")
(def ^:private subject "2a2b2c2d-2e2f-4a2b-8c2d-123456abcdef")
(def ^:private origin "https://idp.example.test")
(def ^:private path (str "/realms/" realm "/userinfo"))
(def ^:private token "SENTINELA-acesso.Base_64~+/url==")
(def ^:private bearer (str "Bearer " token))
(def ^:private message-sentinel "SENTINELA-mensagem")
(def ^:private cause-sentinel "SENTINELA-causa")

(def ^:private challenge "Bearer realm=\"poc-idp\"")

;; [status corpo desafio]
(def ^:private ok [200 {"sub" subject} nil])
(def ^:private invalid-request [400 {"error" "invalid_request"} (str challenge ", error=\"invalid_request\"")])
(def ^:private no-credential [401 "" challenge])
(def ^:private invalid-token [401 {"error" "invalid_token"} (str challenge ", error=\"invalid_token\"")])
(def ^:private unavailable [503 {"error" "temporarily_unavailable"} nil])

;; --- relatório sem valores --------------------------------------------------

;; De uma falha só saem o rótulo e, numa exceção, a classe: nunca cabeçalho, corpo, log, argumento ou credencial.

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
  "O texto HTTP de um GET admissível com as trocas: :method, :target, :body, :set {nome valor-ou-nil} e
  :add [[nome valor]]. Nenhum Content-Length é posto sozinho."
  [{:keys [method target body] :or {method "GET" target path body ""} replaced :set added :add}]
  (let [headers (merge {"Host" "localhost" "Authorization" bearer "Connection" "close"} replaced)]
    (str method " " target " HTTP/1.1\r\n"
         (str/join (for [[header value] (concat headers added) :when value]
                     (str header ": " value "\r\n")))
         "\r\n"
         body)))

(def ^:private chunked-headers {"Transfer-Encoding" "chunked"})
(def ^:private one-byte-chunk "1\r\na\r\n")
(def ^:private last-chunk "0\r\n\r\n")
(def ^:private form-type "application/x-www-form-urlencoded")

(defn- send-text [^Socket socket ^String text]
  (doto (.getOutputStream socket)
    (.write (.getBytes text "ISO-8859-1"))
    (.flush)))

(defn- chunks-done?
  "body são pedaços inteiros, cada um do tamanho anunciado, fechados pelo último chunk sem sobra."
  [^String body]
  (loop [at 0]
    (let [line-end (.indexOf body "\r\n" (int at))
          [_ digits] (when (<= 0 line-end)
                       (re-matches #"([0-9a-fA-F]{1,7})(?:;.*)?" (subs body at line-end)))
          size (some-> digits (Long/parseLong 16))]
      (cond
        (nil? size) false
        (zero? size) (= "\r\n\r\n" (subs body line-end))
        :else (let [data-end (+ line-end 2 size)]
                (if (and (<= (+ data-end 2) (count body))
                         (= "\r\n" (subs body data-end (+ data-end 2))))
                  (recur (+ data-end 2))
                  false))))))

;; RFC 9110 §5.1 e §5.5: o nome é um token colado aos dois-pontos; o valor não tem CR, LF nem outro controle.
(def ^:private status-pattern #"HTTP/1\.1 [1-5]\d\d(?: [\t\x20-\x7E\x80-\xFF]*)?")
(def ^:private field-pattern #"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t\x20-\x7E\x80-\xFF]*)")

(defn- field-values
  "Os valores, sem os espaços das pontas, dos campos cujo nome inteiro é wanted, em qualquer caixa."
  [fields ^String wanted]
  (for [[_ field value] fields
        :when (.equalsIgnoreCase wanted field)]
    (str/trim value)))

(defn- framing
  "O enquadramento do texto lido até aqui: :done, inteiro pelo tamanho ou pelo último chunk; :by-close, sem nenhum dos
  dois, que só o fechamento encerra; nil, sem cabeçalho inteiro, com linha de status ou campo malformado, com
  enquadramento ambíguo (os dois, ou um deles repetido) ou inválido, ou com corpo por completar."
  [^String text]
  (let [end (.indexOf text "\r\n\r\n")]
    (when (<= 0 end)
      (let [[status-line & lines] (str/split (subs text 0 end) #"\r\n" -1)
            fields (map #(re-matches field-pattern %) lines)
            body (subs text (+ end 4))]
        (when (and (re-matches status-pattern status-line) (every? some? fields))
          (let [codings (field-values fields "transfer-encoding")
                [length & others :as lengths] (field-values fields "content-length")]
            (cond
              (and (seq codings) (seq lengths)) nil

              (seq codings)
              (when (and (= ["chunked"] (map str/lower-case codings)) (chunks-done? body)) :done)

              (seq lengths)
              (when (and (not others) (re-matches #"\d{1,9}" length) (<= (parse-long length) (count body))) :done)

              :else :by-close)))))))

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

(defn- read-answer
  "Lê até a resposta se completar pelo enquadramento, o servidor fechar ou o prazo do socket vencer. :complete só é true
  com cabeçalho bem formado, enquadramento sem ambiguidade e corpo cumprido; sem tamanho nem chunk, quem o cumpre é o
  fechamento."
  [^InputStream input]
  (let [text (StringBuilder.)
        ending (try
                 (loop []
                   (if (= :done (framing (str text)))
                     :framed
                     (let [one (.read input)]
                       (if (neg? one)
                         :closed
                         (do (.append text (char one))
                             (recur))))))
                 (catch SocketTimeoutException _ :timeout))
        framed (framing (str text))]
    (assoc (parse-answer (str text))
           :complete (or (= :done framed) (and (= :by-close framed) (= :closed ending))))))

(defn- connect ^Socket [port]
  (doto (Socket. "127.0.0.1" (int port))
    (.setSoTimeout 5000)))

(defn- answer
  "Envia o texto como está, sem encerrar a escrita, e devolve a resposta."
  [port text]
  (with-open [socket (connect port)]
    (send-text socket text)
    (read-answer (.getInputStream socket))))

;; --- o servidor -------------------------------------------------------------

(defn- echoed?
  "Algo do pedido ou da falha aparece no texto."
  [text]
  (boolean (some #(str/includes? text %) ["SENTINELA" "java.lang." "\tat "])))

(defn- leaked?
  "Na saída do processo não entram nem o sub nem o esquema."
  [text]
  (or (echoed? text)
      (str/includes? text subject)
      (str/includes? (str/lower-case text) "bearer")))

(defn- port-of [^Server server]
  (.getLocalPort ^ServerConnector (first (.getConnectors server))))

(defn- start
  "O start! de verdade, com o que ele lê do ambiente trocado: origem, chaves e a porta, livre em 127.0.0.1. O
  configurador, as threads e o resto das opções são os dele, e chosen os guarda."
  [settings signer chosen]
  (let [run-jetty jetty/run-jetty]
    (with-redefs-fn {#'server/origin-settings (fn [_] settings)
                     #'server/load-signing-keys (fn [_ _] signer)
                     #'jetty/run-jetty (fn [handler options]
                                         (reset! chosen options)
                                         (run-jetty handler (assoc options :host "127.0.0.1" :port 0)))}
      (fn [] (server/start! nil)))))

(defn- attempt
  "Roda f com a porta e para o servidor, falhe o que falhar. Devolve :value, ou a classe em :failure, e a classe de um
  erro da parada em :stop-failure."
  [^Server server f]
  (let [result (try {:value (f (port-of server))}
                    (catch Throwable failure {:failure (class-name failure)}))
        stopped (try (.stop server)
                     {}
                     (catch Throwable failure {:stop-failure (class-name failure)}))]
    (merge result stopped)))

(defn- serving
  "Chama (f porta) com o servidor de start! e devolve {:value retorno :output tudo o que o processo escreveu, da subida
  ao fim da parada}. A saída é restaurada e conferida mesmo que f ou a parada falhem. Sem :started, falha de f reprova;
  com ele, um atom que recebe o Server, a classe volta em :failure para quem a esperava."
  ([f] (serving {} f))
  ([{:keys [settings signer started] :or {settings {:origin origin :secure? true} signer ::keys}} f]
   (let [output (ByteArrayOutputStream.)
         stream (PrintStream. output true "UTF-8")
         writer (PrintWriter. stream true)
         chosen (atom nil)
         previous-out System/out
         previous-err System/err
         result (try
                  (System/setOut stream)
                  (System/setErr stream)
                  ;; As threads do Jetty não herdam bindings: só a raiz de *out* e *err* as alcança.
                  (with-redefs [*out* writer
                                *err* writer]
                    (let [server (start settings signer chosen)]
                      (when started
                        (reset! started server))
                      (attempt server f)))
                  (finally
                    (System/setOut previous-out)
                    (System/setErr previous-err)))
         ;; Lida só depois da parada: o que ela escrever também conta.
         text (do (.flush writer)
                  (.toString output "UTF-8"))]
     (check "o configurador é o de start!" (identical? @#'server-jetty/configure-jetty! (:configurator @chosen)))
     (when-not started
       (check (str "o cliente falhou: " (:failure result)) (nil? (:failure result))))
     (check (str "a parada falhou: " (:stop-failure result)) (nil? (:stop-failure result)))
     (check "nada do pedido, da resposta ou da falha na saída, parada inclusive" (not (leaked? text)))
     (assoc result :output text))))

(defn- deciding
  "Chama (f chamadas) com a decisão trocada por (result token); chamadas acumula o que ela recebeu."
  [result f]
  (let [calls (atom [])]
    (with-redefs [oauth-userinfo/userinfo! (fn [_ signer public-origin realm-id presented]
                                             (swap! calls conj {:signer signer :origin public-origin
                                                                :realm realm-id :token presented})
                                             (result presented))]
      (f calls))))

(defn- by-token
  "Só o token sintético bom é aceito."
  [presented]
  (if (= token presented)
    {:status :ok :sub subject}
    {:status :invalid-token}))

(defn- run-cases
  "Um servidor, um pedido por caso [rótulo trocas], em ordem. :value é [[rótulo resposta] ...]."
  [options cases]
  (serving options (fn [port]
                     (mapv (fn [[label change]] [label (answer port (request-text change))]) cases))))

;; --- conferências -----------------------------------------------------------

(defn- parsed [text]
  (try (json/read-str text) (catch Exception _ ::not-json)))

(defn- quiet-headers?
  "Sem CORS, cookie ou redirecionamento."
  [headers]
  (not-any? #(or (str/starts-with? % "access-control-") (#{"set-cookie" "location" "pragma"} %)) (keys headers)))

(defn- check-answer
  "O contrato de toda resposta da rota: completa, status, corpo e desafio exatos, no-store, correlação e sem eco."
  [label {:keys [status headers body complete]} [expected-status expected-body expected-challenge]]
  (testing label
    (check "resposta completa dentro do prazo" complete)
    (check (str "status " expected-status ", veio " status) (= expected-status status))
    (if (= "" expected-body)
      (check "corpo vazio" (= "" body))
      (do (check "corpo fixo" (= expected-body (parsed body)))
          (check "content-type JSON" (= ["application/json"] (get headers "content-type")))))
    (check "desafio exato" (= (some-> expected-challenge vector) (get headers "www-authenticate")))
    (check "no-store" (= ["no-store"] (get headers "cache-control")))
    (check "uma correlação" (= 1 (count (get headers "x-correlation-id"))))
    (check "sem CORS, cookie ou redirecionamento" (quiet-headers? headers))
    (check "resposta sem eco" (not (echoed? (str headers body))))))

(def ^:private log-keys
  #{"timestamp" "level" "source" "event" "correlation" "status" "origin_match" "csrf_match"})

(defn- check-log
  "A saída do processo é uma linha http_request por resposta, na ordem, sem outro campo."
  [output responses]
  (let [records (mapv parsed (remove str/blank? (str/split-lines output)))]
    (check "só linhas http_request, com os campos de sempre"
           (every? #(and (map? %) (= log-keys (set (keys %))) (= "http_request" (get % "event"))) records))
    (check "um status no log por resposta, na ordem" (= (map :status responses) (map #(get % "status") records)))
    (check "a correlação do log é a da resposta"
           (= (map #(first (get (:headers %) "x-correlation-id")) responses)
              (map #(get % "correlation") records)))
    (check "csrf_match nulo" (every? #(nil? (get % "csrf_match")) records))))

(defn- all-answered
  "Manda os casos [rótulo trocas] e confere cada resposta contra expected, e o log."
  ([expected cases] (all-answered {} expected cases))
  ([options expected cases]
   (let [{:keys [value output]} (run-cases options cases)]
     (doseq [[label response] value]
       (check-answer label response expected))
     (check-log output (map second value)))))

(defn- both-methods
  "Cada caso como GET e como POST vazio."
  [cases]
  (for [[label change] cases
        method ["GET" "POST"]]
    [(str method " " label)
     (cond-> (assoc change :method method)
       (= "POST" method) (assoc-in [:set "Content-Length"] "0"))]))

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
         (neg? (port-of server)))))

;; --- o leitor ---------------------------------------------------------------

(defn- read-text
  "read-answer sobre um fluxo sintético: os bytes de text e depois o fim (:closed) ou o prazo vencido (:timeout)."
  [^String text ending]
  (let [sent (ByteArrayInputStream. (.getBytes text "ISO-8859-1"))
        expiring (proxy [InputStream] []
                   (read [] (throw (SocketTimeoutException.))))]
    (read-answer (if (= :timeout ending) (SequenceInputStream. sent expiring) sent))))

(deftest the-reader-only-reports-a-whole-answer-as-delivered
  (safely
   (let [line "HTTP/1.1 200 OK\r\n"
         sized (str line "Content-Length: 2\r\n\r\n")
         chunked (str line "Transfer-Encoding: chunked\r\n\r\n")
         unsized (str line "Connection: close\r\n\r\n")
         ;; Um cabeçalho com estes campos e o corpo que vier.
         with (fn [fields body] (str line (str/join (map #(str % "\r\n") fields)) "\r\n" body))
         chunked-ok (str "2\r\nok\r\n" last-chunk)
         headed "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\nContent-Length: 5\r\n\r\n"]
     ;; [rótulo texto inteira-no-fechamento inteira-no-prazo]
     (doseq [[label text on-close on-timeout]
             [["tamanho cumprido" (str sized "ok") true true]
              ["último chunk" (str chunked "2\r\nok\r\n" last-chunk) true true]
              ["sem comprimento" (str unsized "ok") true false]
              ["sem comprimento, corpo vazio" unsized true false]
              ["sem bytes" "" false false]
              ["cabeçalhos sem terminador" (str line "Content-Length: 0\r\n") false false]
              ["status inválido" "HTTP/1.1 OK\r\nContent-Length: 0\r\n\r\n" false false]
              ["tamanho curto" (str sized "o") false false]
              ["pedaço incompleto" (str chunked "2\r\no") false false]
              ["sem o último chunk" (str chunked "2\r\nok\r\n") false false]
              ["último chunk sem o fim" (str chunked "2\r\nok\r\n0\r\n") false false]
              ["dados que imitam o último chunk" (str chunked "a\r\n" last-chunk) false false]
              ;; Nome inteiro, em qualquer caixa; um nome que só contém o outro é outro campo.
              ["tamanho em maiúsculas" (with ["CONTENT-LENGTH:2 "] "ok") true true]
              ["chunked em outra caixa" (with ["transfer-ENCODING: Chunked"] chunked-ok) true true]
              ["nome com sufixo" (with ["Content-Length-Extra: 9"] "ok") true false]
              ["nome com prefixo" (with ["X-Transfer-Encoding: chunked"] "ok") true false]
              ;; Campo ou linha de status malformados não viram resposta encerrada pelo fechamento.
              ["espaço antes dos dois-pontos no tamanho" (with ["Content-Length : 9"] "ok") false false]
              ["espaço antes dos dois-pontos no chunked" (with ["Transfer-Encoding : chunked"] "ok") false false]
              ["espaço dentro do nome" (with ["Content Length: 9"] "ok") false false]
              ["nome sem dois-pontos" (with ["Content-Length"] "ok") false false]
              ["linha dobrada" (with ["X-A: 1" " Content-Length: 9"] "ok") false false]
              ["LF solto num campo" (with ["X-A: 1\nContent-Length: 9"] "ok") false false]
              ["LF solto na linha de status" "HTTP/1.1 200 OK\nContent-Length: 9\r\n\r\nok" false false]
              ;; Enquadramento inválido ou ambíguo.
              ["tamanho com sobra no valor" (with ["Content-Length: 2x"] "ok") false false]
              ["tamanho em lista" (with ["Content-Length: 2, 2"] "ok") false false]
              ["tamanho repetido" (with ["Content-Length: 2" "content-length: 9"] "ok") false false]
              ["codificação com sobra no valor" (with ["Transfer-Encoding: chunkedx"] chunked-ok) false false]
              ["codificação em lista" (with ["Transfer-Encoding: chunked, gzip"] chunked-ok) false false]
              ["chunked repetido"
               (with ["Transfer-Encoding: chunked" "Transfer-Encoding: chunked"] chunked-ok) false false]
              ["tamanho junto com chunked"
               (with ["Content-Length: 2" "Transfer-Encoding: chunked"] chunked-ok) false false]
              ["como no HEAD, tamanho sem corpo" headed false false]]]
       (testing label
         (check "no fechamento" (= on-close (:complete (read-text text :closed))))
         (check "no prazo vencido" (= on-timeout (:complete (read-text text :timeout))))))
     ;; O caso HEAD confere só status e cabeçalhos: eles saem mesmo sem o corpo anunciado.
     (let [{:keys [status headers]} (read-text headed :closed)]
       (check "como no HEAD, saem status e cabeçalhos"
              (= [404 ["no-store"]] [status (get headers "cache-control")]))))))

;; --- o sucesso --------------------------------------------------------------

(deftest empty-get-and-post-answer-only-the-subject
  (safely
   (deciding
    by-token
    (fn [calls]
      (let [cases [["GET" {}]
                   ["GET com mídia" {:set {"Content-Type" "application/json"}}]
                   ["POST sem tamanho nem mídia" {:method "POST"}]
                   ["POST com tamanho zero" {:method "POST" :set {"Content-Length" "0"}}]
                   ["POST de formulário vazio"
                    {:method "POST" :set {"Content-Length" "0" "Content-Type" form-type}}]
                   ["POST chunked vazio" {:method "POST" :set chunked-headers :body last-chunk}]
                   ["caixa mista e dois espaços" {:set {"Authorization" (str "bEaReR  " token)}}]
                   ["nome do cabeçalho em minúsculas" {:set {"Authorization" nil}
                                                       :add [["authorization" bearer]]}]]]
        (all-answered ok cases)
        (check "uma decisão por pedido" (= (count cases) (count @calls)))
        (check "a decisão recebe chaves, emissor, realm e o token sem mudança"
               (every? #(= {:signer ::keys :origin origin :realm realm :token token} %) @calls)))))))

;; --- credencial -------------------------------------------------------------

(deftest without-a-bearer-credential-the-challenge-is-bare
  (safely
   (deciding
    by-token
    (fn [calls]
      (all-answered no-credential
                    (both-methods [["ausente" {:set {"Authorization" nil}}]
                                   ["vazia" {:set {"Authorization" ""}}]
                                   ["Basic" {:set {"Authorization" "Basic U0VOVElORUxBOng="}}]
                                   ["outro esquema" {:set {"Authorization" "Digest SENTINELA"}}]]))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(deftest an-empty-or-malformed-bearer-is-400
  (safely
   (deciding
    by-token
    (fn [calls]
      (all-answered invalid-request
                    (both-methods [["Bearer sozinho" {:set {"Authorization" "Bearer"}}]
                                   ["Bearer com espaço" {:set {"Authorization" "Bearer "}}]
                                   ["Bearer com espaços" {:set {"Authorization" "Bearer    "}}]
                                   ["espaço interno" {:set {"Authorization" "Bearer SENTINELA SENTINELA"}}]
                                   ["fora do alfabeto" {:set {"Authorization" "Bearer SENTINELA%3D"}}]]))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(deftest a-short-bearer-is-a-presented-credential
  (safely
   (deciding
    by-token
    (fn [calls]
      (all-answered invalid-token (both-methods [["abc" {:set {"Authorization" "Bearer abc"}}]]))
      (check "duas decisões, com o que foi apresentado" (= ["abc" "abc"] (map :token @calls)))))))

;; --- cabeçalhos e query -----------------------------------------------------

;; Com o corpo vazio: a recusa só pode vir do cabeçalho ou da query. A ordem em relação ao corpo se prova no teste de
;; unidade, porque no fio o Jetty só despacha um pedido com corpo quando o primeiro byte chega.
(def ^:private refused-by-head
  [["query vazia" {:target (str path "?")}]
   ["query" {:target (str path "?access_token=SENTINELA")}]
   ["Origin da própria origem" {:add [["Origin" origin]]}]
   ["Origin vazia" {:add [["Origin" ""]]}]
   ["Content-Encoding" {:add [["Content-Encoding" "identity"]]}]
   ["Authorization repetida igual" {:add [["Authorization" bearer]]}]
   ["Authorization repetida com outra" {:add [["Authorization" "Basic SENTINELA"]]}]
   ["Authorization repetida com outra caixa no nome" {:add [["AUTHORIZATION" bearer]]}]
   ["Authorization vazia e outra" {:set {"Authorization" ""} :add [["Authorization" bearer]]}]
   ["Authorization com vírgula" {:set {"Authorization" (str bearer ", SENTINELA")}}]])

(deftest ambiguous-or-foreign-heads-are-refused
  (safely
   (deciding
    by-token
    (fn [calls]
      (all-answered invalid-request (both-methods refused-by-head))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

;; --- o corpo ----------------------------------------------------------------

(deftest one-byte-of-an-unfinished-body-is-already-400
  (safely
   (deciding
    by-token
    (fn [calls]
      (all-answered invalid-request
                    [["POST chunked sem terminador" {:method "POST" :set chunked-headers :body one-byte-chunk}]
                     ["GET chunked sem terminador" {:set chunked-headers :body one-byte-chunk}]
                     ["tamanho anunciado maior que o enviado"
                      {:method "POST" :set {"Content-Length" "100"} :body "a"}]
                     ["sem credencial" {:method "POST" :body one-byte-chunk
                                        :set (assoc chunked-headers "Authorization" nil)}]
                     ["Bearer abc" {:method "POST" :body one-byte-chunk
                                    :set (assoc chunked-headers "Authorization" "Bearer abc")}]])
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(deftest a-chunked-body-with-no-byte-yet-is-still-waited-for
  (safely
   (deciding
    by-token
    (fn [calls]
      ;; Controle do prazo: sem byte nem terminador não há resposta; com o terminador, há.
      (let [{:keys [value]} (serving (fn [port]
                                       (with-open [socket (connect port)]
                                         (send-text socket (request-text {:method "POST" :set chunked-headers}))
                                         (.setSoTimeout socket 1000)
                                         (let [early (try (.read (.getInputStream socket))
                                                          (catch SocketTimeoutException _ ::waiting))]
                                           (.setSoTimeout socket 5000)
                                           (send-text socket last-chunk)
                                           {:early early :response (read-answer (.getInputStream socket))}))))]
        (check "nada antes do terminador" (= ::waiting (:early value)))
        (check-answer "depois do terminador" (:response value) ok)
        (check "uma decisão" (= 1 (count @calls))))))))

;; --- método -----------------------------------------------------------------

(deftest a-method-in-another-case-is-refused-by-jetty-before-ring
  (safely
   (deciding
    by-token
    (fn [calls]
      (let [{:keys [value output]}
            (run-cases {} (concat (for [method ["get" "Get" "gET" "post" "Post" "pOST"]]
                                    [method {:method method}])
                                  [["pOST sem o fim do corpo"
                                    {:method "pOST" :set chunked-headers :body one-byte-chunk}]]))]
        (doseq [[label {:keys [status headers body complete]}] value]
          (testing label
            (check "resposta completa" complete)
            (check (str "404, veio " status) (= 404 status))
            (check "resposta vazia" (= "" body))
            (check "no-store" (= ["no-store"] (get headers "cache-control")))
            (check "sem desafio" (nil? (get headers "www-authenticate")))
            (check "sem CORS, cookie ou redirecionamento" (quiet-headers? headers))
            (check "resposta sem eco" (not (echoed? (str headers body))))))
        (check "nenhuma linha http_request do Ring" (not (str/includes? output "http_request")))
        (check "a decisão não é chamada" (zero? (count @calls))))))))

(deftest other-methods-do-not-reach-the-decision
  (safely
   (deciding
    by-token
    (fn [calls]
      (let [{:keys [value]} (run-cases {} (for [method ["HEAD" "PUT" "DELETE" "PATCH" "OPTIONS"]]
                                            [method {:method method}]))]
        (doseq [[label {:keys [status headers]}] value]
          (testing label
            (check (str "não atendido, veio " status) (contains? #{404 405 501} status))
            (check "sem desafio" (nil? (get headers "www-authenticate")))
            (check "sem CORS, cookie ou redirecionamento" (quiet-headers? headers))))
        (check "a decisão não é chamada" (zero? (count @calls))))))))

;; --- dependências e decisão -------------------------------------------------

(deftest without-keys-or-an-https-issuer-a-valid-transport-is-503
  (safely
   (deciding
    by-token
    (fn [calls]
      (doseq [[label options] [["sem chaves" {:signer nil}]
                               ["emissor http" {:settings {:origin "http://127.0.0.1" :secure? false}}]]]
        (testing label
          (all-answered options unavailable
                        (both-methods [["token" {}]
                                       ["Bearer abc" {:set {"Authorization" "Bearer abc"}}]]))
          (all-answered options no-credential [["sem credencial" {:set {"Authorization" nil}}]])))
      (check "a decisão não é chamada" (zero? (count @calls)))))))

(defn- cause []
  (IllegalStateException. ^String cause-sentinel))

(deftest an-unavailable-unexpected-or-failing-decision-is-503
  (safely
   (doseq [[label result]
           [["indisponível" (constantly {:status :unavailable})]
            ["mapa vazio" (constantly {})]
            ["sub que não é UUID" (constantly {:status :ok :sub "SENTINELA"})]
            ["sucesso com extra" (constantly {:status :ok :sub subject :email "SENTINELA"})]
            ["RuntimeException" (fn [_] (throw (RuntimeException. ^String message-sentinel (cause))))]
            ["AssertionError" (fn [_] (throw (AssertionError. ^Object message-sentinel)))]
            ["ex-info com o token" (fn [presented]
                                     (throw (ex-info message-sentinel {:token presented} (cause))))]]]
     (deciding
      result
      (fn [calls]
        (all-answered unavailable [[label {}]])
        (check "uma decisão" (= 1 (count @calls))))))))

(deftest a-jvm-error-leaves-the-route-and-the-server-answers-nothing-about-it
  (safely
   (deciding
    (fn [_] (throw (InternalError. ^String message-sentinel (cause))))
    (fn [calls]
      (let [{:keys [value]} (run-cases {} [["InternalError" {}]])
            [_ {:keys [status headers body]}] (first value)]
        (check (str "status 500, veio " status) (= 500 status))
        (check "corpo genérico" (= "Erro interno." body))
        (check "no-store" (= ["no-store"] (get headers "cache-control")))
        (check "resposta sem eco" (not (echoed? (str headers body))))
        (check "uma decisão" (= 1 (count @calls))))))))

;; --- encerramento -----------------------------------------------------------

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
       (deciding
        (fn [presented]
          (deliver entered true)
          ;; O pedido só sai daqui quando o servidor começa a parar, ou no prazo.
          (deliver stopping (wait-for #(.isStopping ^Server @started)))
          (by-token presented))
        (fn [_]
          (let [{:keys [failure output]}
                (serving {:started started}
                         (fn [port]
                           (let [socket (connect port)]
                             ;; Fora de with-open: o cliente continua conectado durante a parada.
                             (reset! client socket)
                             (send-text socket (request-text {}))
                             (deliver pending (and (deref entered 5000 false) (not (realized? stopping))))
                             (throw (AssertionError. "falha proposital")))))]
            (check "sai a falha induzida" (= "AssertionError" failure))
            (check "o pedido tinha entrado e seguia pendente na falha" (deref pending 0 false))
            (check "seguia pendente quando a parada começou" (deref stopping 0 false))
            (check "a linha escrita durante a parada foi capturada" (str/includes? output "\"http_request\""))
            (let [{:keys [status body complete]} (read-answer (.getInputStream ^Socket @client))]
              (check "o cliente, ainda conectado, recebe a resposta inteira" complete)
              (check "a resposta drenada tem status 200" (= 200 status))
              (check "a resposta drenada é o JSON exato, só com o sub esperado"
                     (= (json/write-str {"sub" subject}) body)))
            (check "servidor parado, porta fechada, sem thread" (released? @started)))))
       (finally
         (some-> ^Socket @client .close)))
     (check "saída padrão restaurada" (identical? previous-out System/out))
     (check "saída de erro restaurada" (identical? previous-err System/err)))))

(deftest the-lifecycle-functions-wait-for-and-stop-the-server-of-start!
  (safely
   (let [^Server server (start {:origin origin :secure? true} nil (atom nil))
         join-jetty server-jetty/join!
         reached (promise)
         joined (promise)
         ^Thread waiter (doto (Thread. ^Runnable (fn []
                                                   (try (server/join! server)
                                                        (deliver joined true)
                                                        ;; Só a limpeza interrompe.
                                                        (catch InterruptedException _ nil))))
                          (.setDaemon true))]
     (try
       (with-redefs [server-jetty/join! (fn [instance]
                                          (deliver reached instance)
                                          (join-jetty instance))]
         (.start waiter)
         (check "server/join! chega ao join! do Jetty com o servidor de start!"
                (identical? server (deref reached 5000 nil))))
       (check "join! não volta com o servidor no ar" (not (deref joined 200 false)))
       (check "a thread segue presa no join!" (.isAlive waiter))
       (server/stop! server)
       (check "join! volta depois da parada" (deref joined 5000 false))
       (check "servidor parado, porta fechada, sem thread" (released? server))
       (finally
         (try (.stop server)
              (finally
                ;; A coleta tem prazo: se a parada falhar, a interrupção solta o join!.
                (.join waiter 5000)
                (when (.isAlive waiter)
                  (.interrupt waiter)
                  (.join waiter 1000))
                (check "a thread do teste terminou" (not (.isAlive waiter))))))))))
