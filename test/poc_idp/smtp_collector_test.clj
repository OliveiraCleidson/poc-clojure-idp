(ns poc-idp.smtp-collector-test
  "Prova do transporte contra o coletor sintético em loopback."
  {:clj-kondo/config '{:lint-as {poc-idp.smtp-collector-test/with-collector clojure.core/with-open}}}
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.smtp :as smtp]
            [poc-idp.smtp-collector :as collector])
  (:import [jakarta.mail Session]
           [jakarta.mail.internet MimeMessage]
           [java.io ByteArrayInputStream ByteArrayOutputStream FilterOutputStream IOException OutputStream PrintStream]
           [java.net InetAddress InetSocketAddress Proxy Proxy$Type ProxySelector ServerSocket Socket]
           [java.nio.charset StandardCharsets]
           [java.util Properties]
           [java.util.logging Handler Level Logger LogRecord]
           [javax.net SocketFactory]))

(def message
  {:to "destinatario.sigiloso@example.test"
   :subject "Aviso de ação – código à parte"
   :body "Olá, conteúdo-sigiloso.\n.\nMAIL FROM:<intruso@example.test>\n.linha com ponto\nFim: ç ã € 🙂"
   :delivery-id #uuid "00000000-0000-4000-8000-0000000000aa"})

(defn- settings [server & {:as extra}]
  (merge {:port (:port server) :from "idp@example.test"
          :connect-timeout-ms 1000 :read-timeout-ms 500 :write-timeout-ms 500}
         extra))

(defmacro with-collector [[binding overrides] & body]
  `(let [~binding (collector/start! ~overrides)]
     (try
       ~@body
       (finally
         (collector/stop! ~binding)))))

(defn- parse [^String raw]
  (MimeMessage. (Session/getInstance (Properties.))
                (ByteArrayInputStream. (.getBytes raw StandardCharsets/ISO_8859_1))))

(defn- normalized [value]
  (str/trimr (str/replace value "\r\n" "\n")))

(defn- elapsed-ms [f]
  (let [start (System/nanoTime)
        result (f)]
    [result (quot (- (System/nanoTime) start) 1000000)]))

(deftest accepted-message-on-the-wire
  (with-collector [server {}]
    (is (= {:status :accepted} (smtp/send! (settings server) message)))
    (let [{:keys [connections commands messages]} @(:state server)
          [raw] messages
          parsed (parse raw)]
      (is (= 1 connections))
      (is (= ["EHLO [127.0.0.1]" "MAIL FROM:<idp@example.test>"
              "RCPT TO:<destinatario.sigiloso@example.test>" "DATA" "QUIT"]
             commands))
      (is (= 1 (count messages)))
      (is (every? #(< (int %) 128) raw) "conteúdo vai em ASCII com codificação MIME")
      (is (= (:subject message) (.getSubject parsed)))
      (is (= (:body message) (normalized (.getContent parsed))))
      (is (str/starts-with? (.getContentType parsed) "text/plain; charset=UTF-8"))
      (is (= "<00000000-0000-4000-8000-0000000000aa@example.test>" (.getMessageID parsed)))
      (is (= #{"Date" "From" "To" "Message-ID" "Subject" "MIME-Version" "Content-Type" "Content-Transfer-Encoding"}
             (set (map #(.getName ^jakarta.mail.Header %) (enumeration-seq (.getAllHeaders parsed)))))))))

(deftest identity-is-stable-on-resend
  (with-collector [server {}]
    (dotimes [_ 2]
      (is (= {:status :accepted} (smtp/send! (settings server) message))))
    (is (= {:status :accepted} (smtp/send! (settings server) (assoc message :delivery-id (random-uuid)))))
    (let [ids (mapv #(.getMessageID ^MimeMessage (parse %)) (:messages @(:state server)))]
      (is (= 3 (count ids)))
      (is (= (first ids) (second ids)))
      (is (not= (first ids) (last ids))))))

(deftest invalid-input-never-connects
  (with-collector [server {}]
    (doseq [change [{:to "a@example.test,b@example.test"} {:subject "a\r\nb"} {:body ""}
                    {:delivery-id "x"} {:bcc "b@example.test"}]]
      (is (= :validation (:stage (smtp/send! (settings server) (merge message change))))))
    (is (thrown? clojure.lang.ExceptionInfo (smtp/send! (settings server :from "idp@provedor.com") message)))
    ;; Uma entrega válida depois prova que o coletor estava aceitando.
    (is (= 0 (:connections @(:state server))))
    (is (= {:status :accepted} (smtp/send! (settings server) message)))
    (is (= 1 (:connections @(:state server))))))

(deftest smtp-refusals-are-classified
  (doseq [[stage-reply expected]
          [[{:greeting "421 marca-do-servidor"} {:status :temporary :stage :connect :code 421}]
           [{:greeting "554 marca-do-servidor"} {:status :permanent :stage :connect :code 554}]
           [{:mail "451 marca-do-servidor"} {:status :temporary :stage :envelope :code 451}]
           [{:mail "550 marca-do-servidor"} {:status :permanent :stage :envelope :code 550}]
           [{:mail "552 marca-do-servidor"} {:status :permanent :stage :envelope :code 552}]
           [{:rcpt "450 marca-do-servidor"} {:status :temporary :stage :envelope :code 450}]
           [{:rcpt "550 marca-do-servidor"} {:status :permanent :stage :envelope :code 550}]
           [{:data "451 marca-do-servidor"} {:status :temporary :stage :envelope :code 451}]
           [{:data "554 marca-do-servidor"} {:status :permanent :stage :envelope :code 554}]
           [{:end "452 marca-do-servidor"} {:status :temporary :stage :data :code 452}]
           [{:end "554 marca-do-servidor"} {:status :permanent :stage :data :code 554}]]]
    (with-collector [server stage-reply]
      (is (= expected (smtp/send! (settings server) message)) (pr-str stage-reply))
      (is (= 1 (:connections @(:state server))) "uma tentativa por chamada")
      (is (>= 1 (count (filter #(str/starts-with? % "MAIL") (:commands @(:state server)))))))))

(deftest silence-and-disconnection-are-classified
  (doseq [[stage-reply expected]
          [[{:greeting :hang} {:status :temporary :stage :connect :code nil}]
           [{:ehlo :hang} {:status :temporary :stage :connect :code nil}]
           [{:greeting :close} {:status :temporary :stage :connect :code nil}]
           [{:mail :hang} {:status :temporary :stage :envelope :code nil}]
           [{:rcpt :close} {:status :temporary :stage :envelope :code nil}]
           [{:data :hang} {:status :temporary :stage :envelope :code nil}]
           [{:end :hang} {:status :uncertain :stage :data :code nil}]
           [{:end :close} {:status :uncertain :stage :data :code nil}]]]
    (with-collector [server stage-reply]
      (let [[result millis] (elapsed-ms #(smtp/send! (settings server) message))]
        (is (= expected result) (pr-str stage-reply))
        (is (< millis 3000) (str (pr-str stage-reply) " levou " millis " ms"))
        (is (= 1 (:connections @(:state server))))
        (is (>= 1 (count (:messages @(:state server)))))))))

(deftest read-timeout-follows-configuration
  (with-collector [server {:end :hang}]
    (let [[result millis] (elapsed-ms #(smtp/send! (settings server :read-timeout-ms 1500) message))]
      (is (= :uncertain (:status result)))
      (is (<= 1400 millis 4000) (str millis " ms")))))

(defn- blocking-socket
  "Socket cuja escrita trava depois de limit bytes, até alguém fechá-lo."
  [limit]
  (let [closed (promise)
        written (atom 0)]
    (proxy [Socket] [Proxy/NO_PROXY]
      (getOutputStream []
        (let [^OutputStream out (proxy-super getOutputStream)]
          (proxy [FilterOutputStream] [out]
            (write
              ([data]
               (if (bytes? data)
                 (.write ^OutputStream this ^bytes data 0 (alength ^bytes data))
                 (.write out (int data))))
              ([data offset length]
               (if (< (swap! written + length) limit)
                 (.write out ^bytes data (int offset) (int length))
                 (do (deref closed 10000 nil)
                     (throw (IOException. "escrita interrompida"))))))
            (close []
              (deliver closed true)
              (.close out)))))
      (close []
        (deliver closed true)
        (proxy-super close)))))

(deftest write-timeout-is-bounded
  ;; O loopback pode absorver a maior mensagem aceita sem leitor, então o bloqueio é
  ;; simulado no socket. O temporizador, o fechamento e a classificação são os reais.
  (with-collector [server {}]
    (with-redefs [smtp/direct-sockets (proxy [SocketFactory] []
                                        (createSocket [] (blocking-socket 2000)))]
      (let [large (assoc message :body (apply str (repeat 10000 "a ")))
            [result millis] (elapsed-ms #(smtp/send! (settings server :read-timeout-ms 20000) large))]
        (is (= {:status :uncertain :stage :data :code nil} result))
        (is (<= 400 millis 5000) (str "limite de escrita: " millis " ms"))))))

(deftest failure-after-acceptance-keeps-accepted
  (doseq [quit [:hang :close "421 marca-do-servidor"]]
    (with-collector [server {:quit quit}]
      (is (= {:status :accepted} (smtp/send! (settings server) message)) (pr-str quit)))))

(deftest refused-connection-is-temporary
  (let [port (with-open [socket (ServerSocket. 0 1 (InetAddress/getByName "127.0.0.1"))]
               (.getLocalPort socket))]
    (is (= {:status :temporary :stage :connect :code nil}
           (smtp/send! (settings {:port port}) message)))))

(deftest jvm-proxy-is-ignored
  (with-collector [server {}]
    (let [original (ProxySelector/getDefault)
          selections (atom 0)
          ;; Porta 1 sem ouvinte: quem passar pelo proxy falha.
          dead-proxy (Proxy. Proxy$Type/SOCKS (InetSocketAddress. "127.0.0.1" 1))]
      (try
        (ProxySelector/setDefault
         (proxy [ProxySelector] []
           (select [_]
             (swap! selections inc)
             [dead-proxy])
           (connectFailed [_ _ _] nil)))
        (testing "controle: um socket comum consulta o proxy"
          (with-open [socket (Socket.)]
            (is (thrown? java.io.IOException
                         (.connect socket (InetSocketAddress. "127.0.0.1" (int (:port server))) 500)))))
        (is (pos? @selections))
        (reset! selections 0)
        (is (= {:status :accepted} (smtp/send! (settings server) message)))
        (is (zero? @selections) "o transporte não consulta o proxy")
        (finally
          (ProxySelector/setDefault original))))))

(defn- capturing [f]
  (let [records (atom [])
        root (Logger/getLogger "")
        level (.getLevel root)
        handler (proxy [Handler] []
                  (publish [record]
                    (swap! records conj (str (.getLoggerName record) " " (.getMessage record)
                                             " " (vec (.getParameters record)) " " (.getThrown record))))
                  (flush [])
                  (close []))
        buffer (ByteArrayOutputStream.)
        stream (PrintStream. buffer true "UTF-8")
        out System/out
        err System/err]
    (.setLevel handler Level/ALL)
    (.addHandler root handler)
    (.setLevel root Level/ALL)
    (System/setOut stream)
    (System/setErr stream)
    (try
      (let [result (binding [*out* (java.io.OutputStreamWriter. buffer "UTF-8")
                             *err* (java.io.OutputStreamWriter. buffer "UTF-8")]
                     (let [value (f)]
                       (flush)
                       value))]
        {:result result
         :text (str (.toString buffer "UTF-8") (str/join "\n" @records))})
      (finally
        (System/setOut out)
        (System/setErr err)
        (.removeHandler root handler)
        (.setLevel root level)))))

(deftest nothing-sensitive-leaves-the-transport
  (testing "controle: a captura enxerga log e saída"
    (let [{:keys [text]} (capturing #(do (.fine (Logger/getLogger "controle.smtp") "sentinela-log")
                                         (.println System/out "sentinela-out")))]
      (is (str/includes? text "sentinela-log"))
      (is (str/includes? text "sentinela-out"))))
  (doseq [overrides [{} {:rcpt "550 marca-do-servidor"} {:end "554 marca-do-servidor"} {:end :close}]]
    (with-collector [server overrides]
      (let [{:keys [result text]} (capturing #(smtp/send! (settings server) message))
            visible (str (pr-str result) text)]
        (is (= #{}
               (set (for [[label marker] {:recipient "destinatario.sigiloso" :body "conteúdo-sigiloso"
                                          :subject "Aviso de" :reply "marca-do-servidor" :injected "intruso@"
                                          :rcpt-to "RCPT TO" :message-id "Message-ID"}
                          :when (str/includes? visible marker)]
                      label)))
            (pr-str overrides))))))

(def ^:private log-message
  {:to "destinatario-marcador@example.test"
   :subject "assunto-marcador"
   :body "corpo-marcador codigo-493817"
   :delivery-id #uuid "00000000-0000-4000-8000-00000000c0de"})

;; As falhas mostram só o rótulo, nunca o texto capturado.
(def ^:private log-markers
  {:mail-from "MAIL FROM" :rcpt-to "RCPT TO" :recipient "destinatario-marcador"
   :subject "assunto-marcador" :body "corpo-marcador" :code "codigo-493817"
   :message-id "00000000c0de" :reply "resposta-marcador"})

(defn- protocol-capture
  "Põe os loggers SMTP e protocol do Angus em FINEST, captura só em memória e devolve
  os rótulos dos marcadores vistos. Restaura os loggers."
  [f]
  (let [loggers (mapv #(Logger/getLogger %)
                      ["org.eclipse.angus.mail.smtp" "org.eclipse.angus.mail.smtp.protocol"])
        previous (mapv (fn [^Logger logger] [(.getLevel logger) (.getUseParentHandlers logger)]) loggers)
        records (atom [])
        handler (proxy [Handler] []
                  (publish [^LogRecord record]
                    (swap! records conj (str (.getMessage record) " " (vec (.getParameters record))
                                             " " (.getThrown record))))
                  (flush [])
                  (close []))]
    (.setLevel handler Level/ALL)
    (doseq [^Logger logger loggers]
      (.setUseParentHandlers logger false)
      (.addHandler logger handler)
      (.setLevel logger Level/FINEST))
    (try
      (f)
      (let [text (str/join "\n" @records)]
        (set (for [[label marker] log-markers
                   :when (str/includes? text marker)]
               label)))
      (finally
        (doseq [[^Logger logger [level parents?]] (map vector loggers previous)]
          (.removeHandler logger handler)
          (.setLevel logger level)
          (.setUseParentHandlers logger parents?))))))

(deftest explicit-child-levels-expose-nothing
  (testing "controle: sem a defesa, o mesmo cenário expõe tudo à captura"
    (with-collector [server {:end "250 resposta-marcador"}]
      (with-redefs [smtp/silence-protocol-loggers! (fn [])]
        (is (= (set (keys log-markers))
               (protocol-capture #(smtp/send! (settings server) log-message)))))))
  (doseq [overrides [{:end "250 resposta-marcador"}
                     {:greeting "554 resposta-marcador"}
                     {:mail "451 resposta-marcador"}
                     {:rcpt "550 resposta-marcador"}
                     {:data "554 resposta-marcador"}
                     {:end "554 resposta-marcador"}]]
    (with-collector [server overrides]
      (is (= #{} (protocol-capture #(smtp/send! (settings server) log-message)))
          (str "etapa " (name (key (first overrides))) " " (subs (val (first overrides)) 0 3))))))

(deftest collector-releases-its-port
  (let [server (collector/start!)]
    (is (= {:status :accepted} (smtp/send! (settings server) message)))
    (collector/stop! server)
    (is (not (.isAlive ^Thread (:thread server))))
    (is (.isClosed ^ServerSocket (:server server)))
    (is (= :temporary (:status (smtp/send! (settings server) message))))))
