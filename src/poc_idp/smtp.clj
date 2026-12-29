(ns poc-idp.smtp
  "Transporte SMTP comum para o coletor local (docs/smtp-local.md).
  Uma tentativa por chamada. Sem web, persistência, fila ou modelos."
  (:require [clojure.set :as set]
            [clojure.string :as str])
  (:import [jakarta.mail Message$RecipientType Session]
           [jakarta.mail.internet InternetAddress MimeMessage]
           [java.io OutputStream]
           [java.net Proxy Socket]
           [java.util Date Properties]
           [java.util.logging Level Logger]
           [javax.net SocketFactory]
           [org.eclipse.angus.mail.smtp SMTPAddressFailedException SMTPSendFailedException
            SMTPSenderFailedException SMTPTransport]))

;; O Angus registra envelope, conteúdo e respostas em JUL. Um nível explícito num logger
;; filho ignora o do pai, por isso os dois recebem nível próprio. As referências fortes
;; impedem o JUL de descartá-los.
(def ^:private protocol-loggers
  (mapv #(Logger/getLogger %)
        ["org.eclipse.angus.mail.smtp" "org.eclipse.angus.mail.smtp.protocol"]))

(defn- silence-protocol-loggers!
  "Chamado a cada envio, antes da sessão e do transporte: a configuração do JUL pode ter
  sido carregada ou refeita depois deste namespace."
  []
  (run! #(.setLevel ^Logger % Level/OFF) protocol-loggers))

;; Ignora proxy SOCKS vindo de propriedades ou do ProxySelector da JVM.
(def ^:private direct-sockets
  (proxy [SocketFactory] []
    (createSocket []
      (Socket. Proxy/NO_PROXY))))

(def ^:private default-settings
  {:connect-timeout-ms 2000 :read-timeout-ms 5000 :write-timeout-ms 5000})

(def ^:private timeout-keys [:connect-timeout-ms :read-timeout-ms :write-timeout-ms])

;; Um único addr-spec ASCII: sem lista, nome de exibição, aspas ou comentário.
(def ^:private address-pattern
  #"(?=[^@]{1,64}@)[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")

;; Domínios reservados para teste e exemplo (RFC 2606 e 6761), nunca entregáveis.
(def ^:private reserved-domain-pattern
  #"(?i)(?:.+\.(?:test|example|invalid)|(?:.+\.)?example\.(?:com|net|org))")

(defn- synthetic-address? [value]
  (and (string? value)
       (<= (count value) 254)
       (some? (re-matches address-pattern value))
       (some? (re-matches reserved-domain-pattern (subs value (inc (str/index-of value "@")))))))

(defn- valid-subject? [value]
  (and (string? value)
       (not (str/blank? value))
       (<= (count value) 200)
       (not (re-find #"[\p{Cc}\p{Zl}\p{Zp}]" value))
       ;; Endereço e link, que pode levar token, não vão em assunto.
       (not (re-find #"@|://" value))))

(defn- valid-body? [value]
  (and (string? value)
       (not (str/blank? value))
       (<= (count value) 65536)
       (not (str/includes? value "\u0000"))))

(defn config
  "Valida a configuração local (:port, :from e tempos opcionais) e completa os tempos.
  Lança `ex-info` com o nome do campo, sem valores. Não abre conexão."
  [settings]
  (let [settings (merge default-settings settings)
        {:keys [port from]} settings
        invalid (cond
                  (seq (set/difference (set (keys settings)) (set (into [:port :from] timeout-keys))))
                  :key
                  (not (and (int? port) (<= 1 port 65535))) :port
                  (not (synthetic-address? from)) :from
                  :else (first (remove #(let [value (settings %)]
                                          (and (int? value) (<= 1 value 60000)))
                                       timeout-keys)))]
    (when invalid
      (throw (ex-info "Configuração SMTP inválida" {:code :smtp-config :field invalid})))
    settings))

(defn- invalid-field [message]
  (cond
    (not (map? message)) :message
    (seq (remove #{:to :subject :body :delivery-id} (keys message))) :message
    (not (synthetic-address? (:to message))) :to
    (not (valid-subject? (:subject message))) :subject
    (not (valid-body? (:body message))) :body
    (not (uuid? (:delivery-id message))) :delivery-id))

(defn- session [{:keys [port from connect-timeout-ms read-timeout-ms write-timeout-ms]}]
  (let [properties (doto (Properties.)
                     (.put "mail.smtp.host" "127.0.0.1")
                     (.put "mail.smtp.port" (str port))
                     (.put "mail.smtp.from" from)
                     ;; Fixa o EHLO: sem isto o nome da máquina é consultado e enviado.
                     (.put "mail.smtp.localhost" "[127.0.0.1]")
                     (.put "mail.smtp.auth" "false")
                     (.put "mail.smtp.starttls.enable" "false")
                     (.put "mail.smtp.connectiontimeout" (str connect-timeout-ms))
                     (.put "mail.smtp.timeout" (str read-timeout-ms))
                     (.put "mail.smtp.writetimeout" (str write-timeout-ms))
                     (.put "mail.smtp.socketFactory" direct-sockets)
                     (.put "mail.smtp.socketFactory.fallback" "false"))]
    (doto (Session/getInstance properties)
      (.setDebug false))))

(defn- mime-message
  "on-data é chamado quando o conteúdo começa a ser escrito na conexão."
  [^Session session from {:keys [to subject body delivery-id]} on-data]
  (let [message-id (str "<" delivery-id (subs from (str/index-of from "@")) ">")
        message (proxy [MimeMessage] [session]
                  (updateMessageID []
                    (.setHeader ^MimeMessage this "Message-ID" message-id))
                  (writeTo
                    ([^OutputStream out]
                     (on-data)
                     (proxy-super writeTo out))
                    ([^OutputStream out ignored]
                     (on-data)
                     (proxy-super writeTo out ignored))))]
    (doto ^MimeMessage message
      (.setFrom (InternetAddress. ^String from true))
      (.setRecipient Message$RecipientType/TO (InternetAddress. ^String to true))
      (.setSubject ^String subject "UTF-8")
      (.setText ^String body "UTF-8" "plain")
      (.setSentDate (Date.))
      (.saveChanges))))

(defn- reply-code
  "Código SMTP da recusa, procurado na cadeia de causas. O texto do servidor é descartado."
  [exception]
  (some (fn [cause]
          (condp instance? cause
            SMTPSendFailedException (.getReturnCode ^SMTPSendFailedException cause)
            SMTPAddressFailedException (.getReturnCode ^SMTPAddressFailedException cause)
            SMTPSenderFailedException (.getReturnCode ^SMTPSenderFailedException cause)
            nil))
        (take-while some? (iterate ex-cause exception))))

(defn- failure [stage code]
  (let [code (when (and code (<= 400 code 599)) code)]
    {:status (cond
               (and code (>= code 500)) :permanent
               code :temporary
               ;; Conteúdo transmitido sem resposta final: o servidor pode ter aceitado.
               (= :data stage) :uncertain
               :else :temporary)
     :stage stage
     :code code}))

(defn send!
  "Faz uma tentativa de entrega ao coletor em 127.0.0.1.
  message: {:to :subject :body :delivery-id (UUID)}.
  Devolve {:status :accepted} ou {:status :temporary|:permanent|:uncertain ...}.
  Só lança para configuração inválida. Não reenvia."
  [settings message]
  (let [{:keys [from] :as settings} (config settings)]
    (if-let [field (invalid-field message)]
      {:status :permanent :stage :validation :field field}
      (let [stage (atom :prepare)
            transport (atom nil)]
        (try
          (silence-protocol-loggers!)
          (let [^Session session (session settings)
                ^MimeMessage mime (mime-message session from message #(reset! stage :data))
                ^SMTPTransport connection (.getTransport session "smtp")]
            (reset! transport connection)
            (reset! stage :connect)
            (.connect connection)
            (reset! stage :envelope)
            (.sendMessage connection mime (.getAllRecipients mime))
            {:status :accepted})
          (catch Exception e
            (failure @stage (case @stage
                              :prepare nil
                              ;; No :connect a biblioteca só guarda o código no transporte.
                              :connect (.getLastReturnCode ^SMTPTransport @transport)
                              (reply-code e))))
          (finally
            ;; Falha no QUIT ou no fechamento não muda o resultado já obtido.
            (when-let [^SMTPTransport connection @transport]
              (try
                (.close connection)
                (catch Exception _ nil)))))))))
