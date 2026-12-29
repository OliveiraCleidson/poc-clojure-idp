(ns poc-idp.smtp-collector
  "Coletor SMTP sintético: só loopback, guarda em memória e nunca encaminha."
  (:require [clojure.string :as str])
  (:import [java.io BufferedReader InputStreamReader OutputStream]
           [java.net InetAddress InetSocketAddress ServerSocket Socket]
           [java.nio.charset StandardCharsets]))

(def ^:private default-replies
  {:greeting "220 collector.test"
   :ehlo "250 collector.test"
   :helo "250 collector.test"
   :mail "250 ok"
   :rcpt "250 ok"
   :data "354 go"
   :end "250 queued"
   :rset "250 ok"
   :quit "221 bye"})

(defn- reply!
  "Responde a etapa. :close encerra a conexão; :hang espera o cliente desistir.
  Devolve true quando a conversa deve continuar."
  [^BufferedReader in ^OutputStream out reply]
  (case reply
    :close false
    :hang (do (while (.readLine in)) false)
    (do (.write out (.getBytes (str reply "\r\n") StandardCharsets/US_ASCII))
        (.flush out)
        true)))

(defn- read-data
  "Linhas até o ponto final, já sem o ponto duplicado. nil se a conexão cair antes."
  [^BufferedReader in]
  (loop [lines []]
    (when-let [line (.readLine in)]
      (if (= "." line)
        lines
        (recur (conj lines (cond-> line (str/starts-with? line ".") (subs 1))))))))

(defn- command-stage [line]
  (case (str/upper-case (first (str/split line #"[ :]" 2)))
    "EHLO" :ehlo
    "HELO" :helo
    "MAIL" :mail
    "RCPT" :rcpt
    "DATA" :data
    "RSET" :rset
    "QUIT" :quit
    :unknown))

(defn- converse! [^Socket socket replies state]
  (let [in (BufferedReader. (InputStreamReader. (.getInputStream socket) StandardCharsets/ISO_8859_1))
        out (.getOutputStream socket)]
    (when (reply! in out (:greeting replies))
      (loop []
        (when-let [line (.readLine in)]
          (swap! state update :commands conj line)
          (let [stage (command-stage line)
                reply (replies stage "502 unsupported")]
            (when (reply! in out reply)
              (cond
                (= :quit stage) nil
                (and (= :data stage) (str/starts-with? reply "354"))
                (when-let [lines (read-data in)]
                  (swap! state update :messages conj (str/join "\r\n" lines))
                  (when (reply! in out (:end replies))
                    (recur)))
                :else (recur)))))))))

(defn start!
  "Sobe o coletor numa porta efêmera. overrides troca respostas por etapa."
  ([] (start! {}))
  ([overrides]
   (let [server (ServerSocket.)
         state (atom {:connections 0 :commands [] :messages []})
         client (atom nil)
         replies (merge default-replies overrides)]
     (.bind server (InetSocketAddress. (InetAddress/getByName "127.0.0.1") 0))
     (let [thread (Thread.
                   (fn []
                     (try
                       (while true
                         (with-open [socket (.accept server)]
                           (reset! client socket)
                           (swap! state update :connections inc)
                           (try
                             (converse! socket replies state)
                             (catch java.io.IOException _ nil))))
                       (catch java.io.IOException _ nil))))]
       (.setDaemon thread true)
       (.start thread)
       {:port (.getLocalPort server)
        :state state
        :server server
        :client client
        :thread thread}))))

(defn stop!
  "Fecha os sockets e espera a thread terminar."
  [{:keys [^ServerSocket server client ^Thread thread]}]
  (.close server)
  (when-let [^Socket socket @client]
    (.close socket))
  (.join thread 2000)
  (when (.isAlive thread)
    (throw (IllegalStateException. "Coletor não encerrou"))))
