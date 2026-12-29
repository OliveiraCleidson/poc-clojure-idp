(ns poc-idp.lost-commit-proxy
  "Proxy local só de teste entre o cliente e o PostgreSQL descartável. Repassa a conversa e, quando o servidor
  confirma um COMMIT, derruba a conexão sem entregar a confirmação: o commit vale e o cliente não fica sabendo."
  (:import [java.io DataInputStream IOException InputStream OutputStream]
           [java.net InetAddress ServerSocket Socket URI]
           [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]))

(defn- relay-requests [^InputStream in ^OutputStream out]
  (try (.transferTo in out)
       (catch IOException _ nil)))

;; Sem TLS nem GSS, toda mensagem do servidor é um byte de tipo, quatro de tamanho e o corpo.
(defn- relay-responses [^InputStream in ^OutputStream out drop!]
  (try
    (let [data (DataInputStream. in)]
      (loop []
        (let [kind (.read data)]
          (when-not (neg? kind)
            (let [length (.readInt data)
                  body (.readNBytes data (- length 4))]
              (if (and (= kind (int \C)) (= "COMMIT\u0000" (String. body StandardCharsets/US_ASCII)))
                (drop!)
                (let [frame (-> (ByteBuffer/allocate (inc length))
                                (.put (unchecked-byte kind))
                                (.putInt length)
                                (.put body))]
                  (.write out (.array frame))
                  (recur))))))))
    (catch IOException _ nil)))

(defn with-lost-commits
  "Chama run com a URL JDBC do proxy para o banco de jdbc-url e o contador de confirmações descartadas."
  [jdbc-url run]
  (let [target (URI. (subs jdbc-url (count "jdbc:")))
        listener (ServerSocket. 0 50 (InetAddress/getByName "127.0.0.1"))
        dropped (atom 0)
        sockets (atom [])
        serve (fn [^Socket client]
                (let [server (Socket. (.getHost target) (.getPort target))
                      close! (fn [] (.close client) (.close server))]
                  (swap! sockets conj client server)
                  (future (relay-requests (.getInputStream client) (.getOutputStream server))
                          (close!))
                  (future (relay-responses (.getInputStream server) (.getOutputStream client)
                                           #(swap! dropped inc))
                          (close!))))
        accepting (future (try (while true (serve (.accept listener)))
                               (catch IOException _ nil)))]
    (try
      (run (str "jdbc:postgresql://127.0.0.1:" (.getLocalPort listener) (.getPath target)
                "?sslmode=disable&gssEncMode=disable")
           dropped)
      (finally
        (.close listener)
        (run! #(.close ^Socket %) @sockets)
        (future-cancel accepting)))))
