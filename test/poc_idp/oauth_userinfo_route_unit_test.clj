(ns poc-idp.oauth-userinfo-route-unit-test
  "UserInfo pelo handler completo: na rota, só userinfo! é substituída, sem banco, rede ou porta.
  Credenciais e marcas são sintéticas. Caixa de método crua só se prova no Jetty."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.exchange :as exchange]
            [poc-idp.oauth.userinfo :as userinfo]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream IOException InputStream StringWriter]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]))

(defmacro ^:private holds
  "Afirmação sobre um booleano: a falha mostra o rótulo e a forma, nunca os valores."
  [label expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) (str ~label " " ~(pr-str expression))))

(def ^:private realm #uuid "0f0e0d0c-0b0a-4908-8706-abcdefabcdef")
(def ^:private other-realm #uuid "1f1e1d1c-1b1a-4918-9716-fedcbafedcba")
(def ^:private subject "2a2b2c2d-2e2f-4a2b-8c2d-123456abcdef")
(def ^:private origin "https://idp.example.test")
(def ^:private data-source (Object.))
(def ^:private signing-keys (Object.))
(def ^:private token "MARCA-acesso.Base_64~+/url==")
(def ^:private cookie-marker "MARCA-cookie")
(def ^:private query-marker "MARCA-consulta")
(def ^:private origin-marker "https://marca-origem.example.test")
(def ^:private failure-marker "MARCA-falha-interna")
(def ^:private challenge "Bearer realm=\"poc-idp\"")

(defn- path-for [realm-id] (str "/realms/" realm-id "/userinfo"))

(defn- stream [^String text] (ByteArrayInputStream. (.getBytes text StandardCharsets/UTF_8)))

(defn- call-for
  "Requisição GET válida; um override nil retira o header."
  [& {:keys [headers method] :or {method :get} :as overrides}]
  (merge {:request-method method
          :uri (path-for realm)
          :headers (into {} (remove (comp nil? val))
                         (merge {"authorization" (str "Bearer " token)
                                 "cookie" (str "idp_session=" cookie-marker)}
                                headers))}
         (dissoc overrides :headers :method)))

(defn- exchanged
  "Passa a requisição pelo handler inteiro. Guarda as chamadas à decisão e tudo o que foi impresso."
  [request & {:keys [answer configured signer]
              :or {answer (fn [] {:status :ok :sub subject}) configured origin signer signing-keys}}]
  (let [calls (atom [])
        errors (StringWriter.)
        outcome (atom nil)]
    (with-redefs-fn {#'userinfo/userinfo! (fn [ds keyset public-origin realm-id received]
                                            (swap! calls conj [ds keyset public-origin realm-id received])
                                            (answer))}
      (fn []
        (let [printed (with-out-str
                        (binding [*err* errors]
                          (reset! outcome
                                  (try {:response ((server/handler data-source configured true signer) request)}
                                       (catch Throwable failure {:thrown failure})))))]
          (assoc @outcome :log (str printed errors) :calls @calls))))))

(defn- header-of [response name]
  (some (fn [[k v]] (when (= name (str/lower-case (str k))) v)) (:headers response)))

(defn- body-of [response]
  (try (json/read-str (str (:body response))) (catch Exception _ ::not-json)))

(defn- headers-kept?
  "no-store em toda resposta da rota; sem cookie, redirecionamento nem CORS."
  [response]
  (and (= "no-store" (header-of response "cache-control"))
       (nil? (header-of response "set-cookie"))
       (nil? (header-of response "location"))
       (not-any? #(str/starts-with? (str/lower-case (str %)) "access-control-") (keys (:headers response)))))

(defn- silent? [text]
  (not-any? #(str/includes? (str/lower-case (str text)) (str/lower-case %))
            ["MARCA" subject "Bearer" "invalid_token" (str signing-keys)]))

(def ^:private logged-keys #{"timestamp" "level" "source" "event" "correlation" "status" "origin_match" "csrf_match"})

(defn- logged-safely?
  "Uma só linha de pedido, com o status e a correlação devolvida, sem nada do pedido ou da resposta."
  [{:keys [response log]}]
  (let [lines (remove str/blank? (str/split-lines log))
        entry (json/read-str (first lines))]
    (and (= 1 (count lines))
         (silent? log)
         (every? logged-keys (keys entry))
         (= "http_request" (entry "event"))
         (= (:status response) (entry "status"))
         (nil? (entry "csrf_match"))
         (= (header-of response "x-correlation-id") (entry "correlation")))))

(defn- answered
  "Confere status, desafio, corpo, headers e log de uma troca. Na recusa de credencial o desafio e o
  erro são os únicos textos que repetem os termos do protocolo."
  [label result status]
  (let [response (:response result)
        challenged (header-of response "www-authenticate")]
    (holds label (nil? (:thrown result)))
    (holds label (= status (:status response)))
    (holds label (headers-kept? response))
    (holds label (logged-safely? result))
    (holds label (not (str/includes? (str (:body response) (vals (:headers response))) "MARCA")))
    (holds label (or (= 200 status) (not (str/includes? (str (:body response) (vals (:headers response))) subject))))
    (case (long status)
      200 (do (holds label (= {"sub" subject} (body-of response)))
              (holds label (= "application/json" (header-of response "content-type")))
              (holds label (nil? challenged)))
      400 (do (holds label (= {"error" "invalid_request"} (body-of response)))
              (holds label (= "application/json" (header-of response "content-type")))
              (holds label (= (str challenge ", error=\"invalid_request\"") challenged)))
      401 (if (= "" (:body response))
            (holds label (= challenge challenged))
            (do (holds label (= {"error" "invalid_token"} (body-of response)))
                (holds label (= "application/json" (header-of response "content-type")))
                (holds label (= (str challenge ", error=\"invalid_token\"") challenged))))
      503 (do (holds label (= {"error" "temporarily_unavailable"} (body-of response)))
              (holds label (= "application/json" (header-of response "content-type")))
              (holds label (nil? challenged))))))

(defn- rejected [label request status]
  (let [result (exchanged request)]
    (answered label result status)
    (holds label (empty? (:calls result)))
    result))

(defn- bare-challenge
  "401 sem credencial: desafio simples, corpo vazio, nenhum código de erro."
  [label request]
  (let [response (:response (rejected label request 401))]
    (holds label (= "" (:body response)))
    (holds label (= challenge (header-of response "www-authenticate")))))

(defn- reached? [result expected-realm expected-token]
  (let [[ds signer public-origin realm-id received :as args] (first (:calls result))]
    (and (= 1 (count (:calls result)))
         (= 5 (count args))
         (identical? data-source ds)
         (identical? signing-keys signer)
         (= origin public-origin)
         (= expected-realm realm-id)
         (= expected-token received))))

(defn- untouchable
  "Body que conta e recusa qualquer toque."
  []
  (let [touched (atom 0)
        refuse (fn [] (swap! touched inc) (throw (IOException. failure-marker)))]
    {:touched touched
     :input (proxy [InputStream] []
              (read ([] (refuse)) ([_] (refuse)) ([_ _ _] (refuse)))
              (available [] (refuse))
              (skip [_] (refuse))
              (close [] (refuse)))}))

(defn- metered
  "Body sem tamanho declarado, de `size` bytes, que conta as leituras e o que entregou."
  [size]
  (let [reads (atom 0)
        delivered (atom 0)
        take! (fn [n]
                (swap! reads inc)
                (let [n (min n (- size @delivered))]
                  (if (pos? n) (do (swap! delivered + n) n) -1)))]
    {:reads reads
     :delivered delivered
     :input (proxy [InputStream] []
              (read
                ([] (if (= -1 (take! 1)) -1 97))
                ([buffer] (let [n (take! (alength ^bytes buffer))]
                            (when (pos? n) (java.util.Arrays/fill ^bytes buffer (int 0) (int n) (byte 97)))
                            n))
                ([buffer off len] (let [n (take! len)]
                                    (when (pos? n)
                                      (java.util.Arrays/fill ^bytes buffer (int off) (int (+ off n)) (byte 97)))
                                    n))))}))

(defn- broken
  "Body cuja primeira leitura falha."
  []
  (let [fail (fn [] (throw (IOException. failure-marker)))]
    (proxy [InputStream] [] (read ([] (fail)) ([_] (fail)) ([_ _ _] (fail))))))

(deftest o-sucesso-devolve-so-o-sub-textual
  (doseq [method [:get :post]
          [label realm-id] [["realm" realm] ["outro realm" other-realm]]]
    (testing (str method " " label)
      (let [result (exchanged (call-for :method method :uri (path-for realm-id)))]
        (answered label result 200)
        (holds label (reached? result realm-id token)))))
  (testing "o esquema aceita qualquer caixa e um ou mais espaços, e o token vai sem decodificar"
    (doseq [[label authorization received]
            [["minúsculo" (str "bearer " token) token]
             ["caixa mista, dois espaços" (str "bEaReR  " token) token]
             ["três espaços" (str "BEARER   " token) token]
             ["opaco curto" "Bearer abc" "abc"]
             ["alfabeto" "Bearer a.B_9~+/-" "a.B_9~+/-"]
             ["preenchimento" "Bearer YWJj==" "YWJj=="]]]
      (let [result (exchanged (call-for :headers {"authorization" authorization}))]
        (answered label result 200)
        (holds label (reached? result realm received))))))

(deftest post-vazio-com-ou-sem-midia-e-get-sem-body
  (doseq [[label request]
          [["POST sem body" (call-for :method :post)]
           ["POST vazio sem mídia" (call-for :method :post :body (stream ""))]
           ["POST vazio de formulário"
            (call-for :method :post :body (stream "")
                      :headers {"content-type" "application/x-www-form-urlencoded" "content-length" "0"})]
           ["POST vazio JSON" (call-for :method :post :body (stream "")
                                        :headers {"content-type" "application/json"})]
           ["POST vazio com mídia malformada" (call-for :method :post :body (stream "")
                                                        :headers {"content-type" ";;MARCA;;"})]
           ["GET vazio" (call-for :body (stream ""))]]]
    (testing label
      (let [result (exchanged request)]
        (answered label result 200)
        (holds label (reached? result realm token))))))

(deftest qualquer-body-e-recusado-lendo-no-maximo-um-byte
  (doseq [[label method headers size]
          [["POST um byte sem tamanho" :post {} 1]
           ["POST sem fim útil, sem tamanho" :post {} 1000000]
           ["GET com um byte" :get {} 1]
           ["tamanho declarado zero mas há byte" :post {"content-length" "0"} 1]
           ["acima do limite do servidor" :post {"content-length" "100000"} 100000]
           ["formulário com o token" :post {"content-type" "application/x-www-form-urlencoded"} 64]]]
    (testing label
      (let [{:keys [input reads delivered]} (metered size)]
        (rejected label (call-for :method method :headers headers :body input) 400)
        (holds label (= [1 1] [@reads @delivered])))))
  (testing "controle: o vazio é lido uma vez, sem entregar byte"
    (doseq [[label method headers]
            [["GET" :get {}]
             ["POST sem mídia" :post {}]
             ["POST JSON" :post {"content-type" "application/json"}]
             ["POST tamanho zero" :post {"content-length" "0"}]]]
      (let [{:keys [input reads delivered]} (metered 0)
            result (exchanged (call-for :method method :headers headers :body input))]
        (answered label result 200)
        (holds label (= [1 0] [@reads @delivered]))
        (holds label (reached? result realm token)))))
  (testing "falha de leitura"
    (rejected "IOException" (call-for :method :post :body (broken)) 400))
  (testing "o token no body, sem header, não é credencial"
    (rejected "token no formulário"
              (call-for :method :post
                        :headers {"authorization" nil "content-type" "application/x-www-form-urlencoded"}
                        :body (stream (str "access_token=" token)))
              400)))

(deftest cabecalhos-e-query-sao-recusados-antes-do-body
  (doseq [[label overrides]
          [["query vazia" {:query-string ""}]
           ["token na query" {:query-string (str "access_token=" query-marker)}]
           ["query qualquer" {:query-string query-marker}]
           ["Origin do emissor" {:headers {"origin" origin}}]
           ["Origin alheio" {:headers {"origin" origin-marker}}]
           ["Origin null" {:headers {"origin" "null"}}]
           ["Origin vazio" {:headers {"origin" ""}}]
           ["Content-Encoding" {:headers {"content-encoding" "gzip"}}]
           ["Content-Encoding identity" {:headers {"content-encoding" "identity"}}]
           ["Content-Encoding vazio" {:headers {"content-encoding" ""}}]
           ["Authorization duplicada" {:headers {"authorization" (str "Bearer " token ",Bearer " token)}}]
           ["Authorization duplicada de outro esquema" {:headers {"authorization" "Basic abc,Basic abc"}}]
           ["Authorization com vírgula" {:headers {"authorization" (str "Bearer " token ",")}}]]
          method [:get :post]]
    (testing (str method " " label)
      (let [{:keys [input touched]} (untouchable)]
        (rejected label (apply call-for (mapcat identity (merge {:method method :body input} overrides))) 400)
        (holds label (zero? @touched))))))

(deftest sem-credencial-ou-com-outro-esquema-ha-desafio-simples
  (doseq [[label authorization]
          [["ausente" nil]
           ["vazia" ""]
           ["Basic" "Basic TUFSQ0E6c2VncmVkbw=="]
           ["Basic sem valor" "Basic"]
           ["Digest" "Digest username=\"MARCA\""]
           ["esquema que começa como Bearer" (str "Bearertoken " token)]
           ["esquema parecido" (str "Bearer- " token)]]
          method [:get :post]]
    (testing (str method " " label)
      (bare-challenge label (call-for :method method :headers {"authorization" authorization}))))
  (testing "a ausência não depende de emissor nem de chaves"
    (let [result (exchanged (call-for :headers {"authorization" nil}) :configured "" :signer nil)]
      (answered "sem configuração" result 401)
      (holds "sem configuração" (empty? (:calls result))))))

(deftest sintaxe-de-transporte-invalida-e-400
  (doseq [[label authorization]
          [["Bearer sozinho" "Bearer"]
           ["Bearer com espaço" "Bearer "]
           ["Bearer com espaços" "Bearer    "]
           ["tabulação no lugar do espaço" (str "Bearer\t" token)]
           ["tabulação depois do espaço" (str "Bearer \t" token)]
           ["espaço final" (str "Bearer " token " ")]
           ["espaço interno" "Bearer MARCA MARCA"]
           ["só preenchimento" "Bearer ="]
           ["preenchimento no meio" "Bearer MARCA=a"]
           ["aspas" "Bearer \"MARCA\""]
           ["ponto e vírgula" "Bearer MARCA;a"]
           ["percentual" "Bearer MARCA%3D"]
           ["não ASCII" "Bearer MARCAção"]
           ["quebra de linha" "Bearer MARCA\n"]]]
    (testing label
      (rejected label (call-for :headers {"authorization" authorization}) 400))))

(deftest recusa-do-token-apresentado-e-indisponibilidade
  (testing "uma só resposta para qualquer motivo que a decisão recuse"
    (doseq [method [:get :post]]
      (let [result (exchanged (call-for :method method) :answer (fn [] {:status :invalid-token}))]
        (answered "invalid-token" result 401)
        (holds "invalid-token" (= (str challenge ", error=\"invalid_token\"")
                                  (header-of (:response result) "www-authenticate")))
        (holds "invalid-token" (reached? result realm token)))))
  (testing "chave ausente do realm chega como :unavailable do adaptador, também com Bearer abc"
    (doseq [method [:get :post]
            [label received] [["token" token] ["abc" "abc"]]]
      (let [result (exchanged (call-for :method method :headers {"authorization" (str "Bearer " received)})
                              :answer (fn [] {:status :unavailable}))]
        (answered label result 503)
        (holds label (reached? result realm received)))))
  (testing "falha lançada pela decisão"
    (doseq [[label answer]
            [["SQLException" (fn [] (throw (SQLException. failure-marker)))]
             ["ex-info" (fn [] (throw (ex-info failure-marker {:segredo token})))]
             ["AssertionError" (fn [] (throw (AssertionError. failure-marker)))]]]
      (let [result (exchanged (call-for) :answer answer)]
        (answered label result 503)
        (holds label (reached? result realm token))))))

(deftest mapas-inesperados-sao-503-sem-sub
  (doseq [[label value]
          [["nil" nil]
           ["vazio" {}]
           ["texto" "MARCA"]
           ["ok sem sub" {:status :ok}]
           ["sub nil" {:status :ok :sub nil}]
           ["sub UUID não textual" {:status :ok :sub (parse-uuid subject)}]
           ["sub numérico" {:status :ok :sub 7}]
           ["sub vazio" {:status :ok :sub ""}]
           ["sub livre" {:status :ok :sub "MARCA-sujeito"}]
           ["sub maiúsculo" {:status :ok :sub (str/upper-case subject)}]
           ["sub com espaço" {:status :ok :sub (str subject " ")}]
           ["chave a mais" {:status :ok :sub subject :email "MARCA@example.test"}]
           ["chave a mais nula" {:status :ok :sub subject :extra nil}]
           ["recusa com motivo" {:status :invalid-token :reason "MARCA"}]
           ["indisponível com motivo" {:status :unavailable :reason "MARCA"}]
           ["recusa com sub" {:status :invalid-token :sub subject}]
           ["indisponível com sub" {:status :unavailable :sub subject}]
           ["status desconhecido" {:status :active :sub subject}]
           ["status textual" {:status "ok" :sub subject}]]]
    (testing label
      (let [result (exchanged (call-for) :answer (constantly value))]
        (answered label result 503)
        (holds label (reached? result realm token))))))

(deftest emissor-ou-chaves-ausentes-sao-503-com-transporte-valido
  (doseq [authorization [(str "Bearer " token) "Bearer abc"]]
    (testing "emissor precisa ser HTTPS configurado"
      (doseq [configured ["http://idp.example.test" "http://127.0.0.1:8080" "https://idp.example.test/base" "" nil]]
        (let [result (exchanged (call-for :headers {"authorization" authorization
                                                    "x-forwarded-proto" "https"
                                                    "x-forwarded-host" "idp.example.test"})
                                :configured configured)]
          (answered "emissor" result 503)
          (holds "emissor" (empty? (:calls result))))))
    (testing "sem chaves de assinatura"
      (let [result (exchanged (call-for :headers {"authorization" authorization}) :signer nil)]
        (answered "chaves" result 503)
        (holds "chaves" (empty? (:calls result))))))
  (testing "headers encaminhados e Host não mudam o emissor entregue à decisão"
    (let [result (exchanged (call-for :headers {"host" "marca.example.test"
                                                "x-forwarded-proto" "http"
                                                "x-forwarded-host" "marca.example.test"}))]
      (answered "encaminhados" result 200)
      (holds "encaminhados" (reached? result realm token)))))

(deftest pedidos-mistos-respeitam-a-ordem
  (testing "cabeçalho ou query inadmissível vence a falta de credencial e não toca o body"
    (let [{:keys [input touched]} (untouchable)]
      (rejected "Origin sem credencial"
                (call-for :method :post :body input :headers {"authorization" nil "origin" origin-marker})
                400)
      (holds "Origin sem credencial" (zero? @touched))))
  (testing "body vence a falta de credencial, outro esquema e configuração"
    (doseq [authorization [nil "Basic abc" "Bearer abc"]]
      (rejected "body" (call-for :method :post :body (stream "a") :headers {"authorization" authorization}) 400))
    (let [result (exchanged (call-for :method :post :body (stream "a")) :configured "" :signer nil)]
      (answered "body sem configuração" result 400)
      (holds "body sem configuração" (empty? (:calls result)))))
  (testing "sintaxe inválida vence configuração ausente"
    (let [result (exchanged (call-for :headers {"authorization" "Bearer "}) :configured "" :signer nil)]
      (answered "sintaxe sem configuração" result 400)
      (holds "sintaxe sem configuração" (empty? (:calls result))))))

(deftest so-o-caminho-e-os-metodos-exatos-sao-a-rota
  (doseq [[label request]
          (concat
           (for [[label uri] [["realm maiúsculo" (path-for (str/upper-case (str realm)))]
                              ["realm não canônico" "/realms/0f0e0d0c/userinfo"]
                              ["barra final" (str (path-for realm) "/")]
                              ["sufixo" (str (path-for realm) "x")]
                              ["prefixo" (str "/api" (path-for realm))]
                              ["segmento em caixa alta" (str "/realms/" realm "/UserInfo")]
                              ["percentual" (str "/realms/" realm "/userinf%6F")]
                              ["sem realm" "/userinfo"]]
                 method [:get :post]]
             [(str method " " label) (call-for :method method :uri uri)])
           (for [method [:head :put :patch :delete :options]]
             [(str method) (call-for :method method)]))]
    (testing label
      (let [result (exchanged request)
            response (:response result)]
        (holds label (= 404 (:status response)))
        (holds label (empty? (:calls result)))
        (holds label (nil? (header-of response "www-authenticate")))
        (holds label (silent? (:log result)))))))

(deftest falhas-fatais-nao-viram-resposta
  (doseq [failure [(StackOverflowError. failure-marker)
                   (OutOfMemoryError. failure-marker)
                   (InternalError. failure-marker)
                   (ThreadDeath.)]]
    (testing (.getSimpleName (class failure))
      (let [result (exchanged (call-for) :answer (fn [] (throw failure)))]
        (holds "relançada" (identical? failure (:thrown result)))
        (holds "relançada" (silent? (:log result)))))))

(deftest rotas-vizinhas-continuam-como-antes
  (testing "o limite de body continua no token e no login"
    (let [exchanges (atom 0)
          oversized (str "a=" (apply str (repeat 8191 "b")))
          post (fn [uri] {:request-method :post
                          :uri uri
                          :headers {"content-type" "application/x-www-form-urlencoded"}
                          :body (stream oversized)})]
      (with-redefs-fn {#'exchange/exchange! (fn [& _] (swap! exchanges inc) nil)}
        (fn []
          (let [result (exchanged (post (str "/realms/" realm "/token")))]
            (holds "token" (= 413 (:status (:response result))))
            (holds "token" (= {"error" "invalid_request"} (body-of (:response result))))
            (holds "token" (empty? (:calls result))))))
      (holds "token" (zero? @exchanges))
      (let [result (exchanged (post (str "/realms/" realm "/login")))]
        (holds "login" (= 413 (:status (:response result))))
        (holds "login" (= "A solicitação é grande demais." (:body (:response result))))
        (holds "login" (empty? (:calls result))))))
  (testing "saúde"
    (let [result (exchanged (call-for :uri "/api/health/live"))]
      (holds "saúde" (= [200 "{\"status\":\"live\"}"] ((juxt :status :body) (:response result))))
      (holds "saúde" (empty? (:calls result))))))
