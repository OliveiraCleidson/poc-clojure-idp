(ns poc-idp.sdk-http-proof
  "Prova de consumo real da SDK TypeScript de ListRealmUsers: o handler de produção no Jetty real, em 127.0.0.1 e porta
  efêmera, o PostgreSQL descartável do runner de integração e contracts/prova-http/cliente.mjs num processo Node. Sem
  deftest de propósito: depende da SDK compilada em .local e só roda por --sdk-http-tests. Somente contas sintéticas.
  Nenhuma falha imprime corpo, cabeçalho, cookie, e-mail ou mensagem de exceção."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :as test :refer [is]]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.server.jetty :as server-jetty])
  (:import [java.io BufferedReader File Writer]
           [java.lang ProcessBuilder$Redirect]
           [java.nio.file FileVisitOption Files LinkOption Path]
           [java.nio.file.attribute FileAttribute]
           [java.util UUID]
           [java.util.concurrent TimeUnit]
           [org.eclipse.jetty.server Server ServerConnector]))

(def ^:private client-script "contracts/prova-http/cliente.mjs")
(def ^:private reply-deadline-ms 30000)
(def ^:private exit-deadline-ms 10000)

;; O que uma prova completa tem de ter rodado: nem caso a menos, nem contagem vazia passa.
(def ^:private case-names
  ["a-administrador" "pagina-1" "pagina-2" "busca" "pagina-vazia" "teto" "a-sem-cookie" "limit-zero" "sem-mandato"
   "b-administrador" "token-de-a-em-b" "destino-outro-host" "destino-outra-porta" "destino-outro-realm"
   "transporte-falha" "sessao-antiga-apos-revogar" "novo-login-apos-revogar"])
(def ^:private expected-arrivals 13)

;; Só o rótulo chega ao relatório: a expressão conferida é sempre um booleano.
(defn- check [case-name label ok?]
  (is (true? ok?) (str case-name ": " label)))

;; --- servidor ---------------------------------------------------------------

(defn- recording
  "app com o registro de cada chegada: o que foi pedido e o que saiu. Do cookie, só a presença."
  [app seen]
  (fn [request]
    (let [arrival {:method (:request-method request)
                   :uri (:uri request)
                   :query (:query-string request)
                   :cookie? (contains? (:headers request) "cookie")}
          response (try (app request)
                        (catch Throwable failure
                          (swap! seen conj arrival)
                          (throw failure)))]
      (swap! seen conj (assoc arrival
                              :status (:status response)
                              :body (:body response)
                              :correlation (get-in response [:headers "x-correlation-id"])))
      response)))

;; --- processo cliente -------------------------------------------------------

(defn- settings []
  (let [run (System/getenv "IDP_SDK_RUN")
        node-home (System/getenv "NODE_HOME")
        node (io/file (str node-home) "bin" "node")
        consumer (io/file ".local/generated/npm" (str run) "consumidor")]
    (when-not (and run
                   (re-matches #"[A-Za-z0-9][A-Za-z0-9._-]*" run)
                   node-home
                   (.canExecute node)
                   (.isDirectory (io/file consumer "node_modules/@poc-idp/admin-client")))
      (throw (ex-info "IDP_SDK_RUN ou NODE_HOME inválido" {})))
    {:node (.getAbsolutePath node) :consumer (.getCanonicalPath consumer)}))

;; Ambiente vazio e HOME novo: a SDK não alcança credenciais, perfis nem proxies de quem roda.
(defn- start-client [{:keys [node consumer]} port ^File home]
  (let [builder (ProcessBuilder. ^"[Ljava.lang.String;" (into-array String [node client-script consumer (str port)]))
        environment (.environment builder)]
    (.clear environment)
    (doseq [[variable value] {"HOME" (.getPath home)
                              "TMPDIR" (.getPath home)
                              "PATH" "/usr/bin:/bin"
                              "AWS_CONFIG_FILE" "/dev/null"
                              "AWS_SHARED_CREDENTIALS_FILE" "/dev/null"}]
      (.put environment variable value))
    (.redirectError builder ProcessBuilder$Redirect/DISCARD)
    (let [process (.start builder)]
      {:process process
       :in (io/writer (.getOutputStream process))
       :out (io/reader (.getInputStream process))})))

(defn- receive [{:keys [^Process process ^BufferedReader out]}]
  (let [line (deref (future (.readLine out)) reply-deadline-ms nil)]
    (when-not line
      (.destroyForcibly process)
      (throw (ex-info "cliente sem resposta no prazo" {})))
    (json/read-str line)))

(defn- finish-client
  "Depois da última resposta: fecha o stdin e exige EOF sem linha excedente, fim no prazo e rc 0. Prazo vencido, sinal,
  outro rc e processo não recolhido reprovam."
  [{:keys [^Process process ^Writer in ^BufferedReader out]}]
  (.close in)
  (let [extra (deref (future (.readLine out)) exit-deadline-ms ::pending)
        ended? (.waitFor process exit-deadline-ms TimeUnit/MILLISECONDS)]
    (check "cliente" "nenhuma linha excedente até o EOF" (nil? extra))
    (check "cliente" "fim no prazo" ended?)
    (check "cliente" "saída normal com rc 0" (and ended? (zero? (.exitValue process))))))

(defn- kill-client
  "Encerra só o processo que a prova abriu, se ainda estiver vivo, e confirma a coleta."
  [{:keys [^Process process]}]
  (when (.isAlive process)
    (.destroyForcibly process)
    (check "cliente" "processo recolhido após encerramento forçado" (.waitFor process 5 TimeUnit/SECONDS))))

(defn- remove-tree!
  "Apaga o HOME temporário criado pela prova, sem seguir links, e confirma."
  [^Path root]
  (with-open [paths (Files/walk root (make-array FileVisitOption 0))]
    (doseq [^Path path (reverse (vec (iterator-seq (.iterator paths))))]
      (Files/delete path)))
  (check "cliente" "temporário removido" (Files/notExists root (make-array LinkOption 0))))

;; --- um caso ----------------------------------------------------------------

(defn- call
  "Manda um caso ao cliente e devolve a resposta dele junto das chegadas ao servidor durante o caso. A sessão vai só
  pelo stdin do filho."
  [{:keys [client seen stage cases]} case-name {:keys [realm token input]} options]
  (reset! stage case-name)
  (swap! cases conj case-name)
  (let [before (count @seen)
        message (merge {"caso" case-name
                        "entrada" (merge {"realm" (str realm)} input)
                        "sessao" {"realm" (str realm) "token" token}}
                       options)
        ^Writer in (:in client)]
    (.write in (str (json/write-str message) "\n"))
    (.flush in)
    (let [reply (receive client)]
      {:reply reply :arrivals (subvec @seen before)})))

(defn- report [case-name {:keys [reply arrivals]}]
  (println (json/write-str {"caso" case-name
                            "ok" (get reply "ok")
                            "status" (get reply "status")
                            "codigo" (get reply "codigo")
                            "erro" (get reply "nome")
                            "classeTipada" (get reply "classeTipada")
                            "correlacaoNoCampo" (some? (get reply "correlationId"))
                            "correlacaoNaResposta" (some? (get-in reply ["resposta" "correlationId"]))
                            "chegadas" (count arrivals)
                            "chamadas" (get reply "chamadas")
                            "enviadas" (get reply "enviadas")
                            "attempts" (get reply "attempts")})))

(defn- one-trip
  "Confere a ida única, sem retry, e devolve a chegada."
  [case-name {:keys [reply arrivals]} {:keys [realm token]}]
  (check case-name "resposta do caso pedido" (= case-name (get reply "caso")))
  (check case-name "uma única chegada ao servidor" (= 1 (count arrivals)))
  (check case-name "um envio e uma tentativa" (= [1 1 1] (mapv #(get reply %) ["chamadas" "enviadas" "attempts"])))
  (let [{:keys [method uri cookie?] :as arrival} (first arrivals)]
    (check case-name "GET na rota do realm" (= [:get (str "/realms/" realm "/admin/users")] [method uri]))
    (check case-name "cookie só quando há sessão" (= (some? token) cookie?))
    arrival))

(defn- success
  "200: o JSON integral do provedor é igual à saída pública da SDK; o correlationId vem do cabeçalho."
  [context case-name request]
  (let [{:keys [reply] :as result} (call context case-name request {})
        {:keys [status body correlation]} (one-trip case-name result request)
        output (get reply "saida")]
    (check case-name "200 nos dois lados" (= [200 200] [status (get reply "status")]))
    (check case-name "correlationId da mesma resposta"
           (and (some? correlation) (= correlation (get reply "correlationId"))))
    (check case-name "página bruta integral igual à saída da SDK" (= (some-> body json/read-str) output))
    (check case-name "tipos preservados" (true? (get reply "tipos")))
    (report case-name result)
    output))

(defn- preserved?
  "O valor do provedor está em ao menos um lugar público do erro e nenhum lugar traz outro."
  [wire-value & places]
  (and (some? wire-value)
       (boolean (some #(= wire-value %) places))
       (every? #(or (nil? %) (= wire-value %)) places)))

(defn- check-refusal
  "Erro do provedor: status, error.code e x-correlation-id daquela resposta, onde quer que a SDK os exponha."
  [case-name {:keys [reply] :as result} request [expected-status expected-code]]
  (let [{:keys [status body correlation]} (one-trip case-name result request)]
    (check case-name "status do provedor" (= expected-status status))
    (check case-name "corpo do provedor só com o error.code"
           (= {"error" {"code" expected-code}} (some-> body json/read-str)))
    (check case-name "rejeição sem dados de página"
           (and (false? (get reply "ok")) (false? (get reply "temDados"))))
    (check case-name "status preservado"
           (preserved? status (get reply "status") (get-in reply ["resposta" "status"])))
    (check case-name "exceção Smithy correspondente ao status"
           (and (true? (get reply "classeTipada"))
                (= ({400 "InvalidRequest" 401 "Unauthenticated" 403 "Forbidden"} status)
                   (get reply "nome"))))
    (check case-name "error.code preservado" (preserved? expected-code (get reply "codigo")))
    (check case-name "x-correlation-id preservado"
           (preserved? correlation (get reply "correlationId") (get-in reply ["resposta" "correlationId"])))
    (report case-name result)))

(defn- refused [context case-name request expected]
  (check-refusal case-name (call context case-name request {}) request expected))

;; A SDK gerada não valida intervalo, e nenhum erro dela identifica uma recusa local de entrada. Sem chegada ao servidor
;; o caso reprova, sem ser tratado como validação e sem GET por fora da SDK.
(defn- limit-zero [context request]
  (let [case-name "limit-zero"
        result (call context case-name request {})]
    (check case-name "a SDK enviou limit=0" (= ["limit=0"] (mapv :query (:arrivals result))))
    (check-refusal case-name result request [400 "invalid_request"])))

(defn- not-sent
  "Nada sai: o cliente falha antes do envio, o servidor não vê chegada e o erro não traz dado HTTP."
  [context case-name request options expected-name]
  (let [{:keys [reply arrivals] :as result} (call context case-name request options)]
    (check case-name "nenhuma chegada ao servidor" (empty? arrivals))
    (check case-name "uma chamada ao transporte, nenhum envio e uma tentativa"
           (= [1 0 1] (mapv #(get reply %) ["chamadas" "enviadas" "attempts"])))
    (check case-name "erro local esperado" (= expected-name (get reply "nome")))
    (check case-name "nenhum dado HTTP"
           (every? #(nil? (get reply %)) ["status" "codigo" "correlationId" "resposta" "saida"]))
    (report case-name result)))

;; --- cenários ---------------------------------------------------------------

(defn- world! [admin-ds]
  (let [suffix (str (UUID/randomUUID))
        a (:id (realms/create! admin-ds (str "SDK A " suffix)))
        b (:id (realms/create! admin-ds (str "SDK B " suffix)))
        world (into {:a a :b b}
                    (for [[key realm label] [[:chief a "chefe"] [:ana a "ana"] [:bruno a "bruno"] [:carla a "carla"]
                                             [:chief-b b "chefe"] [:ana-b b "ana"]]]
                      [key (delegation/account! admin-ds realm label)]))]
    (doseq [{:keys [realm id]} [(:chief world) (:chief-b world)]]
      (auth/operator-write! admin-ds realm id "grant_admin"))
    world))

(defn- page-of [output]
  [(mapv #(get % "id") (get output "users"))
   (get output "total")
   (get output "limit")
   (get output "offset")])

(defn- expected-page [accounts total limit offset]
  [(mapv #(str (:id %)) accounts) total limit offset])

(defn- reads!
  "Os 200 de A: conteúdo conhecido pelas fixtures, além da igualdade com o corpo do provedor."
  [context {:keys [ana bruno carla]} admin]
  (let [page (fn [case-name input]
               (success context case-name (assoc admin :input input)))
        everyone [ana bruno carla]
        all (page "a-administrador" {})]
    (check "a-administrador" "contas comuns de A, em ordem" (= (expected-page everyone 3 20 0) (page-of all)))
    (check "a-administrador" "e-mails de A"
           (= (mapv :email everyone) (mapv #(get % "email") (get all "users"))))
    (check "a-administrador" "created_at em texto ISO"
           (every? #(re-matches #"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z" (str (get % "created_at"))) (get all "users")))
    (check "pagina-1" "duas primeiras" (= (expected-page [ana bruno] 3 2 0) (page-of (page "pagina-1" {"limit" 2}))))
    (check "pagina-2" "a terceira"
           (= (expected-page [carla] 3 2 2) (page-of (page "pagina-2" {"limit" 2 "offset" 2}))))
    (check "busca" "só a ana de A" (= (expected-page [ana] 1 20 0) (page-of (page "busca" {"q" "ANA-"}))))
    (check "pagina-vazia" "vazia com total" (= (expected-page [] 3 20 10) (page-of (page "pagina-vazia" {"offset" 10}))))
    (check "teto" "limit efetivo 100" (= (expected-page everyone 3 100 0) (page-of (page "teto" {"limit" 100000}))))))

(defn- scenarios! [{:keys [seen] :as context} admin-ds runtime-ds]
  (let [{:keys [a b chief ana chief-b ana-b] :as world} (world! admin-ds)
        token (delegation/login runtime-ds chief)
        admin {:realm a :token token}]
    (reads! context world admin)
    (refused context "a-sem-cookie" (assoc admin :token nil) [401 "unauthenticated"])
    (limit-zero context (assoc admin :input {"limit" 0}))
    (refused context "sem-mandato" {:realm a :token (delegation/login runtime-ds ana)} [403 "forbidden"])
    (let [own (success context "b-administrador" {:realm b :token (delegation/login runtime-ds chief-b)})]
      (check "b-administrador" "só a conta comum de B" (= (expected-page [ana-b] 1 20 0) (page-of own))))
    (refused context "token-de-a-em-b" {:realm b :token token} [401 "unauthenticated"])
    (not-sent context "destino-outro-host" admin {"desvio" "host"} "DestinoRecusado")
    (not-sent context "destino-outra-porta" admin {"desvio" "porta"} "DestinoRecusado")
    (not-sent context "destino-outro-realm" (assoc admin :input {"realm" (str b)}) {} "DestinoRecusado")
    ;; TimeoutError é repetível para a SDK: uma só chamada ao transporte mostra que não há retry.
    (not-sent context "transporte-falha" admin {"falha" true} "TimeoutError")
    (auth/operator-write! admin-ds a (:id chief) "revoke_admin")
    (refused context "sessao-antiga-apos-revogar" admin [401 "unauthenticated"])
    (refused context "novo-login-apos-revogar" {:realm a :token (delegation/login runtime-ds chief)} [403 "forbidden"])
    (let [correlations (keep :correlation @seen)]
      (check "todos" "cada resposta teve a própria correlação"
             (and (= (count correlations) (count @seen)) (apply distinct? correlations))))))

(defn- check-totals [cases seen]
  (check "total" "todos os casos, uma vez e na ordem" (= case-names cases))
  (check "total" "chegadas ao servidor" (= expected-arrivals (count seen)))
  (println (json/write-str {"casos" (count cases) "chegadas" (count seen)})))

(defn- converse!
  "Partida, cenários e encerramento de um cliente já aberto."
  [{:keys [client stage cases seen] :as context} consumer admin-ds runtime-ds]
  (let [ready (receive client)]
    (check "cliente" "SDK importada do consumidor isolado"
           (str/starts-with? (str (get ready "sdk")) (str consumer "/node_modules/@poc-idp/admin-client/")))
    (when-not (true? (get ready "pronto"))
      (println (json/write-str (select-keys ready ["nome" "codigo"])))
      (throw (ex-info "cliente não partiu" {}))))
  (reset! stage "preparação das contas")
  (scenarios! context admin-ds runtime-ds)
  (reset! stage "encerramento do cliente")
  (finish-client client)
  ;; Depois do fim do filho, com o servidor ainda no ar: chegada tardia também conta.
  (check-totals @cases @seen))

(defn- prove! [stage {:keys [consumer] :as config}]
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [seen (atom [])
          app (recording (server/handler runtime-ds delegation/origin false) seen)
          ^Server jetty (server-jetty/serve app "127.0.0.1" 0)]
      (try
        (let [port (.getLocalPort ^ServerConnector (first (.getConnectors jetty)))
              home (Files/createTempDirectory "poc-idp-sdk-" (make-array FileAttribute 0))]
          (try
            (reset! stage "partida do cliente")
            (let [client (start-client config port (.toFile home))]
              (try
                (converse! {:client client :seen seen :stage stage :cases (atom [])} consumer admin-ds runtime-ds)
                (finally (kill-client client))))
            (finally (remove-tree! home))))
        (finally (server-jetty/stop! jetty))))))

(defn run-proof
  "Roda a prova e devolve o sumário de clojure.test para o runner de integração."
  []
  (binding [test/*report-counters* (ref test/*initial-report-counters*)]
    (let [stage (atom "configuração (IDP_SDK_RUN e NODE_HOME)")]
      (try
        (prove! stage (settings))
        (catch Throwable failure
          (is false (str "exceção " (.getSimpleName (class failure)) " na etapa " @stage))))
      (let [summary (assoc @test/*report-counters* :type :summary)]
        (test/do-report summary)
        summary))))
