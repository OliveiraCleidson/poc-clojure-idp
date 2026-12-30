(ns poc-idp.installation-rename-route-unit-test
  "A troca de nome pela instalação: o handler real com o adaptador substituído por um dublê, e o adaptador sobre JDBC
  falso. Só dados sintéticos; token, CSRF e nome só entram em asserção como booleano."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.sql SQLException SQLTimeoutException]
           [java.util UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private master "00000000-0000-4000-8000-00000000000a")
(def ^:private target "00000000-0000-4000-8000-00000000000b")
(def ^:private token (apply str (repeat 43 "s")))
(def ^:private csrf (apply str (repeat 43 "c")))
(def ^:private session-cookie (str "idp_session_" master))
(def ^:private csrf-cookie (str "idp_csrf_" master))
(def ^:private cookie (str session-cookie "=" token "; " csrf-cookie "=" csrf))
(def ^:private new-name "Escola Sintética")

(defmacro ^:private holds
  "Só o booleano e o rótulo chegam ao relatório."
  [label form]
  `(let [held# (try (boolean ~form) (catch Exception _# false))]
     (is held# ~label)))

(defn- path [from to]
  (str "/realms/" from "/installation/realms/" to "/rename"))

(defn- body [value]
  (json/write-str {:name value}))

(def ^:private boundary-value (apply str (repeat 120 "é")))

(defn- body-of-bytes [value target-size]
  (let [base (json/write-str {:name value} {:escape-unicode false})
        padding (- target-size (alength (.getBytes ^String base "UTF-8")))
        result (str base (apply str (repeat padding " ")))]
    (when-not (= target-size (alength (.getBytes ^String result "UTF-8")))
      (throw (IllegalArgumentException. "fixture byte size mismatch")))
    result))

(defn- request
  "O pedido que passa. headers com valor nil retira o cabeçalho; content é texto ou bytes."
  [& {:keys [method uri query headers content]
      :or {method :post uri (path master target) content (body new-name)}}]
  {:request-method method
   :uri uri
   :query-string query
   :headers (into {} (remove (comp nil? val))
                  (merge {"origin" origin "content-type" "application/json" "cookie" cookie "x-csrf-token" csrf}
                         headers))
   :body (ByteArrayInputStream. (if (string? content) (.getBytes ^String content "UTF-8") content))})

(defn- send!
  "Resposta do handler real, o log e os argumentos de cada chamada ao adaptador, que responde com answer."
  [sent & {:keys [configured secure? answer]
           :or {configured origin secure? true answer (fn [] {:status :ok :changed true})}}]
  (let [calls (atom [])
        response (atom nil)
        app (server/handler nil configured secure?)
        log (with-redefs [auth/rename-realm! (fn [& arguments]
                                               (swap! calls conj (vec arguments))
                                               (answer))]
              (with-out-str (reset! response (app sent))))]
    {:response @response :log log :calls @calls}))

(defn- outcome
  "[status código] de uma recusa, ou [status corpo] do sucesso."
  [{:keys [status body]}]
  (let [answer (try (json/read-str body) (catch Exception _ nil))]
    [status (get-in answer ["error" "code"] answer)]))

(defn- silent?
  "Nenhum cookie emitido e nada do pedido no log."
  [{:keys [response log]}]
  (and (not (contains? (:headers response) "set-cookie"))
       (not-any? #(str/includes? log %) [token csrf new-name master target])))

(defn- refused-without-call
  "expected é o par de outcome. O adaptador não é chamado."
  [label expected sent & options]
  (let [result (apply send! sent options)]
    (is (= expected (outcome (:response result))) label)
    (is (zero? (count (:calls result))) label)
    (holds label (silent? result))))

(deftest a-guarded-request-reaches-the-adapter-once-and-answers-only-changed
  (doseq [changed [true false]]
    (let [{:keys [response calls] :as result} (send! (request) :answer (fn [] {:status :ok :changed changed}))
          [[ds from to sent-name sent-token correlation :as arguments]] calls]
      (is (= [200 {"changed" changed}] (outcome response)))
      (is (= "application/json; charset=utf-8" (get-in response [:headers "content-type"])))
      (is (= "no-store" (get-in response [:headers "cache-control"])))
      (holds "uma chamada com origem, alvo, nome e token, nesta ordem"
             (and (= 1 (count calls)) (= 6 (count arguments)) (nil? ds)
                  (= [(UUID/fromString master) (UUID/fromString target) new-name token]
                     [from to sent-name sent-token])))
      (holds "a correlação é a do servidor, a mesma da resposta"
             (= (str correlation) (get-in response [:headers "x-correlation-id"])))
      (holds "sem cookie e sem valor de entrada no log" (silent? result))))
  (testing "a correlação do cliente é ignorada e a origem configurada com barra final vale sem ela"
    (let [chosen (str (UUID/randomUUID))
          {:keys [response calls]} (send! (request :headers {"x-correlation-id" chosen}) :configured (str origin "/"))]
      (is (= 200 (:status response)))
      (holds "correlação nova" (not= chosen (str (last (first calls))))))))

(deftest the-route-exists-only-over-configured-https-and-post
  (doseq [method [:get :put :patch :delete :head]]
    (refused-without-call (str "método " method) [404 "not_found"] (request :method method)))
  (refused-without-call "sem secure?" [404 "not_found"] (request) :secure? false)
  (doseq [configured ["http://idp.example.test" "https://idp.example.test/base" nil]]
    (refused-without-call (str "origem configurada " (pr-str configured)) [404 "not_found"] (request)
                          :configured configured)))

(deftest labels-must-be-canonical-distinct-uuids
  (doseq [[label from to] [["master em maiúsculas" (str/upper-case master) target]
                           ["alvo em maiúsculas" master (str/upper-case target)]
                           ["iguais" master master]
                           ["alvo curto" master "1-1-1-1-1"]
                           ["master sem forma" "x" target]]]
    (refused-without-call label [400 "invalid_request"] (request :uri (path from to)))))

(deftest the-structural-guard-refuses-before-the-database
  (let [other (str session-cookie "=" (apply str (repeat 43 "o")))]
    (doseq [[label headers]
            [["Authorization" {"authorization" (str "Bearer " token)}]
             ["Authorization em maiúsculas" {"Authorization" "Basic c2ludGV0aWNv"}]
             ["Authorization vazio" {"authorization" ""}]
             ["sem Origin" {"origin" nil}]
             ["Origin null" {"origin" "null"}]
             ["Origin de outro host" {"origin" "https://outro.example.test"}]
             ["Origin com barra" {"origin" (str origin "/")}]
             ["Origin em maiúsculas" {"origin" "https://IDP.example.test"}]
             ["Origin com a porta padrão" {"origin" (str origin ":443")}]
             ["Origin repetido em outra caixa" {"Origin" origin}]
             ["Origin fundido" {"origin" (str origin ", " origin)}]
             ["Origin em lista" {"origin" [origin origin]}]
             ["sem X-CSRF-Token" {"x-csrf-token" nil}]
             ["CSRF divergente" {"x-csrf-token" (apply str (repeat 43 "d"))}]
             ["CSRF vazio" {"x-csrf-token" ""}]
             ["CSRF repetido em outra caixa" {"X-CSRF-Token" csrf}]
             ["CSRF fundido" {"x-csrf-token" (str csrf "," csrf)}]
             ["CSRF em lista" {"x-csrf-token" [csrf csrf]}]
             ["sem Cookie" {"cookie" nil}]
             ["sem cookie de sessão" {"cookie" (str csrf-cookie "=" csrf)}]
             ["sem cookie CSRF" {"cookie" (str session-cookie "=" token)}]
             ["sessão vazia" {"cookie" (str session-cookie "=; " csrf-cookie "=" csrf)}]
             ["cookies de outro realm" {"cookie" (str/replace cookie master target)}]
             ["sessão repetida" {"cookie" (str cookie "; " other)}]
             ["CSRF de cookie repetido" {"cookie" (str cookie "; " csrf-cookie "=" csrf)}]
             ["sessão repetida em maiúsculas" {"cookie" (str cookie "; " (str/upper-case session-cookie) "=x")}]
             ["CSRF repetido em maiúsculas" {"cookie" (str cookie "; " (str/upper-case csrf-cookie) "=" csrf)}]
             ["nome sem valor ao lado do válido" {"cookie" (str cookie "; " session-cookie)}]
             ["dois cabeçalhos Cookie" {"Cookie" other}]
             ["cabeçalhos Cookie fundidos" {"cookie" (str cookie "," other)}]
             ["Cookie em lista" {"cookie" [cookie other]}]]]
      (refused-without-call label [403 "request_rejected"] (request :headers headers)))))

(deftest only-one-strict-name-is-read
  (let [outer (fn [inner] (str "{\"name\":\"" inner "\"}"))]
    (doseq [[label options]
            [["query" {:query "x=1"}]
             ["query vazia" {:query ""}]
             ["sem Content-Type" {:headers {"content-type" nil}}]
             ["formulário" {:headers {"content-type" "application/x-www-form-urlencoded"}}]
             ["charset indevido" {:headers {"content-type" "application/json; charset=iso-8859-1"}}]
             ["parâmetro a mais" {:headers {"content-type" "application/json; charset=utf-8; x=1"}}]
             ["Content-Type repetido" {:headers {"Content-Type" "application/json"}}]
             ["vazio" {:content ""}]
             ["não é objeto" {:content "[\"name\"]"}]
             ["sem name" {:content "{}"}]
             ["outro campo" {:content "{\"nome\":\"A\"}"}]
             ["campo extra" {:content "{\"name\":\"A\",\"active\":true}"}]
             ["name duplicado" {:content "{\"name\":\"A\",\"name\":\"B\"}"}]
             ["name duplicado por escape" {:content "{\"name\":\"A\",\"n\\u0061me\":\"B\"}"}]
             ["texto após o objeto" {:content "{\"name\":\"A\"} x"}]
             ["segundo objeto" {:content "{\"name\":\"A\"}{\"name\":\"B\"}"}]
             ["name numérico" {:content "{\"name\":1}"}]
             ["name nulo" {:content "{\"name\":null}"}]
             ["espaço que o JSON não admite" {:content (str \formfeed "{\"name\":\"A\"}")}]
             ["escape inexistente" {:content (outer "a\\x")}]
             ["escape incompleto" {:content (outer "a\\u12")}]
             ["controle cru" {:content (outer (str "a" \tab "b"))}]
             ["nome vazio" {:content (outer "")}]
             ["só espaços" {:content (body "   ")}]
             ["só espaço não separável" {:content (body "\u00a0\u2007")}]
             ["só separador de linha" {:content (body "\u2028")}]
             ["quebra de linha" {:content (body "a\nb")}]
             ["nulo" {:content (outer "a\\u0000")}]
             ["DEL" {:content (outer "a\\u007f")}]
             ["controle C1" {:content (outer "a\\u0085")}]
             ["surrogate alto só" {:content (outer "a\\ud800")}]
             ["surrogate baixo só" {:content (outer "\\udc00a")}]
             ["surrogates invertidos" {:content (outer "\\udc00\\ud800")}]
             ["UTF-8 inválido" {:content (byte-array (concat (.getBytes "{\"name\":\"a" "UTF-8") [-1]
                                                             (.getBytes "\"}" "UTF-8")))}]
             ["surrogate codificado em UTF-8" {:content (byte-array (concat (.getBytes "{\"name\":\"" "UTF-8")
                                                                            [-19 -96 -128]
                                                                            (.getBytes "\"}" "UTF-8")))}]
             ["BOM" {:content (str "\ufeff" (body "A"))}]
             ["121 escalares" {:content (body (apply str (repeat 121 "a")))}]
             ["121 suplementares" {:content (body (apply str (repeat 121 "\ud83d\ude00")))}]
             ["2049 bytes antes do adaptador" {:content (body-of-bytes boundary-value 2049)}]
             ["muitos escapes" {:content (outer (apply str (repeat 1010 "\\n")))}]]]
      (refused-without-call label [400 "invalid_request"] (apply request (mapcat identity options))))))

(deftest exact-body-boundary-is-measured-in-utf8-bytes
  (let [accepted (body-of-bytes boundary-value 2048)
        refused (body-of-bytes boundary-value 2049)]
    (is (= 2048 (alength (.getBytes ^String accepted "UTF-8"))))
    (is (= 2049 (alength (.getBytes ^String refused "UTF-8"))))
    (is (< (count accepted) (alength (.getBytes ^String accepted "UTF-8"))))
    (is (= accepted (subs refused 0 (dec (count refused)))))))

(deftest a-valid-name-goes-as-received
  (doseq [[label content expected]
          [["um caractere" (body "A") "A"]
           ["pontas preservadas" (body "  A  ") "  A  "]
           ["sem normalizar" (body "e\u0301") "e\u0301"]
           ["120 escalares" (body (apply str (repeat 120 "a"))) (apply str (repeat 120 "a"))]
           ["120 suplementares em UTF-8" (str "{\"name\":\"" (apply str (repeat 120 "\ud83d\ude00")) "\"}")
            (apply str (repeat 120 "\ud83d\ude00"))]
           ["120 suplementares escapados" (str "{\"name\":\"" (apply str (repeat 120 "\\ud83d\\ude00")) "\"}")
            (apply str (repeat 120 "\ud83d\ude00"))]
           ["espaço do JSON em volta" " \r\n\t{ \"name\" : \"A\" }\n" "A"]
           ["chave name escapada" "{\"n\\u0061me\":\"A\"}" "A"]
           ["exatos 2048 bytes multibyte" (body-of-bytes boundary-value 2048)
            boundary-value]
           ["escapes válidos" "{\"name\":\"a\\\"b\\\\c\\/d\"}" "a\"b\\c/d"]]]
    (doseq [media ["application/json" "application/json; charset=utf-8" "APPLICATION/JSON;charset=\"UTF-8\""]]
      (let [{:keys [response calls]} (send! (request :content content :headers {"content-type" media}))]
        (is (= 200 (:status response)) label)
        (holds label (= expected (nth (first calls) 3)))))))

(deftest refusals-and-failures-are-never-success-and-never-retried
  (doseq [[status expected] [[:session-invalid [401 "unauthenticated"]]
                             [:forbidden [403 "forbidden"]]
                             [:reauthentication-required [403 "reauthentication_required"]]
                             [:not-found [404 "not_found"]]
                             [:invalid-request [400 "invalid_request"]]]]
    (let [{:keys [response calls] :as result} (send! (request) :answer (fn [] {:status status}))]
      (is (= expected (outcome response)) status)
      (is (= 1 (count calls)) status)
      (when (= :reauthentication-required status)
        (holds "correlação HTTP igual à do único envio"
               (and (= 1 (count calls))
                    (= (str (last (first calls))) (get-in response [:headers "x-correlation-id"])))))
      (holds "sem cookie e sem valor no log" (silent? result))))
  (let [marker "causa-sintetica-que-nao-sai"
        failures [["sessão sem forma" (ex-info marker {:code :session-invalid}) [401 "unauthenticated"]]
                  ["falha SQL" (SQLException. marker "08006") [503 "unavailable"]]
                  ["tempo esgotado" (SQLTimeoutException. marker "57014") [503 "unavailable"]]
                  ["função ausente" (SQLException. marker "42883") [503 "unavailable"]]
                  ["resposta desconhecida" (ex-info marker {:code :unexpected-rename-result}) [503 "unavailable"]]
                  ["log de parâmetros" (ex-info marker {:code :unsafe-database-logging :reason :parameter-logging})
                   [503 "unavailable"]]
                  ["falha qualquer" (IllegalStateException. marker) [503 "unavailable"]]]]
    (doseq [[label failure expected] failures]
      (let [{:keys [response calls log] :as result} (send! (request) :answer (fn [] (throw failure)))]
        (is (= expected (outcome response)) label)
        (is (= 1 (count calls)) label)
        (holds label (not (str/includes? (str log (:body response)) marker)))
        (holds label (silent? result))))))

(defn- adapter
  "Chama auth/rename-realm! com JDBC falso que responde row. Devolve o resultado ou o código da recusa, o SQL enviado e
  se o corpo da transação terminou, que é quando ela é confirmada."
  [row sent-token]
  (let [statements (atom [])
        committed (atom false)
        options (atom nil)
        result (with-redefs [jdbc/transact (fn [_ run settings]
                                             (reset! options settings)
                                             (let [value (run ::tx)]
                                               (reset! committed true)
                                               value))
                             db/parameter-exposure (fn [_] nil)
                             jdbc/execute-one! (fn [_ statement & _]
                                                 (swap! statements conj statement)
                                                 row)]
                 (try (auth/rename-realm! ::ds ::master ::target new-name sent-token ::correlation)
                      (catch clojure.lang.ExceptionInfo failure (:code (ex-data failure)))))]
    {:result result :statements @statements :committed? @committed :options @options}))

(deftest the-adapter-makes-one-call-commits-refusals-and-rejects-unknown-answers
  (let [{:keys [result statements committed? options]} (adapter {:rename_status "ok" :name_changed false} token)]
    (is (= {:status :ok :changed false} result))
    (is (true? committed?))
    (is (= {:isolation :read-committed} options))
    (holds "uma chamada, na ordem origem, alvo, nome, token e correlação"
           (= [[(str "SELECT rename_status, name_changed FROM idp_api.rename_realm("
                     "?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)")
                ::master ::target new-name token ::correlation]]
              statements)))
  (doseq [[sql status] [["session_invalid" :session-invalid] ["forbidden" :forbidden] ["not_found" :not-found]
                        ["invalid_request" :invalid-request] ["reauthentication_required" :reauthentication-required]]]
    (let [{:keys [result committed?]} (adapter {:rename_status sql :name_changed nil} token)]
      (is (= {:status status} result) sql)
      (is (true? committed?) sql)))
  (doseq [row [nil {} {:rename_status "ok" :name_changed nil} {:rename_status "ok" :name_changed "true"}
               {:rename_status "outro" :name_changed true}]]
    (let [{:keys [result committed?]} (adapter row token)]
      (is (= :unexpected-rename-result result))
      (is (false? committed?))))
  (doseq [sent [nil "" "curto" (str token "!")]]
    (let [{:keys [result statements]} (adapter {:rename_status "ok" :name_changed true} sent)]
      (is (= :session-invalid result))
      (is (empty? statements)))))
