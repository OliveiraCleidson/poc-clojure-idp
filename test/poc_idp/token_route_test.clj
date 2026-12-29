(ns poc-idp.token-route-test
  "Ligação de POST /realms/<uuid>/token ao handler do servidor, com dublês no assinador e na troca. Sem banco."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.client :as oauth-client]
            [poc-idp.oauth.exchange :as oauth-exchange]
            [poc-idp.oauth.signing :as oauth-signing]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.nio.charset StandardCharsets]
           [java.util Base64]))

(def ^:private realm #uuid "00000000-0000-4000-8000-000000000001")
(def ^:private sentinel "SENTINELA-rota")

(def ^:private form-body
  (str "grant_type=authorization_code&client_id=00000000-0000-4000-8000-0000000000aa"
       "&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb&code=" sentinel "-code&code_verifier=" sentinel "-verifier"))

(defn- token-request [body]
  {:request-method :post
   :uri (str "/realms/" realm "/token")
   :headers {"content-type" "application/x-www-form-urlencoded"
             "cookie" (str "idp_session_" realm "=" sentinel)}
   :body (ByteArrayInputStream. (.getBytes ^String body StandardCharsets/UTF_8))})

(def ^:private origin "https://idp.example.test")

(defn- answer [app request]
  (let [response (atom nil)
        log (with-out-str (reset! response (app request)))]
    {:response @response :log log}))

(defn- call
  "A resposta do servidor montado sem banco, com as chaves dadas (nenhuma por padrão), e o log do pedido."
  ([request] (answer (server/handler nil origin true) request))
  ([request signing-keys] (answer (server/handler nil origin true signing-keys) request)))

(defn- logged [result]
  (json/read-str (str/trim (:log result))))

(defn- token-headers [response]
  (mapv #(get (:headers response) %) ["content-type" "cache-control" "pragma" "vary"]))

(def ^:private expected-headers ["application/json" "no-store" "no-cache" "Origin"])

(deftest without-a-key-the-route-is-unavailable-and-nothing-is-exchanged
  (let [exchanged (atom 0)
        signed (atom 0)]
    (with-redefs-fn {#'oauth-exchange/exchange! (fn [& _] (swap! exchanged inc) {:status :invalid-grant})
                     #'oauth-signing/signer (fn [& _]
                                              (swap! signed inc)
                                              (throw (ex-info sentinel {:code :signer-unavailable})))}
      (fn []
        (doseq [[label result] [["sem configuração" (call (token-request form-body))]
                                ["realm sem chave" (call (token-request form-body) ::keys)]]]
          (testing label
            (let [response (:response result)]
              (is (= 503 (:status response)))
              (is (= {"error" "temporarily_unavailable"} (json/read-str (:body response))))
              (is (= expected-headers (token-headers response)))
              (is (get (:headers response) "x-correlation-id"))
              (is (not (contains? (:headers response) "set-cookie")))
              (is (= ["http_request" 503 nil] (mapv (logged result) ["event" "status" "csrf_match"])))
              (is (not (str/includes? (str (:body response) (:log result)) sentinel))))))))
    (is (= 1 @signed) "sem chaves o assinador não é chamado")
    (is (zero? @exchanged))))

(deftest a-configured-realm-answers-from-the-exchange-without-reading-the-cookie
  (let [signed (atom [])
        exchanged (atom [])]
    (with-redefs-fn {#'oauth-signing/signer (fn [& args] (swap! signed conj (vec args)) ::issue)
                     #'oauth-exchange/exchange! (fn [_ds realm-id grant issue!]
                                                  (swap! exchanged conj [realm-id (:code grant) issue!])
                                                  {:status :ok :body "{\"token_type\":\"Bearer\"}"})}
      (fn []
        (let [result (call (token-request form-body) ::keys)]
          (is (= 200 (get-in result [:response :status])))
          (is (= "{\"token_type\":\"Bearer\"}" (get-in result [:response :body])))
          (is (= expected-headers (token-headers (:response result))))
          (is (not (str/includes? (:log result) sentinel))))))
    (is (= [[::keys origin realm]] @signed))
    (is (= [[realm (str sentinel "-code") ::issue]] @exchanged))))

(deftest signing-keys-are-loaded-only-when-declared-and-a-refusal-says-nothing
  (let [load-signing-keys @#'server/load-signing-keys
        read-from (atom [])
        refusal (fn [directory public-origin]
                  (try (load-signing-keys directory public-origin)
                       nil
                       (catch clojure.lang.ExceptionInfo exception
                         [(ex-message exception) (ex-data exception) (ex-cause exception)])))
        refused ["Configuração de assinatura inválida" {:code :configuration} nil]]
    (with-redefs-fn {#'oauth-signing/load-keys (fn [directory] (swap! read-from conj directory) ::keys)}
      (fn []
        (is (nil? (load-signing-keys nil origin)))
        (is (= ::keys (load-signing-keys "/chaves" origin)))
        (doseq [public-origin ["http://127.0.0.1:8080" "https://idp.example.test/base" nil]]
          (is (= refused (refusal "/chaves" public-origin)) (str public-origin)))))
    (is (= ["/chaves"] @read-from) "sem a variável ou sem origem HTTPS nada é lido")
    (with-redefs-fn {#'oauth-signing/load-keys (fn [_] (throw (ex-info sentinel {:path sentinel})))}
      (fn []
        (is (= refused (refusal sentinel origin)))
        (is (= refused (refusal "" origin)))))))

(deftest an-authorization-attempt-is-challenged-through-the-server-and-nothing-is-redeemed
  (let [exchanged (atom 0)]
    (with-redefs-fn {#'oauth-exchange/exchange! (fn [& _] (swap! exchanged inc) {:status :invalid-grant})}
      (fn []
        (doseq [[value status challenge] [[(str "bearer " sentinel) 401 "Bearer realm=\"poc-idp\""]
                                          [(str "Basic " sentinel ",Basic " sentinel) 400 nil]]]
          (let [result (call (assoc-in (token-request form-body) [:headers "authorization"] value) ::keys)
                response (:response result)]
            (is (= status (:status response)))
            (is (= challenge (get-in response [:headers "www-authenticate"])))
            (is (get (:headers response) "x-correlation-id"))
            (is (not (str/includes? (str (:headers response) (:body response) (:log result)) sentinel)))))))
    (is (zero? @exchanged))))

(deftest basic-goes-through-the-server-and-the-log-carries-nothing-of-it
  (let [client-secret (str "SENTINELA_segredo-" (apply str (repeat 24 "x")) "A")
        encoded (.encodeToString (Base64/getEncoder)
                                 (.getBytes (str "00000000-0000-4000-8000-0000000000aa:" client-secret)
                                            StandardCharsets/US_ASCII))
        request (fn [] (assoc-in (token-request form-body) [:headers "authorization"] (str "Basic " encoded)))
        printed #(str (:headers (:response %)) (:body (:response %)) (:log %))
        digests (atom [])]
    (with-redefs-fn {#'oauth-signing/signer (fn [& _] ::issue)
                     #'oauth-exchange/exchange! (fn [_ds _realm grant _issue!]
                                                  (swap! digests conj (count (:secret-hash grant)))
                                                  {:status :invalid-client})}
      (fn []
        (let [refused (call (request) ::keys)
              from-browser (call (assoc-in (request) [:headers "origin"] "https://app.example.test") ::keys)]
          (is (= [401 "Basic realm=\"poc-idp\""]
                 [(get-in refused [:response :status])
                  (get-in refused [:response :headers "www-authenticate"])]))
          (is (= ["http_request" 401 nil] (mapv (logged refused) ["event" "status" "csrf_match"])))
          (is (get-in refused [:response :headers "x-correlation-id"]))
          (is (= 400 (get-in from-browser [:response :status])))
          (is (nil? (get-in from-browser [:response :headers "access-control-allow-origin"])))
          (doseq [result [refused from-browser]]
            (is (true? (not-any? #(str/includes? (printed result) %) [client-secret encoded])))))))
    (is (= [32] @digests))))

(deftest the-route-answers-its-own-refusals-in-json
  (testing "acima do limite do corpo"
    (let [response (:response (call (token-request (str form-body "&x=" (apply str (repeat 8192 "a"))))))]
      (is (= 413 (:status response)))
      (is (= {"error" "invalid_request"} (json/read-str (:body response))))
      (is (= expected-headers (token-headers response)))))
  (testing "charset que wrap-params não lê"
    (let [request (assoc-in (token-request form-body) [:headers "content-type"]
                            "application/x-www-form-urlencoded; charset=x-inexistente")
          response (:response (call request))]
      (is (= 400 (:status response)))
      (is (= {"error" "invalid_request"} (json/read-str (:body response)))))))

(deftest the-other-routes-keep-their-behaviour-and-get-no-cors
  (let [from-app {"origin" "https://app.example.test"}]
    (doseq [method [:get :options]]
      (let [response (:response (call {:request-method method
                                       :uri (str "/realms/" realm "/token")
                                       :headers from-app}))]
        (is (= 404 (:status response)) (name method))
        (is (nil? (get-in response [:headers "access-control-allow-origin"])) (name method))))
    (testing "authorize não passa a ter CORS"
      (let [response (:response (call {:request-method :get
                                       :uri (str "/realms/" realm "/authorize")
                                       :headers from-app}))]
        (is (nil? (get-in response [:headers "access-control-allow-origin"])))))
    (testing "saúde"
      (let [response (:response (call {:request-method :get :uri "/api/health/live" :headers {}}))]
        (is (= 200 (:status response)))))))

(deftest a-renewal-goes-through-the-server-without-cors-and-with-its-correlation
  (let [client-secret (str "SENTINELA_segredo-" (apply str (repeat 24 "x")) "A")
        encoded (.encodeToString (Base64/getEncoder)
                                 (.getBytes (str "00000000-0000-4000-8000-0000000000aa:" client-secret)
                                            StandardCharsets/US_ASCII))
        body (str "grant_type=refresh_token&client_id=00000000-0000-4000-8000-0000000000aa&refresh_token="
                  sentinel "-refresh")
        anonymous #(token-request body)
        authenticated #(assoc-in (token-request body) [:headers "authorization"] (str "Basic " encoded))
        from-browser #(assoc-in % [:headers "origin"] "https://app.example.test")
        printed #(str (:headers (:response %)) (:body (:response %)) (:log %))
        contained? #(not-any? (fn [value] (str/includes? (printed %) value)) [client-secret encoded sentinel])
        grants (atom [])
        reads (atom 0)]
    (with-redefs-fn {#'oauth-client/read-client (fn [& _]
                                                  (swap! reads inc)
                                                  {:client {:redirect_uri "https://app.example.test/cb"}})
                     #'oauth-exchange/exchange! (fn [_ds realm-id grant _issue!]
                                                  (swap! grants conj [realm-id grant])
                                                  {:status :invalid-grant})}
      (fn []
        (testing "sem chave no servidor, a recusa da troca ainda é respondida"
          (let [result (call (authenticated))
                response (:response result)
                [realm-id grant] (first @grants)]
            (is (= [400 {"error" "invalid_grant"}] [(:status response) (json/read-str (:body response))]))
            (is (= expected-headers (token-headers response)))
            (is (nil? (get-in response [:headers "access-control-allow-origin"])))
            (is (= realm realm-id))
            (is (= :refresh-token (:grant-type grant)))
            (is (uuid? (:correlation grant)))
            (is (= (get-in response [:headers "x-correlation-id"]) (str (:correlation grant))))
            (is (true? (contained? result)))))
        (testing "com Origin, com ou sem Basic, e sem Basic"
          (doseq [[label request status challenge]
                  [["Basic com Origin" (from-browser (authenticated)) 400 nil]
                   ["sem Basic, com Origin" (from-browser (anonymous)) 400 nil]
                   ["sem Basic" (anonymous) 401 "Basic realm=\"poc-idp\""]]]
            (let [result (call request ::keys)
                  response (:response result)]
              (is (= status (:status response)) label)
              (is (= challenge (get-in response [:headers "www-authenticate"])) label)
              (is (nil? (get-in response [:headers "access-control-allow-origin"])) label)
              (is (true? (contained? result)) label))))
        (is (= 1 (count @grants)))
        (is (zero? @reads) "o cadastro não é lido")))
    (testing "com geração viva e sem chave, issue! lança e a rota responde 503"
      (with-redefs-fn {#'oauth-exchange/exchange! (fn [_ds _realm _grant issue!] (issue! ::granted))}
        (fn []
          (let [result (call (authenticated))]
            (is (= 503 (get-in result [:response :status])))
            (is (not-any? #(str/includes? (printed result) %) [client-secret encoded sentinel]))))))))
