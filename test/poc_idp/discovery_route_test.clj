(ns poc-idp.discovery-route-test
  "Ligação dos dois GETs de leitura pública ao servidor, sem banco. O que eles respondem é de oauth-discovery-test."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.oauth.discovery :as discovery]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.net URI]
           [java.util Base64]))

(def ^:private realm #uuid "00000000-0000-4000-8000-00000000000a")
(def ^:private origin "https://idp.example.test")
(def ^:private jwks-path (str "/realms/" realm "/jwks"))
(def ^:private discovery-path (str "/realms/" realm "/.well-known/openid-configuration"))

(def ^:private published
  {:status 200
   :headers {"content-type" "application/json" "access-control-allow-origin" "*"}
   :body "{}"})

(defn- call [app method path]
  (let [response (atom nil)]
    (with-out-str (reset! response (app {:request-method method :uri path :headers {}})))
    @response))

(deftest the-two-reads-reach-the-handler-with-the-server-configuration
  (let [asked (atom [])]
    (with-redefs [discovery/response (fn [& args] (swap! asked conj (vec args)) published)]
      (doseq [[app signing-keys] [[(server/handler ::ds origin true ::keys) ::keys]
                                  [(server/handler ::ds origin true) nil]]]
        (reset! asked [])
        (doseq [path [jwks-path discovery-path]]
          (let [response (call app :get path)]
            (is (= 200 (:status response)))
            (is (= (:body published) (:body response)))
            (is (= (:headers published) (dissoc (:headers response) "x-correlation-id")))
            (is (get (:headers response) "x-correlation-id"))))
        (is (= [[::ds signing-keys origin realm :jwks]
                [::ds signing-keys origin realm :discovery]]
               @asked))))))

(deftest the-announced-jwks-uri-leads-to-the-keys-of-the-same-realm
  (let [[signing-keys private-values] (discovery-test/loaded-keys realm)
        read-realms (atom [])
        app (server/handler ::ds origin true signing-keys)]
    ;; Handler de descoberta real; só a leitura do realm é substituída.
    (with-redefs [realms/find-by-id (fn [ds realm-id]
                                      (swap! read-realms conj [ds realm-id])
                                      {:id realm-id :display_name "Realm sintético" :active true})]
      (let [described (call app :get discovery-path)
            metadata (json/read-str (:body described))
            announced (URI. (get metadata "jwks_uri"))
            published-keys (call app :get (.getPath announced))
            bodies (str (:body described) (:body published-keys))]
        (is (= 200 (:status described)))
        (is (= (str origin "/realms/" realm) (get metadata "issuer")))
        (is (= (str origin jwks-path) (str announced)))
        (is (= 200 (:status published-keys)))
        (is (= "application/json" (get-in published-keys [:headers "content-type"])))
        (is (= "*" (get-in published-keys [:headers "access-control-allow-origin"])))
        (is (true? (= (signing/public-jwks signing-keys realm) (json/read-str (:body published-keys)))))
        ;; true?: a falha não imprime o material privado, mesmo sintético.
        (is (true? (not-any? #(str/includes? bodies %) private-values)))
        (is (= [[::ds realm] [::ds realm]] @read-realms))))))

(deftest only-the-logout-endpoint-follows-the-proof-key
  (let [[signing-keys _] (discovery-test/loaded-keys realm)
        logout-key (logout-proof/proof-key (.encodeToString (Base64/getEncoder) (byte-array 32)))
        issuer (str origin "/realms/" realm)
        read-both (fn [app] (mapv #(select-keys (call app :get %) [:status :body]) [discovery-path jwks-path]))
        path-of (fn [document] (.getRawPath (URI. (get document "end_session_endpoint"))))
        active (atom true)]
    (with-redefs [realms/find-by-id (fn [_ realm-id] {:id realm-id :display_name "Realm sintético" :active @active})]
      (let [without (server/handler ::ds origin true signing-keys)
            with (server/handler ::ds origin true signing-keys logout-key)
            [plain plain-keys] (read-both without)
            [announcing announcing-keys] (read-both with)
            expected (discovery-test/announced-with-logout issuer)
            document (json/read-str (:body announcing))]
        (is (= [200 200] [(:status plain) (:status announcing)]))
        (is (= (discovery-test/announced issuer) (json/read-str (:body plain))))
        (is (= expected document))
        (is (= [200 200] [(:status plain-keys) (:status announcing-keys)]))
        (is (= plain-keys announcing-keys))
        ;; O caminho só sai do documento correto; o incorreto já falhou acima.
        (when (= expected document)
          (testing "o destino anunciado só existe com a chave"
            (is (= [303 404] [(:status (call with :get (path-of document)))
                              (:status (call without :get (path-of document)))]))))
        (testing "sem chave de assinatura"
          (is (= [404 404] (mapv :status (read-both (server/handler ::ds origin true nil logout-key))))))
        (testing "realm inativo"
          (reset! active false)
          (is (= [404 404] (mapv :status (read-both with)))))))))

(deftest only-a-get-on-the-exact-path-is-a-public-read
  (let [asked (atom 0)
        app (server/handler nil origin true ::keys)]
    (with-redefs [discovery/response (fn [& _] (swap! asked inc) published)]
      (doseq [[method path] [[:post jwks-path]
                             [:options jwks-path]
                             [:head discovery-path]
                             [:get (str jwks-path "/")]
                             [:get (str jwks-path ".json")]
                             [:get (str "/realms/" realm "/.well-known/other")]
                             [:get (str "/realms/" (.toUpperCase (str realm)) "/jwks")]
                             [:get "/.well-known/openid-configuration"]]]
        (testing (str method " " path)
          (let [response (call app method path)]
            (is (= 404 (:status response)))
            (is (nil? (get-in response [:headers "access-control-allow-origin"])))))))
    (is (zero? @asked))))

(deftest without-signing-keys-the-real-handler-answers-404-without-a-database
  (let [app (server/handler nil origin true)]
    (doseq [path [jwks-path discovery-path]]
      (let [response (call app :get path)]
        (is (= 404 (:status response)) path)
        (is (= "no-store" (get-in response [:headers "cache-control"])) path)
        (is (nil? (get-in response [:headers "access-control-allow-origin"])) path)))))
