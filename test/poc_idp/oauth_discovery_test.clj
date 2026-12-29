(ns poc-idp.oauth-discovery-test
  "Descoberta e JWKS por realm: respostas, recusas e o que não sai. A leitura do realm é substituída aqui; o banco real
  está em oauth-discovery-db-test. Chaves sintéticas, apagadas do disco depois da carga, e asserções que mostram só a
  forma conferida."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.discovery :as discovery]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.realms :as realms])
  (:import [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.sql SQLException]
           [java.util UUID]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private realm-a (UUID/fromString "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"))
(def ^:private realm-b (UUID/fromString "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"))
(def ^:private origin "https://idp.example.test")
(def ^:private endpoints [:discovery :jwks])
(def ^:private marker "SENTINELA-privada")

(def ^:private not-found
  {:status 404
   :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
   :body "Não encontrado."})

(defn loaded-keys
  "[chaves valores-privados]: uma chave RSA sintética por realm, carregada de um diretório temporário."
  [& realm-ids]
  (let [directory (.toFile (Files/createTempDirectory "discovery" (make-array FileAttribute 0)))]
    (try
      (let [private-values
            (into []
                  (mapcat (fn [realm-id]
                            (let [fields (into {} (.toJSONObject (.generate (RSAKeyGenerator. 2048))))]
                              (spit (File. directory (str realm-id ".jwks.json")) (json/write-str {"keys" [fields]}))
                              (mapv fields ["d" "p" "q" "dp" "dq" "qi"]))))
                  realm-ids)]
        [(signing/load-keys (str directory)) private-values])
      (finally
        (run! (fn [^File entry] (.delete entry)) (reverse (file-seq directory)))))))

(defn- active-realm [_ realm-id]
  {:id realm-id :display_name marker :active true})

(defn announced
  "O mapa exato que a descoberta publica para issuer sem a chave do logout, escrito por extenso."
  [issuer]
  {"issuer" issuer
   "authorization_endpoint" (str issuer "/authorize")
   "token_endpoint" (str issuer "/token")
   "userinfo_endpoint" (str issuer "/userinfo")
   "introspection_endpoint" (str issuer "/introspect")
   "jwks_uri" (str issuer "/jwks")
   "response_types_supported" ["code"]
   "response_modes_supported" ["query"]
   "grant_types_supported" ["authorization_code" "refresh_token" "client_credentials"]
   "code_challenge_methods_supported" ["S256"]
   "token_endpoint_auth_methods_supported" ["none" "client_secret_basic"]
   "introspection_endpoint_auth_methods_supported" ["client_secret_basic"]
   "subject_types_supported" ["public"]
   "id_token_signing_alg_values_supported" ["RS256"]
   "scopes_supported" ["openid"]
   "authorization_response_iss_parameter_supported" true
   "request_parameter_supported" false
   "request_uri_parameter_supported" false})

(defn announced-with-logout
  "announced mais o único campo que a chave do logout acrescenta."
  [issuer]
  (assoc (announced issuer) "end_session_endpoint" (str issuer "/end-session")))

(deftest the-metadata-announces-only-this-profile
  (let [issuer (str origin "/realms/" realm-a)]
    (is (= (announced issuer) (discovery/metadata issuer)))
    (is (= (announced issuer) (discovery/metadata issuer false)))
    (is (= (announced-with-logout issuer) (discovery/metadata issuer true)))))

(deftest key-authentication-adds-only-the-token-route-method
  (let [issuer (str origin "/realms/" realm-a)
        with-key #(assoc % "token_endpoint_auth_methods_supported" ["none" "client_secret_basic" "private_key_jwt"]
                         "token_endpoint_auth_signing_alg_values_supported" ["RS256"])]
    (is (= (with-key (announced issuer)) (discovery/metadata issuer false true)))
    (is (= (with-key (announced-with-logout issuer)) (discovery/metadata issuer true true)))
    (is (= (announced issuer) (discovery/metadata issuer false false)))
    (is (= ["client_secret_basic"]
           (get (discovery/metadata issuer false true) "introspection_endpoint_auth_methods_supported")))
    (let [[signing-keys _] (loaded-keys realm-a)]
      (with-redefs [realms/find-by-id active-realm]
        (holds (= (with-key (announced issuer))
                  (json/read-str (:body (discovery/response :ds signing-keys origin realm-a :discovery false true)))))
        (holds (= (discovery/response :ds signing-keys origin realm-a :jwks)
                  (discovery/response :ds signing-keys origin realm-a :jwks false true)))))))

(deftest only-the-logout-endpoint-varies-with-the-key
  (let [[signing-keys _] (loaded-keys realm-a)
        issuer (str origin "/realms/" realm-a)
        ask (fn [endpoint logout?] (discovery/response :ds signing-keys origin realm-a endpoint logout?))]
    (with-redefs [realms/find-by-id active-realm]
      (holds (= (announced issuer) (json/read-str (:body (ask :discovery false)))))
      (holds (= (announced-with-logout issuer) (json/read-str (:body (ask :discovery true)))))
      (holds (= (:headers (ask :discovery false)) (:headers (ask :discovery true))))
      (holds (= (ask :jwks false) (ask :jwks true))))))

(deftest each-realm-publishes-its-own-issuer-and-keys
  (let [[signing-keys private-values] (loaded-keys realm-a realm-b)
        ask (fn [realm-id endpoint] (discovery/response :ds signing-keys origin realm-id endpoint))]
    (with-redefs [realms/find-by-id active-realm]
      (doseq [realm-id [realm-a realm-b]]
        (let [described (ask realm-id :discovery)
              published (ask realm-id :jwks)]
          (holds (= [200 200] [(:status described) (:status published)]))
          (holds (= {"content-type" "application/json" "cache-control" "no-store" "access-control-allow-origin" "*"}
                    (:headers described)))
          (holds (= {"content-type" "application/json" "cache-control" "public, max-age=60"
                     "access-control-allow-origin" "*"}
                    (:headers published)))
          (holds (= (discovery/metadata (str origin "/realms/" realm-id)) (json/read-str (:body described))))
          (holds (= (signing/public-jwks signing-keys realm-id) (json/read-str (:body published))))
          (holds (= [#{"kty" "use" "alg" "kid" "n" "e"}]
                    (mapv (comp set keys) (get (json/read-str (:body published)) "keys"))))
          (testing "nem parte privada nem dado do cadastro"
            (doseq [body [(:body described) (:body published)]]
              (holds (not (str/includes? body marker)))
              (holds (not-any? #(str/includes? body %) private-values))))))
      (holds (not= (:body (ask realm-a :jwks)) (:body (ask realm-b :jwks)))))))

(deftest every-refusal-is-the-same-not-found
  (let [[signing-keys _] (loaded-keys realm-a)
        queried (atom [])
        row (atom nil)]
    (with-redefs [realms/find-by-id (fn [_ realm-id] (swap! queried conj realm-id) @row)]
      (testing "a configuração recusa sem consultar o banco"
        (doseq [[label keys-used public-origin realm-id]
                [["realm sem chave" signing-keys origin realm-b]
                 ["servidor sem chaves" nil origin realm-a]
                 ["sem origem" signing-keys nil realm-a]
                 ["origem HTTP" signing-keys "http://idp.example.test" realm-a]
                 ["origem com caminho" signing-keys "https://idp.example.test/base" realm-a]
                 ["realm que não é UUID" signing-keys origin (str realm-a)]]
                endpoint endpoints
                logout? [false true]]
          (testing label
            (holds (= not-found (discovery/response :ds keys-used public-origin realm-id endpoint logout?)))))
        (holds (= not-found (discovery/response :ds signing-keys origin realm-a :token)))
        (holds (= [] @queried)))
      (doseq [[label found] [["realm inexistente" nil] ["realm desativado" {:id realm-a :active false}]]
              endpoint endpoints
              logout? [false true]]
        (testing label
          (reset! row found)
          (reset! queried [])
          (holds (= not-found (discovery/response :ds signing-keys origin realm-a endpoint logout?)))
          (holds (= [realm-a] @queried)))))))

(deftest a-database-failure-leaks-nothing
  (let [[signing-keys _] (loaded-keys realm-a)]
    (with-redefs [realms/find-by-id (fn [& _] (throw (SQLException. (str marker " jdbc:postgresql://db") "08006")))]
      (doseq [endpoint endpoints]
        (let [answer (atom nil)
              log (with-out-str (reset! answer (discovery/response :ds signing-keys origin realm-a endpoint)))]
          (holds (= 503 (:status @answer)))
          (holds (= {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"} (:headers @answer)))
          (holds (str/includes? log "database_failure"))
          (holds (not (str/includes? (str (:body @answer) log) marker))))))))
