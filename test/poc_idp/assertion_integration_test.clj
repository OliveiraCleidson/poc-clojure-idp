(ns poc-idp.assertion-integration-test
  "Jornada do marco 2.1 pela rota Ring, com o login SQL de cada lado: chave pública cadastrada pela CLI, descoberta,
  troca da asserção e revogação por credencial. Dois handlers da mesma JVM, sobre o mesmo primário e cada um com os
  próprios pools, mostram que o consumo do jti vale entre eles. A chave é sintética e gerada aqui. Corpos, tokens e
  asserções ficam fora das mensagens de falha."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.applications :as apps]
            [poc-idp.assertion-pool :as pool]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.server :as server]
            [poc-idp.services :as services])
  (:import [com.nimbusds.jose JOSEObjectType JWSAlgorithm JWSHeader$Builder JWSObject Payload]
           [com.nimbusds.jose.crypto RSASSASigner]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.time Instant]
           [java.util Base64 UUID]))

(def ^:private origin "https://idp.coliveira.dev")
(def ^:private kid "synthetic-key-1")

(defn- write-public-jwk! [file ^RSAKey key]
  (spit file (json/write-str {"kty" "RSA" "use" "sig" "alg" "RS256" "kid" kid
                              "n" (str (.getModulus key)) "e" (str (.getPublicExponent key))})))

;; iat um pouco no passado: o banco compara com o próprio relógio, sem tolerância. now vem de fora, em segundos, para
;; que duas asserções possam diferir só no jti.
(defn- sign [^RSAKey key client issuer jti now]
  (let [header (.build (-> (JWSHeader$Builder. JWSAlgorithm/RS256)
                           (.type (JOSEObjectType. "client-authentication+jwt"))
                           (.keyID kid)))
        claims {"iss" client "sub" client "aud" issuer "jti" jti "iat" (- now 5) "exp" (+ now 50)}
        signed (JWSObject. header (Payload. (json/write-str claims)))]
    (.sign signed (RSASSASigner. key))
    (.serialize signed)))

(defn- form [fields]
  (str/join "&" (for [[field value] fields] (str field "=" (URLEncoder/encode ^String value "UTF-8")))))

(defn- call [handler method uri headers ^String body]
  (let [answer (handler {:request-method method :uri uri :headers headers
                         :body (ByteArrayInputStream. (.getBytes body StandardCharsets/UTF_8))})]
    {:status (:status answer) :headers (:headers answer) :body (json/read-str (:body answer))}))

(defn- refusal [{:keys [status headers body]}]
  (let [error (get body "error")]
    [status (if (map? error) (get error "code") error) (get headers "www-authenticate")]))

(defn- refusal-code [run]
  (try (run) :accepted
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn- effects
  "[consumos de jti, tokens, eventos issue] do serviço, lidos depois do commit."
  [service]
  (mapv #(:total (first (it/independent-query % service)))
        ["SELECT count(*) AS total FROM public.service_assertion_uses WHERE service_id=?"
         "SELECT count(*) AS total FROM public.service_tokens t
            JOIN public.service_credentials k ON k.id=t.credential_id WHERE k.service_id=?"
         "SELECT count(*) AS total FROM public.service_events WHERE service_id=? AND action='issue'"]))

(defn- exercise! [directory]
  (with-open [admin (db/datasource :admin)
              runtime (db/datasource :runtime)
              emitter (db/datasource :assertion)
              other-runtime (db/datasource :runtime)
              other-emitter (db/datasource :assertion)]
    (pool/verify! runtime emitter)
    (pool/verify! other-runtime other-emitter)
    (is (= 4 (count (distinct [runtime emitter other-runtime other-emitter]))) "cada instância tem os próprios pools")
    (let [{:keys [realm-id user-id]} (it/account-fixture! admin runtime "Jornada por chave")
          realm (str realm-id)
          app (str (:id (apps/create! admin realm "Chave" (str user-id))))
          service-id (:service_id (cli/execute ["service" "create" realm app "app:read"]))
          service (str service-id)
          run #(cli/execute (into ["service" % realm service] %&))
          key (.generate (RSAKeyGenerator. 2048))
          public-file (str (files/child directory "publica.jwk"))
          _ (write-public-jwk! public-file key)
          credential (:credential_id (run "add-key" public-file))
          [signing-keys _] (discovery-test/loaded-keys realm-id)
          enabled (server/handler runtime origin true signing-keys nil emitter)
          other-enabled (server/handler other-runtime origin true signing-keys nil other-emitter)
          disabled (server/handler runtime origin true signing-keys)
          issuer (str origin "/realms/" realm)
          resource (services/audience origin realm-id)
          token! (fn [handler headers fields]
                   (call handler :post (str "/realms/" realm "/token")
                         (assoc headers "content-type" "application/x-www-form-urlencoded") (form fields)))
          by-key (fn [handler assertion target]
                   (token! handler {} {"grant_type" "client_credentials"
                                       "client_id" service
                                       "client_assertion_type" "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                                       "client_assertion" assertion
                                       "resource" target
                                       "scope" "app:read"}))
          by-secret (fn [handler secret]
                      (token! handler
                              {"authorization" (str "Basic " (.encodeToString
                                                              (Base64/getEncoder)
                                                              (.getBytes (str service ":" secret)
                                                                         StandardCharsets/UTF_8)))}
                              {"grant_type" "client_credentials" "resource" resource "scope" "app:read"}))
          manage (fn [issued]
                   (call enabled :get (str "/realms/" realm "/management/" app)
                         {"authorization" (str "Bearer " (get-in issued [:body "access_token"]))} ""))
          rotate (fn [file-name]
                   (let [path (str (files/child directory file-name))]
                     (run "rotate" path)
                     (slurp path)))
          jti (str (UUID/randomUUID))
          now (.getEpochSecond (Instant/now))
          assertion (sign key service issuer jti now)]
      (testing "o kid não se repete no serviço"
        (is (= :assertion-key-exists (refusal-code #(run "add-key" public-file)))))
      (testing "a descoberta acompanha o emissor"
        (doseq [[handler methods algorithms]
                [[enabled ["none" "client_secret_basic" "private_key_jwt"] ["RS256"]]
                 [disabled ["none" "client_secret_basic"] nil]]]
          (is (= [200 methods algorithms ["client_secret_basic"]]
                 (let [{:keys [status body]} (call handler :get
                                                   (str "/realms/" realm "/.well-known/openid-configuration") {} "")]
                   [status
                    (get body "token_endpoint_auth_methods_supported")
                    (get body "token_endpoint_auth_signing_alg_values_supported")
                    (get body "introspection_endpoint_auth_methods_supported")])))))
      (testing "desligada, ou com resource divergente, a asserção é recusada sem efeito"
        (is (= [400 "invalid_client" nil] (refusal (by-key disabled assertion resource))))
        (is (= [400 "invalid_target" nil] (refusal (by-key enabled assertion (str issuer "/outro")))))
        (is (= [0 0 0] (effects service-id))))
      (let [issued (by-key enabled assertion resource)]
        (testing "a asserção, com o resource certo, emite uma vez, e a repetição na outra instância não deixa efeito"
          (is (= 200 (:status issued)))
          (is (= [400 "invalid_client" nil] (refusal (by-key other-enabled assertion resource))))
          (is (= [1 1 1] (effects service-id))))
        (testing "consumo, token e evento ligados à credencial cadastrada e à resposta"
          (is (= [{:same true}]
                 (it/independent-query
                  "SELECT jti_digest = sha256(convert_to(?, 'UTF8')) AS same
                     FROM public.service_assertion_uses WHERE service_id=?"
                  jti service-id)))
          (is (= [{:credential credential :issued true}]
                 (mapv #(update % :credential parse-uuid)
                       (it/independent-query
                        "SELECT credential_id::text AS credential, digest = ? AS issued
                           FROM public.service_tokens WHERE credential_id=?"
                        (it/token-hash (get-in issued [:body "access_token"])) credential))))
          (is (= [{:actor service :actor_role "idp_assertion_login" :connection_role "idp_assertion_login"
                   :target (str credential) :correlation (get-in issued [:headers "x-correlation-id"])}]
                 (it/independent-query
                  "SELECT actor, actor_role, connection_role, target::text AS target, correlation::text AS correlation
                     FROM public.service_events WHERE service_id=? AND action='issue'"
                  service-id))))
        ;; Controle positivo da repetição: o mesmo iat e exp ainda valem na outra instância, só o jti muda.
        (testing "na outra instância, outro jti emite: a recusa foi do jti já consumido"
          (is (= 200 (:status (by-key other-enabled (sign key service issuer (str (UUID/randomUUID)) now) resource))))
          (is (= [2 2 2] (effects service-id))))
        (let [secret (rotate "primeiro")
              issued-by-secret (by-secret other-enabled secret)]
          (testing "antes da revogação os dois tokens são aceitos na gestão"
            (is (= 200 (:status issued-by-secret)))
            (is (= 200 (:status (manage issued))))
            (is (= 200 (:status (manage issued-by-secret)))))
          (is (true? (:revoked (run "revoke" (str credential)))))
          (testing "a revogação por ID recusa o token já emitido e a chave, sem novo efeito"
            (is (= [401 "unauthenticated" "Bearer"] (refusal (manage issued))))
            (let [before (effects service-id)]
              (is (= [400 "invalid_client" nil]
                     (refusal (by-key enabled
                                      (sign key service issuer (str (UUID/randomUUID)) (.getEpochSecond (Instant/now)))
                                      resource))))
              (is (= before (effects service-id))))
            (is (= :assertion-key-exists (refusal-code #(run "add-key" public-file)))))
          (testing "Basic e a rotação dele continuam"
            (is (= 200 (:status (manage issued-by-secret))))
            (is (= 200 (:status (by-secret enabled secret))))
            (is (= 200 (:status (by-secret enabled (rotate "segundo")))))))))))

(deftest a-service-key-issues-once-and-revocation-cuts-its-token
  (logging/with-limits 0 #(files/with-private-directory exercise!)))
