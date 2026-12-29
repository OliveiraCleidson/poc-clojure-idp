(ns poc-idp.oauth-rotation-jti-test
  "Prova isolada do JTI de código versus giro V021/V022. Só fixture sintética; não implementa introspecção."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-rotation-test :as rotation-test]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth.signing :as signing])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.sql Array SQLException Timestamp]
           [java.util UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private shared-jti (UUID/fromString "8f5c6a20-9c31-4b7d-8e42-1a6f3d9b0c55"))
(def ^:private issue-v3! @#'rotation-test/issue-v3!)
(def ^:private rotate! @#'rotation-test/rotate!)
(def ^:private policy-on! @#'rotation-test/policy-on!)
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private approve-code! @#'redemption-test/issue!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private confidential! @#'confidential-test/confidential!)

(use-fixtures :once (fn [run] (logging/with-limits 0 run)))

(defmacro ^:private check [label form]
  `(is (boolean ~form) ~label))

(defn- safe-call [f]
  (try
    (f)
    (catch Throwable failure
      (let [sql-failure (first (filter #(instance? SQLException %)
                                       (take-while some? (iterate ex-cause failure))))]
        (throw (ex-info "Falha sanitizada na prova de JTI"
                        (cond-> {} sql-failure (assoc :sqlstate (.getSQLState ^SQLException sql-failure)))))))))

(defn- exposure-clear? [admin-ds runtime-ds]
  (with-open [admin-connection (jdbc/get-connection admin-ds)
              runtime-connection (jdbc/get-connection runtime-ds)
              operator (d/connect "OPERATOR")]
    (every? nil? (map db/parameter-exposure [admin-connection runtime-connection operator]))))

(defn- require-exposure-clear! [admin-ds runtime-ds]
  (when-not (exposure-clear? admin-ds runtime-ds)
    (throw (ex-info "Parâmetros podem aparecer no log; fixture interrompida antes das credenciais" {}))))

(defn- ephemeral-keys [& realm-ids]
  (let [directory (.toFile (Files/createTempDirectory "jti" (make-array FileAttribute 0)))]
    (try
      (doseq [realm-id realm-ids]
        (spit (File. directory (str realm-id ".jwks.json"))
              (json/write-str {"keys" [(into {} (.toJSONObject ^RSAKey (.generate (RSAKeyGenerator. 2048))))]})))
      (signing/load-keys (str directory))
      (finally
        (run! (fn [^File entry] (.delete entry)) (reverse (file-seq directory)))))))

(defn- opened [signing-keys realm-id token]
  (let [[jwk] (get (signing/public-jwks signing-keys realm-id) "keys")
        parsed (JWSObject/parse token)]
    (when (.verify parsed (RSASSAVerifier. (RSAKey/parse ^java.util.Map jwk)))
      [(into {} (.toJSONObject (.getHeader parsed)))
       (json/read-str (str (.getPayload parsed)))])))

(defn- force-issuance! [root table intent-id generation]
  (case table
    :redemption
    (d/query root
             "UPDATE public.oauth_redemptions SET issuance_id = ? WHERE intent_id = ?"
             shared-jti intent-id)
    :generation
    (d/query root
             "UPDATE public.oauth_refresh_generations SET issuance_id = ? WHERE intent_id = ? AND generation = ?"
             shared-jti intent-id generation)))

(defn- redemption-record [intent-id]
  (first
   (it/independent-query
    (str "SELECT r.intent_id, r.realm_id, r.issuance_id, r.redeemed_at, o.client_id, o.openid, o.nonce, o.scopes, "
         "k.user_id, a.audience_uri FROM oauth_redemptions r "
         "JOIN oauth_intents o ON o.id = r.intent_id AND o.realm_id = r.realm_id "
         "JOIN oauth_consents k ON k.intent_id = r.intent_id AND k.realm_id = r.realm_id "
         "JOIN api_resources a ON a.id = o.resource_id AND a.realm_id = o.realm_id "
         "WHERE r.intent_id = ?")
    intent-id)))

(defn- generation-record [intent-id generation]
  (first
   (it/independent-query
    (str "SELECT g.intent_id, r.realm_id, g.issuance_id, g.issued_at, o.client_id, o.openid, o.scopes, "
         "k.user_id, a.audience_uri FROM oauth_refresh_generations g "
         "JOIN oauth_redemptions r ON r.intent_id = g.intent_id "
         "JOIN oauth_intents o ON o.id = r.intent_id AND o.realm_id = r.realm_id "
         "JOIN oauth_consents k ON k.intent_id = r.intent_id AND k.realm_id = r.realm_id "
         "JOIN api_resources a ON a.id = o.resource_id AND a.realm_id = o.realm_id "
         "WHERE g.intent_id = ? AND g.generation = ?")
    intent-id generation)))

(defn- family-state [intent-id]
  {:redemption (first (it/independent-query
                       (str "SELECT intent_id, issuance_id, redeemed_at, revoked_at, xmin::text AS version "
                            "FROM oauth_redemptions WHERE intent_id = ?")
                       intent-id))
   :generations (it/independent-query
                 (str "SELECT generation, issuance_id, issued_at, used_at, reused_at, reuse_correlation, "
                      "xmin::text AS version FROM oauth_refresh_generations WHERE intent_id = ? ORDER BY generation")
                 intent-id)})

(defn- scope-values [value]
  (vec (.getArray ^Array value)))

(defn- claims-input [row issued-at kind]
  (cond-> {:status :ok
           :realm-id (:realm_id row)
           :sub (:user_id row)
           :client-id (:client_id row)
           :audience (:audience_uri row)
           :scopes (set (scope-values (:scopes row)))
           :openid? (:openid row)
           :nonce (when-not kind (:nonce row))
           :jti (:issuance_id row)
           :issued-at (.toInstant ^Timestamp issued-at)
           :intent-id (:intent_id row)}
    kind (assoc :issuance-kind kind)
    ;; Só o token de acesso é lido daqui: a evidência é sintética e serve para o assinador aceitar o código.
    (nil? kind) (assoc :auth-time java.time.Instant/EPOCH :second-factor? false)))

(defn- trigger-collision! [root intent-id]
  (jdbc/execute!
   root
   [(str "CREATE FUNCTION public.fixture_duplicate_jti() RETURNS trigger LANGUAGE plpgsql AS $fixture$ "
         "BEGIN IF NEW.intent_id = '" intent-id "'::uuid AND NEW.generation = 3 THEN "
         "NEW.issuance_id := '" shared-jti "'::uuid; END IF; RETURN NEW; END $fixture$")])
  (jdbc/execute! root
                 [(str "CREATE TRIGGER fixture_duplicate_jti BEFORE INSERT ON public.oauth_refresh_generations "
                       "FOR EACH ROW EXECUTE FUNCTION public.fixture_duplicate_jti()")])
  true)

(defn- drop-collision! [root]
  (jdbc/execute! root ["DROP TRIGGER IF EXISTS fixture_duplicate_jti ON public.oauth_refresh_generations"])
  (jdbc/execute! root ["DROP FUNCTION IF EXISTS public.fixture_duplicate_jti()"])
  true)

(deftest canonical-jti-text-is-kind-specific-and-resolution-is-exact
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (d/superuser)]
    (require-exposure-clear! admin-ds runtime-ds)
    (let [base (fixture! admin-ds runtime-ds "JTI raízes A e B")
          fx (confidential! admin-ds base)
          other-base (fixture! admin-ds runtime-ds "JTI realm de controle")
          _ (policy-on! admin-ds fx)
          root-a (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico A"})
          root-b (approve-code! runtime-ds fx {:openid? true :nonce "nonce sintetico B"})
          token-b0 (secret)
          token-b1 (secret)
          token-b2 (secret)
          token-b3 (secret)
          issued-a (safe-call #(issue-v3! runtime-ds fx root-a (:secret fx) (secret)))
          issued-b (safe-call #(issue-v3! runtime-ds fx root-b (:secret fx) token-b0))
          rotate-b1 (safe-call #(rotate! runtime-ds fx (:client fx) (:secret fx) token-b0 token-b1
                                         nil nil (UUID/randomUUID)))]
      (check "duas raízes independentes" (not= (:intent-id root-a) (:intent-id root-b)))
      (check "resgate A e giro B concluídos" (= "ok" (:redemption_status issued-a)
                                                (:redemption_status issued-b)
                                                (:redemption_status rotate-b1)))
      (safe-call #(force-issuance! root :redemption (:intent-id root-a) nil))
      (safe-call #(force-issuance! root :generation (:intent-id root-b) 1))
      (let [a (safe-call #(redemption-record (:intent-id root-a)))
            b (safe-call #(generation-record (:intent-id root-b) 1))
            signing-keys (ephemeral-keys (:realm_id a) (:realm-id other-base))
            issuer (str origin "/realms/" (:realm_id a))
            other-issuer (str origin "/realms/" (:realm-id other-base))
            signer-a (signing/signer signing-keys origin (:realm_id a))
            signer-b (signing/signer signing-keys origin (:realm_id b))
            token-a (signer-a (claims-input a (:redeemed_at a) nil))
            token-b (signer-b (claims-input b (:issued_at b) :refresh))
            [jwk-a] (get (signing/public-jwks signing-keys (:realm_id a)) "keys")
            [jwk-other] (get (signing/public-jwks signing-keys (:realm-id other-base)) "keys")
            [header-a claims-a] (opened signing-keys (:realm_id a) (get token-a "access_token"))
            [header-b claims-b] (opened signing-keys (:realm_id b) (get token-b "access_token"))
            text-a (str shared-jti)
            text-b (str "r." shared-jti)
            expected-iat-a (.getEpochSecond (.toInstant ^Timestamp (:redeemed_at a)))
            expected-iat-b (.getEpochSecond (.toInstant ^Timestamp (:issued_at b)))
            resolutions {[issuer text-a] [(:intent_id a) (:redeemed_at a)]
                         [issuer text-b] [(:intent_id b) (:issued_at b)]}]
        (check "A e B compartilham o emissor e o realm" (and (= (:realm_id a) (:realm_id b))
                                                             (= issuer (str origin "/realms/" (:realm_id b)))))
        (testing "a emissão conserva a UUID e o giro usa o prefixo literal"
          (check "JWS RS256 de A verificado por Nimbus e kid publicado"
                 (and claims-a (= "RS256" (get header-a "alg")) (= "at+jwt" (get header-a "typ"))
                      (= (get jwk-a "kid") (get header-a "kid"))))
          (check "A ligado ao emissor, raiz e instante persistidos"
                 (and (= issuer (get claims-a "iss"))
                      (= (str (:intent_id a)) (str (:intent-id root-a)))
                      (= text-a (get claims-a "jti"))
                      (= [expected-iat-a (+ expected-iat-a 300)] [(get claims-a "iat") (get claims-a "exp")])
                      (= (str (:user_id a)) (get claims-a "sub"))
                      (= (str (:client_id a)) (get claims-a "client_id"))
                      (= (:audience_uri a) (get claims-a "aud"))
                      (= (str/join " " (sort (scope-values (:scopes a)))) (get claims-a "scope"))))
          (check "JWS RS256 de B verificado por Nimbus e kid publicado"
                 (and claims-b (= "RS256" (get header-b "alg")) (= "at+jwt" (get header-b "typ"))
                      (= (get jwk-a "kid") (get header-b "kid"))))
          (check "B ligado ao emissor, raiz e instante persistidos"
                 (and (= issuer (get claims-b "iss"))
                      (= (str (:intent_id b)) (str (:intent-id root-b)))
                      (= text-b (get claims-b "jti"))
                      (= [expected-iat-b (+ expected-iat-b 300)] [(get claims-b "iat") (get claims-b "exp")])
                      (= (str (:user_id b)) (get claims-b "sub"))
                      (= (str (:client_id b)) (get claims-b "client_id"))
                      (= (:audience_uri b) (get claims-b "aud"))
                      (= (str/join " " (sort (scope-values (:scopes b)))) (get claims-b "scope"))))
          (check "chave publicada do outro realm recusa token" (nil? (opened signing-keys (:realm-id other-base)
                                                                             (get token-a "access_token"))))
          (check "kid do token não é o kid do outro realm" (not= (get jwk-other "kid") (get header-a "kid")))
          (check "rotação não retorna ID token" (not (contains? token-b "id_token")))
          (check "mesmo UUID interno gera textos diferentes" (and (= (:issuance_id a) (:issuance_id b))
                                                                  (not= (get claims-a "jti") (get claims-b "jti")))))
        (testing "a resolução de prova exige emissor e texto exato"
          (check "resolve A por emissor e UUID exata"
                 (= [(:intent_id a) (:redeemed_at a)] (get resolutions [issuer text-a])))
          (check "resolve B por emissor e r.UUID exata"
                 (= [(:intent_id b) (:issued_at b)] (get resolutions [issuer text-b])))
          (check "emissor trocado não resolve" (and (nil? (get resolutions [other-issuer text-a]))
                                                    (nil? (get resolutions [other-issuer text-b]))))
          (check "grafia não canônica não resolve"
                 (and (nil? (get resolutions [issuer (.toUpperCase text-a)]))
                      (nil? (get resolutions [issuer (str "R." shared-jti)])))))
        (testing "colisão de issuance_id falha por unicidade, preserva e permite retomar"
          (let [rotate-b2 (safe-call #(rotate! runtime-ds fx (:client fx) (:secret fx) token-b1 token-b2
                                               nil nil (UUID/randomUUID)))
                before-collision (safe-call #(family-state (:intent-id root-b)))]
            (try
              (safe-call #(trigger-collision! root (:intent-id root-b)))
              (let [collision (try
                                (rotate! runtime-ds fx (:client fx) (:secret fx) token-b2 token-b3
                                         nil nil (UUID/randomUUID))
                                {:sqlstate nil :issuance-unique? false}
                                (catch Throwable failure
                                  (let [sql-failure (first (filter #(instance? SQLException %)
                                                                   (take-while some? (iterate ex-cause failure))))
                                        message (some-> sql-failure .getMessage)]
                                    {:sqlstate (when sql-failure (.getSQLState ^SQLException sql-failure))
                                     :issuance-unique? (boolean (and message
                                                                     (str/includes? message
                                                                                    "oauth_refresh_generations_issuance_unique")))})))
                    after-collision (safe-call #(family-state (:intent-id root-b)))]
                (check "segunda geração B emitida" (= "ok" (:redemption_status rotate-b2)))
                (check "unicidade específica da issuance_id recusada" (and (= "23505" (:sqlstate collision))
                                                                           (:issuance-unique? collision)))
                (check "família B existente e intacta após colisão"
                       (and (some? (:redemption before-collision))
                            (= [0 1 2] (mapv :generation (:generations before-collision)))
                            (= before-collision after-collision)))
                (safe-call #(drop-collision! root))
                (let [retry (safe-call #(rotate! runtime-ds fx (:client fx) (:secret fx) token-b2 token-b3
                                                 nil nil (UUID/randomUUID)))
                      after-retry (safe-call #(it/independent-query
                                               (str "SELECT generation, issuance_id, used_at FROM "
                                                    "oauth_refresh_generations WHERE intent_id = ? ORDER BY generation")
                                               (:intent-id root-b)))]
                  (check "após remover trigger o mesmo token gira" (= "ok" (:redemption_status retry)))
                  (check "retomada preserva gerações anteriores" (and (= [0 1 2 3] (mapv :generation after-retry))
                                                                      (= shared-jti (:issuance_id (second after-retry)))
                                                                      (some? (:used_at (nth after-retry 2)))))))
              (finally
                (safe-call #(drop-collision! root))))))))))
