(ns poc-idp.client-assertion-unit-test
  "Focal offline tests for the strict service client assertion profile using ephemeral RSA keys."
  (:require [clojure.data.json :as json]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.client-assertion :as assertion])
  (:import [com.nimbusds.jose JOSEObjectType JWSAlgorithm JWSHeader$Builder JWSObject Payload]
           [com.nimbusds.jose.crypto RSASSASigner]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.time Instant]
           [java.util UUID]))

(def ^:private client-id #uuid "11111111-1111-4111-8111-111111111111")
(def ^:private other-client-id #uuid "22222222-2222-4222-8222-222222222222")
(def ^:private issuer "https://idp.example.test/realms/33333333-3333-4333-8333-333333333333")
(def ^:private now (Instant/ofEpochSecond 1766757600))
(def ^:private kid "service-key-1")

(defn- key-pair [] (.generate (RSAKeyGenerator. 2048)))

(defn- public-jwk [^RSAKey key]
  {"kty" "RSA" "use" "sig" "alg" "RS256" "kid" kid
   "n" (str (.getModulus key)) "e" (str (.getPublicExponent key))})

(defn- signed-json [^RSAKey key body & {:keys [typ key-id] :or {typ "client-authentication+jwt" key-id kid}}]
  (let [header (.build (-> (JWSHeader$Builder. JWSAlgorithm/RS256)
                           (.type (JOSEObjectType. typ))
                           (.keyID key-id)))
        jwt (JWSObject. header (Payload. body))]
    (.sign jwt (RSASSASigner. key))
    (.serialize jwt)))

(defn- signed [key claims & options]
  (apply signed-json key (json/write-str claims) options))

(defn- claims
  ([] (claims client-id issuer 1766757600 1766757660))
  ([subject audience iat exp]
   {"iss" (str subject) "sub" (str subject) "aud" [audience] "jti" (str (UUID/randomUUID))
    "iat" iat "exp" exp}))

(defn- verify-token [token context]
  (if-let [read (assertion/read-header token)]
    (assertion/verify read context)
    {:status :invalid}))

(deftest normative-client-issuer-and-audience-shapes
  (let [key (key-pair)
        base (claims)
        context {:client-id client-id :kid kid :issuer issuer :public-jwk (public-jwk key) :now now}
        list-aud-token (signed key base)
        string-aud-token (signed key (assoc base "aud" issuer))
        just-live-token (signed key (assoc base "iat" 1766757570 "exp" 1766757601))
        realm-as-issuer-token (signed key (assoc base "iss" issuer))
        expected {:status :verified :client-id client-id :jti (get base "jti")
                  :issued-at now :expires-at (Instant/ofEpochSecond 1766757660)}]
    (is (= kid (:kid (assertion/read-header list-aud-token))) "header read selects an untrusted kid")
    (is (assertion/valid-public-jwk? kid (:public-jwk context)))
    (is (= expected (verify-token list-aud-token context)) "client ID is both iss and sub")
    (is (= expected (verify-token string-aud-token context)) "RFC 7519 singleton string audience")
    (is (= :verified (:status (verify-token just-live-token context))) "neighbor of exp=now remains valid")
    (is (= {:status :invalid} (verify-token realm-as-issuer-token context))
        "the prior realm-issuer form is rejected even with the correct subject")
    (is (not (assertion/valid-public-jwk? kid (assoc (:public-jwk context) "d" "synthetic")))
        "private or extra JWK parameters are rejected")))

(deftest rejects-time-kid-audience-type-signature-and-duplicates
  (let [key (key-pair)
        other-key (key-pair)
        context {:client-id client-id :kid kid :issuer issuer :public-jwk (public-jwk key) :now now}
        base (claims)
        duplicate-body (str "{\"iss\":\"" client-id "\",\"sub\":\"" client-id "\",\"aud\":[\"" issuer
                            "\"],\"jti\":\"synthetic-jti\",\"iat\":1766757600,\"exp\":1766757660,\"exp\":1766757659}")
        cases [["wrong signature" (signed other-key base)]
               ["wrong recipient" (signed key (assoc base "aud" ["https://idp.example.test/realms/other"]))]
               ["multiple audiences" (signed key (assoc base "aud" [issuer "https://elsewhere.example.test"]))]
               ["token endpoint audience" (signed key (assoc base "aud" [(str issuer "/token")]))]
               ["management endpoint audience" (signed key (assoc base "aud" [(str issuer "/management")]))]
               ["wrong type" (signed key base :typ "JWT")]
               ["wrong client" (signed key (assoc base "sub" (str other-client-id)))]
               ["realm issuer regression" (signed key (assoc base "iss" issuer))]
               ["expiration beyond 60 seconds" (signed key (assoc base "exp" 1766757661))]
               ["expiration equals now" (signed key (assoc base "iat" 1766757570 "exp" 1766757600))]
               ["future nbf with otherwise valid lifetime"
                (signed key (assoc base "iat" 1766757590 "exp" 1766757620 "nbf" 1766757601))]
               ["issued in the future" (signed key (assoc base "iat" 1766757601))]
               ["header kid does not match selected credential" (signed key base :key-id "other-service-key")]
               ["duplicate claims field" (signed-json key duplicate-body)]
               ["oversized compact token" (apply str (repeat 8193 "a"))]]]
    (doseq [[label token] cases]
      (testing label (is (= {:status :invalid} (verify-token token context)))))))

(deftest nbf-is-returned-as-effective-start-time
  (let [key (key-pair)
        context {:client-id client-id :kid kid :issuer issuer :public-jwk (public-jwk key) :now now}
        claims (assoc (claims client-id issuer 1766757590 1766757640) "nbf" 1766757598)
        result (verify-token (signed key claims) context)]
    (is (= :verified (:status result)))
    (is (= (Instant/ofEpochSecond 1766757598) (:valid-from result)))))
