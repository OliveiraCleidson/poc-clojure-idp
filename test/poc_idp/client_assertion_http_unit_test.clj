(ns poc-idp.client-assertion-http-unit-test
  "POST /token client_assertion through the real token handler, with stubs only at JDBC boundaries."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.server.input :as input]
            [poc-idp.server.token-endpoint :as endpoint])
  (:import [com.nimbusds.jose JOSEObjectType JWSAlgorithm JWSHeader$Builder JWSObject Payload]
           [com.nimbusds.jose.crypto RSASSASigner]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io ByteArrayInputStream]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Arrays Base64]))

(def ^:private realm #uuid "33333333-3333-4333-8333-333333333333")
(def ^:private client-id #uuid "11111111-1111-4111-8111-111111111111")
(def ^:private key-version #uuid "22222222-2222-4222-8222-222222222222")
(def ^:private correlation "44444444-4444-4444-8444-444444444444")
(def ^:private origin "https://idp.example.test")
(def ^:private jti "synthetic-assertion-jti-42")
(def ^:private now (java.time.Instant/ofEpochSecond 1766757600))
(def ^:private issuer (str origin "/realms/" realm))
(def ^:private resource (str issuer "/management"))
(def ^:private assertion-type "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
(def ^:private kid "service-key-1")

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)] (is ok# ~label)))

(defn- key-pair [] (.generate (RSAKeyGenerator. 2048)))

(defn- public-jwk [^RSAKey key]
  {"kty" "RSA" "use" "sig" "alg" "RS256" "kid" kid
   "n" (str (.getModulus key)) "e" (str (.getPublicExponent key))})

(defn- assertion-token [^RSAKey key & {:keys [signing-key-id] :or {signing-key-id kid}}]
  (let [header (.build (-> (JWSHeader$Builder. JWSAlgorithm/RS256)
                           (.type (JOSEObjectType. "client-authentication+jwt"))
                           (.keyID signing-key-id)))
        claims {"iss" (str client-id) "sub" (str client-id) "aud" [issuer] "jti" jti
                "iat" 1766757590 "nbf" 1766757598 "exp" 1766757640}
        signed (JWSObject. header (Payload. (json/write-str claims)))]
    (.sign signed (RSASSASigner. key))
    (.serialize signed)))

(defn- encoded [value]
  (java.net.URLEncoder/encode ^String value StandardCharsets/UTF_8))

(defn- form [fields]
  (str/join "&" (map (fn [[name value]] (str (encoded name) "=" (encoded value))) fields)))

(defn- request [fields headers]
  {:request-method :post
   :uri (str "/realms/" realm "/token")
   :headers (merge {"content-type" "application/x-www-form-urlencoded"} headers)
   :body (ByteArrayInputStream. (.getBytes (form fields) StandardCharsets/UTF_8))})

(defn- base-fields [token]
  {"grant_type" "client_credentials"
   "client_id" (str client-id)
   "client_assertion_type" assertion-type
   "client_assertion" token
   "resource" resource
   "scope" "app:read"})

(defn- sha256 [^String value]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes value StandardCharsets/UTF_8)))

(defn- with-sql-stubs [runtime privileged jwk issue-status issue-fails? f]
  (let [events (atom [])
        issued-params (atom nil)
        response (atom nil)
        log (with-redefs [jdbc/transact (fn [connectable body _opts] (body connectable))
                          db/parameter-exposure (constantly nil)
                          jdbc/execute-one! (fn [_tx [sql & params] _opts]
                                              (cond
                                                (str/includes? sql "read_active_assertion_key")
                                                (do (swap! events conj :key-read)
                                                    {:key_version key-version :jwk jwk})

                                                (str/includes? sql "issue_assertion_service_access")
                                                (do (swap! events conj :privileged-issue)
                                                    (reset! issued-params (vec params))
                                                    (when issue-fails? (throw (java.sql.SQLException. "synthetic failure")))
                                                    {:status issue-status})
                                                :else (throw (IllegalStateException. "unexpected SQL boundary"))))]
              (with-out-str
                (reset! response
                        (endpoint/handle {:ds runtime :assertion-ds privileged :origin origin
                                          :assertion-clock (constantly now)
                                          :form-type? input/utf8-form-type? :max-body-bytes 8192}
                                         realm f correlation))))]
    {:response @response :log log :events @events :params @issued-params}))

(defn- run-call [runtime privileged key fields & {:keys [status issue-fails? origin-header authorization
                                                         disabled? jwk]}]
  (let [request-headers (cond-> {}
                          origin-header (assoc "origin" origin-header)
                          authorization (assoc "authorization" authorization))
        req (request fields request-headers)]
    (with-sql-stubs runtime (when-not disabled? privileged) (or jwk (public-jwk key))
      (or status "ok") issue-fails? req)))

(defn- error [response]
  [(get-in response [:status]) (get (json/read-str (:body response)) "error")])

(deftest handler-verifies-before-privileged-issue-and-preserves-digests-version
  (let [key (key-pair)
        other-key (key-pair)
        runtime (Object.)
        privileged (Object.)
        token (assertion-token key)
        result (run-call runtime privileged key (base-fields token))
        body (json/read-str (get-in result [:response :body]))
        params (:params result)]
    (check "success reaches key lookup before privileged issue" (= [:key-read :privileged-issue] (:events result)))
    (check "the token handler returns the service token shape"
           (and (= 200 (get-in result [:response :status]))
                (= #{"access_token" "expires_in" "scope" "token_type"} (set (keys body)))
                (= 300 (body "expires_in")) (= "app:read" (body "scope")) (= "Bearer" (body "token_type"))))
    (check "version, jti digest, token digest and correlation use the specified order"
           (and (= 11 (count params)) (= realm (nth params 0)) (= client-id (nth params 1))
                (= key-version (nth params 2)) (= correlation (str (nth params 10)))
                (= (java.sql.Timestamp/from (java.time.Instant/ofEpochSecond 1766757598)) (nth params 7))
                (Arrays/equals (sha256 jti) (nth params 3))))
    (check "token and jti digests are distinct 32-byte values"
           (and (= 32 (alength ^bytes (nth params 3))) (= 32 (alength ^bytes (nth params 9)))
                (not (Arrays/equals (nth params 3) (nth params 9)))))
    (let [bad-signature (run-call runtime privileged key (base-fields (assertion-token other-key)))]
      (check "invalid signature never reaches privileged issuer"
             (and (= [400 "invalid_client"] (error (:response bad-signature)))
                  (nil? (get-in (:response bad-signature) [:headers "www-authenticate"]))
                  (= [:key-read] (:events bad-signature)))))
    (let [bad-kid (run-call runtime privileged key (base-fields (assertion-token key :signing-key-id "other-key")))]
      (check "different kid does not select a different key"
             (and (= [400 "invalid_client"] (error (:response bad-kid)))
                  (nil? (get-in (:response bad-kid) [:headers "www-authenticate"]))
                  (= [:key-read] (:events bad-kid)))))))

(deftest endpoint-translates-service-decisions-and-sanitizes-internal-failure
  (let [key (key-pair)
        runtime (Object.)
        privileged (Object.)
        token (assertion-token key)]
    (doseq [[decision expected] [["invalid_client" [400 "invalid_client"]]
                                 ["invalid_target" [400 "invalid_target"]]
                                 ["invalid_scope" [400 "invalid_scope"]]]]
      (let [result (run-call runtime privileged key (base-fields token) :status decision)]
        (check (str "service decision " decision " is mapped safely")
               (and (= expected (error (:response result)))
                    (nil? (get-in (:response result) [:headers "www-authenticate"]))
                    (= [:key-read :privileged-issue] (:events result))))))
    (let [mismatch (run-call runtime privileged key
                             (assoc (base-fields token) "resource" "https://idp.example.test/not-managed")
                             :status "invalid_target")
          result (run-call runtime privileged key (base-fields token) :issue-fails? true)]
      (check "mismatched target is passed as null for SQL decision"
             (and (= [400 "invalid_target"] (error (:response mismatch)))
                  (nil? (nth (:params mismatch) 4))))
      (check "internal issuer failure is a sanitized 503 after valid signature"
             (and (= [503 "temporarily_unavailable"] (error (:response result)))
                  (= [:key-read :privileged-issue] (:events result))
                  (not (str/includes? (str (:response result) (:log result)) token)))))))

(deftest assertion-method-refusals-never-touch-either-database
  (let [key (key-pair)
        runtime (Object.)
        privileged (Object.)
        token (assertion-token key)
        fields (base-fields token)
        disabled (run-call runtime privileged key fields :disabled? true)
        from-browser (run-call runtime privileged key fields :origin-header "https://app.example.test")
        mixed-secret (run-call runtime privileged key (assoc fields "client_secret" ""))
        wrong-client (run-call runtime privileged key (assoc fields "client_id" (str/upper-case "abcdefab-cdef-4def-8abc-defabcdefabc")))
        wrong-type (run-call runtime privileged key (assoc fields "client_assertion_type" "other"))
        basic-secret (str (apply str (repeat 42 "A")) "A")
        basic (.encodeToString (Base64/getEncoder)
                               (.getBytes (str client-id ":" basic-secret) StandardCharsets/US_ASCII))
        mixed-basic (run-call runtime privileged key fields :authorization (str "Basic " basic))
        invalid-basic (run-call runtime privileged key fields :authorization "Basic not-base64")]
    (check "disabled assertion method has no Basic fallback or DB read"
           (and (= [400 "invalid_client"] (error (:response disabled)))
                (nil? (get-in (:response disabled) [:headers "www-authenticate"]))
                (empty? (:events disabled))))
    (check "Origin is refused before database reads"
           (and (= [400 "invalid_request"] (error (:response from-browser))) (empty? (:events from-browser))))
    (check "body client_secret cannot be mixed with an assertion"
           (and (= [400 "invalid_request"] (error (:response mixed-secret))) (empty? (:events mixed-secret))))
    (check "client_id must be canonical before lookup"
           (and (= [400 "invalid_client"] (error (:response wrong-client)))
                (nil? (get-in (:response wrong-client) [:headers "www-authenticate"]))
                (empty? (:events wrong-client))))
    (check "assertion type must be exact before lookup"
           (and (= [400 "invalid_client"] (error (:response wrong-type)))
                (nil? (get-in (:response wrong-type) [:headers "www-authenticate"]))
                (empty? (:events wrong-type))))
    (check "Authorization Basic cannot be mixed with assertion fields"
           (and (= [400 "invalid_request"] (error (:response mixed-basic))) (empty? (:events mixed-basic))))
    (check "invalid Authorization Basic retains its required challenge"
           (and (= [401 "invalid_client"] (error (:response invalid-basic)))
                (= "Basic realm=\"poc-idp\"" (get-in (:response invalid-basic) [:headers "www-authenticate"]))
                (empty? (:events invalid-basic))))))
