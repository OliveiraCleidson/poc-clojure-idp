(ns poc-idp.oauth.client-assertion
  "Leitura limitada do perfil local private_key_jwt e verificação Nimbus contra a chave pública cadastrada.
  Não resolve cliente, não consulta rede, não mantém cache e não consome jti."
  (:require [clojure.data.json :as json])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.util Base64URL]
           [java.net URI]
           [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.time Instant]
           [java.math BigInteger]
           [java.util Base64 UUID]))

(def ^:private invalid {:status :invalid})
(def ^:private min-modulus-bits 2048)
(def ^:private max-token-chars 8192)
(def ^:private max-lifetime-seconds 60)
(def ^:private compact-pattern #"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)")
(def ^:private flat-object-pattern #"\{[^\[\]{}]*\}")
(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
(def ^:private kid-pattern #"[A-Za-z0-9._~-]{1,128}")
(def ^:private jti-pattern #"[!-~]{1,128}")
(def ^:private assertion-type "client-authentication+jwt")
(def ^:private public-jwk-fields #{"kty" "use" "alg" "kid" "n" "e"})

(defn- canonical-bytes [^String part]
  (let [octets (.decode (Base64/getUrlDecoder) part)]
    (when (= part (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets)) octets)))

(defn- flat-json? [octets]
  (re-matches flat-object-pattern
              (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))))

(defn- strict-object [octets]
  (let [names (volatile! 0)
        parsed (json/read-str (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))
                              :key-fn (fn [field] (vswap! names inc) field)
                              :extra-data-fn json/on-extra-throw)]
    (when (and (map? parsed) (= @names (count parsed))) parsed)))

(defn- valid-issuer? [issuer]
  (try
    (let [uri (URI. ^String issuer)]
      (and (.isAbsolute uri) (= "https" (.getScheme uri)) (.getHost uri)
           (nil? (.getRawUserInfo uri)) (nil? (.getRawQuery uri)) (nil? (.getRawFragment uri))
           (re-matches #"/realms/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                       (.getRawPath uri))))
    (catch Exception _ false)))

(defn- parse-public-jwk [kid public-jwk]
  (when (and (string? kid) (re-matches kid-pattern kid)
             (map? public-jwk) (= public-jwk-fields (set (keys public-jwk)))
             (= kid (get public-jwk "kid")))
    (let [rsa (RSAKey/parse ^java.util.Map public-jwk)
          modulus (.decodeToBigInteger ^Base64URL (.getModulus rsa))
          exponent (.decodeToBigInteger ^Base64URL (.getPublicExponent rsa))]
      (when (and (not (.isPrivate rsa))
                 (= ["RSA" "sig" "RS256"] [(get public-jwk "kty") (get public-jwk "use") (get public-jwk "alg")])
                 (<= min-modulus-bits (.bitLength modulus))
                 (.testBit exponent 0) (not (neg? (.compareTo exponent (BigInteger/valueOf 65537))))
                 (nil? (.getKeyOperations rsa)))
        rsa))))

(defn valid-public-jwk?
  "True se kid e JWK formam a chave pública RS256 estrita aceita no cadastro, sem expor ou devolver material."
  [kid public-jwk]
  (try (boolean (parse-public-jwk kid public-jwk))
       (catch Exception _ false)))

(defn- canonical-client-id? [client-id]
  (and (instance? UUID client-id)
       (re-matches uuid-pattern (str client-id))))

(defn read-header
  "Lê uma vez o JWT compacto limitado e o cabeçalho protegido estrito. Devolve {:kid kid :jws Nimbus-object} para
  selecionar a credencial; kid é não confiável até verify confirmar a assinatura. Retorna nil em entrada inválida."
  [token]
  (try
    (when (and (string? token) (<= (count token) max-token-chars))
      (when-let [[_ header-part payload-part signature-part] (re-matches compact-pattern token)]
        (let [header-bytes (canonical-bytes header-part)
              payload-valid? (some? (canonical-bytes payload-part))
              signature-valid? (some? (canonical-bytes signature-part))]
          (when (and header-bytes payload-valid? signature-valid? (flat-json? header-bytes))
            (let [header (strict-object header-bytes)
                  {:strs [alg typ kid]} header]
              (when (and (= #{"alg" "typ" "kid"} (set (keys header)))
                         (= "RS256" alg) (= assertion-type typ)
                         (string? kid) (re-matches kid-pattern kid))
                {:kid kid :jws (JWSObject/parse ^String token)}))))))
    (catch Exception _ nil)))

(defn- verified-claims [issuer client-id claims now]
  (let [{:strs [iss sub aud jti iat exp nbf]} claims
        expected-client (str client-id)
        audience-valid? (or (= issuer aud) (= [issuer] aud))]
    (when (and (= #{"iss" "sub" "aud" "jti" "iat" "exp"}
                  (set (remove #{"nbf"} (keys claims))))
               (or (not (contains? claims "nbf")) (integer? nbf))
               (= expected-client iss) (= expected-client sub) audience-valid?
               (string? jti) (re-matches jti-pattern jti)
               (integer? iat) (integer? exp)
               (<= iat exp) (<= (- exp iat) max-lifetime-seconds)
               (<= iat (.getEpochSecond now))
               (< (.getEpochSecond now) exp)
               (or (not (contains? claims "nbf")) (<= nbf (.getEpochSecond now))))
      (cond-> {:status :verified
               :client-id client-id
               :jti jti
               :issued-at (Instant/ofEpochSecond iat)
               :expires-at (Instant/ofEpochSecond exp)}
        (contains? claims "nbf")
        (assoc :valid-from (Instant/ofEpochSecond (max iat nbf)))))))

(defn verify
  "Verifica a leitura de read-header contra {:client-id UUID :kid string :issuer HTTPS realm issuer
  :public-jwk JWK :now Instant}. Sucesso devolve fatos mínimos para nova checagem transacional.
  Falha de provedor Nimbus ao verificar propaga ao chamador como indisponibilidade, não como assertion inválida."
  [{:keys [kid jws]} {:keys [client-id issuer public-jwk now] :as context}]
  (if-not (and (string? kid) (instance? JWSObject jws)
               (canonical-client-id? client-id) (= kid (:kid context))
               (valid-issuer? issuer) (instance? Instant now))
    invalid
    (let [rsa (try (parse-public-jwk kid public-jwk)
                   (catch Exception _ nil))]
      (if-not (and rsa (.verify ^JWSObject jws (RSASSAVerifier. rsa)))
        invalid
        (try
          (or (verified-claims issuer client-id
                               (strict-object (.toBytes (.getPayload ^JWSObject jws))) now)
              invalid)
          (catch Exception _ invalid))))))
