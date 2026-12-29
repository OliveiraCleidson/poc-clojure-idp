(ns poc-idp.oauth.signing
  "Chaves de assinatura por realm e emissão dos tokens a partir do :ok de oauth.redemption/redeem!. As chaves são lidas
  de um diretório local por chamada explícita (load-keys) e ficam em memória; nada é gerado, lido do ambiente ou buscado
  na rede. RS256 é fixo. Não abre transação nem responde HTTP."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [poc-idp.oauth.request :as request])
  (:import [com.nimbusds.jose JOSEObjectType JWSAlgorithm JWSHeader$Builder JWSObject JWSSigner Payload]
           [com.nimbusds.jose.crypto RSASSASigner RSASSAVerifier]
           [com.nimbusds.jose.jwk KeyUse RSAKey]
           [com.nimbusds.jose.util Base64URL JSONObjectUtils]
           [java.io File]
           [java.time Instant]
           [java.util UUID]))

(def ^:private lifetime-seconds 300)
(def ^:private min-modulus-bits 2048)
(def ^:private min-exponent (BigInteger/valueOf 65537))
(def ^:private access-token-type (JOSEObjectType. "at+jwt"))
(def ^:private file-pattern
  #"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jwks\.json")

;; --- projeções puras --------------------------------------------------------

(defn public-jwk
  "A chave publicada, campo a campo: o que não está aqui não sai."
  [kid modulus exponent]
  {"kty" "RSA" "use" "sig" "alg" "RS256" "kid" kid "n" modulus "e" exponent})

(defn public-jwks
  "O JWK Set público do realm, {\"keys\" [...]}, com a chave que assina primeiro; nil se o realm não tem chave."
  [signing-keys realm-id]
  (when-let [{:keys [public]} (get signing-keys realm-id)]
    {"keys" public}))

(defn token-scope
  "Os escopos consentidos, em ordem, com openid entre eles quando concedido."
  [scopes openid?]
  (str/join " " (sort (cond-> (set scopes) openid? (conj "openid")))))

(defn access-claims
  "Claims do token de acesso: aud é a audiência da API e scope só traz escopos dela."
  [issuer {:keys [sub audience client-id scopes jti issued-at]}]
  (let [iat (.getEpochSecond ^Instant issued-at)]
    {"iss" issuer
     "sub" (str sub)
     "aud" audience
     "client_id" (str client-id)
     "scope" (token-scope scopes false)
     "jti" (str jti)
     "iat" iat
     "exp" (+ iat lifetime-seconds)}))

(defn id-claims
  "Claims do ID token: aud é o cliente e nonce sai como foi pedido."
  [issuer {:keys [sub client-id nonce issued-at]}]
  (let [iat (.getEpochSecond ^Instant issued-at)]
    {"iss" issuer
     "sub" (str sub)
     "aud" (str client-id)
     "iat" iat
     "exp" (+ iat lifetime-seconds)
     "nonce" nonce}))

(defn- authentication-claims
  "auth_time, acr e amr da sessão aprovada. Os acr são locais desta POC e não anunciam nível externo de garantia. O
  segundo fator que a sessão registra é TOTP."
  [{:keys [auth-time second-factor?]}]
  {"auth_time" (.getEpochSecond ^Instant auth-time)
   "acr" (if second-factor? "urn:poc-idp:acr:pwd-totp" "urn:poc-idp:acr:pwd")
   "amr" (if second-factor? ["pwd" "otp"] ["pwd"])})

(defn- issuance-kind
  "Ausência do marcador é emissão por código; quando presente, só o marcador interno :refresh é aceito."
  [grant]
  (if (contains? grant :issuance-kind)
    (when (= :refresh (:issuance-kind grant)) :refresh)
    :code))

(defn- token-jti
  "Texto canônico do jti: UUID intacto para código e prefixo literal no giro."
  [jti kind]
  (str (when (= :refresh kind) "r.") jti))

(defn- issuable?
  "Resultado interno assinável do realm vinculado. Marcador desconhecido e material do refresh são recusados."
  [realm-id redeemed]
  (let [{:keys [status sub client-id audience scopes openid? nonce jti issued-at auth-time second-factor?]
         redeemed-realm :realm-id} redeemed
        kind (when (map? redeemed) (issuance-kind redeemed))]
    (and (map? redeemed)
         (contains? #{:code :refresh} kind)
         (= :ok status)
         (= realm-id redeemed-realm)
         (uuid? sub)
         (uuid? client-id)
         (uuid? jti)
         (instance? Instant issued-at)
         (string? audience)
         (not (str/blank? audience))
         (set? scopes)
         (boolean (seq scopes))
         (every? string? scopes)
         (boolean? openid?)
         (not (contains? redeemed :refresh-token))
         (not (contains? redeemed :secret-hash))
         (case kind
           :code (if openid?
                   (and (string? nonce) (instance? Instant auth-time) (boolean? second-factor?))
                   (nil? nonce))
           :refresh (nil? nonce)
           false))))

;; --- carga ------------------------------------------------------------------

(defn- refusal
  "O erro de carga: um código fixo em :reason e, quando sabido, o realm. Sem caminho, conteúdo ou causa."
  [reason realm-id]
  (ex-info "Chaves de assinatura inválidas"
           (cond-> {:code :signing-keys-invalid :reason reason}
             realm-id (assoc :realm-id realm-id))))

(defn- attempt
  "O valor de (f), ou nil se lançar. A exceção de leitura ou de criptografia pode citar caminho ou conteúdo: não sai."
  [f]
  (try (f)
       (catch Exception _ nil)))

(defn- entries
  "Os pares [campos RSAKey] do JWK Set do arquivo, ou nil. Uma entrada de outro tipo recusa o arquivo inteiro."
  [^File file]
  (attempt
   #(let [listed (get (JSONObjectUtils/parse (slurp file :encoding "UTF-8")) "keys")]
      (when (and (instance? java.util.List listed) (seq listed))
        (mapv (fn [fields] (RSAKey/parse ^java.util.Map fields)) listed)))))

(defn- usable
  "O que se guarda de uma chave, ou nil se ela não puder assinar nem ser publicada. O kid é a impressão digital da
  parte pública (RFC 7638); o do arquivo, se houver, precisa ser o mesmo."
  [^RSAKey rsa]
  (attempt
   #(let [kid (str (.computeThumbprint rsa))
          modulus (.decodeToBigInteger ^Base64URL (.getModulus rsa))
          exponent (.decodeToBigInteger ^Base64URL (.getPublicExponent rsa))]
      (when (and (<= min-modulus-bits (.bitLength modulus))
                 (.testBit exponent 0)
                 (<= 0 (.compareTo exponent min-exponent))
                 (contains? #{nil KeyUse/SIGNATURE} (.getKeyUse rsa))
                 (contains? #{nil JWSAlgorithm/RS256} (.getAlgorithm rsa))
                 (nil? (.getKeyOperations rsa))
                 (contains? #{nil kid} (.getKeyID rsa)))
        {:kid kid
         :modulus modulus
         :jwk (public-jwk kid (str (.getModulus rsa)) (str (.getPublicExponent rsa)))
         :private (when (.isPrivate rsa) rsa)}))))

(defn- pair-signer
  "O assinador da chave privada, só se o que ele assina conferir com a parte pública, ambos pelo Nimbus."
  [^RSAKey rsa]
  (attempt
   #(let [signer (RSASSASigner. rsa)
          probe (JWSObject. (.build (JWSHeader$Builder. JWSAlgorithm/RS256)) (Payload. "poc-idp"))]
      (.sign probe signer)
      (when (.verify probe (RSASSAVerifier. ^RSAKey (.toPublicJWK rsa)))
        signer))))

(defn- realm-keys [file realm-id]
  (let [parsed (or (entries file) (throw (refusal :invalid-format realm-id)))
        kept (mapv #(or (usable %) (throw (refusal :invalid-key realm-id))) parsed)
        signing (filterv :private kept)
        _ (when-not (= 1 (count signing))
            (throw (refusal :private-key-count realm-id)))
        active (first signing)
        signer (or (pair-signer (:private active)) (throw (refusal :key-pair-mismatch realm-id)))]
    {:signer signer
     :kid (:kid active)
     :moduli (mapv :modulus kept)
     :public (into [(:jwk active)] (comp (remove :private) (map :jwk)) kept)}))

(defn load-keys
  "Lê directory, com um <uuid-do-realm>.jwks.json por realm e nada além disso (nomes iniciados por ponto são ignorados).
  Cada arquivo é um JWK Set RSA com exatamente uma chave privada, a que assina, e quantas públicas sobrepostas forem
  necessárias. Nenhum módulo pode se repetir, nem entre realms. Devolve o que signer e public-jwks recebem, sem chave
  privada legível. Lança ex-info {:code :signing-keys-invalid :reason ...}, sem caminho, conteúdo ou causa."
  [directory]
  (let [listed (or (attempt #(when-not (str/blank? directory)
                               (some-> (.listFiles (io/file directory)) vec)))
                   (throw (refusal :unreadable-directory nil)))
        loaded (into {}
                     (comp (remove (fn [^File file] (str/starts-with? (.getName file) ".")))
                           (map (fn [^File file]
                                  (let [[_ realm] (re-matches file-pattern (.getName file))]
                                    (when-not (and realm (.isFile file))
                                      (throw (refusal :unexpected-entry nil)))
                                    (let [realm-id (UUID/fromString realm)]
                                      [realm-id (realm-keys file realm-id)])))))
                     listed)]
    (when (empty? loaded)
      (throw (refusal :no-keys nil)))
    (when-not (apply distinct? (mapcat (comp :moduli val) loaded))
      (throw (refusal :repeated-material nil)))
    (update-vals loaded #(dissoc % :moduli))))

;; --- assinatura -------------------------------------------------------------

(defn- sign
  "O JWS compacto das claims com a chave que assina."
  [{:keys [^JWSSigner signer ^String kid]} ^JOSEObjectType token-type claims]
  (or (attempt #(let [header (-> (JWSHeader$Builder. JWSAlgorithm/RS256) (.type token-type) (.keyID kid) (.build))
                      jws (JWSObject. header (Payload. ^String (json/write-str claims)))]
                  (.sign jws signer)
                  (.serialize jws)))
      (throw (ex-info "Falha ao assinar" {:code :signing-failed}))))

(defn signer
  "Liga o assinador à origem HTTPS e ao realm. Chamar antes de abrir a transação do resgate: sem emissor ou sem chave
  do realm lança :signer-unavailable aqui, sem gastar o código. public-origin é o texto de IDP_PUBLIC_ORIGIN.

  Devolve uma função do resultado interno de emissão, que aceita só o :ok com :realm-id igual ao realm-id ligado aqui,
  lança :grant-not-signable no resto, antes de assinar, e devolve access_token, token_type, expires_in e scope. A emissão
  de código também devolve id_token com openid, com auth_time, acr e amr de :auth-time e :second-factor?, sem os quais
  nada é assinado; o giro nunca devolve id_token."
  [signing-keys public-origin realm-id]
  (let [issuer (request/issuer public-origin realm-id)
        realm-key (get signing-keys realm-id)]
    (when-not (and issuer realm-key)
      (throw (ex-info "Assinador indisponível"
                      {:code :signer-unavailable :reason (if issuer :no-key :invalid-issuer)})))
    (fn [{:keys [scopes openid?] :as redeemed}]
      (when-not (issuable? realm-id redeemed)
        (throw (ex-info "Resultado de resgate não assinável" {:code :grant-not-signable})))
      (let [kind (issuance-kind redeemed)]
        (cond-> {"access_token"
                 (sign realm-key access-token-type
                       (update (access-claims issuer redeemed) "jti" token-jti kind))
                 "token_type" "Bearer"
                 "expires_in" lifetime-seconds
                 "scope" (token-scope scopes openid?)}
          (and (= :code kind) openid?)
          (assoc "id_token" (sign realm-key JOSEObjectType/JWT
                                  (merge (id-claims issuer redeemed) (authentication-claims redeemed)))))))))
