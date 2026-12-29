(ns poc-idp.oauth.introspection-token
  "Peça pura da introspecção (OAuth-15): confere se o texto é um access token que a emissão do realm escreveria e,
  depois, se ele corresponde a uma emissão persistida. Só usa a parte pública das chaves locais. Não abre conexão, não
  lê o relógio, não registra log, não decide autorização e não responde HTTP."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.util Base64URL]
           [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.time Instant]
           [java.util Base64]))

(def ^:private min-modulus-bits 2048)
(def ^:private compact-pattern #"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)")
;; Objeto sem outro objeto ou lista dentro: o cabeçalho é lido antes da assinatura e não pode aninhar.
(def ^:private flat-object-pattern #"\{[^\[\]{}]*\}")
;; scope-token da RFC 6749 §3.3.
(def ^:private scope-pattern #"[!#-\[\]-~]+")
(def ^:private jti-pattern #"(r\.)?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
(def ^:private logout-nonce-pattern #"[ -~]{1,512}")

(def ^:private invalid {:status :invalid})
(def ^:private unavailable {:status :unavailable})

;; --- chaves -----------------------------------------------------------------

(defn- trusted-key
  "[kid RSAKey] de uma entrada publicada íntegra, ou nil: só os campos públicos, RS256 de assinatura, módulo mínimo e
  kid igual à impressão digital."
  [fields]
  (when (= #{"kty" "use" "alg" "kid" "n" "e"} (set (keys fields)))
    (let [{:strs [kty use alg kid]} fields
          rsa (RSAKey/parse ^java.util.Map fields)]
      (when (and (= ["RSA" "sig" "RS256"] [kty use alg])
                 (<= min-modulus-bits (.bitLength (.decodeToBigInteger ^Base64URL (.getModulus rsa))))
                 (= kid (str (.computeThumbprint rsa))))
        [kid rsa]))))

(defn- trusted-keys
  "{kid RSAKey} do conjunto público do realm, ou nil se ele faltar ou não for íntegro. Uma entrada ruim recusa todas."
  [signing-keys realm-id]
  (try
    (when-let [listed (seq (get (signing/public-jwks signing-keys realm-id) "keys"))]
      (let [kept (mapv trusted-key listed)]
        (when (and (every? some? kept) (apply distinct? (map first kept)))
          (into {} kept))))
    ;; A exceção da leitura pode citar o material. LinkageError é provedor que não carrega.
    (catch Exception _ nil)
    (catch LinkageError _ nil)))

;; --- leitura do token -------------------------------------------------------

(defn- canonical-bytes
  "Os bytes de uma parte base64url na única escrita aceita, sem padding nem bits sobrando; senão nil ou exceção."
  [^String part]
  (let [octets (.decode (Base64/getUrlDecoder) part)]
    (when (= part (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets))
      octets)))

(defn- utf8
  "O texto de octets; byte malformado lança, em vez de virar U+FFFD."
  [^bytes octets]
  (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets))))

(defn- strict-object
  "O objeto JSON de valores simples de octets, sem nome repetido nem sobra depois dele; senão nil ou exceção."
  [octets]
  ;; key-fn passa por todo nome lido, inclusive o repetido e o de objeto interno: a conta só fecha sem os dois.
  (let [names (volatile! 0)
        parsed (json/read-str (utf8 octets)
                              :key-fn (fn [field] (vswap! names inc) field)
                              :extra-data-fn json/on-extra-throw)]
    (when (and (map? parsed) (= @names (count parsed)))
      parsed)))

;; --- perfil emitido ---------------------------------------------------------

(defn- issued-claims
  "As claims que a emissão escreveria: signing/access-claims mais o prefixo r. do giro, que é privado no assinador."
  [issuer kind {:keys [issuance-id] :as facts}]
  (assoc (signing/access-claims issuer facts)
         "jti" (str (when (= :refresh kind) "r.") issuance-id)))

(defn- profile
  "O resultado :verified se claims for, campo a campo, o que a emissão escreve para este emissor e audiência."
  [issuer audience {:strs [sub client_id scope jti iat] :as claims}]
  (let [[_ prefix id] (when (string? jti) (re-matches jti-pattern jti))
        kind (if prefix :refresh :code)
        subject (when (string? sub) (parse-uuid sub))
        client (when (string? client_id) (parse-uuid client_id))
        scopes (when (string? scope) (str/split scope #" " -1))]
    (when (and id subject client scopes
               (every? #(and (re-matches scope-pattern %) (not= "openid" %)) scopes)
               (nat-int? iat)
               (string? audience)
               (not (str/blank? audience)))
      (let [issuance-id (parse-uuid id)
            facts {:issuance-id issuance-id
                   :sub subject
                   :client-id client
                   :audience audience
                   :scopes (set scopes)
                   :issued-at (Instant/ofEpochSecond iat)}]
        (when (= claims (issued-claims issuer kind facts))
          {:status :verified :kind kind :issuance-id issuance-id :claims claims})))))

(defn- readable
  "Lê o texto recebido e escolhe a chave, sem verificar a assinatura: {:rsa :jws :payload}, ou nil. Aqui tudo depende
  do texto, e o que lançar é entrada ruim. expected-type é uma constante escolhida pelo chamador."
  [trusted token expected-type]
  (when (string? token)
    (when-let [[_ & parts] (re-matches compact-pattern token)]
      (let [[header payload signature] (map canonical-bytes parts)]
        (when (and header payload signature (re-matches flat-object-pattern (utf8 header)))
          (let [{:strs [kid] :as fields} (strict-object header)]
            (when-let [rsa (get trusted kid)]
              (when (= {"alg" "RS256" "typ" expected-type "kid" kid} fields)
                {:rsa rsa :jws (JWSObject/parse ^String token) :payload payload}))))))))

;; --- assinatura -------------------------------------------------------------

(defn- signature-verified?
  "Cria e opera o verificador do Nimbus com a chave confiável. Assinatura que não confere, mesmo de tamanho errado, é
  false; o que lançar é falha do verificador, não do token."
  [^RSAKey rsa ^JWSObject jws]
  (.verify jws (RSASSAVerifier. rsa)))

(defn- signature-status
  ":verified, :refused ou :failed. A exceção não sai nem é registrada: pode citar a chave ou o token."
  [rsa jws]
  (try (if (signature-verified? rsa jws) :verified :refused)
       (catch Exception _ :failed)
       (catch LinkageError _ :failed)))

;; --- contrato ---------------------------------------------------------------

(defn verify-token
  "Chamar só depois de autenticar quem pergunta. signing-keys é o retorno de signing/load-keys, public-origin o texto de
  IDP_PUBLIC_ORIGIN, audience a URI literal da API e token o texto recebido; nenhuma chave vem do pedido.

  {:status :unavailable} sem emissor ou sem conjunto local íntegro do realm, qualquer que seja o token, e quando o
  verificador falha com a chave confiável: ali nada se sabe do token.
  {:status :invalid} para todo token recusado, inclusive de kid desconhecido, sem motivo.
  {:status :verified :kind :code ou :refresh :issuance-id uuid :claims mapa} só diz que a assinatura e o perfil
  conferem. Não diz que o token está no prazo, que foi emitido ou que segue valendo: ver matches-issuance?.

  Não limita o tamanho: audiência e escopos longos, com as barras escapadas no JSON, fazem a própria emissão passar de
  8192 caracteres. Quem receber conteúdo externo precisa impor o seu teto antes de chamar."
  [signing-keys public-origin realm-id audience token]
  (let [issuer (request/issuer public-origin realm-id)
        trusted (when issuer (trusted-keys signing-keys realm-id))]
    (if-not trusted
      unavailable
      ;; As exceções da leitura e do perfil podem citar o texto recebido: não saem e não são registradas.
      (if-let [{:keys [rsa jws payload]} (try (readable trusted token "at+jwt")
                                              (catch Exception _ nil))]
        (case (signature-status rsa jws)
          :failed unavailable
          :refused invalid
          :verified (or (try (profile issuer audience (strict-object payload))
                             (catch Exception _ nil))
                        invalid))
        invalid))))

(defn- id-token-profile
  "Só as claims locais do ID token de código com openid; claims planas adicionais não mudam o perfil. A única lista
  aceita é o amr que a emissão escreve. amr ausente é o token anterior à claim; presente, inclusive null, precisa ser
  uma dessas listas. O hint não prova o fator."
  [issuer client-id claims]
  (let [{:strs [iss aud sub nonce iat exp]} claims
        client (when (string? aud) (parse-uuid aud))
        subject (when (string? sub) (parse-uuid sub))]
    (when (and (= issuer iss)
               client subject
               (= aud (str client))
               (= sub (str subject))
               (or (nil? client-id) (and (string? client-id) (= client-id aud)))
               (string? nonce)
               (not (str/blank? nonce))
               (re-matches logout-nonce-pattern nonce)
               (or (not (contains? claims "amr")) (contains? #{["pwd"] ["pwd" "otp"]} (get claims "amr")))
               (every? #(not (coll? %)) (vals (dissoc claims "amr")))
               (nat-int? iat)
               (nat-int? exp))
      (let [expected (signing/id-claims issuer {:sub subject
                                                :client-id client
                                                :nonce nonce
                                                :issued-at (Instant/ofEpochSecond iat)})]
        (when (= expected (select-keys claims (keys expected)))
          :verified)))))

(defn verify-logout-hint
  "Verifica localmente um id_token_hint. Retorna somente :verified, :invalid ou :unavailable; não lê relógio, banco,
  sessão ou claims para fora. O token antigo continua sendo um indício, não uma autorização para escolher ou encerrar
  sessão. client-id é o texto literal esperado da audiência, ou nil se ausente."
  [signing-keys public-origin realm-id client-id token]
  (let [issuer (try (request/issuer public-origin realm-id)
                    (catch Exception _ nil)
                    (catch LinkageError _ nil))
        trusted (when issuer (trusted-keys signing-keys realm-id))]
    (if-not (and issuer trusted)
      :unavailable
      (if-let [{:keys [rsa jws payload]} (try (readable trusted token "JWT")
                                              (catch Exception _ nil))]
        (case (signature-status rsa jws)
          :failed :unavailable
          :refused :invalid
          :verified (or (try (id-token-profile issuer client-id (strict-object payload))
                             (catch Exception _ nil))
                        :invalid))
        :invalid))))

(defn matches-issuance?
  "Se verified, de verify-token, é a emissão persistida em facts: {:kind :code ou :refresh, :issuance-id, :sub e
  :client-id UUID, :audience texto, :scopes conjunto, :issued-at Instant, :decided-at Instant}. issued-at é o da
  emissão, com a fração que tiver; decided-at é a hora do banco em que se decide, e precisa estar em [iat, exp). Fato
  ausente ou de outro tipo é false. Não decide autorização nem revogação."
  [verified issuer {:keys [kind issuance-id sub client-id audience scopes issued-at decided-at] :as facts}]
  (boolean
   (and (= :verified (:status verified))
        (contains? #{:code :refresh} kind)
        (= kind (:kind verified))
        (uuid? issuance-id)
        (= issuance-id (:issuance-id verified))
        (string? issuer)
        (uuid? sub)
        (uuid? client-id)
        (string? audience)
        (set? scopes)
        (seq scopes)
        (every? string? scopes)
        (instance? Instant issued-at)
        (instance? Instant decided-at)
        (let [{:strs [iat exp] :as claims} (issued-claims issuer kind facts)
              ;; iat e exp são segundos inteiros: a fração de decided-at não muda o lado do limite.
              decided (.getEpochSecond ^Instant decided-at)]
          (and (= claims (:claims verified))
               (<= iat decided)
               (< decided exp))))))
