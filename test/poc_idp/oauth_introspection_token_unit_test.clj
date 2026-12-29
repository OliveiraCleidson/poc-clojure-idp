(ns poc-idp.oauth-introspection-token-unit-test
  "Peça pura da introspecção. As chaves são sintéticas, geradas na execução e gravadas só em diretórios temporários
  apagados ao fim; as asserções mostram só a forma conferida, nunca o valor. Sem banco nem rede."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.introspection-token :as introspection]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.resources :as resources])
  (:import [com.nimbusds.jose JOSEException]
           [com.nimbusds.jose.jwk RSAKey RSAKey$Builder]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.security KeyPairGenerator ProviderException Signature]
           [java.security.interfaces RSAPublicKey]
           [java.time Instant]
           [java.util Base64 UUID]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private realm (UUID/fromString "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"))
(def ^:private other-realm (UUID/fromString "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"))
(def ^:private origin "https://idp.example.test")
(def ^:private other-origin "https://idp.hml.example.test")
(def ^:private issuer (str origin "/realms/" realm))
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private sub (UUID/fromString "2c3d4e5f-6071-4c8d-ae9f-102a3b4c5d6e"))
(def ^:private client-id (UUID/fromString "3d4e5f60-7182-4d9e-bfa0-213b4c5d6e7f"))
;; O mesmo UUID serve de emissão por código e de giro: só o prefixo separa as duas.
(def ^:private issuance-id (UUID/fromString "4e5f6071-8293-4eaf-80b1-324c5d6e7f80"))
(def ^:private scopes #{"zeta:ler" "alfa:ler"})
(def ^:private issued-at (Instant/parse "2026-01-02T03:04:05.987Z"))
(def ^:private iat 1767323045)
;; Os maiores aceitos: audiência de 2048 bytes e 16 escopos de 127, que somam 2047 no parâmetro scope. Quase tudo é
;; barra, que o data.json escreve com dois caracteres.
(def ^:private long-audience (str "https://api.example.test" (apply str (repeat 2024 "/"))))
(def ^:private long-scopes
  (into #{} (map #(str (format "%02d" %) (apply str (repeat 125 "/")))) (range 16)))
(def ^:private redirect-uri "https://app.example.test/cb")

(def ^:private grant
  {:status :ok
   :realm-id realm
   :sub sub
   :client-id client-id
   :audience audience
   :scopes scopes
   :openid? true
   :nonce "n-0"
   :jti issuance-id
   :issued-at issued-at
   :auth-time (.minusSeconds ^Instant issued-at 3600)
   :second-factor? false})

;; --- chaves e tokens sintéticos ---------------------------------------------

;; 0 assina hoje, 1 assinava antes e segue publicada, 2 é de fora.
(def ^:private generated
  (delay (vec (repeatedly 3 #(.generate (RSAKeyGenerator. 2048))))))

(defn- rsa ^RSAKey [index]
  (nth @generated index))

(defn- kid [index]
  (str (.computeThumbprint (rsa index))))

(defn- private-fields [index]
  (into {} (.toJSONObject (rsa index))))

(defn- public-fields [index]
  (into {} (.toJSONObject (.toPublicJWK (rsa index)))))

(defn- loaded
  "signing/load-keys sobre um diretório temporário com o JWK Set do realm."
  [& entries]
  (let [directory (.toFile (Files/createTempDirectory "introspection" (make-array FileAttribute 0)))
        file (File. directory (str realm ".jwks.json"))]
    (try
      (spit file (json/write-str {"keys" (vec entries)}))
      (signing/load-keys (str directory))
      (finally
        (.delete file)
        (.delete directory)))))

(def ^:private current (delay (loaded (private-fields 0) (public-fields 1))))
(def ^:private previous (delay (loaded (private-fields 1))))

(defn- emitted [signing-keys redeemed]
  ((signing/signer signing-keys origin realm) redeemed))

(defn- code-token []
  (get (emitted @current grant) "access_token"))

(defn- refresh-token []
  (get (emitted @current (assoc grant :issuance-kind :refresh :nonce nil)) "access_token"))

(defn- check [token]
  (introspection/verify-token @current origin realm audience token))

(defn- refused? [token]
  (= {:status :invalid} (check token)))

(defn- encoded [^bytes octets]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets))

(defn- encoded-text [^String text]
  (encoded (.getBytes text StandardCharsets/UTF_8)))

(defn- compact
  "JWS compacto com os textos dados de cabeçalho e corpo, assinado em RS256 pela chave index."
  [index header payload]
  (let [input (str (encoded-text header) "." (encoded-text payload))
        signature (doto (Signature/getInstance "SHA256withRSA")
                    (.initSign (.toPrivateKey (rsa index)))
                    (.update (.getBytes input StandardCharsets/US_ASCII)))]
    (str input "." (encoded (.sign signature)))))

(defn- header []
  {"alg" "RS256" "typ" "at+jwt" "kid" (kid 0)})

(defn- claims []
  (signing/access-claims issuer grant))

(defn- with-header [index fields]
  (compact index (json/write-str fields) (json/write-str (claims))))

(defn- with-payload [payload]
  (compact 0 (json/write-str (header)) payload))

(defn- with-claims [altered]
  (with-payload (json/write-str altered)))

(defn- id-token-for [signing-keys redeemed]
  (get ((signing/signer signing-keys origin realm) redeemed) "id_token"))

(defn- id-claims []
  (signing/id-claims issuer grant))

(defn- id-header []
  {"alg" "RS256" "typ" "JWT" "kid" (kid 0)})

(defn- with-id-claims [altered]
  (compact 0 (json/write-str (id-header)) (json/write-str altered)))

(defn- verify-hint [signing-keys expected-client token]
  (introspection/verify-logout-hint signing-keys origin realm expected-client token))

(defn- facts [kind]
  {:kind kind
   :issuance-id issuance-id
   :sub sub
   :client-id client-id
   :audience audience
   :scopes scopes
   :issued-at issued-at
   :decided-at (Instant/ofEpochSecond (+ iat 10))})

;; --- verify-token -----------------------------------------------------------

(deftest both-emitted-kinds-are-verified
  (doseq [[kind token prefix] [[:code (code-token) ""] [:refresh (refresh-token) "r."]]]
    (let [result (check token)]
      (holds (= #{:status :kind :issuance-id :claims} (set (keys result))))
      (holds (= [:verified kind issuance-id] (mapv result [:status :kind :issuance-id])))
      (holds (= (assoc (claims) "jti" (str prefix issuance-id)) (:claims result)))
      (holds (every? string? (keys (:claims result)))))))

(deftest the-controls-built-by-hand-are-verified
  (testing "sem isto, as negativas abaixo poderiam passar por outro motivo"
    (holds (= :verified (:status (check (with-header 0 (header))))))
    (holds (= :verified (:status (check (with-claims (claims))))))))

(deftest an-overlapping-key-verifies-only-while-published
  (let [token (get (emitted @previous grant) "access_token")]
    (holds (= :verified (:status (check token))))
    (holds (= {:status :invalid}
              (introspection/verify-token (loaded (private-fields 0)) origin realm audience token)))))

(deftest only-the-local-issuer-and-the-literal-audience-are-accepted
  (let [token (code-token)]
    (holds (= {:status :invalid} (introspection/verify-token @current other-origin realm audience token)))
    (doseq [other [nil "" (str audience "/") (str/upper-case audience) [audience]]]
      (holds (= {:status :invalid} (introspection/verify-token @current origin realm other token))))))

(deftest id-tokens-and-opaque-refresh-tokens-are-refused
  (let [id-token (get (emitted @current grant) "id_token")]
    (holds (string? id-token))
    (holds (refused? id-token))
    (holds (= {:status :invalid}
              (introspection/verify-token @current origin realm (str client-id) id-token)))
    (holds (refused? (apply str (repeat 43 "A"))))))

(deftest only-the-exact-header-is-accepted
  (doseq [fields [(assoc (header) "typ" "JWT")
                  (assoc (header) "typ" "AT+JWT")
                  (dissoc (header) "typ")
                  (dissoc (header) "kid")
                  (assoc (header) "alg" "RS384")
                  (assoc (header) "alg" "HS256")
                  (assoc (header) "alg" "none")
                  (assoc (header) "kid" 7)
                  (assoc (header) "kid" "desconhecido")
                  (assoc (header) "cty" "JWT")
                  (assoc (header) "jku" "https://keys.example.test/jwks")
                  (assoc (header) "crit" ["exp"])]]
    (holds (refused? (with-header 0 fields))))
  (testing "nome repetido, mesmo com o valor certo por último"
    (let [text (json/write-str (header))]
      (holds (refused? (compact 0 (str "{\"typ\":\"JWT\"," (subs text 1)) (json/write-str (claims))))))))

(deftest only-a-published-key-signs
  (testing "chave de fora, com o próprio kid, com o kid local e trazida no cabeçalho"
    (holds (refused? (with-header 2 (assoc (header) "kid" (kid 2)))))
    (holds (refused? (with-header 2 (header))))
    (holds (refused? (with-header 2 (assoc (header) "jwk" (public-fields 2))))))
  (testing "assinatura e corpo trocados"
    (let [[head payload signature] (str/split (code-token) #"\.")
          other (encoded-text (json/write-str (assoc (claims) "sub" (str client-id))))
          flipped (str (if (str/starts-with? signature "A") "B" "A") (subs signature 1))]
      (holds (refused? (str head "." other "." signature)))
      (holds (refused? (str head "." payload "." flipped))))))

(deftest only-the-compact-canonical-form-is-accepted
  (let [token (code-token)
        alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        ;; A assinatura de 2048 bits deixa 4 bits sem uso no último caractere: o seguinte decodifica igual.
        same-bytes (str (subs token 0 (dec (count token)))
                        (nth alphabet (inc (str/index-of alphabet (str (last token))))))]
    (holds (refused? same-bytes))
    (doseq [altered [nil 42 "" "." ".." "a.b.c" (str token ".x") (str token "=") (str " " token) (str token "\n")
                     (str/replace token "." "..") (subs token 0 (str/last-index-of token "."))
                     (subs token 0 (inc (str/last-index-of token ".")))]]
      (holds (refused? altered)))))

(deftest legitimate-emissions-beyond-8192-characters-are-verified
  (let [query (str "response_type=code&client_id=" client-id "&redirect_uri=" redirect-uri "&state=s"
                   "&code_challenge=" (request/s256-challenge (apply str (repeat 43 "v")))
                   "&code_challenge_method=S256&resource=" long-audience
                   "&scope=" (str/join "+" (sort long-scopes)))
        accepted (request/evaluate (request/read-request query) origin realm
                                   {:id client-id :realm_id realm :redirect_uri redirect-uri})]
    (testing "o cadastro e o pedido de autorização aceitam a audiência e os escopos"
      (holds (= 2048 (count long-audience)))
      (holds (= long-audience (resources/validate-audience-uri long-audience)))
      (holds (every? #(= % (resources/validate-scope %)) long-scopes))
      (holds (= 2047 (count (str/join " " long-scopes))))
      (holds (<= (count query) 8192))
      (holds (= [:request long-audience long-scopes]
                (cons (:outcome accepted) (map (:request accepted) [:resource :scopes]))))))
  (doseq [[kind changes] [[:code {}]
                          [:refresh {:issuance-kind :refresh}]]]
    (let [redeemed (merge grant {:audience long-audience :scopes long-scopes :openid? false :nonce nil} changes)
          token (get (emitted @current redeemed) "access_token")
          result (introspection/verify-token @current origin realm long-audience token)
          persisted (assoc (facts kind) :audience long-audience :scopes long-scopes)
          other (str (subs long-audience 0 2047) "a")]
      (holds (< 8192 (count token)))
      (holds (= [:verified kind issuance-id] (mapv result [:status :kind :issuance-id])))
      (holds (= long-audience (get (:claims result) "aud")))
      (holds (true? (introspection/matches-issuance? result issuer persisted)))
      (holds (false? (introspection/matches-issuance? result issuer (assoc persisted :audience other))))
      (holds (= {:status :invalid} (introspection/verify-token @current origin realm other token))))))

(deftest only-the-emitted-profile-is-accepted
  (doseq [field (keys (claims))]
    (holds (refused? (with-claims (dissoc (claims) field))))
    (holds (refused? (with-claims (assoc (claims) field nil)))))
  (doseq [[field value] [["extra" "x"]
                         ["iss" (str other-origin "/realms/" realm)]
                         ["iss" (str issuer "/")]
                         ["iss" (str origin "/realms/" other-realm)]
                         ["aud" [audience]]
                         ["aud" (str audience "/outra")]
                         ["sub" (str/upper-case (str sub))]
                         ["sub" "1-1-1-1-1"]
                         ["client_id" (str/upper-case (str client-id))]
                         ["client_id" 7]
                         ["scope" ""]
                         ["scope" "zeta:ler alfa:ler"]
                         ["scope" "alfa:ler alfa:ler"]
                         ["scope" "alfa:ler  zeta:ler"]
                         ["scope" " alfa:ler zeta:ler"]
                         ["scope" "alfa:ler openid zeta:ler"]
                         ["scope" ["alfa:ler"]]
                         ["jti" (str/upper-case (str issuance-id))]
                         ["jti" (str "R." issuance-id)]
                         ["jti" (str "r.r." issuance-id)]
                         ["jti" (str "x." issuance-id)]
                         ["jti" "r."]
                         ["jti" 7]
                         ["iat" (str iat)]
                         ["iat" (double iat)]
                         ["iat" -1]
                         ["exp" (+ iat 299)]
                         ["exp" (+ iat 301)]
                         ["exp" (double (+ iat 300))]]]
    (holds (refused? (with-claims (assoc (claims) field value))))))

(deftest ambiguous-bodies-are-refused
  (let [text (json/write-str (claims))]
    (doseq [payload [(str "{\"sub\":\"outro\"," (subs text 1))
                     (str "{\"jti\":\"" issuance-id "\"," (subs text 1))
                     (str text "{}")
                     (str text " ")
                     (str "[" text "]")
                     "null"
                     "texto"]]
      (holds (refused? (with-payload payload))))))

(deftest without-an-issuer-or-a-sound-local-set-the-answer-is-unavailable
  (let [token (code-token)
        keys-now @current
        entry (first (get (signing/public-jwks keys-now realm) "keys"))
        published (fn [entries] (assoc-in keys-now [realm :public] entries))
        weak (let [generator (doto (KeyPairGenerator/getInstance "RSA") (.initialize 1024))
                   public (.getPublic (.generateKeyPair generator))
                   built (.build (RSAKey$Builder. ^RSAPublicKey public))
                   fields (.toJSONObject built)]
               (signing/public-jwk (str (.computeThumbprint built)) (get fields "n") (get fields "e")))
        unavailable? (fn [signing-keys public-origin realm-id]
                       (every? #(= {:status :unavailable}
                                   (introspection/verify-token signing-keys public-origin realm-id audience %))
                               [token "lixo" nil]))]
    (testing "emissor"
      (doseq [bad-origin [nil "" "http://idp.example.test" (str origin "/base")]]
        (holds (unavailable? keys-now bad-origin realm)))
      (holds (unavailable? keys-now origin nil))
      (holds (unavailable? keys-now origin (str realm))))
    (testing "controle: a entrada íntegra sozinha basta"
      (holds (= :verified
                (:status (introspection/verify-token (published [entry]) origin realm audience token)))))
    (testing "conjunto"
      (holds (unavailable? nil origin realm))
      (holds (unavailable? {} origin realm))
      (holds (unavailable? keys-now origin other-realm))
      (doseq [entries [nil
                       []
                       [{}]
                       [entry entry]
                       [entry {}]
                       [(assoc entry "d" "x")]
                       [(assoc entry "kid" "outro")]
                       [(assoc entry "alg" "RS384")]
                       [(assoc entry "use" "enc")]
                       [(assoc entry "kty" "EC")]
                       [(assoc entry "n" 7)]
                       [entry weak]]]
        (holds (unavailable? (published entries) origin realm))))))

(deftest a-verifier-that-fails-is-unavailable-and-a-refused-input-stays-invalid
  (let [token (code-token)
        [head payload signature] (str/split token #"\.")
        flipped (str head "." payload "." (if (str/starts-with? signature "A") "B" "A") (subs signature 1))
        short-signature (str head "." payload ".AAAA")
        well-formed [token flipped short-signature]
        unreadable [nil "" "a.b.c" (str token ".x") (str token "=")
                    (with-header 0 (assoc (header) "kid" "desconhecido"))
                    (with-header 0 (assoc (header) "typ" "JWT"))]]
    (testing "controles com o verificador de verdade"
      (holds (= :verified (:status (check token))))
      (holds (every? refused? [flipped short-signature])))
    (doseq [failure [(JOSEException. "SENTINELA") (ProviderException. "SENTINELA") (NoClassDefFoundError. "SENTINELA")]]
      (with-redefs-fn {#'introspection/signature-verified? (fn [_ _] (throw failure))}
        (fn []
          (testing "com chave confiável e texto bem formado só o verificador falhou"
            (holds (every? #(= {:status :unavailable} (check %)) well-formed)))
          (testing "o que a leitura recusa nem chega a ele"
            (holds (every? refused? unreadable))))))
    (testing "a leitura do conjunto local que não carrega também é indisponibilidade"
      (with-redefs [signing/public-jwks (fn [_ _] (throw (NoClassDefFoundError. "SENTINELA")))]
        (holds (= {:status :unavailable} (check token)))))))

;; --- matches-issuance? ------------------------------------------------------

(deftest each-kind-matches-only-its-own-issuance-even-with-the-same-uuid
  (let [by-code (check (code-token))
        by-refresh (check (refresh-token))]
    (holds (true? (introspection/matches-issuance? by-code issuer (facts :code))))
    (holds (true? (introspection/matches-issuance? by-refresh issuer (facts :refresh))))
    (holds (false? (introspection/matches-issuance? by-code issuer (facts :refresh))))
    (holds (false? (introspection/matches-issuance? by-refresh issuer (facts :code))))
    (testing "o :kind trocado no resultado não dispensa o prefixo"
      (holds (false? (introspection/matches-issuance? (assoc by-code :kind :refresh) issuer (facts :refresh)))))))

(deftest the-database-time-must-be-inside-the-issued-window
  (let [verified (check (code-token))
        matches? (fn [field instant]
                   (introspection/matches-issuance? verified issuer (assoc (facts :code) field instant)))
        start (Instant/ofEpochSecond iat)
        end (Instant/ofEpochSecond (+ iat 300))]
    (testing "de iat, inclusive, até exp, exclusive, com fração"
      (holds (matches? :decided-at start))
      (holds (matches? :decided-at issued-at))
      (holds (matches? :decided-at (.minusNanos end 1)))
      (holds (not (matches? :decided-at (.minusNanos start 1))))
      (holds (not (matches? :decided-at end)))
      (holds (not (matches? :decided-at (.plusMillis end 500)))))
    (testing "a emissão persistida vale pelo segundo truncado"
      (holds (matches? :issued-at start))
      (holds (matches? :issued-at (.plusNanos start 999999999)))
      (holds (not (matches? :issued-at (.plusSeconds start 1))))
      (holds (not (matches? :issued-at (.minusNanos start 1)))))))

(deftest any-divergent-or-malformed-fact-does-not-match
  (let [verified (check (code-token))
        base (facts :code)]
    (holds (introspection/matches-issuance? verified issuer base))
    (doseq [other [(str other-origin "/realms/" realm) (str origin "/realms/" other-realm) (str issuer "/") nil]]
      (holds (false? (introspection/matches-issuance? verified other base))))
    (doseq [[field value] [[:issuance-id client-id]
                           [:issuance-id (str issuance-id)]
                           [:sub client-id]
                           [:sub (str sub)]
                           [:client-id sub]
                           [:client-id (str client-id)]
                           [:audience (str audience "/outra")]
                           [:scopes #{"alfa:ler"}]
                           [:scopes (conj scopes "beta:ler")]
                           [:scopes #{}]
                           [:scopes (vec scopes)]
                           [:kind nil]
                           [:kind "code"]]]
      (holds (false? (introspection/matches-issuance? verified issuer (assoc base field value)))))
    (doseq [field (keys base)]
      (holds (false? (introspection/matches-issuance? verified issuer (dissoc base field)))))
    (testing "só o resultado íntegro de verify-token"
      (doseq [other [nil
                     {:status :invalid}
                     {:status :unavailable}
                     (assoc verified :status :invalid)
                     (assoc-in verified [:claims "extra"] "x")
                     (update verified :claims dissoc "scope")]]
        (holds (false? (introspection/matches-issuance? other issuer base)))))))

(deftest logout-hints-accept-local-id-profile-and-compatible-extra-claims
  (let [token (id-token-for @current grant)
        old-issued-at (Instant/parse "2001-02-03T04:05:06Z")
        old-token (id-token-for @previous (assoc grant :issued-at old-issued-at
                                                 :auth-time (.minusSeconds old-issued-at 3600)))
        extended (with-id-claims (assoc (id-claims) "auth_time" 981173106))
        padded-nonce (with-id-claims (assoc (id-claims) "nonce" " n-0 "))]
    (holds (= :verified (verify-hint @current nil token)))
    (holds (= :verified (verify-hint @current (str client-id) token)))
    (holds (= :verified (verify-hint @current nil old-token)))
    (holds (= :verified (verify-hint @current nil extended)))
    (holds (= :verified (verify-hint @current nil padded-nonce)))
    (testing "os dois perfis de amr que a emissão escreve"
      (holds (= :verified (verify-hint @current nil (id-token-for @current (assoc grant :second-factor? true))))))
    (testing "sem amr é o token anterior à claim; null explícito não é o mesmo que ausente"
      (holds (= :verified (verify-hint @current nil (with-id-claims (id-claims)))))
      (holds (= :invalid (verify-hint @current nil (with-id-claims (assoc (id-claims) "amr" nil))))))
    (holds (= #{:verified :invalid :unavailable}
              #{(verify-hint @current nil token)
                (verify-hint @current nil "malformed")
                (verify-hint nil nil token)}))))

(deftest logout-hints-refuse-other-issuer-audience-subject-and-profile
  (let [claims (id-claims)]
    (doseq [altered [(assoc claims "iss" (str other-origin "/realms/" realm))
                     (assoc claims "iss" (str origin "/realms/" other-realm))
                     (assoc claims "iss" (str issuer "/"))
                     (assoc claims "aud" (str/upper-case (str client-id)))
                     (assoc claims "aud" [(str client-id)])
                     (assoc claims "sub" (str/upper-case (str sub)))
                     (assoc claims "sub" "1-1-1-1-1")
                     (dissoc claims "nonce")
                     (assoc claims "nonce" nil)
                     (assoc claims "nonce" "")
                     (assoc claims "nonce" "   ")
                     (assoc claims "nonce" (apply str (repeat 513 "n")))
                     (assoc claims "nonce" ["n-0"])
                     (assoc claims "extra" [])
                     (assoc claims "extra" {})
                     (assoc claims "extra" ["scalar"])
                     (assoc claims "amr" [])
                     (assoc claims "amr" ["otp"])
                     (assoc claims "amr" ["otp" "pwd"])
                     (assoc claims "amr" ["pwd" "otp" "hwk"])
                     (assoc claims "amr" [["pwd"]])
                     (assoc claims "amr" "pwd")
                     (assoc claims "extra" {"nested" "scalar"})
                     (assoc claims "iat" (double (get claims "iat")))
                     (assoc claims "iat" -1)
                     (assoc claims "exp" (double (get claims "exp")))
                     (assoc claims "exp" (dec (get claims "exp")))]]
      (holds (= :invalid (verify-hint @current nil (with-id-claims altered))))
      (holds (= :invalid (verify-hint @current (str client-id) (with-id-claims altered)))))
    (let [id-token (with-id-claims claims)
          access-token (code-token)]
      (holds (= :invalid (verify-hint @current nil access-token)))
      (holds (= {:status :invalid}
                (introspection/verify-token @current origin realm audience id-token))))))

(deftest logout-hint-audience-is-a-canonical-client-uuid
  (let [alternate-audience (str sub)
        token (with-id-claims (assoc (id-claims) "aud" alternate-audience))]
    (holds (= :verified (verify-hint @current nil token)))
    (holds (= :verified (verify-hint @current alternate-audience token)))
    (holds (= :invalid (verify-hint @current (str client-id) token)))))

(deftest logout-hints-follow-overlapping-key-publication
  (let [old-token (id-token-for @previous grant)
        current-only (loaded (private-fields 0))
        access-header-id-claims (compact 0 (json/write-str (header)) (json/write-str (id-claims)))
        unknown-kid (compact 0 (json/write-str (assoc (id-header) "kid" "desconhecido"))
                             (json/write-str (id-claims)))]
    (holds (= :verified (verify-hint @current nil old-token)))
    (holds (= :invalid (verify-hint current-only nil old-token)))
    (holds (= :invalid (verify-hint @current nil unknown-kid)))
    (holds (= :invalid (verify-hint @current nil access-header-id-claims)))))

(deftest logout-hint-signature-refusal-is-invalid-and-technical-failure-unavailable
  (let [token (id-token-for @current grant)
        [_head _payload signature] (str/split token #"\.")
        flipped (str (subs token 0 (- (count token) (count signature)))
                     (if (str/starts-with? signature "A") "B" "A") (subs signature 1))]
    (holds (= :invalid (verify-hint @current nil flipped)))
    (holds (= :unavailable (introspection/verify-logout-hint nil origin realm nil token)))
    (holds (= :unavailable (introspection/verify-logout-hint @current nil realm nil token)))
    (holds (= :unavailable (introspection/verify-logout-hint @current origin nil nil token)))
    (doseq [failure [(JOSEException. "SENTINELA")
                     (ProviderException. "SENTINELA")
                     (NoClassDefFoundError. "SENTINELA")]]
      (with-redefs-fn {#'introspection/signature-verified? (fn [_ _] (throw failure))}
        (fn []
          (holds (= :unavailable (verify-hint @current nil token))))))))
