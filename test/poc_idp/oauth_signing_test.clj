(ns poc-idp.oauth-signing-test
  "Chaves por realm e tokens do assinador. As chaves são sintéticas, geradas na execução e gravadas só em diretórios
  temporários apagados ao fim; as asserções mostram só a forma conferida, nunca o valor. Sem banco nem rede. A
  conferência de assinatura daqui é do teste, não um verificador de produção."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.oauth.signing :as signing])
  (:import [com.nimbusds.jose JWSObject]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.time Instant]
           [java.util UUID]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private realm-a (UUID/fromString "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"))
(def ^:private realm-b (UUID/fromString "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"))
(def ^:private origin "https://idp.example.test")
(def ^:private second-origin "https://idp.hml.example.test")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private nonce " n + %2B  0 ")

(def ^:private grant
  {:status :ok
   :realm-id realm-a
   :sub (UUID/fromString "2c3d4e5f-6071-4c8d-ae9f-102a3b4c5d6e")
   :client-id (UUID/fromString "3d4e5f60-7182-4d9e-bfa0-213b4c5d6e7f")
   :audience audience
   :scopes #{"zeta:ler" "alfa:ler"}
   :openid? true
   :nonce nonce
   :jti (UUID/fromString "4e5f6071-8293-4eaf-80b1-324c5d6e7f80")
   :issued-at (Instant/parse "2026-01-02T03:04:05.987Z")
   :intent-id (UUID/fromString "5f607182-93a4-4fb0-91c2-435d6e7f8091")
   :auth-time (Instant/parse "2026-01-02T01:00:00.654Z")
   :second-factor? false})
(def ^:private iat 1767323045)
(def ^:private auth-time 1767315600)

(def ^:private generated
  (delay (vec (repeatedly 3 #(.generate (RSAKeyGenerator. 2048))))))

(defn- private-fields [index]
  (into {} (.toJSONObject ^RSAKey (nth @generated index))))

(defn- public-fields [index]
  (into {} (.toJSONObject ^RSAKey (.toPublicJWK ^RSAKey (nth @generated index)))))

(defn- thumbprint [index]
  (str (.computeThumbprint ^RSAKey (nth @generated index))))

(defn- jwks [& entries]
  (json/write-str {"keys" (vec entries)}))

(defn- file [realm-id]
  (str realm-id ".jwks.json"))

(defn- with-directory
  "Chama f com um diretório temporário que tem os arquivos {nome texto}, e o apaga ao sair."
  [files f]
  (let [directory (.toFile (Files/createTempDirectory "signing" (make-array FileAttribute 0)))]
    (try
      (doseq [[name text] files]
        (spit (File. directory ^String name) text))
      (f (str directory))
      (finally
        (run! (fn [^File entry] (.delete entry)) (reverse (file-seq directory)))))))

(defn- loaded [files]
  (with-directory files signing/load-keys))

(defn- thrown
  "A exceção que f lança, ou nil."
  [f]
  (try (f)
       nil
       (catch Exception e e)))

(defn- private-values
  "Os valores privados de todas as chaves geradas."
  []
  (for [index (range (count @generated))
        field ["d" "p" "q" "dp" "dq" "qi"]]
    (get (private-fields index) field)))

(defn- silent? [text]
  (not-any? #(str/includes? text %) (private-values)))

(defn- published [signing-keys realm-id]
  (get (signing/public-jwks signing-keys realm-id) "keys"))

(defn- signed-by?
  "Se a assinatura do token confere com esta chave publicada."
  [token jwk]
  (.verify (JWSObject/parse token) (RSASSAVerifier. (RSAKey/parse ^java.util.Map jwk))))

(defn- opened
  "[cabeçalho claims] se a assinatura confere com a chave publicada de mesmo kid; nil se não."
  [token keys-published]
  (let [jws (JWSObject/parse token)
        kid (.getKeyID (.getHeader jws))]
    (when (some #(and (= kid (get % "kid")) (signed-by? token %)) keys-published)
      [(into {} (.toJSONObject (.getHeader jws)))
       (json/read-str (str (.getPayload jws)))])))

(deftest the-published-set-has-only-the-allowed-public-fields
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))
                              (file realm-b) (jwks (private-fields 1))
                              ".oculto" "ignorado"})
        [jwk :as listed] (published signing-keys realm-a)]
    (holds (= 1 (count listed)))
    (holds (= #{"kty" "use" "alg" "kid" "n" "e"} (set (keys jwk))))
    (holds (= ["RSA" "sig" "RS256" (thumbprint 0)] (mapv jwk ["kty" "use" "alg" "kid"])))
    (holds (= (mapv (public-fields 0) ["n" "e"]) (mapv jwk ["n" "e"])))
    (holds (nil? (signing/public-jwks signing-keys (UUID/randomUUID))))
    (testing "nem o conjunto publicado nem o carregado, impressos, mostram a parte privada"
      (holds (silent? (pr-str (signing/public-jwks signing-keys realm-a))))
      (holds (silent? (pr-str signing-keys))))))

(deftest an-openid-grant-yields-both-tokens-with-literal-claims
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        response ((signing/signer signing-keys origin realm-a) grant)
        issuer (str origin "/realms/" realm-a)
        listed (published signing-keys realm-a)
        [access-header access] (opened (get response "access_token") listed)
        [id-header id] (opened (get response "id_token") listed)]
    (holds (= #{"access_token" "token_type" "expires_in" "scope" "id_token"} (set (keys response))))
    (holds (= ["Bearer" 300 "alfa:ler openid zeta:ler"] (mapv response ["token_type" "expires_in" "scope"])))
    (holds (= {"alg" "RS256" "typ" "at+jwt" "kid" (thumbprint 0)} access-header))
    (holds (= {"iss" issuer "sub" (str (:sub grant)) "aud" audience "client_id" (str (:client-id grant))
               "scope" "alfa:ler zeta:ler" "jti" (str (:jti grant)) "iat" iat "exp" (+ iat 300)}
              access))
    (holds (= {"alg" "RS256" "typ" "JWT" "kid" (thumbprint 0)} id-header))
    (holds (= {"iss" issuer "sub" (str (:sub grant)) "aud" (str (:client-id grant)) "iat" iat "exp" (+ iat 300)
               "nonce" nonce "auth_time" auth-time "acr" "urn:poc-idp:acr:pwd" "amr" ["pwd"]}
              id))
    (testing "tipo e audiência separam os dois tokens"
      (holds (not= (get access-header "typ") (get id-header "typ")))
      (holds (not= (get access "aud") (get id "aud"))))))

(deftest the-id-token-states-the-proven-authentication-and-the-access-token-does-not
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        listed (published signing-keys realm-a)
        sign (signing/signer signing-keys origin realm-a)
        issued (fn [overrides]
                 (let [response (sign (merge grant overrides))]
                   [(second (opened (get response "access_token") listed))
                    (second (opened (get response "id_token") listed))]))
        [password-access password-id] (issued {})
        [factor-access factor-id] (issued {:second-factor? true})
        later (second (issued {:issued-at (Instant/parse "2026-01-02T09:00:00Z")}))
        profile (juxt #(get % "auth_time") #(get % "acr") #(get % "amr"))]
    (holds (= [auth-time "urn:poc-idp:acr:pwd" ["pwd"]] (profile password-id)))
    (holds (= [auth-time "urn:poc-idp:acr:pwd-totp" ["pwd" "otp"]] (profile factor-id)))
    (testing "auth_time é o da autenticação, não o da emissão"
      (holds (not= (get password-id "auth_time") (get password-id "iat")))
      (holds (= auth-time (get later "auth_time")))
      (holds (not= (get password-id "iat") (get later "iat"))))
    (testing "a prova de fator não muda o token de acesso"
      (holds (= password-access factor-access))
      (holds (not-any? #(contains? password-access %) ["auth_time" "acr" "amr"])))))

(deftest a-code-id-token-without-authentication-evidence-is-refused-before-any-signature
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        sign (signing/signer signing-keys origin realm-a)
        signatures (atom 0)]
    (with-redefs-fn {(ns-resolve 'poc-idp.oauth.signing 'sign) (fn [& _] (swap! signatures inc) "assinado")}
      (fn []
        (doseq [redeemed [(dissoc grant :auth-time)
                          (dissoc grant :second-factor?)
                          (dissoc grant :auth-time :second-factor?)
                          (assoc grant :auth-time nil)
                          (assoc grant :auth-time auth-time)
                          (assoc grant :auth-time (str (:auth-time grant)))
                          (assoc grant :second-factor? nil)
                          (assoc grant :second-factor? "false")]]
          (holds (= :grant-not-signable (:code (ex-data (thrown #(sign redeemed)))))))
        (holds (zero? @signatures))
        (testing "o OAuth puro e o giro não dependem da evidência"
          (let [bare (dissoc grant :auth-time :second-factor?)]
            (holds (map? (sign (assoc bare :openid? false :nonce nil))))
            (holds (map? (sign (assoc bare :issuance-kind :refresh :nonce nil))))
            (holds (= 2 @signatures))))))))

(deftest refresh-issuance-signs-only-an-access-token-with-a-distinct-text-jti
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        listed (published signing-keys realm-a)
        sign (signing/signer signing-keys origin realm-a)
        code-response (sign grant)
        refresh-openid (sign (assoc grant :issuance-kind :refresh :nonce nil))
        refresh-no-openid (sign (assoc grant :issuance-kind :refresh :openid? false :nonce nil))
        [code-header code-access] (opened (get code-response "access_token") listed)
        [refresh-header refresh-access] (opened (get refresh-openid "access_token") listed)
        [no-openid-header no-openid-access] (opened (get refresh-no-openid "access_token") listed)
        expected-jti (str (:jti grant))]
    (holds (= #{"access_token" "token_type" "expires_in" "scope" "id_token"} (set (keys code-response))))
    (holds (some? (re-matches #"r\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                              (get refresh-access "jti"))))
    (holds (= expected-jti (get code-access "jti")))
    (holds (= (str "r." expected-jti) (get refresh-access "jti")))
    (holds (not= (get code-access "jti") (get refresh-access "jti")))
    (holds (= {"alg" "RS256" "typ" "at+jwt" "kid" (thumbprint 0)} code-header refresh-header no-openid-header))
    (holds (= {"iss" (str origin "/realms/" realm-a)
               "sub" (str (:sub grant))
               "aud" audience
               "client_id" (str (:client-id grant))
               "scope" "alfa:ler zeta:ler"
               "jti" (str "r." expected-jti)
               "iat" iat
               "exp" (+ iat 300)} refresh-access))
    (holds (= {"iss" (str origin "/realms/" realm-a)
               "sub" (str (:sub grant))
               "aud" audience
               "client_id" (str (:client-id grant))
               "scope" "alfa:ler zeta:ler"
               "jti" (str "r." expected-jti)
               "iat" iat
               "exp" (+ iat 300)} no-openid-access))
    (holds (= ["Bearer" 300 "alfa:ler openid zeta:ler"]
              (mapv refresh-openid ["token_type" "expires_in" "scope"])))
    (holds (= ["Bearer" 300 "alfa:ler zeta:ler"]
              (mapv refresh-no-openid ["token_type" "expires_in" "scope"])))
    (holds (= #{"access_token" "token_type" "expires_in" "scope"} (set (keys refresh-openid))))
    (holds (= #{"access_token" "token_type" "expires_in" "scope"} (set (keys refresh-no-openid))))))

(deftest a-grant-without-openid-yields-no-id-token
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        response ((signing/signer signing-keys origin realm-a) (assoc grant :openid? false :nonce nil))]
    (holds (= #{"access_token" "token_type" "expires_in" "scope"} (set (keys response))))
    (holds (= "alfa:ler zeta:ler" (get response "scope")))))

(deftest tokens-of-the-same-audience-are-separated-by-realm-and-by-environment
  (let [first-environment (loaded {(file realm-a) (jwks (private-fields 0))
                                   (file realm-b) (jwks (private-fields 1))})
        other-environment (loaded {(file realm-a) (jwks (private-fields 2))})
        token (fn [signing-keys public-origin realm-id]
                (let [sign (signing/signer signing-keys public-origin realm-id)]
                  (get (sign (assoc grant :realm-id realm-id)) "access_token")))
        claims (fn [value] (json/read-str (str (.getPayload (JWSObject/parse value)))))
        here (token first-environment origin realm-a)]
    (doseq [[label there listed] [["outro realm" (token first-environment origin realm-b)
                                   (published first-environment realm-b)]
                                  ["segundo ambiente" (token other-environment second-origin realm-a)
                                   (published other-environment realm-a)]]]
      (testing label
        (holds (= audience (get (claims here) "aud") (get (claims there) "aud")))
        (holds (not= (get (claims here) "iss") (get (claims there) "iss")))
        (holds (some? (opened there listed)))
        (holds (nil? (opened here listed)))
        (holds (not-any? #(signed-by? here %) listed))))))

;; Cada carga faz aqui o papel de um processo numa fase da troca. A troca entre réplicas em serviço, com reinício e
;; cache de verificador, não é provada por este teste.
(deftest rotation-keeps-the-previous-public-key-until-it-is-removed
  (let [token (fn [signing-keys] (get ((signing/signer signing-keys origin realm-a) grant) "access_token"))
        kids (fn [signing-keys] (mapv #(get % "kid") (published signing-keys realm-a)))
        before (loaded {(file realm-a) (jwks (private-fields 0))})
        announced (loaded {(file realm-a) (jwks (private-fields 0) (public-fields 2))})
        switched (loaded {(file realm-a) (jwks (public-fields 0) (private-fields 2))})
        removed (loaded {(file realm-a) (jwks (private-fields 2))})
        old-token (token before)
        new-token (token switched)]
    (testing "fase 1: a chave nova é publicada antes de assinar, e já confere o que a fase 2 emite"
      (holds (= [(thumbprint 0) (thumbprint 2)] (kids announced)))
      (holds (= (thumbprint 0) (.getKeyID (.getHeader (JWSObject/parse (token announced))))))
      (holds (some? (opened new-token (published announced realm-a))))
      (holds (nil? (opened new-token (published before realm-a)))))
    (testing "fase 2: a que assina vem primeiro e a anterior ainda confere"
      (holds (= [(thumbprint 2) (thumbprint 0)] (kids switched)))
      (holds (some? (opened old-token (published switched realm-a))))
      (holds (some? (opened new-token (published switched realm-a))))
      (holds (silent? (pr-str (published switched realm-a)))))
    (testing "fase 3: removida a antiga, o token dela deixa de conferir e o novo continua"
      (holds (= [(thumbprint 2)] (kids removed)))
      (holds (nil? (opened old-token (published removed realm-a))))
      (holds (not-any? #(signed-by? old-token %) (published removed realm-a)))
      (holds (some? (opened new-token (published removed realm-a)))))))

(deftest loaded-keys-stay-in-memory-until-the-next-load
  (with-directory {(file realm-a) (jwks (private-fields 0))}
    (fn [directory]
      (let [held (signing/load-keys directory)
            kid (fn [signing-keys]
                  (let [response ((signing/signer signing-keys origin realm-a) grant)]
                    (.getKeyID (.getHeader (JWSObject/parse (get response "access_token"))))))
            key-file (File. ^String directory ^String (file realm-a))]
        (spit key-file (jwks (private-fields 2)))
        (holds (= (thumbprint 0) (kid held)))
        (holds (= (thumbprint 2) (kid (signing/load-keys directory))))
        (testing "apagar o arquivo não retira a chave já carregada"
          (.delete key-file)
          (holds (= (thumbprint 0) (kid held)))
          (holds (= 1 (count (published held realm-a)))))))))

(defn- cases []
  (let [own (private-fields 0)
        other (private-fields 1)
        weak (into {} (.toJSONObject ^RSAKey (.generate (RSAKeyGenerator. 1024 true))))
        mismatched (assoc own "n" (get (public-fields 2) "n"))
        a (file realm-a)
        b (file realm-b)]
    [["JSON incompleto" :invalid-format {a "{\"keys\":["}]
     ["sem keys" :invalid-format {a "{}"}]
     ["keys vazio" :invalid-format {a (jwks)}]
     ["entrada que não é objeto" :invalid-format {a (jwks "x")}]
     ["chave simétrica" :invalid-format {a (jwks own {"kty" "oct" "k" "c2ludGV0aWNvc2ludGV0aWNvc2ludGV0aWNv"})}]
     ["sem chave privada" :private-key-count {a (jwks (public-fields 0))}]
     ["duas privadas" :private-key-count {a (jwks own other)}]
     ["módulo de 1024 bits" :invalid-key {a (jwks weak)}]
     ["expoente 1 em pública sobreposta" :invalid-key {a (jwks own (assoc (public-fields 1) "e" "AQ"))}]
     ["expoente 3" :invalid-key {a (jwks own (assoc (public-fields 1) "e" "Aw"))}]
     ["uso de cifragem" :invalid-key {a (jwks (assoc own "use" "enc"))}]
     ["outro algoritmo" :invalid-key {a (jwks (assoc own "alg" "PS256"))}]
     ["key_ops" :invalid-key {a (jwks (assoc own "key_ops" ["sign"]))}]
     ["kid que não é a impressão digital" :invalid-key {a (jwks (assoc own "kid" "atual"))}]
     ["par que não confere" :key-pair-mismatch {a (jwks mismatched)}]
     ["par que não confere, sem CRT" :key-pair-mismatch {a (jwks (dissoc mismatched "p" "q" "dp" "dq" "qi"))}]
     ["mesma privada em dois realms" :repeated-material {a (jwks own) b (jwks own)}]
     ["pública de um realm no outro" :repeated-material {a (jwks own) b (jwks other (public-fields 0))}]
     ["pública repetida no mesmo conjunto" :repeated-material {a (jwks own (public-fields 0))}]
     ["nome fora do formato" :unexpected-entry {a (jwks own) "realm.json" (jwks other)}]
     ["UUID em maiúsculas" :unexpected-entry {(str (str/upper-case (str realm-a)) ".jwks.json") (jwks own)}]
     ["diretório vazio" :no-keys {}]
     ["só arquivo oculto" :no-keys {".oculto" "x"}]]))

(deftest invalid-material-is-refused-without-value-path-or-cause
  (doseq [[label reason files] (cases)]
    (testing label
      (with-directory files
        (fn [directory]
          (let [error (thrown #(signing/load-keys directory))
                text (str (ex-message error) (pr-str (ex-data error)))]
            (holds (= "Chaves de assinatura inválidas" (ex-message error)))
            (holds (= [:signing-keys-invalid reason] ((juxt :code :reason) (ex-data error))))
            (holds (nil? (ex-cause error)))
            (holds (not (str/includes? text directory)))
            (holds (silent? text)))))))
  (testing "diretório ausente ou não informado"
    (doseq [directory [nil "" "  " "/caminho-sintetico/inexistente"]]
      (let [error (thrown #(signing/load-keys directory))]
        (holds (= :unreadable-directory (:reason (ex-data error))))
        (holds (nil? (ex-cause error)))
        (holds (not (str/includes? (pr-str (ex-data error)) "sintetico")))))))

(deftest a-grant-of-another-realm-is-refused-before-any-signature
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))
                              (file realm-b) (jwks (private-fields 1))})
        other-issuer (signing/signer signing-keys origin realm-b)
        signatures (atom 0)]
    (with-redefs-fn {(ns-resolve 'poc-idp.oauth.signing 'sign) (fn [& _] (swap! signatures inc) "assinado")}
      (fn []
        (doseq [redeemed [grant (dissoc grant :realm-id)]]
          (holds (= :grant-not-signable (:code (ex-data (thrown #(other-issuer redeemed)))))))
        (holds (zero? @signatures))
        (testing "controle: o mesmo resgate anotado com o realm ligado chega à assinatura"
          (holds (map? (other-issuer (assoc grant :realm-id realm-b))))
          (holds (= 2 @signatures)))))))

(deftest the-signer-refuses-what-it-cannot-bind-or-was-not-redeemed
  (let [signing-keys (loaded {(file realm-a) (jwks (private-fields 0))})
        refused (fn [f] (let [error (thrown f)]
                          [(:code (ex-data error)) (:reason (ex-data error))
                           (str (ex-message error) (pr-str (ex-data error)))]))]
    (testing "na ligação, antes de qualquer resgate"
      (holds (= [:signer-unavailable :no-key]
                (pop (refused #(signing/signer signing-keys origin realm-b)))))
      (doseq [bad-origin [nil "http://idp.example.test" "https://idp.example.test/base"]]
        (holds (= [:signer-unavailable :invalid-issuer]
                  (pop (refused #(signing/signer signing-keys bad-origin realm-a)))))))
    (testing "só o :ok completo é assinado"
      (let [sign (signing/signer signing-keys origin realm-a)]
        (doseq [redeemed [nil
                          {:status :invalid-grant}
                          {:status :invalid-target}
                          (assoc grant :status :invalid-grant)
                          (dissoc grant :realm-id)
                          (assoc grant :realm-id realm-b)
                          (assoc grant :realm-id (str realm-a))
                          (dissoc grant :jti)
                          (assoc grant :sub (str (:sub grant)))
                          (assoc grant :issued-at (str (:issued-at grant)))
                          (assoc grant :scopes #{})
                          (assoc grant :audience "")
                          (assoc grant :nonce nil)
                          (assoc grant :openid? false)
                          (assoc grant :issuance-kind nil)
                          (assoc grant :issuance-kind "refresh")
                          (assoc grant :issuance-kind :unknown)
                          (assoc grant :jti (str (:jti grant)))
                          (assoc grant :openid? "true")
                          (assoc grant :issuance-kind :refresh :nonce nonce)
                          (assoc grant :issuance-kind :refresh :realm-id realm-b :nonce nil)
                          (assoc grant :issuance-kind :refresh :nonce nil :refresh-token "sintetico")
                          (assoc grant :issuance-kind :refresh :nonce nil :secret-hash (byte-array [1 2 3]))]]
          (let [[code _ text] (refused #(sign redeemed))]
            (holds (= :grant-not-signable code))
            (holds (not (str/includes? text nonce)))
            (holds (not (str/includes? text (str (:sub grant)))))))))))
