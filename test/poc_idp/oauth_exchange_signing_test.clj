(ns poc-idp.oauth-exchange-signing-test
  "Junção da troca do código com o assinador real (poc-idp.oauth.signing) sobre a V018. As chaves são geradas na
  execução e passam por um diretório temporário apagado logo depois da carga; os tokens só são abertos em memória, e as
  asserções mostram o que foi conferido, nunca o valor."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.exchange :as exchange]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.protection-test :as protection-test]
            [poc-idp.smtp-collector-test :as smtp-test])
  (:import [com.nimbusds.jose JOSEException JWSObject JWSSigner]
           [com.nimbusds.jose.crypto RSASSAVerifier]
           [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.io File]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.sql Timestamp]
           [java.util.logging Logger]))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private approve-code! @#'redemption-test/issue!)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private audience @#'redemption-test/audience)
;; Saída padrão, erro e JUL do processo, e o trecho do log do banco.
(def ^:private capturing @#'smtp-test/capturing)
(def ^:private log-segment @#'protection-test/log-segment)
(def ^:private logged? @#'protection-test/logged?)

(def ^:private origin "https://idp.example.test")
(def ^:private nonce " n + %2B  0 ")
(def ^:private sentinel "SENTINELA")

;; Como no teste do resgate: código, verifier e tokens não vão ao relatório de uma falha.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- ephemeral-keys
  "Carrega uma chave RSA nova por realm. Devolve [chaves diretório], com o diretório já apagado."
  [& realm-ids]
  (let [directory (.toFile (Files/createTempDirectory "juncao" (make-array FileAttribute 0)))]
    (try
      (doseq [realm-id realm-ids]
        (spit (File. directory (str realm-id ".jwks.json"))
              (json/write-str {"keys" [(into {} (.toJSONObject ^RSAKey (.generate (RSAKeyGenerator. 2048))))]})))
      [(signing/load-keys (str directory)) directory]
      (finally
        (run! (fn [^File entry] (.delete entry)) (reverse (file-seq directory)))))))

(defn- handle
  "O que o handler de troca fará: o UUID da rota, uma vez, escolhe o assinador e resgata."
  [runtime-ds signing-keys realm-id grant]
  (exchange/exchange! runtime-ds realm-id grant (signing/signer signing-keys origin realm-id)))

(defn- failure
  "A ex-info que f lança, ou nil."
  [f]
  (try (f)
       nil
       (catch clojure.lang.ExceptionInfo exception exception)))

(defn- opened
  "[cabeçalho claims] do token, se a assinatura confere pelo JWKS publicado do realm; nil se não."
  [signing-keys realm-id token]
  (let [[jwk] (get (signing/public-jwks signing-keys realm-id) "keys")
        jws (JWSObject/parse token)]
    (when (.verify jws (RSASSAVerifier. (RSAKey/parse ^java.util.Map jwk)))
      [(into {} (.toJSONObject (.getHeader jws))) (json/read-str (str (.getPayload jws)))])))

(defn- check-tokens
  "O corpo emitido para o realm de fx: os dois JWT conferem pelo JWKS dele, o de other os recusa, e as claims são as do
  resgate gravado."
  [{:keys [realm-id user-id client] :as fx} signing-keys other body]
  (let [row (first (redemptions fx))
        response (json/read-str body)
        [access-header access] (opened signing-keys realm-id (get response "access_token"))
        [id-header id] (opened signing-keys realm-id (get response "id_token"))
        issued (.getEpochSecond (.toInstant ^Timestamp (:redeemed_at row)))
        issuer (str origin "/realms/" realm-id)
        lived #(= [issued (+ issued 300)] [(get % "iat") (get % "exp")])]
    (check "resposta" (= ["Bearer" 300 "cursos:ler openid"] (mapv response ["token_type" "expires_in" "scope"])))
    (check "tipos" (= ["at+jwt" "JWT"] [(get access-header "typ") (get id-header "typ")]))
    (check "emissor do realm" (= issuer (get access "iss") (get id "iss")))
    (check "titular" (= (str user-id) (get access "sub") (get id "sub")))
    (check "audiências" (= [audience (str client)] [(get access "aud") (get id "aud")]))
    (check "scope só da API no acesso" (= "cursos:ler" (get access "scope")))
    (check "cliente e emissão"
           (= [(str client) (str (:issuance_id row))] [(get access "client_id") (get access "jti")]))
    (check "nonce literal" (= nonce (get id "nonce")))
    (check "300 s desde o resgate" (and (lived access) (lived id)))
    (doseq [field ["access_token" "id_token"]]
      (check "o JWKS do outro realm recusa" (nil? (opened signing-keys other (get response field)))))))

(deftest only-the-signer-of-the-redeemed-realm-issues
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Junção")
          other (random-uuid)
          [signing-keys directory] (ephemeral-keys realm-id other)
          [only-other] (ephemeral-keys other)
          {:keys [grant]} (approve-code! runtime-ds fx {:openid? true :nonce nonce})]
      (check "arquivos de chave apagados" (not (.exists ^File directory)))
      (testing "só o outro realm tem chave: indisponível antes do resgate"
        (check "indisponível"
               (= [:signer-unavailable :no-key]
                  ((juxt :code :reason) (ex-data (failure #(handle runtime-ds only-other realm-id grant))))))
        (is (empty? (redemptions fx))))
      (testing "assinador ligado a outro realm: a emissão falha e o resgate é desfeito"
        (let [wrong (signing/signer signing-keys origin other)]
          (check "recusa"
                 (= :issuance-failed
                    (:code (ex-data (failure #(exchange/exchange! runtime-ds realm-id grant wrong)))))))
        (is (empty? (redemptions fx))))
      (testing "o mesmo código, com o assinador do realm"
        (let [result (handle runtime-ds signing-keys realm-id grant)]
          (check "emitido" (= :ok (:status result)))
          (is (= 1 (count (redemptions fx))))
          (check "sem revogação" (nil? (:revoked_at (first (redemptions fx)))))
          (check-tokens fx signing-keys other (:body result))))
      (testing "repetir confirma a revogação"
        (check "recusa" (= {:status :invalid-grant} (handle runtime-ds signing-keys realm-id grant)))
        (check "revogado" (some? (:revoked_at (first (redemptions fx)))))))))

(defn- failing-second
  "O JWSSigner carregado, que assina a primeira vez e lança na segunda, com uma sentinela."
  [^JWSSigner real signatures]
  (reify JWSSigner
    (supportedJWSAlgorithms [_] (.supportedJWSAlgorithms real))
    (getJCAContext [_] (.getJCAContext real))
    (sign [_ header input]
      (if (= 2 (swap! signatures inc))
        (throw (JOSEException. ^String sentinel))
        (.sign real header input)))))

(defn- check-captures-see-the-sentinel
  "Controle positivo: cada canal capturado, e o log do banco, mostram a sentinela quando ela é emitida."
  [root]
  (let [{:keys [text]} (capturing (fn []
                                    (println sentinel "stdout")
                                    (.println System/err (str sentinel " stderr"))
                                    (.warning (Logger/getLogger "controle.juncao") (str sentinel " jul"))))
        statement (str "DO $$ BEGIN RAISE LOG '" sentinel "'; END $$")]
    (check "controle: stdout" (str/includes? text (str sentinel " stdout")))
    (check "controle: stderr" (str/includes? text (str sentinel " stderr")))
    (check "controle: JUL" (str/includes? text (str sentinel " jul")))
    (check "controle: log do banco" (logged? (log-segment root #(d/query root statement)) sentinel))))

(deftest a-failure-in-the-second-signature-undoes-the-redemption
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (d/superuser)]
    (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Segunda assinatura")
          other (random-uuid)
          [signing-keys] (ephemeral-keys realm-id other)
          signatures (atom 0)
          flaky (update-in signing-keys [realm-id :signer] failing-second signatures)
          {:keys [grant]} (approve-code! runtime-ds fx {:openid? true :nonce nonce})
          captured (atom nil)
          attempt #(failure (fn [] (handle runtime-ds flaky realm-id grant)))
          server (log-segment root #(reset! captured (capturing attempt)))
          {thrown :result emitted :text} @captured
          printed (pr-str (some-> thrown Throwable->map))
          secrets [sentinel "eyJ" (:code grant) (:code-verifier grant)]]
      (is (= 2 @signatures) "a primeira assinatura saiu e a segunda falhou")
      (check "falha de emissão" (= :issuance-failed (:code (ex-data thrown))))
      (check "sem causa" (nil? (ex-cause thrown)))
      (check "sem valores no erro" (not-any? #(str/includes? printed %) secrets))
      (check "sem valores na saída e no JUL" (not-any? #(str/includes? emitted %) secrets))
      ;; "eyJ" só em texto: em bytes decimais é curto demais e casaria com números do log.
      (check "sem valores no log do banco"
             (not (or (str/includes? server "eyJ") (some #(logged? server %) (remove #{"eyJ"} secrets)))))
      (check-captures-see-the-sentinel root)
      (is (empty? (redemptions fx)))
      (testing "o mesmo código troca depois"
        (let [result (handle runtime-ds signing-keys realm-id grant)]
          (check "emitido" (= :ok (:status result)))
          (is (= 1 (count (redemptions fx))))
          (check-tokens fx signing-keys other (:body result)))))))
