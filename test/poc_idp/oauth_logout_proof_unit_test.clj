(ns poc-idp.oauth-logout-proof-unit-test
  "Prova da confirmação do logout (poc-idp.oauth.logout-proof), sem banco. Chaves, tokens e CSRF são sorteados a cada
  execução, e cada afirmação leva só o rótulo: nenhum valor vai ao relatório de uma falha."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [poc-idp.oauth.logout-proof :as logout-proof])
  (:import [java.security SecureRandom]
           [java.util Base64 UUID]))

(def ^:private random (SecureRandom.))
(def ^:private issued-at 1766757600)
(def ^:private alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
(def ^:private standard-alphabet (str (subs alphabet 0 62) "+/"))

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- random-bytes [size]
  (let [result (byte-array size)]
    (.nextBytes ^SecureRandom random result)
    result))

(defn- standard [^bytes value]
  (.encodeToString (Base64/getEncoder) value))

(defn- opaque []
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) (random-bytes 32)))

(defn- context []
  {:public-origin "https://idp.example.test" :realm-id (UUID/randomUUID) :session-token (opaque) :csrf (opaque)})

(defn- other-char
  "Outro caractere do alfabeto na posição index."
  [^String text index]
  (str (subs text 0 index) (if (= \A (nth text index)) \B \A) (subs text (inc index))))

(defn- non-canonical
  "O mesmo texto com o caractere da posição index trocado pelo seguinte, que só muda bits de sobra."
  [chars ^String text index]
  (str (subs text 0 index) (nth chars (inc (str/index-of chars (str (nth text index))))) (subs text (inc index))))

(defn- refusal
  "Mensagem, dados e causa da recusa, ou ::aceito."
  [run]
  (try (run) ::aceito
       (catch clojure.lang.ExceptionInfo failure
         [(ex-message failure) (ex-data failure) (ex-cause failure)])))

(deftest another-instance-with-the-same-key-accepts-the-proof
  (let [text (standard (random-bytes 32))
        issuing (logout-proof/proof-key text)
        verifying (logout-proof/proof-key text)
        {:keys [session-token csrf] :as bound} (context)
        proof (logout-proof/issue-proof issuing bound issued-at)]
    (check "devolve só o segundo de emissão" (= issued-at (logout-proof/verify-proof verifying bound proof)))
    (check "a barra final da origem não muda o emissor"
           (= issued-at (logout-proof/verify-proof verifying (update bound :public-origin str "/") proof)))
    (check "forma pública curta" (and (<= (count proof) 66) (re-matches #"v1\.1766757600\.[A-Za-z0-9_-]{43}" proof)))
    (check "nem token, CSRF ou chave na prova"
           (not-any? #(str/includes? proof %) [session-token csrf text]))
    (check "os extremos do segundo"
           (every? #(= % (logout-proof/verify-proof verifying bound (logout-proof/issue-proof issuing bound %)))
                   [0 Long/MAX_VALUE]))))

(deftest a-proof-does-not-cross-sessions-or-any-bound-field
  (let [mac-key (logout-proof/proof-key (standard (random-bytes 32)))
        other-key (logout-proof/proof-key (standard (random-bytes 32)))
        {:keys [session-token csrf] :as s1} (context)
        s2 (assoc s1 :session-token (opaque))
        proof (logout-proof/issue-proof mac-key s1 issued-at)
        mac-start (inc (str/last-index-of proof "."))
        confirms? (fn [bound candidate] (some? (logout-proof/verify-proof mac-key bound candidate)))]
    (check "S1 confere" (confirms? s1 proof))
    (check "S2 da mesma conta com o mesmo CSRF não confere" (not (confirms? s2 proof)))
    (check "a prova de S2 não confere em S1" (not (confirms? s1 (logout-proof/issue-proof mac-key s2 issued-at))))
    (check "outro CSRF" (not (confirms? (assoc s1 :csrf (opaque)) proof)))
    (check "token e CSRF trocados" (not (confirms? (assoc s1 :session-token csrf :csrf session-token) proof)))
    (check "outro realm" (not (confirms? (assoc s1 :realm-id (UUID/randomUUID)) proof)))
    (check "outra origem" (not (confirms? (assoc s1 :public-origin "https://outra.example.test") proof)))
    (check "outra chave" (nil? (logout-proof/verify-proof other-key s1 proof)))
    (check "outro instante" (not (confirms? s1 (str/replace proof (str issued-at) (str (inc issued-at))))))
    (check "outra versão" (not (confirms? s1 (str/replace-first proof "v1." "v2."))))
    (check "MAC alterado" (not (confirms? s1 (other-char proof mac-start))))
    (check "MAC com bits de sobra" (not (confirms? s1 (non-canonical alphabet proof (dec (count proof))))))))

(deftest malformed-input-never-confirms
  (let [mac-key (logout-proof/proof-key (standard (random-bytes 32)))
        bound (context)
        proof (logout-proof/issue-proof mac-key bound issued-at)
        mac (subs proof (inc (str/last-index-of proof ".")))
        candidates [nil "" "v1" "v1.." (str "v1." issued-at) (str "v1." issued-at ".") (str "v1.." mac)
                    (str "v1.0" issued-at "." mac) (str "v1.+" issued-at "." mac) (str "v1.-1." mac)
                    (str "v1.9999999999999999999." mac) (str "v1.99999999999999999999." mac)
                    (str " " proof) (str proof " ") (str proof "\n") (str proof "=") (str proof "A")
                    (subs proof 0 (dec (count proof))) (str proof "." mac) (apply str (repeat 10000 "a"))
                    issued-at (.getBytes ^String proof "UTF-8")]
        token (:session-token bound)
        values [nil "" "curto" (subs token 1) (str token "A") (str (subs token 1) "\u0000")
                (str (subs token 1) "=") (non-canonical alphabet token 42) 1]]
    (doseq [[index candidate] (map-indexed vector candidates)]
      (check (str "prova malformada " index) (nil? (logout-proof/verify-proof mac-key bound candidate))))
    (doseq [field [:session-token :csrf]
            [index value] (map-indexed vector values)]
      (check (str "verificação com " (name field) " malformado " index)
             (nil? (logout-proof/verify-proof mac-key (assoc bound field value) proof)))
      (check (str "emissão com " (name field) " malformado " index)
             (= ["Entrada inválida para a prova de logout" {:code :logout-proof-input} nil]
                (refusal #(logout-proof/issue-proof mac-key (assoc bound field value) issued-at)))))
    (doseq [[index instant] (map-indexed vector [nil "1" 1.5 -1 (bigint issued-at)])]
      (check (str "instante recusado " index)
             (= ["Entrada inválida para a prova de logout" {:code :logout-proof-input} nil]
                (refusal #(logout-proof/issue-proof mac-key bound instant)))))))

(deftest a-missing-key-or-issuer-is-a-failure-and-not-a-mismatch
  (let [mac-key (logout-proof/proof-key (standard (random-bytes 32)))
        bound (context)
        proof (logout-proof/issue-proof mac-key bound issued-at)
        unavailable ["Prova de logout indisponível" {:code :logout-proof-unavailable} nil]
        cases [[nil bound]
               [(random-bytes 32) bound]
               [mac-key (assoc bound :public-origin nil)]
               [mac-key (assoc bound :public-origin "http://idp.example.test")]
               [mac-key (assoc bound :public-origin "https://idp.example.test/app")]
               [mac-key (update bound :realm-id str)]
               [mac-key (dissoc bound :realm-id)]]]
    (doseq [[index [candidate-key candidate]] (map-indexed vector cases)]
      (check (str "emissão indisponível " index)
             (= unavailable (refusal #(logout-proof/issue-proof candidate-key candidate issued-at))))
      (check (str "verificação indisponível " index)
             (= unavailable (refusal #(logout-proof/verify-proof candidate-key candidate proof)))))))

(deftest the-key-is-absent-or-exactly-thirty-two-canonical-bytes
  (let [text (standard (random-bytes 32))
        ;; Estes bytes codificam com "+" e "/", que o alfabeto de URL troca.
        symbols (standard (byte-array (repeat 32 (unchecked-byte 0xfb))))
        invalid ["" " " (standard (random-bytes 31)) (standard (random-bytes 33)) (standard (random-bytes 48))
                 (subs text 0 43) (str text "\n") (str " " text) (str text "=")
                 (non-canonical standard-alphabet text 42)
                 (-> symbols (str/replace "+" "-") (str/replace "/" "_"))
                 42]]
    (check "ausente desabilita" (nil? (logout-proof/proof-key nil)))
    (check "32 bytes canônicos" (every? #(some? (logout-proof/proof-key %)) [text symbols]))
    (doseq [[index value] (map-indexed vector invalid)]
      (check (str "chave recusada sem valor nem causa " index)
             (= ["IDP_LOGOUT_PROOF_KEY inválida" {:code :configuration} nil]
                (refusal #(logout-proof/proof-key value)))))))
