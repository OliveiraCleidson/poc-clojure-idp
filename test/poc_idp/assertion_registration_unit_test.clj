(ns poc-idp.assertion-registration-unit-test
  "service add-key sem banco: validação do arquivo público e forma da transação. Chaves sintéticas geradas no teste, em
  diretório temporário próprio. As conferências não imprimem material de chave."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.db :as db]
            [poc-idp.services :as services])
  (:import [com.nimbusds.jose.jwk RSAKey]
           [com.nimbusds.jose.jwk.gen RSAKeyGenerator]
           [java.nio.file Files OpenOption]
           [java.sql SQLException]))

(def ^:private zero "00000000-0000-0000-0000-000000000000")

(defn- public-fields [^RSAKey rsa]
  {"kty" "RSA" "use" "sig" "alg" "RS256" "kid" "k1"
   "n" (str (.getModulus rsa)) "e" (str (.getPublicExponent rsa))})

(defn- write! [directory name ^bytes content]
  (let [path (files/child directory name)]
    (Files/write path content (make-array OpenOption 0))
    (str path)))

(defn- outcome
  "Recusa de service add-key sobre o arquivo. :database significa que a chave passou e o banco seria aberto."
  [file]
  (try
    (with-redefs [db/datasource (fn [& _] (throw (ex-info "datasource reached" {:code :database})))]
      (cli/execute ["service" "add-key" zero zero file]))
    nil
    (catch clojure.lang.ExceptionInfo exception
      [(:code (ex-data exception)) (ex-data exception) (ex-cause exception)])))

(deftest only-a-strict-public-rs256-jwk-reaches-the-database
  (let [^RSAKey rsa (.generate (RSAKeyGenerator. 2048))
        weak (.generate (RSAKeyGenerator. 1024 true))
        fields (public-fields rsa)
        text (json/write-str fields)
        bytes-of (fn [^String s] (.getBytes s "UTF-8"))
        refused {"nome repetido" (str/replace-first text "{" "{\"kid\":\"k1\",")
                 "chave privada" (json/write-str (merge (into {} (.toJSONObject rsa)) fields))
                 "membro extra" (json/write-str (assoc fields "key_ops" ["verify"]))
                 "objeto aninhado" (json/write-str (assoc fields "x" {}))
                 "sem use" (json/write-str (dissoc fields "use"))
                 "alg alheio" (json/write-str (assoc fields "alg" "PS256"))
                 "kid com barra" (json/write-str (assoc fields "kid" "a/b"))
                 "e numérico" (json/write-str (assoc fields "e" 65537))
                 "n com preenchimento" (json/write-str (update fields "n" str "=="))
                 "módulo curto" (json/write-str (public-fields weak))
                 "conjunto de chaves" (json/write-str {"keys" [fields]})
                 "lista" (json/write-str [fields])
                 "resto após o objeto" (str text " x")
                 "acima do limite" (str text (apply str (repeat 8192 " ")))
                 "vazio" ""}]
    (files/with-private-directory
      (fn [directory]
        (is (= :database (first (outcome (write! directory "ok.json" (bytes-of (str text "\n")))))))
        (doseq [[index [label content]] (map-indexed vector refused)]
          (is (= [:assertion-key {:code :assertion-key} nil]
                 (outcome (write! directory (str index ".json") (bytes-of content))))
              label))
        (is (= :assertion-key (first (outcome (write! directory "binario" (byte-array [-1 -2 0]))))))
        (is (= :assertion-key (first (outcome (str directory)))))
        (is (= :assertion-key (first (outcome (str (files/child directory "ausente"))))))
        (is (= :usage (first (try (services/validate! ["add-key" zero zero])
                                  (catch clojure.lang.ExceptionInfo e [(:code (ex-data e))])))))))
    (testing "a recusa pública não leva caminho nem material"
      (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
            public (error-info (ex-info "sintético" {:code :assertion-key}))]
        (is (= ["invalid_key" 3] ((juxt :code :exit) public)))
        (is (= ["key_id_in_use" 4]
               ((juxt :code :exit) (error-info (ex-info "sintético" {:code :assertion-key-exists})))))))))

(defn- operate
  "services/operate! com a transação e o banco substituídos. answer decide o retorno de cada instrução."
  [args answer]
  (let [statements (atom [])
        options (atom nil)]
    (with-redefs [jdbc/transact (fn [_ run settings] (reset! options settings) (run ::tx))
                  jdbc/execute-one! (fn [_ statement & _] (swap! statements conj statement) (answer statement))
                  auth/lock-realm! (fn [& _] (swap! statements conj [:lock]))
                  auth/realm-active! (fn [& _] (swap! statements conj [:active]))]
      {:result (try (services/operate! ::ds args)
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))
       :options @options
       :statements @statements})))

(deftest add-key-follows-the-rotate-transaction-without-new-reads
  (let [fields (public-fields (.generate (RSAKeyGenerator. 2048)))]
    (files/with-private-directory
      (fn [directory]
        (let [file (write! directory "k.json" (.getBytes (json/write-str fields) "UTF-8"))
              args ["add-key" zero zero file]
              {:keys [result options statements]} (operate args (constantly {:id 1}))
              [lock active service insert event] statements]
          (is (= {:isolation :read-committed} options))
          (is (= [[:lock] [:active]] [lock active]))
          (is (= 5 (count statements)))
          (is (false? (last service)) "serviço suspenso não recebe chave")
          (is (str/includes? (first insert) "(id,service_id,assertion_kid,assertion_jwk)"))
          (is (not (str/includes? (first insert) "RETURNING")))
          (is (= "k1" (nth insert 3)))
          (is (true? (= fields (json/read-str (nth insert 4)))))
          (is (= ["rotate" (:credential_id result)] (subvec event 3 5)))
          (is (= #{:credential_id :service_id :realm_id :correlation} (set (keys result))))
          (testing "serviço ausente ou suspenso não grava"
            (let [{:keys [result statements]} (operate args (constantly nil))]
              (is (= :catalog-not-found result))
              (is (= 3 (count statements)))))
          (testing "kid já usado vira recusa própria, sem causa nem evento"
            (let [{:keys [result statements]}
                  (operate args (fn [[sql]]
                                  (if (str/starts-with? sql "INSERT")
                                    (throw (SQLException. "duplicate" "23505"))
                                    {:id 1})))]
              (is (= :assertion-key-exists result))
              (is (= 4 (count statements))))))))))
