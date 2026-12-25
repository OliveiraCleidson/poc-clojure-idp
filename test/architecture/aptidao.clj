(ns architecture.aptidao
  "Verificação estática de arquitetura. Não carrega o produto nem abre conexões.
  Saída: 0 aprovado, 1 violação, 2 análise impossível ou uso inválido."
  (:require [clj-kondo.core :as kondo]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]))

;; Funções que hoje decidem sem I/O. Uma entrada que sumir reprova, para a regra não passar vazia.
(def project-pure-rules
  '[poc-idp.auth/normalize-email
    poc-idp.auth/valid-email?
    poc-idp.realms/parse-id
    poc-idp.realms/validate-name
    poc-idp.db/failure-kind
    poc-idp.server/same-origin?
    poc-idp.server/valid-origin?
    poc-idp.server/origin-settings
    poc-idp.cli/json-value
    poc-idp.test-support/config-error])

(def ^:private adapter-ns #"(next\.jdbc|ring\.|clojure\.java\.io|clojure\.java\.shell)(\..*)?|(next\.jdbc|ring\.).*")
(def ^:private adapter-class
  #"(com\.zaxxer|org\.eclipse\.jetty|org\.postgresql|org\.testcontainers|de\.mkammerer)\..*|java\.sql\.DriverManager|java\.net\.(Server)?Socket|java\.lang\.(System|ProcessBuilder)")
(def ^:private effect-vars '#{slurp spit println prn print read-line})
(def ^:private browser-or-container-lib #"(?i).*(playwright|etaoin|webdriver|selenium|puppeteer).*")

(defn- violation [rule message] {:rule rule :message message})

(defn- clj-files [root]
  (for [dir ["src" "test"]
        ^java.io.File f (file-seq (io/file root dir))
        :when (and (.isFile f) (re-find #"\.clj[cs]?$" (.getName f)))]
    (.getPath f)))

(defn- analyze [files]
  (let [{:keys [analysis findings]}
        (kondo/run! {:lint files :cache false
                     :config {:output {:analysis {:java-class-usages true}}}})
        broken (filter #(= :syntax (:type %)) findings)]
    (when (seq broken)
      (throw (ex-info (str "sintaxe inválida: " (pr-str (map (juxt :filename :row) broken))) {})))
    analysis))

(defn- reachable
  "Nós alcançáveis de start, incluindo start, com o primeiro caminho encontrado."
  [edges start]
  (loop [paths {start [start]} queue [start]]
    (if-let [node (first queue)]
      (let [new (remove paths (edges node))]
        (recur (into paths (map (fn [n] [n (conj (paths node) n)])) new)
               (into (vec (rest queue)) new)))
      paths)))

(defn- ns-edges [analysis]
  (let [own (set (map :name (:namespace-definitions analysis)))]
    (reduce (fn [m {:keys [from to]}]
              (if (own to) (update m from (fnil conj #{}) to) m))
            (zipmap own (repeat #{}))
            (:namespace-usages analysis))))

(defn- cycles [edges]
  (distinct
   (for [[node targets] edges
         target targets
         :let [back ((reachable edges target) node)]
         :when back]
     (set back))))

;; --- regras puras -----------------------------------------------------------

(defn- enclosing-var [definitions {:keys [filename row]}]
  (some (fn [d]
          (when (and (= filename (:filename d)) (<= (:row d) row (:end-row d)))
            (symbol (str (:ns d)) (str (:name d)))))
        definitions))

(defn- pure-violations [analysis rules]
  (let [definitions (:var-definitions analysis)
        own (set (map (fn [d] (symbol (str (:ns d)) (str (:name d)))) definitions))
        usages (for [{:keys [from from-var to name]} (:var-usages analysis)
                     :when from-var]
                 [(symbol (str from) (str from-var)) (symbol (str to) (str name))])
        classes (for [usage (:java-class-usages analysis)
                      :when (and (not (:import usage)) (re-matches adapter-class (:class usage)))
                      :let [owner (enclosing-var definitions usage)]
                      :when owner]
                  [owner (symbol (:class usage))])
        adapter? (fn [target]
                   (let [n (namespace target)]
                     (or (nil? n)
                         (re-matches adapter-ns n)
                         (and (= "clojure.core" n) (effect-vars (symbol (name target)))))))
        edges (reduce (fn [m [a b]] (update m a (fnil conj #{}) b)) {} (concat usages classes))]
    (concat
     (for [rule rules
           :when (not (own rule))]
       (violation :regra-pura-ausente (str rule " não existe")))
     (for [rule rules
           :when (own rule)
           [node path] (reachable edges rule)
           :when (or (and (nil? (namespace node)) (re-matches adapter-class (str node)))
                     (and (namespace node) (not (own node)) (adapter? node)))]
       (violation :regra-pura-alcanca-adaptador (str/join " -> " path))))))

;; --- entradas de regressão ---------------------------------------------------

(defn- literals
  "Strings dos formulários lidos pelo reader do Clojure; comentários não entram."
  [filename]
  (with-open [reader (java.io.PushbackReader. (io/reader filename))]
    (binding [*read-eval* false
              *default-data-reader-fn* (fn [_ v] v)]
      (let [eof (Object.)]
        (->> (repeatedly #(read {:read-cond :allow :eof eof} reader))
             (take-while #(not= eof %))
             (mapcat #(tree-seq coll? seq %))
             (filter string?)
             doall)))))

(defn- entry-violations [root analysis deps [alias forbidden-ns unit?]]
  (let [config (get-in deps [:aliases alias])
        main (some-> (second (drop-while #(not= "-m" %) (:main-opts config))) symbol)
        files (into {} (map (juxt :name :filename)) (:namespace-definitions analysis))
        label (name alias)]
    (if-not (files main)
      [(violation :entrada-ausente (str label ": alias ou namespace principal não encontrado (" main ")"))]
      (let [closure (reachable (ns-edges analysis) main)
            closure-files (set (keep files (keys closure)))
            libs (map str (concat (keys (:deps deps)) (keys (:extra-deps config))))
            paths (concat (:paths deps) (:extra-paths config))]
        (concat
         (for [[n path] closure
               :when (forbidden-ns n)]
           (violation :entrada-cruzada (str label ": " (str/join " -> " path))))
         (for [lib libs
               :when (or (re-matches browser-or-container-lib lib)
                         (and unit? (str/includes? lib "testcontainers")))]
           (violation :entrada-dependencia (str label ": " lib " no classpath")))
         (for [path paths
               :when (re-find #"(^|/)e2e(/|$)" path)]
           (violation :entrada-e2e (str label ": caminho " path " no classpath")))
         (for [{:keys [filename row] c :class} (:java-class-usages analysis)
               :when (and unit? (closure-files filename)
                          (re-matches #"org\.testcontainers\..*|java\.sql\.DriverManager" c)
                          (not (str/includes? filename "/src/")))]
           (violation :unidade-usa-banco (str c " em " (subs filename (count root)) ":" row)))
         (for [filename closure-files
               literal (literals filename)
               :when (re-find #"(^|/)e2e/" literal)]
           (violation :entrada-e2e
                      (str label ": " (subs filename (count root)) " referencia \"" literal "\""))))))))

(defn check
  "Devolve as violações do projeto em root."
  [root {:keys [pure-rules only-src?]}]
  (let [root (str (.getCanonicalPath (io/file root)) "/")
        files (cond->> (clj-files root)
                only-src? (filter #(str/starts-with? % (str root "src/"))))
        _ (when-not (some #(str/starts-with? % (str root "src/")) files)
            (throw (ex-info (str "nenhum fonte em " root "src") {})))
        analysis (analyze files)
        rules (cond->> pure-rules
                only-src? (remove #(= "poc-idp.test-support" (namespace %))))]
    (vec
     (distinct
      (concat
       (for [c (cycles (ns-edges analysis))]
         (violation :ciclo (str/join " <-> " (sort c))))
       (pure-violations analysis rules)
       (when-not only-src?
         (let [deps (edn/read-string (slurp (str root "deps.edn")))]
           (concat
            (when (some #(re-find #"^test(/|$)" %) (:paths deps))
              [(violation :produto-inclui-testes "test está em :paths")])
            (entry-violations root analysis deps
                              [:test '#{poc-idp.integration-test poc-idp.test-runner poc-idp.browser-fixture} true])
            (entry-violations root analysis deps
                              [:test-integration '#{poc-idp.browser-fixture} false])))))))))

;; --- exemplos sintéticos -----------------------------------------------------

(def ^:private base-fixture
  {"deps.edn" (pr-str '{:paths ["src"]
                        :aliases {:test {:extra-paths ["test"] :main-opts ["-m" "poc-idp.unit-runner"]}
                                  :test-integration
                                  {:extra-paths ["test"]
                                   :extra-deps {org.testcontainers/testcontainers-postgresql {:mvn/version "0"}}
                                   :main-opts ["-m" "poc-idp.test-runner"]}}})
   "src/app/rules.clj" "(ns app.rules (:require [clojure.string :as str]))\n;; test/e2e/comentario.sql não é dependência\n(defn valid? [s] (not (str/blank? s)))"
   "src/app/store.clj" "(ns app.store (:require [app.rules :as rules] [next.jdbc :as jdbc]))\n(defn save! [ds s] (when (rules/valid? s) (jdbc/execute! ds [s])))"
   "test/poc_idp/unit_runner.clj" "(ns poc-idp.unit-runner (:require [app.rules]))"
   "test/poc_idp/test_runner.clj" "(ns poc-idp.test-runner (:require [app.store]) (:import [org.testcontainers.postgresql PostgreSQLContainer]))\n(defn -main [] (PostgreSQLContainer. \"x\"))"
   "test/poc_idp/integration_test.clj" "(ns poc-idp.integration-test)"
   "test/poc_idp/browser_fixture.clj" "(ns poc-idp.browser-fixture)"})

(def fixtures
  "nome -> [arquivos substituídos, regras violadas esperadas]"
  {"valido" [{} #{}]
   "ciclo" [{"src/app/rules.clj" "(ns app.rules (:require [app.store]))\n(defn valid? [s] s)"}
            #{:ciclo}]
   "pura-adaptador-transitivo"
   [{"src/app/rules.clj" "(ns app.rules (:require [next.jdbc :as jdbc]))\n(defn- lookup [s] (jdbc/execute! nil [s]))\n(defn valid? [s] (lookup s))"}
    #{:regra-pura-alcanca-adaptador}]
   "pura-ambiente"
   [{"src/app/rules.clj" "(ns app.rules)\n(defn valid? [s] (= s (System/getenv \"X\")))"}
    #{:regra-pura-alcanca-adaptador}]
   "pura-ausente" [{"src/app/rules.clj" "(ns app.rules)\n(defn other [s] s)"
                    "src/app/store.clj" "(ns app.store)"}
                   #{:regra-pura-ausente}]
   "unidade-carrega-sql"
   [{"test/poc_idp/unit_runner.clj" "(ns poc-idp.unit-runner (:require [poc-idp.test-runner]))"}
    #{:entrada-cruzada :unidade-usa-banco}]
   "unidade-com-testcontainers"
   [{"deps.edn" (pr-str '{:paths ["src"]
                          :deps {org.testcontainers/testcontainers-postgresql {:mvn/version "0"}}
                          :aliases {:test {:extra-paths ["test"] :main-opts ["-m" "poc-idp.unit-runner"]}
                                    :test-integration {:extra-paths ["test"] :main-opts ["-m" "poc-idp.test-runner"]}}})}
    #{:entrada-dependencia}]
   "sql-le-e2e"
   [{"test/poc_idp/test_runner.clj" "(ns poc-idp.test-runner)\n(defn -main [] (slurp \"test/e2e/grants.sql\"))"}
    #{:entrada-e2e}]
   "sql-carrega-navegador"
   [{"test/poc_idp/test_runner.clj" "(ns poc-idp.test-runner (:require [poc-idp.browser-fixture]))"}
    #{:entrada-cruzada}]})

(defn- check-fixture [name]
  (let [[overrides _] (fixtures name)
        dir (.toFile (java.nio.file.Files/createTempDirectory
                      "aptidao-" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (try
      (doseq [[path content] (merge base-fixture overrides)]
        (let [f (io/file dir path)]
          (io/make-parents f)
          (spit f content)))
      (check dir {:pure-rules '[app.rules/valid?]})
      (finally
        (doseq [f (reverse (file-seq dir))]
          (io/delete-file f))))))

(defn- report [violations]
  (doseq [{:keys [rule message]} (sort-by (juxt :rule :message) violations)]
    (println "VIOLAÇÃO" (name rule) "|" message))
  (println (if (seq violations) (str "REPROVADO: " (count violations) " violação(ões)") "APROVADO"))
  (if (seq violations) 1 0))

(defn- self-test []
  (let [failed (count
                (for [[name [_ expected]] (sort fixtures)
                      :let [actual (set (map :rule (check-fixture name)))
                            ok? (= expected actual)
                            _ (println (if ok? "ok  " "FALHA") name "esperado" expected "obtido" actual)]
                      :when (not ok?)]
                  name))]
    (println (count fixtures) "exemplos," failed "falha(s)")
    (if (zero? failed) 0 1)))

(defn -main [& [command argument & extra]]
  (System/exit
   (try
     (cond
       extra 2
       (nil? command) (report (check "." {:pure-rules project-pure-rules}))
       (= "--self-test" command) (self-test)
       (and (= "--fixture" command) (fixtures argument)) (report (check-fixture argument))
       (and (= "--only-src" command) argument)
       (do (println "Somente src: entradas de regressão e deps.edn NÃO avaliados.")
           (report (check argument {:pure-rules project-pure-rules :only-src? true})))
       :else (do (println "uso: aptidao.sh [--self-test | --fixture <nome> | --only-src <raiz>]") 2))
     (catch Exception e
       (println "ERRO de análise:" (ex-message e))
       2))))

(apply -main *command-line-args*)
