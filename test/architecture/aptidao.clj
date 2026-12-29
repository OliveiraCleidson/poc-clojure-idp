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
    poc-idp.clients/validate-redirect-uri
    poc-idp.resources/validate-resource-key
    poc-idp.resources/validate-environment
    poc-idp.resources/validate-audience-uri
    poc-idp.resources/validate-scope
    poc-idp.oauth.request/read-request
    poc-idp.oauth.request/read-form
    poc-idp.oauth.request/read-token-form
    poc-idp.oauth.request/read-introspection-form
    poc-idp.oauth.request/issuer
    poc-idp.oauth.request/success-location
    poc-idp.oauth.request/evaluate
    poc-idp.oauth.request/verify-resource
    poc-idp.oauth.request/error-location
    poc-idp.oauth.request/s256-challenge
    poc-idp.oauth.request/valid-code-verifier?
    poc-idp.oauth.signing/public-jwk
    poc-idp.oauth.signing/public-jwks
    poc-idp.oauth.signing/token-scope
    poc-idp.oauth.signing/access-claims
    poc-idp.oauth.signing/id-claims
    poc-idp.oauth.signing/issuable?
    poc-idp.oauth.discovery/metadata
    poc-idp.oauth.discovery/published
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

;; Contratos por símbolo: require assegura caminhos permitidos; forbid assegura fronteiras.
(def ^:private project-symbol-rules
  [{:root 'poc-idp.server/handler
    :require '#{poc-idp.auth/authenticate! poc-idp.auth/delegated-get
                poc-idp.auth/delegated-list poc-idp.auth/delegated-write!
                poc-idp.auth/lock-realm!}
    :forbid '#{poc-idp.server/start! poc-idp.cli/execute poc-idp.cli/-main
               poc-idp.auth/operator-write! poc-idp.auth/set-user-active!
               poc-idp.realms/set-active! poc-idp.auth/provision!
               poc-idp.migrations/migrate!}}
   {:root 'poc-idp.cli/execute
    :require '#{poc-idp.auth/operator-write! poc-idp.auth/set-user-active!
                poc-idp.realms/set-active! poc-idp.auth/provision!
                poc-idp.migrations/migrate!}
    :forbid '#{poc-idp.server/handler}}
   {:root 'poc-idp.cli/-main
    :require '#{poc-idp.server/start! poc-idp.auth/delegated-write!}
    :forbid #{}}])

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

(defn- symbol-path-violations [analysis rules]
  (let [own (set (map (fn [d] (symbol (str (:ns d)) (str (:name d))))
                      (:var-definitions analysis)))
        edges (reduce (fn [m {:keys [from from-var to name]}]
                        (let [source (when from-var (symbol (str from) (str from-var)))
                              target (symbol (str to) (str name))]
                          (if (and (own source) (own target))
                            (update m source (fnil conj #{}) target)
                            m)))
                      {} (:var-usages analysis))]
    (mapcat
     (fn [{:keys [root require forbid]}]
       (let [paths (reachable edges root)]
         (concat
          (for [target require :when (not (contains? paths target))]
            (violation :simbolo-permitido-ausente (str root " não alcança " target)))
          (for [target forbid :when (contains? paths target)]
            (violation :simbolo-proibido-alcancado
                       (str/join " -> " (get paths target)))))))
     rules)))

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

;; HTTP e CLI chamam operações do produto. Só os módulos internos executam SQL.
(defn- interface-ns? [n]
  (re-matches #"poc-idp\.(server|cli)(\..*)?" (str n)))

(defn- persistence-violations [analysis]
  (let [entries (filter #(interface-ns? (:name %)) (:namespace-definitions analysis))
        files (into {} (map (juxt :filename :name)) entries)]
    (concat
     (for [{:keys [from to]} (concat (:namespace-usages analysis) (:var-usages analysis))
           :when (and (interface-ns? from) (re-matches #"(next\.jdbc|clojure\.java\.jdbc)(\..*)?" (str to)))]
       (violation :entrada-jdbc (str from " -> " to)))
     (for [{:keys [filename class]} (:java-class-usages analysis)
           :when (and (files filename)
                      (re-matches #"java\.sql\.(Connection|DriverManager|.*Statement)|javax\.sql\.DataSource|org\.postgresql\..*" class))]
       (violation :entrada-jdbc (str (files filename) " -> " class)))
     (for [[filename entry] files
           literal (literals filename)
           :let [[_ verb] (re-find #"(?i)^\s*(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH|ALTER\s+TABLE|CREATE\s+TABLE|DROP\s+TABLE|CALL)\s+" literal)]
           :when verb]
       (violation :entrada-sql (str entry " contém SQL literal (" (str/upper-case verb) ")"))))))

(defn- reverse-dependencies [root analysis]
  (for [{:keys [from to filename]} (:namespace-usages analysis)
        :when (and (interface-ns? to) (not (interface-ns? from))
                   (str/starts-with? filename (str root "src/")))]
    (violation :dependencia-invertida (str from " -> " to))))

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

(defn- project-files [root only-src?]
  (let [files (cond->> (clj-files root)
                only-src? (filter #(str/starts-with? % (str root "src/"))))]
    (when-not (some #(str/starts-with? % (str root "src/")) files)
      (throw (ex-info (str "nenhum fonte em " root "src") {})))
    files))

(def ^:private max-lines 1000)

(defn- size-violations [root files]
  (for [file files
        :when (str/ends-with? file ".clj")
        :let [lines (with-open [reader (io/reader file :encoding "UTF-8")]
                      (count (line-seq reader)))]
        :when (> lines max-lines)]
    (violation :tamanho-clj
               (str (subs file (count root)) " tem " lines " linhas (máximo " max-lines ")"))))

(defn- group-sizes
  "Componentes sem direção entre funções locais, incluindo as isoladas."
  [analysis n names]
  (let [graph (reduce (fn [g {:keys [from to from-var name]}]
                        (if (and (= n from to) (names from-var) (names name))
                          (-> g (update from-var conj name) (update name conj from-var))
                          g))
                      (zipmap names (repeat #{})) (:var-usages analysis))]
    (loop [pending names sizes []]
      (if-let [start (first pending)]
        (let [members (keys (reachable graph start))]
          (recur (reduce disj pending members) (conj sizes (count members))))
        sizes))))

(defn- metrics [root]
  (let [analysis (analyze (project-files (str (.getCanonicalPath (io/file root)) "/") true))
        edges (ns-edges analysis)
        consumers (frequencies (mapcat val edges))
        functions (group-by :ns (filter #('#{clojure.core/defn clojure.core/defn-} (:defined-by %))
                                        (:var-definitions analysis)))]
    (for [n (sort (keys edges))
          :let [defs (functions n)
                sizes (group-sizes analysis n (set (map :name defs)))]]
      [n (count defs) (count (remove :private defs)) (get consumers n 0) (count (edges n))
       (count sizes) (reduce max 0 sizes)])))

(defn- print-metrics [root]
  (println "namespace\tfuncoes\tpublicas\tconsumidores\tdependencias\tgrupos\tmaior_grupo")
  (doseq [row (metrics root)] (println (str/join "\t" row)))
  0)

(defn check
  "Devolve as violações do projeto em root."
  [root {:keys [pure-rules only-src? symbol-rules]}]
  (let [root (str (.getCanonicalPath (io/file root)) "/")
        files (project-files root only-src?)
        analysis (analyze files)
        rules (cond->> pure-rules
                only-src? (remove #(= "poc-idp.test-support" (namespace %))))]
    (vec
     (distinct
      (concat
       (size-violations root files)
       (for [c (cycles (ns-edges analysis))]
         (violation :ciclo (str/join " <-> " (sort c))))
       (persistence-violations analysis)
       (reverse-dependencies root analysis)
       (pure-violations analysis rules)
       (when-not only-src?
         (symbol-path-violations analysis (or symbol-rules project-symbol-rules)))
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
   "test/poc_idp/browser_fixture.clj" "(ns poc-idp.browser-fixture)"
   "src/poc_idp/auth.clj" "(ns poc-idp.auth)\n(defn authenticate! [] :ok)\n(defn delegated-get [] :ok)\n(defn delegated-list [] :ok)\n(defn delegated-write! [] :ok)\n(defn lock-realm! [] :ok)\n(defn operator-write! [] :ok)\n(defn set-user-active! [] :ok)\n(defn provision! [] :ok)"
   "src/poc_idp/realms.clj" "(ns poc-idp.realms)\n(defn set-active! [] :ok)"
   "src/poc_idp/migrations.clj" "(ns poc-idp.migrations)\n(defn migrate! [] :ok)"
   "src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!)])"})

(def fixtures
  "nome -> [arquivos substituídos, regras violadas esperadas]"
  {"valido" [{} #{}]
   "clj-no-limite" [{"src/app/limite.clj" (.repeat "; linha\r\n" 1000)} #{}]
   "clj-acima" [{"test/app/limite.clj" (str (.repeat "\n" 1000) "; fim")} #{:tamanho-clj}]
   "clj-acima-src" [{"src/app/limite.clj" (.repeat "; linha\n" 1001)} #{:tamanho-clj}]
   "metricas" [{"src/app/store.clj" "(ns app.store (:require [app.rules :as rules]))\n(defn- clean [x] (rules/valid? x))\n(defn save! [x] (clean x))\n(defn extra [] :ok)"} #{}]
   "jdbc-http" [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [next.jdbc :as store]))\n(defn- lookup [ds q] (store/execute-one! ds q))"}
                #{:entrada-jdbc}]
   "jdbc-cli" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli (:import [java.sql DriverManager]))\n(defn execute [url] (DriverManager/getConnection url))"}
               #{:entrada-jdbc}]
   "sql-http" [{"src/poc_idp/server.clj" "(ns poc-idp.server)\n(def query \"  select id from realms\")"}
               #{:entrada-sql}]
   "sql-helper-http" [{"src/poc_idp/server/pages.clj" "(ns poc-idp.server.pages)\n(def query \"INSERT INTO realms VALUES (?)\")"}
                      #{:entrada-sql}]
   "sql-cli" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli)\n(def query \"DELETE FROM realms\")"}
              #{:entrada-sql}]
   "dependencia-invertida" [{"src/poc_idp/queries.clj" "(ns poc-idp.queries (:require [poc-idp.server]))"}
                            #{:dependencia-invertida}]
   "entrada-sem-sql" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli (:require [poc-idp.server :as server]))\n(defn serve [] (server/start!))"
                       "src/poc_idp/server.clj" "(ns poc-idp.server (:require [app.store :as store]) (:import [java.sql SQLException]))\n;; SELECT id FROM realms\n(defn start! [] :ok)\n(defn handler [ds data] (try (store/save! ds data) (catch SQLException _ :unavailable)))"}
                      #{}]
   "ciclo" [{"src/app/rules.clj" "(ns app.rules (:require [app.store]))\n(defn valid? [s] s)"}
            #{:ciclo}]
   "pura-adaptador-transitivo"
   [{"src/app/rules.clj" "(ns app.rules (:require [next.jdbc :as jdbc]))\n(defn- lookup [s] (jdbc/execute! nil [s]))\n(defn valid? [s] (lookup s))"}
    #{:regra-pura-alcanca-adaptador}]
   "pura-ring-indireto"
   [{"src/app/rules.clj" "(ns app.rules (:require [app.render :as render]))\n(defn valid? [s] (render/page s))"
     "src/app/render.clj" "(ns app.render (:require [ring.util.response :as response]))\n(defn page [s] (response/response s))"}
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
    #{:entrada-cruzada}]
   "simbolo-proibido-indireto"
   [{"src/app/install.clj" "(ns app.install)\n(defn start! [] :started)"
     "src/app/web.clj" "(ns app.web (:require [app.install :as install]))\n(defn helper [] (install/start!))\n(defn handler [] (helper))"}
    #{:simbolo-proibido-alcancado}]
   "simbolo-permitido"
   [{"src/app/auth.clj" "(ns app.auth)\n(defn login! [] :ok)"
     "src/app/web.clj" "(ns app.web (:require [app.auth :as auth]))\n(defn handler [] (auth/login!))"}
    #{}]
   "http-five-paths-positive" [{} #{}]
   "http-operator-write-direct"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (auth/operator-write!)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.auth/operator-write!"]}]
   "http-operator-write-indirect"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn- helper [] (auth/operator-write!))\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (helper)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.auth/operator-write!"]}]
   "http-set-user-active-direct"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (auth/set-user-active!)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.auth/set-user-active!"]}]
   "http-set-user-active-indirect"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn- helper [] (auth/set-user-active!))\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (helper)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.auth/set-user-active!"]}]
   "http-realm-set-active-direct"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth] [poc-idp.realms :as realms]))\n(defn start! [] :ok)\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (realms/set-active!)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.realms/set-active!"]}]
   "http-realm-set-active-indirect"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth] [poc-idp.realms :as realms]))\n(defn start! [] :ok)\n(defn- helper [] (realms/set-active!))\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!) (helper)])"}
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.realms/set-active!"]}]
   "cli-e-serve-permitidos"
   [{"src/app/auth.clj" "(ns app.auth)\n(defn operator-write! [] :ok)\n(defn set-user-active! [] :ok)\n(defn delegated-write! [] :ok)"
     "src/app/realms.clj" "(ns app.realms)\n(defn set-active! [] :ok)"
     "src/app/web.clj" "(ns app.web (:require [app.auth :as auth]))\n(defn handler [] (auth/delegated-write!))"
     "src/app/server.clj" "(ns app.server (:require [app.web :as web]))\n(defn start! [] (web/handler))"
     "src/app/cli.clj" "(ns app.cli (:require [app.auth :as auth] [app.realms :as realms] [app.server :as server]))\n(defn execute [] [(auth/operator-write!) (auth/set-user-active!) (realms/set-active!)])\n(defn main [] (server/start!))"}
    #{}]})

(defn- check-fixture [name]
  (let [[overrides _] (fixtures name)
        dir (.toFile (java.nio.file.Files/createTempDirectory
                      "aptidao-" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (try
      (doseq [[path content] (merge base-fixture overrides)]
        (let [f (io/file dir path)]
          (io/make-parents f)
          (spit f content)))
      (if (= name "metricas")
        (let [rows (filter #('#{app.rules app.store} (first %)) (metrics dir))]
          (when-not (= '([app.rules 1 1 1 0 1 1] [app.store 3 2 0 1 2 2]) rows)
            [(violation :metricas (pr-str rows))]))
        (check dir {:pure-rules '[app.rules/valid?]
                    :symbol-rules
                    (case name
                      "simbolo-proibido-indireto" [{:root 'app.web/handler :require #{}
                                                    :forbid '#{app.install/start!}}]
                      "simbolo-permitido" [{:root 'app.web/handler :require '#{app.auth/login!} :forbid #{}}]
                      "http-five-paths-positive" [(first project-symbol-rules)]
                      "http-operator-write-direct" [(first project-symbol-rules)]
                      "http-operator-write-indirect" [(first project-symbol-rules)]
                      "http-set-user-active-direct" [(first project-symbol-rules)]
                      "http-set-user-active-indirect" [(first project-symbol-rules)]
                      "http-realm-set-active-direct" [(first project-symbol-rules)]
                      "http-realm-set-active-indirect" [(first project-symbol-rules)]
                      "cli-e-serve-permitidos" [{:root 'app.cli/execute
                                                 :require '#{app.auth/operator-write! app.auth/set-user-active! app.realms/set-active!}
                                                 :forbid #{}}
                                                {:root 'app.cli/main :require '#{app.auth/delegated-write!}
                                                 :forbid #{}}]
                      [])}))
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
                      :let [violations (check-fixture name)
                            actual (if (str/starts-with? name "http-")
                                     (set (map (juxt :rule :message) violations))
                                     (set (map :rule violations)))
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
       (and (= "--metrics" command) (nil? argument)) (print-metrics ".")
       (= "--self-test" command) (self-test)
       (and (= "--fixture" command) (fixtures argument)) (report (check-fixture argument))
       (and (= "--only-src" command) argument)
       (do (println "Somente src: entradas de regressão e deps.edn NÃO avaliados.")
           (report (check argument {:pure-rules project-pure-rules :only-src? true})))
       :else (do (println "uso: aptidao.sh [--metrics | --self-test | --fixture <nome> | --only-src <raiz>]") 2))
     (catch Exception e
       (println "ERRO de análise:" (ex-message e))
       2))))

(apply -main *command-line-args*)
