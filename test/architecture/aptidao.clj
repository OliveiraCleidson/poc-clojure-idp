(ns architecture.aptidao
  "Verificação estática de arquitetura. Não carrega o produto nem abre conexões.
  Saída: 0 aprovado, 1 violação, 2 análise impossível ou uso inválido."
  (:require [clj-kondo.core :as kondo]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]))

;; Funções que hoje decidem sem I/O. Uma entrada que sumir reprova, para a regra não passar vazia.
(def project-pure-rules
  '[poc-idp.auth/normalize-email poc-idp.auth/valid-email? poc-idp.realms/parse-id poc-idp.realms/validate-name poc-idp.clients/validate-redirect-uri
    poc-idp.resources/validate-resource-key poc-idp.resources/validate-environment poc-idp.resources/validate-audience-uri poc-idp.resources/validate-scope
    poc-idp.oauth.request/read-request poc-idp.oauth.request/read-form poc-idp.oauth.request/read-token-form poc-idp.oauth.request/read-introspection-form
    poc-idp.oauth.request/issuer poc-idp.oauth.request/success-location poc-idp.oauth.request/evaluate poc-idp.oauth.request/verify-resource poc-idp.oauth.request/error-location
    poc-idp.oauth.request/s256-challenge poc-idp.oauth.request/valid-code-verifier? poc-idp.oauth.signing/public-jwk poc-idp.oauth.signing/public-jwks
    poc-idp.oauth.signing/token-scope poc-idp.oauth.signing/access-claims poc-idp.oauth.signing/id-claims poc-idp.oauth.signing/issuable?
    poc-idp.oauth.introspection-token/matches-issuance? poc-idp.oauth.discovery/metadata poc-idp.oauth.discovery/published poc-idp.db/failure-kind poc-idp.server/same-origin?
    poc-idp.server/valid-origin? poc-idp.server/origin-settings poc-idp.cli/json-value poc-idp.test-support/config-error])

(def ^:private adapter-ns #"(next\.jdbc|ring\.|clojure\.java\.io|clojure\.java\.shell)(\..*)?|(next\.jdbc|ring\.).*")
(def ^:private adapter-class
  #"(com\.zaxxer|org\.eclipse\.jetty|jakarta\.servlet|org\.postgresql|org\.testcontainers|de\.mkammerer)\..*|java\.sql\.DriverManager|java\.net\.(Server)?Socket|java\.lang\.(System|ProcessBuilder)")
(def ^:private effect-vars '#{slurp spit println prn print read-line})
(def ^:private browser-or-container-lib #"(?i).*(playwright|etaoin|webdriver|selenium|puppeteer).*")

;; Contratos por símbolo: require assegura caminhos permitidos; forbid assegura fronteiras.
;; Lista única: a CLI precisa alcançar cada operação e o HTTP não pode tocar em nenhuma.
(def ^:private cli-admin-required
  '#{poc-idp.auth/operator-write! poc-idp.auth/set-user-active!
     poc-idp.realms/set-active! poc-idp.auth/provision! poc-idp.migrations/migrate!
     poc-idp.clients/create-confidential! poc-idp.clients/add-credential!
     poc-idp.clients/list-credentials poc-idp.clients/retire-credential!
     poc-idp.introspection-credentials/add-credential!
     poc-idp.introspection-credentials/list-credentials
     poc-idp.introspection-credentials/retire-credential!
     poc-idp.resources/add-scope! poc-idp.resources/set-client-scopes!
     poc-idp.resources/get-client-scopes poc-idp.resources/get-client-refresh
     poc-idp.resources/set-client-refresh!})
(def ^:private jetty-lifecycle
  '#{poc-idp.server.jetty/serve poc-idp.server.jetty/stop! poc-idp.server.jetty/join!})

(def ^:private http-forbidden
  (into (into cli-admin-required jetty-lifecycle)
        '#{poc-idp.server/start! poc-idp.server/stop! poc-idp.server/join!
           poc-idp.cli/execute poc-idp.cli/-main}))

(def ^:private project-symbol-rules
  [{:root 'poc-idp.server/handler
    :require '#{poc-idp.auth/authenticate! poc-idp.auth/login-session! poc-idp.auth/delegated-get
                poc-idp.auth/delegated-list poc-idp.auth/delegated-write!
                poc-idp.auth/lock-realm!}
    :forbid http-forbidden
    :reservado cli-admin-required}
   {:root 'poc-idp.cli/execute :require cli-admin-required
    :forbid '#{poc-idp.server/handler}}
   {:root 'poc-idp.cli/-main
    :require '#{poc-idp.server/start! poc-idp.server/stop! poc-idp.server/join!
                poc-idp.auth/delegated-write! poc-idp.server.jetty/serve
                poc-idp.server.jetty/stop! poc-idp.server.jetty/join!}
    :forbid #{}}
   {:root 'poc-idp.oauth.introspection/introspect!
    :require '#{poc-idp.oauth.introspection-token/verify-token
                poc-idp.oauth.introspection-token/matches-issuance?}
    :forbid #{}}
   {:root 'poc-idp.oauth.userinfo/userinfo!
    :require '#{poc-idp.oauth.introspection-token/verify-token
                poc-idp.oauth.introspection-token/matches-issuance?}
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
    ;; Símbolo qualificado sem require não vira uso na análise: fica fora de todos os grafos.
    (assoc analysis :unresolved (filter #(= :unresolved-namespace (:type %)) findings))))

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

;; --- fronteiras do servidor --------------------------------------------------

(def ^:private routes-ns 'poc-idp.server.routes)
(def ^:private jetty-adapter 'poc-idp.server.jetty)
(def ^:private endpoint-ns #"poc-idp\.server\..*-endpoint")
(def ^:private jetty-ns #"ring\.adapter\.jetty|ring\.util\.(jakarta\.)?servlet")
(def ^:private jetty-class #"(org\.eclipse\.jetty|jakarta\.servlet)\..*")

(defn- src-file? [root filename] (str/starts-with? filename (str root "src/")))

(defn- source-classes
  "Pares [namespace classe] das classes Java usadas em src, inclusive import e type hint."
  [root analysis]
  (let [file-ns (into {} (map (juxt :filename :name)) (:namespace-definitions analysis))]
    (for [{:keys [filename] c :class} (:java-class-usages analysis)
          :when (and (file-ns filename) (src-file? root filename))]
      [(file-ns filename) c])))

(defn- unresolved-violations [root analysis]
  (for [{:keys [filename message]} (:unresolved analysis)
        :when (src-file? root filename)
        :let [[_ target] (re-find #"Unresolved namespace (.+)\. Are you" message)]]
    (violation :namespace-sem-require (str (subs filename (count root)) " usa " (or target message) " sem require"))))

(defn- composition-violations
  "O handler, ou um auxiliar do próprio poc-idp.server, precisa usar uma var de routes."
  [analysis]
  (let [usages (filter #(= 'poc-idp.server (:from %)) (:var-usages analysis))
        edges (reduce (fn [m {:keys [from-var to name]}]
                        (if (= 'poc-idp.server to) (update m from-var (fnil conj #{}) name) m))
                      {} usages)
        composed (reachable edges 'handler)]
    (when-not (some #(and (contains? composed (:from-var %)) (= routes-ns (:to %))) usages)
      [(violation :routes-unreachable (str "poc-idp.server/handler não usa " routes-ns))])))

(defn- routes-violations
  "O reconhecimento de rotas não depende de outro módulo do produto, de adaptador nem faz I/O."
  [root analysis]
  (let [own (set (map :name (:namespace-definitions analysis)))]
    (concat
     (for [{:keys [from to]} (:namespace-usages analysis)
           :when (and (= from routes-ns) (or (own to) (re-matches adapter-ns (str to))))]
       (violation :routes-nao-neutro (str from " -> " to)))
     (for [{:keys [from to name]} (:var-usages analysis)
           :when (and (= from routes-ns) (= 'clojure.core to) (effect-vars name))]
       (violation :routes-nao-neutro (str from " -> clojure.core/" name)))
     (for [[n c] (source-classes root analysis)
           :when (and (= n routes-ns) (or (re-matches adapter-class c) (str/starts-with? c "java.sql.")))]
       (violation :routes-nao-neutro (str n " -> " c))))))

(defn- endpoint-violations
  "Endpoint não depende de outro endpoint nem do Jetty, direta ou indiretamente."
  [analysis]
  (let [edges (ns-edges analysis)]
    (for [source (keys edges)
          :when (re-matches endpoint-ns (str source))
          [target path] (reachable edges source)
          :when (and (not= source target)
                     (or (= target jetty-adapter) (re-matches endpoint-ns (str target))))]
      (violation (if (= target jetty-adapter) :endpoint-reaches-jetty :endpoint-dependency)
                 (str/join " -> " path)))))

(defn- jetty-boundary-violations [root analysis]
  (concat
   (for [{:keys [from to filename]} (concat (:namespace-usages analysis) (:var-usages analysis))
         :when (and (not= from jetty-adapter) (src-file? root filename) (re-matches jetty-ns (str to)))]
     (violation :jetty-outside-adapter (str from " -> " to)))
   (for [[n c] (source-classes root analysis)
         :when (and (not= n jetty-adapter) (re-matches jetty-class c))]
     (violation :jetty-outside-adapter (str n " -> " c)))))

;; defmethod e forma de topo não têm var de origem, e o alcance a partir do handler não os vê.
(defn- lifecycle-violations [root analysis]
  (for [{:keys [from from-var to name arity refer filename]} (:var-usages analysis)
        :let [target (symbol (str to) (str name))]
        :when (and (jetty-lifecycle target) (not refer) (src-file? root filename) (not= from jetty-adapter)
                   (not (and arity (= from 'poc-idp.server) ('#{start! stop! join!} from-var))))]
    (violation :ciclo-de-vida-do-jetty (str from (when from-var (str "/" from-var)) " cita " target))))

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

(def ^:private server-ns #"poc-idp\.server(\..*)?")

(defn- var-graph
  "Arestas entre vars do produto."
  [analysis]
  (let [own (set (map (fn [d] (symbol (str (:ns d)) (str (:name d))))
                      (:var-definitions analysis)))]
    (reduce (fn [m {:keys [from from-var to name]}]
              (let [source (when from-var (symbol (str from) (str from-var)))
                    target (symbol (str to) (str name))]
                (if (and (own source) (own target))
                  (update m source (fnil conj #{}) target)
                  m)))
            {} (:var-usages analysis))))

(defn- symbol-path-violations [analysis rules]
  (let [edges (var-graph analysis)]
    (mapcat
     (fn [{:keys [root require forbid reservado]}]
       (let [paths (reachable edges root)]
         (concat
          (for [target require :when (not (contains? paths target))]
            (violation :simbolo-permitido-ausente (str root " não alcança " target)))
          (for [target forbid :when (contains? paths target)]
            (violation :simbolo-proibido-alcancado
                       (str/join " -> " (get paths target))))
          ;; defmethod, defrecord e forma de topo não têm var de origem: basta o servidor citar a operação.
          (for [{:keys [from to name]} (:var-usages analysis)
                :let [target (symbol (str to) (str name))]
                :when (and (re-matches server-ns (str from))
                           (contains? reservado target)
                           (not (contains? paths target)))]
            (violation :simbolo-proibido-alcancado (str from " referencia " target))))))
     rules)))

(defn- value-violations
  "Operação reservada só pode ser chamada: passada como valor, chegaria ao HTTP por injeção."
  [root analysis rules]
  (let [reserved (into #{} (mapcat :reservado) rules)]
    (for [{:keys [from to name arity refer filename]} (:var-usages analysis)
          :let [target (symbol (str to) (str name))]
          :when (and (reserved target) (not arity) (not refer) (src-file? root filename))]
      (violation :operacao-administrativa-como-valor (str from " passa " target " como valor")))))

(defn- written-inside?
  "O uso está escrito dentro da chamada."
  [call usage]
  (and (= (:filename call) (:filename usage))
       (neg? (compare [(:row call) (:col call)] [(:row usage) (:col usage)]))
       (not (neg? (compare [(:end-row call) (:end-col call)] [(:end-row usage) (:end-col usage)])))))

(defn- injection-violations
  "Argumento de chamada de fora para o servidor não leva chamada administrativa nem var que a alcance."
  [root analysis rules]
  (let [reserved (into #{} (mapcat :reservado) rules)
        edges (var-graph analysis)
        reaches? (fn [target] (some reserved (keys (reachable edges target))))
        usages (filter #(src-file? root (:filename %)) (:var-usages analysis))]
    (for [call usages
          :when (and (:arity call)
                     (re-matches server-ns (str (:to call)))
                     (not (re-matches server-ns (str (:from call)))))
          usage usages
          :let [target (symbol (str (:to usage)) (str (:name usage)))]
          :when (and (written-inside? call usage)
                     ;; a própria operação passada como valor já é reprovada por value-violations
                     (if (reserved target) (:arity usage) (and (not (:arity usage)) (reaches? target))))]
      (violation :operacao-administrativa-injetada
                 (str (:from call) " entrega " target " a " (:to call) "/" (:name call))))))

;; --- entradas de regressão ---------------------------------------------------

(defn- forms
  "Formulários lidos pelo reader do Clojure; comentários não entram."
  [filename]
  (with-open [reader (java.io.PushbackReader. (io/reader filename))]
    (binding [*read-eval* false
              *default-data-reader-fn* (fn [_ v] v)]
      (let [eof (Object.)]
        (->> (repeatedly #(read {:read-cond :allow :eof eof} reader))
             (take-while #(not= eof %))
             doall)))))

(defn- nodes [form] (tree-seq coll? seq form))

(defn- literals [filename] (filter string? (nodes (forms filename))))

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

;; --- registro dos testes -----------------------------------------------------

(defn- run-tests-args
  "Namespaces citados nas chamadas (run-tests 'a 'b) dentro de form."
  [form]
  (for [node (nodes form)
        :when (and (seq? node) (symbol? (first node)) (= "run-tests" (name (first node))))
        arg (rest node)
        :when (and (seq? arg) (= 'quote (first arg)))]
    (second arg)))

(defn- empty-args-clause
  "Valor associado à chave literal [] no case sobre args normalizados."
  [form]
  (some (fn [node]
          (when (and (seq? node) (= '(case args) (take 2 node)))
            (some (fn [[key value]] (when (= [] key) value))
                  (partition 2 (drop 2 node)))))
        (nodes form)))

(defn- test-lists
  "Listas unidade, integral e SMTP, com o namespace do runner quando ele precisa fazer o require."
  [analysis deps]
  (let [files (into {} (map (juxt :name :filename)) (:namespace-definitions analysis))
        main-opts #(get-in deps [:aliases % :main-opts])
        runner #(some-> (second (drop-while (fn [o] (not= "-m" o)) (main-opts %))) symbol)
        read-runner #(some-> (runner %) files forms)]
    [["unidade" (runner :test) (run-tests-args (read-runner :test))]
     ["integral" (runner :test-integration) (run-tests-args (empty-args-clause (read-runner :test-integration)))]
     ["SMTP" nil (for [alias (keys (:aliases deps))
                       :when (str/starts-with? (name alias) "test-smtp")]
                   (symbol (last (main-opts alias))))]]))

(defn- registration-violations
  "Todo namespace com deftest roda em exatamente uma das três listas."
  [root analysis deps]
  (let [lists (test-lists analysis deps)
        edges (ns-edges analysis)
        with-tests (set (for [{:keys [defined-by filename] n :ns} (:var-definitions analysis)
                              :when (and (= 'clojure.test/deftest defined-by)
                                         (str/starts-with? filename (str root "test/")))]
                          n))
        places (reduce (fn [m [label _ names]]
                         (reduce #(update %1 %2 (fnil conj []) label) m names))
                       {} lists)
        fail #(violation :registro-de-testes %)]
    (concat
     (for [n with-tests :when (not (places n))]
       (fail (str n " tem deftest e está fora das listas")))
     (for [[n labels] places :when (next labels)]
       (fail (str n " está em " (str/join " e " (sort labels)))))
     (for [[label _ names] lists
           n names
           :when (not (with-tests n))]
       (fail (str n " está na lista " label " sem deftest")))
     (for [[label runner names] lists
           n names
           :when (and runner (not (contains? (edges runner) n)))]
       (fail (str n " está na lista " label " sem require no runner"))))))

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
  [root {:keys [pure-rules only-src? symbol-rules routes?]}]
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
       (unresolved-violations root analysis)
       (when routes? (composition-violations analysis))
       (routes-violations root analysis)
       (endpoint-violations analysis)
       (jetty-boundary-violations root analysis)
       (lifecycle-violations root analysis)
       (pure-violations analysis rules)
       (when-not only-src?
         (let [symbol-rules (or symbol-rules project-symbol-rules)]
           (concat (symbol-path-violations analysis symbol-rules)
                   (value-violations root analysis symbol-rules)
                   (injection-violations root analysis symbol-rules))))
       (when-not only-src?
         (let [deps (edn/read-string (slurp (str root "deps.edn")))]
           (concat
            (when (some #(re-find #"^test(/|$)" %) (:paths deps))
              [(violation :produto-inclui-testes "test está em :paths")])
            (registration-violations root analysis deps)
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
   "src/poc_idp/auth.clj" "(ns poc-idp.auth)\n(defn authenticate! [] :ok)\n(defn login-session! [] :ok)\n(defn delegated-get [] :ok)\n(defn delegated-list [] :ok)\n(defn delegated-write! [] :ok)\n(defn lock-realm! [] :ok)\n(defn operator-write! [] :ok)\n(defn set-user-active! [] :ok)\n(defn provision! [] :ok)"
   "src/poc_idp/realms.clj" "(ns poc-idp.realms)\n(defn set-active! [] :ok)"
   "src/poc_idp/migrations.clj" "(ns poc-idp.migrations)\n(defn migrate! [] :ok)"
   "src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n(defn handler [] [(auth/authenticate!) (auth/delegated-get) (auth/delegated-list) (auth/delegated-write!) (auth/lock-realm!)])"})

(defn- source-path [namespace-name] (str/replace (munge namespace-name) "." "/"))

(defn- stub [namespace-name & fns]
  {(str "src/" (source-path namespace-name) ".clj")
   (str "(ns " namespace-name ")\n" (str/join "\n" (map #(str "(defn " % " [] :ok)") fns)))})

(def ^:private handler-auth ["authenticate!" "login-session!" "delegated-get" "delegated-list" "delegated-write!" "lock-realm!"])
(def ^:private handler-calls (str/join " " (map #(str "(auth/" % ")") handler-auth)))

(defn- server-fixture
  "server.clj com os cinco caminhos exigidos, mais os requires, as formas e as chamadas dadas."
  [requires extra calls]
  {"src/poc_idp/server.clj"
   (str "(ns poc-idp.server (:require [poc-idp.auth :as auth] " requires "))\n(defn start! [] :ok)\n"
        extra "\n(defn handler [] [" handler-calls " " calls "])")})

(defn- admin-stubs
  "Módulos com todas as operações administrativas; auth mantém também as que o handler exige."
  []
  (into {} (for [[n ops] (group-by namespace cli-admin-required)]
             (apply stub n (concat (map name ops) (when (= n "poc-idp.auth") handler-auth))))))

(defn- written
  "O símbolo como aparece no fonte, com o último segmento do namespace por alias."
  [op]
  (str (last (str/split (namespace op) #"\.")) "/" (name op)))

(defn- admin-requires []
  (str/join " " (for [n (sort (distinct (map namespace cli-admin-required)))
                      :when (not= n "poc-idp.auth")]
                  (str "[" n " :as " (last (str/split n #"\.")) "]"))))

(def ^:private operacoes-novas ; as três mais antigas têm exemplos diretos e indiretos próprios
  (sort (disj cli-admin-required
              'poc-idp.auth/operator-write! 'poc-idp.auth/set-user-active! 'poc-idp.realms/set-active!)))

(defn- http-por-alias []
  (merge (admin-stubs)
         (server-fixture (admin-requires) "" (str/join " " (map #(str "(" (written %) ")") operacoes-novas)))))

(defn- http-por-injecao []
  (merge (admin-stubs)
         (server-fixture (admin-requires)
                         (str "(def ^:private dependencias [" (str/join " " (map written operacoes-novas))
                              "])\n(defn- executar [ops] (run! (fn [op] (op)) ops))")
                         "(executar dependencias)")))

(defn- cli-fixture
  "CLI que chama as operações dadas."
  [ops]
  (assoc (admin-stubs) "src/poc_idp/cli.clj"
         (str "(ns poc-idp.cli (:require [poc-idp.auth :as auth] [poc-idp.server :as server] " (admin-requires) "))\n"
              "(defn execute [] [" (str/join " " (map #(str "(" (written %) ")") (sort ops))) "])")))

(defn- server-source [required forms]
  {"src/poc_idp/server.clj" (str "(ns poc-idp.server (:require [" required "]))\n" forms)})

(defn- routes-fixture [forms]
  (merge (stub "poc-idp.server.routes" "recognize") (server-source "poc-idp.server.routes :as routes" forms)))

(defn- injector-fixture
  "CLI que monta um argumento para o servidor."
  [forms]
  (assoc (stub "poc-idp.clients" "add-credential!") "src/poc_idp/cli.clj"
         (str "(ns poc-idp.cli (:require [poc-idp.clients :as c] [poc-idp.server :as s]))\n" forms)))

(defn- decision-fixture
  "Introspecção e UserInfo chamando só as funções dadas do módulo de decisão."
  [introspect-calls userinfo-calls]
  (into (stub "poc-idp.oauth.introspection-token" "verify-token" "matches-issuance?")
        (for [[module entry calls] [["introspection" "introspect!" introspect-calls]
                                    ["userinfo" "userinfo!" userinfo-calls]]]
          [(str "src/poc_idp/oauth/" module ".clj")
           (str "(ns poc-idp.oauth." module " (:require [poc-idp.oauth.introspection-token :as token]))\n"
                "(defn " entry " [] [" (str/join " " (map #(str "(token/" % ")") calls)) "])")])))

(defn- registry-fixture
  "Runners e aliases das três listas; cada namespace citado ganha um deftest."
  [{:keys [unidade integral smtp foco soltos instalacao]}]
  (let [requires (fn [names] (str/join " " (map #(str "[" % "]") names)))
        run (fn [names] (str "(test/run-tests " (str/join " " (map #(str "'" %) names)) ")"))]
    (into {"deps.edn" (pr-str {:paths ["src"]
                               :aliases {:test {:extra-paths ["test"] :main-opts ["-m" "poc-idp.unit-runner"]}
                                         :test-integration {:extra-paths ["test"]
                                                            :main-opts ["-m" "poc-idp.test-runner"]}
                                         :test-smtp-unit {:extra-paths ["test"]
                                                          :main-opts ["-m" "poc-idp.smtp-runner" (first smtp)]}}})
           "test/poc_idp/unit_runner.clj"
           (str "(ns poc-idp.unit-runner (:require [clojure.test :as test] " (requires unidade) "))\n"
                "(defn -main [] " (run unidade) ")")
           "test/poc_idp/test_runner.clj"
           (str "(ns poc-idp.test-runner (:require [clojure.test :as test] " (requires (concat integral foco instalacao)) "))\n"
                "(defn select-suite [args] (let [args (vec args)] (case args [\"--installation-admin-tests\"] (fn [] " (run instalacao) ") [\"--foco\"] (fn [] " (run foco) ") [] (fn [] " (run (concat integral instalacao)) ") nil)))\n"
                "(defn -main [& args] (if-let [suite (select-suite args)] (suite) (System/exit 2)))")}
          (for [n (concat unidade integral smtp foco soltos instalacao)]
            [(str "test/" (source-path n) ".clj")
             (str "(ns " n " (:require [clojure.test :as test]))\n(test/deftest um (test/is true))")]))))

(def ^:private listas {:unidade ["poc-idp.a-test"] :integral ["poc-idp.b-test"] :smtp ["poc-idp.smtp-test"]
                       :instalacao ["poc-idp.installation-admin-test"]})

(def fixtures
  "nome -> [arquivos substituídos, regras violadas esperadas]"
  {"valido" [{} #{}]
   "clj-no-limite" [{"src/app/limite.clj" (.repeat "; linha\r\n" 1000)} #{}]
   "clj-acima" [{"test/app/limite.clj" (str (.repeat "\n" 1000) "; fim")} #{:tamanho-clj}]
   "clj-acima-src" [{"src/app/limite.clj" (.repeat "; linha\n" 1001)} #{:tamanho-clj}]
   "metricas" [{"src/app/store.clj" "(ns app.store (:require [app.rules :as rules]))\n(defn- clean [x] (rules/valid? x))\n(defn save! [x] (clean x))\n(defn extra [] :ok)"} #{}]
   "jdbc-http" [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [next.jdbc :as store]))\n(defn- lookup [ds q] (store/execute-one! ds q))"} #{:entrada-jdbc}]
   "jdbc-cli" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli (:import [java.sql DriverManager]))\n(defn execute [url] (DriverManager/getConnection url))"} #{:entrada-jdbc}]
   "sql-http" [{"src/poc_idp/server.clj" "(ns poc-idp.server)\n(def query \"  select id from realms\")"} #{:entrada-sql}]
   "sql-helper-http" [{"src/poc_idp/server/pages.clj" "(ns poc-idp.server.pages)\n(def query \"INSERT INTO realms VALUES (?)\")"} #{:entrada-sql}]
   "sql-cli" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli)\n(def query \"DELETE FROM realms\")"} #{:entrada-sql}]
   "dependencia-invertida" [{"src/poc_idp/queries.clj" "(ns poc-idp.queries (:require [poc-idp.server]))"} #{:dependencia-invertida}]
   "entrada-sem-sql"
   [{"src/poc_idp/cli.clj" "(ns poc-idp.cli (:require [poc-idp.server :as server]))\n(defn serve [] (server/start!))"
     "src/poc_idp/server.clj" "(ns poc-idp.server (:require [app.store :as store]) (:import [java.sql SQLException]))\n;; SELECT id FROM realms\n(defn start! [] :ok)\n(defn handler [ds data] (try (store/save! ds data) (catch SQLException _ :unavailable)))"}
    #{}]
   "ciclo" [{"src/app/rules.clj" "(ns app.rules (:require [app.store]))\n(defn valid? [s] s)"} #{:ciclo}]
   "pura-adaptador-transitivo" [{"src/app/rules.clj" "(ns app.rules (:require [next.jdbc :as jdbc]))\n(defn- lookup [s] (jdbc/execute! nil [s]))\n(defn valid? [s] (lookup s))"}
                                #{:regra-pura-alcanca-adaptador}]
   "pura-ring-indireto" [{"src/app/rules.clj" "(ns app.rules (:require [app.render :as render]))\n(defn valid? [s] (render/page s))"
                          "src/app/render.clj" "(ns app.render (:require [ring.util.response :as response]))\n(defn page [s] (response/response s))"}
                         #{:regra-pura-alcanca-adaptador}]
   "pura-ambiente" [{"src/app/rules.clj" "(ns app.rules)\n(defn valid? [s] (= s (System/getenv \"X\")))"} #{:regra-pura-alcanca-adaptador}]
   "pura-ausente" [{"src/app/rules.clj" "(ns app.rules)\n(defn other [s] s)"
                    "src/app/store.clj" "(ns app.store)"}
                   #{:regra-pura-ausente}]
   "unidade-carrega-sql" [{"test/poc_idp/unit_runner.clj" "(ns poc-idp.unit-runner (:require [poc-idp.test-runner]))"} #{:entrada-cruzada :unidade-usa-banco}]
   "unidade-com-testcontainers" [{"deps.edn" (pr-str '{:paths ["src"]
                                                       :deps {org.testcontainers/testcontainers-postgresql {:mvn/version "0"}}
                                                       :aliases {:test {:extra-paths ["test"] :main-opts ["-m" "poc-idp.unit-runner"]}
                                                                 :test-integration {:extra-paths ["test"] :main-opts ["-m" "poc-idp.test-runner"]}}})}
                                 #{:entrada-dependencia}]
   "sql-le-e2e" [{"test/poc_idp/test_runner.clj" "(ns poc-idp.test-runner)\n(defn -main [] (slurp \"test/e2e/grants.sql\"))"} #{:entrada-e2e}]
   "sql-carrega-navegador" [{"test/poc_idp/test_runner.clj" "(ns poc-idp.test-runner (:require [poc-idp.browser-fixture]))"} #{:entrada-cruzada}]
   "simbolo-proibido-indireto" [{"src/app/install.clj" "(ns app.install)\n(defn start! [] :started)"
                                 "src/app/web.clj" "(ns app.web (:require [app.install :as install]))\n(defn helper [] (install/start!))\n(defn handler [] (helper))"}
                                #{:simbolo-proibido-alcancado}]
   "simbolo-permitido" [{"src/app/auth.clj" "(ns app.auth)\n(defn login! [] :ok)"
                         "src/app/web.clj" "(ns app.web (:require [app.auth :as auth]))\n(defn handler [] (auth/login!))"}
                        #{}]
   "http-five-paths-positive" [{} #{}]
   "http-operator-write-direct" [(server-fixture "" "" "(auth/operator-write!)") #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.auth/operator-write!"]}]
   "http-operator-write-indirect" [(server-fixture "" "(defn- helper [] (auth/operator-write!))" "(helper)")
                                   #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.auth/operator-write!"]}]
   "http-set-user-active-direct" [(server-fixture "" "" "(auth/set-user-active!)") #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.auth/set-user-active!"]}]
   "http-set-user-active-indirect" [(server-fixture "" "(defn- helper [] (auth/set-user-active!))" "(helper)")
                                    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.auth/set-user-active!"]}]
   "http-realm-set-active-direct" [(server-fixture "[poc-idp.realms :as realms]" "" "(realms/set-active!)")
                                   #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.realms/set-active!"]}]
   "http-realm-set-active-indirect" [(server-fixture "[poc-idp.realms :as realms]" "(defn- helper [] (realms/set-active!))" "(helper)")
                                     #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/helper -> poc-idp.realms/set-active!"]}]
   "cli-e-serve-permitidos"
   [{"src/app/auth.clj" "(ns app.auth)\n(defn operator-write! [] :ok)\n(defn set-user-active! [] :ok)\n(defn delegated-write! [] :ok)"
     "src/app/realms.clj" "(ns app.realms)\n(defn set-active! [] :ok)"
     "src/app/web.clj" "(ns app.web (:require [app.auth :as auth]))\n(defn handler [] (auth/delegated-write!))"
     "src/app/server.clj" "(ns app.server (:require [app.web :as web]))\n(defn start! [] (web/handler))"
     "src/app/cli.clj" "(ns app.cli (:require [app.auth :as auth] [app.realms :as realms] [app.server :as server]))\n(defn execute [] [(auth/operator-write!) (auth/set-user-active!) (realms/set-active!)])\n(defn main [] (server/start!))"}
    #{}]
   "endpoint-cross-direct"
   [{"src/poc_idp/server/introspection_endpoint.clj" "(ns poc-idp.server.introspection-endpoint (:require [poc-idp.server.token-endpoint :as token]))\n(defn serve [] (token/serve))"
     "src/poc_idp/server/token_endpoint.clj" "(ns poc-idp.server.token-endpoint)\n(defn serve [] :ok)"}
    #{:endpoint-dependency}]
   "endpoint-cross-indirect"
   [{"src/poc_idp/server/token_endpoint.clj" "(ns poc-idp.server.token-endpoint (:require [poc-idp.server.shared :as shared]))\n(defn serve [] (shared/bridge))"
     "src/poc_idp/server/shared.clj" "(ns poc-idp.server.shared (:require [poc-idp.server.userinfo-endpoint :as userinfo]))\n(defn bridge [] (userinfo/serve))"
     "src/poc_idp/server/userinfo_endpoint.clj" "(ns poc-idp.server.userinfo-endpoint)\n(defn serve [] :ok)"} #{:endpoint-dependency}]
   "endpoint-reaches-jetty"
   [{"src/poc_idp/server/token_endpoint.clj" "(ns poc-idp.server.token-endpoint (:require [poc-idp.server.jetty :as jetty]))\n(defn serve [handler] (jetty/start! handler))"
     "src/poc_idp/server/jetty.clj" "(ns poc-idp.server.jetty)\n(defn start! [handler] (handler {}))"} #{:endpoint-reaches-jetty}]
   "endpoint-shared-positive"
   [{"src/poc_idp/server/token_endpoint.clj" "(ns poc-idp.server.token-endpoint (:require [poc-idp.server.shared :as shared]))\n(defn serve [] (shared/check))"
     "src/poc_idp/server/userinfo_endpoint.clj" "(ns poc-idp.server.userinfo-endpoint (:require [poc-idp.server.shared :as shared]))\n(defn serve [] (shared/check))"
     "src/poc_idp/server/shared.clj" "(ns poc-idp.server.shared)\n(defn check [] :ok)"} #{}]
   "jetty-direct" [{"src/poc_idp/server/handler.clj" "(ns poc-idp.server.handler (:require [ring.adapter.jetty :as jetty]))\n(defn start [h] (jetty/run-jetty h {}))"}
                   #{:jetty-outside-adapter}]
   "jetty-adapter-positive"
   [{"src/poc_idp/server/jetty.clj" "(ns poc-idp.server.jetty (:require [ring.adapter.jetty :as jetty]) (:import [org.eclipse.jetty.server Server] [jakarta.servlet Servlet]))\n(defn start [h] (jetty/run-jetty h {}))"}
    #{}]
   "handler-routes-positive"
   [{"src/poc_idp/server.clj" "(ns poc-idp.server (:require [poc-idp.server.routes :as routes]))\n(defn handler [request] (routes/recognize-request request))"
     "src/poc_idp/server/routes.clj" "(ns poc-idp.server.routes)\n(defn recognize-request [request] request)"} #{}]
   "handler-routes-missing" [{"src/poc_idp/server.clj" "(ns poc-idp.server)\n(defn handler [request] request)"
                              "src/poc_idp/server/routes.clj" "(ns poc-idp.server.routes)\n(defn recognize-request [request] request)"}
                             #{:routes-unreachable}]
   "introspection-reach-positive" [(decision-fixture ["verify-token" "matches-issuance?"] ["verify-token" "matches-issuance?"]) #{}]
   "cli-admin-renamed" [(update (cli-fixture cli-admin-required) "src/poc_idp/cli.clj"
                                str/replace "create-confidential!" "create-confidential-renamed!")
                        #{:simbolo-permitido-ausente}]
   "issuance-pure"
   [{"src/poc_idp/oauth/introspection_token.clj" "(ns poc-idp.oauth.introspection-token (:require [next.jdbc :as jdbc]))\n(defn matches-issuance? [] (jdbc/execute! nil []))"}
    #{:regra-pura-alcanca-adaptador}]
   "introspect-sem-verify-token" [(decision-fixture ["matches-issuance?"] ["verify-token" "matches-issuance?"])
                                  #{[:simbolo-permitido-ausente "poc-idp.oauth.introspection/introspect! não alcança poc-idp.oauth.introspection-token/verify-token"]}]
   "introspect-sem-matches-issuance" [(decision-fixture ["verify-token"] ["verify-token" "matches-issuance?"])
                                      #{[:simbolo-permitido-ausente "poc-idp.oauth.introspection/introspect! não alcança poc-idp.oauth.introspection-token/matches-issuance?"]}]
   "userinfo-sem-verify-token" [(decision-fixture ["verify-token" "matches-issuance?"] ["matches-issuance?"])
                                #{[:simbolo-permitido-ausente "poc-idp.oauth.userinfo/userinfo! não alcança poc-idp.oauth.introspection-token/verify-token"]}]
   "userinfo-sem-matches-issuance" [(decision-fixture ["verify-token" "matches-issuance?"] ["verify-token"])
                                    #{[:simbolo-permitido-ausente "poc-idp.oauth.userinfo/userinfo! não alcança poc-idp.oauth.introspection-token/matches-issuance?"]}]
   "cli-admin-completa" [(cli-fixture cli-admin-required) #{}]
   "cli-admin-ausente"
   [(cli-fixture ['poc-idp.server/handler])
    #{[:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.auth/operator-write!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.auth/set-user-active!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.realms/set-active!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.auth/provision!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.migrations/migrate!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.clients/create-confidential!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.clients/add-credential!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.clients/list-credentials"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.clients/retire-credential!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.introspection-credentials/add-credential!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.introspection-credentials/list-credentials"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.introspection-credentials/retire-credential!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.resources/add-scope!"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.resources/set-client-scopes!"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.resources/get-client-scopes"] [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.resources/get-client-refresh"]
      [:simbolo-permitido-ausente "poc-idp.cli/execute não alcança poc-idp.resources/set-client-refresh!"] [:simbolo-proibido-alcancado "poc-idp.cli/execute -> poc-idp.server/handler"]}]
   "http-admin-por-alias"
   [(http-por-alias)
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.auth/provision!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.migrations/migrate!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.clients/create-confidential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.clients/add-credential!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.clients/list-credentials"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.clients/retire-credential!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.introspection-credentials/add-credential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.introspection-credentials/list-credentials"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.introspection-credentials/retire-credential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.resources/add-scope!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.resources/set-client-scopes!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.resources/get-client-scopes"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.resources/get-client-refresh"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.resources/set-client-refresh!"]}]
   "http-admin-por-injecao"
   [(http-por-injecao)
    #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.auth/provision!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.migrations/migrate!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.clients/create-confidential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.clients/add-credential!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.clients/list-credentials"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.clients/retire-credential!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.introspection-credentials/add-credential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.introspection-credentials/list-credentials"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.introspection-credentials/retire-credential!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.resources/add-scope!"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.resources/set-client-scopes!"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.resources/get-client-scopes"]
      [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.resources/get-client-refresh"] [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/dependencias -> poc-idp.resources/set-client-refresh!"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.auth/provision! como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.migrations/migrate! como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.clients/create-confidential! como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.clients/add-credential! como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.clients/list-credentials como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.clients/retire-credential! como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.introspection-credentials/add-credential! como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.introspection-credentials/list-credentials como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.introspection-credentials/retire-credential! como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.resources/add-scope! como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.resources/set-client-scopes! como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.resources/get-client-scopes como valor"]
      [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.resources/get-client-refresh como valor"] [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.resources/set-client-refresh! como valor"]}]
   "http-indireto-por-endpoint" [(merge (server-fixture "[poc-idp.server.admin-endpoint :as admin]" "" "(admin/handle)")
                                        (stub "poc-idp.clients" "add-credential!")
                                        {"src/poc_idp/server/admin_endpoint.clj"
                                         "(ns poc-idp.server.admin-endpoint (:require [poc-idp.clients :as c]))\n(defn handle [] (c/add-credential!))"})
                                 #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server.admin-endpoint/handle -> poc-idp.clients/add-credential!"]}]
   "http-indireto-por-dominio" [(merge (server-fixture "[app.servico :as servico]" "" "(servico/executar)")
                                       (stub "poc-idp.resources" "set-client-scopes!")
                                       {"src/app/servico.clj"
                                        "(ns app.servico (:require [poc-idp.resources :as r]))\n(defn executar [] (r/set-client-scopes!))"})
                                #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> app.servico/executar -> poc-idp.resources/set-client-scopes!"]}]
   "http-referencia-em-forma-de-topo" [(merge (server-fixture "[poc-idp.clients :as c]" "(def registro (atom []))\n(swap! registro conj c/add-credential!)" "")
                                              (stub "poc-idp.clients" "add-credential!"))
                                       #{[:simbolo-proibido-alcancado "poc-idp.server referencia poc-idp.clients/add-credential!"]
                                         [:operacao-administrativa-como-valor "poc-idp.server passa poc-idp.clients/add-credential! como valor"]}]
   "http-chamada-em-defmethod" [(merge (server-fixture "[poc-idp.clients :as c]" "(defmulti agir identity)\n(defmethod agir :x [_] (c/add-credential!))" "")
                                       (stub "poc-idp.clients" "add-credential!"))
                                #{[:simbolo-proibido-alcancado "poc-idp.server referencia poc-idp.clients/add-credential!"]}]
   "http-recebe-operacao-da-cli" [(merge (stub "poc-idp.clients" "add-credential!")
                                         {"src/poc_idp/server.clj"
                                          (str "(ns poc-idp.server (:require [poc-idp.auth :as auth]))\n(defn start! [] :ok)\n"
                                               "(defn handler [& [op]] [" handler-calls " (when op (op))])")
                                          "src/poc_idp/cli.clj"
                                          "(ns poc-idp.cli (:require [poc-idp.clients :as c] [poc-idp.server :as s]))\n(defn serve [] (s/handler c/add-credential!))"})
                                  #{[:operacao-administrativa-como-valor "poc-idp.cli passa poc-idp.clients/add-credential! como valor"]}]
   "http-admin-sem-require" [(server-fixture "" "" "(poc-idp.clients/add-credential!)") #{[:namespace-sem-require "src/poc_idp/server.clj usa poc-idp.clients sem require"]}]
   "http-delegacao-legitima"
   [(merge (server-fixture "[poc-idp.server.admin-endpoint :as admin]" "" "(admin/handle {:escrever auth/delegated-write!})")
           {"src/poc_idp/server/admin_endpoint.clj"
            "(ns poc-idp.server.admin-endpoint (:require [poc-idp.auth :as auth]))\n(defn handle [{:keys [escrever]}] [(escrever) (auth/delegated-list)])"
            "src/poc_idp/auth.clj"
            "(ns poc-idp.auth)\n(defn authenticate! [] :ok)\n(defn login-session! [] :ok)\n(defn delegated-get [] :ok)\n(defn delegated-list [] :ok)\n(defn- write-account! [] :ok)\n(defn delegated-write! [] (write-account!))\n(defn lock-realm! [] :ok)"})
    #{}]
   "http-sem-caminhos-exigidos" [{"src/poc_idp/server.clj" "(ns poc-idp.server)\n(defn handler [] :nada)"}
                                 #{[:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/authenticate!"]
                                   [:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/login-session!"]
                                   [:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/delegated-get"]
                                   [:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/delegated-list"]
                                   [:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/delegated-write!"]
                                   [:simbolo-permitido-ausente "poc-idp.server/handler não alcança poc-idp.auth/lock-realm!"]}]
   "http-alcanca-entradas-de-processo" [(merge (server-fixture "[poc-idp.cli :as cli]" "(defn stop! [] :ok)\n(defn join! [] :ok)"
                                                               "(start!) (stop!) (join!) (cli/execute) (cli/-main)")
                                               (stub "poc-idp.cli" "execute" "-main"))
                                        #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/start!"]
                                          [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/stop!"]
                                          [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/join!"]
                                          [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.cli/execute"]
                                          [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.cli/-main"]}]
   "main-completo" [{"src/poc_idp/cli.clj"
                     "(ns poc-idp.cli (:require [poc-idp.auth :as auth] [poc-idp.server :as s]))\n(defn -main [] [(s/start!) (s/stop!) (s/join!) (auth/delegated-write!)])"
                     "src/poc_idp/server.clj"
                     "(ns poc-idp.server (:require [poc-idp.server.jetty :as j]))\n(defn start! [] (j/serve))\n(defn stop! [] (j/stop!))\n(defn join! [] (j/join!))"
                     "src/poc_idp/server/jetty.clj"
                     "(ns poc-idp.server.jetty)\n(defn serve [] :ok)\n(defn stop! [] :ok)\n(defn join! [] :ok)"}
                    #{}]
   "main-sem-chamadas" [{"src/poc_idp/cli.clj" "(ns poc-idp.cli)\n(defn -main [] :nada)"}
                        #{[:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server/start!"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server/stop!"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server/join!"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.auth/delegated-write!"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server.jetty/serve"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server.jetty/stop!"]
                          [:simbolo-permitido-ausente "poc-idp.cli/-main não alcança poc-idp.server.jetty/join!"]}]
   "servlet-fora-do-adaptador" [{"src/poc_idp/server/token_endpoint.clj"
                                 "(ns poc-idp.server.token-endpoint (:import [jakarta.servlet.http HttpServletRequest]))\n(defn serve [^HttpServletRequest r] (.getMethod r))"}
                                #{[:jetty-outside-adapter "poc-idp.server.token-endpoint -> jakarta.servlet.http.HttpServletRequest"]}]
   "jetty-classe-fora-do-adaptador" [{"src/app/web.clj" "(ns app.web)\n(defn parar [s] (.stop ^org.eclipse.jetty.server.Server s))"}
                                     #{[:jetty-outside-adapter "app.web -> org.eclipse.jetty.server.Server"]}]
   "jetty-sem-require" [{"src/app/web.clj" "(ns app.web)\n(defn subir [h] (ring.adapter.jetty/run-jetty h {}))"}
                        #{[:namespace-sem-require "src/app/web.clj usa ring.adapter.jetty sem require"]}]
   "routes-depende-de-endpoint" [(merge (stub "poc-idp.server.token-endpoint" "serve")
                                        {"src/poc_idp/server/routes.clj"
                                         "(ns poc-idp.server.routes (:require [poc-idp.server.token-endpoint :as t]))\n(defn recognize [] (t/serve))"})
                                 #{[:routes-nao-neutro "poc-idp.server.routes -> poc-idp.server.token-endpoint"]}]
   "routes-usa-jdbc" [{"src/poc_idp/server/routes.clj"
                       "(ns poc-idp.server.routes (:require [next.jdbc :as jdbc]))\n(defn recognize [ds] (jdbc/execute! ds []))"}
                      #{[:routes-nao-neutro "poc-idp.server.routes -> next.jdbc"]
                        [:entrada-jdbc "poc-idp.server.routes -> next.jdbc"]}]
   "registro-completo" [(registry-fixture listas) #{}]
   "registro-fora-das-listas" [(registry-fixture (assoc listas :soltos ["poc-idp.c-test"])) #{[:registro-de-testes "poc-idp.c-test tem deftest e está fora das listas"]}]
   "registro-so-no-foco" [(registry-fixture (assoc listas :foco ["poc-idp.c-test"])) #{[:registro-de-testes "poc-idp.c-test tem deftest e está fora das listas"]}]
   "registro-smtp-na-unidade" [(registry-fixture (assoc listas :unidade ["poc-idp.a-test" "poc-idp.smtp-test"]))
                               #{[:registro-de-testes "poc-idp.smtp-test está em SMTP e unidade"]}]
   "registro-sem-deftest" [(assoc (registry-fixture listas) "test/poc_idp/b_test.clj" "(ns poc-idp.b-test)")
                           #{[:registro-de-testes "poc-idp.b-test está na lista integral sem deftest"]}]
   "http-alcanca-ciclo-do-jetty" [(merge (server-fixture "[poc-idp.server.jetty :as jetty]" "(defn- parar [] (jetty/stop!))"
                                                         "(jetty/serve) (parar) (jetty/join!)")
                                         (stub "poc-idp.server.jetty" "serve" "stop!" "join!"))
                                  #{[:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server.jetty/serve"]
                                    [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server/parar -> poc-idp.server.jetty/stop!"]
                                    [:simbolo-proibido-alcancado "poc-idp.server/handler -> poc-idp.server.jetty/join!"]
                                    [:ciclo-de-vida-do-jetty "poc-idp.server/handler cita poc-idp.server.jetty/serve"]
                                    [:ciclo-de-vida-do-jetty "poc-idp.server/parar cita poc-idp.server.jetty/stop!"]
                                    [:ciclo-de-vida-do-jetty "poc-idp.server/handler cita poc-idp.server.jetty/join!"]}]
   "ciclo-do-jetty-em-defmethod" [(merge (stub "poc-idp.server.jetty" "stop!")
                                         (server-source "poc-idp.server.jetty :as j" "(defmulti agir identity)\n(defmethod agir :x [_] (j/stop!))"))
                                  #{[:ciclo-de-vida-do-jetty "poc-idp.server cita poc-idp.server.jetty/stop!"]}]
   "ciclo-do-jetty-como-valor" [(merge (stub "poc-idp.server.jetty" "stop!")
                                       (server-source "poc-idp.server.jetty :as j" "(defn handler [f] f)\n(defn start! [] (handler j/stop!))"))
                                #{[:ciclo-de-vida-do-jetty "poc-idp.server/start! cita poc-idp.server.jetty/stop!"]}]
   "handler-routes-so-por-jetty" [(merge (stub "poc-idp.server.routes" "recognize")
                                         (server-source "poc-idp.server.jetty :as j" "(defn handler [r] r)\n(defn start! [] (j/serve handler))")
                                         {"src/poc_idp/server/jetty.clj"
                                          "(ns poc-idp.server.jetty (:require [poc-idp.server.routes :as r]))\n(defn serve [h] [h (r/recognize)])"})
                                  #{[:routes-unreachable "poc-idp.server/handler não usa poc-idp.server.routes"]}]
   "handler-routes-import-sem-uso" [(routes-fixture "(defn handler [r] r)") #{[:routes-unreachable "poc-idp.server/handler não usa poc-idp.server.routes"]}]
   "handler-routes-fora-do-handler" [(routes-fixture "(defn handler [r] r)\n(defn start! [] (routes/recognize))")
                                     #{[:routes-unreachable "poc-idp.server/handler não usa poc-idp.server.routes"]}]
   "handler-routes-por-auxiliar" [(routes-fixture "(defn- rota [] (routes/recognize))\n(defn handler [] (rota))") #{}]
   "routes-com-io" [{"src/poc_idp/server/routes.clj"
                     "(ns poc-idp.server.routes)\n(defn recognize [x] (println x) (run! prn [x]) (print x) (spit x (slurp x)) (read-line))"}
                    #{[:routes-nao-neutro "poc-idp.server.routes -> clojure.core/println"]
                      [:routes-nao-neutro "poc-idp.server.routes -> clojure.core/prn"]
                      [:routes-nao-neutro "poc-idp.server.routes -> clojure.core/print"]
                      [:routes-nao-neutro "poc-idp.server.routes -> clojure.core/spit"]
                      [:routes-nao-neutro "poc-idp.server.routes -> clojure.core/slurp"]
                      [:routes-nao-neutro "poc-idp.server.routes -> clojure.core/read-line"]}]
   "routes-com-core-puro" [{"src/poc_idp/server/routes.clj" "(ns poc-idp.server.routes)\n(defn recognize [r] (str (get r :uri)))"} #{}]
   "http-wrapper-injetado" [(injector-fixture "(defn- adicionar [] (c/add-credential!))\n(defn serve [] (s/handler adicionar))")
                            #{[:operacao-administrativa-injetada "poc-idp.cli entrega poc-idp.cli/adicionar a poc-idp.server/handler"]}]
   "http-wrapper-em-mapa-injetado" [(injector-fixture
                                     "(defn- adicionar [] (c/add-credential!))\n(def operacoes {:op adicionar})\n(defn serve [] (s/handler operacoes))")
                                    #{[:operacao-administrativa-injetada "poc-idp.cli entrega poc-idp.cli/operacoes a poc-idp.server/handler"]}]
   "http-wrapper-anonimo-injetado" [(injector-fixture "(defn serve [] (s/handler (fn [] (c/add-credential!))))")
                                    #{[:operacao-administrativa-injetada "poc-idp.cli entrega poc-idp.clients/add-credential! a poc-idp.server/handler"]}]
   "http-wrapper-de-uso-legitimo"
   [{"src/poc_idp/cli.clj"
     "(ns poc-idp.cli (:require [poc-idp.auth :as auth] [poc-idp.server :as s]))\n(defn- provisionar [] (auth/provision!))\n(def comandos {\"provision\" provisionar})\n(defn -main [c] ((comandos c)) (s/start! auth/delegated-write!))"}
    #{}]})

(defn- fixture-options
  "Cada exemplo usa as regras reais que pretende proteger, escolhidas pelo prefixo do nome."
  [name]
  (let [rule (fn [start] (first (filter #(= start (:root %)) project-symbol-rules)))
        prefix? (fn [& prefixes] (some #(str/starts-with? name %) prefixes))]
    {:routes? (prefix? "handler-routes-")
     :pure-rules (if (= name "issuance-pure")
                   (filter #{'poc-idp.oauth.introspection-token/matches-issuance?} project-pure-rules)
                   '[app.rules/valid?])
     :symbol-rules
     (cond
       (prefix? "http-") [(rule 'poc-idp.server/handler)]
       (prefix? "cli-sem-" "cli-admin-") [(rule 'poc-idp.cli/execute)]
       (prefix? "main-") [(rule 'poc-idp.cli/-main)]
       (prefix? "introspect" "userinfo-") [(rule 'poc-idp.oauth.introspection/introspect!)
                                           (rule 'poc-idp.oauth.userinfo/userinfo!)]
       (= name "simbolo-proibido-indireto") [{:root 'app.web/handler :require #{}
                                              :forbid '#{app.install/start!}}]
       (= name "simbolo-permitido") [{:root 'app.web/handler :require '#{app.auth/login!} :forbid #{}}]
       (= name "cli-e-serve-permitidos")
       [{:root 'app.cli/execute
         :require '#{app.auth/operator-write! app.auth/set-user-active! app.realms/set-active!}
         :forbid #{}}
        {:root 'app.cli/main :require '#{app.auth/delegated-write!} :forbid #{}}]
       :else [])}))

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
        (check dir (fixture-options name)))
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
                            actual (if (some vector? expected)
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
       (nil? command) (report (check "." {:pure-rules project-pure-rules :routes? true}))
       (and (= "--metrics" command) (nil? argument)) (print-metrics ".")
       (= "--self-test" command) (self-test)
       (and (= "--fixture" command) (fixtures argument)) (report (check-fixture argument))
       (and (= "--only-src" command) argument)
       (do (println "Somente src: entradas de regressão e deps.edn NÃO avaliados.")
           (report (check argument {:pure-rules project-pure-rules :only-src? true :routes? true})))
       :else (do (println "uso: aptidao.sh [--metrics | --self-test | --fixture <nome> | --only-src <raiz>]") 2))
     (catch Exception e
       (println "ERRO de análise:" (ex-message e))
       2))))

(apply -main *command-line-args*)
