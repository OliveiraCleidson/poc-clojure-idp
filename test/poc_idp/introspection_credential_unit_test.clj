(ns poc-idp.introspection-credential-unit-test
  "CLI e adaptador das credenciais de introspecção, com JDBC falso. Arquivos só em diretório temporário próprio.
  As conferências sobre um segredo são booleanas: uma falha não o imprime."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :refer [child code present? with-private-directory]]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.introspection-credentials :as introspection])
  (:import [java.nio.file Files]
           [java.sql SQLException]
           [java.util Arrays UUID]
           [javax.sql DataSource]))

(def ^:private zero "00000000-0000-0000-0000-000000000000")
(def ^:private realm #uuid "11111111-1111-4111-8111-111111111111")
(def ^:private api #uuid "22222222-2222-4222-8222-222222222222")
(def ^:private issued #uuid "33333333-3333-4333-8333-333333333333")
(def ^:private data-source (reify DataSource))

(defn- with-database
  "Executa operation sobre um banco falso. :steps é a ordem dos passos, :params o que a função do banco recebeu e
  :queries o texto de todo SQL enviado."
  [{:keys [inactive missing exposure answer stored commit-error] :or {answer "ok"}} operation]
  (let [steps (atom [])
        params (atom nil)
        queries (atom [])
        step! #(swap! steps conj %)]
    (with-redefs [jdbc/transact (fn [_ body options]
                                  (step! (:isolation options))
                                  (let [result (body ::tx)]
                                    (step! :commit)
                                    (when commit-error (throw commit-error))
                                    result))
                  auth/lock-realm! (fn [_ _] (step! :lock))
                  db/require-operator! (fn [_] (step! :operator))
                  db/parameter-exposure (fn [_] (step! :log-guard) exposure)
                  jdbc/execute-one! (fn [_ [sql & values] & _]
                                      (swap! queries conj sql)
                                      (cond
                                        (str/includes? sql "FROM public.realms")
                                        (do (step! :realm) (when-not inactive {:id realm}))
                                        (str/includes? sql "FROM public.api_resources")
                                        (do (step! :resource) (when-not missing {:id api}))
                                        (str/includes? sql "idp_api.")
                                        (do (step! (keyword (re-find #"(?:add|retire)(?=_oauth)" sql)))
                                            (reset! params (vec values))
                                            {:status answer})
                                        :else (do (step! :reread) (when stored (stored @params)))))
                  jdbc/execute! (fn [_ [sql] & _]
                                  (swap! queries conj sql)
                                  (step! :list)
                                  [])]
      (let [[result failure] (try [(operation) nil]
                                  (catch clojure.lang.ExceptionInfo exception [nil (ex-data exception)]))]
        {:steps @steps :params @params :queries @queries :result result :failure failure}))))

(defn- added-row [[_ _ credential-id _ correlation]]
  {:id credential-id :correlation correlation :retired_at nil})

(defn- retired-row [[_ _ credential-id correlation]]
  {:id credential-id :retired_at "agora" :retire_correlation correlation})

(defn- add! [target]
  #(introspection/add-credential! data-source (str realm) (str api) (str target)))

(defn- list! []
  (introspection/list-credentials data-source (str realm) (str api)))

(defn- retire! []
  (introspection/retire-credential! data-source (str realm) (str api) (str issued)))

(deftest issuance-sends-only-the-digest-and-delivers-the-secret
  (with-private-directory
    (fn [directory]
      (let [target (child directory "segredo")
            {:keys [steps params queries result failure]} (with-database {:stored added-row} (add! target))
            secret (Files/readString target)]
        (is (nil? failure))
        (is (= [:read-committed :lock :operator :realm :resource :log-guard :add :reread :commit] steps))
        (is (= [realm api] (vec (take 2 params))))
        (is (true? (Arrays/equals ^bytes (client-secret/digest secret) ^bytes (nth params 3))))
        (is (= (str target) (:secret_file result)))
        (is (false? (str/includes? (pr-str result params queries) secret)))
        (is (not-any? #(str/includes? % "secret_hash") queries))))))

(deftest issuance-refusals-create-no-file
  (with-private-directory
    (fn [directory]
      (let [target (child directory "segredo")
            before-guard [:read-committed :lock :operator :realm]]
        (testing "recusa antes de enviar o verificador"
          (doseq [[options expected steps] [[{:inactive true} :introspection-realm-unavailable before-guard]
                                            [{:missing true} :catalog-not-found (conj before-guard :resource)]
                                            [{:exposure :parameter-logging} :unsafe-operator-logging
                                             (conj before-guard :resource :log-guard)]]]
            (let [outcome (with-database options (add! target))]
              (is (= expected (:code (:failure outcome))))
              (is (= steps (:steps outcome)))
              (is (nil? (:params outcome)))
              (is (false? (present? target))))))
        (testing "recusa do banco ou releitura divergente, sem commit nem entrega"
          (doseq [[options expected] [[{:answer "limit"} :introspection-credential-limit]
                                      [{:answer "not_found"} :catalog-not-found]
                                      [{} :unconfirmed-record]]]
            (let [outcome (with-database options (add! target))]
              (is (= expected (:code (:failure outcome))))
              (is (not-any? #{:commit} (:steps outcome)))
              (is (false? (present? target))))))))))

(deftest a-lost-commit-names-the-credential-and-is-not-repeated
  (with-private-directory
    (fn [directory]
      (let [target (child directory "segredo")
            {:keys [steps params failure]} (with-database {:stored added-row :commit-error (SQLException. "sintético")}
                                             (add! target))]
        (is (= {:code :introspection-add-unknown :credential (nth params 2)} failure))
        (is (= 1 (count (filter #{:add} steps))))
        (is (true? (present? target)) "o segredo já entregue não é apagado"))))
  (let [{:keys [steps failure]} (with-database {:stored retired-row :commit-error (SQLException. "sintético")} retire!)]
    (is (= {:code :introspection-retire-unknown :credential issued} failure))
    (is (= 1 (count (filter #{:retire} steps))))))

(deftest retirement-and-listing-work-on-an-inactive-realm
  (let [{:keys [steps params result]} (with-database {:inactive true :stored retired-row} retire!)]
    (is (= [:read-committed :lock :operator :resource :retire :reread :commit] steps))
    (is (= [realm api issued] (vec (butlast params))))
    (is (true? (:changed result)))
    (is (= (last params) (:correlation result))))
  (testing "a repetição publica a auditoria da primeira retirada"
    (let [first-correlation (UUID/randomUUID)
          kept {:id issued :retired_at "antes" :retire_correlation first-correlation}
          {:keys [result]} (with-database {:answer "unchanged" :stored (constantly kept)} retire!)]
      (is (false? (:changed result)))
      (is (= first-correlation (:correlation result)))))
  (is (= :catalog-not-found (:code (:failure (with-database {:answer "not_found"} retire!)))))
  (let [{:keys [steps queries result]} (with-database {:inactive true} list!)]
    (is (= [:read-committed :lock :operator :resource :list :commit] steps))
    (is (= {:realm_id realm :resource_id api :credentials [] :count 0} result))
    (is (not-any? #(str/includes? % "secret_hash") queries)))
  (is (= :catalog-not-found (:code (:failure (with-database {:missing true} list!))))))

(deftest a-wrapped-connection-is-refused
  (is (= :unsupported-connectable
         (code #(introspection/list-credentials ::ds (str realm) (str api))))))

(deftest commands-are-validated-before-the-database
  (doseq [[args expected] [[["resource" "add-introspection-credential" zero zero] :usage]
                           [["resource" "add-introspection-credential" "not-a-uuid" zero "/destino"] :invalid-uuid]
                           [["resource" "add-introspection-credential" zero "not-a-uuid" "/destino"] :invalid-uuid]
                           ;; O caminho não é UUID nem é lido antes do banco.
                           [["resource" "add-introspection-credential" zero zero "/destino"] :database]
                           [["resource" "add-introspection-credential" zero zero "/destino" "extra"] :usage]
                           [["resource" "list-introspection-credentials" zero] :usage]
                           [["resource" "list-introspection-credentials" zero "not-a-uuid"] :invalid-uuid]
                           [["resource" "list-introspection-credentials" zero zero] :database]
                           [["resource" "list-introspection-credentials" zero zero zero] :usage]
                           [["resource" "retire-introspection-credential" zero zero] :usage]
                           [["resource" "retire-introspection-credential" zero zero "not-a-uuid"] :invalid-uuid]
                           [["resource" "retire-introspection-credential" zero zero zero] :database]]]
    (with-redefs [db/datasource (fn [& _] (throw (ex-info "datasource reached" {:code :database})))]
      (is (= expected (code #(cli/execute args))) (str/join " " args)))))

(deftest each-command-reaches-the-introspection-adapter-as-operator
  (let [calls (atom [])
        record (fn [operation] (fn [& args] (swap! calls conj (into [operation] args)) {}))]
    (with-redefs [db/datasource (fn [purpose] purpose)
                  db/close! (fn [_] nil)
                  db/require-operator! (record :operator)
                  introspection/add-credential! (record :add)
                  introspection/list-credentials (record :list)
                  introspection/retire-credential! (record :retire)]
      (cli/execute ["resource" "add-introspection-credential" zero zero "/destino"])
      (cli/execute ["resource" "list-introspection-credentials" zero zero])
      (cli/execute ["resource" "retire-introspection-credential" zero zero zero]))
    (is (= [[:operator :admin] [:add :admin zero zero "/destino"]
            [:operator :admin] [:list :admin zero zero]
            [:operator :admin] [:retire :admin zero zero zero]]
           @calls))))

(deftest help-lists-the-commands-and-says-where-the-api-credential-is-used
  (doseq [text ["resource add-introspection-credential <realm-uuid> <recurso-uuid> <arquivo-novo>"
                "resource list-introspection-credentials <realm-uuid> <recurso-uuid>"
                "resource retire-introspection-credential <realm-uuid> <recurso-uuid> <credencial-uuid>"
                "A credencial de introspecção é da API e não serve como credencial de cliente."
                "A API a usa em POST /realms/<realm-uuid>/introspect."
                "O cliente confidencial usa outra credencial, em POST /realms/<realm-uuid>/token."]]
    (is (str/includes? cli/usage text) text))
  (is (false? (str/includes? cli/usage "não há consulta online"))))

(deftest refusals-have-stable-codes-and-commit-doubts-point-to-the-resource-commands
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
        public (fn [data] (error-info (ex-info "sintético" data)))]
    (is (= ["credential_limit" 4] ((juxt :code :exit) (public {:code :introspection-credential-limit}))))
    (doseq [internal [:introspection-add-unknown :introspection-retire-unknown]]
      (let [{:keys [code message exit]} (public {:code internal :credential issued})]
        (is (= ["commit_unknown" 5] [code exit]) internal)
        (is (true? (str/includes? message (str issued))) internal)
        (is (true? (str/includes? message "resource list-introspection-credentials")) internal)
        (is (false? (str/includes? message "client ")) internal)))))

(deftest an-unavailable-realm-is-reported-as-a-refused-registration
  (with-private-directory
    (fn [directory]
      (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
            public (fn [data] (error-info (ex-info "sintético" data)))
            {:keys [failure]} (with-database {:inactive true} (add! (child directory "segredo")))
            {:keys [code message exit]} (public failure)]
        (is (= ["realm_unavailable" 4] [code exit]))
        (is (true? (str/includes? message "a credencial de introspecção não foi cadastrada")))
        (is (false? (str/includes? message "autenticação")))
        (testing "a mensagem das demais operações não muda"
          (is (= {:code "realm_unavailable" :message "Realm desativado durante a autenticação." :exit 4}
                 (public {:code :realm-unavailable}))))))))

(deftest only-writes-publish-the-recorded-correlation-in-the-envelope
  (let [recorded (UUID/fromString "44444444-4444-4444-8444-444444444444")
        envelope (fn [args]
                   (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                                       (apply cli/-main args))))
                        "correlation"))]
    (is (= (str recorded) (envelope ["resource" "add-introspection-credential" zero zero "/destino"])))
    (is (= (str recorded) (envelope ["resource" "retire-introspection-credential" zero zero zero])))
    (is (false? (= (str recorded) (envelope ["resource" "list-introspection-credentials" zero zero]))))))
