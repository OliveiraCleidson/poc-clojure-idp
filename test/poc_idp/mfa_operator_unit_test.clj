(ns poc-idp.mfa-operator-unit-test
  "Comandos mfa authorize e mfa policy com dublês de banco e destino privado sintético. O token só entra em asserção como
  booleano, para uma falha não o imprimir."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.cli :as cli]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.mfa-enrollment :as enrollment])
  (:import [java.io IOException StringWriter]
           [java.nio.file Files Path]
           [java.sql SQLException]
           [java.time Instant]
           [java.util UUID]))

(def ^:private realm (UUID/randomUUID))
(def ^:private user (UUID/randomUUID))
(def ^:private expires (Instant/parse "2030-01-01T00:15:00Z"))
(def ^:private third-party "conteudo de terceiro")

(def ^:private failure-report (ns-resolve 'poc-idp.cli 'failure-report))

(defn- command [purpose target]
  ["mfa" "authorize" (str realm) (str user) purpose (str target)])

(defn- issued [token]
  (constantly {:status :ok :authorization token :expires-at expires}))

(defn- run
  "Executa call com o banco trocado. `answer` é o que o adaptador devolve ou lança."
  [journal answer call]
  (with-redefs [db/datasource (fn [purpose] (swap! journal conj [:open purpose]) ::source)
                db/require-operator! (fn [ds] (swap! journal conj [:operator ds]) true)
                db/close! (fn [ds] (swap! journal conj [:close ds]))
                enrollment/authorize! (fn [& arguments]
                                        (swap! journal conj [:authorize (vec arguments)])
                                        (answer))]
    (call)))

(defn- calls [journal]
  (mapv first @journal))

(defn- sent
  "Argumentos das chamadas ao adaptador."
  [journal]
  (for [[kind arguments] @journal :when (= :authorize kind)]
    arguments))

(defn- failure [arguments]
  (try (cli/execute arguments) nil
       (catch clojure.lang.ExceptionInfo exception exception)))

(defn- text [^Path path]
  (Files/readString path))

(defn- same-failure?
  "A falha leva exatamente código, correlação, estado e validade, sem causa."
  [exception expected]
  (and (= expected (ex-data exception)) (nil? (ex-cause exception))))

(deftest the-token-goes-only-to-a-new-private-file
  (files/with-private-directory
    (fn [directory]
      (let [journal (atom [])
            token (client-secret/generate)
            target (files/child directory "autorizacao")
            output (with-out-str
                     (run journal (issued token) #(apply cli/-main (command "enrollment" target))))
            published (json/read-str output)
            data (get published "data")
            [[source sent-realm sent-user purpose correlation]] (sent journal)]
        (is (= [:open :operator :authorize :close] (calls journal)))
        (is (= :admin (second (first @journal))))
        (is (= [::source realm user :enrollment] [source sent-realm sent-user purpose]))
        (is (true? (= token (text target))) "o arquivo tem só o token")
        (is (= "rw-------" (files/permissions target)))
        (is (true? (get published "ok")))
        (is (= (str correlation) (get published "correlation") (get data "correlation")))
        (is (true? (= {"correlation" (str correlation) "state" "delivered" "expires_at" (str expires)} data)))
        (is (false? (str/includes? output token)))))))

(deftest a-refused-destination-never-reaches-the-adapter
  (files/with-private-directory
    (fn [directory]
      (let [existing (files/child directory "existente")
            _ (spit (str existing) third-party)]
        (doseq [[target code exit] [[existing :secret-file-exists 4]
                                    [(files/child (files/child directory "ausente") "novo") :secret-destination 3]]]
          (let [journal (atom [])
                refused (run journal (issued (client-secret/generate)) #(failure (command "enrollment" target)))
                correlation (:operation-correlation (ex-data refused))]
            (is (= [:open :operator :close] (calls journal)))
            (is (uuid? correlation))
            (is (true? (same-failure? refused {:code code :operation-correlation correlation :state "not_issued"})))
            (is (= exit (:exit (failure-report refused))))))
        (is (= third-party (text existing)))))))

(deftest a-collision-after-the-authorization-keeps-the-other-file
  (files/with-private-directory
    (fn [directory]
      (let [journal (atom [])
            token (client-secret/generate)
            target (files/child directory "autorizacao")
            ;; Outro processo cria o arquivo entre a conferência do destino e a entrega.
            answer (fn []
                     (spit (str target) third-party)
                     ((issued token)))
            refused (run journal answer #(failure (command "replacement" target)))
            [[_ _ _ purpose correlation] :as emissions] (sent journal)
            {:keys [exit values]} (failure-report refused)
            message (get-in values ["error" "message"])]
        (is (= 1 (count emissions)))
        (is (= :replacement purpose))
        (is (true? (same-failure? refused {:code :mfa-delivery-collision :operation-correlation correlation
                                           :state "issued_not_delivered" :expires-at expires})))
        (is (= 5 exit))
        (is (= "secret_delivery_error" (get-in values ["error" "code"])))
        (is (= (str correlation) (get values "correlation")))
        (is (true? (= {"state" "issued_not_delivered" "expires_at" (str expires)} (get values "data"))))
        (is (str/starts-with? message "A autorização foi emitida"))
        (is (not (re-find #"(?i)nada foi|nenhuma|tente" message)))
        (is (= third-party (text target)))
        (is (false? (str/includes? (pr-str (ex-data refused) values) token)))))))

(deftest a-write-failure-after-the-authorization-is-not-a-retry
  (files/with-private-directory
    (fn [directory]
      (let [journal (atom [])
            token (client-secret/generate)
            target (files/child directory "autorizacao")
            refused (with-redefs [client-secret/deliver!
                                  (fn [& _]
                                    (throw (ex-info "sintético" {:code :secret-delivery-failed}
                                                    (IOException. token))))]
                      (run journal (issued token) #(failure (command "enrollment" target))))
            [[_ _ _ _ correlation] :as emissions] (sent journal)
            {:keys [exit values]} (failure-report refused)]
        (is (= 1 (count emissions)))
        (is (true? (same-failure? refused {:code :mfa-delivery-failed :operation-correlation correlation
                                           :state "issued_not_delivered" :expires-at expires})))
        (is (= 5 exit))
        (is (= "secret_delivery_error" (get-in values ["error" "code"])))
        (is (not (re-find #"(?i)nada foi|nenhuma|tente" (get-in values ["error" "message"]))))
        (is (false? (str/includes? (pr-str (ex-data refused) values) token)))))))

(deftest refusal-before-writing-and-uncertainty-are-different-outcomes
  (files/with-private-directory
    (fn [directory]
      (doseq [[label answer code state public exit]
              [["sem autoridade" (constantly {:status :refused :reason :operator-required})
                :operator-required "not_issued" "operator_required" 4]
               ["conta indisponível" (constantly {:status :refused :reason :account-unavailable})
                :mfa-account-unavailable "not_issued" "account_unavailable" 4]
               ["finalidade" (constantly {:status :refused :reason :purpose-mismatch})
                :mfa-purpose-mismatch "not_issued" "purpose_mismatch" 4]
               ["log inseguro" #(throw (ex-info "sintético" {:code :unsafe-operator-logging}))
                :mfa-unsafe-logging "not_issued" "unsafe_database_logging" 5]
               ["indisponibilidade" (constantly {:status :unavailable :kind :database-unavailable})
                :mfa-authorization-unknown "unknown" "commit_unknown" 5]
               ["outra falha do banco" (constantly {:status :unavailable :kind :database})
                :mfa-authorization-unknown "unknown" "commit_unknown" 5]
               ["exceção inesperada" #(throw (IllegalStateException. "sintético"))
                :mfa-authorization-unknown "unknown" "commit_unknown" 5]
               ["resposta desconhecida" (constantly {:status :refused})
                :mfa-authorization-unknown "unknown" "commit_unknown" 5]]]
        (testing label
          (let [journal (atom [])
                target (files/child directory "autorizacao")
                refused (run journal answer #(failure (command "enrollment" target)))
                [[_ _ _ _ correlation] :as emissions] (sent journal)
                report (failure-report refused)]
            (is (= 1 (count emissions)))
            (is (true? (same-failure? refused {:code code :operation-correlation correlation :state state})))
            (is (= [exit public (str correlation) {"state" state}]
                   [(:exit report) (get-in report [:values "error" "code"])
                    (get-in report [:values "correlation"]) (get-in report [:values "data"])]))
            (is (false? (files/present? target)))))))))

(deftest usage-authority-and-closing-keep-their-own-outcome
  (testing "uso, UUID e finalidade antes de abrir o banco"
    (doseq [[arguments code] [[["mfa"] :usage]
                              [["mfa" "revoke" (str realm) (str user) "enrollment" "/destino"] :usage]
                              [["mfa" "authorize" (str realm) (str user) "enrollment"] :usage]
                              [(conj (command "enrollment" "/destino") "extra") :usage]
                              [(command "reset" "/destino") :usage]
                              [["mfa" "authorize" "x" (str user) "enrollment" "/destino"] :invalid-uuid]
                              [["mfa" "authorize" (str realm) "x" "replacement" "/destino"] :invalid-uuid]]]
      (let [journal (atom [])]
        (is (= code (:code (ex-data (run journal (issued nil) #(failure arguments))))) (str/join " " arguments))
        (is (= [] @journal)))))
  (testing "operador recusado na conexão não chega ao adaptador"
    (let [journal (atom [])
          refused (run journal (issued nil)
                       #(with-redefs [db/require-operator!
                                      (fn [_] (throw (ex-info "sintético" {:code :operator-required})))]
                          (failure (command "enrollment" "/destino"))))]
      (is (= {:code :operator-required} (ex-data refused)))
      (is (= [:open :close] (calls journal)))
      (is (= #{"ok" "error"} (set (keys (:values (failure-report refused))))) "sem correlação de operação não emitida")))
  (testing "falha no fechamento não troca o resultado nem a falha"
    (files/with-private-directory
      (fn [directory]
        (let [warnings (StringWriter.)
              closing (fn [answer target]
                        (let [journal (atom [])]
                          (binding [*err* warnings]
                            (run journal answer
                                 #(with-redefs [db/close! (fn [_] (throw (IllegalStateException. "sintético")))]
                                    (try (cli/execute (command "enrollment" target))
                                         (catch clojure.lang.ExceptionInfo exception (ex-data exception))))))))
              delivered (closing (issued (client-secret/generate)) (files/child directory "primeiro"))
              unknown (closing (constantly {:status :unavailable :kind :database-unavailable})
                               (files/child directory "segundo"))]
          (is (= "delivered" (:state delivered)))
          (is (= [:mfa-authorization-unknown "unknown"] [(:code unknown) (:state unknown)]))
          (is (= 2 (count (re-seq #"pool_close_failed" (str warnings))))))))))

(defn- policy [scope requirement]
  ["mfa" "policy" scope (str realm) requirement])

(defn- run-policy
  "Como run, com a chamada da política trocada: `answer` é a linha devolvida ou a exceção lançada."
  [journal answer call]
  (with-redefs [jdbc/execute-one! (fn [source statement _]
                                    (swap! journal conj [:policy [source statement]])
                                    (answer))]
    (run journal (issued nil) call)))

(defn- statements
  "Fonte e comando de cada chamada da política."
  [journal]
  (for [[kind arguments] @journal :when (= :policy kind)]
    arguments))

(defn- row [status changed removed]
  (constantly {:policy_status status :policy_changed changed :sessions_removed removed}))

(deftest the-policy-is-one-operator-call-with-its-correlation
  (doseq [[scope requirement required changed removed] [["realm" "require" true true 2]
                                                        ["master" "require" true true 1]
                                                        ["realm" "relax" false true 0]
                                                        ["master" "relax" false false 0]
                                                        ["installation" "require" true true 3]
                                                        ["installation" "relax" false true 0]
                                                        ["application" "require" true true 0]
                                                        ["application" "relax" false false 0]
                                                        ["client" "require" true true 0]
                                                        ["client" "relax" false false 0]
                                                        ["rename_realm" "require" true true 0]
                                                        ["rename_realm" "relax" false false 0]]]
    (testing (str scope " " requirement)
      (let [journal (atom [])
            output (with-out-str
                     (run-policy journal (row "applied" changed removed)
                                 #(apply cli/-main (policy scope requirement))))
            published (json/read-str output)
            [[source [sql & parameters]] :as emitted] (statements journal)
            correlation (last parameters)]
        (is (= [:open :operator :policy :close] (calls journal)))
        (is (= :admin (second (first @journal))))
        (is (= 1 (count emitted)))
        (is (= ::source source))
        (is (= (str "SELECT policy_status, policy_changed, sessions_removed "
                    "FROM idp_installation.set_mfa_login_policy(?, ?, ?, ?)")
               sql))
        (is (= [scope realm required] (butlast parameters)))
        (is (uuid? correlation))
        (is (true? (get published "ok")))
        (is (= (str correlation) (get published "correlation")))
        (is (= {"correlation" (str correlation) "state" "applied" "scope" scope "target" (str realm)
                "policy_required" required "policy_changed" changed "sessions_removed" removed}
               (get published "data"))))))
  (testing "UUID completo em caixa alta vai como o mesmo alvo, em cada escopo"
    (doseq [scope ["realm" "master" "installation" "application" "client" "rename_realm"]]
      (let [journal (atom [])]
        (run-policy journal (row "applied" true 0)
                    #(cli/execute ["mfa" "policy" scope (str/upper-case (str realm)) "require"]))
        (is (= [[scope realm true]] (map (fn [[_ statement]] (subvec statement 1 4)) (statements journal))) scope)))))

(deftest a-malformed-policy-command-never-opens-the-database
  (doseq [[arguments code] [[["mfa" "policy"] :usage]
                            [["mfa" "policy" "realm" (str realm)] :usage]
                            [(conj (policy "realm" "require") "extra") :usage]
                            [(policy "global" "require") :usage]
                            [(policy "REALM" "require") :usage]
                            [(policy "realm" "off") :usage]
                            [(policy "realm" "true") :usage]
                            [["mfa" "policies" "realm" (str realm) "require"] :usage]
                            [["mfa" "policy" "realm" "x" "require"] :invalid-uuid]
                            ;; UUID/fromString completa grupos curtos e chegaria a um alvo que não foi digitado.
                            [["mfa" "policy" "realm" "1-1-1-1-1" "require"] :invalid-uuid]
                            [["mfa" "policy" "realm" "1-1-1-1-1" "relax"] :invalid-uuid]
                            [["mfa" "policy" "master" "1-1-1-1-1" "require"] :invalid-uuid]
                            [["mfa" "policy" "master" "1-1-1-1-1" "relax"] :invalid-uuid]
                            [["mfa" "policy" "installation" "1-1-1-1-1" "require"] :invalid-uuid]
                            [["mfa" "policy" "installation" "1-1-1-1-1" "relax"] :invalid-uuid]
                            [["mfa" "policy" "application" "1-1-1-1-1" "require"] :invalid-uuid]
                            [["mfa" "policy" "application" "1-1-1-1-1" "relax"] :invalid-uuid]
                            [["mfa" "policy" "client" "1-1-1-1-1" "require"] :invalid-uuid]
                            [["mfa" "policy" "client" "1-1-1-1-1" "relax"] :invalid-uuid]
                            [["mfa" "policy" "realm" (subs (str realm) 0 35) "require"] :invalid-uuid]
                            [["mfa" "policy" "application" (subs (str realm) 0 35) "require"] :invalid-uuid]
                            [["mfa" "policy" "client" (subs (str realm) 0 35) "relax"] :invalid-uuid]]]
    (let [journal (atom [])]
      (is (= code (:code (ex-data (run-policy journal (row "applied" true 0) #(failure arguments)))))
          (str/join " " arguments))
      (is (= [] @journal)))))

(deftest policy-refusal-failure-and-uncertainty-keep-the-correlation
  (let [detail "detalhe-sintetico-do-banco"
        sql-error (fn [state] #(throw (SQLException. ^String detail ^String state)))]
    (doseq [[label answer code state public exit]
            [["recusa da função" (row "rejected" false 0)
              :mfa-policy-rejected "not_applied" "mfa_policy_rejected" 4]
             ["autoridade" (sql-error "42501") :operator-required "not_applied" "operator_required" 4]
             ["argumento" (sql-error "22023") :mfa-policy-not-executed "not_applied" "mfa_policy_error" 5]
             ["isolamento" (sql-error "25000") :mfa-policy-not-executed "not_applied" "mfa_policy_error" 5]
             ["função ausente" (sql-error "42883") :database-schema "not_applied" "database_schema_error" 5]
             ["esquema ausente" (sql-error "3F000") :database-schema "not_applied" "database_schema_error" 5]
             ["trava não obtida" (sql-error "55P03")
              :mfa-policy-lock-unavailable "not_applied" "mfa_policy_lock_unavailable" 5]
             ["conexão perdida" (sql-error "08006") :mfa-policy-unknown "unknown" "commit_unknown" 5]
             ["outra falha do banco" (sql-error "40001") :mfa-policy-unknown "unknown" "commit_unknown" 5]
             ["exceção inesperada" #(throw (IllegalStateException. ^String detail))
              :mfa-policy-unknown "unknown" "commit_unknown" 5]
             ["sem linha" (constantly nil) :mfa-policy-unknown "unknown" "commit_unknown" 5]
             ["estado desconhecido" (row "other" true 1) :mfa-policy-unknown "unknown" "commit_unknown" 5]]]
      (testing label
        (let [journal (atom [])
              refused (run-policy journal answer #(failure (policy "realm" "require")))
              [[_ statement] :as emitted] (statements journal)
              correlation (last statement)
              report (failure-report refused)]
          (is (= [:open :operator :policy :close] (calls journal)))
          (is (= 1 (count emitted)) "sem repetição automática")
          (is (uuid? correlation))
          (is (true? (same-failure? refused {:code code :operation-correlation correlation :state state})))
          (is (= [exit public (str correlation) {"state" state}]
                 [(:exit report) (get-in report [:values "error" "code"])
                  (get-in report [:values "correlation"]) (get-in report [:values "data"])]))
          (is (false? (str/includes? (pr-str (ex-message refused) (ex-data refused) report) detail)))))))
  (testing "a recusa fala da regra, porque o banco pode ter registrado o pedido"
    (let [journal (atom [])
          refused (run-policy journal (row "rejected" false 0) #(failure (policy "realm" "require")))
          message (get-in (failure-report refused) [:values "error" "message"])]
      (is (str/includes? message "a regra não mudou"))
      (is (not (re-find #"(?i)nada foi" message)))))
  (testing "incerteza descreve efeitos possíveis sem afirmar efetivação"
    (let [journal (atom [])
          refused (run-policy journal (constantly nil) #(failure (policy "application" "require")))
          message (get-in (failure-report refused) [:values "error" "message"])]
      (is (= 1 (count (statements journal))))
      (is (str/includes? message "Realm, master e installation podem remover sessões"))
      (is (str/includes? message "application e client podem invalidar concessões, sem remover sessões"))
      (is (str/includes? message "O comando não repete"))
      (is (str/includes? message "idp_installation.login_policy_events"))))
  (testing "operador recusado na conexão não chega à chamada"
    (let [journal (atom [])
          refused (run-policy journal (row "applied" true 0)
                              #(with-redefs [db/require-operator!
                                             (fn [_] (throw (ex-info "sintético" {:code :operator-required})))]
                                 (failure (policy "master" "relax"))))]
      (is (= {:code :operator-required} (ex-data refused)))
      (is (= [:open :close] (calls journal))))))
