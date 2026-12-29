(ns poc-idp.client-refresh-unit-test
  "Política de renovação na CLI e no adaptador, sem banco: validação, chamada ao contrato SQL, resposta e recusas.
  O JDBC é falso; o comportamento do banco é de client-refresh-test."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.db :as db]
            [poc-idp.resources :as resources])
  (:import [java.util UUID]))

(def ^:private zero "00000000-0000-0000-0000-000000000000")
(def ^:private binding-args [zero zero zero zero])
(def ^:private ids (vec (repeatedly 4 #(UUID/randomUUID))))
(def ^:private texts (mapv str ids))

(defn- code [f]
  (try (f) :accepted
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn- refusal [args]
  (with-redefs [db/datasource (fn [& _] (throw (ex-info "datasource reached" {:code :database})))
                db/close! (fn [& _] nil)]
    (code #(cli/execute args))))

(defn- get-args [& more]
  (into ["client" "get-refresh"] more))

(defn- set-args [& more]
  (into ["client" "set-refresh"] (concat binding-args more)))

(deftest refresh-commands-are-validated-before-the-database
  (doseq [[args expected] [[(apply get-args binding-args) :database]
                           [(apply get-args (take 3 binding-args)) :usage]
                           [(apply get-args (conj binding-args "extra")) :usage]
                           [(set-args "on" "1") :database]
                           [(set-args "on" "9223372036854775807") :database]
                           [(set-args "off") :database]
                           [(set-args) :usage]
                           [(set-args "on") :usage]
                           [(set-args "on" "1" "extra") :usage]
                           [(set-args "off" "1") :usage]
                           [(set-args "ON" "1") :usage]
                           [(set-args "true") :usage]
                           [["client" "set-refresh"] :usage]
                           [["client" "get-refresh"] :usage]
                           ;; Os comandos de escopo continuam como estavam.
                           [(into ["client" "set-scopes"] binding-args) :database]
                           [(into ["client" "get-scopes"] binding-args) :database]]]
    (is (= expected (refusal args)) (pr-str args))))

(deftest every-identifier-must-be-a-uuid
  (doseq [position (range 4)
          :let [broken (assoc binding-args position "not-a-uuid")]
          args [(apply get-args broken)
                (into ["client" "set-refresh"] (conj broken "off"))
                (into ["client" "set-refresh"] (conj broken "on" "1"))]]
    (is (= :invalid-uuid (refusal args)) (pr-str args))))

(deftest only-a-positive-bigint-is-a-mark
  (doseq [mark ["0" "-1" "+1" "01" "1.0" "1e3" "" " 1" "1 " "0x1" "abc" "\u0661"
                "9223372036854775808" "99999999999999999999999999"]]
    (is (= :invalid-scope-mark (refusal (set-args "on" mark))) (pr-str mark))
    (is (= :invalid-scope-mark (code #(resources/validate-scope-mark mark))) (pr-str mark)))
  (is (= :invalid-scope-mark (code #(resources/validate-scope-mark nil))))
  (is (= :invalid-scope-mark (code #(resources/validate-scope-mark 1))) "a marca chega como texto")
  (is (= Long/MAX_VALUE (resources/validate-scope-mark "9223372036854775807"))))

;; --- adaptador sobre JDBC falso --------------------------------------------

(defn- with-jdbc
  "Executa run com JDBC falso. one responde execute-one! e many responde execute!, ambos pelo texto SQL. commit!
  roda depois do corpo, no lugar do commit. run recebe o registro das chamadas."
  [{:keys [one many commit!] :or {commit! (fn [])}} run]
  (let [calls (atom [])]
    (with-redefs [jdbc/transact (fn [_ body options]
                                  (swap! calls conj [:transaction options])
                                  (let [result (body ::tx)]
                                    (commit!)
                                    result))
                  auth/lock-realm! (fn [_ realm-id] (swap! calls conj [:lock realm-id]))
                  jdbc/execute-one! (fn [_ [sql & params] & _]
                                      (swap! calls conj [:sql sql (vec params)])
                                      (one sql))
                  jdbc/execute! (fn [_ [sql & params] & _]
                                  (swap! calls conj [:sql sql (vec params)])
                                  (many sql))]
      (run calls))))

(defn- statements [calls]
  (filterv #(= :sql (first %)) @calls))

(defn- answer [status mark enabled]
  (fn [_] {:policy_status status :scope_mark mark :refresh_enabled enabled}))

(defn- set-policy! [enabled mark]
  (apply resources/set-client-refresh! ::ds (conj texts enabled mark)))

(deftest activation-calls-the-qualified-function-once-under-the-realm-lock
  (with-jdbc {:one (answer "ok" 8 true)}
    (fn [calls]
      (let [result (set-policy! true "7")
            [[_ sql params] :as sent] (statements calls)
            [realm application client resource] ids]
        (is (= [[:transaction {:isolation :read-committed}] [:lock realm]] (vec (take 2 @calls))))
        (is (= 1 (count sent)))
        (is (= "SELECT policy_status, scope_mark, refresh_enabled FROM idp_api.set_client_refresh(?, ?, ?, ?, ?, ?, ?)"
               sql))
        (is (= [realm application client resource true 7] (vec (butlast params))))
        (is (= {:realm_id realm :application_id application :client_id client :resource_id resource
                :policy_status "ok" :scope_mark 8 :refresh_enabled true :correlation (last params)}
               result))
        (is (instance? UUID (:correlation result)))))))

(deftest deactivation-sends-no-mark
  (with-jdbc {:one (answer "ok" 9 false)}
    (fn [calls]
      (is (false? (:refresh_enabled (set-policy! false nil))))
      (is (= [false nil] (subvec (nth (first (statements calls)) 2) 4 6))))))

(deftest repeating-the-current-policy-has-no-correlation
  (doseq [[enabled mark reply] [[true "8" (answer "unchanged" 8 true)]
                                [false nil (answer "unchanged" nil false)]]]
    (with-jdbc {:one reply}
      (fn [_]
        (let [result (set-policy! enabled mark)]
          (is (= ["unchanged" enabled] [(:policy_status result) (:refresh_enabled result)]))
          (is (= (:scope_mark (reply nil)) (:scope_mark result)))
          (is (not (contains? result :correlation))))))))

(deftest invalid-arguments-never-reach-the-database
  (doseq [[enabled mark expected] [[true nil :invalid-scope-mark]
                                   [true "0" :invalid-scope-mark]
                                   [false "7" :usage]]]
    (with-jdbc {:one (answer "ok" 8 true)}
      (fn [calls]
        (is (= expected (code #(set-policy! enabled mark))))
        (is (empty? @calls))))))

(deftest refusals-are-reported-and-never-retried
  (doseq [[status expected] [["stale" :stale-scope-mark]
                             ["unavailable" :refresh-unavailable]]]
    (with-jdbc {:one (answer status nil nil)}
      (fn [calls]
        (is (= expected (code #(set-policy! true "7"))) status)
        (is (= 1 (count (statements calls))) status))))
  (testing "resposta fora do contrato, ou sem linha, não vira sucesso"
    (doseq [reply [(answer "other" 8 true) (fn [_] nil)]]
      (with-jdbc {:one reply}
        (fn [_]
          (is (nil? (code #(set-policy! true "7")))))))))

(deftest only-a-written-policy-can-have-an-unconfirmed-commit
  (let [lost #(throw (ex-info "resposta perdida" {:code ::lost}))]
    (doseq [[reply expected] [[(answer "ok" 8 true) :refresh-commit-unknown]
                              [(answer "unchanged" 7 true) ::lost]
                              [(answer "stale" nil nil) :stale-scope-mark]]]
      (with-jdbc {:one reply :commit! lost}
        (fn [_]
          (is (= expected (code #(set-policy! true "7")))))))))

(deftest a-lost-confirmation-is-reported-once-without-private-detail
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
        public {:code "commit_unknown"
                :message "Commit sem confirmação da política: a mudança pode ter sido gravada. Com o realm ativo, consulte o estado atual com client get-refresh. Se o pedido era off e você ainda quer desligar, pode repetir o off, mesmo com o realm inativo."
                :exit 5}]
    (doseq [[args reply] [[(set-args "on" "7") (answer "ok" 8 true)]
                          [(set-args "off") (answer "ok" 8 false)]]]
      (with-jdbc {:one reply :commit! #(throw (ex-info "detalhe privado da conexão" {:code ::lost}))}
        (fn [calls]
          (with-redefs [db/datasource (fn [& _] ::ds)
                        db/require-operator! (fn [_] nil)
                        db/close! (fn [_] nil)]
            (let [failure (try (cli/execute args) nil
                               (catch clojure.lang.ExceptionInfo exception exception))]
              ;; A igualdade exata exclui IDs, marca, correlação e a causa.
              (is (= public (error-info failure)) (pr-str args))
              (is (= 1 (count (filter #(= :transaction (first %)) @calls))) (pr-str args))
              (is (= 1 (count (statements calls))) (pr-str args)))))))))

;; --- consulta ---------------------------------------------------------------

(defn- consult
  "Consulta com as versões dadas, da mais nova para a mais antiga. Devolve [resposta comandos]."
  [versions & {:keys [realm link] :or {realm {:id 1} link {:id 1}}}]
  (with-jdbc {:one (fn [sql] (if (str/includes? sql "public.realms") realm link))
              :many (fn [sql] (if (str/includes? sql "client_scope_set_items") [{:scope "a"} {:scope "b"}] versions))}
    (fn [calls]
      [(try (apply resources/get-client-refresh ::ds texts)
            (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))
       @calls])))

(deftest consultation-reads-the-binding-in-one-snapshot
  (let [[result calls] (consult [{:id 12 :refresh_enabled true} {:id 11 :refresh_enabled false}])
        sent (filterv #(= :sql (first %)) calls)
        [realm application client resource] ids]
    (is (= {:realm_id realm :application_id application :client_id client :resource_id resource
            :scopes ["a" "b"] :scope_mark 12 :refresh_enabled true :refresh_changed true}
           result))
    (is (= [:transaction {:isolation :repeatable-read}] (first calls)))
    (is (every? #(str/includes? (second %) "public.") sent))
    (is (every? #(not (re-find #"(FROM|JOIN) (?!public\.)" (second %))) sent))
    (is (= [[realm] [realm application client resource] [realm application client resource] [realm resource 12]]
           (mapv #(nth % 2) sent)))))

(deftest the-policy-transition-treats-an-absent-version-as-off
  (doseq [[versions mark enabled changed] [[[] nil false false]
                                           [[{:id 1 :refresh_enabled false}] 1 false false]
                                           [[{:id 1 :refresh_enabled true}] 1 true true]
                                           [[{:id 2 :refresh_enabled true} {:id 1 :refresh_enabled true}] 2 true false]
                                           [[{:id 2 :refresh_enabled false} {:id 1 :refresh_enabled false}] 2 false false]
                                           ;; Desligada por set-scopes, inclusive com os mesmos escopos.
                                           [[{:id 2 :refresh_enabled false} {:id 1 :refresh_enabled true}] 2 false true]]]
    (let [[result _] (consult versions)]
      (is (= [mark enabled changed] ((juxt :scope_mark :refresh_enabled :refresh_changed) result))
          (pr-str versions))
      (is (= (if mark ["a" "b"] []) (:scopes result)) (pr-str versions)))))

(deftest consultation-refuses-an-inactive-realm-or-a-foreign-binding
  (is (= :realm-unavailable (first (consult [] :realm nil))))
  (is (= :catalog-not-found (first (consult [] :link nil)))))

;; --- resposta da CLI --------------------------------------------------------

(defn- envelope [args data]
  (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] data)]
                                 (apply cli/-main args)))))

(deftest only-a-written-policy-publishes-its-correlation
  (let [recorded (UUID/randomUUID)]
    (is (= (str recorded) (get (envelope (set-args "off") {:policy_status "ok" :correlation recorded})
                               "correlation")))
    (let [response (envelope (set-args "off") {:policy_status "unchanged"})]
      (is (some? (parse-uuid (str (get response "correlation")))))
      (is (not (contains? (get response "data") "correlation"))))))

(deftest refusals-have-stable-codes-and-do-not-echo-the-mark
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)]
    (doseq [[failure expected] [[:invalid-scope-mark ["invalid_scope_mark" 3]]
                                [:stale-scope-mark ["stale_scope_mark" 4]]
                                [:refresh-unavailable ["refresh_unavailable" 4]]
                                [:refresh-commit-unknown ["commit_unknown" 5]]]]
      (let [{:keys [code message exit]} (error-info (ex-info "x" {:code failure}))]
        (is (= expected [code exit]) (str failure))
        (is (not (str/blank? message)))))))

(deftest usage-warns-that-set-scopes-turns-renewal-off
  (is (str/includes? cli/usage "Todo client set-scopes desliga a renovação do vínculo"))
  (is (str/includes? cli/usage "client set-refresh grava a política."))
  (is (str/includes? cli/usage "Mantenha off até toda a frota ser compatível."))
  (is (str/includes? cli/usage "A renovação exige nova habilitação e novo consentimento."))
  (is (not (str/includes? cli/usage "nenhum token de renovação é emitido ainda")))
  (is (not (str/includes? cli/usage "até a implantação completa"))))
