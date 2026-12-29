(ns poc-idp.client-refresh-test
  "Política de renovação por vínculo pela CLI, com PostgreSQL. Exige a migração que cria
  client_scope_sets.refresh_enabled e idp_api.set_client_refresh. Usa o mesmo contêiner da integração."
  (:require [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.applications :as applications]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.resources :as resources])
  (:import [java.util UUID]))

(defn- sql! [statement & params]
  (with-open [connection (d/superuser)]
    (jdbc/execute! connection (into [statement] params))))

(defn- fixture!
  "Realm sintético com dois clientes confidenciais e um público na mesma aplicação, um confidencial em outra
  aplicação e duas APIs."
  [admin-ds runtime-ds]
  (let [{:keys [realm-id user-id]} (it/account-fixture! admin-ds runtime-ds "Renovação")
        realm (str realm-id)
        app! (fn [name] (str (:id (applications/create! admin-ds realm name (str user-id)))))
        app (app! "Portal")
        other-app (app! "Outro")
        client! (fn [create! application host]
                  (str (:id (create! admin-ds realm application (str "https://" host "/cb")))))
        api! (fn [resource-key]
               (let [id (str (:id (resources/create! admin-ds realm resource-key "prod"
                                                     (str "https://api.example.test/" resource-key))))]
                 (doseq [scope ["cursos:ler" "cursos:escrever"]]
                   (resources/add-scope! admin-ds realm id scope))
                 id))]
    {:realm realm
     :realm-id realm-id
     :app app
     :other-app other-app
     :client (client! clients/create-confidential! app "um.example.test")
     :sibling (client! clients/create-confidential! app "dois.example.test")
     :public (client! clients/create! app "publico.example.test")
     :foreign (client! clients/create-confidential! other-app "tres.example.test")
     :api (api! "lena")
     :other-api (api! "tutor")}))

(defn- with-fixture [run]
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (run (fixture! admin-ds runtime-ds))))

(defn- cli! [& args]
  (apply it/cli-with it/alternative-operator "client" args))

(defn- data [result]
  (is (= 0 (:status result)) (:stderr result))
  (get-in result [:json "data"]))

(defn- consult [{:keys [realm app client api]}]
  (data (cli! "get-refresh" realm app client api)))

(defn- set-scopes! [{:keys [realm app client api]} & scopes]
  (data (apply cli! "set-scopes" realm app client api scopes)))

(defn- turn [{:keys [realm app client api]} & state]
  (apply cli! "set-refresh" realm app client api state))

(defn- on! [target]
  (data (turn target "on" (str (get (consult target) "scope_mark")))))

(defn- versions [{:keys [realm-id]}]
  (it/independent-query "SELECT id, application_id, client_id, resource_id, changed, refresh_enabled, actor_role, connection_role, correlation, recorded_xid::text AS xid, occurred_at FROM public.client_scope_sets WHERE realm_id = ? ORDER BY id"
                        realm-id))

(defn- items [set-id]
  (mapv :scope (it/independent-query "SELECT scope FROM public.client_scope_set_items WHERE set_id = ? ORDER BY scope COLLATE \"C\""
                                     set-id)))

(defn- refused [result code]
  (it/denied-without-data result code))

(defn- outcome
  "[policy_status scope_mark refresh_enabled] de um comando aceito."
  [result]
  (mapv (data result) ["policy_status" "scope_mark" "refresh_enabled"]))

(defn- mark-of
  "Marca vigente lida pela CLI, como o operador a passaria. Exige realm ativo."
  [target]
  (str (get (consult target) "scope_mark")))

(defn- snapshot
  "Versões e itens do realm: tudo o que uma escrita da política alteraria."
  [{:keys [realm-id] :as target}]
  [(versions target)
   (it/independent-query "SELECT set_id, resource_id, scope FROM public.client_scope_set_items WHERE realm_id = ? ORDER BY set_id, scope COLLATE \"C\""
                         realm-id)])

(defn- writes-nothing [target run]
  (let [before (snapshot target)]
    (run)
    (is (= before (snapshot target)) "nenhuma versão nem item gravado")))

(deftest operator-turns-renewal-on-for-a-known-version
  (with-fixture
    (fn [{:keys [realm app client api] :as target}]
      (is (= {"realm_id" realm "application_id" app "client_id" client "resource_id" api "scopes" []
              "scope_mark" nil "refresh_enabled" false "refresh_changed" false}
             (consult target)))
      (set-scopes! target "cursos:ler" "cursos:escrever")
      (let [before (consult target)
            mark (get before "scope_mark")
            history (versions target)
            result (turn target "on" (str mark))
            written (data result)
            current (last (versions target))]
        (is (= [["cursos:escrever" "cursos:ler"] false false] (mapv before ["scopes" "refresh_enabled" "refresh_changed"])))
        (is (= ["ok" true] (mapv written ["policy_status" "refresh_enabled"])))
        (is (< mark (get written "scope_mark")))
        (is (= (get written "correlation") (get-in result [:json "correlation"])))
        (testing "a nova versão copia os itens, não muda escopos e registra quem gravou"
          (is (= [(get written "scope_mark") false true "idp_cli_operator" "idp_cli_operator"
                  (get written "correlation")]
                 [(:id current) (:changed current) (:refresh_enabled current) (:actor_role current)
                  (:connection_role current) (str (:correlation current))]))
          (is (= (items mark) (items (:id current))))
          (is (= history (vec (butlast (versions target)))) "o histórico não muda"))
        (is (= [(get written "scope_mark") true true]
               (mapv (consult target) ["scope_mark" "refresh_enabled" "refresh_changed"])))
        (testing "repetir não grava; a marca anterior vence antes até de unchanged"
          (let [count-before (count (versions target))
                repeated (turn target "on" (str (get written "scope_mark")))]
            (is (= ["unchanged" true] (mapv (data repeated) ["policy_status" "refresh_enabled"])))
            (is (not (contains? (data repeated) "correlation")))
            (refused (turn target "on" (str mark)) "stale_scope_mark")
            (is (= count-before (count (versions target))))))
        (testing "set-scopes, mesmo idêntico, desliga e a consulta mostra a transição"
          (let [same (set-scopes! target "cursos:ler" "cursos:escrever")]
            (is (false? (get same "changed")))
            (is (= #{"realm_id" "application_id" "client_id" "resource_id" "scopes" "changed" "correlation"}
                   (set (keys same)))))
          (is (= [false true] (mapv (consult target) ["refresh_enabled" "refresh_changed"])))
          (refused (turn target "on" (str (get written "scope_mark"))) "stale_scope_mark")
          (is (= ["unchanged" false] (mapv (data (turn target "off")) ["policy_status" "refresh_enabled"]))))
        (testing "off vale sobre a versão mais recente, sem marca, e copia exatamente os escopos"
          (on! target)
          (let [before (consult target)
                enabled-mark (get before "scope_mark")
                written (data (turn target "off"))
                off-mark (get written "scope_mark")
                after (consult target)]
            (is (= [["cursos:escrever" "cursos:ler"] true] (mapv before ["scopes" "refresh_enabled"])))
            (is (= ["ok" false] (mapv written ["policy_status" "refresh_enabled"])))
            (is (< enabled-mark off-mark))
            (is (= off-mark (get after "scope_mark")))
            (is (= (get before "scopes") (get after "scopes")))
            (is (= ["cursos:escrever" "cursos:ler"] (items enabled-mark) (items off-mark)))
            (is (= [false true] (mapv after ["refresh_enabled" "refresh_changed"])))))))))

(deftest the-policy-belongs-to-one-client-and-api
  (with-fixture
    (fn [{:keys [client sibling api other-api other-app foreign] :as target}]
      (let [neighbours [(assoc target :client sibling)
                        (assoc target :api other-api)
                        (assoc target :app other-app :client foreign)]]
        (doseq [other (cons target neighbours)]
          (set-scopes! other "cursos:ler"))
        (let [before (mapv consult neighbours)]
          (on! target)
          (is (= before (mapv consult neighbours))))
        (testing "a marca de outro vínculo não serve"
          (doseq [other neighbours]
            (refused (turn other "on" (str (get (consult target) "scope_mark"))) "stale_scope_mark")))
        (testing "cliente pedido pela aplicação errada é ausente"
          (refused (turn (assoc target :app other-app :client client :api api) "off") "refresh_unavailable")
          (refused (cli! "get-refresh" (:realm target) other-app client api) "not_found"))
        (is (true? (get (consult target) "refresh_enabled")))))))

(deftest invalid-absent-or-public-bindings-are-unavailable
  (with-fixture
    (fn [elsewhere]
      (with-fixture
        (fn [{:keys [other-app public] :as target}]
          (let [missing (str (UUID/randomUUID))
                public-link (assoc target :client public)]
            (set-scopes! target "cursos:ler")
            (set-scopes! public-link "cursos:ler")
            (on! target)
            (let [mark (mark-of target)
                  public-mark (mark-of public-link)]
              (testing "controle positivo: o vínculo apto aceita a mesma marca"
                (is (= ["unchanged" (parse-long mark) true] (outcome (turn target "on" mark)))))
              (writes-nothing
               target
               (fn []
                 (doseq [[label link known]
                         [["cliente público, com a marca vigente dele" public-link public-mark]
                          ["cliente pela aplicação errada" (assoc target :app other-app) mark]
                          ["cliente ausente" (assoc target :client missing) mark]
                          ["cliente de outro realm" (assoc target :client (:client elsewhere)) mark]
                          ["API ausente" (assoc target :api missing) mark]
                          ["API de outro realm" (assoc target :api (:api elsewhere)) mark]]]
                   (testing label
                     (refused (turn link "on" known) "refresh_unavailable")
                     (refused (turn link "off") "refresh_unavailable")))
                 (testing "a forma é conferida antes do vínculo"
                   (let [result (turn (assoc target :client missing) "on" "0")]
                     (is (= [3 "invalid_scope_mark"]
                            [(:status result) (get-in result [:json "error" "code"])])))))))
            (is (true? (get (consult target) "refresh_enabled")))))))))

(deftest inactive-suspended-or-unversioned-is-refused-before-the-mark
  (with-fixture
    (fn [{:keys [realm realm-id app client api other-api] :as target}]
      (testing "sem versão: on é indisponível e off é unchanged, também repetido"
        (writes-nothing
         target
         (fn []
           (refused (turn target "on" "1") "refresh_unavailable")
           (dotimes [_ 2]
             (is (= ["unchanged" nil false] (outcome (turn target "off"))))))))
      (doseq [[label block! restore!]
              [["cliente suspenso"
                #(sql! "UPDATE public.application_clients SET suspended_at = now() WHERE id = ?" (parse-uuid client))
                #(sql! "UPDATE public.application_clients SET suspended_at = NULL WHERE id = ?" (parse-uuid client))]
               ["realm inativo"
                #(sql! "UPDATE public.realms SET active = FALSE WHERE id = ?" realm-id)
                #(sql! "UPDATE public.realms SET active = TRUE WHERE id = ?" realm-id)]]]
        (testing label
          (set-scopes! target "cursos:ler")
          (let [old (mark-of target)
                _ (on! target)
                current (mark-of target)
                unchanged ["unchanged" (parse-long current) true]]
            (is (= unchanged (outcome (turn target "on" current))) "controle positivo antes")
            (block!)
            (testing "repetir on com a marca vigente já ligada é recusado, não unchanged"
              (writes-nothing target #(refused (turn target "on" current) "refresh_unavailable")))
            (testing "marca anterior: indisponível vem antes de stale"
              (writes-nothing target #(refused (turn target "on" old) "refresh_unavailable")))
            (restore!)
            (writes-nothing target #(is (= unchanged (outcome (turn target "on" current))) "controle positivo depois"))
            (block!)
            (testing "off continua valendo e é idempotente"
              (let [[status off-mark enabled] (outcome (turn target "off"))]
                (is (= ["ok" false] [status enabled]))
                (is (< (parse-long current) off-mark))
                (writes-nothing
                 target
                 (fn []
                   (is (= ["unchanged" off-mark false] (outcome (turn target "off"))))
                   (refused (turn target "on" (str off-mark)) "refresh_unavailable")
                   (testing "vínculo sem versão do mesmo cliente"
                     (let [bare (assoc target :api other-api)]
                       (is (= ["unchanged" nil false] (outcome (turn bare "off"))))
                       (refused (turn bare "on" "1") "refresh_unavailable")))
                   (testing "a consulta segue a regra do realm"
                     (if (= "realm inativo" label)
                       (refused (cli! "get-refresh" realm app client api) "realm_unavailable")
                       (is (false? (get (consult target) "refresh_enabled")))))))
                (restore!)
                (testing "controle positivo: liberado, a mesma marca liga"
                  (is (= ["ok" true] ((juxt first peek) (outcome (turn target "on" (str off-mark)))))))))))))))

(deftest a-newer-version-makes-the-mark-stale-even-when-empty-or-already-on
  (with-fixture
    (fn [target]
      (set-scopes! target "cursos:ler")
      (let [read-mark (mark-of target)]
        (testing "conjunto vazio criado depois da leitura"
          (set-scopes! target)
          (let [empty-mark (mark-of target)]
            (writes-nothing
             target
             (fn []
               (refused (turn target "on" read-mark) "stale_scope_mark")
               (refused (turn target "on" empty-mark) "refresh_unavailable")
               (is (= ["unchanged" (parse-long empty-mark) false] (outcome (turn target "off"))))))))
        (testing "versão nova já ligada"
          (set-scopes! target "cursos:ler")
          (let [before (mark-of target)
                _ (on! target)
                linked (mark-of target)]
            (writes-nothing
             target
             (fn []
               (refused (turn target "on" before) "stale_scope_mark")
               (refused (turn target "on" read-mark) "stale_scope_mark")
               (refused (turn target "on" (str Long/MAX_VALUE)) "stale_scope_mark")
               (is (= ["unchanged" (parse-long linked) true] (outcome (turn target "on" linked))))))))
        (testing "controle positivo: versão com escopos e marca vigente liga"
          (set-scopes! target "cursos:ler")
          (is (= ["ok" true] ((juxt first peek) (outcome (turn target "on" (mark-of target)))))))))))

(deftest only-the-operator-reads-or-writes-the-policy
  (with-fixture
    (fn [{:keys [realm app client api] :as target}]
      (let [before (versions target)]
        (doseq [args [["get-refresh" realm app client api]
                      ["set-refresh" realm app client api "off"]
                      ["set-refresh" realm app client api "on" "1"]]]
          (it/denied-without-data (apply it/cli-with it/grants-without-membership "client" args) "operator_required"))
        (is (= before (versions target)))))))
