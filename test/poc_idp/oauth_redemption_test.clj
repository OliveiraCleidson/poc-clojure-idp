(ns poc-idp.oauth-redemption-test
  "OAuth-06 e OAuth-07 parciais, RES-11 parcial: resgate do código de autorização pela função da V018. Usa o mesmo contêiner da integração e
  só dados sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.oauth.redemption :as redemption]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources])
  (:import [java.security SecureRandom]
           [java.sql Connection SQLException Timestamp]
           [java.util Base64 UUID]))

(def ^:private redirect "https://lena.example.test/cb")
(def ^:private audience "https://api.example.test/lena")
;; Par do apêndice B da RFC 7636.
(def ^:private verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

;; Código, verifier, digest, sub, nonce e registro não podem aparecer no relatório de uma falha: a comparação é
;; avaliada antes do is, que só vê o booleano. O que fica em is direto é estado ou contagem.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- secret []
  (let [bytes (byte-array 32)]
    (.nextBytes (SecureRandom.) bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))

(defn- permit! [admin-ds {:keys [realm-id app api]} client & scopes]
  (resources/set-client-scopes! admin-ds (str realm-id) (str app) (str client) (str api) scopes))

(defn- fixture!
  "Realm sintético com a aplicação Lena, um cliente, uma API com três escopos, dois deles permitidos, e uma conta com
  acesso e sessão."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id email password tokens]} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        app (:id (applications/create! admin-ds realm "Lena" (str user-id)))
        client (:id (clients/create! admin-ds realm (str app) redirect))
        api (:id (resources/create! admin-ds realm "lena" "prod" audience))
        fx {:realm-id realm-id :user-id user-id :session (first tokens) :other-session (second tokens)
            :email email :password password :app app :client client :api api}]
    (doseq [scope ["cursos:ler" "cursos:escrever" "cursos:apagar"]]
      (resources/add-scope! admin-ds realm (str api) scope))
    (permit! admin-ds fx client "cursos:ler" "cursos:escrever")
    (access/grant! admin-ds realm (str app) (str user-id))
    fx))

(defn- opened!
  "Intenção aberta sem controles: o navegador, o código que a aprovação gravará e o que o cliente enviará."
  [runtime-ds {:keys [realm-id app client api session]} overrides]
  (let [request (merge {:client-id client :redirect-uri redirect :state "estado-sintetico" :openid? false :nonce nil
                        :code-challenge challenge :scopes #{"cursos:ler"}}
                       overrides)
        browser {:cookie (secret) :proof (secret) :session session}
        {:keys [intent-id]} (intent/open! runtime-ds realm-id (:cookie browser) request
                                          {:client {:application_id app} :resource {:id api}})
        code (secret)]
    {:browser (assoc browser :intent-id intent-id)
     :code code
     :issued {:intent-id intent-id
              :grant {:client-id client :redirect-uri redirect :code code :code-verifier verifier :resource nil}}}))

(defn- issue!
  "Código aprovado pelo caminho da V017 e o que o cliente enviará para trocá-lo."
  ([runtime-ds fx] (issue! runtime-ds fx {}))
  ([runtime-ds {:keys [realm-id] :as fx} overrides]
   (let [{:keys [browser code issued]} (opened! runtime-ds fx overrides)]
     (check "consentimento preparado" (= :ok (:status (intent/prepare-consent! runtime-ds realm-id browser))))
     (check "código aprovado"
            (= :approved (:status (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                                    (intent/approve! tx realm-id browser code)))))
     issued)))

(defn- redeem
  "Troca confirmada numa transação própria do caso de uso, por datasource ou conexão."
  [connectable {:keys [realm-id]} grant]
  (jdbc/with-transaction [tx connectable {:isolation :read-committed}]
    (redemption/redeem! tx realm-id grant)))

(defn- guarded
  "Executa f. A mensagem de uma SQLException do PostgreSQL pode trazer a linha recusada: uma inesperada vira outra
  falha, só com o rótulo fixo e o SQLSTATE, sem a original nem como causa."
  [label f]
  (try (f)
       (catch SQLException exception
         (throw (ex-info (str "preparo recusado pelo banco: " label " (SQLSTATE " (.getSQLState exception) ")") {})))))

(defn- issue-v017!
  "Como issue!, com preparo e decisão pelas assinaturas SQL da V017: na base revertida, o consentimento _v2 ainda
  confere a autenticação lendo o fator, que o dono da API já não lê."
  [runtime-ds {:keys [realm-id] :as fx}]
  (let [{:keys [browser code issued]} (opened! runtime-ds fx {})
        {:keys [intent-id cookie proof session]} browser
        [cookie-hash proof-hash session-hash] (map it/token-hash [cookie proof session])]
    (check "consentimento preparado pela V017"
           (= ["ok"]
              (mapv :intent_status
                    (guarded "preparo da V017"
                             #(d/query runtime-ds (str "SELECT intent_status FROM idp_api.prepare_oauth_intent("
                                                       "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea)")
                                       realm-id intent-id cookie-hash proof-hash session-hash)))))
    (check "código aprovado pela V017"
           (= ["approved"]
              (mapv :decision_status
                    (guarded "decisão da V017"
                             #(d/query runtime-ds (str "SELECT decision_status FROM idp_api.decide_oauth_intent("
                                                       "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, TRUE, ?::bytea)")
                                       realm-id intent-id cookie-hash proof-hash session-hash (it/token-hash code))))))
    issued))

(defn- redemptions
  "Resgates do realm: intenção e se foi revogado, com o instante da revogação."
  [{:keys [realm-id]}]
  (it/independent-query
   "SELECT intent_id, issuance_id, redeemed_at, revoked_at FROM oauth_redemptions WHERE realm_id = ? ORDER BY redeemed_at"
   realm-id))

(defn- revoked-at [fx intent-id]
  (some #(when (= intent-id (:intent_id %)) (:revoked_at %)) (redemptions fx)))

(defn- row-version
  "A transação que escreveu a versão atual da linha."
  [intent-id]
  (:version (first (it/independent-query "SELECT xmin::text AS version FROM oauth_redemptions WHERE intent_id = ?"
                                         intent-id))))

(defn- expire!
  "Envelhece o consentimento em dois minutos, mantendo os 60 s entre a aprovação e o prazo."
  [intent-id]
  (it/independent-query
   "UPDATE oauth_consents SET approved_at = approved_at - interval '2 minutes', code_expires_at = code_expires_at - interval '2 minutes' WHERE intent_id = ?"
   intent-id))

(deftest redeems-once-with-only-the-signing-data-and-revokes-on-a-valid-replay
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm-id user-id client] :as fx} (fixture! admin-ds runtime-ds "Resgate")
          nonce "  nonce com pontas  "
          oidc (issue! runtime-ds fx {:openid? true :nonce nonce})
          plain (issue! runtime-ds fx)
          result (redeem runtime-ds fx (:grant oidc))
          row (first (redemptions fx))]
      (check "só os dados de assinatura"
             (= {:status :ok :sub user-id :client-id client :audience audience :scopes #{"cursos:ler"} :openid? true
                 :nonce nonce :jti (:issuance_id row) :issued-at (.toInstant ^Timestamp (:redeemed_at row))
                 :intent-id (:intent-id oidc)}
                (dissoc result :auth-time :second-factor?)))
      (check "autenticação da sessão de senha"
             (and (instance? java.time.Instant (:auth-time result)) (false? (:second-factor? result))
                  (not (.isAfter ^java.time.Instant (:auth-time result) ^java.time.Instant (:issued-at result)))))
      (check "identificador aleatório" (uuid? (:jti result)))
      (is (= [(:intent-id oidc)] (mapv :intent_id (redemptions fx))))
      (check "sem revogação" (nil? (:revoked_at row)))
      (let [other (redeem runtime-ds fx (:grant plain))]
        ;; O adaptador só chama a V4: é a prova do OAuth puro pela entrada única do runtime.
        (check "OAuth sem OIDC"
               (and (= :ok (:status other)) (false? (:openid? other)) (nil? (:nonce other))
                    (not (contains? other :auth-time)) (not (contains? other :second-factor?))
                    (not= (:jti other) (:jti result)))))
      (testing "nada bruto gravado"
        (let [stored (:row (first (it/independent-query
                                   "SELECT string_agg(row_to_json(r)::text, '') AS row FROM oauth_redemptions r WHERE realm_id = ?"
                                   realm-id)))]
          (doseq [value [(:code (:grant oidc)) verifier]]
            (check "valor bruto no registro" (not (str/includes? stored value))))))
      (testing "a repetição válida revoga só aquele resgate, uma vez"
        (is (= :invalid-grant (:status (redeem runtime-ds fx (:grant oidc)))))
        (let [first-time (revoked-at fx (:intent-id oidc))
              version (row-version (:intent-id oidc))]
          (check "revogado" (some? first-time))
          (check "o vizinho não" (nil? (revoked-at fx (:intent-id plain))))
          (is (= :invalid-grant (:status (redeem runtime-ds fx (:grant oidc)))))
          (check "o primeiro instante fica" (= first-time (revoked-at fx (:intent-id oidc))))
          (check "a linha revogada não é reescrita" (= version (row-version (:intent-id oidc))))))
      (testing "vale depois do código vencido e do logout"
        (expire! (:intent-id plain))
        (auth/revoke-session! runtime-ds realm-id (:session fx))
        (is (= :invalid-grant (:status (redeem runtime-ds fx (:grant plain)))))
        (check "revogado" (some? (revoked-at fx (:intent-id plain)))))
      (is (= 2 (count (redemptions fx)))))))

(deftest a-wrong-binding-neither-consumes-nor-revokes-whatever-the-resource
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [client] :as fx} (fixture! admin-ds runtime-ds "Vínculos")
          neighbour (fixture! admin-ds runtime-ds "Vínculos vizinho")
          {:keys [grant intent-id]} (issue! runtime-ds fx)
          wrong-bindings [["cliente de outro realm" fx {:client-id (:client neighbour)}]
                          ["cliente inexistente" fx {:client-id (UUID/randomUUID)}]
                          ["cliente ausente" fx {:client-id nil}]
                          ["cliente em texto" fx {:client-id (str client)}]
                          ["redirect com barra" fx {:redirect-uri (str redirect "/")}]
                          ["redirect com espaço" fx {:redirect-uri (str redirect " ")}]
                          ["redirect ausente" fx {:redirect-uri nil}]
                          ["outro código" fx {:code (secret)}]
                          ["código fora da forma" fx {:code "curto"}]
                          ["outro verifier" fx {:code-verifier (apply str (repeat 43 "a"))}]
                          ["verifier com espaço antes" fx {:code-verifier (str " " verifier)}]
                          ["verifier com espaço depois" fx {:code-verifier (str verifier " ")}]
                          ["challenge no lugar do verifier" fx {:code-verifier challenge}]
                          ["verifier ausente" fx {:code-verifier nil}]
                          ["realm vizinho" neighbour {}]]
          ;; Cliente que o realm não tem: a V020 responde invalid_client antes de olhar o código.
          unknown-client #{"cliente de outro realm" "cliente inexistente" "realm vizinho"}
          wrong-resources ["https://api.example.test/outra" (str audience "/") (str audience " ") ""
                           (str audience "\u0000")]
          wrong-bindings-refused
          (fn []
            (let [before (redemptions fx)]
              (doseq [[label realm changes] wrong-bindings
                      resource [nil audience "https://api.example.test/outra"]]
                (is (= (if (unknown-client label) :invalid-client :invalid-grant)
                       (:status (redeem runtime-ds realm (merge grant changes {:resource resource}))))
                    (str label " / " (some? resource))))
              (check "nada mudou" (= before (redemptions fx)))))]
      (testing "antes do primeiro uso, o alvo errado também não consome"
        (wrong-bindings-refused)
        (doseq [resource wrong-resources]
          (is (= :invalid-target (:status (redeem runtime-ds fx (assoc grant :resource resource))))
              (pr-str resource)))
        (is (empty? (redemptions fx))))
      (testing "resource literal da audiência é aceito"
        (is (= :ok (:status (redeem runtime-ds fx (assoc grant :resource audience))))))
      (testing "depois de usado, também não revoga"
        (wrong-bindings-refused)
        (check "sem revogação" (nil? (revoked-at fx intent-id))))
      (testing "a repetição com a prova correta revoga"
        (is (= :invalid-grant (:status (redeem runtime-ds fx grant))))
        (check "revogado" (some? (revoked-at fx intent-id)))))))

(deftest the-same-wrong-target-never-hides-a-dead-code-or-a-replay
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              one (d/connect "RUNTIME")
              another (d/connect "RUNTIME")]
    (let [fx (fixture! admin-ds runtime-ds "Alvo")
          used (issue! runtime-ds fx)
          used-then-expired (issue! runtime-ds fx)
          unused-expired (issue! runtime-ds fx)
          neighbour (issue! runtime-ds fx)
          misdirected #(assoc (:grant %) :resource "https://api.example.test/outra")]
      (is (= :ok (:status (redeem one fx (:grant neighbour)))))
      (let [untouched (row-version (:intent-id neighbour))]
        (testing "primeiro uso elegível: o alvo é recusado e o código fica"
          (is (= :invalid-target (:status (redeem one fx (misdirected used)))))
          (is (nil? (row-version (:intent-id used))))
          (is (= :ok (:status (redeem one fx (:grant used))))))
        (testing "sem uso e vencido: invalid-grant, sem efeito"
          (expire! (:intent-id unused-expired))
          (is (= :invalid-grant (:status (redeem another fx (misdirected unused-expired)))))
          (is (nil? (row-version (:intent-id unused-expired)))))
        (testing "já usado, com a prova errada: sem efeito"
          (let [version (row-version (:intent-id used))
                wrong-proof (assoc (misdirected used) :code-verifier (apply str (repeat 43 "a")))]
            (is (= :invalid-grant (:status (redeem another fx wrong-proof))))
            (is (= version (row-version (:intent-id used))))
            (check "sem revogação" (nil? (revoked-at fx (:intent-id used))))))
        (testing "já usado, com a prova correta por outra conexão: revoga uma vez"
          (is (= :invalid-grant (:status (redeem another fx (misdirected used)))))
          (let [revoked (revoked-at fx (:intent-id used))
                version (row-version (:intent-id used))]
            (check "revogação confirmada" (some? revoked))
            (is (= :invalid-grant (:status (redeem another fx (misdirected used)))))
            (is (= version (row-version (:intent-id used))))
            (check "mesmo instante" (= revoked (revoked-at fx (:intent-id used))))))
        (testing "usado e depois vencido: a repetição ainda revoga"
          (is (= :ok (:status (redeem one fx (:grant used-then-expired)))))
          (expire! (:intent-id used-then-expired))
          (is (= :invalid-grant (:status (redeem another fx (misdirected used-then-expired)))))
          (check "revogado" (some? (revoked-at fx (:intent-id used-then-expired)))))
        (is (= untouched (row-version (:intent-id neighbour))))
        (check "o vizinho não foi revogado" (nil? (revoked-at fx (:intent-id neighbour))))))))

(deftest a-first-use-requires-a-current-code-session-account-access-and-scopes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [issued #(let [fx (fixture! admin-ds runtime-ds "Primeiro uso")]
                    [fx (issue! runtime-ds fx)])
          sql! it/independent-query
          grant! #(access/grant! admin-ds (str (:realm-id %)) (str (:app %)) (str (:user-id %)))
          revoke! #(access/revoke! admin-ds (str (:realm-id %)) (str (:app %)) (str (:user-id %)))]
      (doseq [[label break!]
              [["logout" #(auth/revoke-session! runtime-ds (:realm-id %) (:session %))]
               ["sessão ociosa vencida"
                #(sql! "UPDATE realm_sessions SET idle_expires_at = clock_timestamp() - interval '1 second' WHERE token_hash = ?"
                       (it/token-hash (:session %)))]
               ["sessão no prazo absoluto"
                #(sql! "UPDATE realm_sessions SET absolute_expires_at = clock_timestamp() - interval '1 second' WHERE token_hash = ?"
                       (it/token-hash (:session %)))]
               ;; Direto na linha, para isolar a conferência do titular e do realm da perda da sessão.
               ["titular inativo"
                #(sql! "UPDATE realm_users SET active = false, suspension_protection = 'operator_required' WHERE id = ?"
                       (:user-id %))]
               ["realm inativo" #(sql! "UPDATE realms SET active = false WHERE id = ?" (:realm-id %))]
               ["realm desativado e reativado"
                #(do (realms/set-active! admin-ds (str (:realm-id %)) false)
                     (realms/set-active! admin-ds (str (:realm-id %)) true))]
               ["destino do cliente alterado"
                #(sql! "UPDATE application_clients SET redirect_uri = 'https://lena.example.test/outro' WHERE id = ?"
                       (:client %))]
               ["acesso revogado" revoke!]
               ["acesso revogado e concedido de novo" #(do (revoke! %) (grant! %))]
               ["conjunto vazio" #(permit! admin-ds % (:client %))]
               ["conjunto vazio e reposto"
                #(do (permit! admin-ds % (:client %))
                     (permit! admin-ds % (:client %) "cursos:ler" "cursos:escrever"))]
               ["escopo consentido retirado e reposto"
                #(do (permit! admin-ds % (:client %) "cursos:escrever")
                     (permit! admin-ds % (:client %) "cursos:ler" "cursos:escrever"))]]]
        (let [[fx {:keys [grant]}] (issued)]
          (guarded label #(break! fx))
          (doseq [resource [nil "https://api.example.test/outra"]]
            (is (= :invalid-grant (:status (redeem runtime-ds fx (assoc grant :resource resource))))
                (str label " / " (some? resource))))
          (is (empty? (redemptions fx)) label)))
      (testing "código vencido"
        (let [[fx {:keys [grant intent-id]}] (issued)]
          (expire! intent-id)
          (is (= :invalid-grant (:status (redeem runtime-ds fx grant))))
          (is (empty? (redemptions fx)))))
      (testing "grant repetido, expansão e mudanças alheias preservam só o que foi consentido"
        (doseq [[label change!]
                [["grant repetido" grant!]
                 ["expansão" #(permit! admin-ds % (:client %) "cursos:ler" "cursos:escrever" "cursos:apagar")]
                 ["retirada de escopo não consentido" #(permit! admin-ds % (:client %) "cursos:ler")]
                 ["conjunto vazio de outro cliente"
                  #(let [other (:id (clients/create! admin-ds (str (:realm-id %)) (str (:app %)) redirect))]
                     (permit! admin-ds % other))]]]
          (let [[fx {:keys [grant]}] (issued)
                _ (change! fx)
                result (redeem runtime-ds fx grant)]
            (is (= :ok (:status result)) label)
            (check label (= #{"cursos:ler"} (:scopes result)))))))))

(defn- backend-pid [connection]
  (:pid (first (d/query connection "SELECT pg_backend_pid() AS pid"))))

(defn- while-locked
  "holder já tem a trava do realm numa transação aberta. Troca o código numa conexão do runtime, espera o bloqueio,
  chama release, que encerra a transação de holder, e devolve o resultado da troca."
  [^Connection holder observer fx grant release]
  (with-open [waiter (d/connect "RUNTIME")]
    (let [holder-pid (backend-pid holder)
          waiter-pid (backend-pid waiter)
          result (future (redeem waiter fx grant))]
      (try
        (is (it/wait-for-blocked-backend observer waiter-pid holder-pid 5000))
        (release holder)
        (deref result 5000 {:status ::timeout})
        (finally (future-cancel result))))))

(defn- holding
  "Executa f com uma conexão do papel, em transação que f deixa aberta."
  [role f]
  (with-open [holder (d/connect role)]
    (.setAutoCommit holder false)
    (f holder)))

(defn- commit! [^Connection connection]
  (.commit connection))

(deftest waiting-on-the-realm-lock-sees-what-committed-meanwhile
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (testing "código vencido durante a espera"
      (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Espera")
            {:keys [grant intent-id]} (issue! runtime-ds fx)]
        (it/independent-query "UPDATE oauth_consents SET approved_at = clock_timestamp() - interval '58 seconds', code_expires_at = clock_timestamp() + interval '1 second' WHERE intent_id = ?"
                              intent-id)
        (holding "ADMIN"
                 (fn [holder]
                   (auth/lock-realm! holder realm-id)
                   (is (= :invalid-grant
                          (:status (while-locked holder observer fx grant
                                                 #(do (jdbc/execute! % ["SELECT pg_sleep(1.5)"])
                                                      (commit! %))))))))
        (is (empty? (redemptions fx)))))
    (testing "logout durante a espera"
      (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Logout")
            {:keys [grant]} (issue! runtime-ds fx)]
        (holding "ADMIN"
                 (fn [holder]
                   (auth/lock-realm! holder realm-id)
                   (jdbc/execute! holder ["DELETE FROM realm_sessions WHERE realm_id = ? AND token_hash = ?"
                                          realm-id (it/token-hash session)])
                   (is (= :invalid-grant (:status (while-locked holder observer fx grant commit!))))))
        (is (empty? (redemptions fx)))))
    (testing "duas trocas: uma emissão, e a segunda é repetição válida"
      (let [fx (fixture! admin-ds runtime-ds "Concorrência")
            {:keys [grant intent-id]} (issue! runtime-ds fx)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= :ok (:status (redemption/redeem! holder (:realm-id fx) grant))))
                   (is (= :invalid-grant (:status (while-locked holder observer fx grant commit!))))))
        (is (= 1 (count (redemptions fx))))
        (check "revogado" (some? (revoked-at fx intent-id)))))))

(deftest a-failed-signature-undoes-the-redemption
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              observer (d/superuser)]
    (testing "a exceção do chamador desfaz o consumo"
      (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Assinatura")
            {:keys [grant]} (issue! runtime-ds fx)]
        (is (= ::signature
               (try (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                      (is (= :ok (:status (redemption/redeem! tx realm-id grant))))
                      (throw (ex-info "Assinatura sintética recusada" {:code ::signature})))
                    (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))
        (is (empty? (redemptions fx)))
        (is (= :ok (:status (redeem runtime-ds fx grant))))))
    (testing "o concorrente que esperava vence"
      (let [fx (fixture! admin-ds runtime-ds "Assinatura concorrente")
            {:keys [grant intent-id]} (issue! runtime-ds fx)]
        (holding "RUNTIME"
                 (fn [holder]
                   (is (= :ok (:status (redemption/redeem! holder (:realm-id fx) grant))))
                   (is (= :ok (:status (while-locked holder observer fx grant
                                                     (fn [^Connection connection] (.rollback connection))))))))
        (is (= 1 (count (redemptions fx))))
        (check "sem revogação" (nil? (revoked-at fx intent-id)))))))

(def ^:private call
  "SELECT * FROM idp_api.redeem_oauth_code_v4(gen_random_uuid(), gen_random_uuid(), NULL, 'https://a.example.test/cb', sha256('a'), 'c', NULL, NULL)")

;; Entradas anteriores ao corte da V030: só o dono as executa.
(def ^:private legacy-calls
  ["SELECT * FROM idp_api.redeem_oauth_code(NULL, NULL, NULL, NULL, NULL, NULL)"
   "SELECT * FROM idp_api.redeem_oauth_code_v2(NULL, NULL, NULL, NULL, NULL, NULL, NULL)"
   "SELECT * FROM idp_api.redeem_oauth_code_v3(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)"])

(deftest only-a-runtime-read-committed-transaction-redeems
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              runtime (d/connect "RUNTIME")]
    (let [{:keys [realm-id] :as fx} (fixture! admin-ds runtime-ds "Transação")
          {:keys [grant]} (issue! runtime-ds fx)
          code #(try (%) nil
                     (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))]
      (testing "autocommit é recusado"
        (is (= :transaction-required (code #(redemption/redeem! runtime realm-id grant)))))
      (testing "fora de READ COMMITTED a função recusa"
        (doseq [isolation [:repeatable-read :serializable]]
          (is (= "25000" (d/sql-state #(jdbc/with-transaction [tx runtime-ds {:isolation isolation}]
                                         (redemption/redeem! tx realm-id grant))))
              (name isolation))))
      (testing "conexão que pode registrar parâmetros não os envia"
        (is (= :unsafe-database-logging
               (code #(jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
                        (jdbc/execute! tx ["SET LOCAL debug_print_plan = on"])
                        (redemption/redeem! tx realm-id grant))))))
      (is (empty? (redemptions fx)))
      (testing "o runtime executa a função e não alcança a tabela"
        (is (nil? (d/sql-state #(jdbc/execute! runtime [call]))))
        (is (= "22023" (d/sql-state #(jdbc/execute! runtime ["SELECT * FROM idp_api.redeem_oauth_code_v4(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)"]))))
        (doseq [statement legacy-calls]
          (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement))
        (doseq [statement ["SELECT intent_id FROM public.oauth_redemptions WHERE FALSE"
                           "UPDATE public.oauth_redemptions SET revoked_at = NULL WHERE FALSE"
                           "DELETE FROM public.oauth_redemptions WHERE FALSE"
                           "SELECT code_hash FROM public.oauth_consents WHERE FALSE"]]
          (is (= "42501" (d/sql-state #(jdbc/execute! runtime [statement]))) statement)))
      (testing "operador, provisionador e emissores não executam"
        (doseq [role ["OPERATOR" "ADMIN" "MAILER" "RECOVERY"]]
          (with-open [connection (d/connect role)]
            (is (= "42501" (d/sql-state #(jdbc/execute! connection [call]))) role))))
      (testing "as recusas não gastaram o código"
        (is (= :ok (:status (redeem runtime-ds fx grant))))))))

(def ^:private catalog-queries
  ;; Privilégio a privilégio e ordenado: reconceder pode trocar a ordem dos itens de uma ACL sem mudar o alcance.
  ["SELECT p.proname::text AS name, p.proowner::regrole::text AS owner, a.grantee::regrole::text AS grantee, a.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'idp_api'::regnamespace ORDER BY 1, 3"
   "SELECT c.relname::text AS name, a.grantee::regrole::text AS grantee, a.privilege_type, a.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' ORDER BY 1, 2, 3"
   "SELECT c.relname::text AS name, t.attname::text AS column_name, a.grantee::regrole::text AS grantee, a.privilege_type, a.is_grantable FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE c.relnamespace = 'public'::regnamespace ORDER BY 1, 2, 3, 4"])

(def ^:private data-queries
  ["SELECT row_to_json(i)::text AS row FROM oauth_intents i ORDER BY i.id"
   "SELECT row_to_json(c)::text AS row FROM oauth_consents c ORDER BY c.intent_id"
   "SELECT row_to_json(r)::text AS row FROM oauth_redemptions r ORDER BY r.intent_id"])

;; A reversão documentada em docs/oauth-resgate.md, como o idp_migrator a executa, precedida do que a V019 exige
;; (docs/oauth-concessoes.md): a auditoria dela referencia o resgate. Antes saem as três funções e as gerações da V022,
;; que também o referenciam, e, da V030, a V4 e a leitura do fator: com elas a matriz trataria o banco como pela metade.
;; O SELECT de created_at fica: os controles do pedido, da mesma V030, continuam de pé e o leem. Sem CASCADE.
(def ^:private revert-statements
  ["SET LOCAL ROLE idp_api_owner"
   "DROP FUNCTION idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)"
   "DROP FUNCTION idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)"
   "DROP FUNCTION idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea)"
   "DROP FUNCTION idp_api.oauth_refresh_policy(uuid, uuid)"
   "DROP FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)"
   "DROP FUNCTION idp_api.list_oauth_grants(uuid, bytea)"
   "DROP FUNCTION idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid)"
   "DROP FUNCTION idp_api.oauth_grant_eligible(uuid, uuid, timestamptz)"
   "RESET ROLE"
   "DROP INDEX public.oauth_consents_owner_idx"
   "DROP TABLE public.oauth_grant_revocations"
   "DROP TABLE public.oauth_refresh_generations"
   "DROP TABLE public.oauth_redemptions"
   "REVOKE SELECT (nonce, code_challenge) ON public.oauth_intents FROM idp_api_owner"
   "REVOKE SELECT (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at) ON public.oauth_consents FROM idp_api_owner"
   "REVOKE SELECT (mfa_credential_id) ON public.realm_sessions FROM idp_api_owner"])

(defn- sql-failure [f]
  (try (f) nil
       (catch SQLException exception [(.getSQLState exception) (ex-message exception)])))

(def ^:private main-database "poc_idp_local_test")
(def ^:private redirected ["MIGRATION" "ADMIN" "OPERATOR" "RUNTIME"])

(defn- url-property [role]
  (str "IDP_" role "_DATABASE_URL"))

(defn- require-database!
  "Lança se connectable não estiver em database: um is só registraria, e o cenário seguiria até o DDL. A falha não leva
  URL, credencial nem causa."
  [label connectable database]
  (when-not (= database (guarded label #(:database (first (d/query connectable
                                                                   "SELECT current_database() AS database")))))
    (throw (ex-info (str "banco inesperado em " label) {:connection label}))))

(defn- require-connections!
  "Exige database no superusuário e nos quatro papéis, pelas URLs em vigor."
  [database]
  (with-open [root (guarded "superusuário" #(d/superuser))]
    (require-database! "superusuário" root database))
  (doseq [role redirected]
    (with-open [connection (guarded role #(d/connect role))]
      (require-database! role connection database))))

(defn- matrix-sql
  "A matriz de privilégios para o banco dado."
  [database]
  (str/replace (slurp "test/fixtures/grants.sql") main-database database))

(defn- with-isolated-database
  "Banco descartável no mesmo contêiner, instalado como o principal, com as conexões de teste apontadas para ele
  enquanto f roda. A reinstalação da V022 recusa qualquer vínculo ligado: aqui não há nenhum de outro cenário. Nada é
  criado sem as cinco conexões no banco da fixture, nem alterado sem as cinco no descartável. Papéis são do contêiner:
  o banco próprio não os isola."
  [database f]
  (require-connections! main-database)
  (let [original (into {} (map (fn [role] [role (System/getProperty (url-property role))])) redirected)]
    (with-open [root (d/superuser)]
      (jdbc/execute! root [(str "CREATE DATABASE " database)]))
    (try
      (doseq [[role url] original]
        (System/setProperty (url-property role) (str/replace url (str "/" main-database) (str "/" database))))
      (require-connections! database)
      (with-open [root (d/superuser)]
        (doseq [statement ["ALTER SCHEMA public OWNER TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator"
                           (slurp "test/fixtures/api-bootstrap.sql")]]
          (jdbc/execute! root [statement])))
      (with-open [migrator (d/connect "MIGRATION")]
        (migrations/migrate! migrator))
      (with-open [root (d/superuser)]
        (jdbc/execute! root [(matrix-sql database)]))
      (f)
      (finally
        (doseq [[role url] original]
          (System/setProperty (url-property role) url))
        (with-open [root (d/superuser)]
          (jdbc/execute! root [(str "DROP DATABASE " database " WITH (FORCE)")]))))))

(defn- run-isolated-then-fail
  "Roda f no banco descartável e sai dele por uma exceção provocada: as quatro URLs e o banco inicial têm de voltar, e
  o descartável, sumir."
  [database f]
  (let [urls #(mapv (fn [role] (System/getProperty (url-property role))) redirected)
        original (urls)
        exit (try (with-isolated-database
                    database
                    (fn []
                      (f)
                      (throw (ex-info "Saída excepcional provocada" {:code ::provoked}))))
                  (catch clojure.lang.ExceptionInfo exception
                    (if (= ::provoked (:code (ex-data exception)))
                      ::provoked
                      (throw exception))))]
    (is (= ::provoked exit) "a exceção atravessa o banco descartável")
    (check "quatro URLs restauradas" (= original (urls)))
    (require-connections! main-database)
    (with-open [root (d/superuser)]
      (is (= [{:total 0}] (d/query root "SELECT count(*) AS total FROM pg_database WHERE datname = ?" database))
          "banco descartável removido"))))

(deftest reapplies-populated-refuses-undue-reach-and-reverts-to-v017
  (run-isolated-then-fail
   "poc_idp_revert_test"
   (fn []
     (with-open [admin-ds (db/datasource :admin)
                 runtime-ds (db/datasource :runtime)
                 migrator (d/connect "MIGRATION")
                 root (d/superuser)]
       (let [isolated! #(doseq [[label connectable] [["root" root] ["migrador" migrator]
                                                     ["pool admin" admin-ds] ["pool runtime" runtime-ds]]]
                          (require-database! label connectable "poc_idp_revert_test"))
             _ (isolated!)
             fx (fixture! admin-ds runtime-ds "Reaplicação")
             _ (check "resgate gravado" (= :ok (:status (redeem runtime-ds fx (:grant (issue! runtime-ds fx))))))
             _ (issue! runtime-ds fx)
             catalog #(mapv (partial d/query root) catalog-queries)
             data #(mapv (partial d/query root) data-queries)
             migrate #(migrations/migrate! migrator)
             matrix #(with-open [connection (d/superuser)]
                       (require-database! "matriz" connection "poc_idp_revert_test")
                       (jdbc/execute! connection [(matrix-sql "poc_idp_revert_test")]))
             signature "idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)"
             installed (catalog)
             populated (data)]
         (testing "reaplicar migrate e matriz não muda catálogo nem dados"
           (is (:applied (migrate)))
           (matrix)
           (check "catálogo" (= installed (catalog)))
           (check "dados" (= populated (data))))
         (testing "alcance indevido é recusado"
           (doseq [[grant revoke finding paths]
                   (concat
                    ;; MAINTAIN existe desde o PostgreSQL 17.
                    (when (<= 170000 (:version (first (d/query root "SELECT current_setting('server_version_num')::int AS version"))))
                      [["GRANT MAINTAIN ON oauth_redemptions TO idp_runtime"
                        "REVOKE MAINTAIN ON oauth_redemptions FROM idp_runtime"
                        "resgate OAuth: acesso direto de idp_runtime" [migrate matrix]]
                       ["GRANT MAINTAIN ON oauth_redemptions TO idp_api_owner"
                        "REVOKE MAINTAIN ON oauth_redemptions FROM idp_api_owner"
                        "MAINTAIN" [migrate matrix]]])
                    [["GRANT SELECT (revoked_at) ON oauth_redemptions TO idp_runtime"
                      "REVOKE SELECT (revoked_at) ON oauth_redemptions FROM idp_runtime"
                      "resgate OAuth: acesso direto de idp_runtime" [migrate matrix]]
                     ["GRANT SELECT ON oauth_redemptions TO idp_operator"
                      "REVOKE SELECT ON oauth_redemptions FROM idp_operator"
                      "resgate OAuth: acesso direto de" [migrate matrix]]
                     ["GRANT SELECT (realm_id) ON oauth_redemptions TO idp_api_owner"
                      "REVOKE SELECT (realm_id) ON oauth_redemptions FROM idp_api_owner"
                      "privilégio excessivo: oauth_redemptions.realm_id:SELECT" [migrate]]
                     ["GRANT DELETE ON oauth_redemptions TO idp_api_owner"
                      "REVOKE DELETE ON oauth_redemptions FROM idp_api_owner"
                      "privilégio excessivo: oauth_redemptions:DELETE" [migrate]]
                     ["GRANT SELECT (approved_at) ON oauth_consents TO idp_api_owner"
                      "REVOKE SELECT (approved_at) ON oauth_consents FROM idp_api_owner"
                      "privilégio excessivo: oauth_consents.approved_at:SELECT" [migrate]]
                     ["GRANT SELECT (redeemed_at) ON oauth_redemptions TO idp_admin_like"
                      "REVOKE SELECT (redeemed_at) ON oauth_redemptions FROM idp_admin_like"
                      "V018: ACL incompatível" [migrate]]
                     [(str "GRANT EXECUTE ON FUNCTION " signature " TO idp_admin_like")
                      (str "REVOKE EXECUTE ON FUNCTION " signature " FROM idp_admin_like")
                      "ACL inesperada em redeem_oauth_code: idp_admin_like" [migrate]]
                     [(str "GRANT EXECUTE ON FUNCTION " signature " TO idp_admin_like")
                      (str "REVOKE EXECUTE ON FUNCTION " signature " FROM idp_admin_like")
                      "resgate OAuth ao alcance de idp_admin_like" [matrix]]
                     ["GRANT idp_runtime TO idp_cli_operator WITH INHERIT FALSE, SET TRUE"
                      "REVOKE idp_runtime FROM idp_cli_operator"
                      "resgate OAuth ao alcance de idp_cli_operator" [migrate]]])]
             (jdbc/execute! root [grant])
             (try
               (doseq [path paths]
                 (let [[state message] (sql-failure path)]
                   (is (= "42501" state) finding)
                   (check (str "motivo: " finding) (str/includes? (str message) finding))))
               (finally (jdbc/execute! root [revoke]))))
           (check "catálogo" (= installed (catalog)))
           (check "dados" (= populated (data))))
         (testing "a fixture não tem vínculo com refresh ligado, o que a reinstalação da V022 exige"
           (is (= [{:ligados 0}]
                  (d/query root "SELECT count(*) AS ligados FROM (SELECT DISTINCT ON (realm_id, application_id, client_id, resource_id) refresh_enabled FROM client_scope_sets ORDER BY realm_id, application_id, client_id, resource_id, id DESC) AS latest WHERE latest.refresh_enabled"))))
         (testing "reverte para a V017 e a V018 volta a aplicar sobre consentimento já gravado"
           (isolated!)
           (try
             (jdbc/with-transaction [tx migrator]
               (doseq [statement revert-statements]
                 (jdbc/execute! tx [statement])))
             (with-redefs [migrations/migrations (vec (take 17 migrations/migrations))]
               (is (:applied (migrate))))
             (matrix)
             (is (= [{:gone true}]
                    (d/query root "SELECT to_regclass('public.oauth_redemptions') IS NULL AND to_regclass('public.oauth_grant_revocations') IS NULL AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname IN ('redeem_oauth_code', 'oauth_grant_eligible', 'list_oauth_grants', 'revoke_oauth_grant')) AND NOT has_column_privilege('idp_api_owner', 'public.oauth_consents', 'code_hash', 'SELECT') AND NOT has_column_privilege('idp_api_owner', 'public.oauth_intents', 'nonce', 'SELECT') AND to_regclass('public.oauth_refresh_generations') IS NULL AND to_regclass('public.oauth_refresh_generations_live_unique') IS NULL AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname IN ('oauth_refresh_policy', 'redeem_oauth_code_v3', 'rotate_oauth_refresh')) AS gone")))
             (let [{:keys [grant]} (issue-v017! runtime-ds fx)]
               (is (:applied (migrate)))
               (matrix)
               (check "catálogo" (= installed (catalog)))
               (is (= :ok (:status (redeem runtime-ds fx grant)))))
             (finally
               (migrate)
               (matrix)))))))))
