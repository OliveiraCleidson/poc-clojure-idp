(ns poc-idp.oauth-introspection-test
  "Decisão da introspecção (V024, OAuth-15) pelo caminho real, sem HTTP: poc-idp.oauth.introspection/introspect! sobre
  PostgreSQL, com o assinador de produção. Banco próprio de poc-idp.introspection-database. Seletor previsto, ainda não
  registrado no test_runner: --oauth-introspection-tests.

  Token, segredo, derivado e linha não aparecem no relatório de uma falha: as respostas viram uma palavra fixa, as
  linhas só são comparadas e uma exceção sai apenas com a classe e o SQLSTATE."
  (:require [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :refer
             [catalog-queries guarded reapply-paths require-silent! require-silent-superuser! resource! snapshot with-database]]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-rotation-test :as rotation-test]
            [poc-idp.oauth-rotation-jti-test :as jti-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth.introspection :as introspection]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.realms :as realms])
  (:import [com.nimbusds.jose JOSEException]
           [java.security ProviderException]
           [java.sql Connection SQLException]
           [java.util UUID]
           [javax.sql DataSource]))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private approve-code! @#'redemption-test/issue!)
(def ^:private permit! @#'redemption-test/permit!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private issue-v3! @#'rotation-test/issue-v3!)
(def ^:private rotate! @#'rotation-test/rotate!)
(def ^:private policy-on! @#'rotation-test/policy-on!)
(def ^:private set-policy! @#'rotation-test/set-policy!)
(def ^:private origin @#'jti-test/origin)
(def ^:private shared-jti @#'jti-test/shared-jti)
(def ^:private ephemeral-keys @#'jti-test/ephemeral-keys)
(def ^:private require-exposure-clear! @#'jti-test/require-exposure-clear!)
(def ^:private redemption-record @#'jti-test/redemption-record)
(def ^:private generation-record @#'jti-test/generation-record)
(def ^:private claims-input @#'jti-test/claims-input)
(def ^:private force-issuance! @#'jti-test/force-issuance!)
(def ^:private opened @#'jti-test/opened)

(use-fixtures :once with-database)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- in-scenario
  "Os datasources guardados e a conexão de superusuário do cenário. Todo cadastro, resgate e giro sai de uma conexão
  conferida."
  [run]
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)
                root (d/superuser)]
      (require-exposure-clear! admin-ds runtime-ds)
      (run (guarded admin-ds) (guarded runtime-ds) root))
    (catch Exception failure
      (let [sql (first (filter #(instance? SQLException %) (take-while some? (iterate ex-cause failure))))]
        (is false (str "exceção inesperada " (.getSimpleName (class failure))
                       " SQLSTATE " (if sql (.getSQLState ^SQLException sql) "-")))))))

;; --- credencial da API ------------------------------------------------------

(defn- operator-status
  "A função de gestão numa conexão e transação próprias do operador, com prazo de trava e de comando; o parâmetro só
  segue se o próprio handle não o registrar."
  [sql & params]
  (with-open [operator (d/connect "OPERATOR")]
    (jdbc/with-transaction [tx operator {:isolation :read-committed}]
      (jdbc/execute! tx ["SET LOCAL lock_timeout = '2s'"])
      (jdbc/execute! tx ["SET LOCAL statement_timeout = '5s'"])
      (require-silent! tx)
      (:status (first (apply d/query tx sql params))))))

(defn- add-credential! [realm-id resource-id secret-text]
  (let [credential (UUID/randomUUID)
        status (operator-status
                (str "SELECT idp_api.add_oauth_introspection_credential(?::uuid, ?::uuid, ?::uuid, ?::bytea, "
                     "?::uuid) AS status")
                realm-id resource-id credential (it/token-hash secret-text) (UUID/randomUUID))]
    (check "credencial de introspecção criada" (= "ok" status))
    credential))

(defn- retirement-status [realm-id resource-id credential]
  (operator-status
   (str "SELECT idp_api.retire_oauth_introspection_credential(?::uuid, ?::uuid, ?::uuid, ?::uuid) "
        "AS status")
   realm-id resource-id credential (UUID/randomUUID)))

(defn- retire-credential! [realm-id resource-id credential]
  (let [status (retirement-status realm-id resource-id credential)]
    (check "credencial de introspecção retirada" (= "ok" status))))

;; --- cenário ----------------------------------------------------------------

(defn- setup!
  "Cliente confidencial com a política de refresh ligada, a API da fixture e uma credencial de introspecção dela."
  [admin-ds runtime-ds label]
  (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds label))
        resource-id (parse-uuid (str (:api fx)))
        resource-secret (secret)]
    (policy-on! admin-ds fx)
    (assoc fx
           :resource-id resource-id
           :resource-secret resource-secret
           :resource-credential (add-credential! (:realm-id fx) resource-id resource-secret))))

(defn- family!
  "Raiz nova: código aprovado e trocado, com a geração zero. O refresh corrente fica só em memória."
  [runtime-ds fx overrides]
  (let [approved (approve-code! runtime-ds fx overrides)
        refresh (secret)
        row (issue-v3! runtime-ds fx approved (:secret fx) refresh)]
    (check "resgate concluído" (and (= "ok" (:redemption_status row)) (:refresh_created row)))
    {:intent-id (:intent-id approved) :refresh refresh :generation 0}))

(defn- turn!
  "Gira a raiz uma vez e devolve o estado com o sucessor."
  [runtime-ds fx family]
  (let [successor (secret)
        row (rotate! runtime-ds fx (:client fx) (:secret fx) (:refresh family) successor nil nil (UUID/randomUUID))]
    (check "giro concluído" (= "ok" (:redemption_status row)))
    (-> family (assoc :refresh successor) (update :generation inc))))

(defn- mint
  "O access token do assinador real sobre uma emissão lida do banco. kind nil é a forma do resgate."
  [signing-keys row instant-column kind]
  (let [sign (signing/signer signing-keys origin (:realm_id row))]
    (get (sign (claims-input row (get row instant-column) kind)) "access_token")))

(defn- code-token [signing-keys family]
  (mint signing-keys (redemption-record (:intent-id family)) :redeemed_at nil))

(defn- turn-token [signing-keys family]
  (mint signing-keys (generation-record (:intent-id family) (:generation family)) :issued_at :refresh))

(defn- claim [signing-keys realm-id token claim-name]
  (get (second (opened signing-keys realm-id token)) claim-name))

;; --- decisão e efeitos ------------------------------------------------------

(defn- context [runtime-ds signing-keys {:keys [realm-id resource-id resource-secret]}]
  {:runtime-ds runtime-ds
   :signing-keys signing-keys
   :realm-id realm-id
   :resource-id resource-id
   :secret-text resource-secret})

(defn- decision
  "A palavra do status. Resposta com qualquer outra chave ou valor, e exceção, viram palavra fixa, sem dados."
  [{:keys [runtime-ds signing-keys realm-id resource-id secret-text]} token]
  (try
    (let [result (introspection/introspect! runtime-ds signing-keys origin realm-id
                                            {:resource-id resource-id
                                             :secret-hash (it/token-hash secret-text)
                                             :token token})]
      (if (and (map? result)
               (= [:status] (vec (keys result)))
               (#{:active :inactive :invalid-client :unavailable} (:status result)))
        (:status result)
        :fora-do-contrato))
    (catch Throwable _ :excecao)))

(defn- within-deadline
  "(f) noutra thread, com prazo: uma chamada presa vira palavra fixa."
  [f]
  (let [call (future (f))
        answer (deref call 30000 :prazo-esgotado)]
    (future-cancel call)
    answer))

(defn- failing-verification
  "No lugar de signature-verified?: conta a chegada, roda during e lança a falha técnica sintética."
  [attempts failure during]
  (fn [& _]
    (swap! attempts inc)
    (during)
    (throw (failure))))

(defn- stored-rows
  "Toda linha de toda tabela pública, com a transação que a escreveu. Só é comparado, nunca impresso."
  [root]
  (into {}
        (for [{table-name :name} (d/query root (str "SELECT relname::text AS name FROM pg_class WHERE relkind = 'r' "
                                                    "AND relnamespace = 'public'::regnamespace ORDER BY 1"))]
          [table-name (d/query root (str "SELECT row_to_json(t)::text AS data, t.xmin::text AS version FROM public.\""
                                         table-name "\" t ORDER BY 1, 2"))])))

(def ^:private direct-query
  (str "SELECT decision_status, decision_subject, decision_client, decision_audience, decision_scopes, "
       "decision_issued_at, decided_at FROM idp_api.introspect_oauth_access("
       "?::uuid, ?::uuid, ?::bytea, ?::text, ?::uuid)"))

(defn- direct-rows
  "introspect_oauth_access pelo login do runtime, sem adaptador nem verificador, no modo de transação pedido."
  [runtime-ds mode {:keys [realm-id resource-id secret-text kind issuance-id]}]
  (with-open [^Connection connection (jdbc/get-connection runtime-ds)]
    (jdbc/with-transaction [tx connection]
      (jdbc/execute! tx [(str "SET TRANSACTION ISOLATION LEVEL " mode)])
      (require-silent! tx)
      (d/query tx direct-query realm-id resource-id (it/token-hash secret-text) kind issuance-id))))

(defn- direct-shape
  "O status do banco e se a linha traz os fatos da emissão. Nenhum valor deles sai daqui."
  [[row & others]]
  (let [facts (map #(get row %) [:decision_subject :decision_client :decision_audience :decision_scopes
                                 :decision_issued_at])]
    (cond
      (or (nil? row) others) :fora-do-contrato
      (every? nil? facts) [(:decision_status row) :sem-fatos]
      (every? some? facts) [(:decision_status row) :com-fatos]
      :else :fatos-parciais)))

(defn- expect!
  "Cada caso é [rótulo status token] e, opcionalmente, o que muda no contexto. Nenhuma das chamadas, inclusive as
  recusadas, pode escrever linha alguma, o que inclui a sessão."
  [root moment base cases]
  (let [before (stored-rows root)]
    (doseq [[label expected token overrides] cases]
      (is (= expected (decision (merge base overrides) token)) (str moment ": " label)))
    (check (str moment ": nenhuma linha escrita") (= before (stored-rows root)))))

(defn- every-case [expected labelled-tokens & [overrides]]
  (for [[label token] labelled-tokens]
    [label expected token overrides]))

;; --- provas -----------------------------------------------------------------

(deftest colliding-uuid-resolves-by-kind-and-revocation-stays-in-one-root
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id] :as fx} (setup! admin-ds runtime-ds "Introspecção por raiz")
           signing-keys (ephemeral-keys realm-id)
           base (context runtime-ds signing-keys fx)
           a0 (family! runtime-ds fx {:openid? true :nonce "nonce sintetico"})
           ;; Escopos diferentes: os fatos de uma raiz nunca servem de fatos da outra.
           b0 (family! runtime-ds fx {:scopes #{"cursos:escrever"}})
           a1 (turn! runtime-ds fx a0)
           b1 (turn! runtime-ds fx b0)
           _ (force-issuance! root :redemption (:intent-id a0) nil)
           _ (force-issuance! root :generation (:intent-id b0) 1)
           a-code (code-token signing-keys a0)
           a-first (turn-token signing-keys a1)
           b-code (code-token signing-keys b0)
           b-first (turn-token signing-keys b1)
           ;; Assinados de verdade, mas cada um com a forma de um tipo e os fatos da emissão do outro: quem procurar o
           ;; UUID na outra tabela quando o tipo do jti não confere, ou ignorar o prefixo, responde :active.
           b-facts-as-code (mint signing-keys (generation-record (:intent-id b0) 1) :issued_at nil)
           a-facts-as-turn (mint signing-keys (redemption-record (:intent-id a0)) :redeemed_at :refresh)
           crossed [["forma de resgate com os fatos do giro de B" b-facts-as-code]
                    ["forma de giro com os fatos do resgate de A" a-facts-as-turn]]
           family-a [["resgate de A" a-code] ["primeiro giro de A" a-first]]
           family-b [["resgate de B" b-code] ["primeiro giro de B" b-first]]]
       (check "o mesmo UUID no resgate de A e no giro de B, cada um com o texto do seu tipo"
              (and (= (str shared-jti) (claim signing-keys realm-id a-code "jti"))
                   (= (str "r." shared-jti) (claim signing-keys realm-id b-first "jti"))))
       (check "cruzados assinados com o mesmo UUID e distintos dos emitidos"
              (and (= (str shared-jti) (claim signing-keys realm-id b-facts-as-code "jti"))
                   (= (str "r." shared-jti) (claim signing-keys realm-id a-facts-as-turn "jti"))
                   (not= a-code b-facts-as-code)
                   (not= b-first a-facts-as-turn)))
       (check "há sessão do titular a preservar"
              (seq (it/independent-query "SELECT 1 AS one FROM realm_sessions WHERE user_id = ?" (:user-id fx))))
       (expect! root "duas raízes vigentes" base
                (concat (every-case :active (concat family-a family-b))
                        (every-case :inactive crossed)))
       (let [a2 (turn! runtime-ds fx a1)
             b2 (turn! runtime-ds fx b1)
             family-a (conj family-a ["segundo giro de A" (turn-token signing-keys a2)])
             family-b (conj family-b ["segundo giro de B" (turn-token signing-keys b2)])]
         (expect! root "depois de novo giro" base (every-case :active (concat family-a family-b)))
         (check "política desligada" (= "ok" (:status (set-policy! admin-ds fx false))))
         (expect! root "com a política desligada" base
                  (concat (every-case :active (concat family-a family-b))
                          (every-case :inactive crossed)))
         (check "raiz A revogada pelo titular"
                (= :ok (:status (grants/revoke! runtime-ds realm-id (:session fx) (:intent-id a0)
                                                (UUID/randomUUID)))))
         (expect! root "só A revogada" base
                  (concat (every-case :inactive family-a)
                          (every-case :active family-b)
                          (every-case :inactive crossed))))))))

(deftest a-token-is-bound-to-its-api-environment-and-current-credential
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id resource-id resource-secret resource-credential] :as fx}
           (setup! admin-ds runtime-ds "Introspecção por API")
           neighbour (setup! admin-ds runtime-ds "Introspecção realm vizinho")
           signing-keys (ephemeral-keys realm-id (:realm-id neighbour))
           base (context runtime-ds signing-keys fx)
           family (family! runtime-ds fx {})
           turned (turn! runtime-ds fx family)
           issued [["resgate" (code-token signing-keys family)] ["giro" (turn-token signing-keys turned)]]
           token (second (first issued))
           register (fn [resource-key environment]
                      (let [id (parse-uuid (resource! admin-ds (str realm-id) resource-key environment))
                            secret-text (secret)]
                        (add-credential! realm-id id secret-text)
                        {:resource-id id :secret-text secret-text}))
           same-api-other-environment (register "lena" "dev")
           other-api (register "outra" "prod")
           substitute (secret)]
       (expect! root "API e ambiente do token" base (every-case :active issued))
       (expect! root "mesma API em outro ambiente, com a credencial dele" base
                (every-case :inactive issued same-api-other-environment))
       (expect! root "outra API, com a credencial dela" base (every-case :inactive issued other-api))
       (expect! root "credencial exclusiva" base
                [["a de dev na API de prod" :invalid-client token
                  {:secret-text (:secret-text same-api-other-environment)}]
                 ["a de prod na API de dev" :invalid-client token
                  {:resource-id (:resource-id same-api-other-environment)}]
                 ["a de outra API" :invalid-client token {:secret-text (:secret-text other-api)}]
                 ["o segredo do cliente" :invalid-client token {:secret-text (:secret fx)}]
                 ["segredo desconhecido" :invalid-client token {:secret-text (secret)}]
                 ["API e credencial do realm vizinho" :invalid-client token
                  {:resource-id (:resource-id neighbour) :secret-text (:resource-secret neighbour)}]])
       (expect! root "token de outro realm, pedido autenticado no vizinho" (context runtime-ds signing-keys neighbour)
                (every-case :inactive issued))
       (let [substitute-credential (add-credential! realm-id resource-id substitute)]
         (expect! root "duas vigentes, pela anterior" base (every-case :active issued {:secret-text resource-secret}))
         (expect! root "duas vigentes, pela substituta" base (every-case :active issued {:secret-text substitute}))
         (retire-credential! realm-id resource-id resource-credential)
         (expect! root "anterior retirada" base (every-case :invalid-client issued {:secret-text resource-secret}))
         (expect! root "substituta vigente" base (every-case :active issued {:secret-text substitute}))
         (retire-credential! realm-id resource-id substitute-credential)
         (expect! root "nenhuma vigente" base
                  (every-case :invalid-client issued {:secret-text substitute})))))))

(deftest keys-token-form-deadline-and-realm-state-fail-closed
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id] :as fx} (setup! admin-ds runtime-ds "Introspecção chaves e realm")
           signing-keys (ephemeral-keys realm-id)
           base (context runtime-ds signing-keys fx)
           family (family! runtime-ds fx {})
           token (code-token signing-keys family)
           [_ header+payload signature] (re-matches #"(.+)\.([^.]+)" token)
           altered (str header+payload "." (if (= \A (first signature)) "B" "A") (subs signature 1))
           sql! it/independent-query
           toggle-realm! #(sql! "UPDATE realms SET active = ? WHERE id = ?" % realm-id)]
       (expect! root "controle" base [["token vigente" :active token]])
       (expect! root "chaves ausentes ou inválidas" base
                [["sem chaves" :unavailable token {:signing-keys nil}]
                 ["só chaves de outro realm" :unavailable token {:signing-keys (ephemeral-keys (UUID/randomUUID))}]
                 ["publicação com kid adulterado" :unavailable token
                  {:signing-keys (assoc-in signing-keys [realm-id :public 0 "kid"] "kid-adulterado")}]
                 ["outra chave do mesmo realm" :inactive token {:signing-keys (ephemeral-keys realm-id)}]
                 ["sem chaves e sem credencial válida" :invalid-client token
                  {:signing-keys nil :secret-text (secret)}]])
       (expect! root "texto recusado" base
                [["assinatura alterada" :inactive altered]
                 ["não é um token" :inactive "nao-e-um-token"]
                 ["o refresh no lugar do access token" :inactive (:refresh family)]])
       (let [late (family! runtime-ds fx {})]
         (sql! "UPDATE oauth_redemptions SET redeemed_at = redeemed_at - interval '10 minutes' WHERE intent_id = ?"
               (:intent-id late))
         (expect! root "prazo vencido" base
                  [["assinado sobre os fatos gravados, já expirado" :inactive (code-token signing-keys late)]]))
       (toggle-realm! false)
       (expect! root "realm inativo, só a linha" base [["credencial não autentica" :invalid-client token]])
       (toggle-realm! true)
       (expect! root "realm ativo de novo" base [["a concessão volta" :active token]])
       (realms/set-active! admin-ds (str realm-id) false)
       (expect! root "realm desativado pelo produto" base [["credencial não autentica" :invalid-client token]])
       (realms/set-active! admin-ds (str realm-id) true)
       (expect! root "realm reativado pelo produto" base
                [["autentica, mas as sessões foram encerradas" :inactive token]])))))

(deftest a-verifier-failure-is-unavailable-and-the-credential-is-still-reauthenticated
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id resource-id resource-credential] :as fx}
           (setup! admin-ds runtime-ds "Introspecção falha do verificador")
           signing-keys (ephemeral-keys realm-id)
           base (context runtime-ds signing-keys fx)
           token (code-token signing-keys (family! runtime-ds fx {}))
           substitute (secret)
           verification #'introspection-token/signature-verified?
           original @verification
           attempts (atom 0)]
       (add-credential! realm-id resource-id substitute)
       (expect! root "antes da falha" base [["token vigente" :active token]])
       (doseq [[label failure] [["JOSEException" #(JOSEException. "SENTINELA")]
                                ["ProviderException" #(ProviderException. "SENTINELA")]
                                ["NoClassDefFoundError" #(NoClassDefFoundError. "SENTINELA")]]]
         (reset! attempts 0)
         (with-redefs-fn {verification (failing-verification attempts failure (constantly nil))}
           #(expect! root label base [["só o verificador falha" :unavailable token]]))
         (check (str label ": a falha foi alcançada uma vez") (= 1 @attempts)))
       ;; A retirada acontece entre as duas transações do adaptador: a credencial já passou pela primeira.
       (let [retirement (atom nil)
             retire! #(reset! retirement (retirement-status realm-id resource-id resource-credential))
             table "oauth_introspection_credentials"
             before (stored-rows root)]
         (reset! attempts 0)
         (let [answer (with-redefs-fn
                        {verification (failing-verification attempts #(JOSEException. "SENTINELA") retire!)}
                        #(within-deadline (fn [] (decision base token))))
               after (stored-rows root)]
           (is (= :invalid-client answer) "retirada durante a verificação: a mesma consulta recusa a credencial")
           (check "a falha foi alcançada uma vez" (= 1 @attempts))
           (check "retirada confirmada por outra conexão" (= "ok" @retirement))
           (check "fora das credenciais, nenhuma linha escrita" (= (dissoc before table) (dissoc after table)))
           (check "só uma linha de credencial mudou" (= 1 (count (remove (set (get before table)) (get after table)))))
           (check "a credencial retirada é a que foi apresentada"
                  (:retired (first (it/independent-query
                                    (str "SELECT retired_at IS NOT NULL AS retired FROM " table " WHERE id = ?")
                                    resource-credential)))))
         (check "verificador restaurado" (identical? original @verification))
         (expect! root "restaurado, pela substituta" base
                  [["substituta vigente" :active token {:secret-text substitute}]])
         (expect! root "restaurado, pela retirada" base [["credencial retirada" :invalid-client token]]))))))

(deftest the-sql-decision-alone-is-bound-to-kind-resource-and-credential
  (in-scenario
   (fn [admin-ds runtime-ds _]
     (let [{:keys [realm-id user-id client resource-id resource-secret] :as fx}
           (setup! admin-ds runtime-ds "Introspecção SQL por tipo e API")
           family (turn! runtime-ds fx (family! runtime-ds fx {}))
           redemption (redemption-record (:intent-id family))
           generation (generation-record (:intent-id family) (:generation family))
           code-id (:issuance_id redemption)
           turn-id (:issuance_id generation)
           other-id (parse-uuid (resource! admin-ds (str realm-id) "lena" "dev"))
           other-secret (secret)
           _ (add-credential! realm-id other-id other-secret)
           right {:realm-id realm-id :resource-id resource-id :secret-text resource-secret}
           other {:realm-id realm-id :resource-id other-id :secret-text other-secret}
           code {:kind "code" :issuance-id code-id}
           refresh {:kind "refresh" :issuance-id turn-id}
           repeatable "REPEATABLE READ, READ ONLY"]
       (check "cada UUID existe só na sua tabela"
              (and (uuid? code-id)
                   (uuid? turn-id)
                   (= [{:code_in_turns 0 :turn_in_redemptions 0}]
                      (it/independent-query
                       (str "SELECT (SELECT count(*) FROM oauth_refresh_generations WHERE issuance_id = ?) "
                            "AS code_in_turns, (SELECT count(*) FROM oauth_redemptions WHERE issuance_id = ?) "
                            "AS turn_in_redemptions")
                       code-id turn-id))))
       (doseq [[label expected request]
               [["controle: resgate na sua API" ["candidate" :com-fatos] (merge right code)]
                ["controle: giro na sua API" ["candidate" :com-fatos] (merge right refresh)]
                ["UUID de resgate pedido como refresh" ["inactive" :sem-fatos] (merge right code {:kind "refresh"})]
                ["UUID de giro pedido como code" ["inactive" :sem-fatos] (merge right refresh {:kind "code"})]
                ["outra instância, resgate" ["inactive" :sem-fatos] (merge other code)]
                ["outra instância, giro" ["inactive" :sem-fatos] (merge other refresh)]
                ["segredo desconhecido" ["invalid_client" :sem-fatos] (merge right code {:secret-text (secret)})]
                ["credencial da outra instância nesta API" ["invalid_client" :sem-fatos]
                 (merge right refresh {:secret-text other-secret})]]]
         (is (= expected (direct-shape (direct-rows runtime-ds repeatable request))) label))
       (check "cada candidato traz o titular, o cliente e o instante da própria emissão"
              (every? (fn [[request instant]]
                        (let [row (first (direct-rows runtime-ds repeatable (merge right request)))]
                          (= [user-id client instant]
                             [(:decision_subject row) (:decision_client row) (:decision_issued_at row)])))
                      [[code (:redeemed_at redemption)] [refresh (:issued_at generation)]]))
       (doseq [mode ["READ COMMITTED, READ ONLY" "REPEATABLE READ, READ WRITE"]
               request [code refresh]]
         (is (= "25000" (d/sql-state #(direct-rows runtime-ds mode (merge right request))))
             (str mode ", " (:kind request))))))))

(deftest the-guard-refuses-and-closes-a-connection-it-cannot-clear
  (doseq [[label probe expected closed]
          [["sem log de parâmetros" (fn [_] nil) :entregue 0]
           ["com log de parâmetros" (fn [_] :parameter-logging) :recusada 1]
           ["sondagem que falha" (fn [_] (throw (SQLException. "SENTINELA"))) :recusada 1]]]
    (let [closes (atom 0)
          pool (reify DataSource
                 (getConnection [_]
                   (reify Connection
                     (close [_] (swap! closes inc)))))
          answer (with-redefs [db/parameter-exposure probe]
                   (try
                     (jdbc/get-connection (guarded pool))
                     :entregue
                     (catch clojure.lang.ExceptionInfo failure
                       (if (ex-cause failure) :com-causa :recusada))))]
      (is (= expected answer) label)
      (check (str label ": fechamentos") (= closed @closes)))))

(deftest suspension-is-reversible-but-removed-access-or-scope-is-not-restored
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id user-id client app] :as fx} (setup! admin-ds runtime-ds "Introspecção suspensão")
           signing-keys (ephemeral-keys realm-id)
           base (context runtime-ds signing-keys fx)
           reader (family! runtime-ds fx {})
           writer (family! runtime-ds fx {:scopes #{"cursos:escrever"}})
           reader-turned (turn! runtime-ds fx reader)
           of-reader [["resgate com cursos:ler" (code-token signing-keys reader)]
                      ["giro com cursos:ler" (turn-token signing-keys reader-turned)]]
           of-writer [["resgate com cursos:escrever" (code-token signing-keys writer)]]
           everything (concat of-reader of-writer)
           sql! it/independent-query]
       (expect! root "antes" base (every-case :active everything))
       (sql! "UPDATE application_clients SET suspended_at = clock_timestamp() WHERE id = ?" client)
       (expect! root "cliente suspenso" base (every-case :inactive everything))
       (sql! "UPDATE application_clients SET suspended_at = NULL WHERE id = ?" client)
       (expect! root "cliente liberado" base (every-case :active everything))
       ;; Direto na linha, para separar o estado da conta da perda da sessão.
       (sql! "UPDATE realm_users SET active = false, suspension_protection = 'operator_required' WHERE id = ?" user-id)
       (expect! root "titular inativo" base (every-case :inactive everything))
       (sql! "UPDATE realm_users SET active = true, suspension_protection = NULL WHERE id = ?" user-id)
       (expect! root "titular ativo de novo" base (every-case :active everything))
       (permit! admin-ds fx client "cursos:escrever")
       (expect! root "cursos:ler retirado" base
                (concat (every-case :inactive of-reader) (every-case :active of-writer)))
       (permit! admin-ds fx client "cursos:ler" "cursos:escrever")
       (expect! root "cursos:ler reposto" base
                (concat (every-case :inactive of-reader) (every-case :active of-writer)))
       (access/revoke! admin-ds (str realm-id) (str app) (str user-id))
       (expect! root "acesso removido" base (every-case :inactive everything))
       (access/grant! admin-ds (str realm-id) (str app) (str user-id))
       (expect! root "acesso reposto" base (every-case :inactive everything)))
     ;; A suspensão de conta pelo produto apaga as sessões: a reativação não devolve a concessão.
     (let [{:keys [realm-id user-id session] :as fx} (setup! admin-ds runtime-ds "Introspecção conta suspensa")
           signing-keys (ephemeral-keys realm-id)
           base (context runtime-ds signing-keys fx)
           token (code-token signing-keys (family! runtime-ds fx {}))
           account-active? #(:active (first (d/query (require-silent-superuser! root)
                                                     "SELECT active FROM realm_users WHERE id = ?" user-id)))
           session-present? #(= 1 (:total (first (d/query (require-silent-superuser! root)
                                                          (str "SELECT count(*) AS total FROM realm_sessions "
                                                               "WHERE realm_id = ?::uuid AND token_hash = ?::bytea")
                                                          realm-id (it/token-hash session)))))]
       (check "estado persistido ativo antes" (= true (account-active?)))
       (check "sessão original presente antes" (session-present?))
       (expect! root "conta ativa" base [["token vigente" :active token]])
       (auth/set-user-active! admin-ds (str realm-id) (str user-id) false)
       (check "estado persistido inativo após suspensão" (= false (account-active?)))
       (check "sessão original removida após suspensão" (not (session-present?)))
       (expect! root "conta suspensa pelo produto" base [["token recusado" :inactive token]])
       (auth/set-user-active! admin-ds (str realm-id) (str user-id) true)
       (check "estado persistido ativo após reativação" (= true (account-active?)))
       (check "sessão original continua ausente" (not (session-present?)))
       (expect! root "conta reativada pelo produto" base [["segue recusado" :inactive token]])))))

(deftest reapplying-migrations-and-matrix-preserves-data-and-decisions
  (in-scenario
   (fn [admin-ds runtime-ds root]
     (let [{:keys [realm-id resource-id resource-secret resource-credential] :as fx}
           (setup! admin-ds runtime-ds "Introspecção reaplicação")
           signing-keys (ephemeral-keys realm-id)
           kept (family! runtime-ds fx {})
           dropped (family! runtime-ds fx {})
           kept-turned (turn! runtime-ds fx kept)
           substitute (secret)
           base (assoc (context runtime-ds signing-keys fx) :secret-text substitute)
           cases [["resgate vigente" :active (code-token signing-keys kept)]
                  ["giro vigente" :active (turn-token signing-keys kept-turned)]
                  ["raiz revogada" :inactive (code-token signing-keys dropped)]
                  ["credencial retirada" :invalid-client (code-token signing-keys kept)
                   {:secret-text resource-secret}]]]
       (add-credential! realm-id resource-id substitute)
       (retire-credential! realm-id resource-id resource-credential)
       (check "raiz revogada pelo titular"
              (= :ok (:status (grants/revoke! runtime-ds realm-id (:session fx) (:intent-id dropped)
                                              (UUID/randomUUID)))))
       (check "política desligada" (= "ok" (:status (set-policy! admin-ds fx false))))
       (expect! root "antes de reaplicar" base cases)
       (let [data (stored-rows root)
             catalog (snapshot root catalog-queries)]
         (check "há resgates, gerações, credenciais e sessões a preservar"
                (every? #(seq (get data %))
                        ["oauth_redemptions" "oauth_refresh_generations" "oauth_introspection_credentials"
                         "realm_sessions"]))
         (doseq [[step reapply] (reapply-paths)]
           (reapply)
           (check (str step ": dados preservados") (= data (stored-rows root)))
           (check (str step ": catálogo preservado") (= catalog (snapshot root catalog-queries)))
           (expect! root step base cases)))))))
