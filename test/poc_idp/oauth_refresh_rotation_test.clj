(ns poc-idp.oauth-refresh-rotation-test
  "Provas SQL isoladas para V022 sobre as fixtures V021. Não inicia serviços e não inclui a migration V022."
  (:require [clojure.test :refer [deftest is use-fixtures]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth.grants :as grants]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as refresh-policy-test])
  (:import [java.sql Connection SQLException]
           [java.util UUID]
           [org.postgresql.util PSQLException]))

;; Falhas só apresentam rótulos, estados e predicados; tokens, hashes, sessões e linhas ficam em memória.
(defmacro ^:private check [label form]
  `(is (boolean ~form) ~label))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private add-credential! @#'confidential-test/add!)
(def ^:private retire-credential! @#'confidential-test/retire!)
(def ^:private latest-policy @#'refresh-policy-test/latest)
(def ^:private change-policy! @#'refresh-policy-test/policy)
(def ^:private audience @#'redemption-test/audience)

(use-fixtures :once
  (fn [run]
    (logging/with-current-database-limits "poc_idp_local_test" 0 run)))

(defn- outcome [f]
  (try
    {:value (f)}
    (catch Throwable failure
      (let [sql-failure (first (filter #(instance? SQLException %)
                                       (take-while some? (iterate ex-cause failure))))]
        {:error-class (.getSimpleName (class failure))
         :sqlstate (when sql-failure (.getSQLState ^SQLException sql-failure))}))))

(def ^:private digest-collision
  "rotate_oauth_refresh: escrita recusada por oauth_refresh_generations_digest_unique")

(defn- refusal
  "Só o estado e dois booleanos da recusa do banco: a exceção e o texto dela não saem daqui."
  [f]
  (try
    (f)
    {}
    (catch Throwable failure
      (let [causes (take-while some? (iterate ex-cause failure))
            ^PSQLException sql-failure (first (filter #(instance? PSQLException %) causes))
            server (some-> sql-failure .getServerErrorMessage)]
        {:sqlstate (some-> sql-failure .getSQLState)
         :fixed-message? (= digest-collision (some-> server .getMessage))
         :without-detail? (boolean (and server (nil? (.getDetail server))))}))))

(defn- row! [connectable sql & params]
  (jdbc/execute-one! connectable (into [sql] params) {:builder-fn rs/as-unqualified-lower-maps}))

(defn- tx-row! [datasource sql & params]
  (jdbc/with-transaction [tx datasource {:isolation :read-committed}]
    (apply row! tx sql params)))

;; As duas emissões entram pela V4, a única do runtime: sem digest ela aplica a V2; com ele, a V3.
(defn- issue-v2! [runtime-ds {:keys [realm-id]} {:keys [grant]} secret-text]
  (let [{:keys [client-id redirect-uri code resource]} grant]
    (tx-row! runtime-ds
             (str "SELECT * FROM idp_api.redeem_oauth_code_v4(?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, "
                  "?::text, ?::text, NULL)")
             realm-id client-id (some-> secret-text it/token-hash) redirect-uri (it/token-hash code)
             challenge resource)))

(defn- issue-v3! [runtime-ds {:keys [realm-id]} {:keys [grant]} secret-text refresh-text]
  (let [{:keys [client-id redirect-uri code resource]} grant]
    (tx-row! runtime-ds
             (str "SELECT * FROM idp_api.redeem_oauth_code_v4(?::uuid, ?::uuid, ?::bytea, ?::text, ?::bytea, "
                  "?::text, ?::text, ?::bytea)")
             realm-id client-id (some-> secret-text it/token-hash) redirect-uri (it/token-hash code)
             challenge resource (it/token-hash refresh-text))))

(defn- rotate! [runtime-ds {:keys [realm-id]} client secret-text presented new-token resource scopes correlation]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (let [scope-array (when scopes (.createArrayOf ^Connection tx "text" (into-array String scopes)))]
      (row! tx
            (str "SELECT * FROM idp_api.rotate_oauth_refresh(?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, "
                 "?::text, ?::text[], ?::uuid)")
            realm-id client (some-> secret-text it/token-hash) (it/token-hash presented)
            (it/token-hash new-token) resource scope-array correlation))))

(defn- set-policy! [admin-ds fx enabled?]
  (let [[status _ value] (change-policy! admin-ds fx enabled? (when enabled? (latest-policy fx)))]
    {:status status :enabled value}))

(defn- generations [intent-id]
  (it/independent-query
   (str "SELECT generation, issuance_id, issued_at, used_at, reused_at, reuse_correlation "
        "FROM oauth_refresh_generations WHERE intent_id = ? ORDER BY generation")
   intent-id))

(defn- intent-deadline [intent-id]
  (first (it/independent-query
          "SELECT approved_at, code_expires_at FROM oauth_consents WHERE intent_id = ?" intent-id)))

(defn- session-rows [{:keys [realm-id user-id]}]
  (it/independent-query
   (str "SELECT encode(token_hash, 'hex') AS token_hash, last_seen_at, idle_expires_at, absolute_expires_at "
        "FROM realm_sessions WHERE realm_id = ? AND user_id = ? ORDER BY token_hash")
   realm-id user-id))

(defn- redemption-revocation [intent-id]
  (first (it/independent-query
          "SELECT revoked_at, xmin::text AS version FROM oauth_redemptions WHERE intent_id = ?" intent-id)))

(defn- redemption-count [intent-id]
  (:row_count (first (it/independent-query "SELECT count(*) AS row_count FROM oauth_redemptions WHERE intent_id = ?"
                                           intent-id))))

(defn- policy-on! [admin-ds fx]
  (let [result (set-policy! admin-ds fx true)]
    (check "política ligada" (and (= "ok" (:status result)) (true? (:enabled result))))))

(defn- generation-count [intent-id]
  (count (generations intent-id)))

(defn- family-state [intent-id]
  {:redemption (first (it/independent-query
                       (str "SELECT intent_id, issuance_id, redeemed_at, revoked_at, xmin::text AS version "
                            "FROM oauth_redemptions WHERE intent_id = ?")
                       intent-id))
   :generations (it/independent-query
                 (str "SELECT generation, issuance_id, issued_at, used_at, reused_at, reuse_correlation, "
                      "xmin::text AS version FROM oauth_refresh_generations WHERE intent_id = ? ORDER BY generation")
                 intent-id)})

(defn- generation-storage-text [intent-id]
  (:stored (first (it/independent-query
                   "SELECT string_agg(row_to_json(g)::text, '') AS stored FROM oauth_refresh_generations g WHERE intent_id = ?"
                   intent-id))))

(deftest v2-and-v3-issue-only-when-the-v021-policy-allows-it
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [public-fx (fixture! admin-ds runtime-ds "V022 emissão pública")
          public-issued (issue! runtime-ds public-fx {:openid? true :nonce "nonce sintetico"})
          public-v2 (outcome #(issue-v2! runtime-ds public-fx public-issued nil))
          confidential-fx (confidential! admin-ds public-fx)
          off-issued (issue! runtime-ds confidential-fx {:openid? false})
          off-token (secret)
          off-v3 (outcome #(issue-v3! runtime-ds confidential-fx off-issued (:secret confidential-fx) off-token))]
      (check "V2 público aprovado" (= "ok" (get-in public-v2 [:value :redemption_status])))
      (check "sem digest, a V4 devolve o conjunto de OUT dela, sem refresh"
             (and (= #{:redemption_status :redemption_intent :redemption_issuance :redemption_issued_at
                       :redemption_subject :redemption_client :redemption_audience :redemption_scopes
                       :redemption_openid :redemption_nonce :refresh_created :redemption_auth_time
                       :redemption_second_factor}
                     (set (keys (:value public-v2))))
                  (false? (get-in public-v2 [:value :refresh_created]))))
      (check "V2 não cria geração" (zero? (generation-count (:intent-id public-issued))))
      (policy-on! admin-ds confidential-fx)
      (let [on-issued (issue! runtime-ds confidential-fx {:openid? true :nonce "nonce giro"})
            on-token (secret)
            on-v3 (outcome #(issue-v3! runtime-ds confidential-fx on-issued (:secret confidential-fx) on-token))
            no-openid-issued (issue! runtime-ds confidential-fx {:openid? false})
            no-openid-token (secret)
            no-openid-v3 (outcome #(issue-v3! runtime-ds confidential-fx no-openid-issued
                                              (:secret confidential-fx) no-openid-token))]
        (check "V3 opt-in off mantém o conjunto de OUT e não cria geração"
               (and (= "ok" (get-in off-v3 [:value :redemption_status]))
                    (false? (get-in off-v3 [:value :refresh_created]))
                    (= (set (keys (:value public-v2))) (set (keys (:value off-v3))))
                    (empty? (generations (:intent-id off-issued)))))
        (check "V3 opt-in on mantém o conjunto de OUT" (= (set (keys (:value public-v2)))
                                                          (set (keys (:value on-v3)))))
        (check "V3 cria geração zero com openid" (and (= "ok" (get-in on-v3 [:value :redemption_status]))
                                                      (true? (get-in on-v3 [:value :refresh_created]))
                                                      (= [0] (mapv :generation (generations (:intent-id on-issued))))
                                                      (= 1 (redemption-count (:intent-id on-issued)))
                                                      (true? (get-in on-v3 [:value :redemption_openid]))
                                                      (= "nonce giro" (get-in on-v3 [:value :redemption_nonce]))))
        (check "V3 cria geração zero sem openid" (and (= "ok" (get-in no-openid-v3 [:value :redemption_status]))
                                                      (true? (get-in no-openid-v3 [:value :refresh_created]))
                                                      (= [0] (mapv :generation (generations (:intent-id no-openid-issued))))
                                                      (= 1 (redemption-count (:intent-id no-openid-issued)))
                                                      (false? (get-in no-openid-v3 [:value :redemption_openid]))
                                                      (nil? (get-in no-openid-v3 [:value :redemption_nonce]))))))))

(deftest rotations-allow-omitted-or-exact-target-and-scopes-without-touching-session-or-deadlines
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [base (fixture! admin-ds runtime-ds "V022 duas rotações")
          fx (confidential! admin-ds base)
          _ (policy-on! admin-ds fx)
          issued (issue! runtime-ds fx {:openid? true :nonce "nonce inicial"})
          token-0 (secret)
          token-1 (secret)
          token-2 (secret)
          seed (outcome #(issue-v3! runtime-ds fx issued (:secret fx) token-0))
          before-session (session-rows fx)
          before-deadline (intent-deadline (:intent-id issued))
          first-rotation (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-0 token-1 nil nil
                                            (UUID/randomUUID)))
          second-rotation (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-1 token-2
                                             audience ["cursos:ler" "openid"] (UUID/randomUUID)))]
      (check "generation zero" (and (= "ok" (get-in seed [:value :redemption_status]))
                                    (true? (get-in seed [:value :refresh_created]))))
      (check "giro aceita resource e scopes omitidos" (and (= "ok" (get-in first-rotation [:value :redemption_status]))
                                                           (nil? (get-in first-rotation [:value :redemption_nonce]))
                                                           (= #{:redemption_status :redemption_intent :redemption_issuance
                                                                :redemption_issued_at :redemption_subject :redemption_client
                                                                :redemption_audience :redemption_scopes :redemption_openid
                                                                :redemption_nonce}
                                                              (set (keys (:value first-rotation))))))
      (check "giro aceita valores literais exatos" (and (= "ok" (get-in second-rotation [:value :redemption_status]))
                                                        (= 3 (generation-count (:intent-id issued)))
                                                        (= [0 1 2] (mapv :generation (generations (:intent-id issued))))))
      (let [stored (generation-storage-text (:intent-id issued))]
        (check "nenhum refresh bruto fica persistido"
               (and (string? stored) (every? #(not (.contains ^String stored %)) [token-0 token-1 token-2]))))
      (check "sessões e prazos sem alteração" (and (= before-session (session-rows fx))
                                                   (= before-deadline (intent-deadline (:intent-id issued))))))))

(deftest refusals-do-not-consume-and-policy-can-turn-off-and-on-during-a-family
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [base (fixture! admin-ds runtime-ds "V022 recusas")
          fx (confidential! admin-ds base)
          other-client-fx (confidential! admin-ds base)
          retired-credential (UUID/randomUUID)
          retired-secret (secret)
          _ (policy-on! admin-ds fx)
          issued (issue! runtime-ds fx {:openid? true :nonce "nonce recusas"})
          token-0 (secret)
          token-1 (secret)
          seed (outcome #(issue-v3! runtime-ds fx issued (:secret fx) token-0))
          seed-state (family-state (:intent-id issued))
          _ (check "credencial adicional criada"
                   (= "ok" (add-credential! admin-ds fx retired-credential retired-secret)))
          _ (check "credencial adicional retirada"
                   (= "ok" (retire-credential! admin-ds fx retired-credential)))
          retired-client (outcome #(rotate! runtime-ds fx (:client fx) retired-secret token-0 token-1 nil nil
                                            (UUID/randomUUID)))
          after-retired-client (family-state (:intent-id issued))
          wrong-secret (outcome #(rotate! runtime-ds fx (:client fx) (secret) token-0 token-1 nil nil
                                          (UUID/randomUUID)))
          after-wrong-secret (family-state (:intent-id issued))
          foreign-client (outcome #(rotate! runtime-ds fx (:client other-client-fx) (:secret other-client-fx)
                                            token-0 token-1 nil nil (UUID/randomUUID)))
          after-foreign-client (family-state (:intent-id issued))
          wrong-target (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-0 token-1
                                          "https://api.example.test/other" ["cursos:ler" "openid"] (UUID/randomUUID)))
          after-wrong-target (family-state (:intent-id issued))
          wrong-scope (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-0 token-1 audience
                                         ["cursos:ler"] (UUID/randomUUID)))
          after-wrong-scope (family-state (:intent-id issued))
          off (set-policy! admin-ds fx false)
          after-off (family-state (:intent-id issued))
          disabled (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-0 token-1 nil nil
                                      (UUID/randomUUID)))
          after-disabled (family-state (:intent-id issued))
          _ (policy-on! admin-ds fx)
          after-on (family-state (:intent-id issued))
          old-after-on (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) token-0 (secret) nil nil
                                          (UUID/randomUUID)))
          after-old-after-on (family-state (:intent-id issued))
          new-issued (issue! runtime-ds fx {:openid? true :nonce "nonce nova autorizacao"})
          new-token-0 (secret)
          new-token-1 (secret)
          new-token-2 (secret)
          new-seed (outcome #(issue-v3! runtime-ds fx new-issued (:secret fx) new-token-0))
          accepted (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) new-token-0 new-token-1 nil nil
                                      (UUID/randomUUID)))
          second (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) new-token-1 new-token-2 nil nil
                                    (UUID/randomUUID)))]
      (check "seed ok" (= "ok" (get-in seed [:value :redemption_status])))
      (check "credencial retirada recusada antes do digest"
             (= "invalid_client" (get-in retired-client [:value :redemption_status])))
      (check "cliente inválido antes do digest" (= "invalid_client" (get-in wrong-secret [:value :redemption_status])))
      (check "cliente alheio não consome" (= "invalid_grant" (get-in foreign-client [:value :redemption_status])))
      (check "alvo inválido não consome" (= "invalid_target" (get-in wrong-target [:value :redemption_status])))
      (check "escopo reduzido não consome" (= "invalid_scope" (get-in wrong-scope [:value :redemption_status])))
      (check "policy off rejeita sem consumir" (and (= "ok" (:status off)) (false? (:enabled off))
                                                    (= "invalid_grant" (get-in disabled [:value :redemption_status]))
                                                    (nil? (:used_at (first (generations (:intent-id issued)))))))
      (check "policy on não reabilita a família antiga"
             (and (= "invalid_grant" (get-in old-after-on [:value :redemption_status]))
                  (= seed-state after-off after-disabled after-on after-old-after-on)))
      (check "recusas de credencial preservam raiz, gerações, uso, versão e revogação"
             (= seed-state after-retired-client after-wrong-secret after-foreign-client
                after-wrong-target after-wrong-scope))
      (check "nova autorização após on cria família e permite dois giros"
             (and (= "ok" (get-in new-seed [:value :redemption_status]))
                  (true? (get-in new-seed [:value :refresh_created]))
                  (= "ok" (get-in accepted [:value :redemption_status]))
                  (= "ok" (get-in second [:value :redemption_status]))
                  (= [0 1 2] (mapv :generation (generations (:intent-id new-issued)))))))))

(deftest replay-revokes-only-its-family-once-and-precedes-target-and-scope-checks
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [base (fixture! admin-ds runtime-ds "V022 reuso")
          fx (confidential! admin-ds base)
          sibling-fx (confidential! admin-ds base)
          _ (policy-on! admin-ds fx)
          _ (policy-on! admin-ds sibling-fx)
          first-issued (issue! runtime-ds fx {:openid? true :nonce "nonce A"})
          sibling-issued (issue! runtime-ds sibling-fx {:openid? false})
          first-0 (secret) first-1 (secret)
          sibling-0 (secret) sibling-1 (secret) sibling-2 (secret)
          _ (issue-v3! runtime-ds fx first-issued (:secret fx) first-0)
          _ (issue-v3! runtime-ds sibling-fx sibling-issued (:secret sibling-fx) sibling-0)
          _ (rotate! runtime-ds fx (:client fx) (:secret fx) first-0 first-1 nil nil (UUID/randomUUID))
          _ (rotate! runtime-ds sibling-fx (:client sibling-fx) (:secret sibling-fx) sibling-0 sibling-1 nil nil
                     (UUID/randomUUID))
          sibling-next (outcome #(rotate! runtime-ds sibling-fx (:client sibling-fx) (:secret sibling-fx)
                                          sibling-1 sibling-2 nil nil
                                          (UUID/randomUUID)))
          off (set-policy! admin-ds fx false)
          first-correlation (UUID/randomUUID)
          replay (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) first-0 (secret)
                                    "https://api.example.test/wrong" ["invalid:scope"] first-correlation))
          reused (first (generations (:intent-id first-issued)))
          reuse-time (:reused_at reused)
          first-revocation (redemption-revocation (:intent-id first-issued))
          owner-revoke (outcome #(grants/revoke! runtime-ds (:realm-id fx) (:session fx)
                                                 (:intent-id first-issued) (UUID/randomUUID)))
          audit (first (it/independent-query
                        "SELECT changed FROM oauth_grant_revocations WHERE intent_id = ? AND reason = 'owner_request'"
                        (:intent-id first-issued)))
          second-replay (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) first-0 (secret)
                                           nil nil (UUID/randomUUID)))
          reused-after (first (generations (:intent-id first-issued)))
          successor (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) first-1 (secret) nil nil
                                       (UUID/randomUUID)))]
      (check "irmã foi girada antes do reuso" (= "ok" (get-in sibling-next [:value :redemption_status])))
      (check "reuso precede elegibilidade, alvo e escopo e revoga raiz"
             (and (= "ok" (:status off))
                  (false? (:enabled off))
                  (= "invalid_grant" (get-in replay [:value :redemption_status]))
                  (some? reuse-time)
                  (some? (:revoked_at first-revocation))))
      (check "owner_request posterior não altera revogação" (and (= :ok (get-in owner-revoke [:value :status]))
                                                                 (false? (:changed audit))))
      (check "correlação e instante do primeiro reuso ficam imutáveis"
             (and (= first-correlation (:reuse_correlation reused-after))
                  (= reuse-time (:reused_at reused-after))))
      (check "repetir sucessor da raiz revogada é invalid_grant"
             (= "invalid_grant" (get-in successor [:value :redemption_status])))
      (check "família irmã permanece utilizável"
             (let [next-token (secret)
                   valid (outcome #(rotate! runtime-ds sibling-fx (:client sibling-fx) (:secret sibling-fx)
                                            sibling-2 next-token nil nil
                                            (UUID/randomUUID)))]
               (= "ok" (get-in valid [:value :redemption_status]))))
      (check "segunda repetição também recusa sem reescrever o primeiro marco"
             (and (= "invalid_grant" (get-in second-replay [:value :redemption_status]))
                  (= first-correlation (:reuse_correlation (first (generations (:intent-id first-issued)))))
                  (= reuse-time (:reused_at (first (generations (:intent-id first-issued)))))
                  (= (:version first-revocation) (:version (redemption-revocation (:intent-id first-issued))))))
      (auth/revoke-session! runtime-ds (:realm-id fx) (:session fx))
      (let [after-session-loss (session-rows fx)
            loss-correlation (UUID/randomUUID)
            replay-after-loss (outcome #(rotate! runtime-ds sibling-fx (:client sibling-fx) (:secret sibling-fx)
                                                 sibling-1 (secret) "https://api.example.test/wrong"
                                                 ["invalid:scope"] loss-correlation))
            loss-generation (second (generations (:intent-id sibling-issued)))
            loss-revocation (redemption-revocation (:intent-id sibling-issued))]
        (check "replay after logout is still rejected as grant" (= "invalid_grant"
                                                                   (get-in replay-after-loss [:value :redemption_status])))
        (check "replay after logout revokes by its correlation before target/scope"
               (and (= loss-correlation (:reuse_correlation loss-generation))
                    (some? (:reused_at loss-generation))
                    (some? (:revoked_at loss-revocation))))
        (check "rotation/replay does not change session snapshot after logout"
               (= after-session-loss (session-rows fx)))))))

(deftest digest-collision-rolls-back-the-consumption-and-allows-a-fresh-retry
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [base (fixture! admin-ds runtime-ds "V022 colisão")
          fx (confidential! admin-ds base)
          _ (policy-on! admin-ds fx)
          issued (issue! runtime-ds fx {:openid? false})
          root-token (secret)
          unique-token (secret)
          _ (issue-v3! runtime-ds fx issued (:secret fx) root-token)
          collision (refusal #(rotate! runtime-ds fx (:client fx) (:secret fx) root-token root-token nil nil
                                       (UUID/randomUUID)))
          after-collision (generations (:intent-id issued))
          retry (outcome #(rotate! runtime-ds fx (:client fx) (:secret fx) root-token unique-token nil nil
                                   (UUID/randomUUID)))]
      (check "digest duplicado resulta em constraint violation sanitizada" (= "23505" (:sqlstate collision)))
      (check "mensagem primária fixa da colisão" (:fixed-message? collision))
      (check "colisão sem DETAIL" (:without-detail? collision))
      (check "colisão reverte update e insert" (and (= [0] (mapv :generation after-collision))
                                                    (nil? (:used_at (first after-collision)))))
      (check "token original pode ser repetido com digest novo" (and (= "ok" (get-in retry [:value :redemption_status]))
                                                                     (= [0 1] (mapv :generation
                                                                                    (generations (:intent-id issued)))))))))

(deftest retired-and-foreign-credentials-cannot-mark-an-ancestor-as-reused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [base (fixture! admin-ds runtime-ds "V022 credenciais e ancestral")
          owner (confidential! admin-ds base)
          neighbour (confidential! admin-ds base)
          _ (policy-on! admin-ds owner)
          _ (policy-on! admin-ds neighbour)
          owner-issued (issue! runtime-ds owner {:openid? false})
          neighbour-issued (issue! runtime-ds neighbour {:openid? false})
          owner-zero (secret)
          owner-one (secret)
          owner-two (secret)
          neighbour-zero (secret)
          new-credential (UUID/randomUUID)
          new-secret (secret)
          _ (check "família do titular criada" (and (= "ok" (get-in (outcome #(issue-v3! runtime-ds owner
                                                                                         owner-issued (:secret owner)
                                                                                         owner-zero))
                                                                    [:value :redemption_status]))
                                                    (= "ok" (get-in (outcome #(issue-v3! runtime-ds neighbour
                                                                                         neighbour-issued (:secret neighbour)
                                                                                         neighbour-zero))
                                                                    [:value :redemption_status]))))
          owner-first (outcome #(rotate! runtime-ds owner (:client owner) (:secret owner)
                                         owner-zero owner-one nil nil (UUID/randomUUID)))
          add-new (outcome #(add-credential! admin-ds owner new-credential new-secret))
          retire-original (outcome #(retire-credential! admin-ds owner (:credential owner)))
          before-denials (family-state (:intent-id owner-issued))
          neighbour-before (family-state (:intent-id neighbour-issued))
          retired-replay (outcome #(rotate! runtime-ds owner (:client owner) (:secret owner)
                                            owner-zero (secret) nil nil (UUID/randomUUID)))
          after-retired (family-state (:intent-id owner-issued))
          neighbour-after-retired (family-state (:intent-id neighbour-issued))
          foreign-replay (outcome #(rotate! runtime-ds neighbour (:client neighbour) (:secret neighbour)
                                            owner-zero (secret) nil nil (UUID/randomUUID)))
          after-foreign (family-state (:intent-id owner-issued))
          neighbour-after-foreign (family-state (:intent-id neighbour-issued))
          owner-second (outcome #(rotate! runtime-ds owner (:client owner) new-secret
                                          owner-one owner-two nil nil (UUID/randomUUID)))
          replay-correlation (UUID/randomUUID)
          owner-root-replay (outcome #(rotate! runtime-ds owner (:client owner) new-secret
                                               owner-zero (secret) nil nil replay-correlation))
          after-root-replay (family-state (:intent-id owner-issued))
          successor-replay (outcome #(rotate! runtime-ds owner (:client owner) new-secret
                                              owner-two (secret) nil nil (UUID/randomUUID)))
          after-successor (family-state (:intent-id owner-issued))
          neighbour-final (family-state (:intent-id neighbour-issued))]
      (check "geração zero girada antes da troca de credencial"
             (= "ok" (get-in owner-first [:value :redemption_status])))
      (check "credencial nova e retirada original confirmadas"
             (and (= "ok" (:value add-new)) (= "ok" (:value retire-original))))
      (check "credencial retirada recusa como invalid_client sem alterar família"
             (and (= "invalid_client" (get-in retired-replay [:value :redemption_status]))
                  (= before-denials after-retired)
                  (= neighbour-before neighbour-after-retired)))
      (check "credencial válida de outro cliente recusa ancestral como invalid_grant sem efeitos"
             (and (= "invalid_grant" (get-in foreign-replay [:value :redemption_status]))
                  (= before-denials after-foreign)
                  (= neighbour-before neighbour-after-foreign)))
      (check "credencial nova gira a geração viva"
             (= "ok" (get-in owner-second [:value :redemption_status])))
      (check "ancestral válido agora grava uma única revogação correlacionada"
             (and (= "invalid_grant" (get-in owner-root-replay [:value :redemption_status]))
                  (= replay-correlation (get-in after-root-replay [:generations 0 :reuse_correlation]))
                  (some? (get-in after-root-replay [:generations 0 :reused_at]))
                  (some? (get-in after-root-replay [:redemption :revoked_at]))))
      (check "sucessor recusado sem nova geração e raiz vizinha preservada"
             (and (= "invalid_grant" (get-in successor-replay [:value :redemption_status]))
                  (= after-root-replay after-successor)
                  (= neighbour-before neighbour-final))))))
