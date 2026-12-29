(ns poc-idp.mfa-enrollment-test
  "V029: inscrição e substituição do TOTP pelo verificador, com autorização do operador ou de um código de recuperação.
  As falhas não imprimem token, digest, cifra nem mensagem do driver: a recusa vira SQLSTATE e o material é comparado
  por booleano."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-factor-test :as mfa]
            [poc-idp.session-guard-test :as guard])
  (:import [java.sql SQLException]
           [java.util HexFormat UUID]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})

(defn- call
  "Primeira linha do comando; a recusa vira só o SQLSTATE."
  [connectable statement]
  (try (jdbc/execute-one! connectable statement options)
       (catch SQLException exception {:sqlstate (.getSQLState exception)})))

(defn- answer
  "A coluna pedida ou, se o comando foi recusado, o SQLSTATE."
  [connectable statement column]
  (let [result (call connectable statement)]
    (get result :sqlstate (get result column))))

(defn- secret
  "Prova ou autorização sintética: o banco só recebe o digest."
  []
  (it/token-hash (mfa/new-token)))

(defn- codes []
  (vec (repeatedly 8 secret)))

(defn- material
  "O que o verificador gera antes de iniciar. A cifra é aleatória: o banco não a abre."
  []
  {:credential (UUID/randomUUID) :nonce (mfa/random-bytes 12) :ciphertext (mfa/random-bytes 48) :proof (secret)})

(defn- authorize-statement [{:keys [realm-id user-id]} purpose grant correlation]
  ["SELECT * FROM idp_api.authorize_mfa_enrollment(?, ?, ?, ?, ?)" realm-id user-id purpose grant correlation])

(defn- authorize [connectable account purpose grant]
  (answer connectable (authorize-statement account purpose grant (UUID/randomUUID)) :authorize_status))

(defn- begin-statement
  [{:keys [realm-id user-id auth_epoch session_epoch]} {:keys [credential nonce ciphertext proof]} grant]
  ["SELECT * FROM idp_api.begin_mfa_enrollment(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
   realm-id user-id auth_epoch session_epoch credential (short 1) nonce ciphertext proof grant])

(defn- begin
  "Identificador da tentativa; nulo quando recusada."
  [connectable account pending grant]
  (answer connectable (begin-statement account pending grant) :enrollment_attempt))

(defn- challenge-statement [{:keys [realm-id user-id]} {:keys [attempt proof]}]
  ["SELECT * FROM idp_api.mfa_enrollment_challenge(?, ?, ?, ?)" realm-id user-id attempt proof])

(defn- challenged
  "Versão entregue pelo desafio; nulo quando recusado."
  [connectable account pending]
  (answer connectable (challenge-statement account pending) :challenge_credential))

(defn- confirm-statement [{:keys [realm-id user-id]} {:keys [attempt proof]} step digests correlation]
  (-> [(str "SELECT idp_api.confirm_mfa_enrollment(?, ?, ?, ?, ?, ARRAY["
            (str/join ", " (repeat (count digests) "?"))
            "]::bytea[], ?) AS confirmed")
       realm-id user-id attempt proof step]
      (into digests)
      (conj correlation)))

(defn- confirm
  ([connectable account pending step]
   (confirm connectable account pending step (codes)))
  ([connectable account pending step digests]
   (answer connectable (confirm-statement account pending step digests (UUID/randomUUID)) :confirmed)))

(defn- pending!
  "Autorização do operador e pendência iniciada."
  [operator-ds verifier-ds account purpose]
  (let [grant (secret)
        pending (material)]
    (is (= "ok" (authorize operator-ds account purpose grant)))
    (let [attempt (begin verifier-ds account pending grant)]
      (is (uuid? attempt))
      (assoc pending :attempt attempt :grant grant))))

(defn- enroll!
  "Instala o primeiro fator pelo caminho real e devolve a versão."
  ([operator-ds verifier-ds account step]
   (enroll! operator-ds verifier-ds account step (codes)))
  ([operator-ds verifier-ds account step digests]
   (let [{:keys [credential] :as pending} (pending! operator-ds verifier-ds account "enrollment")]
     (is (= credential (challenged verifier-ds account pending)))
     (is (true? (confirm verifier-ds account pending step digests)))
     credential)))

(defn- redeem-statement [{:keys [realm-id user-id auth_epoch session_epoch]} code grant correlation]
  ["SELECT * FROM idp_api.redeem_mfa_recovery_code(?, ?, ?, ?, ?, ?, ?)"
   realm-id user-id auth_epoch session_epoch code grant correlation])

(defn- redeem
  "Validade da autorização de substituição; nulo quando recusado."
  [connectable account code grant]
  (answer connectable (redeem-statement account code grant (UUID/randomUUID)) :recovery_expires_at))

(defn- recovery-attempts [connectable {:keys [realm-id user-id]}]
  (:recovery_attempts (call connectable ["SELECT recovery_attempts FROM mfa_factors WHERE realm_id = ? AND user_id = ?"
                                         realm-id user-id])))

(def ^:private state-queries
  [(str "SELECT credential_id, encode(ciphertext, 'hex') AS cipher, last_step, attempts, window_started_at "
        "FROM mfa_factors WHERE realm_id = ? AND user_id = ?")
   "SELECT mfa_credential_id, encode(token_hash, 'hex') AS token FROM realm_sessions WHERE realm_id = ? AND user_id = ? ORDER BY 2"
   "SELECT encode(digest, 'hex') AS code FROM mfa_recovery_codes WHERE realm_id = ? AND user_id = ? ORDER BY 1"
   (str "SELECT encode(digest, 'hex') AS granted, attempts, expires_at FROM mfa_enrollment_authorizations "
        "WHERE realm_id = ? AND user_id = ?")
   "SELECT attempt_id, attempts, window_started_at, expires_at FROM mfa_enrollments WHERE realm_id = ? AND user_id = ?"
   "SELECT action, correlation FROM user_admin_events WHERE realm_id = ? AND user_id = ? ORDER BY occurred_at, id"])

(defn- state
  "Tudo o que a inscrição pode mudar numa conta. Tem material sensível: comparar só por booleano."
  [{:keys [realm-id user-id]}]
  (mapv #(it/independent-query % realm-id user-id) state-queries))

(defn- installed-codes [account]
  (set (map :code (nth (state account) 2))))

(defn- hex-set [digests]
  (set (map #(.formatHex (HexFormat/of) ^bytes %) digests)))

(defn- events [{:keys [realm-id user-id]}]
  (it/independent-query
   (str "SELECT action, actor_user_id, actor_role, connection_role, sessions_revoked, correlation "
        "FROM user_admin_events WHERE realm_id = ? AND user_id = ? ORDER BY occurred_at, id")
   realm-id user-id))

(defn- password-login
  "Login atual; o token nunca sai daqui."
  [runtime-ds {:keys [realm-id user-id auth_epoch session_epoch]}]
  (try (auth/issue-session! runtime-ds realm-id user-id session_epoch auth_epoch)
       :issued
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(defn- legacy-login
  "INSERT do binário anterior; nulo quando a guarda não grava."
  [runtime-ds {:keys [realm-id user-id auth_epoch]}]
  (let [result (call runtime-ds [mfa/legacy-insert (secret) realm-id realm-id user-id auth_epoch])]
    (cond (:sqlstate result) (:sqlstate result)
          result :issued)))

(defn- neighbor!
  "Outra conta do mesmo realm, com uma sessão de senha."
  [admin-ds runtime-ds {:keys [realm-id]}]
  (let [email (str "vizinho-" (UUID/randomUUID) "@example.test")
        password (str "Synthetic-neighbor-" (UUID/randomUUID))
        user-id (:id (auth/provision! admin-ds realm-id email (.toCharArray password)))
        proven (auth/authenticate! runtime-ds realm-id email (.toCharArray password))
        account {:realm-id realm-id :user-id user-id :auth_epoch (:auth_epoch proven)
                 :session_epoch (:session_epoch proven)}]
    (is (= :issued (password-login runtime-ds account)))
    account))

(defn- policy!
  "Fixture restrita: troca o ponto único da política numa transação descartada, só para a conta sintética."
  [tx expression]
  (jdbc/execute! tx [(str "CREATE OR REPLACE FUNCTION idp_api.mfa_enrollment_authorization_required("
                          "p_realm uuid, p_user uuid) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER "
                          "SET search_path = pg_catalog, pg_temp AS $f$ SELECT " expression " $f$")]))

(defn- relaxed [{:keys [user-id]}]
  (str "p_user <> '" user-id "'::uuid"))

(defn- as-verifier [tx]
  (jdbc/execute! tx ["SET LOCAL SESSION AUTHORIZATION idp_mfa_login"]))

(defn- as-maintenance [tx]
  (jdbc/execute! tx ["RESET SESSION AUTHORIZATION"]))

(deftest the-authorized-enrollment-ends-every-session-and-spends-the-code
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Inscricao")
          near (neighbor! admin-ds runtime-ds account)
          far (mfa/account! admin-ds runtime-ds "Outro realm")
          _ (pending! operator-ds verifier-ds far "enrollment")
          others (mapv state [near far])
          untouched (state account)
          grant (secret)
          pending (material)
          step (mfa/steady-step)
          digests (codes)
          authorized (UUID/randomUUID)
          confirmed (UUID/randomUUID)]
      (testing "sem a hierarquia, a senha sozinha não inscreve e nada é gravado"
        (is (nil? (begin verifier-ds account pending nil)))
        (is (= "purpose_mismatch" (authorize operator-ds account "replacement" grant)))
        (is (nil? (begin verifier-ds account pending grant)) "autorização inexistente")
        (is (true? (= untouched (state account)))))
      (is (= "ok" (answer operator-ds (authorize-statement account "enrollment" grant authorized) :authorize_status)))
      (let [attempt (begin verifier-ds account pending grant)
            pending (assoc pending :attempt attempt)
            delivered (call verifier-ds (challenge-statement account pending))]
        (is (uuid? attempt))
        (is (= (:credential pending) (:challenge_credential delivered)))
        (is (true? (and (= 1 (some-> (:challenge_version delivered) int))
                        (= (seq (:nonce pending)) (seq (:challenge_nonce delivered)))
                        (= (seq (:ciphertext pending)) (seq (:challenge_ciphertext delivered))))))
        (testing "iniciar e desafiar não mudam fator nem sessões"
          (is (true? (= (take 3 untouched) (take 3 (state account))))))
        (is (true? (= (nth others 1) (state far))))
        (is (true? (answer verifier-ds (confirm-statement account pending (dec step) digests confirmed) :confirmed)))
        (testing "instala uma versão, sem sessão nenhuma, com oito códigos e eventos correlacionados"
          (is (= {:credential_id (:credential pending) :last_step (dec step) :attempts 0}
                 (mfa/factor account)))
          (is (zero? (count (mfa/sessions account))))
          (is (true? (= (hex-set digests) (installed-codes account))))
          (is (zero? (count (nth (state account) 3))))
          (is (zero? (count (nth (state account) 4))))
          (is (= [{:action "mfa_authorize" :actor_user_id nil :actor_role "idp_cli_operator"
                   :connection_role "idp_cli_operator" :sessions_revoked 0 :correlation authorized}
                  {:action "mfa_enroll" :actor_user_id user-id :actor_role "idp_mfa_login"
                   :connection_role "idp_mfa_login" :sessions_revoked 2 :correlation confirmed}]
                 (events account))))
        (testing "a senha não abre sessão e o código da inscrição não serve no login"
          (is (= :account-unavailable (password-login runtime-ds account)))
          (is (nil? (legacy-login runtime-ds account)))
          (is (false? (mfa/publish verifier-ds account (:credential pending) (dec step) (secret))))
          (is (true? (mfa/publish verifier-ds account (:credential pending) step (secret))))
          (is (false? (mfa/publish verifier-ds account (:credential pending) step (secret))) "uma vez só")
          (is (= 1 (count (mfa/sessions account)))))
        (is (false? (confirm verifier-ds account pending step)) "tentativa já consumida")
        (is (nil? (begin verifier-ds account (material) grant)) "autorização de uso único")
        (is (true? (= (first others) (state near))) "vizinha do mesmo realm intacta")
        (is (true? (= (second others) (state far))) "outro realm intacto")))))

(deftest two-concurrent-confirmations-install-once
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              first-ds (db/datasource :mfa)
              second-ds (db/datasource :mfa)]
    (let [account (mfa/account! admin-ds runtime-ds "Dupla")
          pending (pending! operator-ds first-ds account "enrollment")
          step (mfa/steady-step)
          winner (codes)]
      (is (= (:credential pending) (challenged first-ds account pending)))
      (with-open [holder (.getConnection first-ds)]
        (let [[installed refused] (mfa/while-held holder
                                                  #(confirm % account pending (dec step) winner)
                                                  #(confirm second-ds account pending step (codes)))]
          (is (= [true false] [installed refused]))))
      (is (= (dec step) (:last_step (mfa/factor account))))
      (is (true? (= (hex-set winner) (installed-codes account))))
      (is (= ["mfa_authorize" "mfa_enroll"] (mapv :action (events account)))))))

(deftest a-password-login-waiting-for-the-real-confirmation-is-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)]
    (doseq [[label attempt! refused] [["INSERT anterior, sem trava própria" legacy-login nil]
                                      ["login atual, que trava o realm antes" password-login :account-unavailable]]]
      (testing label
        (let [account (mfa/account! admin-ds runtime-ds "Espera")
              pending (pending! operator-ds verifier-ds account "enrollment")
              step (mfa/steady-step)]
          (is (= 2 (count (mfa/sessions account))))
          (with-open [holder (.getConnection verifier-ds)]
            (let [[installed waited] (mfa/while-held holder
                                                     #(confirm % account pending step)
                                                     #(attempt! runtime-ds account))]
              (is (true? installed))
              (is (= refused waited))))
          (is (zero? (count (mfa/sessions account)))))))))

(deftest replacement-needs-independent-authorization-and-recovery-keeps-the-factor
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Troca")
          step (mfa/steady-step)
          old (enroll! operator-ds verifier-ds account (dec step))]
      (testing "senha sozinha nunca substitui, nem depois de recuperar a senha ou com a política relaxada"
        (is (nil? (begin verifier-ds account (material) nil)))
        (jdbc/with-transaction [tx root {:rollback-only true}]
          (jdbc/execute! tx ["UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?" user-id])
          (policy! tx (relaxed account))
          (as-verifier tx)
          (is (nil? (begin tx (update account :auth_epoch inc) (material) nil)))))
      (is (= "purpose_mismatch" (authorize operator-ds account "enrollment" (secret))))
      ;; Fixture restrita: devolve o consumo do passo para a versão antiga, sem esperar a janela seguinte.
      (is (nil? (:sqlstate (call root ["UPDATE mfa_factors SET last_step = NULL WHERE user_id = ?" user-id]))))
      (let [codes-before (installed-codes account)
            pending (pending! operator-ds verifier-ds account "replacement")]
        (is (= (:credential pending) (challenged verifier-ds account pending)))
        (testing "a recuperação iniciada não encerra o fator"
          (is (= old (:credential_id (mfa/factor account))))
          (is (true? (mfa/publish verifier-ds account old (dec step) (secret))))
          (is (true? (= codes-before (installed-codes account))))
          (is (= :account-unavailable (password-login runtime-ds account))))
        (let [digests (codes)]
          (is (true? (confirm verifier-ds account pending (dec step) digests)))
          (is (= (:credential pending) (:credential_id (mfa/factor account))))
          (is (zero? (count (mfa/sessions account))) "a sessão forte antiga também sai")
          (is (true? (= (hex-set digests) (installed-codes account))))
          (is (true? (not-any? codes-before (installed-codes account))) "os códigos anteriores não valem"))
        (testing "a versão antiga é recusada num passo válido que ela não consumiu, e a nova o aceita uma vez"
          (is (zero? (count (mfa/sessions account))))
          (is (false? (mfa/publish verifier-ds account old step (secret))) "versão antiga")
          (is (true? (mfa/publish verifier-ds account (:credential pending) step (secret))))
          (is (false? (mfa/publish verifier-ds account (:credential pending) step (secret))) "replay"))
        (is (= ["mfa_authorize" "mfa_enroll" "mfa_authorize" "mfa_replace"] (mapv :action (events account))))
        (is (= 1 (:sessions_revoked (last (events account)))))))))

;; Cada caso confere antes que o desafio valia, e lê o passo na hora: a recusa vem da mudança, não de janela vencida.
(deftest expired-stale-and-changed-pending-enrollments-are-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [realm-of "(SELECT realm_id FROM realm_users WHERE id = ?)"
          changes {"geração da conta" "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?"
                   "geração do realm" (str "UPDATE realms SET session_epoch = session_epoch + 1 WHERE id = " realm-of)}]
      (doseq [[label sql]
              (merge changes
                     {"pendência vencida"
                      "UPDATE mfa_enrollments SET expires_at = clock_timestamp() - interval '1 second' WHERE user_id = ?"
                      "autorização vencida"
                      (str "UPDATE mfa_enrollment_authorizations SET expires_at = clock_timestamp() - interval '1 second' "
                           "WHERE user_id = ?")
                      "conta inativa"
                      (str "UPDATE realm_users SET active = FALSE, suspension_protection = 'operator_required' "
                           "WHERE id = ?")
                      "realm inativo" (str "UPDATE realms SET active = FALSE WHERE id = " realm-of)})]
        (testing label
          (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Recusa")
                pending (pending! operator-ds verifier-ds account "enrollment")]
            (is (= (:credential pending) (challenged verifier-ds account pending)))
            (is (nil? (:sqlstate (call root [sql user-id]))))
            (is (nil? (challenged verifier-ds account pending)))
            (is (false? (confirm verifier-ds account pending (mfa/steady-step))))
            (is (nil? (mfa/factor account))))))
      (testing "a autorização emitida antes não vale para as gerações novas"
        (doseq [[label sql] changes]
          (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Geracao")
                {:keys [grant]} (pending! operator-ds verifier-ds account "enrollment")
                current (update account (if (= label "geração da conta") :auth_epoch :session_epoch) inc)]
            (is (nil? (:sqlstate (call root [sql user-id]))))
            (is (nil? (begin verifier-ds current (material) grant)) label))))
      (testing "tentativa anterior, prova alheia, passo fora da janela e versão surgida depois"
        (let [account (mfa/account! admin-ds runtime-ds "Antiga")
              first-pending (pending! operator-ds verifier-ds account "enrollment")
              restarted (material)
              second-pending (assoc restarted :attempt (begin verifier-ds account restarted (:grant first-pending)))
              step (mfa/steady-step)]
          (is (= (:credential second-pending) (challenged verifier-ds account second-pending)))
          (is (nil? (challenged verifier-ds account first-pending)))
          (is (false? (confirm verifier-ds account first-pending step)))
          (is (false? (confirm verifier-ds account (assoc second-pending :proof (secret)) step)))
          (is (false? (confirm verifier-ds account second-pending (- step 3))))
          (is (false? (confirm verifier-ds account second-pending (+ step 2))))
          (is (= 2 (count (mfa/sessions account))))
          (mfa/confirm-factor! root account)
          (is (nil? (challenged verifier-ds account second-pending)))
          (is (false? (confirm verifier-ds account second-pending (mfa/steady-step)))))))))

(deftest the-confirmation-quota-does-not-restart-with-the-same-authorization
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Cota da inscricao")
          {:keys [credential grant] :as pending} (pending! operator-ds verifier-ds account "enrollment")]
      (dotimes [attempt 5]
        (is (= credential (challenged verifier-ds account pending)) attempt))
      (is (nil? (challenged verifier-ds account pending)) "sexta tentativa")
      (is (nil? (begin verifier-ds account (material) grant)) "reiniciar não devolve tentativas")
      (is (nil? (:sqlstate (call root [(str "UPDATE mfa_enrollments SET window_started_at = "
                                            "clock_timestamp() - interval '16 minutes' WHERE user_id = ?")
                                       user-id]))))
      (is (nil? (challenged verifier-ds account pending)) "a autorização segue esgotada")
      (let [renewed (pending! operator-ds verifier-ds account "enrollment")]
        (is (= (:credential renewed) (challenged verifier-ds account renewed)))
        (is (nil? (begin verifier-ds account (material) grant)) "a autorização anterior saiu")))))

(deftest password-only-enrollment-and-a-policy-hardened-in-between
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (guard/superuser)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Politica")
          step (mfa/steady-step)]
      (jdbc/with-transaction [tx root {:rollback-only true}]
        (policy! tx (relaxed account))
        (as-verifier tx)
        (let [first-material (material)
              pending (assoc first-material :attempt (begin tx account first-material nil))]
          (testing "sem autorização, a cota é da conta e reiniciar não a devolve"
            (dotimes [attempt 5]
              (is (= (:credential pending) (challenged tx account pending)) attempt))
            (is (nil? (challenged tx account pending))))
          (let [restarted (material)
                pending (assoc restarted :attempt (begin tx account restarted nil))]
            (is (uuid? (:attempt pending)))
            (is (nil? (challenged tx account pending)))
            (as-maintenance tx)
            (jdbc/execute! tx [(str "UPDATE mfa_enrollments SET window_started_at = "
                                    "clock_timestamp() - interval '16 minutes' WHERE user_id = ?") user-id])
            (as-verifier tx)
            (is (= (:credential pending) (challenged tx account pending)))
            (testing "a política que endureceu no intervalo vale na confirmação"
              (as-maintenance tx)
              (policy! tx "true")
              (as-verifier tx)
              (is (nil? (challenged tx account pending)))
              (is (false? (confirm tx account pending step))))
            (testing "sem exigência e sem fator, a prova de senha basta"
              (as-maintenance tx)
              (policy! tx (relaxed account))
              (as-verifier tx)
              (is (true? (confirm tx account pending step)))
              (as-maintenance tx)
              (is (= [{:factors 1 :sessions 0 :codes 8}]
                     (jdbc/execute! tx [(str "SELECT (SELECT count(*) FROM mfa_factors WHERE user_id = ?) AS factors, "
                                             "(SELECT count(*) FROM realm_sessions WHERE user_id = ?) AS sessions, "
                                             "(SELECT count(*) FROM mfa_recovery_codes WHERE user_id = ?) AS codes")
                                        user-id user-id user-id]
                                    options)))))))
      (is (nil? (mfa/factor account)) "a fixture não persiste"))))

(deftest one-recovery-code-authorizes-a-single-replacement-and-never-a-session
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              first-ds (db/datasource :mfa)
              second-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Recupera")
          step (mfa/steady-step)
          issued (codes)
          old (enroll! operator-ds first-ds account (dec step) issued)
          [code other-code] issued
          winner (secret)
          loser (secret)
          recovered (UUID/randomUUID)]
      (is (true? (mfa/publish first-ds account old step (secret))) "sessão forte anterior à recuperação")
      (let [sessions-before (mfa/sessions account)]
        (with-open [holder (.getConnection first-ds)]
          (let [[granted refused]
                (mfa/while-held holder
                                #(answer % (redeem-statement account code winner recovered) :recovery_expires_at)
                                #(redeem second-ds account other-code loser))]
            (is (inst? granted))
            (is (nil? refused))))
        (testing "uma autorização só; fator, sessão e os outros sete códigos ficam"
          (is (true? (= (hex-set [winner]) (set (map :granted (nth (state account) 3))))))
          (is (= old (:credential_id (mfa/factor account))))
          (is (= 1 (count sessions-before)))
          (is (true? (= sessions-before (mfa/sessions account))) "nenhuma sessão nova")
          (is (true? (= (hex-set (rest issued)) (installed-codes account))))
          (is (= :account-unavailable (password-login runtime-ds account))))
        (testing "repetir o código vencedor não substitui nem invalida a autorização, e é cobrado"
          (let [untouched (state account)]
            (is (nil? (redeem second-ds account code (secret))))
            (is (nil? (redeem second-ds account code winner)))
            (is (true? (= untouched (state account))))
            (is (= 4 (recovery-attempts root account))))
          (is (nil? (begin second-ds account (material) loser))))
        (testing "o operador ainda reemite; expirada a autorização, o código não gasto continua valendo"
          (jdbc/with-transaction [tx root {:rollback-only true}]
            (jdbc/execute! tx ["SET LOCAL SESSION AUTHORIZATION idp_cli_operator"])
            (is (= "ok" (authorize tx account "replacement" (secret)))))
          (jdbc/with-transaction [tx root {:rollback-only true}]
            (jdbc/execute! tx [(str "UPDATE mfa_enrollment_authorizations "
                                    "SET expires_at = clock_timestamp() - interval '1 second' WHERE user_id = ?")
                               user-id])
            (as-verifier tx)
            (is (inst? (redeem tx account other-code loser)))))
        (let [pending (material)
              pending (assoc pending :attempt (begin first-ds account pending winner))
              digests (codes)]
          (is (uuid? (:attempt pending)))
          (is (= (:credential pending) (challenged first-ds account pending)))
          (is (= old (:credential_id (mfa/factor account))) "a pendência não troca o fator")
          (is (true? (= sessions-before (mfa/sessions account))))
          (testing "só a confirmação invalida versão, códigos e sessões, e exige novo login"
            (is (true? (confirm first-ds account pending (dec step) digests)))
            (is (= (:credential pending) (:credential_id (mfa/factor account))))
            (is (zero? (count (mfa/sessions account))))
            (is (true? (= (hex-set digests) (installed-codes account))))
            (is (nil? (redeem first-ds account other-code (secret))) "código da versão antiga")
            (is (nil? (begin first-ds account (material) winner)) "autorização de uso único")
            (is (zero? (count (mfa/sessions account))))
            (is (= 1 (recovery-attempts root account)) "a versão nova começa a própria cota"))
          (let [[_ _ recovery replacement :as all] (events account)]
            (is (= ["mfa_authorize" "mfa_enroll" "mfa_recover" "mfa_replace"] (mapv :action all)))
            (is (= {:action "mfa_recover" :actor_user_id user-id :actor_role "idp_mfa_login"
                    :connection_role "idp_mfa_login" :sessions_revoked 0 :correlation recovered}
                   recovery))
            (is (= 1 (:sessions_revoked replacement)))))))))

(deftest refused-recovery-codes-are-charged-and-the-quota-does-not-restart
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [user-id] :as account} (mfa/account! admin-ds runtime-ds "Cota do codigo")
          other (mfa/account! admin-ds runtime-ds "Alheia")
          issued (codes)
          foreign (codes)
          [code spare] issued
          grant (secret)
          operator-grant (secret)
          realm-of "(SELECT realm_id FROM realm_users WHERE id = ?)"]
      (is (nil? (redeem verifier-ds account code (secret))) "conta sem fator")
      (enroll! operator-ds verifier-ds account (mfa/steady-step) issued)
      (enroll! operator-ds verifier-ds other (mfa/steady-step) foreign)
      (testing "gerações vencidas e inatividade recusam sem cobrar"
        (doseq [[label sql]
                [["geração da conta" "UPDATE realm_users SET auth_epoch = auth_epoch + 1 WHERE id = ?"]
                 ["geração do realm" (str "UPDATE realms SET session_epoch = session_epoch + 1 WHERE id = " realm-of)]
                 ["conta inativa" (str "UPDATE realm_users SET active = FALSE, "
                                       "suspension_protection = 'operator_required' WHERE id = ?")]
                 ["realm inativo" (str "UPDATE realms SET active = FALSE WHERE id = " realm-of)]]]
          (jdbc/with-transaction [tx root {:rollback-only true}]
            (jdbc/execute! tx [sql user-id])
            (as-verifier tx)
            (is (nil? (redeem tx account code (secret))) label)
            (as-maintenance tx)
            (is (= 0 (recovery-attempts tx account)) label))))
      (testing "código alheio ou errado é cobrado sem cancelar o fator"
        (is (nil? (redeem verifier-ds account (first foreign) (secret))))
        (dotimes [_ 4]
          (is (nil? (redeem verifier-ds account (secret) (secret)))))
        (is (= 5 (recovery-attempts root account)))
        (is (= 0 (:attempts (mfa/factor account))) "a cota do TOTP é outra")
        (is (= 0 (recovery-attempts root other)))
        (is (zero? (count (nth (state account) 3)))))
      (testing "esgotada, nem o código válido nem a autorização do operador a devolvem"
        (is (nil? (redeem verifier-ds account code grant)))
        (is (= "ok" (authorize operator-ds account "replacement" operator-grant)))
        (is (nil? (redeem verifier-ds account code grant)))
        (is (= 5 (recovery-attempts root account)))
        (is (true? (= (hex-set issued) (installed-codes account))) "o código não foi consumido"))
      (testing "a autorização viva do operador resiste a códigos corretos, mesmo com o quinto desafio já cobrado"
        (let [pending (material)
              pending (assoc pending :attempt (begin verifier-ds account pending operator-grant))]
          (dotimes [attempt 5]
            (is (= (:credential pending) (challenged verifier-ds account pending)) attempt))
          (mfa/challenge verifier-ds account)
          (is (nil? (:sqlstate (call root [(str "UPDATE mfa_factors SET recovery_window_started_at = "
                                                "clock_timestamp() - interval '16 minutes' WHERE user_id = ?")
                                           user-id]))))
          (let [before (state account)]
            (is (= [1 [5] [5]]
                   [(:attempts (mfa/factor account)) (map :attempts (nth before 3)) (map :attempts (nth before 4))])
                "login, autorização e inscrição contam separado da recuperação")
            (is (nil? (redeem verifier-ds account code grant)))
            (is (nil? (redeem verifier-ds account spare grant)))
            (is (= 2 (recovery-attempts root account)))
            (is (true? (= before (state account))) "só a cota de recuperação avança"))
          (testing "a confirmação original ainda funciona"
            (is (true? (confirm verifier-ds account pending (mfa/steady-step))))
            (is (= (:credential pending) (:credential_id (mfa/factor account))))
            (is (zero? (count (mfa/sessions account))))
            (is (nil? (redeem verifier-ds account code grant)) "código da versão anterior")))))))

(deftest invalid-arguments-and-excess-reach-are-refused
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator-ds (db/datasource :operator)
              verifier-ds (db/datasource :mfa)
              root (guard/superuser)]
    (let [{:keys [realm-id user-id] :as account} (mfa/account! admin-ds runtime-ds "Alcance")
          pending (assoc (material) :attempt (UUID/randomUUID))
          state-of #(:sqlstate (call %1 %2))
          repeated (let [one (secret)] (vec (repeat 8 one)))]
      (testing "argumentos"
        (doseq [[label changed] [["nonce" {:nonce (mfa/random-bytes 11)}]
                                 ["cifra" {:ciphertext (mfa/random-bytes 47)}]
                                 ["prova" {:proof (mfa/random-bytes 31)}]]]
          (is (= "22023" (state-of verifier-ds (begin-statement account (merge pending changed) nil))) label))
        (doseq [[label digests] [["sete" (vec (take 7 (codes)))]
                                 ["repetidos" repeated]
                                 ["curto" (assoc (codes) 0 (mfa/random-bytes 31))]]]
          (is (= "22023" (confirm verifier-ds account pending 1 digests)) label))
        (is (= "22023" (authorize operator-ds account "recuperacao" (secret))))
        (is (= "22023" (authorize operator-ds account "enrollment" (mfa/random-bytes 31))))
        (is (= "22023" (redeem verifier-ds account (mfa/random-bytes 31) (secret))))
        (is (= "22023" (redeem verifier-ds account (secret) (mfa/random-bytes 31)))))
      (testing "cada conexão só alcança as próprias funções e nenhuma as tabelas"
        (let [reads (mapv (fn [table] [(str "SELECT user_id FROM public." table)])
                          ["mfa_enrollments" "mfa_enrollment_authorizations" "mfa_recovery_codes"])
              policy ["SELECT idp_api.mfa_enrollment_authorization_required(?, ?)" realm-id user-id]
              live ["SELECT idp_api.mfa_enrollment_pending(?, ?, ?, ?)" realm-id user-id (:attempt pending)
                    (:proof pending)]
              grant-it (authorize-statement account "enrollment" (secret) (UUID/randomUUID))
              verifier-only [(begin-statement account pending nil) (challenge-statement account pending)
                             (confirm-statement account pending 1 (codes) (UUID/randomUUID))
                             (redeem-statement account (secret) (secret) (UUID/randomUUID))]]
          (doseq [[label connectable statements]
                  [["web" runtime-ds (concat reads [policy live grant-it] verifier-only)]
                   ["operador" operator-ds (concat reads [policy live] verifier-only)]
                   ["verificador" verifier-ds (concat reads [policy live grant-it])]]
                  [index statement] (map-indexed vector statements)]
            (is (= "42501" (state-of connectable statement)) (str label " " index)))))
      (is (true? (db/ready? runtime-ds)))
      (testing "excesso é recusado pela matriz e pela fronteira"
        (let [grants [(slurp "test/fixtures/grants.sql")]
              boundary [(re-find #"(?s)-- >>> fronteira idp_api.*?-- <<< fronteira idp_api"
                                 (slurp (io/resource "migrations/V006__realm_administrators.sql")))]]
          (jdbc/with-transaction [tx root {:rollback-only true}]
            (is (true? (nil? (guard/refusal-in tx grants))))
            (is (true? (nil? (guard/refusal-in tx boundary))))
            (doseq [[label statement finding]
                    [["autorização ao verificador"
                      "GRANT EXECUTE ON FUNCTION idp_api.authorize_mfa_enrollment(uuid, uuid, text, bytea, uuid) TO idp_mfa_verifier"
                      "verificador executa"]
                     ["pendência à web" "GRANT SELECT (ciphertext) ON mfa_enrollments TO idp_runtime" "fator"]
                     ["códigos ao operador" "GRANT SELECT ON mfa_recovery_codes TO idp_operator" "fator"]]]
              (testing label
                (jdbc/execute! tx ["SAVEPOINT excesso"])
                (jdbc/execute! tx [statement])
                (is (true? (guard/refused? (guard/refusal-in tx grants) "grants: ")))
                (is (true? (guard/refused? (guard/refusal-in tx boundary) finding)))
                (jdbc/execute! tx ["ROLLBACK TO SAVEPOINT excesso"])))))))))
