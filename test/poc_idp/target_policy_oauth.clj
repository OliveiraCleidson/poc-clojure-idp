(ns poc-idp.target-policy-oauth
  "APP-10 e AUTH-10: a exigência de segundo fator do cliente e da aplicação diante do OAuth (OAuth-02, 05, 06, 07, 09 e
  10), numa jornada só pelos serviços internos. Depende da V035. Não tem deftest: a suíte chamadora envolve
  check-target! num banco sintético exclusivo, no mesmo contrato de installation-policy-oauth/check-grants!. Nem a
  rota /token nem o formulário de login são exercitados. Senha, segredo, códigos, tokens, sessões e digests só entram
  em asserção como booleano."
  (:require [clojure.test :refer [is testing]]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as delegation]
            [poc-idp.installation-policy-oauth :as installation]
            [poc-idp.integration-test :as it]
            [poc-idp.mfa-login-integration-test :as mfa-login]
            [poc-idp.mfa-operator :as mfa-operator]
            [poc-idp.mfa-pool :as pool]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-refresh-policy-test :as refresh-policy-test]
            [poc-idp.oauth-refresh-rotation-test :as rotation-test]
            [poc-idp.oauth.intent :as intent])
  (:import [java.sql Connection]
           [java.util UUID]))

(def ^:private safely @#'mfa-login/safely)
(def ^:private mfa-env @#'mfa-login/mfa-env)
(def ^:private member! @#'mfa-login/member!)
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private redirect @#'redemption-test/redirect)
(def ^:private challenge @#'redemption-test/challenge)
(def ^:private backend-pid @#'redemption-test/backend-pid)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private latest-refresh-policy @#'refresh-policy-test/latest)
(def ^:private change-refresh-policy! @#'refresh-policy-test/policy)
(def ^:private family-state @#'rotation-test/family-state)
;; OAuth, observações e concorrência da prova da instalação.
(def ^:private require-clean-base! @#'installation/require-clean-base!)
(def ^:private strong! @#'installation/strong!)
(def ^:private committed @#'installation/committed)
(def ^:private exchange! @#'installation/exchange!)
(def ^:private renew! @#'installation/renew!)
(def ^:private family! @#'installation/family!)
(def ^:private open-consent! @#'installation/open-consent!)
(def ^:private refused-within-deadline? @#'installation/refused-within-deadline?)
(def ^:private refused-untouched! @#'installation/refused-untouched!)
(def ^:private weak-sessions @#'installation/weak-sessions)
(def ^:private access-mark @#'installation/access-mark)
(def ^:private async @#'installation/async)
(def ^:private settled @#'installation/settled)
(def ^:private release! @#'installation/release!)
(def ^:private direct-executor @#'installation/direct-executor)
(def ^:private require-outcome! @#'installation/require-outcome!)

(defmacro ^:private check
  "Só o booleano chega ao relatório."
  [label form]
  `(let [held# (boolean ~form)]
     (is held# ~label)))

(defn- expect
  "Só para status e contagens, que podem ser impressos. O valor chega avaliado: a falha do banco não passa pelo is."
  [expected actual label]
  (is (= expected actual) label))

;; Contas e clientes.

(defn- client!
  "fx com um cliente confidencial novo da mesma aplicação e a política de refresh ligada."
  [admin fx]
  (let [fx (confidential! admin fx)
        [status _ enabled] (change-refresh-policy! admin fx true (latest-refresh-policy fx))]
    (check "cliente confidencial com refresh" (and (= "ok" status) (true? enabled)))
    fx))

(defn- other-application!
  "Outra aplicação do mesmo realm, com a conta de fx liberada e cliente próprio."
  [admin {:keys [realm-id user-id] :as fx}]
  (let [realm (str realm-id)
        app (:id (applications/create! admin realm "Fora" (str user-id)))]
    (access/grant! admin realm (str app) (str user-id))
    (client! admin (assoc fx :app app))))

(defn- password-session! [runtime {:keys [realm-id email ^String password]}]
  (:session (auth/login-session! runtime realm-id email (.toCharArray password) (UUID/randomUUID))))

(defn- account-of [runtime realm-id session]
  (:id (auth/session-user runtime realm-id session)))

(defn- accounts!
  "Os clientes A e B de uma aplicação, a mesma conta fraca com duas sessões, um cliente de outra aplicação do realm, a
  conta forte em A e a sessão de uma conta sem acesso à aplicação."
  [{:keys [admin runtime] :as world}]
  (let [base (fixture! admin runtime "Alvo OAuth")
        a (client! admin base)
        b (client! admin base)
        outside (other-application! admin base)
        strong (strong! world a)
        stranger (password-session! runtime (member! admin (:realm-id base) "sem-acesso"))]
    (check "sessão da conta sem acesso" (string? stranger))
    {:a a :b b :outside outside :strong strong :stranger stranger}))

;; Política e leituras.

(defn- event!
  "Exige o comando aplicado sem remover sessão e o evento dele, achado pela correlação. Devolve o número do evento."
  [result scope target required]
  (require-outcome! ["applied" true 0 nil]
                    ((juxt :state :policy_changed :sessions_removed :failure) result)
                    :unexpected-policy (str "política " scope " " required))
  (let [events (it/independent-query
                (str "SELECT event_id, scope, target_id, result, required, changed, sessions_removed "
                     "FROM idp_installation.login_policy_events WHERE correlation = ?")
                (:correlation result))]
    (check "um só evento, com a correlação do comando"
           (= [{:scope scope :target_id target :result "applied" :required required :changed true :sessions_removed 0}]
              (mapv #(dissoc % :event_id) events)))
    (:event_id (first events))))

(defn- policy! [{:keys [admin]} scope target required]
  (event! (mfa-operator/set-login-policy! admin scope target required) scope target required))

(defn- invalidation [{:keys [intent-id]}]
  (:event_id (first (it/independent-query
                     "SELECT mfa_invalidation_event_id AS event_id FROM oauth_intents WHERE id = ?" intent-id))))

(defn- marked? [event artifacts]
  (and (some? event) (every? #(= event (invalidation %)) artifacts)))

(defn- unmarked? [artifacts]
  (every? (comp nil? invalidation) artifacts))

(defn- silent [{:keys [runtime]} {:keys [realm-id app client api]} session]
  (intent/check-silent! runtime realm-id
                        {:client-id client :redirect-uri redirect :scopes #{"cursos:ler"} :max-age nil}
                        {:client {:application_id app} :resource {:id api}}
                        session))

(defn- prepared
  "Pedido sem prompt nem max_age, preparado para session: o status e quantas linhas de controles ele tem."
  [{:keys [runtime]} {:keys [realm-id app client api]} session]
  (let [browser {:cookie (secret) :proof (secret) :session session}
        {:keys [intent-id]} (intent/open! runtime realm-id (:cookie browser)
                                          {:client-id client :redirect-uri redirect :state "estado-sintetico"
                                           :openid? false :nonce nil :code-challenge challenge
                                           :scopes #{"cursos:ler"}}
                                          {:client {:application_id app} :resource {:id api}})
        status (:status (intent/prepare-consent! runtime realm-id (assoc browser :intent-id intent-id)))]
    [status (:total (first (it/independent-query
                            "SELECT count(*) AS total FROM oauth_intent_controls WHERE intent_id = ?" intent-id)))]))

(defn- consent-waiting?
  "O consentimento segue sem decisão, no prazo do pedido e sem etapa apresentada."
  [{:keys [intent-id]}]
  (true? (:waiting (first (it/independent-query
                           (str "SELECT decision IS NULL AND expires_at > clock_timestamp() AND step IS NULL "
                                "AND proof_hash IS NULL AND session_hash IS NULL AND user_id IS NULL "
                                "AND presented_scope_mark IS NULL AS waiting FROM oauth_intents WHERE id = ?")
                           intent-id)))))

(defn- accepted!
  "Giro aceito e confirmado. Devolve a família com o sucessor."
  [world fx family label]
  (let [{:keys [status refresh]} (committed world #(renew! % fx (:refresh family)))]
    (expect :ok status label)
    (assoc family :refresh refresh)))

;; Artefatos anteriores à exigência.

(defn- end-other-session!
  "Encerra só a outra sessão da conta fraca e confirma a ausência dela."
  [{:keys [runtime]} {:keys [realm-id user-id session other-session]}]
  (let [before (weak-sessions)]
    (auth/revoke-session! runtime realm-id other-session)
    (check "só a outra sessão saiu"
           (and (nil? (account-of runtime realm-id other-session))
                (= user-id (account-of runtime realm-id session))
                (= (dec before) (weak-sessions))))))

(defn- artifacts!
  "O que existe antes de exigir em A. Os dois códigos por último, porque valem 60 s e só são trocados depois de relaxar;
  o segundo é aprovado pela outra sessão da conta, encerrada em seguida."
  [{:keys [runtime] :as world} {:keys [a b outside strong]}]
  (let [rotating (family! world a)
        idle (family! world a)
        strong-family (family! world strong)
        b-family (family! world b)
        outside-family (family! world outside)
        consent (open-consent! world a)
        idle-state (family-state (:intent-id idle))
        mark (access-mark a)
        _ (check "acesso da conta fraca concedido antes do aperto" (= "grant" (:action mark)))
        unused (issue! runtime a)
        ended (issue! runtime (assoc a :session (:other-session a)))]
    (end-other-session! world a)
    {:rotating rotating :idle idle :idle-state idle-state :strong-family strong-family :b-family b-family
     :outside-family outside-family :consent consent :mark mark :unused unused :ended ended}))

;; Exigência no cliente A.

(defn- tighten-over-rotation!
  "O giro real da família de A fica sem commit, com a trava do realm, e o aperto do cliente espera por ele: a ordem é
  lida em pg_blocking_pids por outra conexão. Devolve o evento do aperto e a família com o sucessor."
  [{:keys [client] :as fx} rotating]
  (with-open [observer (delegation/superuser)
              ^Connection rotation (delegation/connect "RUNTIME")
              ^Connection tightening (delegation/connect "ADMIN")]
    ;; Nenhuma leitura no socket espera sem limite, inclusive commit e rollback.
    (doseq [^Connection connection [observer rotation tightening]]
      (.setNetworkTimeout connection direct-executor 15000))
    (doseq [^Connection connection [rotation tightening]]
      (.setAutoCommit connection false))
    (let [task (atom nil)]
      (try
        (let [rotation-pid (backend-pid rotation)
              policy-pid (backend-pid tightening)
              rotated (renew! rotation fx (:refresh rotating))]
          (check "giro aceito, ainda sem commit" (= :ok (:status rotated)))
          (reset! task (async #(mfa-operator/set-login-policy! tightening "client" client true)))
          (check "o aperto espera o giro" (it/wait-for-blocked-backend observer policy-pid rotation-pid 1500))
          (.commit rotation)
          (let [result (settled @task)]
            (.commit tightening)
            [(event! result "client" client true) (assoc rotating :refresh (:refresh rotated))]))
        (finally
          ;; Primeiro quem segura a trava; o aperto só depois que o fio dele termina.
          (let [released [(release! rotation nil) (release! tightening @task)]]
            (check "as duas transações próprias foram soltas" (every? true? released))))))))

(defn- under-a!
  "Exigência só no cliente A. Devolve os artefatos com o evento e os tokens vigentes."
  [{:keys [runtime] :as world} {:keys [a b strong stranger]}
   {:keys [rotating idle unused consent strong-family b-family outside-family] :as artifacts}]
  (let [before (weak-sessions)
        [event successor] (tighten-over-rotation! a rotating)]
    (testing "o aperto não remove sessão"
      (check "nenhuma sessão só de senha saiu" (= before (weak-sessions)))
      (check "a sessão original segue viva" (= (:user-id a) (account-of runtime (:realm-id a) (:session a)))))
    (refused-untouched! world a successor (:refresh successor) "sucessora sob a exigência de A")
    (testing "silent: a força da sessão vem antes do acesso"
      (expect :login-required (silent world a (:session a)) "sessão fraca em A")
      (expect :login-required (silent world a stranger) "fraca e sem acesso em A")
      (expect :access-denied (silent world b stranger) "controle: em B a falta de acesso aparece")
      (expect :consent-required (silent world b (:session a)) "a mesma sessão fraca em B")
      (expect :consent-required (silent world strong (:session strong)) "sessão forte em A"))
    (testing "preparo de pedido sem controles"
      (expect [:session-invalid 0] (prepared world a (:session a)) "sessão fraca em A")
      (expect [:ok 0] (prepared world strong (:session strong)) "sessão forte em A")
      (expect [:ok 0] (prepared world b (:session a)) "a mesma sessão fraca em B"))
    (let [b-successor (accepted! world b b-family "giro fraco em B")
          strong-successor (accepted! world strong strong-family "giro forte em A")
          b-after (family! world b)
          strong-after (family! world strong)]
      (testing "a marca aponta o evento nas aprovações fracas de A e em nenhuma outra"
        (check "aprovações fracas de A" (marked? event [rotating idle unused]))
        (check "consentimento pendente, forte, B e outra aplicação"
               (unmarked? [consent strong-family strong-after b-family b-after outside-family])))
      (assoc artifacts :event event :rotating successor :b-family b-successor :b-after b-after
             :strong-family strong-successor))))

(defn- after-relaxing-a!
  "Relaxa A e exige a recusa dos artefatos antigos, ainda nos prazos. Devolve os artefatos com as famílias abertas
  depois, pela sessão original e por uma nova."
  [{:keys [runtime] :as world} {:keys [a]}
   {:keys [event rotating idle idle-state unused ended consent mark] :as artifacts}]
  (policy! world "client" (:client a) false)
  ;; O login novo vem logo depois de relaxar, antes das tentativas de resgate; ele serve ao controle de sucesso.
  (let [relogin (password-session! runtime a)]
    (testing "relaxar não devolve o que a sessão fraca aprovou"
      ;; Os códigos primeiro, dentro dos 60 s.
      (let [status (:status (committed world #(exchange! % a unused)))]
        (expect :invalid-grant status "código sem uso no intervalo"))
      (check "código sem uso: no prazo e sem resgate" (refused-within-deadline? unused))
      (let [status (:status (committed world #(exchange! % a ended)))]
        (expect :invalid-grant status "código da sessão encerrada antes do aperto"))
      (check "código da sessão encerrada: no prazo e sem resgate" (refused-within-deadline? ended))
      (let [status (:status (committed world #(intent/approve! % (:realm-id a) consent (secret))))]
        (expect :unavailable status "prova de aprovação antiga"))
      ;; Conferido depois da recusa: a expiração também responderia unavailable.
      (check "o consentimento antigo segue sem decisão, no prazo e sem etapa" (consent-waiting? consent))
      (check "a família sem uso não mudou desde antes do aperto" (= idle-state (family-state (:intent-id idle))))
      (refused-untouched! world a idle (:refresh idle) "família sem uso no intervalo")
      (refused-untouched! world a rotating (:refresh rotating) "sucessora depois de relaxar")
      (check "as marcas ficam" (marked? event [rotating idle unused])))
    (testing "a sessão original e um login novo voltam a consentir"
      (check "o acesso da conta é o mesmo" (= mark (access-mark a)))
      (check "a sessão original segue viva" (= (:user-id a) (account-of runtime (:realm-id a) (:session a))))
      (expect :consent-required (silent world a (:session a)) "silent com a sessão original")
      (check "sessão nova da mesma conta"
             (and (string? relogin)
                  (not (contains? #{(:session a) (:other-session a)} relogin))
                  (= (:user-id a) (account-of runtime (:realm-id a) relogin))))
      (assoc artifacts
             :fresh (family! world (assoc a :session relogin))
             :again (family! world a)))))

;; Regras da aplicação e do cliente somadas.

(defn- sum-and-relax!
  "Exige na aplicação e depois também em A, cria o cliente C e retira uma causa por vez."
  [{:keys [admin] :as world} {:keys [a b outside strong]}
   {:keys [event rotating idle unused strong-family b-family b-after outside-family fresh again]}]
  (let [before (weak-sessions)
        app (:app a)
        application-event (policy! world "application" app true)]
    (check "a regra da aplicação não remove sessão" (= before (weak-sessions)))
    (testing "só a regra da aplicação: A e B exigem, a outra aplicação não"
      (expect [:login-required :login-required :consent-required]
              (mapv #(silent world % (:session a)) [a b outside])
              "A, B e a outra aplicação"))
    (testing "cada aprovação fica com o primeiro aperto que a alcançou"
      (check "B e o que A aprovou depois de relaxar" (marked? application-event [b-family b-after fresh again]))
      (check "as antigas de A" (marked? event [rotating idle unused]))
      (check "forte e outra aplicação" (unmarked? [strong-family outside-family])))
    (policy! world "client" (:client a) true)
    (check "o segundo aperto não regrava a marca" (marked? application-event [fresh again]))
    (let [c (client! admin a)
          strong-c (assoc c :user-id (:user-id strong) :session (:session strong))
          outside-successor
          (testing "as duas regras, e um cliente criado depois do aperto"
            (expect :login-required (silent world c (:session a)) "silent fraco em C")
            (expect [:session-invalid 0] (prepared world c (:session a)) "preparo fraco em C")
            (family! world strong-c)
            (accepted! world outside outside-family "giro na outra aplicação sob as duas regras"))]
      (testing "sai a regra da aplicação: só A continua, pela regra do cliente"
        (policy! world "application" app false)
        (expect [:login-required :consent-required :consent-required :consent-required]
                (mapv #(silent world % (:session a)) [a b c outside])
                "A, B, C e a outra aplicação")
        (expect [:session-invalid 0] (prepared world a (:session a)) "preparo fraco em A")
        (family! world b)
        (family! world c))
      (testing "sai a regra do cliente: A volta"
        (policy! world "client" (:client a) false)
        (expect [:consent-required :consent-required :consent-required :consent-required]
                (mapv #(silent world % (:session a)) [a b c outside])
                "A, B, C e a outra aplicação")
        (family! world a))
      (testing "o invalidado continua invalidado, e o que nunca foi segue"
        (refused-untouched! world b b-family (:refresh b-family) "família de B invalidada pela aplicação")
        (refused-untouched! world a fresh (:refresh fresh) "família de A aprovada entre os apertos")
        (accepted! world outside outside-successor "outra aplicação depois das duas regras")
        (accepted! world strong strong-family "família forte de A")))))

(defn- scenario! [world]
  (let [accounts (accounts! world)
        artifacts (under-a! world accounts (artifacts! world accounts))]
    (sum-and-relax! world accounts (after-relaxing-a! world accounts artifacts))))

(defn check-target!
  "Uma vez por banco, no contrato descrito no namespace."
  []
  (safely
   (fn []
     (require-clean-base!)
     (with-open [admin (db/datasource :admin)
                 runtime (db/datasource :runtime)]
       (let [verifier (pool/open! runtime nil (mfa-env))]
         (try (scenario! {:admin admin :runtime runtime :verifier verifier})
              (finally (pool/close! verifier))))))))
