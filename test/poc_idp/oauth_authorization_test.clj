(ns poc-idp.oauth-authorization-test
  "Caso de uso da autorização sobre PostgreSQL real, com a V017: do pedido ao Location, sem rota. Usa o mesmo contêiner
  e as mesmas fixtures da integração. Só valores sintéticos. Nenhum valor entra no relatório de falha: ver holds."
  (:require [clojure.string :as str]
            [clojure.test :as test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.protocols :as jdbc-protocols]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.oauth.authorization :as authorization]
            [poc-idp.oauth.client :as client]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.oauth.request :as request]
            [poc-idp.resources :as resources])
  (:import [java.io StringWriter]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Array Connection Timestamp]
           [java.util Arrays UUID]
           [java.util.regex Pattern]))

(def ^:private origin "https://idp.example.test")
(def ^:private redirect "https://app.example.test/cb?keep=1&a=%2F")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
(def ^:private nonce "nonce-sintetico +1")
(def ^:private state "  estado+1 &x=%  ")
;; O state e o iss como devem sair, codificados à mão.
(def ^:private returned-state "&state=%20%20estado%2B1%20%26x%3D%25%20%20")
(def ^:private local {:outcome :local})

(defn- refused [reason]
  {:outcome :local :reason reason})

(defn- iss [{:keys [realm-id]}]
  (str "&iss=https%3A%2F%2Fidp.example.test%2Frealms%2F" realm-id))

(defn- failed [fixture code]
  {:outcome :redirect :location (str redirect "&error=" code returned-state (iss fixture))})

;; clojure.test imprime os argumentos já avaliados de (is (= a b)) e de qualquer predicado, e a exceção não tratada
;; inteira. Aqui se comparam cookie, prova, código, sessão, senha e Location: a comparação vira booleano antes do is.
(defn- shape
  "O que de um valor pode aparecer numa falha: só keywords."
  [value]
  (cond
    (keyword? value) value
    (map? value) (into {} (filter (comp keyword? val)) (select-keys value [:outcome :reason]))
    :else :oculto))

(defmacro ^:private holds
  "Afirma expr sem levar valor algum ao relatório: a mensagem é o texto do fonte."
  ([expr] `(holds ~expr ~(pr-str expr)))
  ([expr message]
   `(let [~'held (try (boolean ~expr) (catch Exception ~'_ false))]
      (is ~'held ~message))))

(defmacro ^:private same
  "Igualdade do valor inteiro; a falha mostra só :outcome e :reason."
  [expected actual]
  `(let [expected# ~expected
         actual# ~actual]
     (holds (= expected# actual#)
            (str ~(pr-str actual) ": esperado " (pr-str (shape expected#)) ", veio " (pr-str (shape actual#))))))

(defn- guarded
  "Uma exceção vira falha só com a classe e a linha: a mensagem e o ex-data dela podem citar valores."
  [run]
  (try (run)
       (catch Exception exception
         (holds false (str "exceção " (.getName (class exception)) " em " (first (.getStackTrace exception)))))))

(defn- with-stack [run]
  (guarded
   #(with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (run admin-ds runtime-ds))))

(defn- fixture!
  "Realm sintético com conta que tem acesso à aplicação, um cliente e uma API com um escopo não permitido a ele."
  [admin-ds runtime-ds label]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds label)
        realm (str realm-id)
        app (str (:id (applications/create! admin-ds realm "Pedidos" (str user-id))))
        client (str (:id (clients/create! admin-ds realm app redirect)))
        api (str (:id (resources/create! admin-ds realm "pedidos" "prod" audience)))]
    (doseq [scope ["pedidos:ler" "pedidos:escrever" "pedidos:apagar"]]
      (resources/add-scope! admin-ds realm api scope))
    (resources/set-client-scopes! admin-ds realm app client api ["pedidos:ler" "pedidos:escrever"])
    (access/grant! admin-ds realm app (str user-id))
    (assoc account :realm realm :app app :client client :api api)))

(defn- query-string [{:keys [client]} changes]
  (let [params (merge {"response_type" "code"
                       "client_id" client
                       "redirect_uri" redirect
                       "state" state
                       "resource" audience
                       "scope" "pedidos:ler pedidos:escrever"
                       "code_challenge" challenge
                       "code_challenge_method" "S256"}
                      changes)]
    (str/join "&" (for [[name value] params :when value]
                    (str name "=" (URLEncoder/encode ^String value StandardCharsets/UTF_8))))))

(defn- start [runtime-ds {:keys [realm-id] :as fixture} changes]
  (authorization/start! runtime-ds origin realm-id (query-string fixture changes)))

(defn- browser!
  "Abre um pedido e devolve o que o navegador passa a guardar."
  [runtime-ds fixture changes]
  (let [started (start runtime-ds fixture changes)]
    (same :intent (:outcome started))
    (select-keys started [:intent-id :cookie])))

(defn- consent!
  "Prepara o consentimento com a sessão dada e devolve o que o formulário mandaria."
  [runtime-ds {:keys [realm-id]} browser session]
  (let [shown (authorization/show! runtime-ds realm-id (assoc browser :session session))]
    (same :consent (:outcome shown))
    (assoc browser :session session :proof (:proof shown))))

(defn- decide
  ([runtime-ds fixture browser decision] (decide runtime-ds fixture browser decision origin))
  ([runtime-ds {:keys [realm-id]} browser decision public-origin]
   (authorization/decide! runtime-ds public-origin realm-id browser decision)))

(defn- code-of
  "O código de um Location de sucesso que seja exatamente o esperado; nil com qualquer sobra ou falta."
  [fixture result]
  (second (re-matches (re-pattern (str (Pattern/quote (str redirect "&code=")) "([A-Za-z0-9_-]{43})"
                                       (Pattern/quote (str returned-state (iss fixture)))))
                      (str (:location result)))))

(defn- scalar [sql & params]
  (:n (first (apply it/independent-query sql params))))

(defn- intents [{:keys [realm-id]}]
  (scalar "SELECT count(*) AS n FROM oauth_intents WHERE realm_id = ?" realm-id))

(defn- consents [{:keys [realm-id]}]
  (scalar "SELECT count(*) AS n FROM oauth_consents WHERE realm_id = ?" realm-id))

(defn- decision-of [{:keys [intent-id]}]
  (scalar "SELECT decision AS n FROM oauth_intents WHERE id = ?" intent-id))

(defn- attempts [{:keys [realm-id]}]
  (scalar "SELECT COALESCE(sum(attempts), 0) AS n FROM login_attempts WHERE realm_id = ?" realm-id))

(defn- zeroed? [^chars password]
  (every? #(= \u0000 %) password))

;; Os campos das duas telas, escritos aqui sem olhar o produto.
(def ^:private login-screen #{:realm-name})
(def ^:private consent-screen
  #{:realm-name :subject-name :application-name :client-id :api-name :environment :audience :scopes :openid?
    :registered-redirect-uri})

(defn- no-secrets?
  "Nenhum valor da tela traz state, nonce ou challenge."
  [shown]
  (not-any? #(str/includes? (pr-str (:view shown)) %) [state nonce challenge]))

;; Sem banco: só a projeção para a tela, com a persistência substituída. Não é evidência do fluxo.
(deftest the-screen-receives-only-the-listed-fields
  (let [screen (zipmap consent-screen (map #(str "valor de " (name %)) consent-screen))
        ;; O que o adaptador devolve além da tela, e um campo que ele ainda não tem.
        prepared (assoc screen :status :ok :intent-id (UUID/randomUUID) :expires-at "amanhã"
                        :campo-sintetico "não mostrar" :state state :nonce nonce :proof "prova do adaptador")
        sent (atom [])
        preparing (fn [result]
                    (fn [_ _ browser]
                      (swap! sent conj (:proof browser))
                      result))
        show #(authorization/show! nil (UUID/randomUUID) {:intent-id (UUID/randomUUID) :cookie "cookie"})]
    (testing "consentimento"
      (with-redefs [intent/prepare-consent! (preparing prepared)]
        (let [shown (show)]
          (same {:outcome :consent :proof (peek @sent) :view screen} shown)
          (holds (= consent-screen (set (keys (:view shown))))))))
    (testing "login"
      (with-redefs [intent/prepare-consent! (preparing {:status :session-invalid})
                    intent/prepare-login! (preparing prepared)]
        (let [shown (show)]
          (same {:outcome :login :proof (peek @sent) :view (select-keys screen login-screen)} shown))))
    (testing "cada preparação leva prova própria"
      (holds (= (count @sent) (count (distinct @sent)))))
    (testing "preparação recusada não tem tela, mesmo que traga dados"
      (with-redefs [intent/prepare-consent! (preparing (assoc prepared :status :access-denied))]
        (same (refused :access-denied) (show)))
      (with-redefs [intent/prepare-consent! (preparing {:status :session-invalid})
                    intent/prepare-login! (preparing (assoc prepared :status :unavailable))]
        (same (refused :unavailable) (show))))))

;; Sem banco: a linha devolvida pelas funções SQL é substituída. Não é evidência do fluxo nem da política.

(def ^:private opaque (apply str (repeat 43 "a")))

(def ^:private prepared-row
  {:intent_status "ok" :intent_realm_name "realm" :intent_subject_name "titular" :intent_application_name "aplicação"
   :intent_client "cliente" :intent_api_name "api" :intent_environment "prod" :intent_audience "audiência"
   :intent_scopes (reify Array (getArray [_] (into-array String ["pedidos:ler"])))
   :intent_openid false :intent_redirect_uri "https://app.example.test/cb" :intent_expires_at (Timestamp. 0)})

(defn- called
  "A função de idp_api que o SQL chama."
  [sql]
  (second (re-find #"idp_api\.(\w+)\(" sql)))

(deftest the-refresh-notice-reaches-only-the-consent-screen-and-only-as-literal-true
  (let [sent (atom [])
        show (fn [session row consent-status]
               (reset! sent [])
               (with-redefs [intent/call! (fn [_ [sql]]
                                            (swap! sent conj [(called sql) (str/includes? sql "refresh_enabled")])
                                            (if (= "prepare_oauth_consent_v2" (called sql))
                                              (assoc row :intent_status consent-status)
                                              row))]
                 (authorization/show! nil (UUID/randomUUID)
                                      {:intent-id (UUID/randomUUID) :cookie opaque :session session})))]
    (testing "true literal"
      (let [{:keys [outcome view]} (show opaque (assoc prepared-row :intent_refresh_enabled true) "ok")]
        (holds (= :consent outcome))
        (holds (= (conj consent-screen :refresh-enabled?) (set (keys view))))
        (holds (true? (:refresh-enabled? view))))
      (holds (= [["prepare_oauth_consent_v2" true]] @sent)))
    (testing "qualquer outro valor não cria a chave"
      (doseq [value [false nil "true" "t" 1]]
        (testing (pr-str value)
          (let [{:keys [outcome view]} (show opaque (assoc prepared-row :intent_refresh_enabled value) "ok")]
            (holds (= :consent outcome))
            (holds (= consent-screen (set (keys view))))))))
    (testing "o login continua na função anterior e nunca leva a chave"
      (doseq [[session expected]
              [[nil [["prepare_oauth_intent" false]]]
               [opaque [["prepare_oauth_consent_v2" true] ["prepare_oauth_intent" false]]]]]
        (let [{:keys [outcome view]} (show session (assoc prepared-row :intent_refresh_enabled true) "session_invalid")]
          (holds (= :login outcome))
          (holds (= login-screen (set (keys view))))
          (holds (= expected @sent)))))))

(defn- decided-on
  "decide! sobre uma transação falsa, com a linha da decisão dada: o resultado, o fim da transação, o SQL de decisão e
  quantas vezes o cadastro foi relido. location é o destino que a borda montaria; nil é destino recusado."
  [decision decision-status location]
  (let [ending (atom nil)
        sent (atom [])
        reads (atom 0)
        connection (reify Connection (getAutoCommit [_] false))
        ds (reify jdbc-protocols/Transactable
             (-transact [_ body _]
               (try (let [result (body connection)]
                      (reset! ending :commit)
                      result)
                    (catch Exception exception
                      (reset! ending :rollback)
                      (throw exception)))))
        result (with-redefs [auth/lock-realm! (fn [_ _])
                             intent/require-silent-parameters! (fn [_])
                             jdbc/execute-one! (fn [_ [sql & params] _]
                                                 (swap! sent conj [(called sql) (nth params 5) (some? (nth params 6))])
                                                 {:decision_status decision-status})
                             client/read-client (fn [& _] (swap! reads inc) {:client {}})
                             request/success-location (fn [& _] location)
                             request/error-location (fn [& _] location)]
                 (authorization/decide! ds origin (UUID/randomUUID)
                                        {:intent-id (UUID/randomUUID) :cookie opaque :proof opaque :session opaque}
                                        decision))]
    {:result result :ending @ending :sent @sent :reads @reads}))

(deftest an-outdated-approval-is-committed-and-asks-for-a-new-screen-without-code
  (let [{:keys [result ending sent reads]} (decided-on "allow" "consent_changed" "não usar")]
    (same {:outcome :consent-changed} result)
    (holds (= :commit ending) "a invalidação da prova antiga é confirmada")
    (holds (= [["decide_oauth_consent_v2" true true]] sent))
    (holds (= 0 reads) "sem destino não há releitura do cadastro"))
  (testing "a recusa não reapresenta"
    (let [{:keys [result reads]} (decided-on "deny" "consent_changed" "não usar")]
      (same (refused :consent-changed) result)
      (holds (= 0 reads)))))

(deftest the-decision-keeps-refusals-local-and-undoes-a-refused-destination
  (doseq [[decision approve? recorded] [["allow" true "approved"] ["deny" false "denied"]]]
    (testing decision
      (let [{:keys [result ending sent]} (decided-on decision recorded "destino sintético")]
        (holds (= {:outcome :redirect :location "destino sintético"} result))
        (holds (= :commit ending))
        (holds (= [["decide_oauth_consent_v2" approve? approve?]] sent)))
      (let [{:keys [result ending]} (decided-on decision recorded nil)]
        (same (refused :destination) result)
        (holds (= :rollback ending)))
      (doseq [status ["unavailable" "session_changed" "session_invalid" "access_denied"]]
        (testing status
          (let [{:keys [result ending reads]} (decided-on decision status "não usar")]
            (same (refused (keyword (str/replace status "_" "-"))) result)
            (holds (= :commit ending))
            (holds (= 0 reads))))))))

;; --- sigilo do próprio teste -------------------------------------------------

(defn- captured
  "Roda run com contadores e saída próprios: [falhas e erros, texto do relatório]."
  [run]
  (let [out (StringWriter.)
        counters (ref test/*initial-report-counters*)]
    (binding [test/*test-out* out
              test/*report-counters* counters]
      (run))
    [(+ (:fail @counters) (:error @counters)) (str out)]))

(deftest a-failing-assertion-never-prints-the-values
  (let [sentinel (str "SENTINELA-" (UUID/randomUUID))
        leaked {:outcome :redirect :location (str redirect "&code=" sentinel)
                :proof sentinel :cookie sentinel :session sentinel}
        quiet? (fn [[failed output]]
                 (and (= 1 failed) (not (str/includes? output sentinel))))]
    (testing "falha uma vez e não mostra a sentinela"
      (holds (quiet? (captured #(same local leaked))))
      (holds (quiet? (captured #(same nil sentinel))))
      (holds (quiet? (captured #(holds (= sentinel "outro valor")))))
      (holds (quiet? (captured #(holds (.startsWith ^String sentinel "outro")))))
      (holds (quiet? (captured #(guarded (fn [] (throw (ex-info sentinel {:cookie sentinel}))))))))
    (testing "positivo: o mecanismo antigo mostra a mesma sentinela"
      (let [[failed output] (captured #(is (= local leaked)))]
        (holds (= 1 failed))
        (holds (str/includes? output sentinel))))))

(deftest the-whole-path-emits-one-code-with-the-exact-state-and-issuer
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id email] :as fixture} (fixture! admin-ds runtime-ds "Autorização caminho")
            changes {"scope" "openid pedidos:ler" "nonce" nonce}
            started (start runtime-ds fixture changes)
            browser (select-keys started [:intent-id :cookie])
            login (authorization/show! runtime-ds realm-id browser)
            sign-in (fn [proof ^String secret]
                      (let [password (.toCharArray secret)
                            result (authorization/login! runtime-ds realm-id (assoc browser :proof proof) email
                                                         password)]
                        (holds (zeroed? password) "a senha é zerada em qualquer resultado")
                        result))]
        (same :intent (:outcome started))
        (holds (re-matches #"[A-Za-z0-9_-]{43}" (:cookie started)))
        (same :login (:outcome login))
        (holds (= login-screen (set (keys (:view login)))))
        (holds (no-secrets? login))
        (testing "a prova de login é gasta antes de conferir a senha"
          (same (refused :invalid-credentials) (sign-in (:proof login) "senha-errada-sintetica"))
          (same local (sign-in (:proof login) (:password fixture))))
        (let [again (authorization/show! runtime-ds realm-id browser)
              _ (holds (not= (:proof login) (:proof again)))
              signed (sign-in (:proof again) (:password fixture))
              _ (same :session (:outcome signed))
              consent (authorization/show! runtime-ds realm-id (assoc browser :session (:session signed)))
              decided (assoc browser :session (:session signed) :proof (:proof consent))
              approved (decide runtime-ds fixture decided "allow")
              code (code-of fixture approved)]
          (same :consent (:outcome consent))
          (holds (= {:subject-name email :scopes #{"pedidos:ler"} :openid? true :registered-redirect-uri redirect}
                    (select-keys (:view consent) [:subject-name :scopes :openid? :registered-redirect-uri])))
          (holds (= consent-screen (set (keys (:view consent)))))
          (holds (no-secrets? consent))
          (same :redirect (:outcome approved))
          (holds (some? code) "Location no formato exato, com código, state e iss")
          (holds (= 1 (consents fixture)))
          (holds (= "approved" (decision-of browser)))
          (testing "o banco guarda o digest do código entregue"
            (holds (Arrays/equals (.digest (MessageDigest/getInstance "SHA-256")
                                           (.getBytes (str code) StandardCharsets/US_ASCII))
                                  ^bytes (scalar "SELECT code_hash AS n FROM oauth_consents WHERE intent_id = ?"
                                                 (:intent-id browser)))))
          (testing "repetir a decisão não emite de novo"
            (same (refused :unavailable) (decide runtime-ds fixture decided "allow"))
            (same (refused :unavailable) (decide runtime-ds fixture decided "deny"))
            (holds (= 1 (consents fixture))))
          (testing "cada pedido tem cookie e código próprios"
            (let [other (browser! runtime-ds fixture {})
                  result (decide runtime-ds fixture (consent! runtime-ds fixture other (:session signed)) "allow")]
              (holds (not= (:cookie browser) (:cookie other)))
              (holds (some? (code-of fixture result)))
              (holds (not= code (code-of fixture result))))))))))

(deftest a-refused-login-proof-never-reaches-authentication
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id email] :as fixture} (fixture! admin-ds runtime-ds "Autorização prova")
            browser (browser! runtime-ds fixture {})
            shown (authorization/show! runtime-ds realm-id browser)
            before (attempts fixture)]
        (doseq [forged [(assoc browser :proof (:cookie browser))
                        (assoc browser :proof nil)
                        {:intent-id (:intent-id browser) :proof (:proof shown)}
                        (assoc browser :proof (:proof shown) :intent-id (UUID/randomUUID))]]
          (let [password (.toCharArray ^String (:password fixture))]
            (same local (authorization/login! runtime-ds realm-id forged email password))
            (holds (zeroed? password))))
        (holds (= before (attempts fixture)) "nenhuma tentativa de senha foi contada")))))

(deftest untrusted-destinations-open-nothing
  (with-stack
    (fn [admin-ds runtime-ds]
      (with-open [operator (d/connect "OPERATOR")]
        (let [{:keys [realm-id app] :as fixture} (fixture! admin-ds runtime-ds "Autorização destino")
              other (fixture! admin-ds runtime-ds "Autorização alheia")
              invalid "https://app.example.test/%zz"
              stored (UUID/randomUUID)]
          (jdbc/with-transaction [tx operator]
            (jdbc/execute! tx ["INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
                               stored realm-id (parse-uuid app) invalid])
            (jdbc/execute! tx ["INSERT INTO application_client_registrations (realm_id, application_id, client_id, correlation) VALUES (?, ?, ?, ?)"
                               realm-id (parse-uuid app) stored (UUID/randomUUID)]))
          (doseq [changes [{"redirect_uri" "https://app.example.test/cb"}
                           {"redirect_uri" "https://evil.example.test/cb"}
                           {"redirect_uri" nil}
                           {"client_id" (str (UUID/randomUUID))}
                           {"client_id" (:client other)}
                           {"client_id" (str stored) "redirect_uri" invalid}
                           {"client_id" nil}]]
            (testing (str "parâmetros trocados: " (str/join " " (keys changes)))
              (same local (start runtime-ds fixture changes))))
          (same local (authorization/start! runtime-ds origin realm-id nil))
          (testing "sem emissor HTTPS nada é aberto"
            (same local (authorization/start! runtime-ds "http://idp.example.test" realm-id
                                              (query-string fixture {}))))
          (holds (= 0 (intents fixture))))))))

(deftest protocol-and-scope-errors-go-back-without-opening-anything
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [fixture (fixture! admin-ds runtime-ds "Autorização erro")]
        (testing "escopo da API que o cliente não tem, sozinho ou junto de permitidos"
          (doseq [scope ["pedidos:apagar" "pedidos:ler pedidos:apagar" "pedidos:inexistente"]]
            (testing scope
              (same (failed fixture "invalid_scope") (start runtime-ds fixture {"scope" scope})))))
        (same (failed fixture "invalid_target")
              (start runtime-ds fixture {"resource" "https://api.example.test/outra"}))
        (same (failed fixture "invalid_request")
              (start runtime-ds fixture {"code_challenge" nil "code_challenge_method" nil}))
        (holds (= 0 (intents fixture)))))))

(deftest a-full-realm-is-a-local-refusal
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id app client api] :as fixture} (fixture! admin-ds runtime-ds "Autorização limite")]
        (it/independent-query
         (str "INSERT INTO oauth_intents (realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, "
              "code_challenge, scopes, cookie_hash, created_at, expires_at) "
              "SELECT ?, ?, ?, ?, ?, 's', FALSE, ?, ARRAY['pedidos:ler'], sha256(convert_to(g::text || ?::text, 'UTF8')), "
              "now(), now() + interval '5 minutes' FROM generate_series(1, 1000) g")
         realm-id (parse-uuid app) (parse-uuid client) (parse-uuid api) redirect challenge (str realm-id))
        (same (refused :limit) (start runtime-ds fixture {}))))))

(deftest a-refusal-is-terminal-and-answers-access-denied
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id tokens] :as fixture} (fixture! admin-ds runtime-ds "Autorização recusa")
            session (first tokens)
            browser (browser! runtime-ds fixture {})
            decided (consent! runtime-ds fixture browser session)]
        (same (failed fixture "access_denied") (decide runtime-ds fixture decided "deny"))
        (holds (= "denied" (decision-of browser)))
        (holds (= 0 (consents fixture)))
        (same (refused :unavailable) (decide runtime-ds fixture decided "allow"))
        (same (refused :unavailable)
              (authorization/show! runtime-ds realm-id (assoc browser :session session)))
        (holds (= 0 (consents fixture)))))))

(deftest a-refused-destination-after-the-decision-undoes-it
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [tokens] :as fixture} (fixture! admin-ds runtime-ds "Autorização desfazer")]
        (doseq [[decision recorded success] [["allow" "approved" #(some? (code-of fixture %))]
                                             ["deny" "denied" #(= (failed fixture "access_denied") %)]]]
          (let [browser (browser! runtime-ds fixture {})
                decided (consent! runtime-ds fixture browser (first tokens))
                before (consents fixture)]
            ;; Origem http: a borda não monta Location depois de a persistência já ter decidido na transação.
            (same (refused :destination)
                  (decide runtime-ds fixture decided decision "http://idp.example.test"))
            (holds (nil? (decision-of browser)) "a decisão voltou atrás")
            (holds (= before (consents fixture)) "sem consentimento nem código gravados")
            (testing "a mesma prova decide uma única vez"
              (holds (success (decide runtime-ds fixture decided decision)))
              (holds (= recorded (decision-of browser)))
              (same (refused :unavailable) (decide runtime-ds fixture decided decision)))))))))

(deftest a-destination-changed-after-the-consent-screen-is-not-used
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [client tokens] :as fixture} (fixture! admin-ds runtime-ds "Autorização troca")
            browser (browser! runtime-ds fixture {})
            decided (consent! runtime-ds fixture browser (first tokens))
            move! #(it/independent-query "UPDATE application_clients SET redirect_uri = ? WHERE id = ?"
                                         % (parse-uuid client))]
        (move! "https://outro.example.test/cb")
        (same (refused :unavailable) (decide runtime-ds fixture decided "allow"))
        (same (refused :unavailable) (decide runtime-ds fixture decided "deny"))
        (holds (nil? (decision-of browser)))
        (move! redirect)
        (holds (some? (code-of fixture (decide runtime-ds fixture decided "allow"))))))))

(deftest the-decision-stays-bound-to-the-request-and-the-session-that-saw-it
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id tokens] :as fixture} (fixture! admin-ds runtime-ds "Autorização sessão")
            [seen other] tokens
            browser (browser! runtime-ds fixture {})
            decided (consent! runtime-ds fixture browser seen)]
        (same (refused :session-changed) (decide runtime-ds fixture (assoc decided :session other) "allow"))
        (same (refused :session-invalid) (decide runtime-ds fixture (dissoc decided :session) "allow"))
        (same (refused :unavailable) (decide runtime-ds fixture (assoc decided :cookie (:proof decided)) "allow"))
        (doseq [decision ["maybe" "Allow" "" nil]]
          (testing (pr-str decision)
            (same local (decide runtime-ds fixture decided decision))))
        (holds (nil? (decision-of browser)))
        (holds (some? (code-of fixture (decide runtime-ds fixture decided "allow"))))
        (testing "sessão vencida não decide e volta a pedir login"
          (let [browser (browser! runtime-ds fixture {})
                decided (consent! runtime-ds fixture browser other)]
            (it/independent-query "UPDATE realm_sessions SET idle_expires_at = now() - interval '1 second' WHERE realm_id = ? AND token_hash = ?"
                                  realm-id (it/token-hash other))
            (same (refused :session-invalid) (decide runtime-ds fixture decided "allow"))
            (same :login (:outcome (authorization/show! runtime-ds realm-id (assoc browser :session other))))
            (holds (nil? (decision-of browser)))))))))

(deftest access-and-scopes-are-rechecked-at-the-decision
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [realm-id realm app client api user-id tokens] :as fixture}
            (fixture! admin-ds runtime-ds "Autorização revisão")
            browser (browser! runtime-ds fixture {})
            decided (consent! runtime-ds fixture browser (first tokens))
            show #(authorization/show! runtime-ds realm-id (assoc browser :session (first tokens)))]
        (access/revoke! admin-ds realm app (str user-id))
        (same (refused :access-denied) (decide runtime-ds fixture decided "allow"))
        (same (refused :access-denied) (show))
        (access/grant! admin-ds realm app (str user-id))
        (resources/set-client-scopes! admin-ds realm app client api ["pedidos:ler"])
        (same (refused :unavailable) (decide runtime-ds fixture decided "allow"))
        (same (refused :unavailable) (show))
        (holds (nil? (decision-of browser)))
        (holds (= 0 (consents fixture)))))))

(deftest concurrent-decisions-issue-a-single-code
  (with-stack
    (fn [admin-ds runtime-ds]
      (let [{:keys [tokens] :as fixture} (fixture! admin-ds runtime-ds "Autorização concorrente")
            browser (browser! runtime-ds fixture {})
            decided (consent! runtime-ds fixture browser (first tokens))
            results (mapv #(deref % 20000 ::timeout)
                          (vec (repeatedly 2 #(future (decide runtime-ds fixture decided "allow")))))]
        (holds (= [:local :redirect] (sort (map :outcome results))))
        (holds (= 1 (consents fixture)))))))
