(ns poc-idp.grants-route-db-test
  "Telas de concessões sobre o PostgreSQL da suíte: handler Ring, adaptador e V019 reais, sem substituições. Exige a
  V019 aplicada. Sessões, CSRF e linhas do banco não vão ao relatório de uma falha."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.access :as access]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream StringWriter]
           [java.nio.charset StandardCharsets]
           [java.util UUID]))

(def ^:private origin "https://idp.example.test")

;; Preparo comum com o teste do resgate: realm, cliente, API, consentimento e troca do código.
(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private redeem @#'redemption-test/redeem)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private secret @#'redemption-test/secret)

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(defn- concede!
  "Concessão: código aprovado e trocado. Devolve o identificador dela."
  [runtime-ds fx overrides]
  (let [issued (issue! runtime-ds fx overrides)]
    (holds (= :ok (:status (redeem runtime-ds fx (:grant issued)))))
    (:intent-id issued)))

(defn- invoke [app request]
  (let [writer (StringWriter.)
        response (binding [*out* writer]
                   (app (cond-> request
                          (:body request) (assoc :body (ByteArrayInputStream.
                                                        (.getBytes ^String (:body request)
                                                                   StandardCharsets/UTF_8))))))]
    (assoc response :log (str writer))))

(defn- cookie-of [realm-id session]
  (str "idp_session_" realm-id "=" session))

(defn- page [app {:keys [realm-id session]}]
  (invoke app {:request-method :get :uri (str "/realms/" realm-id "/grants")
               :headers {"cookie" (cookie-of realm-id session)}}))

(defn- listed
  "Identificadores das concessões que a tela oferece revogar, na ordem."
  [{:keys [body]}]
  (mapv (comp #(UUID/fromString %) second) (re-seq #"/grants/([0-9a-f-]{36})/revoke" body)))

(defn- csrf-fields [{:keys [body]}]
  (mapv second (re-seq #"name=\"csrf\" value=\"([A-Za-z0-9_-]{43})\"" body)))

(defn- opened
  "O GET sem cookie de CSRF, como no primeiro acesso: a resposta, o Set-Cookie dela, o par nome=valor que o navegador
  devolveria e o campo do formulário."
  [app fx]
  (let [response (page app fx)
        set-cookie (get-in response [:headers "set-cookie"])]
    {:response response
     :set-cookie set-cookie
     :pair (some-> set-cookie (str/split #";" 2) first)
     :field (first (csrf-fields response))}))

(defn- issued-cookie?
  "O Set-Cookie é exatamente o do realm, com o valor de todos os campos CSRF da tela."
  [{:keys [realm-id]} {:keys [response set-cookie field]}]
  (and (some? field)
       (= [field] (distinct (csrf-fields response)))
       (= set-cookie (str "idp_csrf_" realm-id "=" field "; Path=/realms/" realm-id "/; Secure; SameSite=Lax"))))

(defn- revocation [{:keys [realm-id session]} {:keys [pair field]} grant-id]
  {:request-method :post
   :uri (str "/realms/" realm-id "/grants/" grant-id "/revoke")
   :headers {"origin" origin "content-type" "application/x-www-form-urlencoded"
             "cookie" (str "idp_session_" realm-id "=" session "; " pair)}
   :body (str "csrf=" field)})

(defn- submission
  "O POST que o navegador faria com o formulário desta seção: ação e par nome=valor lidos dela, e o cookie do GET."
  [{:keys [realm-id session]} {:keys [pair]} section]
  (let [[_ action inner] (re-find #"<form method=\"post\" action=\"([^\"]+)\">(.*?)</form>" section)
        [_ field value] (re-find #"^<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"><button " (str inner))]
    {:request-method :post
     :uri action
     :headers {"origin" origin "content-type" "application/x-www-form-urlencoded"
               "cookie" (str "idp_session_" realm-id "=" session "; " pair)}
     :body (str field "=" value)}))

(defn- session-page [app {:keys [realm-id session]}]
  (invoke app {:request-method :get :uri (str "/realms/" realm-id "/session")
               :headers {"cookie" (cookie-of realm-id session)}}))

(defn- revoked
  "Identificadores dos resgates revogados do realm."
  [fx]
  (set (keep #(when (:revoked_at %) (:intent_id %)) (redemptions fx))))

(defn- audit [{:keys [realm-id]}]
  (it/independent-query
   (str "SELECT intent_id, user_id, reason, changed, correlation, occurred_at "
        "FROM oauth_grant_revocations WHERE realm_id = ? ORDER BY occurred_at")
   realm-id))

(deftest the-holder-lists-and-revokes-one-of-two-grants-of-the-same-client-over-the-routes
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (let [{:keys [realm-id user-id app client] :as fx} (fixture! admin-ds runtime-ds "Telas")
            app-handler (server/handler runtime-ds origin true)
            beto (d/account! admin-ds realm-id "beto")
            _ (access/grant! admin-ds (str realm-id) (str app) (str (:id beto)))
            beto-fx (assoc fx :user-id (:id beto) :session (d/login runtime-ds beto))
            foreign (fixture! admin-ds runtime-ds "Outro realm")
            chosen (concede! runtime-ds fx {})
            sibling (concede! runtime-ds fx {:openid? true :nonce "nonce"
                                             :scopes #{"cursos:ler" "cursos:escrever"}})
            beto-grant (concede! runtime-ds beto-fx {})
            foreign-grant (concede! runtime-ds foreign {})
            form (opened app-handler fx)
            shown (:response form)
            untouched #(holds (= [#{} #{} [] []] [(revoked fx) (revoked foreign) (audit fx) (audit foreign)]))]
        (testing "a tela traz as duas do titular, da mais nova para a mais antiga, e só elas"
          (holds (= 200 (:status shown)))
          (holds (= [sibling chosen] (listed shown)))
          (doseq [expected ["<dd>Lena</dd>" (str client) "<dd>lena</dd>" "<dd>prod</dd>"
                            "https://api.example.test/lena" "<li>cursos:escrever</li><li>cursos:ler</li>"
                            "<dd>Sim</dd>" "<dd>Não</dd>"]]
            (holds (str/includes? (:body shown) expected)))
          (holds (not (str/includes? (str (:body shown) (:log shown)) (:session fx))))
          (holds (= [beto-grant] (listed (page app-handler beto-fx))))
          (holds (= [foreign-grant] (listed (page app-handler foreign)))))
        (testing "o Set-Cookie do GET, com caminho e atributos, leva o mesmo valor do campo CSRF"
          (holds (issued-cookie? fx form)))
        (testing "GET no caminho de revogação não tem efeito"
          (holds (= 404 (:status (invoke app-handler (assoc (revocation fx form chosen) :request-method :get
                                                            :body nil))))))
        (testing "Origin, CSRF, query e sessão recusados não revogam nem auditam"
          (let [request (revocation fx form chosen)]
            (doseq [[status refused]
                    [[403 (update request :headers dissoc "origin")]
                     [403 (assoc-in request [:headers "origin"] "https://attacker.example.test")]
                     [403 (assoc request :body (str "csrf=" (secret)))]
                     [403 (assoc request :body "")]
                     [403 (assoc request :query-string "a=1")]
                     [401 (revocation (assoc fx :session (secret)) form chosen)]
                     [401 (revocation (assoc fx :session (:session foreign)) form chosen)]
                     [401 (assoc-in request [:headers "cookie"] (:pair form))]]]
              (let [response (invoke app-handler refused)]
                (holds (= status (:status response)))
                (holds (nil? (get-in response [:headers "location"])))))
            (untouched)))
        (testing "alheia, de outro realm e inexistente respondem igual"
          (let [answers (mapv #(select-keys (invoke app-handler (revocation fx form %)) [:status :body])
                              [beto-grant foreign-grant (UUID/randomUUID)])]
            (holds (= 404 (:status (first answers))))
            (holds (apply = answers))
            (untouched)))
        (testing "revogar a escolhida vale só para ela e deixa uma linha na auditoria"
          (let [response (invoke app-handler (revocation fx form chosen))
                [row :as rows] (audit fx)]
            (holds (= [303 (str "/realms/" realm-id "/grants")]
                      [(:status response) (get-in response [:headers "location"])]))
            (holds (= #{chosen} (revoked fx)))
            (holds (= #{} (revoked foreign)))
            (holds (= 1 (count rows)))
            (holds (= [chosen user-id "owner_request" true]
                      ((juxt :intent_id :user_id :reason :changed) row)))
            (holds (= (get-in response [:headers "x-correlation-id"]) (str (:correlation row))))
            (testing "repetir responde igual e não escreve de novo"
              (let [before (redemptions fx)
                    again (invoke app-handler (revocation fx form chosen))]
                (holds (= 303 (:status again)))
                (holds (= before (redemptions fx)))
                (holds (= rows (audit fx)))))))
        (testing "a irmã fica, o login também, e o vizinho não muda"
          (holds (= [sibling] (listed (page app-handler fx))))
          (holds (= [beto-grant] (listed (page app-handler beto-fx))))
          (holds (= 200 (:status (session-page app-handler fx)))))))
    ;; A mensagem de uma falha do banco pode citar a linha: só a classe vai ao relatório.
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))

(defn- stored
  "As linhas do realm que um GET poderia tocar, cada uma com a transação que a escreveu."
  [{:keys [realm-id]} tables]
  (mapv #(it/independent-query (str "SELECT t.xmin::text AS version, t::text AS content FROM " %
                                    " t WHERE t.realm_id = ? ORDER BY 2")
                               realm-id)
        tables))

(def ^:private untouched-by-revocation
  ["realm_sessions" "login_attempts" "application_access_events" "oauth_intents" "oauth_consents"])

(def ^:private every-table
  (into untouched-by-revocation ["oauth_redemptions" "oauth_grant_revocations"]))

(defn- deadlines
  "Último uso e prazos da sessão do titular."
  [{:keys [realm-id session]}]
  (it/independent-query
   (str "SELECT last_seen_at, idle_expires_at, absolute_expires_at FROM realm_sessions "
        "WHERE realm_id = ? AND token_hash = ?")
   realm-id (it/token-hash session)))

(defn- sections [{:keys [body]}]
  (vec (re-seq #"(?s)<section>.*?</section>" body)))

(defn- ids-of
  "O identificador exibido, o do elemento que descreve o botão, o que o botão referencia e o da ação."
  [section]
  (mapv #(second (re-find % section))
        [#"<dd id=\"grant-[0-9a-f-]{36}\">([0-9a-f-]{36})</dd>"
         #"<dd id=\"grant-([0-9a-f-]{36})\">"
         #"<button type=\"submit\" aria-describedby=\"grant-([0-9a-f-]{36})\">Revogar</button>"
         #"/grants/([0-9a-f-]{36})/revoke"]))

(defn- without-csrf-field
  "O corpo sem o campo CSRF legítimo, o que leva o valor do cookie: aleatório, esse valor pode conter eyJ por acaso."
  [{:keys [response pair]}]
  (str/replace (:body response)
               (str "<input type=\"hidden\" name=\"csrf\" value=\"" (second (str/split pair #"=" 2)) "\">")
               ""))

(deftest two-identical-grants-are-told-apart-by-id-and-only-the-chosen-one-falls
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (let [{:keys [realm-id session] :as fx} (fixture! admin-ds runtime-ds "Iguais")
            app-handler (server/handler runtime-ds origin true)
            one (concede! runtime-ds fx {})
            two (concede! runtime-ds fx {})]
        ;; Mesmo instante de resgate, e um prazo ocioso curto, que uma renovação mudaria à vista.
        (it/independent-query
         (str "UPDATE oauth_redemptions SET redeemed_at = "
              "(SELECT redeemed_at FROM oauth_redemptions WHERE intent_id = ?) WHERE intent_id = ?")
         one two)
        (it/independent-query
         "UPDATE realm_sessions SET idle_expires_at = now() + interval '5 minutes' WHERE realm_id = ?" realm-id)
        (let [before (stored fx every-table)
              deadline (deadlines fx)
              form (opened app-handler fx)
              both (sections (:response form))
              chosen (second (listed (:response form)))
              sibling (first (listed (:response form)))]
          (testing "cada seção tem o seu identificador e a sua ação, e no resto são iguais"
            (holds (= 2 (count both)))
            (holds (= #{one two} (set (listed (:response form)))))
            (holds (= (mapv #(vec (repeat 4 (str %))) [sibling chosen]) (mapv ids-of both)))
            (holds (= (str/replace (first both) (str sibling) "ID") (str/replace (second both) (str chosen) "ID")))
            (holds (not (str/includes? (str (:body (:response form)) (:log (:response form))) session)))
            (holds (not (re-find #"(?i)name=\"proof\"|bearer|eyJ" (without-csrf-field form)))))
          (testing "o GET não grava nada nem renova a sessão"
            (holds (= 1 (count deadline)))
            (holds (= deadline (deadlines fx)))
            (holds (= before (stored fx every-table))))
          (testing "o cookie do GET vale para a revogação, e só a escolhida cai"
            (holds (issued-cookie? fx form))
            (let [kept (stored fx untouched-by-revocation)
                  sibling-row #(it/independent-query
                                "SELECT xmin::text AS version, revoked_at FROM oauth_redemptions WHERE intent_id = ?"
                                sibling)
                  other (sibling-row)
                  response (invoke app-handler (submission fx form (second both)))]
              (holds (= 303 (:status response)))
              (holds (= #{chosen} (revoked fx)))
              (holds (= [chosen] (mapv :intent_id (audit fx))))
              (holds (= other (sibling-row)))
              (holds (= kept (stored fx untouched-by-revocation)))
              (holds (= [(vec (repeat 4 (str sibling)))] (mapv ids-of (sections (page app-handler fx)))))))
          (testing "controle: a tela de sessão avança o prazo ocioso e não mexe no absoluto"
            (let [[prior] (deadlines fx)
                  response (session-page app-handler fx)
                  [later] (deadlines fx)]
              (holds (= 200 (:status response)))
              (holds (and (:idle_expires_at prior)
                          (pos? (compare (:idle_expires_at later) (:idle_expires_at prior)))))
              (holds (and (:absolute_expires_at prior)
                          (= (:absolute_expires_at prior) (:absolute_expires_at later)))))))))
    ;; A mensagem de uma falha do banco pode citar a linha: só a classe vai ao relatório.
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))
