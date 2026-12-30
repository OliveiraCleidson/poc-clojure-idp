(ns poc-idp.unit-test
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.cli :as cli]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delivery :as delivery]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.realms :as realms]
            [poc-idp.redirect-uris :as redirect-uris]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.test-support :as test-support]
            [poc-idp.user-contract :as user-contract])
  (:import [java.util.logging Handler Level LogRecord Logger]))

(deftest realm-rename-calls-narrow-function-and-carries-correlation-outside-data
  (let [realm-id (java.util.UUID/randomUUID)
        correlation (java.util.UUID/randomUUID)
        calls (atom [])
        row {:id realm-id :display_name "Realm" :active true}]
    (with-redefs [jdbc/execute-one! (fn [_ params options]
                                      (swap! calls conj [params options])
                                      row)]
      (let [result (realms/rename! :admin (str realm-id) "Realm" correlation)]
        (is (= 1 (count @calls)))
        (is (= ["SELECT id, display_name, active, created_at FROM idp_installation.rename_realm(?, ?, ?)"
                realm-id "Realm" correlation]
               (ffirst @calls)))
        (is (= correlation (:operation-correlation (meta result))))
        (is (= row result)))))
  (let [realm-id (java.util.UUID/randomUUID)
        correlation (java.util.UUID/randomUUID)]
    (with-redefs [jdbc/execute-one! (fn [& _] nil)]
      (let [data (try (realms/rename! :admin (str realm-id) "Realm" correlation)
                      (catch clojure.lang.ExceptionInfo exception (ex-data exception)))]
        (is (= :not-found (:code data)))
        (is (= correlation (:operation-correlation data))))))
  (let [calls (atom 0)]
    (with-redefs [jdbc/execute-one! (fn [& _] (swap! calls inc))]
      (is (= {:code :invalid-uuid}
             (try (realms/rename! :admin "not-a-uuid" "Realm" (java.util.UUID/randomUUID))
                  (catch clojure.lang.ExceptionInfo exception (ex-data exception))))
          "sem operação tentada não há correlação"))
    (is (zero? @calls))))

(deftest cli-rename-envelope-reuses-operation-correlation
  (let [correlation (java.util.UUID/randomUUID)
        output (atom nil)]
    (with-redefs [cli/execute (fn [_] (with-meta {:id "synthetic"} {:operation-correlation correlation}))
                  db/log-json! (fn [line] (reset! output (json/read-str line)))]
      (cli/-main "realm" "rename" "synthetic" "Name")
      (is (= (str correlation) (get @output "correlation")))
      (is (not (contains? (get @output "data") "correlation")))))
  (let [realm-id #uuid "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
        opened (atom 0)
        sent (atom [])
        warnings (java.io.StringWriter.)
        row {:id realm-id :display_name "Realm" :active true}
        run (fn [operation answer & values]
              (binding [*err* warnings]
                (with-redefs [db/datasource (fn [& _] (swap! opened inc) :admin)
                              db/close! (fn [_] (throw (IllegalStateException. "fechamento sintético")))
                              jdbc/execute-one! (fn [_ params _] (swap! sent conj params) (answer))]
                  (try (cli/execute (into ["realm" operation] values))
                       (catch Exception exception exception)))))]
    (testing "UUID abreviado é recusado antes de abrir o pool"
      (let [refused (run "rename" (constantly row) "1-1-1-1-1" "Realm")]
        (is (= {:code :invalid-uuid} (ex-data refused)))
        (is (= [0 []] [@opened @sent]))))
    (testing "UUID completo em maiúsculas é aceito e o fechamento não troca o resultado"
      (let [result (run "rename" (constantly row) (str/upper-case (str realm-id)) "Realm")
            [_ target _ correlation] (first @sent)]
        (is (= row result))
        (is (= [1 1 realm-id] [@opened (count @sent) target]))
        (is (= correlation (:operation-correlation (meta result))))))
    (testing "fechamento falho não troca a falha nem cria data sem estado"
      (doseq [[answer code exit]
              [[#(throw (java.sql.SQLException. "detalhe sintético" "08006")) "database_unavailable" 5]
               [(constantly nil) "not_found" 4]]]
        (let [before (count @sent)
              failure (run "rename" answer (str realm-id) "Realm")
              correlation (last (peek @sent))
              report (#'cli/failure-report failure)]
          (is (= (inc before) (count @sent)) "uma chamada, sem repetição")
          (is (= correlation (:operation-correlation (ex-data failure))))
          (is (= [exit code (str correlation)]
                 [(:exit report) (get-in report [:values "error" "code"]) (get-in report [:values "correlation"])]))
          (is (= #{"ok" "error" "correlation"} (set (keys (:values report)))))
          (is (not (str/includes? (pr-str report) "detalhe sintético"))))))
    (testing "o aviso é uma linha à parte, sem ok e com correlação própria"
      (let [lines (mapv json/read-str (str/split-lines (str warnings)))]
        (is (= (repeat 3 ["pool_close_failed" false]) (map (juxt #(get % "event") #(contains? % "ok")) lines)))
        (is (not-any? (set (map (comp str last) @sent)) (map #(get % "correlation") lines)))))
    (testing "os demais comandos de realm seguem como antes"
      (is (instance? IllegalStateException (run "get" (constantly row) "1-1-1-1-1"))))))

(deftest email-normalization-and-validation
  (testing "trims and lowercases valid addresses"
    (is (= "person.name+tag@example.test" (auth/normalize-email " Person.Name+Tag@Example.Test ")))
    (is (auth/valid-email? "a@b.example")))
  (testing "rejects malformed, overlong and non-string values"
    (doseq [email [nil 4 "" "no-at.example" "a..b@example.test" "a@localhost" "a@-bad.example"]]
      (is (false? (auth/valid-email? email))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"E-mail inválido"
                          (auth/normalize-email (str (apply str (repeat 65 "a")) "@example.test"))))))

(deftest email-normalization-is-independent-of-default-locale
  (let [previous-locale (java.util.Locale/getDefault)]
    (try
      (java.util.Locale/setDefault (java.util.Locale. "tr" "TR"))
      (is (= "i@example.test" (auth/normalize-email "I@Example.Test")))
      (finally (java.util.Locale/setDefault previous-locale)))))

(deftest realm-input-validation
  (is (= "Equipe A" (realms/validate-name "Equipe A")))
  (doseq [name [nil "" " \t\n"]]
    (is (= :invalid-name
           (try (realms/validate-name name) nil
                (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))
  (is (= :invalid-uuid
         (try (realms/parse-id "not-a-uuid") nil
              (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))))

(deftest recovery-code-follows-the-emission-contract
  ;; Valor conhecido calculado fora do Clojure, com a chave sintética de bytes 0 a 31.
  (let [mac-key (delivery/recovery-key "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
        realm #uuid "00000000-0000-4000-8000-00000000000a"
        recovery #uuid "00000000-0000-4000-8000-000000000001"
        code (delivery/recovery-code mac-key realm recovery)]
    (is (= "v1.00000000000040008000000000000001.RCHF9c1eFufTFJkQoIRpYkHcvjyQCfT7Ycr7TT3EkBg" code))
    (is (not= code (delivery/recovery-code mac-key recovery recovery)) "o realm entra no MAC")
    (is (not= code (delivery/recovery-code (byte-array 32) realm recovery)) "a chave entra no MAC"))
  (testing "chave ausente, curta ou fora do base64 é recusada sem levar o valor"
    (doseq [invalid [nil "" "c3ludGV0aWNh" "não é base64"]]
      (let [failure (try (delivery/recovery-key invalid) nil
                         (catch clojure.lang.ExceptionInfo exception exception))]
        (is (= [:configuration "IDP_RECOVERY_CODE_KEY inválida" nil]
               [(:code (ex-data failure)) (ex-message failure) (ex-cause failure)]))))))

(deftest mailer-database-urls-cannot-carry-credentials
  (is (nil? (db/require-credential-free-url! "jdbc:postgresql://localhost:5432/idp?sslmode=verify-full")))
  (doseq [url ["jdbc:postgresql://localhost/idp?user=alguem" "jdbc:postgresql://localhost/idp?password="
               "jdbc:postgresql://localhost/idp?sslmode=require&password=sintetica"
               "jdbc:postgresql://alguem:sintetica@localhost/idp" "jdbc:postgresql://localhost/idp?password=%zz"
               "isto não é uma URL" "" nil]]
    (let [failure (try (db/require-credential-free-url! url) nil
                       (catch clojure.lang.ExceptionInfo exception exception))]
      (is (= [:configuration "URL do banco recusada" nil]
             [(:code (ex-data failure)) (some-> failure ex-message) (some-> failure ex-cause)])))))

(deftest public-origin-must-be-a-bare-http-origin
  (let [valid-origin (ns-resolve 'poc-idp.server 'valid-origin?)
        origin-settings (ns-resolve 'poc-idp.server 'origin-settings)
        same-origin? (ns-resolve 'poc-idp.server 'same-origin?)]
    (is (valid-origin "https://idp.example.test"))
    (is (valid-origin "http://127.0.0.1:8080"))
    (is (= {:origin "HTTPS://IdP.example.test" :secure? true}
           (origin-settings "HTTPS://IdP.example.test")))
    (is (= {:origin "https://idp.example.test:443" :secure? true}
           (origin-settings "https://idp.example.test:443")))
    (is (false? (:secure? (origin-settings "HTTP://idp.example.test:80"))))
    (is (same-origin? "HTTPS://IdP.example.test" "https://idp.example.test:443"))
    (is (same-origin? "https://idp.example.test:443" "HTTPS://IDP.EXAMPLE.TEST"))
    (is (false? (same-origin? "https://idp.example.test" "https://other.example.test")))
    (doseq [origin [nil "https://" "https://?query" "https://user@idp.example.test"
                    "http://idp.example.test/path" "http://idp.example.test?query"
                    "http://idp.example.test:70000"]]
      (is (false? (valid-origin origin)) (pr-str origin)))))

(deftest authorization-presentation-pages-are-contained-and-escaped
  (let [login-page (ns-resolve 'poc-idp.server.authorization-endpoint 'authorization-login-page)
        decision-page (ns-resolve 'poc-idp.server.authorization-endpoint 'authorization-decision-page)
        ordinary-login (ns-resolve 'poc-idp.server.session-endpoint 'login-form)
        realm-id #uuid "00000000-0000-4000-8000-000000000001"
        intent-id #uuid "00000000-0000-4000-8000-000000000002"
        proof "proof<&\"'"
        decision-view {:realm-name "Realm <A&>" :subject-name "user<&@example.test"
                       :application-name "App <One>" :client-id "client&1" :api-name "resource<api>"
                       :environment "HML & QA" :audience "https://api.example.test/a?x=1&y=2"
                       :scopes ["read<&" "write>"] :openid? true
                       :registered-redirect-uri "https://client.example.test:8443/callback?registered=1"}
        login (login-page realm-id intent-id {:realm-name "Realm <A&>"} proof)
        decision (decision-page realm-id intent-id decision-view proof)
        refresh-decision (decision-page realm-id intent-id (assoc decision-view :refresh-enabled? true) proof)
        refresh-decision-no-openid (decision-page realm-id intent-id
                                                  (assoc decision-view :refresh-enabled? true :openid? false) proof)
        refresh-disabled (decision-page realm-id intent-id (assoc decision-view :refresh-enabled? false) proof)
        refresh-text-value (decision-page realm-id intent-id (assoc decision-view :refresh-enabled? "true") proof)
        login-body (:body login)
        decision-body (:body decision)
        refresh-body (:body refresh-decision)
        refresh-message "Enquanto sua sessão estiver ativa, esta aplicação poderá renovar o acesso a esta API sem pedir sua autorização novamente. A renovação não prolonga a sessão."
        refresh-paragraph (str "<p>" refresh-message "</p>")
        refresh-form (second (re-find #"(?s)(<form\b.*?</form>)" refresh-body))]
    (testing "login is script-free, uses only the UUID path, and has one proof field"
      (is (= "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
             (get-in login [:headers "content-security-policy"])))
      (is (= "same-origin" (get-in login [:headers "referrer-policy"])))
      (is (= "no-store" (get-in login [:headers "cache-control"])))
      (is (not (str/includes? login-body "<script")))
      (is (str/includes? login-body "/realms/00000000-0000-4000-8000-000000000001/authorize/00000000-0000-4000-8000-000000000002/login"))
      (is (= ["proof"] (mapv second (re-seq #"<input type=\"hidden\" name=\"([^\"]+)\"" login-body))))
      (is (str/includes? login-body "name=\"email\""))
      (is (str/includes? login-body "name=\"password\""))
      (is (str/includes? login-body "Realm &lt;A&amp;&gt;"))
      (is (str/includes? login-body "proof&lt;&amp;&quot;&#39;"))
      (is (str/includes? login-body "<label for=\"authorization-email\">E-mail</label>"))
      (is (str/includes? login-body "<label for=\"authorization-password\">Senha</label>")))
    (testing "decision displays escaped request data and permits only the registered HTTPS origin"
      (is (= "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self' https://client.example.test:8443; base-uri 'none'; frame-ancestors 'none'"
             (get-in decision [:headers "content-security-policy"])))
      (is (= "same-origin" (get-in decision [:headers "referrer-policy"])))
      (is (not (str/includes? decision-body "<script")))
      (is (= ["proof"] (mapv second (re-seq #"<input type=\"hidden\" name=\"([^\"]+)\"" decision-body))))
      (is (= ["allow" "deny"] (mapv second (re-seq #"name=\"decision\" value=\"([^\"]+)\"" decision-body))))
      (is (str/includes? decision-body "user&lt;&amp;@example.test"))
      (is (str/includes? decision-body "App &lt;One&gt;"))
      (is (str/includes? decision-body "resource&lt;api&gt;"))
      (is (str/includes? decision-body "HML &amp; QA"))
      (is (str/includes? decision-body "https://api.example.test/a?x=1&amp;y=2"))
      (is (str/includes? decision-body "read&lt;&amp;"))
      (is (str/includes? decision-body "write&gt;"))
      (is (str/includes? decision-body "identificação da conta (openid)"))
      (is (not (str/includes? decision-body "?registered=1")))
      (is (not (re-find #"(?i)state|nonce|challenge" decision-body)))
      (is (str/includes? refresh-body refresh-message))
      (is (= 1 (count (re-seq (re-pattern (java.util.regex.Pattern/quote refresh-paragraph)) refresh-body))))
      (is (< (str/index-of refresh-body refresh-message) (str/index-of refresh-body "<button")))
      (is (= decision-body (str/replace-first refresh-body refresh-paragraph "")))
      (is (str/includes? (:body refresh-decision-no-openid) refresh-message))
      (is (not (str/includes? (:body refresh-decision-no-openid) "identificação da conta (openid)")))
      (is (= (:headers decision) (:headers refresh-decision)))
      (is (= ["proof" "decision" "decision"]
             (mapv second (re-seq #"name=\"([^\"]+)\"" refresh-form))))
      (is (= decision-body (:body refresh-disabled)))
      (is (= decision-body (:body refresh-text-value)))
      (is (thrown? clojure.lang.ExceptionInfo
                   (decision-page realm-id intent-id
                                  {:realm-name "Realm" :subject-name "user@example.test" :application-name "App"
                                   :client-id "client" :api-name "api" :environment "test" :audience "audience"
                                   :scopes [] :openid? false :registered-redirect-uri "http://outside.example.test/"}
                                  proof))))
    (testing "the ordinary login retains its existing script, policy, and form fields"
      (let [ordinary (ordinary-login "Realm" "00000000-0000-4000-8000-000000000001" "csrf")]
        (is (= "no-referrer" (get-in ordinary [:headers "referrer-policy"])))
        (is (= "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
               (get-in ordinary [:headers "content-security-policy"])))
        (is (str/includes? (:body ordinary) "<script src=\"/assets/login.js\" defer></script>"))
        (is (str/includes? (:body ordinary) "action=\"/realms/00000000-0000-4000-8000-000000000001/login\""))
        (is (str/includes? (:body ordinary) "name=\"csrf\""))
        (is (str/includes? (:body ordinary) "name=\"email\""))
        (is (str/includes? (:body ordinary) "name=\"password\""))))))

(deftest normalized-https-configuration-secures-session-and-csrf-cookies
  (let [previous-locale (java.util.Locale/getDefault)]
    (try
      (java.util.Locale/setDefault (java.util.Locale. "tr" "TR"))
      (let [origin-settings (ns-resolve 'poc-idp.server 'origin-settings)
            settings (origin-settings "HTTPS://IdP.example.test")
            realm-id (java.util.UUID/randomUUID)
            app (server/handler nil (:origin settings) (:secure? settings))
            responses (atom nil)
            captured (with-out-str
                       (with-redefs [realms/find-by-id (fn [& _]
                                                         {:id realm-id :display_name "Realm" :active true})
                                     auth/login-session! (fn [& _] {:session "synthetic-session-token"})]
                         (let [path (str "/realms/" realm-id)
                               login (app {:request-method :get :uri (str path "/login") :headers {}})
                               csrf-cookie (first (str/split (get-in login [:headers "set-cookie"]) #";"))
                               csrf (second (re-find #"=([^;]+)" csrf-cookie))
                               post (app {:request-method :post
                                          :uri (str path "/login")
                                          :headers {"origin" "https://idp.example.test:443"
                                                    "cookie" csrf-cookie
                                                    "content-type" "application/x-www-form-urlencoded"}
                                          :body (java.io.ByteArrayInputStream.
                                                 (.getBytes (str "csrf=" csrf "&email=a%40example.test&password=x") "UTF-8"))})
                               rejected (app {:request-method :post
                                              :uri (str path "/login")
                                              :headers {"origin" "https://other.example.test"
                                                        "cookie" csrf-cookie
                                                        "content-type" "application/x-www-form-urlencoded"}
                                              :body (java.io.ByteArrayInputStream.
                                                     (.getBytes (str "csrf=" csrf "&email=a%40example.test&password=x") "UTF-8"))})
                               mismatched (app {:request-method :post
                                                :uri (str path "/login")
                                                :headers {"origin" "https://idp.example.test"
                                                          "cookie" csrf-cookie
                                                          "content-type" "application/x-www-form-urlencoded"}
                                                :body (java.io.ByteArrayInputStream.
                                                       (.getBytes "csrf=other-token&email=a%40example.test&password=x" "UTF-8"))})]
                           (reset! responses {:login login :post post :rejected rejected :mismatched mismatched}))))]
        (is (.contains (get-in @responses [:login :headers "set-cookie"]) "; Secure"))
        (is (= 303 (get-in @responses [:post :status])))
        (is (.contains (get-in @responses [:post :headers "set-cookie"]) "; Secure"))
        (is (= 403 (get-in @responses [:rejected :status])))
        (is (= 403 (get-in @responses [:mismatched :status])))
        (is (string? captured)))
      (finally (java.util.Locale/setDefault previous-locale)))))

(deftest unknown-form-charset-is-a-client-error-only-while-reading-parameters
  (let [app (server/handler nil "https://idp.example.test" true)
        sentinel "sentinela-sintetica"
        login "/realms/00000000-0000-4000-8000-000000000001/login"
        logout "/realms/00000000-0000-4000-8000-000000000001/logout"
        form "application/x-www-form-urlencoded"
        unknown (str form "; charset=x-" sentinel)
        seen (atom [])
        call (fn [method uri content-type body]
               (reset! seen [])
               (let [response (atom nil)
                     log (with-out-str
                           (reset! response
                                   (try (app {:request-method method
                                              :uri uri
                                              :query-string (str "q=" sentinel)
                                              :headers {"content-type" content-type}
                                              :body (java.io.ByteArrayInputStream. (.getBytes ^String body "US-ASCII"))})
                                        (catch java.io.UnsupportedEncodingException _ {:status :raised}))))]
                 [@response log]))]
    (with-redefs-fn {(ns-resolve 'poc-idp.server.session-endpoint 'handle)
                     (fn [_ request & _]
                       (swap! seen conj (:form-params request))
                       {:status 200 :headers {} :body "ok"})}
      (fn []
        (testing "400 genérico em qualquer rota comum, sem parâmetro, charset ou pilha"
          (doseq [[method uri] [[:post login] [:get "/api/health/live"] [:post "/nao-existe"]]]
            (let [[{:keys [status headers body]} log] (call method uri unknown (str "password=" sentinel))]
              (is (= 400 status) uri)
              (is (= "no-store" (get headers "cache-control")) uri)
              (is (= "Requisição inválida." body) uri)
              (is (= ["http_request" 400 (get headers "x-correlation-id")]
                     (mapv #(get (json/read-str (if (str/blank? log) "{}" log)) %) ["event" "status" "correlation"]))
                  uri)
              (is (not (str/includes? (str body log) sentinel)) uri)
              (is (= [] @seen) uri))))
        ;; O login comum tem leitura própria, só UTF-8 (login_form_unit_test); as outras rotas comuns decodificam como antes.
        (testing "tipos e charsets válidos continuam decodificando como antes"
          (doseq [[content-type body] [[form "email=%C3%A9"]
                                       [(str form "; charset=UTF-8") "email=%C3%A9"]
                                       [(str form "; charset=\"utf-8\"") "email=%C3%A9"]
                                       [(str form "; charset=ISO-8859-1") "email=%E9"]]]
            (is (= 200 (:status (first (call :post logout content-type body)))) content-type)
            (is (= [{"email" "é"}] @seen) content-type))
          (is (= 200 (:status (first (call :post login (str "application/json; charset=x-" sentinel) "{}"))))))
        (testing "o limite de corpo continua antes da leitura"
          (is (= 413 (:status (first (call :post login unknown (apply str (repeat 8193 "a"))))))))))
    (testing "a mesma exceção vinda do tratamento da rota não vira erro do cliente"
      (with-redefs-fn {(ns-resolve 'poc-idp.server.session-endpoint 'handle)
                       (fn [& _] (throw (java.io.UnsupportedEncodingException. "no destino")))}
        (fn []
          (is (contains? #{500 503} (:status (first (call :post login form "email=a"))))))))))

(deftest blank-csrf-is-refused-and-an-empty-cookie-gets-a-new-token
  (let [realm-id (java.util.UUID/randomUUID)
        app (server/handler nil "http://127.0.0.1:8080" false)
        path (str "/realms/" realm-id)
        csrf-cookie #(str "idp_csrf_" realm-id "=" %)
        post (fn [route value]
               (let [response (atom nil)
                     log (with-out-str
                           (reset! response
                                   (app {:request-method :post
                                         :uri (str path route)
                                         :headers {"origin" "http://127.0.0.1:8080"
                                                   "cookie" (str (csrf-cookie value) "; idp_session_" realm-id "=" (apply str (repeat 43 "s")))
                                                   "x-csrf-token" value
                                                   "content-type" "application/x-www-form-urlencoded"}
                                         :body (java.io.ByteArrayInputStream.
                                                (.getBytes (str "csrf=" (java.net.URLEncoder/encode ^String value "UTF-8")
                                                                "&email=a%40example.test&password=x") "UTF-8"))})))]
                 [(:status @response) (get (json/read-str log) "csrf_match")]))
        reached (atom [])
        record (fn [operation] (fn [& _] (swap! reached conj operation) nil))]
    (with-redefs [realms/find-by-id (fn [& _] {:id realm-id :display_name "Realm" :active true})
                  auth/authenticate! (record :login)
                  auth/revoke-session! (record :logout)
                  auth/delegated-write! (record :admin)
                  auth/accept-invite! (record :convite)
                  auth/session-user (fn [& _] {:email "a@example.test"})]
      (testing "vazio ou só espaços não confere em nenhuma mutação, nem no indicador do log"
        (doseq [route ["/login" "/logout" (str "/admin/users/" (java.util.UUID/randomUUID) "/suspend")
                       (str "/invitations/" (java.util.UUID/randomUUID) "/accept")]
                value ["" "   "]]
          (is (= [403 false] (post route value)) (pr-str [route value])))
        (is (= [] @reached)))
      (testing "com valor, a mutação segue"
        (is (= [303 true] (post "/logout" "synthetic-csrf")))
        (is (= [:logout] @reached)))
      (testing "cookie vazio no GET recebe um token novo"
        (doseq [route ["/login" "/session"]]
          (let [response (atom nil)
                _ (with-out-str (reset! response (app {:request-method :get
                                                       :uri (str path route)
                                                       :headers {"cookie" (csrf-cookie "")}})))
                token (second (re-find (re-pattern (str "idp_csrf_" realm-id "=([^;]*)"))
                                       (str (get-in @response [:headers "set-cookie"]))))]
            (is (= 200 (:status @response)) route)
            (is (re-matches #"[A-Za-z0-9_-]{43}" (str token)) route)
            (is (str/includes? (:body @response) (str "value=\"" token "\"")) route)))))))

(defn- parsed-csrf-input-values [html]
  (let [values (atom [])
        callback (proxy [javax.swing.text.html.HTMLEditorKit$ParserCallback] []
                   (handleSimpleTag [tag attributes _]
                     (when (= javax.swing.text.html.HTML$Tag/INPUT tag)
                       (when (= "csrf" (.getAttribute attributes javax.swing.text.html.HTML$Attribute/NAME))
                         (swap! values conj (.getAttribute attributes javax.swing.text.html.HTML$Attribute/VALUE))))))]
    (.parse (javax.swing.text.html.parser.ParserDelegator.) (java.io.StringReader. html) callback true)
    @values))

(deftest login-form-escapes-csrf-value-for-html-attribute
  (let [render-login (ns-resolve 'poc-idp.server.session-endpoint 'login-form)
        realm-id (java.util.UUID/randomUUID)
        valid (render-login "Realm" realm-id "csrf-safe_123")
        injected (render-login "Realm" realm-id "\" autofocus onfocus=\"run()&<x>")
        valid-body (:body valid)
        injected-body (:body injected)]
    (is (= 200 (:status valid)))
    (is (str/includes? valid-body "value=\"csrf-safe_123\""))
    (is (str/includes? injected-body "value=\"&quot; autofocus onfocus=&quot;run()&amp;&lt;x&gt;\""))
    (is (not (str/includes? injected-body "value=\" autofocus")))
    (is (= ["\" autofocus onfocus=\"run()&<x>"] (parsed-csrf-input-values injected-body))
        "o parser HTML recupera o valor lógico original em um único campo CSRF")))

(deftest disposable-database-preflight
  (let [url "jdbc:postgresql://127.0.0.1:55432/poc_idp_local_test"
        base {"POC_IDP_TEST_DISPOSABLE" "1"
              "POC_IDP_TEST_DATABASE_URL" url
              "IDP_MIGRATION_DATABASE_URL" url
              "IDP_ADMIN_DATABASE_URL" url
              "IDP_RUNTIME_DATABASE_URL" url
              "IDP_MIGRATION_DATABASE_USER" "migrator"
              "IDP_ADMIN_DATABASE_USER" "admin"
              "IDP_RUNTIME_DATABASE_USER" "runtime"
              "IDP_MIGRATION_DATABASE_PASSWORD" "synthetic-migration-only"
              "IDP_ADMIN_DATABASE_PASSWORD" "synthetic-admin-only"
              "IDP_RUNTIME_DATABASE_PASSWORD" "synthetic-runtime-only"}]
    (is (nil? (test-support/config-error base)))
    (is (= :missing-disposable-marker (test-support/config-error (dissoc base "POC_IDP_TEST_DISPOSABLE"))))
    (is (= :unsafe-test-database-url
           (test-support/config-error (assoc base "POC_IDP_TEST_DATABASE_URL"
                                             "jdbc:postgresql://127.0.0.1:55432/existing"))))
    (is (= :conflicting-role-database-url
           (test-support/config-error (assoc base "IDP_RUNTIME_DATABASE_URL"
                                             "jdbc:postgresql://127.0.0.1:55432/other_test"))))
    (is (= :roles-must-use-distinct-users
           (test-support/config-error (assoc base "IDP_RUNTIME_DATABASE_USER" "admin"))))))

(deftest database-error-classification
  (is (= :database-credentials (db/failure-kind (java.sql.SQLException. "rejected" "28P01"))))
  (is (= :database-credentials (db/failure-kind (java.sql.SQLException. "PKIX path rejected" "28P01"))))
  (is (= :database-tls (db/failure-kind (java.sql.SQLException. "PKIX path building failed" "08006"))))
  (is (= :database-tls
         (db/failure-kind (java.sql.SQLException.
                           "The hostname db.example could not be verified by hostnameverifier org.postgresql.ssl.PGjdbcHostnameVerifier" "08006"))))
  (is (= :database-tls
         (db/failure-kind (ex-info "query wrapper"
                                   {}
                                   (java.sql.SQLException. "SSL failed" "08006"
                                                           (javax.net.ssl.SSLHandshakeException.
                                                            "No subject alternative DNS name matching db.example"))))))
  (is (= :database-access-policy (db/failure-kind (java.sql.SQLException. "no pg_hba.conf entry; no encryption" "28000"))))
  (is (= :database-access-policy (db/failure-kind (java.sql.SQLException. "no pg_hba.conf entry for SSL host" "28000"))))
  (is (= :database-permission (db/failure-kind (java.sql.SQLException. "certificate text does not change SQL state" "42501"))))
  (is (= :database-unavailable
         (db/failure-kind (java.sql.SQLException. "Connection to localhost:1 refused. Check that hostname and port are correct." "08001"))))
  (is (= :database-unavailable (db/failure-kind (java.sql.SQLException. "lock timeout" "55P03"))))
  (is (= :database-schema (db/failure-kind (java.sql.SQLException. "relation missing" "42P01"))))
  (is (= :database (db/failure-kind (java.sql.SQLException. "unexpected" "XX000")))))

(deftest cli-preserves-published-database-error-codes
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)]
    (is (= "database_tls_error"
           (:code (error-info (java.sql.SQLException. "certificate verification failed" "08006")))))
    (is (= "database_access_policy_error"
           (:code (error-info (java.sql.SQLException. "no pg_hba.conf entry; no encryption" "28000")))))
    (is (= "database_unavailable"
           (:code (error-info (java.sql.SQLException. "Connection refused" "08001")))))))

(deftest readiness-translates-database-status
  (let [app (server/handler nil "http://127.0.0.1:8080" false)
        request {:request-method :get :uri "/api/health/ready" :headers {}}]
    (doseq [[probe expected] [[(constantly true) [200 "ready"]]
                              [(constantly false) [503 "unready"]]
                              [(fn [_] (throw (java.sql.SQLException.))) [503 "unready"]]]]
      (with-redefs [db/ready? probe
                    db/log-json! (constantly nil)]
        (let [{:keys [status body]} (app request)]
          (is (= expected [status (get (json/read-str body) "status")])))))))

(deftest wrapped-database-error-keeps-category-in-http-response-and-log
  (let [response (atom nil)
        captured (with-out-str
                   (with-redefs [realms/find-by-id (fn [& _]
                                                     (throw (ex-info "wrapped driver error" {}
                                                                     (java.sql.SQLException.
                                                                      "Connection to localhost:1 refused. Check that hostname and port are correct."
                                                                      "08001"))))]
                     (reset! response ((server/handler nil "http://127.0.0.1:8080" false)
                                       {:request-method :get
                                        :uri (str "/realms/" (java.util.UUID/randomUUID) "/login")
                                        :headers {}}))))]
    (is (= 503 (:status @response)))
    (is (string? (get-in @response [:headers "x-correlation-id"])))
    (is (.contains captured "database-unavailable"))))

(deftest overloaded-authentication-returns-correlated-503
  (let [realm-id (java.util.UUID/randomUUID)
        app (server/handler nil "http://127.0.0.1:8080" false)
        response (atom nil)
        captured (with-out-str
                   (with-redefs [realms/find-by-id (fn [& _] {:id realm-id :display_name "Realm" :active true})
                                 auth/login-session! (fn [& _]
                                                       (throw (ex-info "busy" {:code :authentication-overloaded})))]
                     (let [login (app {:request-method :get
                                       :uri (str "/realms/" realm-id "/login")
                                       :headers {}})
                           csrf-cookie (first (str/split (get-in login [:headers "set-cookie"]) #";"))
                           csrf (second (re-find #"=([^;]+)" csrf-cookie))]
                       (reset! response
                               (app {:request-method :post
                                     :uri (str "/realms/" realm-id "/login")
                                     :headers {"origin" "http://127.0.0.1:8080"
                                               "cookie" csrf-cookie
                                               "content-type" "application/x-www-form-urlencoded"}
                                     :body (java.io.ByteArrayInputStream.
                                            (.getBytes (str "csrf=" csrf "&email=a%40example.test&password=x") "UTF-8"))})))))]
    (is (= 503 (:status @response)))
    (is (string? (get-in @response [:headers "x-correlation-id"])))
    (is (.contains captured "http_request"))))

(deftest oversized-form-is-rejected-before-parser-with-correlation
  (let [app (server/handler nil "http://127.0.0.1:8080" false)
        response (atom nil)
        captured (with-out-str
                   (reset! response (app {:request-method :post
                                          :uri "/realms/00000000-0000-0000-0000-000000000000/login"
                                          :headers {"origin" "http://127.0.0.1:8080"
                                                    "content-type" "application/x-www-form-urlencoded"}
                                          :body (java.io.ByteArrayInputStream. (.getBytes (apply str (repeat 8193 "x")) "UTF-8"))})))]
    (is (= 413 (:status @response)))
    (is (string? (get-in @response [:headers "x-correlation-id"])))
    (is (.contains captured "http_request"))))

(deftest cli-json-conversion
  (let [id (java.util.UUID/randomUUID)
        now (java.time.Instant/parse "2026-12-24T00:00:00Z")]
    (is (= {"id" (str id) "nested" ["2026-12-24T00:00:00Z"]}
           (cli/json-value {:id id :nested [now]})))))

(deftest user-cli-example-contract-uses-the-published-json-writer
  (let [realm-id (java.util.UUID/fromString "11111111-1111-4111-8111-111111111111")
        user-id (java.util.UUID/fromString "22222222-2222-4222-8222-222222222222")
        event-id (java.util.UUID/fromString "33333333-3333-4333-8333-333333333333")
        correlation (java.util.UUID/fromString "44444444-4444-4444-8444-444444444444")
        emitted-by-cli (ns-resolve 'poc-idp.cli 'emit!)
        reference-line (slurp "test/fixtures/user-cli-contract.json")
        reference (json/read-str reference-line)
        user {:id user-id
              :realm_id realm-id
              :email "ana@example.test"
              :active false
              :created_at (java.time.Instant/parse "2026-12-25T03:00:00Z")}
        publish (fn [data]
                  (with-out-str
                    (emitted-by-cli "info" "command_complete" {"ok" true "data" (cli/json-value data)})))
        line (publish {:realm_id realm-id
                       :user user
                       :changed true
                       :sessions_revoked 1
                       :event_id event-id
                       :correlation correlation})
        response (json/read-str line)
        decision (user-contract/read-suspend line)
        error-info (ns-resolve 'poc-idp.cli 'error-info)
        usage-error (error-info (ex-info "invalid synthetic uuid" {:code :invalid-uuid}))
        error-response (json/read-str
                        (with-out-str
                          (emitted-by-cli "error" "command_failed"
                                          {"ok" false
                                           "error" (select-keys usage-error [:code :message])})))]
    (is (= (get reference "data") (get response "data")))
    (is (= {:ok true
            :decision :suspended-now
            :realm "11111111-1111-4111-8111-111111111111"
            :user "22222222-2222-4222-8222-222222222222"
            :active false
            :changed true
            :sessions-revoked 1
            :event "33333333-3333-4333-8333-333333333333"
            :correlation "44444444-4444-4444-8444-444444444444"}
           decision
           (user-contract/read-suspend reference-line)))
    (is (= decision (user-contract/read-suspend
                     (json/write-str (assoc-in response ["data" "extension"] {"nested" {"optional" true}})))))
    (is (= "invalid_uuid" (:code usage-error)))
    (is (= 3 (:exit usage-error)))
    (is (= "invalid_uuid" (get-in error-response ["error" "code"])))
    (is (false? (get error-response "ok")))
    (is (= ["data.changed" "Campo de contrato ausente ou inválido: data.changed"]
           (user-contract/contract-failure user-contract/read-suspend (update response "data" dissoc "changed"))))
    (is (= ["data.event_id" "Campo de contrato ausente ou inválido: data.event_id"]
           (user-contract/contract-failure user-contract/read-suspend (assoc-in response ["data" "event_id"] 42))))
    (is (= ["ok" "Campo de contrato ausente ou inválido: ok"]
           (user-contract/contract-failure user-contract/read-suspend error-response)))
    (let [repeat-decision (user-contract/read-suspend
                           (json/write-str (assoc-in response ["data" "changed"] false)))]
      (is (= :already-suspended (:decision repeat-decision)))
      (is (false? (:changed repeat-decision))))
    (is (= {:ok true
            :decision :nothing-to-do
            :realm "11111111-1111-4111-8111-111111111111"
            :user "22222222-2222-4222-8222-222222222222"
            :active false}
           (user-contract/read-get (publish user))))))

(deftest only-account-mutations-reuse-the-recorded-correlation-in-the-envelope
  (let [recorded (java.util.UUID/fromString "44444444-4444-4444-8444-444444444444")
        realm-id "11111111-1111-4111-8111-111111111111"
        target "22222222-2222-4222-8222-222222222222"
        run (fn [operation]
              (json/read-str
               (with-out-str
                 (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                   (cli/-main "user" operation realm-id target)))))]
    (doseq [operation ["suspend" "reactivate" "grant-admin" "revoke-admin"]]
      (is (= (str recorded) (get (run operation) "correlation")) operation))
    (is (= (str recorded)
           (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                               (cli/-main "app" "create" realm-id "Portal" target))))
                "correlation"))
        "cadastro de aplicação")
    (is (= (str recorded)
           (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                               (cli/-main "client" "create" realm-id target "https://app.example.test/cb"))))
                "correlation"))
        "cadastro de cliente")
    (doseq [args [["resource" "create" realm-id "lena" "prod" "https://api.example.test"]
                  ["resource" "add-scope" realm-id target "cursos:ler"]
                  ["client" "set-scopes" realm-id target target target]]]
      (is (= (str recorded)
             (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                                 (apply cli/-main args))))
                  "correlation"))
          args))
    (doseq [operation ["grant" "revoke" "invite"]]
      (is (= (str recorded)
             (get (json/read-str (with-out-str (with-redefs [cli/execute (fn [_] {:correlation recorded})]
                                                 (cli/-main "access" operation realm-id target target))))
                  "correlation"))
          operation))
    (let [first-query (run "event")
          second-query (run "event")]
      (is (= (str recorded)
             (get-in first-query ["data" "correlation"])
             (get-in second-query ["data" "correlation"]))
          "data preserva a correlação histórica")
      (is (= 3 (count (set [(str recorded) (get first-query "correlation") (get second-query "correlation")])))
          "cada consulta tem a própria correlação no envelope"))))

(deftest redirect-uri-is-https-absolute-and-returned-literally
  (doseq [value redirect-uris/accepted]
    (is (identical? value (clients/validate-redirect-uri value)) value))
  (doseq [value (conj redirect-uris/rejected nil)]
    (is (= :invalid-redirect-uri
           (try (clients/validate-redirect-uri value) :accepted
                (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
        (pr-str value))))

(defn- refusal-code [validate value]
  (try (validate value) :accepted
       (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))

(deftest resource-key-and-environment-are-exact-lowercase-labels
  (doseq [[validate code] [[resources/validate-resource-key :invalid-resource-key]
                           [resources/validate-environment :invalid-environment]]]
    (doseq [value ["a" "0" "lena-api-2" (apply str (repeat 63 "a"))]]
      (is (identical? value (validate value)) value))
    (doseq [value [nil "" "-a" "Lena" "PROD" "a_b" "a.b" "a b" " a" "a\n" "ação" (apply str (repeat 64 "a"))]]
      (is (= code (refusal-code validate value)) (pr-str value)))))

(deftest audience-uri-is-https-without-query-and-returned-literally
  (doseq [value (cons (str "https://api.example.test/" (apply str (repeat 2023 "a")))
                      (remove #(str/includes? % "?") redirect-uris/accepted))]
    (is (identical? value (resources/validate-audience-uri value)) value))
  (doseq [value (concat redirect-uris/rejected
                        (filter #(str/includes? % "?") redirect-uris/accepted)
                        [nil "https://api.example.test?" "https://api.example.test/x?"
                         (str "https://api.example.test/" (apply str (repeat 2024 "a")))])]
    (is (= :invalid-audience-uri (refusal-code resources/validate-audience-uri value)) (pr-str value))))

(deftest scope-is-an-exact-scope-token-outside-the-reserved-names
  (doseq [value ["a" "cursos:ler" "conta:email" "Email" "OpenID" "openid2" "https://api.example.test/ler"
                 "!#$%&'()+,-./:;<=>?@[]^_`{|}~" (apply str (repeat 128 "a"))]]
    (is (identical? value (resources/validate-scope value)) value))
  (doseq [value [nil "" " " "a b" "a\n" "*" "cursos:*" "a\"b" "a\\b" "ação" (apply str (repeat 129 "a"))
                 "openid" "offline_access" "profile" "email" "address" "phone"]]
    (is (= :invalid-scope (refusal-code resources/validate-scope value)) (pr-str value))))

(deftest cli-rejects-usage-before-opening-a-database
  (doseq [[args expected] [[["realm" "unknown"] :usage]
                           [["realm" "get" "not-a-uuid"] :invalid-uuid]
                           [["realm" "create"] :usage]
                           [["user" "provision" "not-a-uuid" "a@example.test"] :invalid-uuid]
                           [["user" "wrong" "00000000-0000-0000-0000-000000000000" "a@example.test"] :usage]
                           [["app" "list" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["app" "create" "00000000-0000-0000-0000-000000000000" "Portal"] :usage]
                           [["app" "create" "00000000-0000-0000-0000-000000000000" " " "00000000-0000-0000-0000-000000000000"] :invalid-name]
                           [["app" "create" "00000000-0000-0000-0000-000000000000" "Portal" "not-a-uuid"] :invalid-uuid]
                           [["app" "get" "00000000-0000-0000-0000-000000000000" "not-a-uuid"] :invalid-uuid]
                           [["client" "list" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["client" "create" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["client" "create" "00000000-0000-0000-0000-000000000000" "not-a-uuid" "https://app.example.test/cb"] :invalid-uuid]
                           [["client" "create" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "http://app.example.test/cb"] :invalid-redirect-uri]
                           [["client" "get" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "not-a-uuid"] :invalid-uuid]
                           [["resource"] :usage]
                           [["resource" "list" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["resource" "create" "00000000-0000-0000-0000-000000000000" "lena" "prod"] :usage]
                           [["resource" "create" "00000000-0000-0000-0000-000000000000" "Lena" "prod" "https://api.example.test"] :invalid-resource-key]
                           [["resource" "create" "00000000-0000-0000-0000-000000000000" "lena" "Prod" "https://api.example.test"] :invalid-environment]
                           [["resource" "create" "00000000-0000-0000-0000-000000000000" "lena" "prod" "https://api.example.test?"] :invalid-audience-uri]
                           [["resource" "get" "00000000-0000-0000-0000-000000000000" "not-a-uuid"] :invalid-uuid]
                           [["resource" "find" "00000000-0000-0000-0000-000000000000" "lena"] :usage]
                           [["resource" "add-scope" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "email"] :invalid-scope]
                           [["client" "set-scopes" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["client" "set-scopes" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "not-a-uuid"] :invalid-uuid]
                           [["client" "set-scopes" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "ok" "*"] :invalid-scope]
                           [["client" "get-scopes" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "extra"] :usage]
                           [["access" "list" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["access" "grant" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["access" "revoke" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000" "not-a-uuid"] :invalid-uuid]
                           [["access" "invite" "00000000-0000-0000-0000-000000000000" "00000000-0000-0000-0000-000000000000"] :usage]
                           [["access" "invite" "00000000-0000-0000-0000-000000000000" "not-a-uuid" "00000000-0000-0000-0000-000000000000"] :invalid-uuid]]]
    (let [error (try
                  (with-redefs [db/datasource (fn [& _] (throw (ex-info "datasource reached" {:code :database})))
                                db/close! (fn [& _] nil)]
                    (cli/execute args))
                  nil
                  (catch clojure.lang.ExceptionInfo exception exception))]
      (is (= expected (:code (ex-data error))) (pr-str args)))))

(deftest user-operations-validate-realm-and-stable-target-before-database
  (let [validate (ns-resolve 'poc-idp.cli 'validate-command!)
        realm-id (str (java.util.UUID/randomUUID))
        user-id (str (java.util.UUID/randomUUID))]
    (doseq [args [["user" "list" realm-id]
                  ["user" "get" realm-id user-id]
                  ["user" "get" realm-id "ana@example.test"]
                  ["user" "suspend" realm-id user-id]
                  ["user" "reactivate" realm-id user-id]
                  ["user" "grant-admin" realm-id user-id]
                  ["user" "revoke-admin" realm-id user-id]
                  ["user" "events" realm-id]
                  ["user" "event" realm-id user-id]]]
      (is (try (validate args) true
               (catch clojure.lang.ExceptionInfo _ false)) (pr-str args)))
    (doseq [args [["user" "suspend" realm-id "ana@example.test"]
                  ["user" "reactivate" realm-id "ana@example.test"]
                  ["user" "grant-admin" realm-id "ana@example.test"]
                  ["user" "revoke-admin" realm-id "ana@example.test"]
                  ["user" "get" realm-id "not-a-uuid"]
                  ["user" "list" "not-a-uuid"]
                  ["user" "suspend" "not-a-uuid" user-id]]]
      (is (= :invalid-uuid
             (try (validate args) nil
                  (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception)))))
          (pr-str args)))))

(deftest stale-account-authentication-does-not-issue-a-cookie
  (let [realm-id (java.util.UUID/randomUUID)
        login-post (ns-resolve 'poc-idp.server.session-endpoint 'login-post)
        response (with-redefs [auth/login-session! (fn [& _]
                                                     (throw (ex-info "stale auth" {:code :account-unavailable})))]
                   (login-post nil {:id realm-id} "Realm" "" "idp_session" false
                               {"email" "ana@example.test" "password" "synthetic"} (str (java.util.UUID/randomUUID))))]
    (is (= 401 (:status response)) "a recusa é a da senha errada")
    (is (nil? (get-in response [:headers "set-cookie"])))))

(deftest password-hash-queue-is-bounded
  (let [slots (java.util.concurrent.Semaphore. 0)
        password (.toCharArray "Synthetic-overload-pass!")
        started (System/nanoTime)]
    (try
      (with-redefs-fn {#'password-hash-provider/hash-slots slots}
        (fn []
          (let [failure (try (auth/hash-password password)
                             nil
                             (catch clojure.lang.ExceptionInfo exception exception))]
            (is (= :authentication-overloaded (:code (ex-data failure))))
            (is (every? #(= \u0000 %) password))
            (is (< (/ (- (System/nanoTime) started) 1000000) 5000)))))
      (finally (is (every? #(= \u0000 %) password))))))

(deftest explicit-test-datasource-refuses-jvm-properties-without-connecting
  (let [names ["IDP_RUNTIME_DATABASE_URL" "IDP_RUNTIME_DATABASE_USER" "IDP_RUNTIME_DATABASE_PASSWORD"]
        previous (into {} (map (fn [name] [name (System/getProperty name)]) names))]
    (try
      (System/setProperty "IDP_RUNTIME_DATABASE_URL" "jdbc:postgresql://127.0.0.1:1/untrusted_test")
      (System/setProperty "IDP_RUNTIME_DATABASE_USER" "synthetic-user")
      (System/setProperty "IDP_RUNTIME_DATABASE_PASSWORD" "synthetic-password")
      (let [failure (try (db/datasource :runtime {})
                         nil
                         (catch clojure.lang.ExceptionInfo exception exception))]
        (is (= :configuration (:code (ex-data failure)))))
      (finally
        (doseq [name names]
          (if-let [value (get previous name)]
            (System/setProperty name value)
            (System/clearProperty name)))))))

(deftest blocked-login-does-not-run-dummy-argon2
  (let [verify-calls (atom 0)
        password (.toCharArray "Synthetic-blocked-pass!")]
    (with-redefs-fn {#'auth/allow-attempt? (fn [& _] false)
                     #'password-hash-provider/verify-result
                     (fn [& _] (swap! verify-calls inc) (throw (ex-info "Argon2 should not run" {})))}
      (fn []
        (is (= :attempt-limit (:outcome (auth/authenticate-result! nil (java.util.UUID/randomUUID)
                                                                   "blocked@example.test" password))))
        (is (nil? (auth/authenticate! nil (java.util.UUID/randomUUID)
                                      "blocked@example.test" (.toCharArray "Synthetic-blocked-pass!"))))))
    (is (= 0 @verify-calls))
    (is (every? #(= \u0000 %) password))))

(deftest delegated-page-parameters-are-scalar-and-capped
  (let [page-params (ns-resolve 'poc-idp.server.admin-endpoint 'page-params)]
    (is (= {:search "" :limit 20 :offset 0} (page-params nil)))
    (is (= {:search "ana" :limit 100 :offset 7} (page-params {"q" " ANA " "limit" "100000" "offset" "7"})))
    (doseq [invalid [{"limit" "0"} {"limit" "-1"} {"limit" "1.5"} {"offset" "-1"} {"offset" "1234567890"}
                     {"limit" ["1" "2"]} {"q" ["a" "b"]} {"q" (apply str (repeat 255 "a"))}]]
      (is (nil? (page-params invalid)) (pr-str invalid)))))

(deftest delegated-operations-refuse-a-missing-token-before-the-database
  ;; Token nulo seria lido pela função SQL como caminho do operador.
  (doseq [token [nil "" "curto"]
          attempt [#(auth/delegated-write! nil (java.util.UUID/randomUUID) token "x" "suspend" (java.util.UUID/randomUUID))
                   #(auth/delegated-get nil (java.util.UUID/randomUUID) token "x")
                   #(auth/delegated-list nil (java.util.UUID/randomUUID) token {:search "" :limit 1 :offset 0})
                   #(auth/accept-invite! nil (java.util.UUID/randomUUID) token "x" (java.util.UUID/randomUUID))]]
    (is (= :session-invalid
           (try (attempt) nil
                (catch clojure.lang.ExceptionInfo exception (:code (ex-data exception))))))))

(defn- reached
  "Para cada sentinela, se chegou a um handler novo na raiz, com a raiz em ALL, enquanto f rodava. Mensagem alheia é
  descartada já no publish e só saem booleanos: uma falha não despeja log no relatório."
  [sentinels f]
  (let [wanted (set sentinels)
        seen (atom #{})
        root (Logger/getLogger "")
        level (.getLevel root)
        handler (proxy [Handler] []
                  (publish [record]
                    (let [message (.getMessage ^LogRecord record)]
                      (when (contains? wanted message)
                        (swap! seen conj message))))
                  (flush [])
                  (close []))]
    (try
      (.setLevel handler Level/ALL)
      (.addHandler root handler)
      (.setLevel root Level/ALL)
      (f)
      (mapv #(contains? @seen %) sentinels)
      (finally
        (.removeHandler root handler)
        (.setLevel root level)))))

;; A referência que db guarda é o que mantém a configuração: o JUL segura os loggers só por referência fraca.
(deftest the-jdbc-driver-stays-silent
  (let [held (some-> (ns-resolve 'poc-idp.db 'driver-loggers) deref)
        package (Logger/getLogger "org.postgresql")
        verifier (Logger/getLogger "org.postgresql.ssl.PGjdbcHostnameVerifier")]
    (testing "db guarda o logger do pacote, o mesmo que o JUL devolve"
      (is (some? (first held)))
      (is (identical? package (first held))))
    (testing "e o do verificador de hostname"
      (is (some? (second held)))
      (is (identical? verifier (second held))))
    (testing "os dois desligados, e o do pacote sem propagação"
      (is (= Level/OFF (.getLevel package)))
      (is (= Level/OFF (.getLevel verifier)))
      (is (false? (.getUseParentHandlers package))))
    (testing "o logger da aplicação é visto; o driver, em nenhum nível"
      (let [application (str "sentinela-aplicacao-" (random-uuid))
            driver (str "sentinela-driver-" (random-uuid))]
        (is (= [true false]
               (reached [application driver]
                        (fn []
                          (.finest (Logger/getLogger "controle.aplicacao") application)
                          (doseq [^Logger logger [package verifier
                                                  (Logger/getLogger "org.postgresql.core.v3.QueryExecutorImpl")]]
                            (.finest logger driver)
                            (.severe logger driver))))))))))

(defn- exchange
  "A resposta de um pedido Ring sem banco, com a linha de log dele em :logged."
  [app request]
  (let [response (atom nil)
        log (with-out-str (reset! response (app request)))]
    (assoc @response :logged (json/read-str log))))

(defn- form-post [uri headers ^String body]
  {:request-method :post
   :uri uri
   :headers (merge {"origin" "https://idp.example.test" "content-type" "application/x-www-form-urlencoded"} headers)
   :body (java.io.ByteArrayInputStream. (.getBytes body "UTF-8"))})

(defn- outcome [{:keys [status headers logged]}]
  [status (get headers "content-type") (get logged "status") (get logged "csrf_match")])

(def ^:private html-type "text/html; charset=utf-8")
(def ^:private text-type "text/plain; charset=utf-8")

(deftest a-post-on-the-authorization-start-is-404-and-logs-no-csrf-indicator
  (let [app (server/handler nil "https://idp.example.test" true)
        path (str "/realms/" (java.util.UUID/randomUUID) "/authorize")
        unknown-charset {"content-type" "application/x-www-form-urlencoded; charset=x-desconhecido"}]
    (doseq [[label headers body status content-type]
            [["formulário" {} "csrf=x" 404 html-type]
             ["o formulário não é lido aqui" unknown-charset "csrf=x" 404 html-type]
             ["acima do limite comum" {} (apply str (repeat 8193 "a")) 413 text-type]]]
      (testing label
        (let [answer (exchange app (form-post path headers body))]
          (is (contains? (:logged answer) "csrf_match"))
          (is (= [status content-type status nil] (outcome answer))))))))

(deftest a-uuid-the-routes-refuse-falls-back-to-the-common-policies
  (let [app (server/handler nil "https://idp.example.test" true)
        path "/realms/ABCDEFAB-0000-4000-8000-00000000000A/authorize"]
    (is (= [404 html-type 404 true]
           (outcome (exchange app {:request-method :get :uri path :headers {}}))))
    (is (= [404 html-type 404 false]
           (outcome (exchange app (form-post path {} "csrf=x")))))
    (is (= [400 text-type 400 false]
           (outcome (exchange app (form-post path {"content-type" "application/x-www-form-urlencoded; charset=x-desconhecido"}
                                             "csrf=x")))))
    (is (= [413 text-type 413 false]
           (outcome (exchange app (form-post path {} (apply str (repeat 8193 "a")))))))))

(deftest an-unserved-admin-post-is-404-and-still-compares-the-csrf-header
  (let [app (server/handler nil "https://idp.example.test" true)
        realm-id (java.util.UUID/randomUUID)
        path (str "/realms/" realm-id "/admin/qualquer")
        cookie {"cookie" (str "idp_csrf_" realm-id "=sintetico")}]
    (doseq [[label headers body expected]
            [["cabeçalho igual" (assoc cookie "x-csrf-token" "sintetico") "" [404 html-type 404 true]]
             ["cabeçalho diferente" (assoc cookie "x-csrf-token" "outro") "" [404 html-type 404 false]]
             ["o campo do formulário não vale na administração" cookie "csrf=sintetico" [404 html-type 404 false]]
             ["acima do limite comum" cookie (apply str (repeat 8193 "a")) [413 text-type 413 false]]]]
      (testing label
        (is (= expected (outcome (exchange app (form-post path headers body)))))))))

(deftest the-end-session-paths-leave-body-and-form-unread-with-any-method
  (let [app (server/handler nil "https://idp.example.test" true)
        path (str "/realms/" (java.util.UUID/randomUUID) "/end-session")]
    (doseq [method [:get :post :put :delete :patch]
            suffix ["" "/confirm" "/cancel"]]
      (testing (str method " " suffix)
        (let [body (java.io.ByteArrayInputStream. (.getBytes (apply str (repeat 8193 "a")) "UTF-8"))
              answer (exchange app {:request-method method
                                    :uri (str path suffix)
                                    :headers {"content-type" "application/x-www-form-urlencoded; charset=x-desconhecido"}
                                    :body body})]
          (is (= [404 nil 8193]
                 [(:status answer) (get (:logged answer) "csrf_match") (.available body)])))))))

(deftest a-recovery-path-judges-the-realm-before-the-method
  (let [realm-id (java.util.UUID/randomUUID)
        app (server/handler nil "https://idp.example.test" true)]
    (doseq [[label realm status message]
            [["ausente" nil 404 "Realm não encontrado."]
             ["inativo" {:id realm-id :display_name "Parado" :active false} 403 "Este realm está inativo."]
             ["ativo" {:id realm-id :display_name "Realm" :active true} 404 "Página não encontrada."]]]
      (doseq [action ["recovery" "recovery-consume"]
              method [:get :delete]]
        (testing (str label " " method " " action)
          (let [lookups (atom 0)]
            (with-redefs [realms/find-by-id (fn [& _] (swap! lookups inc) realm)]
              (let [answer (exchange app {:request-method method
                                          :uri (str "/realms/" realm-id "/" action)
                                          :headers {}})]
                (is (= [status 1] [(:status answer) @lookups]))
                (is (str/includes? (:body answer) message))))))))))
