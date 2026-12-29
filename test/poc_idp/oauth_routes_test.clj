(ns poc-idp.oauth-routes-test
  "Ring/OAuth boundary over PostgreSQL-backed V017 use cases; assertions expose only booleans."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.oauth.authorization :as authorization]
            [poc-idp.oauth.redemption :as redemption]
            [poc-idp.resources :as resources]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream StringWriter]
           [java.net URLDecoder URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Array]
           [java.util Arrays UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private lena-redirect "https://lena.example.test/callback?keep=1")
(def ^:private tutor-redirect "https://tutor.example.test/return?keep=1")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(defn- invoke [app request]
  (let [writer (StringWriter.)]
    (binding [*out* writer]
      (app request))))

(defn- encoded [value]
  (URLEncoder/encode ^String value StandardCharsets/UTF_8))

(defn- query-string [client redirect-uri & [changes]]
  (let [params (merge {"response_type" "code" "client_id" (str client) "redirect_uri" redirect-uri
                       "state" "state synthetic" "resource" audience "scope" "openid pedidos:ler pedidos:escrever"
                       "nonce" "nonce synthetic" "code_challenge" challenge "code_challenge_method" "S256"}
                      changes)]
    (str/join "&" (for [[key value] params :when value]
                    (str (encoded key) "=" (encoded value))))))

(defn- fixture! [admin-ds runtime-ds]
  (let [{:keys [realm-id user-id] :as account} (it/account-fixture! admin-ds runtime-ds "OAuth Ring")
        realm (str realm-id)
        lena-app (str (:id (applications/create! admin-ds realm "Aplicação Lena" (str user-id))))
        tutor-app (str (:id (applications/create! admin-ds realm "Aplicação Tutor" (str user-id))))
        lena-client (str (:id (clients/create! admin-ds realm lena-app lena-redirect)))
        tutor-client (str (:id (clients/create! admin-ds realm tutor-app tutor-redirect)))
        resource (str (:id (resources/create! admin-ds realm "pedidos" "hml" audience)))]
    (doseq [scope ["pedidos:ler" "pedidos:escrever"]]
      (resources/add-scope! admin-ds realm resource scope))
    (resources/set-client-scopes! admin-ds realm lena-app lena-client resource ["pedidos:ler" "pedidos:escrever"])
    (resources/set-client-scopes! admin-ds realm tutor-app tutor-client resource ["pedidos:ler" "pedidos:escrever"])
    (access/grant! admin-ds realm lena-app (str user-id))
    (access/grant! admin-ds realm tutor-app (str user-id))
    (assoc account :realm realm :lena-app lena-app :tutor-app tutor-app
           :lena-client lena-client :tutor-client tutor-client)))

(defn- start-request [realm client redirect-uri changes]
  {:request-method :get :uri (str "/realms/" realm "/authorize")
   :query-string (query-string client redirect-uri changes)
   :headers {"host" "attacker.invalid" "x-forwarded-host" "wrong-forwarded.invalid"}})

(defn- open! [app realm client redirect-uri changes]
  (let [response (invoke app (start-request realm client redirect-uri changes))
        location (get-in response [:headers "location"])
        intent-id (second (re-matches (re-pattern (str "/realms/" realm "/authorize/([0-9a-f-]+)")) (str location)))
        cookie (second (re-find #"(?:^|; )idp_oauth=([^;]+)" (get-in response [:headers "set-cookie"])))]
    {:response response :intent-id (some-> intent-id UUID/fromString) :cookie cookie :path location}))

(defn- internal-get [app realm intent {:keys [cookie session duplicate-cookie?]} host]
  (let [cookie-pair (when cookie (str "idp_oauth=" cookie))
        cookie-pair (if duplicate-cookie? (str cookie-pair "; " cookie-pair) cookie-pair)
        cookie-header (str cookie-pair (when session (str (when cookie-pair "; ") "idp_session_" realm "=" session)))]
    (invoke app {:request-method :get :uri (:path intent)
                 :headers (cond-> {"host" host "x-forwarded-host" "elsewhere.invalid"}
                            (seq cookie-header) (assoc "cookie" cookie-header))})))

(defn- repeated-session-get [app realm intent cookie session]
  (invoke app {:request-method :get :uri (:path intent)
               :headers {"host" "idp.example.test" "cookie" (str "idp_oauth=" cookie
                                                                 "; idp_session_" realm "=" session
                                                                 "; idp_session_" realm "=" session)}}))

(defn- proof-from [response]
  (second (re-find #"name=\"proof\" value=\"([^\"]+)\"" (:body response))))

(defn- post-form [app realm intent fields cookie session origin-value host]
  (let [body (str/join "&" (for [[key value] fields] (str (encoded key) "=" (encoded value))))
        cookie-header (str "idp_oauth=" cookie (when session (str "; idp_session_" realm "=" session)))]
    (invoke app {:request-method :post :uri (str (:path intent) "/" (if (contains? fields "email") "login" "decision"))
                 :headers {"host" host "x-forwarded-host" "wrong-forwarded.invalid" "origin" origin-value
                           "content-type" "application/x-www-form-urlencoded; charset=UTF-8" "cookie" cookie-header}
                 :body (ByteArrayInputStream. (.getBytes body StandardCharsets/UTF_8))})))

(defn- decoded-query [location]
  (try
    (into {} (map (fn [part]
                    (let [[key value] (str/split part #"=" 2)]
                      [(URLDecoder/decode key StandardCharsets/UTF_8)
                       (URLDecoder/decode (or value "") StandardCharsets/UTF_8)]))
                  (str/split (or (some-> location (str/split #"\?" 2) second) "") #"&")))
    (catch Exception _ {})))

(defn- local?
  "Resposta local, e não tela nem retorno: 200 com alerta, sem Location, sem cookie novo e sem prova."
  [{:keys [status headers body]}]
  (and (= 200 status)
       (nil? (get headers "location"))
       (nil? (get headers "set-cookie"))
       (str/includes? body "role=\"alert\"")
       (not (str/includes? body "name=\"proof\""))))

(defn- unescaped [value]
  (-> value (str/replace "&lt;" "<") (str/replace "&gt;" ">") (str/replace "&quot;" "\"")
      (str/replace "&#39;" "'") (str/replace "&amp;" "&")))

(defn- screen
  "O que a tela de decisão mostra: cada rótulo com o seu valor, os escopos e o aviso de openid."
  [{:keys [body]}]
  {:fields (into {} (for [[_ label value] (re-seq #"<dt>([^<]*)</dt><dd>([^<]*)</dd>" body)]
                      [label (unescaped value)]))
   :scopes (set (map (comp unescaped second) (re-seq #"<li>([^<]*)</li>" body)))
   :openid? (str/includes? body "identificação da conta (openid)")})

(defn- pending
  "A intenção em consentimento como o banco a guarda, com os nomes lidos pelas chaves dela própria."
  [{:keys [intent-id]}]
  (first (it/independent-query
          (str "SELECT r.display_name AS realm_name, u.email, app.name AS application_name, o.client_id, "
               "a.resource_key, a.environment, a.audience_uri, o.scopes, o.openid, o.redirect_uri, o.state, o.step, "
               "o.decision FROM oauth_intents o "
               "JOIN realms r ON r.id = o.realm_id "
               "JOIN applications app ON app.realm_id = o.realm_id AND app.id = o.application_id "
               "JOIN api_resources a ON a.realm_id = o.realm_id AND a.id = o.resource_id "
               "JOIN realm_users u ON u.realm_id = o.realm_id AND u.id = o.user_id WHERE o.id = ?")
          intent-id)))

(defn- scope-set [row]
  (set (.getArray ^Array (:scopes row))))

(defn- expected-screen [row]
  {:fields {"Realm" (:realm_name row)
            "Titular" (:email row)
            "Aplicação" (:application_name row)
            "Identificador de cliente" (str (:client_id row))
            "API" (:resource_key row)
            "Ambiente" (:environment row)
            "Audiência" (:audience_uri row)}
   :scopes (scope-set row)
   :openid? (:openid row)})

(defn- decided
  "A decisão gravada e, se houve, o consentimento com o titular e o digest do código."
  [{:keys [intent-id]}]
  (first (it/independent-query
          (str "SELECT o.decision, o.client_id, o.redirect_uri, o.state, o.scopes, u.email, c.code_hash "
               "FROM oauth_intents o LEFT JOIN oauth_consents c ON c.intent_id = o.id "
               "LEFT JOIN realm_users u ON u.realm_id = c.realm_id AND u.id = c.user_id WHERE o.id = ?")
          intent-id)))

(defn- digest [^String value]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes value StandardCharsets/US_ASCII)))

(defn- session-count [realm]
  (:n (first (it/independent-query "SELECT count(*) AS n FROM realm_sessions WHERE realm_id = ?"
                                   (UUID/fromString realm)))))

(defn- insert-client!
  "Cliente gravado por SQL direto do operador, só com o piso do banco, sem o validador da CLI."
  [operator realm-id app redirect-uri]
  (let [id (UUID/randomUUID)]
    (jdbc/with-transaction [tx operator]
      (jdbc/execute! tx ["INSERT INTO application_clients (id, realm_id, application_id, redirect_uri) VALUES (?, ?, ?, ?)"
                         id realm-id (UUID/fromString app) redirect-uri])
      (jdbc/execute! tx ["INSERT INTO application_client_registrations (realm_id, application_id, client_id, correlation) VALUES (?, ?, ?, ?)"
                         realm-id (UUID/fromString app) id (UUID/randomUUID)]))
    (str id)))

(deftest oversized-authorization-post-stops-before-dispatch
  (let [calls (atom 0)
        counted (fn [& _] (swap! calls inc) {:outcome :local})
        app (server/handler nil origin true)
        path "/realms/00000000-0000-4000-8000-000000000001/authorize/00000000-0000-4000-8000-000000000002/"
        post (fn [action fields proof]
               (let [body (str/join "&" (for [[key value] (assoc fields "proof" proof)]
                                          (str (encoded key) "=" (encoded value))))]
                 (invoke app {:request-method :post
                              :uri (str path action)
                              :headers {"host" "idp.example.test" "origin" origin "cookie" "idp_oauth=synthetic"
                                        "content-type" "application/x-www-form-urlencoded"}
                              :body (ByteArrayInputStream. (.getBytes ^String body StandardCharsets/UTF_8))})))]
    (with-redefs [authorization/decide! counted
                  authorization/login! counted]
      (doseq [[action fields] [["decision" {"decision" "allow"}]
                               ["login" {"email" "a@example.test" "password" "synthetic"}]]]
        (let [before @calls
              fits (post action fields "p")
              reached (- @calls before)
              too-big (post action fields (apply str (repeat 8192 "p")))]
          ;; Controle positivo: o mesmo pedido, abaixo do limite, chega uma vez ao caso de uso.
          (holds (= 1 reached))
          (holds (local? fits))
          (holds (= 413 (:status too-big)))
          (holds (nil? (get-in too-big [:headers "location"])))
          (holds (= 1 (- @calls before))))))))

(deftest oauth-ring-renders-real-views-and-keeps-independent-intents
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm email password tokens lena-client tutor-client]} (fixture! admin-ds runtime-ds)
          sessions-before (session-count realm)
          app (server/handler runtime-ds origin true)
          state-a "  lena + literal  "
          state-b "  tutor + literal  "
          lena (open! app realm lena-client lena-redirect {"state" state-a})
          tutor (open! app realm tutor-client tutor-redirect {"state" state-b})
          tutor-login (internal-get app realm tutor {:cookie (:cookie tutor)} "different-host.invalid")
          lena-login (internal-get app realm lena {:cookie (:cookie lena)} "different-host.invalid")
          lena-proof (proof-from lena-login)
          tutor-proof (proof-from tutor-login)
          swapped (post-form app realm lena {"email" email "password" password "proof" tutor-proof}
                             (:cookie lena) nil origin "untrusted-host.invalid")
          valid-login (post-form app realm lena {"email" email "password" password "proof" lena-proof}
                                 (:cookie lena) nil origin "untrusted-host.invalid")
          session (second (re-find #"(?:^|; )idp_session_[0-9a-f-]+=([^;]+)" (get-in valid-login [:headers "set-cookie"])))]
      (testing "independent cookies survive reverse GET order and real show! renders allowlisted consent data"
        (holds (= 303 (get-in lena [:response :status])))
        (holds (= 303 (get-in tutor [:response :status])))
        (holds (not= (:intent-id lena) (:intent-id tutor)))
        (holds (not= (:cookie lena) (:cookie tutor)))
        (holds (= "no-store" (get-in lena [:response :headers "cache-control"])))
        (holds (= "no-referrer" (get-in lena [:response :headers "referrer-policy"])))
        (holds (str/includes? (get-in lena [:response :headers "set-cookie"]) (str "Path=/realms/" realm "/authorize/" (:intent-id lena))))
        (holds (not (str/includes? (:body lena-login) "<script")))
        (holds (not (str/includes? (:body tutor-login) "<script")))
        (holds (local? swapped))
        (holds (= 303 (:status valid-login)))
        (holds (some? session))
        (holds (= (:path lena) (get-in valid-login [:headers "location"]))))
      (let [ambiguous-cookie-get (internal-get app realm tutor {:cookie (:cookie tutor) :session session :duplicate-cookie? true} "idp.example.test")
            ambiguous-session-get (repeated-session-get app realm tutor (:cookie tutor) session)
            tutor-consent (internal-get app realm tutor {:cookie (:cookie tutor) :session session} "changed-host.invalid")
            lena-consent (internal-get app realm lena {:cookie (:cookie lena) :session session} "changed-host.invalid")
            lena-consent-proof (proof-from lena-consent)
            tutor-consent-proof (proof-from tutor-consent)
            lena-pending (pending lena)
            tutor-pending (pending tutor)
            ;; Outra sessão válida do mesmo titular, depois da tela: a prova não vale para ela.
            other-session (post-form app realm lena {"decision" "allow" "proof" lena-consent-proof}
                                     (:cookie lena) (first tokens) origin "changed-host.invalid")
            cross-proof (post-form app realm lena {"decision" "allow" "proof" tutor-consent-proof}
                                   (:cookie lena) session origin "changed-host.invalid")
            duplicate-proof (invoke app {:request-method :post
                                         :uri (str (:path lena) "/decision")
                                         :headers {"host" "idp.example.test" "origin" origin
                                                   "content-type" "application/x-www-form-urlencoded"
                                                   "cookie" (str "idp_oauth=" (:cookie lena) "; idp_session_" realm "=" session)}
                                         :body (ByteArrayInputStream. (.getBytes (str "decision=allow&proof=" (encoded lena-consent-proof)
                                                                                      "&proof=" (encoded lena-consent-proof)) StandardCharsets/UTF_8))})
            lena-untouched (decided lena)
            tutor-untouched (decided tutor)
            approved (post-form app realm lena {"decision" "allow" "proof" lena-consent-proof}
                                (:cookie lena) session origin "changed-host.invalid")
            denied (post-form app realm tutor {"decision" "deny" "proof" tutor-consent-proof}
                              (:cookie tutor) session origin "changed-host.invalid")
            approval-location (get-in approved [:headers "location"])
            denial-location (get-in denied [:headers "location"])
            approval-query (decoded-query approval-location)
            denial-query (decoded-query denial-location)
            approval-raw-query (or (some-> approval-location (str/split #"\?" 2) second) "")
            denial-raw-query (or (some-> denial-location (str/split #"\?" 2) second) "")
            lena-body (:body lena-consent)
            tutor-body (:body tutor-consent)]
        (testing "the same logged-in session shows distinct registered consent details without another login"
          (holds (local? ambiguous-cookie-get))
          (holds (local? ambiguous-session-get))
          (holds (nil? (get-in lena-consent [:headers "set-cookie"])))
          (holds (nil? (get-in tutor-consent [:headers "set-cookie"])))
          (holds (not (str/includes? tutor-body "name=\"password\"")))
          (holds (str/includes? (get-in lena-consent [:headers "content-security-policy"])
                                "form-action 'self' https://lena.example.test;"))
          (holds (str/includes? (get-in tutor-consent [:headers "content-security-policy"])
                                "form-action 'self' https://tutor.example.test;"))
          (holds (some? lena-consent-proof))
          (holds (some? tutor-consent-proof))
          (doseq [body [lena-body tutor-body]
                  field [email "pedidos" "hml" audience "pedidos:ler" "pedidos:escrever"]]
            (holds (str/includes? body field)))
          (holds (str/includes? lena-body "Aplicação Lena"))
          (holds (str/includes? lena-body lena-client))
          (holds (str/includes? tutor-body "Aplicação Tutor"))
          (holds (str/includes? tutor-body tutor-client))
          (holds (str/includes? lena-body "identificação da conta (openid)"))
          (holds (not (str/includes? lena-body "<li>openid</li>")))
          (holds (not (re-find #"(?i)state|nonce|challenge" lena-body)))
          (holds (not (str/includes? lena-body "name=\"csrf\"")))
          (holds (not (str/includes? lena-body "name=\"password\"")))
          (holds (not (str/includes? lena-body "<script"))))
        (testing "cada tela mostra exatamente o que o banco guarda para aquele pedido"
          (holds (= (expected-screen lena-pending) (screen lena-consent)))
          (holds (= (expected-screen tutor-pending) (screen tutor-consent)))
          (holds (= ["consent" nil lena-redirect email "Aplicação Lena" lena-client]
                    (-> ((juxt :step :decision :redirect_uri :email :application_name) lena-pending)
                        (conj (str (:client_id lena-pending))))))
          (holds (= ["consent" nil tutor-redirect email "Aplicação Tutor" tutor-client]
                    (-> ((juxt :step :decision :redirect_uri :email :application_name) tutor-pending)
                        (conj (str (:client_id tutor-pending)))))))
        (testing "crossed proof fails; approval and refusal return their own state and issuer with original query"
          (holds (local? other-session))
          (holds (local? cross-proof))
          (holds (local? duplicate-proof))
          (holds (= [nil nil] [(:decision lena-untouched) (:code_hash lena-untouched)]))
          (holds (= [nil nil] [(:decision tutor-untouched) (:code_hash tutor-untouched)]))
          (holds (= 303 (:status approved)))
          (holds (= 303 (:status denied)))
          (holds (str/starts-with? (str approval-location) (str lena-redirect "&code=")))
          (holds (str/starts-with? (str denial-location) (str tutor-redirect "&error=access_denied&")))
          (holds (= "1" (get approval-query "keep")))
          (holds (str/starts-with? approval-raw-query "keep=1&"))
          (holds (= state-a (get approval-query "state")))
          (holds (= (str origin "/realms/" realm) (get approval-query "iss")))
          (holds (some? (get approval-query "code")))
          (holds (= "1" (get denial-query "keep")))
          (holds (str/starts-with? denial-raw-query "keep=1&"))
          (holds (= state-b (get denial-query "state")))
          (holds (= (str origin "/realms/" realm) (get denial-query "iss")))
          (holds (= "access_denied" (get denial-query "error")))
          (holds (nil? (get denial-query "code")))
          (holds (= "no-store" (get-in approved [:headers "cache-control"])))
          (holds (= "no-referrer" (get-in approved [:headers "referrer-policy"])))
          (holds (= "no-store" (get-in denied [:headers "cache-control"])))
          (holds (= "no-referrer" (get-in denied [:headers "referrer-policy"]))))
        (testing "o banco guarda a decisão do que foi mostrado, sem novo login"
          (let [lena-row (decided lena)
                tutor-row (decided tutor)]
            (holds (= "approved" (:decision lena-row)))
            (holds (= email (:email lena-row)))
            (holds (Arrays/equals (digest (str (get approval-query "code"))) ^bytes (:code_hash lena-row)))
            (holds (= "denied" (:decision tutor-row)))
            (holds (nil? (:code_hash tutor-row)))
            (doseq [[before after state-sent] [[lena-pending lena-row state-a] [tutor-pending tutor-row state-b]]]
              (holds (= [(:client_id before) (:redirect_uri before) (scope-set before) state-sent]
                        [(:client_id after) (:redirect_uri after) (scope-set after) (:state after)]))))
          ;; As duas da fixture e a única aberta pelo login deste teste.
          (holds (= (+ sessions-before 1) (session-count realm))))
        (testing "duplicate cookie, duplicate proof, and replays cannot produce another destination"
          (let [replay-approve (post-form app realm lena {"decision" "allow" "proof" lena-consent-proof}
                                          (:cookie lena) session origin "idp.example.test")
                replay-deny (post-form app realm tutor {"decision" "deny" "proof" tutor-consent-proof}
                                       (:cookie tutor) session origin "idp.example.test")]
            (holds (local? replay-approve))
            (holds (local? replay-deny))))))))

(deftest oauth-ring-rejects-untrusted-request-shapes
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm lena-client]} (fixture! admin-ds runtime-ds)
          app (server/handler runtime-ds origin true)
          common-login (invoke app {:request-method :get :uri (str "/realms/" realm "/login") :headers {"host" "idp.example.test"}})
          intent (open! app realm lena-client lena-redirect nil)
          login (internal-get app realm intent {:cookie (:cookie intent)} "idp.example.test")
          proof (proof-from login)
          no-origin (post-form app realm intent {"email" "unused@example.test" "password" "synthetic" "proof" proof}
                               (:cookie intent) nil nil "idp.example.test")
          repeated-query (invoke app (assoc (start-request realm lena-client lena-redirect nil) :query-string
                                            (str (query-string lena-client lena-redirect nil) "&client_id=" lena-client)))
          bad-pkce (invoke app (start-request realm lena-client lena-redirect {"code_challenge_method" "plain"}))
          bad-redirect (invoke app (start-request realm lena-client "https://other.example.test/callback" nil))
          wrong-content-type (invoke app {:request-method :post
                                          :uri (str (:path intent) "/login")
                                          :headers {"host" "idp.example.test" "origin" origin
                                                    "content-type" "application/x-www-form-urlencoded-extra"
                                                    "cookie" (str "idp_oauth=" (:cookie intent))}
                                          :body (ByteArrayInputStream. (.getBytes "email=a&password=b&proof=c" StandardCharsets/UTF_8))})]
      (holds (= 200 (:status common-login)))
      (holds (str/includes? (:body common-login) "src=\"/assets/login.js\""))
      (holds (= "no-referrer" (get-in common-login [:headers "referrer-policy"])))
      (holds (local? no-origin))
      (holds (local? repeated-query))
      (holds (= 303 (:status bad-pkce)))
      (holds (str/starts-with? (get-in bad-pkce [:headers "location"]) (str lena-redirect "&error=invalid_request&")))
      (holds (nil? (get-in bad-pkce [:headers "set-cookie"])))
      (let [query (decoded-query (get-in bad-pkce [:headers "location"]))]
        (holds (= "state synthetic" (get query "state")))
        (holds (= (str origin "/realms/" realm) (get query "iss")))
        (holds (nil? (get query "code"))))
      (holds (local? bad-redirect))
      (holds (local? wrong-content-type)))))

(deftest a-destination-the-sql-floor-accepts-and-the-edge-refuses-gets-no-location
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              operator (d/connect "OPERATOR")]
    (let [{:keys [realm-id realm lena-app]} (fixture! admin-ds runtime-ds)
          app (server/handler runtime-ds origin true)
          ;; Sem PKCE um destino aceito recebe o erro por 303: só a redirect_uri separa os casos abaixo.
          attempt (fn [uri]
                    (let [client (insert-client! operator realm-id lena-app uri)]
                      (invoke app (start-request realm client uri
                                                 {"code_challenge" nil "code_challenge_method" nil}))))]
      (let [accepted (attempt "https://floor.example.test/callback?ok=%41")]
        (holds (= 303 (:status accepted)))
        (holds (str/starts-with? (get-in accepted [:headers "location"])
                                 "https://floor.example.test/callback?ok=%41&error=invalid_request&")))
      (doseq [refused ["https://floor.example.test/%zz" "https://floor.example.test/callback?code=fixo"]]
        (holds (local? (attempt refused)))))))

;; --- recusas antes do caso de uso -------------------------------------------

(defn- send!
  "Como invoke, com o corpo em texto: devolve a resposta e o log. Exceção que escape vira :raised, sem a mensagem."
  [app {:keys [body] :as request}]
  (let [writer (StringWriter.)
        response (binding [*out* writer]
                   (try
                     (app (cond-> request
                            body (assoc :body (ByteArrayInputStream. (.getBytes ^String body StandardCharsets/UTF_8)))))
                     (catch Exception _ {:status :raised :headers {} :body ""})))]
    (assoc response :log (str writer))))

(defn- cookie-header [realm cookie session]
  (str "idp_oauth=" cookie (when session (str "; idp_session_" realm "=" session))))

(defn- form-request [path fields cookies]
  {:request-method :post
   :uri path
   :headers {"host" "idp.example.test" "origin" origin "content-type" "application/x-www-form-urlencoded"
             "cookie" cookies}
   :body (str/join "&" (for [[key value] fields] (str (encoded key) "=" (encoded value))))})

(defn- spoils
  "Um defeito por vez sobre um POST que, sem ele, seria aceito."
  [realm]
  (let [content-type (fn [value] #(assoc-in % [:headers "content-type"] value))
        appended (fn [tail] #(update % :body str tail))
        cookies (fn [tail] #(update-in % [:headers "cookie"] str tail))]
    [["sem Origin" #(update % :headers dissoc "origin")]
     ["tipo inválido" (content-type "application/x-www-form-urlencoded-extra")]
     ["charset desconhecido" (content-type "application/x-www-form-urlencoded; charset=sintetico-inexistente")]
     ["aspa só no início" (content-type "application/x-www-form-urlencoded; charset=\"utf-8")]
     ["aspa só no fim" (content-type "application/x-www-form-urlencoded; charset=utf-8\"")]
     ["query malformada na rota interna" #(assoc % :query-string "a=%zz")]
     ["prova certa e segunda inválida" (appended "&proof=%zz")]
     ["campo a mais com percent inválido" (appended "&extra=%zz")]
     ["campo a mais com UTF-8 inválido" (appended "&extra=%ff")]
     ["nome repetido depois de decodificar" (appended "&pr%6Fof=x")]
     ["campo a mais vazio" (appended "&extra=")]
     ["trecho vazio" (appended "&")]
     ["trecho sem sinal de igual" (appended "&extra")]
     ["intenção repetida atrás de cookie auxiliar" (cookies "; aux=1,idp_oauth=outro")]
     ["sessão repetida atrás de cookie auxiliar" (cookies (str "; aux=1,idp_session_" realm "=outra"))]
     ["intenção sem sinal de igual" (cookies "; idp_oauth")]
     ["sessão sem sinal de igual" (cookies (str "; idp_session_" realm))]]))

(deftest internal-routes-refuse-before-any-use-case
  (let [calls (atom [])
        sentinel (str "SENTINELA-" (UUID/randomUUID))
        realm "00000000-0000-4000-8000-000000000001"
        path (str "/realms/" realm "/authorize/00000000-0000-4000-8000-000000000002")
        app (server/handler nil origin true)
        cookies (cookie-header realm sentinel sentinel)]
    (with-redefs [authorization/show! (fn [& _] (swap! calls conj :show) {:outcome :local})
                  authorization/login! (fn [_ _ browser email password & _]
                                         (swap! calls conj [:login (:proof browser) email (String. ^chars password)])
                                         {:outcome :local})
                  authorization/decide! (fn [_ _ _ browser decision]
                                          (swap! calls conj [:decide (:proof browser) decision])
                                          {:outcome :local})]
      (doseq [[action fields expected]
              [["login" {"email" "a+b@example.test" "password" (str sentinel " é+&=%") "proof" sentinel}
                [:login sentinel "a+b@example.test" (str sentinel " é+&=%")]]
               ["decision" {"decision" "allow" "proof" sentinel} [:decide sentinel "allow"]]]]
        (let [request (form-request (str path "/" action) fields cookies)]
          (testing "controle positivo: os campos chegam uma vez, decodificados uma única vez"
            (doseq [content-type ["application/x-www-form-urlencoded"
                                  "application/x-www-form-urlencoded; charset=UTF-8"
                                  "application/x-www-form-urlencoded;charset=\"utf-8\""]]
              (reset! calls [])
              (let [response (send! app (assoc-in request [:headers "content-type"] content-type))]
                (holds (local? response))
                (holds (= [expected] @calls))
                (holds (str/includes? (:log response) "http_request"))
                (holds (not (str/includes? (:log response) sentinel))))))
          (doseq [[label spoil] (spoils realm)]
            (testing (str action ": " label)
              (reset! calls [])
              (let [response (send! app (spoil request))]
                (holds (local? response))
                (holds (= [] @calls))
                (holds (not (str/includes? (str (:log response) (:body response)) sentinel))))))))
      (testing "GET interno: cookie combinado e query não chegam ao caso de uso nem levantam exceção"
        (let [request {:request-method :get :uri path :headers {"host" "idp.example.test" "cookie" cookies}}]
          (reset! calls [])
          (holds (local? (send! app request)))
          (holds (= [:show] @calls))
          (doseq [refused [(assoc-in request [:headers "cookie"] "idp_oauth=a,aux=1")
                           (assoc-in request [:headers "cookie"] (str cookies "; aux=1,idp_oauth=outro"))
                           (assoc-in request [:headers "cookie"]
                                     (str cookies "; aux=1,idp_session_" realm "=outra"))
                           (assoc-in request [:headers "cookie"] (str cookies "; idp_oauth"))
                           (assoc-in request [:headers "cookie"] (str cookies "; idp_session_" realm))
                           (-> request
                               (assoc :query-string "a=%zz")
                               (assoc-in [:headers "content-type"] "text/plain; charset=sintetico-inexistente"))]]
            (reset! calls [])
            (let [response (send! app refused)]
              (holds (local? response))
              (holds (= [] @calls))))))
      (testing "uma falha do caso de uso não leva o corpo ao log nem à resposta"
        (with-redefs [authorization/decide! (fn [& _] (throw (ex-info sentinel {:proof sentinel})))]
          (let [response (send! app (form-request (str path "/decision") {"decision" "allow" "proof" sentinel}
                                                  cookies))]
            (holds (contains? #{500 503} (:status response)))
            (holds (str/includes? (:log response) "correlation"))
            (holds (not (str/includes? (str (:log response) (:body response)) sentinel)))))))))

(deftest an-outdated-approval-goes-back-to-the-request-own-get
  (let [calls (atom 0)
        outcome (atom nil)
        realm "00000000-0000-4000-8000-000000000001"
        path (str "/realms/" realm "/authorize/00000000-0000-4000-8000-000000000002")
        app (server/handler nil origin true)
        post (fn [fields]
               (send! app (form-request (str path "/decision") fields (cookie-header realm "synthetic" "synthetic"))))
        fields {"decision" "allow" "proof" "prova-sintetica"}]
    (with-redefs [authorization/decide! (fn [& _] (swap! calls inc) @outcome)]
      (testing "o Location é só o caminho do pedido, mesmo que o resultado traga mais"
        (reset! outcome {:outcome :consent-changed :location "https://outro.example.test/cb" :code "codigo-sintetico"
                         :proof "prova-nova-sintetica"})
        (let [response (post fields)]
          (holds (= 303 (:status response)))
          (holds (= {"location" path "cache-control" "no-store" "referrer-policy" "no-referrer"}
                    (select-keys (:headers response) ["location" "cache-control" "referrer-policy" "set-cookie"])))
          (holds (= "" (:body response)))))
      (testing "a marca mandada pelo navegador não chega ao caso de uso"
        (let [before @calls]
          (holds (local? (post (assoc fields "consent_changed" "1"))))
          (holds (= before @calls))))
      (testing "recusa local continua sem Location"
        (reset! outcome {:outcome :local :reason :consent-changed})
        (holds (local? (post fields))))
      (testing "o retorno ao cliente continua saindo do resultado"
        (reset! outcome {:outcome :redirect :location "https://app.example.test/cb?error=access_denied"})
        (let [response (post (assoc fields "decision" "deny"))]
          (holds (= 303 (:status response)))
          (holds (= "https://app.example.test/cb?error=access_denied" (get-in response [:headers "location"]))))))))

(defn- login-attempts [realm-id]
  (:n (first (it/independent-query "SELECT COALESCE(sum(attempts), 0) AS n FROM login_attempts WHERE realm_id = ?"
                                   realm-id))))

(defn- session-from [response realm]
  (second (re-find (re-pattern (str "idp_session_" realm "=([^;]+)")) (str (get-in response [:headers "set-cookie"])))))

(deftest a-refused-request-keeps-the-previous-proof
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm realm-id email password lena-client]} (fixture! admin-ds runtime-ds)
          app (server/handler runtime-ds origin true)
          ;; A conta admite cinco tentativas por janela; zerar entre os casos também mede quem chegou à senha.
          reset-attempts! #(it/independent-query "DELETE FROM login_attempts WHERE realm_id = ?" realm-id)
          prepared (fn [session]
                     (let [intent (open! app realm lena-client lena-redirect nil)
                           screen-get {:request-method :get
                                       :uri (:path intent)
                                       :headers {"host" "idp.example.test"
                                                 "cookie" (cookie-header realm (:cookie intent) session)}}]
                       {:intent intent :screen-get screen-get :proof (proof-from (send! app screen-get))}))
          hidden-gets (fn [screen-get]
                        (for [tail ["; aux=1,idp_oauth=outro" (str "; aux=1,idp_session_" realm "=outra")
                                    "; idp_oauth" (str "; idp_session_" realm)]]
                          (update-in screen-get [:headers "cookie"] str tail)))
          login (fn [{:keys [intent proof]}]
                  (form-request (str (:path intent) "/login") {"email" email "password" password "proof" proof}
                                (cookie-header realm (:cookie intent) nil)))
          session (do (reset-attempts!)
                      (session-from (send! app (login (prepared nil))) realm))
          decision (fn [{:keys [intent proof]}]
                     (form-request (str (:path intent) "/decision") {"decision" "allow" "proof" proof}
                                   (cookie-header realm (:cookie intent) session)))]
      (holds (some? session))
      (doseq [[label spoil] (spoils realm)]
        (testing (str "login: " label)
          (reset-attempts!)
          (let [screen (prepared nil)
                request (login screen)
                refused (send! app (spoil request))
                untouched (login-attempts realm-id)
                accepted (send! app request)
                replay (send! app request)]
            (holds (some? (:proof screen)))
            (holds (local? refused))
            (holds (= 0 untouched))
            (holds (= 303 (:status accepted)))
            (holds (some? (session-from accepted realm)))
            (holds (local? replay))
            (holds (= 1 (login-attempts realm-id))))))
      (doseq [[label spoil] (spoils realm)]
        (testing (str "decisão: " label)
          (let [screen (prepared session)
                request (decision screen)
                refused (send! app (spoil request))
                untouched (decided (:intent screen))
                accepted (send! app request)
                replay (send! app request)]
            (holds (some? (:proof screen)))
            (holds (local? refused))
            (holds (= [nil nil] [(:decision untouched) (:code_hash untouched)]))
            (holds (= 303 (:status accepted)))
            (holds (str/starts-with? (str (get-in accepted [:headers "location"])) (str lena-redirect "&code=")))
            (holds (local? replay)))))
      (testing "GET com cookie combinado ou sem sinal de igual não emite prova nova: a anterior ainda vale uma vez"
        (reset-attempts!)
        (let [screen (prepared nil)]
          (doseq [hidden (hidden-gets (:screen-get screen))]
            (holds (local? (send! app hidden))))
          (holds (= 303 (:status (send! app (login screen)))))
          (holds (local? (send! app (login screen)))))
        (let [screen (prepared session)]
          (doseq [hidden (hidden-gets (:screen-get screen))]
            (holds (local? (send! app hidden))))
          (holds (= 303 (:status (send! app (decision screen)))))
          (holds (local? (send! app (decision screen)))))))))

;; --- do código emitido pela rota ao resgate ---------------------------------

;; Par do apêndice B da RFC 7636, o mesmo de oauth_redemption_test; challenge é o que query-string envia.
(def ^:private verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

(defn- redeem! [runtime-ds realm-id grant]
  (jdbc/with-transaction [tx runtime-ds {:isolation :read-committed}]
    (redemption/redeem! tx realm-id grant)))

(defn- revocations
  "Um booleano por resgate da intenção: se está revogado."
  [intent-id]
  (mapv (comp some? :revoked_at)
        (it/independent-query "SELECT revoked_at FROM oauth_redemptions WHERE intent_id = ?" intent-id)))

(defn- live-sessions [realm-id session]
  (:n (first (it/independent-query
              "SELECT count(*) AS n FROM realm_sessions WHERE realm_id = ? AND token_hash = ? AND idle_expires_at > now()"
              realm-id (it/token-hash session)))))

(deftest the-code-of-the-decision-route-is-redeemed-once-and-a-replay-revokes-it
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (let [{:keys [realm realm-id user-id tokens lena-client]} (fixture! admin-ds runtime-ds)
            app (server/handler runtime-ds origin true)
            session (first tokens)
            consent-of (fn [intent]
                         (internal-get app realm intent {:cookie (:cookie intent) :session session} "idp.example.test"))
            intent (open! app realm lena-client lena-redirect nil)
            approved (post-form app realm intent {"decision" "allow" "proof" (proof-from (consent-of intent))}
                                (:cookie intent) session origin "idp.example.test")
            grant {:client-id (UUID/fromString lena-client) :redirect-uri lena-redirect
                   :code (get (decoded-query (get-in approved [:headers "location"])) "code")
                   :code-verifier verifier :resource nil}
            first-use (redeem! runtime-ds realm-id grant)]
        (holds (= 303 (:status approved)))
        (holds (= [:ok user-id (:intent-id intent)] ((juxt :status :sub :intent-id) first-use)))
        (holds (= [false] (revocations (:intent-id intent))))
        (holds (= {:status :invalid-grant} (redeem! runtime-ds realm-id grant)))
        (holds (= [true] (revocations (:intent-id intent))))
        (testing "a repetição revoga o resgate e preserva a sessão"
          (holds (= 1 (live-sessions realm-id session)))
          (holds (str/includes? (:body (consent-of (open! app realm lena-client lena-redirect nil)))
                                "name=\"decision\"")))))
    ;; A mensagem de uma falha do banco pode citar a linha: só a classe vai ao relatório.
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))

;; --- renovação ligada ou mudada entre a tela e a aprovação -------------------

;; Handler Ring e PostgreSQL reais, sem substituição. Dependem da função de política e das _v2 (ver o relatório) e do
;; aviso da tela de decisão. Cada afirmação leva ao relatório só o texto dela.

(def ^:private confidential-redirect "https://confidential.example.test/callback?keep=1")

(defn- confidential!
  "O fixture com um cliente confidencial na aplicação Lena, com os mesmos escopos. Sem credencial: nada troca código."
  [admin-ds runtime-ds]
  (let [{:keys [realm realm-id lena-app tokens] :as fx} (fixture! admin-ds runtime-ds)
        client (str (:id (clients/create-confidential! admin-ds realm lena-app confidential-redirect)))
        resource (:id (first (it/independent-query
                              "SELECT id FROM api_resources WHERE realm_id = ? AND audience_uri = ?"
                              realm-id audience)))
        world (assoc fx :admin-ds admin-ds :runtime-ds runtime-ds :client client :resource resource
                     :session (first tokens) :handler (server/handler runtime-ds origin true))]
    (resources/set-client-scopes! admin-ds realm lena-app client (str resource) ["pedidos:ler" "pedidos:escrever"])
    world))

(defn- with-confidential
  "Roda run sobre um fixture novo. De uma exceção só a classe vai ao relatório: a mensagem pode citar a linha."
  [run]
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)]
      (run (confidential! admin-ds runtime-ds)))
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))

(defn- latest-mark
  "A versão vigente do vínculo confidencial."
  [{:keys [realm-id client resource]}]
  (:mark (first (it/independent-query
                 (str "SELECT max(id) AS mark FROM client_scope_sets "
                      "WHERE realm_id = ? AND client_id = ? AND resource_id = ?")
                 realm-id (parse-uuid client) resource))))

(defn- set-refresh!
  "O comando de política pelo operador, sob a trava do realm. Ligar leva a marca vigente; desligar, NULL.
  true quando o comando gravou uma versão com o valor pedido."
  [{:keys [admin-ds realm-id lena-app client resource] :as world} enabled]
  (let [row (jdbc/with-transaction [tx admin-ds {:isolation :read-committed}]
              (auth/lock-realm! tx realm-id)
              (jdbc/execute-one!
               tx
               [(str "SELECT policy_status, refresh_enabled FROM idp_api.set_client_refresh("
                     "?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::boolean, ?::bigint, ?::uuid)")
                realm-id (parse-uuid lena-app) (parse-uuid client) resource enabled
                (when enabled (latest-mark world)) (UUID/randomUUID)]
               {:builder-fn rs/as-unqualified-lower-maps}))]
    (= ["ok" enabled] [(:policy_status row) (:refresh_enabled row)])))

(defn- same-scopes!
  "set-scopes com o conjunto idêntico: versão nova, mesmos escopos, renovação desligada."
  [{:keys [admin-ds realm lena-app client resource]}]
  (resources/set-client-scopes! admin-ds realm lena-app client (str resource) ["pedidos:ler" "pedidos:escrever"]))

(defn- request! [{:keys [handler realm client]}]
  (open! handler realm client confidential-redirect nil))

(defn- view [{:keys [handler realm session]} intent]
  (internal-get handler realm intent {:cookie (:cookie intent) :session session} "idp.example.test"))

(defn- answer
  ([world intent decision proof] (answer world (:handler world) origin intent decision proof))
  ([{:keys [realm session]} handler public-origin intent decision proof]
   (post-form handler realm intent {"decision" decision "proof" proof} (:cookie intent) session public-origin
              "idp.example.test")))

(defn- decision-screen? [response]
  (and (= 200 (:status response)) (some? (proof-from response))
       (str/includes? (:body response) "name=\"decision\"")))

(defn- renewal-notice? [response]
  (str/includes? (:body response) "poderá renovar o acesso a esta API"))

(defn- reshown?
  "303 para o GET do próprio pedido, sem query, cookie ou corpo."
  [intent response]
  (and (= 303 (:status response))
       (= (:path intent) (get-in response [:headers "location"]))
       (nil? (get-in response [:headers "set-cookie"]))
       (= "" (:body response))))

(defn- returned-code
  "O código de um retorno de sucesso ao cliente, com o state e o emissor esperados; senão nil."
  [{:keys [realm]} response]
  (let [location (str (get-in response [:headers "location"]))
        query (decoded-query location)]
    (when (and (= 303 (:status response))
               (str/starts-with? location (str confidential-redirect "&code="))
               (= "state synthetic" (get query "state"))
               (= (str origin "/realms/" realm) (get query "iss")))
      (get query "code"))))

(defn- proof-current?
  "A intenção ainda guarda o digest desta prova."
  [{:keys [intent-id]} proof]
  (:current (first (it/independent-query
                    "SELECT COALESCE(proof_hash = ?, FALSE) AS current FROM oauth_intents WHERE id = ?"
                    (digest proof) intent-id))))

(defn- consent-rows [{:keys [intent-id]}]
  (it/independent-query "SELECT refresh_authorized, scope_mark, code_hash FROM oauth_consents WHERE intent_id = ?"
                        intent-id))

(defn- nothing-decided? [intent]
  (and (nil? (:decision (decided intent))) (empty? (consent-rows intent))))

(defn- approved-with?
  "Um consentimento, do código devolvido, na versão vigente e com a autorização de renovação esperada."
  [world intent code renewal]
  (let [rows (consent-rows intent)
        row (first rows)]
    (and (= 1 (count rows))
         (= "approved" (:decision (decided intent)))
         (= renewal (:refresh_authorized row))
         (= (latest-mark world) (:scope_mark row))
         (MessageDigest/isEqual (digest code) (:code_hash row)))))

(deftest renewal-turned-on-before-the-approval-is-shown-again-and-recorded
  (with-confidential
    (fn [world]
      (let [intent (request! world)
            first-screen (view world intent)
            old (proof-from first-screen)]
        (testing "tela com a renovação desligada, com a prova vigente"
          (holds (decision-screen? first-screen))
          (holds (not (renewal-notice? first-screen)))
          (holds (proof-current? intent old)))
        (holds (set-refresh! world true))
        (testing "a aprovação antiga volta ao GET e a invalidação fica confirmada, sem decisão nem código"
          (holds (reshown? intent (answer world intent "allow" old)))
          (holds (false? (proof-current? intent old)))
          (holds (nothing-decided? intent)))
        (testing "a prova antiga não volta a valer, ainda antes de outro GET"
          (holds (local? (answer world intent "allow" old)))
          (holds (local? (answer world intent "deny" old)))
          (holds (nothing-decided? intent)))
        (let [second-screen (view world intent)
              proof (proof-from second-screen)]
          (testing "nova apresentação da mesma intenção, com aviso e prova nova"
            (holds (decision-screen? second-screen))
            (holds (renewal-notice? second-screen))
            (holds (not= old proof))
            (holds (local? (answer world intent "allow" old))))
          (let [approved (answer world intent "allow" proof)]
            (holds (some? (returned-code world approved)))
            (holds (approved-with? world intent (returned-code world approved) true))))))))

(deftest simple-access-is-approved-at-once-without-renewal
  (with-confidential
    (fn [world]
      (let [intent (request! world)
            screen-response (view world intent)
            approved (answer world intent "allow" (proof-from screen-response))]
        (holds (not (renewal-notice? screen-response)))
        (holds (some? (returned-code world approved)))
        (holds (approved-with? world intent (returned-code world approved) false))))))

(deftest a-new-version-is-shown-again-even-when-the-screen-would-read-the-same
  (with-confidential
    (fn [world]
      (doseq [[label prepare! change! notice-before notice-after]
              [["mesmos escopos, renovação desligada" (fn [] true) #(do (same-scopes! world) true) false false]
               ["mesmos escopos desligam a renovação" #(set-refresh! world true) #(do (same-scopes! world) true)
                true false]
               ["desligar e religar" #(set-refresh! world true)
                #(and (set-refresh! world false) (set-refresh! world true)) true true]]]
        (testing label
          (holds (prepare!))
          (let [intent (request! world)
                before (view world intent)
                old (proof-from before)]
            (holds (= notice-before (renewal-notice? before)))
            (holds (change!))
            (holds (reshown? intent (answer world intent "allow" old)))
            (holds (false? (proof-current? intent old)))
            (holds (nothing-decided? intent))
            (let [after (view world intent)
                  approved (answer world intent "allow" (proof-from after))]
              (holds (= notice-after (renewal-notice? after)))
              (holds (some? (returned-code world approved)))
              (holds (approved-with? world intent (returned-code world approved) notice-after)))))))))

(deftest a-refusal-with-a-current-proof-is-not-shown-again-after-a-policy-change
  (with-confidential
    (fn [world]
      (let [intent (request! world)
            old (proof-from (view world intent))]
        (holds (set-refresh! world true))
        (let [refused (answer world intent "deny" old)
              location (str (get-in refused [:headers "location"]))]
          (holds (= 303 (:status refused)))
          (holds (str/starts-with? location (str confidential-redirect "&error=access_denied")))
          (holds (nil? (get (decoded-query location) "code")))
          (holds (= "denied" (:decision (decided intent))))
          (holds (empty? (consent-rows intent))))))))

(deftest lost-access-stays-local-and-keeps-the-proof-even-with-a-new-version
  (with-confidential
    (fn [{:keys [admin-ds realm lena-app user-id] :as world}]
      (let [intent (request! world)
            old (proof-from (view world intent))]
        (holds (set-refresh! world true))
        (access/revoke! admin-ds realm lena-app (str user-id))
        (testing "sem acesso, a versão nova não muda a resposta"
          (holds (local? (answer world intent "allow" old)))
          (holds (proof-current? intent old))
          (holds (nothing-decided? intent)))
        (access/grant! admin-ds realm lena-app (str user-id))
        (testing "com o acesso de volta, a mesma prova ainda pede a nova apresentação"
          (holds (reshown? intent (answer world intent "allow" old)))
          (holds (nothing-decided? intent)))))))

(deftest a-refused-destination-rolls-back-the-approval-with-renewal
  (with-confidential
    (fn [{:keys [runtime-ds] :as world}]
      (holds (set-refresh! world true))
      (let [intent (request! world)
            screen-response (view world intent)
            proof (proof-from screen-response)
            ;; Origem http: a borda não monta Location depois de o banco já ter decidido na transação.
            http-origin "http://idp.example.test"
            http-handler (server/handler runtime-ds http-origin true)
            refused (answer world http-handler http-origin intent "allow" proof)]
        (holds (renewal-notice? screen-response))
        (testing "a recusa é a da decisão, não a do formulário, e nada fica gravado"
          (holds (local? refused))
          (holds (str/includes? (:body refused) "A decisão não pôde ser confirmada."))
          (holds (proof-current? intent proof))
          (holds (nothing-decided? intent)))
        (testing "a mesma prova decide depois, com destino válido"
          (let [approved (answer world intent "allow" proof)]
            (holds (some? (returned-code world approved)))
            (holds (approved-with? world intent (returned-code world approved) true))))))))

(deftest unavailable-account-after-consumed-login-proof-stays-local
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [realm email lena-client]} (fixture! admin-ds runtime-ds)
          app (server/handler runtime-ds origin true)]
      (doseq [code [:account-unavailable :realm-unavailable]]
        (let [intent (open! app realm lena-client lena-redirect nil)
              screen (send! app {:request-method :get :uri (:path intent)
                                 :headers {"host" "idp.example.test"
                                           "cookie" (cookie-header realm (:cookie intent) nil)}})
              proof (proof-from screen)
              request (form-request (str (:path intent) "/login")
                                    {"email" email "password" "Synthetic-route-unavailable-2026" "proof" proof}
                                    (cookie-header realm (:cookie intent) nil))
              calls (atom 0)
              [first-response replay] (with-redefs [auth/login-session!
                                                    (fn [& _]
                                                      (swap! calls inc)
                                                      (throw (ex-info "unavailable" {:code code})))]
                                        [(send! app request) (send! app request)])]
          (holds (local? first-response))
          (holds (local? replay))
          (holds (= 1 @calls))
          (holds (nil? (session-from first-response realm))))))))
