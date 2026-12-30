(ns poc-idp.login-form-unit-test
  "Os dois logins pelo Ring, com e sem verificador. auth/login-session! e oauth.authorization/login! são os de verdade;
  conta, sessão, prova e as duas chamadas ao verificador são substituídas. Só dados sintéticos."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.auth :as auth]
            [poc-idp.login-verification :as verification]
            [poc-idp.oauth.authorization :as authorization]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.server.admin-endpoint :as admin-endpoint]
            [poc-idp.server.authorization-endpoint :as authorization-endpoint]
            [poc-idp.server.grants-endpoint :as grants-endpoint]
            [poc-idp.server.introspection-endpoint :as introspection-endpoint]
            [poc-idp.server.invitation-endpoint :as invitation-endpoint]
            [poc-idp.server.logout-endpoint :as logout-endpoint]
            [poc-idp.server.management-endpoint :as management-endpoint]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.recovery-endpoint :as recovery-endpoint]
            [poc-idp.server.session-endpoint :as session-endpoint]
            [poc-idp.server.token-endpoint :as token-endpoint]
            [poc-idp.server.userinfo-endpoint :as userinfo-endpoint])
  (:import [java.io ByteArrayInputStream]
           [java.sql SQLException]
           [java.time Clock Instant ZoneOffset]
           [java.util UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private realm "00000000-0000-4000-8000-000000000001")
(def ^:private intent-id "00000000-0000-4000-8000-000000000002")
(def ^:private form "application/x-www-form-urlencoded")
(def ^:private email "pessoa@example.test")
(def ^:private password "Sintetica-nao-e-senha-real")
(def ^:private code "91827364")
(def ^:private session "sessao-sintetica")
(def ^:private verifier {:datasource :verificador-sintetico :encryption-key (byte-array 32 (byte 3))})
(def ^:private clock (Clock/fixed (Instant/ofEpochMilli 1767000000000) ZoneOffset/UTC))
(def ^:private own-attempt
  {:attempt (UUID/randomUUID) :cookie-hash (byte-array 32 (byte 5)) :target-mfa-required? false})
(def ^:private mfa-attempt (assoc own-attempt :target-mfa-required? true))

(def ^:private common-path (str "/realms/" realm "/login"))
(def ^:private screen-path (str "/realms/" realm "/authorize/" intent-id))
(def ^:private oidc-path (str screen-path "/login"))

(def ^:private common-body (str "csrf=sintetico-csrf&email=pessoa%40example.test&password=" password))
(def ^:private oidc-body (str "proof=sintetica-prova&email=pessoa%40example.test&password=" password))

(def ^:private routes
  [{:label "comum" :path common-path :body common-body :cookie (str "idp_csrf_" realm "=sintetico-csrf")
    :reservation []}
   {:label "OIDC" :path oidc-path :body oidc-body :cookie "idp_oauth=sintetico-cookie"
    :reservation [[:reserve]]}])

(def ^:private authenticate [:authenticate email password])

(defn- send!
  "Faz o POST contra o handler e devolve a resposta, o log, o que foi alcançado e o que cada ponto recebeu. world liga o
  verificador e troca o resultado de uma dependência: :attempt, :refused?, :issue, :verify (funções) ou :published."
  [{:keys [path body cookie]} {:keys [headers query world]}]
  (let [reached (atom [])
        seen (atom {})
        response (atom nil)
        app (server/handler nil origin true nil nil nil (:verifier world) clock)
        account {:id (UUID/randomUUID) :realm_id (UUID/fromString realm) :session_epoch 0 :auth_epoch 0}
        log (with-redefs [realms/find-by-id (fn [& _] {:id (UUID/fromString realm) :display_name "Realm" :active true})
                          intent/reserve-login-attempt! (fn [& _]
                                                          (swap! reached conj [:reserve])
                                                          (get world :attempt own-attempt))
                          auth/authenticate-result! (fn [_ _ address ^chars secret options]
                                                      (swap! reached conj [:authenticate address (String. secret)])
                                                      (swap! seen assoc :options options)
                                                      (if (:refused? world)
                                                        {:outcome :invalid-credentials}
                                                        {:outcome :authenticated :account account}))
                          verification/verify-code! (fn [_ _ _ sent now]
                                                      (swap! reached conj [:verify sent])
                                                      (swap! seen assoc :now (now))
                                                      (if-let [verify (:verify world)]
                                                        (verify)
                                                        (when (= code sent) {:credential-id :fator :step 1})))
                          verification/publish-session! (fn [_ _ _ _ _ binding]
                                                          (swap! reached conj [:publish])
                                                          (swap! seen assoc :binding binding)
                                                          (get world :published true))]
              (with-redefs-fn {#'auth/issue-login-session! (fn [_ _ _ _ bind!]
                                                             (swap! reached conj [:issue])
                                                             (swap! seen assoc :bind! bind!)
                                                             (if-let [issue (:issue world)]
                                                               (issue)
                                                               {:session session}))}
                #(with-out-str
                   (reset! response
                           (app {:request-method :post
                                 :uri path
                                 :query-string query
                                 :headers (merge {"origin" origin "content-type" form "cookie" cookie} headers)
                                 :body (ByteArrayInputStream. (.getBytes ^String body "ISO-8859-1"))})))))]
    {:response @response :log log :reached @reached :seen @seen}))

(defn- visible [{:keys [response]}]
  (update response :headers dissoc "x-correlation-id"))

(defn- with-tail [route tail]
  (update route :body str tail))

(defn- session-cookie? [{:keys [response]}]
  (str/includes? (str (get-in response [:headers "set-cookie"])) "idp_session_"))

(defn- clean?
  "Nem senha, código, e-mail, prova ou CSRF saem no log ou na resposta."
  [{:keys [response log]}]
  (not-any? #(str/includes? (str log (:body response) (:headers response)) %)
            [password code email "pessoa%40" "sintetica-prova" "sintetico-csrf"]))

(defn- wrong-password [route]
  (visible (send! route {:world {:refused? true}})))

(def ^:private non-codes
  "Valores presentes e não vazios que o verificador não aceita, todos sobre a senha certa."
  ["&totp=000000" "&totp=12345" "&totp=abcdefgh" "&totp=+" "&totp=%20" (str "&totp=+" code) (str "&totp=" code "%0A")
   "&totp=%00" (str "&totp=" (apply str (repeat 2000 "9"))) "&totp=%C3%A9"])

(deftest without-a-code-the-password-login-is-unchanged
  (doseq [{:keys [label reservation] :as route} routes
          tail ["" "&totp=" "&%74otp="]
          content-type [form (str form "; charset=UTF-8") (str form ";charset=\"utf-8\"")]
          world [{} {:verifier verifier}]]
    (let [result (send! (with-tail route tail) {:headers {"content-type" content-type} :world world})]
      (testing (str label " " (pr-str tail) " " content-type " " (boolean (:verifier world)))
        (is (= 303 (:status (:response result))))
        (is (session-cookie? result))
        (is (= (conj reservation authenticate [:issue]) (:reached result)) "o fator não é consultado")
        (is (= {:rehash? true} (get-in result [:seen :options])))
        (is (clean? result))))))

(deftest without-a-verifier-a-code-consults-neither-password-nor-factor
  (doseq [{:keys [label reservation] :as route} routes
          tail (conj non-codes (str "&totp=" code) (str "&%74%6F%74%70=" code))]
    (let [result (send! (with-tail route tail) {})]
      (testing (str label " " (subs tail 0 (min 40 (count tail))))
        (is (= reservation (:reached result)))
        (is (not (session-cookie? result)))
        (is (= (wrong-password route) (visible result)) "a resposta é a da senha errada")
        (is (clean? result))))))

(deftest with-a-verifier-any-other-value-never-becomes-a-password-login
  (doseq [{:keys [label reservation] :as route} routes
          tail non-codes]
    (let [result (send! (with-tail route tail) {:world {:verifier verifier}})]
      (testing (str label " " (subs tail 0 (min 40 (count tail))))
        (is (= (conj reservation authenticate) (vec (butlast (:reached result)))))
        (is (= :verify (first (last (:reached result)))) "o fator recusa; não há sessão por senha nem publicação")
        (is (= {:rehash? false} (get-in result [:seen :options])))
        (is (not (session-cookie? result)))
        (is (= (wrong-password route) (visible result)))
        (is (clean? result))))))

(deftest a-wrong-password-never-challenges-the-factor
  (doseq [{:keys [label reservation] :as route} routes]
    (let [result (send! (with-tail route (str "&totp=" code)) {:world {:verifier verifier :refused? true}})]
      (testing label
        (is (= (conj reservation authenticate) (:reached result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest with-a-verifier-the-code-publishes-once-and-binds-only-the-oidc-login
  (doseq [{:keys [label reservation] :as route} routes
          attempt [own-attempt mfa-attempt]]
    (let [result (send! (with-tail route (str "&totp=" code)) {:world {:verifier verifier :attempt attempt}})
          binding (get-in result [:seen :binding])]
      (testing (str label " " (:target-mfa-required? attempt))
        (is (= 303 (:status (:response result))))
        (is (session-cookie? result))
        (is (= (conj reservation authenticate [:verify code] [:publish]) (:reached result)))
        (is (= (.millis ^Clock clock) (get-in result [:seen :now])) "o relógio é o entregue ao handler")
        (if (= "OIDC" label)
          (do (is (= #{:intent-id :cookie-hash :attempt} (set (keys binding))))
              (is (= [(UUID/fromString intent-id) (:attempt attempt)] ((juxt :intent-id :attempt) binding)))
              (is (true? (identical? (:cookie-hash attempt) (:cookie-hash binding))) "o digest é o da reserva"))
          (is (nil? binding)))
        (is (clean? result))))))

(deftest the-password-bind-goes-only-with-the-oidc-login
  (doseq [{:keys [label] :as route} routes]
    (testing label
      (is (= (= "OIDC" label)
             (fn? (get-in (send! route {:world {:attempt own-attempt}}) [:seen :bind!])))))))

(deftest a-required-factor-without-a-code-refuses-before-the-password
  (let [oidc (second routes)]
    (doseq [tail ["" "&totp=" "&%74otp="]
            world [{} {:verifier verifier}]]
      (let [result (send! (with-tail oidc tail) {:world (assoc world :attempt mfa-attempt)})]
        (testing (str (pr-str tail) " " (boolean (:verifier world)))
          (is (= [[:reserve]] (:reached result)) "nem senha, nem sessão, nem fator")
          (is (not (session-cookie? result)))
          (is (= (wrong-password oidc) (visible result)) "a resposta é a da senha errada")
          (is (clean? result)))))
    (testing "com código e sem verificador, também nada é alcançado"
      (let [result (send! (with-tail oidc (str "&totp=" code)) {:world {:attempt mfa-attempt}})]
        (is (= [[:reserve]] (:reached result)))
        (is (not (session-cookie? result)))))))

(deftest a-refused-or-incomplete-reservation-never-reaches-the-credential
  (let [oidc (second routes)]
    (doseq [attempt [nil {} {:attempt nil} (assoc own-attempt :attempt nil) (assoc own-attempt :attempt "texto")
                     (dissoc own-attempt :cookie-hash) (assoc own-attempt :cookie-hash (byte-array 31))
                     (dissoc own-attempt :target-mfa-required?) (assoc own-attempt :target-mfa-required? "false")]
            tail ["" (str "&totp=" code)]
            world [{} {:verifier verifier}]]
      (let [result (send! (with-tail oidc tail) {:world (assoc world :attempt attempt)})]
        (is (= [[:reserve]] (:reached result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest the-factor-refusal-and-the-lost-publication-are-the-common-refusal
  (doseq [{:keys [label] :as route} routes
          world [{:verify (constantly nil)} {:published false}]]
    (let [result (send! (with-tail route (str "&totp=" code)) {:world (assoc world :verifier verifier)})]
      (testing (str label " " (keys world))
        (is (= (wrong-password route) (visible result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest factor-unavailability-is-a-503-without-data-or-cause
  (doseq [{:keys [label] :as route} routes
          factor-code [:factor-unreadable :mfa-configuration]]
    (let [sentinel "SENTINELA-FATOR"
          failure #(throw (ex-info sentinel {:code factor-code :reason sentinel} (RuntimeException. sentinel)))
          result (send! (with-tail route (str "&totp=" code)) {:world {:verifier verifier :verify failure}})
          lines (mapv json/read-str (remove str/blank? (str/split-lines (:log result))))]
      (testing (str label " " factor-code)
        (is (= 503 (:status (:response result))))
        (is (= "Serviço temporariamente indisponível." (:body (:response result))))
        (is (= ["http_request"] (mapv #(get % "event") lines)) "nenhum evento leva a causa")
        (is (not (str/includes? (str (:log result) (:response result)) sentinel)))
        (is (not (str/includes? (:log result) (name factor-code))))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest the-common-and-the-oidc-refusals-keep-their-own-shape
  (let [[common oidc] (map wrong-password routes)]
    (is (= 401 (:status common)))
    (is (str/includes? (:body common) "E-mail ou senha inválidos."))
    (is (= 200 (:status oidc)))
    (is (str/includes? (:body oidc) "A solicitação não pôde ser validada. Atualize a página e tente novamente."))
    (doseq [response [common oidc]]
      (is (nil? (get-in response [:headers "location"])))
      (is (nil? (get-in response [:headers "set-cookie"]))))))

(deftest the-account-state-does-not-change-the-refusal
  (doseq [{:keys [label] :as route} routes
          state (cond-> [:account-unavailable :realm-unavailable]
                  (= "OIDC" label) (conj :login-attempt-superseded))]
    (let [result (send! route {:world {:issue #(throw (ex-info "sintética" {:code state}))}})]
      (testing (str label " " state)
        (is (= (wrong-password route) (visible result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest infrastructure-failures-are-still-failures
  (doseq [{:keys [label] :as route} routes
          [point tail] [[:issue ""] [:verify (str "&totp=" code)]]]
    (let [status (fn [failure]
                   (-> (send! (with-tail route tail) {:world {:verifier verifier point failure}}) :response :status))]
      (testing (str label " " point)
        (is (= 503 (status #(throw (SQLException. "sintética" "08006")))))
        (is (= 503 (status #(throw (ex-info "sintética" {:code :authentication-overloaded})))))
        (is (contains? #{500 503} (status #(throw (ex-info "sintética" {:code :outra-falha})))))))))

(def ^:private unreadable
  "Um defeito por vez sobre um corpo que, sem ele, seria aceito. Todos tentam fazer o código sumir ou se repetir."
  [(str "&totp=&totp=" code)
   (str "&totp=" code "&totp=")
   (str "&totp=&%74otp=" code)
   "&%70assword=outra"
   "&totp=%zz"
   (str "&totp=" code "%")
   "&totp=%ff"
   "&totp=%C3"
   "&totp%=1"
   (str "&totp=" code "#")
   (str "&totp= " code)
   "&totp"
   "&"
   (str "&&totp=" code)])

(deftest a-body-that-cannot-be-read-strictly-reaches-nothing
  (doseq [{:keys [label] :as route} routes
          tail unreadable]
    (let [result (send! (with-tail route tail) {:world {:verifier verifier}})]
      (testing (str label " " (pr-str tail))
        (is (= (if (= "comum" label) 400 200) (:status (:response result))))
        (is (= [] (:reached result)) "nem a prova é gasta")
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest only-the-exact-field-set-is-accepted
  (doseq [{:keys [label body] :as route} routes
          altered [(str body "&TOTP=" code) (str body "&totp+=" code) (str body "&otp=" code) (str body "&totp%00=" code)
                   (str/replace body #"&password=[^&]*" "") (str/replace body #"&email=[^&]*" "")]]
    (let [result (send! (assoc route :body altered) {:world {:verifier verifier}})]
      (testing label
        (is (= (if (= "comum" label) 401 200) (:status (:response result))))
        (is (= [] (:reached result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest a-query-never-authenticates
  (doseq [{:keys [label body] :as route} routes
          [query altered] [[(str "totp=" code) body]
                           [(str "password=" password) (str/replace body #"&password=[^&]*" "")]
                           ["x=1" (str body "&totp=")]]]
    (let [result (send! (assoc route :body altered) {:query query :world {:verifier verifier}})]
      (testing (str label " " (first (str/split query #"=")))
        (is (= (if (= "comum" label) 401 200) (:status (:response result))))
        (is (= [] (:reached result)))
        (is (not (session-cookie? result)))
        (is (clean? result))))))

(deftest origin-type-and-size-are-still-refused-before-any-use-case
  (let [[common oidc] routes]
    (doseq [[label request status-common]
            [["outra origem" {:headers {"origin" "https://outra.example.test"}} 403]
             ["sem origem" {:headers {"origin" nil}} 403]
             ["outra origem com query" {:headers {"origin" "null"} :query "x=1"} 403]
             ["corpo que não é formulário" {:headers {"content-type" "application/json"}} 403]
             ["charset que não é UTF-8" {:headers {"content-type" (str form "; charset=ISO-8859-1")}} 400]
             ["charset desconhecido" {:headers {"content-type" (str form "; charset=x-sintetico")}} 400]
             ["sufixo no tipo" {:headers {"content-type" (str form "-extra")}} 400]]
            [route status] [[common status-common] [oidc 200]]
            tail ["" (str "&totp=" code)]]
      (let [result (send! (with-tail route tail) (assoc request :world {:verifier verifier}))]
        (testing (str (:label route) " " label)
          (is (= status (:status (:response result))))
          (is (= [] (:reached result)))
          (is (not (session-cookie? result)))
          (is (clean? result)))))
    (testing "CSRF do login comum"
      (doseq [altered [(str/replace common-body "sintetico-csrf" "outro") (str/replace common-body #"csrf=[^&]*&" "")
                       (str/replace common-body "sintetico-csrf" "")]
              tail ["" "&totp=" (str "&totp=" code)]]
        (let [result (send! (assoc common :body (str altered tail)) {:world {:verifier verifier}})]
          (is (= 403 (:status (:response result))))
          (is (= [] (:reached result))))))
    (testing "limite de corpo"
      (doseq [route routes]
        (let [result (send! (with-tail route (str "&totp=" (apply str (repeat 8193 "9")))) {:world {:verifier verifier}})]
          (is (= 413 (:status (:response result))))
          (is (= [] (:reached result))))))))

(deftest the-request-log-keeps-status-and-csrf-match
  (let [[common oidc] routes
        line (fn [result] (json/read-str (:log result)))
        matched (fn [result] (mapv (line result) ["event" "status" "csrf_match" "origin_match"]))]
    (is (= ["http_request" 303 true true] (matched (send! common {}))))
    (is (= ["http_request" 401 true true] (matched (send! (with-tail common (str "&totp=" code)) {}))))
    (is (= ["http_request" 400 false true] (matched (send! (with-tail common "&totp=%zz") {}))))
    (is (= ["http_request" 303 nil true] (matched (send! oidc {}))))
    (doseq [route routes]
      (let [result (send! (with-tail route (str "&totp=" code)) {})]
        (is (= (get-in result [:response :headers "x-correlation-id"]) (get (line result) "correlation")))))))

(deftest the-oidc-route-hands-over-the-correlation-and-the-code-apart
  (let [calls (atom [])
        oidc (second routes)]
    (with-redefs [authorization/login! (fn [& arguments] (swap! calls conj (vec arguments)) {:outcome :local})]
      (doseq [world [{} {:verifier verifier}]]
        (let [result (send! (with-tail oidc (str "&totp=" code)) {:world world})
              [_ _ _ _ _ correlation factor] (peek @calls)]
          (is (uuid? correlation))
          (is (= (get-in result [:response :headers "x-correlation-id"]) (str correlation)))
          (is (true? (= code (:code factor))))
          (is (= (if (:verifier world) #{:code :verifier :clock} #{:code}) (set (keys factor)))))))))

(deftest only-the-login-routes-receive-the-verifier
  (let [seen (atom [])
        record (fn [label] (fn [deps & _] (swap! seen conj [label deps]) {:status 204 :headers {}}))
        app (server/handler nil origin true nil nil :emissor-sintetico verifier clock)
        uri (str "/realms/" realm)
        requests [["sessão login" :get (str uri "/login")] ["sessão login" :post (str uri "/login")]
                  ["sessão" :get (str uri "/session")] ["sessão" :post (str uri "/logout")]
                  ["sessão" :post (str uri "/logout-all")] ["sessão" :post (str uri "/password")]
                  ["recuperação" :post (str uri "/recovery")] ["pedido login" :get screen-path]
                  ["pedido login" :post oidc-path] ["pedido" :post (str screen-path "/decision")]
                  ["troca" :post (str uri "/token")] ["introspecção" :post (str uri "/introspect")]
                  ["userinfo" :get (str uri "/userinfo")] ["end-session" :get (str uri "/end-session")]
                  ["gestão" :get (str uri "/management/" intent-id)] ["administração" :get (str uri "/admin/users")]
                  ["convite" :get (str uri "/invitations/x/accept")] ["concessões" :get (str uri "/grants")]]]
    (with-redefs [session-endpoint/handle (record :sessão)
                  recovery-endpoint/handle (record :recuperação)
                  authorization-endpoint/handle (record :pedido)
                  token-endpoint/handle (record :troca)
                  introspection-endpoint/handle (record :introspecção)
                  userinfo-endpoint/handle (record :userinfo)
                  logout-endpoint/handle (record :end-session)
                  management-endpoint/handle (record :gestão)
                  admin-endpoint/handle (record :administração)
                  invitation-endpoint/handle (record :convite)
                  grants-endpoint/handle (record :concessões)]
      (doseq [[label method path] requests]
        (reset! seen [])
        (with-out-str (app {:request-method method :uri path :headers {}}))
        (testing (str label " " (name method) " " path)
          (is (= 1 (count @seen)))
          (let [deps (second (first @seen))
                carried (tree-seq coll? seq deps)
                login? (str/ends-with? label "login")]
            (is (= login? (contains? deps :factor)))
            (is (= login? (boolean (some #(identical? (:encryption-key verifier) %) carried))))))))))

(deftest the-screens-offer-the-code-field-only-with-a-verifier
  (doseq [world [nil verifier]]
    (let [app (server/handler nil origin true nil nil nil world clock)
          screens (atom [])]
      (with-redefs [realms/find-by-id (fn [& _] {:id (UUID/fromString realm) :display_name "Realm" :active true})
                    authorization/show! (fn [& _] {:outcome :login :view {:realm-name "Realm"} :proof "sintetica-prova"})]
        (with-out-str
          (reset! screens [(app {:request-method :get :uri common-path :headers {}})
                           (app {:request-method :get :uri screen-path
                                 :headers {"cookie" "idp_oauth=sintetico-cookie"}})])))
      (doseq [{:keys [body]} @screens]
        (testing (str (boolean world))
          (is (str/includes? body "name=\"password\""))
          (is (= (boolean world) (str/includes? body pages/second-factor-field)))
          (is (= (boolean world) (str/includes? body "totp")))))))
  (is (every? #(str/includes? pages/second-factor-field %)
              ["type=\"text\"" "inputmode=\"numeric\"" "autocomplete=\"one-time-code\"" "name=\"totp\""]))
  (is (not-any? #(str/includes? pages/second-factor-field %) ["value=" "required"])))
