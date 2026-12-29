(ns poc-idp.mfa-endpoint-unit-test
  "A rota /realms/<uuid>/mfa pelo handler real, com o adaptador de inscrição substituído por dublês. O navegador é um
  mapa que aplica o Set-Cookie recebido. Só dados sintéticos; senha, autorização, segredo, prova, códigos e CSRF só
  entram em asserção como booleano."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.mfa-enrollment :as enrollment]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.time Clock Instant ZoneOffset]
           [java.util UUID]))

(def ^:private origin "https://idp.example.test")
(def ^:private realm "00000000-0000-4000-8000-000000000001")
(def ^:private user (UUID/fromString "00000000-0000-4000-8000-000000000002"))
(def ^:private attempt (UUID/fromString "00000000-0000-4000-8000-000000000003"))
(def ^:private path (str "/realms/" realm "/mfa"))
(def ^:private csrf-name (str "__Host-idp-mfa-csrf-" realm))
(def ^:private recovery-name (str "__Host-idp-mfa-recovery-" realm))
(def ^:private proof-name (str "__Host-idp-mfa-proof-" realm))

(def ^:private email "pessoa@example.test")
(def ^:private password "Sintetica-nao-e-senha-real")
(def ^:private authorization (apply str (repeat 43 "a")))
(def ^:private recovery-token (apply str (repeat 43 "r")))
(def ^:private proof (apply str (repeat 43 "p")))
(def ^:private secret "SINTETICOSEGREDOEMBASE32ABCDEFGHIJKLMNOPQRSTUVWXYZ23")
(def ^:private totp "24681357")
(def ^:private recovery-code "AbCdEfGhIjKlMnOpQrStUv")
(def ^:private codes (mapv #(str "codigo-sintetico-unico-" %) (range 8)))
(def ^:private verifier {:datasource :verificador-sintetico :encryption-key (byte-array 32 (byte 3))})
(def ^:private clock (Clock/fixed (Instant/ofEpochMilli 1767000000000) ZoneOffset/UTC))

(def ^:private account {"email" email "password" password})
(def ^:private typed (assoc account "authorization" authorization))
(def ^:private with-code (assoc account "code" recovery-code))
(def ^:private proof-value (str user "." attempt "." proof))

(defmacro ^:private holds
  "Afirma expr sem levar valor algum ao relatório: a mensagem é o texto do fonte."
  [expr]
  `(let [held# (try (boolean ~expr) (catch Exception _# false))]
     (is held# ~(pr-str expr))))

;; O servidor e o adaptador.

(defn- world
  "calls guarda o que o adaptador recebeu; :begin, :confirm e :recover trocam o resultado de cada um."
  [& {:as changes}]
  (merge {:calls (atom []) :used (atom false) :verifier verifier :origin origin :secure? true :active? true} changes))

(defn- called [{:keys [calls]} operation]
  (into [] (comp (filter #(= operation (first %))) (map second)) @calls))

(defn- in [seconds]
  (.plusSeconds (Instant/now) seconds))

(defn- send! [{:keys [calls used active? secure?] :as w} request]
  (let [response (atom nil)
        app (server/handler nil (:origin w) secure? nil nil nil (:verifier w) clock)
        realm-id (UUID/fromString realm)
        record (fn [operation value] (swap! calls conj [operation value]))
        log (with-redefs [realms/find-by-id (fn [& _] {:id realm-id :display_name "Realm" :active active?})
                          enrollment/begin!
                          (fn [pool runtime id address ^chars word granted]
                            (record :begin {:pool pool :runtime runtime :realm-id id :email address
                                            :password (String. word) :authorization granted})
                            (if-let [result (:begin w)]
                              (result)
                              {:status :ok :realm-id realm-id :user-id user :attempt attempt :proof proof
                               :secret secret :expires-at (in 600)}))
                          enrollment/confirm!
                          (fn [pool injected pending code correlation]
                            (record :confirm {:pool pool :clock injected :pending pending :code code
                                              :correlation correlation})
                            (cond
                              (:confirm w) ((:confirm w))
                              (compare-and-set! used false true) {:status :ok :recovery-codes codes}
                              :else {:status :refused}))
                          enrollment/recover!
                          (fn [pool runtime id address ^chars word code correlation]
                            (record :recover {:pool pool :runtime runtime :realm-id id :email address
                                              :password (String. word) :code code :correlation correlation})
                            (if-let [result (:recover w)]
                              (result)
                              {:status :ok :realm-id realm-id :user-id user :authorization recovery-token
                               :expires-at (in 900)}))]
              (with-out-str (reset! response (app request))))]
    {:response @response :log log}))

;; O navegador.

(defn- set-cookies [response]
  (let [header (get-in response [:headers "set-cookie"])]
    (cond (nil? header) [] (string? header) [header] :else (vec header))))

(defn- cookie-line [response cookie-name]
  (first (filter #(str/starts-with? % (str cookie-name "=")) (set-cookies response))))

(defn- max-age [line]
  (some-> (re-find #"; Max-Age=(\d+)" (str line)) second parse-long))

(defn- store [jar response]
  (reduce (fn [jar line]
            (let [[pair & attributes] (str/split line #"; ")
                  [cookie-name value] (str/split pair #"=" 2)]
              (if (some #{"Max-Age=0"} attributes) (dissoc jar cookie-name) (assoc jar cookie-name value))))
          jar
          (set-cookies response)))

(defn- cookie-header [jar]
  (str/join "; " (for [[cookie-name value] jar] (str cookie-name "=" value))))

(defn- encoded [fields]
  (str/join "&" (for [[field value] fields]
                  (str (URLEncoder/encode ^String field "UTF-8") "=" (URLEncoder/encode (str value) "UTF-8")))))

(defn- post-request
  "headers com valor nil retira o cabeçalho."
  [cookie body & [{:keys [headers query]}]]
  {:request-method :post
   :uri path
   :query-string query
   :headers (into {} (remove (comp nil? val))
                  (merge {"origin" origin "content-type" "application/x-www-form-urlencoded" "cookie" cookie} headers))
   :body (ByteArrayInputStream. (.getBytes ^String body "UTF-8"))})

(defn- visit!
  "GET pela jar, que fica com os cookies da resposta."
  [w jar]
  (let [result (send! w {:request-method :get :uri path :headers (cond-> {} (seq @jar)
                                                                         (assoc "cookie" (cookie-header @jar)))})]
    (swap! jar store (:response result))
    result))

(defn- submit! [w jar action fields]
  (let [body (encoded (assoc fields "action" action "csrf" (get @jar csrf-name "")))
        result (send! w (post-request (cookie-header @jar) body))]
    (swap! jar store (:response result))
    result))

(defn- browser! [w]
  (doto (atom {}) (->> (visit! w))))

(defn- status [result]
  (get-in result [:response :status]))

(defn- body [result]
  (str (get-in result [:response :body])))

(defn- shows? [result text]
  (str/includes? (body result) text))

(defn- offers? [result action]
  (shows? result (str "name=\"action\" value=\"" action "\"")))

(defn- session-cookie? [result]
  (str/includes? (str (set-cookies (:response result))) "idp_session_"))

(defn- correlation [result]
  (UUID/fromString (get-in result [:response :headers "x-correlation-id"])))

;; Disponibilidade.

(deftest the-route-exists-only-with-https-a-secure-cookie-and-a-verifier
  (doseq [[label changes] [["sem verificador" {:verifier nil}]
                           ["origem HTTP" {:origin "http://idp.example.test"}]
                           ["sem secure?" {:secure? false}]]]
    (testing label
      (let [w (apply world (apply concat changes))
            got (send! w {:request-method :get :uri path :headers {}})
            posted (send! w (post-request "" "action=confirm&csrf=x&code=1"))
            login (send! w {:request-method :get :uri (str "/realms/" realm "/login") :headers {}})]
        (is (= [404 404 200] [(status got) (status posted) (status login)]))
        (is (= [] (set-cookies (:response got)) (set-cookies (:response posted))))
        (is (false? (shows? login "href=\"mfa\"")))
        (is (= [] @(:calls w))))))
  (testing "habilitada: a tela e o atalho no login comum"
    (let [w (world)
          login (send! w {:request-method :get :uri (str "/realms/" realm "/login") :headers {}})]
      (is (= 200 (status (visit! w (atom {})))))
      (is (true? (shows? login "href=\"mfa\"")))))
  (testing "realm inativo não chega a formulário nem adaptador"
    (let [w (world :active? false)
          got (send! w {:request-method :get :uri path :headers {}})
          posted (send! w (post-request "" "action=confirm&csrf=x&code=1"))]
      (is (= [403 403] [(status got) (status posted)]))
      (is (false? (shows? got "<form")))
      (is (= [] @(:calls w))))))

(deftest the-first-screen-has-no-script-and-sets-a-host-csrf-cookie
  (let [w (world)
        jar (atom {})
        first-visit (visit! w jar)
        headers (get-in first-visit [:response :headers])
        cookies (set-cookies (:response first-visit))]
    (is (= 200 (status first-visit)))
    (is (= "no-store" (get headers "cache-control")))
    (is (= "same-origin" (get headers "referrer-policy")))
    (holds (every? #(str/includes? (get headers "content-security-policy") %)
                   ["default-src 'none'" "frame-ancestors 'none'" "form-action 'self'" "base-uri 'none'"]))
    (holds (not (str/includes? (get headers "content-security-policy") "http")))
    (holds (not (shows? first-visit "<script")))
    (holds (and (= 1 (count cookies))
                (re-matches (re-pattern (str csrf-name "=[A-Za-z0-9_-]{43}; Path=/; Secure; HttpOnly; SameSite=Strict"))
                            (first cookies))))
    (is (= [true true false false]
           (mapv #(offers? first-visit %) ["begin" "recover" "confirm" "replace"])))
    (is (= [] (set-cookies (:response (visit! w jar)))) "o CSRF vigente é reaproveitado")
    (is (= [] @(:calls w)))))

;; Caminho feliz.

(deftest enrollment-shows-the-secret-once-and-confirms-with-the-proof-cookie
  (let [w (world)
        jar (browser! w)
        begun (submit! w jar "begin" typed)
        [sent] (called w :begin)
        line (cookie-line (:response begun) proof-name)]
    (is (= 200 (status begun)))
    (holds (= {:pool verifier :runtime nil :realm-id (UUID/fromString realm) :email email :password password
               :authorization authorization}
              sent))
    (holds (every? #(shows? begun %) [secret "SHA-256" "<dd>8</dd>" "30 segundos"]))
    (is (true? (offers? begun "confirm")))
    (holds (not (shows? begun "já saiu deste navegador")))
    (holds (not (or (shows? begun proof) (shows? begun password) (shows? begun authorization))))
    (holds (str/starts-with? line (str proof-name "=" proof-value "; Path=/; Secure; HttpOnly; SameSite=Strict")))
    (holds (<= 560 (max-age line) 570))
    (holds (str/includes? (cookie-line (:response begun) recovery-name) "Max-Age=0"))
    (is (false? (session-cookie? begun)))
    (testing "a confirmação leva conta e tentativa do cookie, o Clock injetado e a correlação do pedido"
      (let [confirmed (submit! w jar "confirm" {"code" (str " " totp " ")})
            [received] (called w :confirm)]
        (is (= 200 (status confirmed)))
        (holds (= {:realm-id (UUID/fromString realm) :user-id user :attempt attempt :proof proof} (:pending received)))
        (holds (identical? clock (:clock received)))
        (holds (= totp (:code received)))
        (holds (= (correlation confirmed) (:correlation received)))
        (holds (every? #(shows? confirmed %) codes))
        (holds (shows? confirmed "aguarde o autenticador mostrar o próximo código"))
        (holds (str/includes? (cookie-line (:response confirmed) proof-name) "Max-Age=0"))
        (holds (not (contains? @jar proof-name)))
        (is (false? (session-cookie? confirmed)))
        (holds (not (shows? confirmed secret)))))))

(deftest the-cookie-never-outlives-the-deadline-of-the-database
  (let [w (world :begin (fn [] {:status :ok :user-id user :attempt attempt :proof proof :secret secret
                                :expires-at (in 100)}))
        line (cookie-line (:response (submit! w (browser! w) "begin" typed)) proof-name)]
    (holds (<= 60 (max-age line) 70)))
  (let [w (world :recover (fn [] {:status :ok :authorization recovery-token :expires-at (in 7200)}))
        line (cookie-line (:response (submit! w (browser! w) "recover" with-code)) recovery-name)]
    (holds (= 900 (max-age line))))
  (testing "sem duração útil, nenhum dos dois sucessos segue adiante"
    (let [begun (fn [] {:status :ok :user-id user :attempt attempt :proof proof :secret secret :expires-at (in 20)})
          recovered (fn [] {:status :ok :authorization recovery-token :expires-at (in 20)})]
      (doseq [[action fields held operation] [["begin" typed {proof-name proof-value} :begin]
                                              ["replace" account {recovery-name recovery-token} :begin]
                                              ["recover" with-code {proof-name proof-value} :recover]]]
        (testing action
          (let [w (world :begin begun :recover recovered)
                jar (browser! w)
                csrf (get @jar csrf-name)
                _ (swap! jar merge held)
                stopped (submit! w jar action fields)]
            (is (= 409 (status stopped)))
            (holds (not (or (shows? stopped secret) (shows? stopped recovery-token))))
            (holds (nil? (get-in stopped [:response :headers "location"])))
            (holds (not-any? #(offers? stopped %) ["confirm" "replace"]))
            (holds (shows? stopped "nova autorização ao operador"))
            (holds (= [0 0] (mapv #(max-age (cookie-line (:response stopped) %)) [proof-name recovery-name])))
            (holds (= {csrf-name csrf} @jar))
            (is (= 1 (count (called w operation))))))))))

(deftest the-confirmation-never-delivers-the-codes-again
  (let [w (world)
        jar (browser! w)
        _ (submit! w jar "begin" typed)
        before @jar
        _ (submit! w jar "confirm" {"code" totp})
        again (submit! w jar "confirm" {"code" totp})]
    (testing "sem o cookie consumido, o adaptador nem é chamado"
      (is (= 403 (status again)))
      (is (= 1 (count (called w :confirm)))))
    (testing "repetindo o POST original com o cookie antigo, quem recusa é o adaptador"
      (let [replayed (submit! w (atom before) "confirm" {"code" totp})]
        (is (= 403 (status replayed)))
        (is (= 2 (count (called w :confirm))))
        (holds (not-any? #(shows? replayed %) codes))
        (is (false? (session-cookie? replayed)))))))

(deftest recovery-hands-over-only-a-temporary-authorization
  (let [w (world)
        jar (browser! w)
        recovered (submit! w jar "recover" (assoc with-code "code" (str recovery-code " ")))
        [sent] (called w :recover)
        line (cookie-line (:response recovered) recovery-name)]
    (is (= 303 (status recovered)))
    (holds (= path (get-in recovered [:response :headers "location"])))
    (holds (= "" (body recovered)))
    (holds (= {:pool verifier :runtime nil :realm-id (UUID/fromString realm) :email email :password password
               :code recovery-code :correlation (correlation recovered)}
              sent))
    (holds (str/starts-with? line (str recovery-name "=" recovery-token "; Path=/; Secure; HttpOnly; SameSite=Strict")))
    (holds (<= 860 (max-age line) 870))
    (is (false? (session-cookie? recovered)))
    (let [screen (visit! w jar)]
      (is (= [false false true true]
             (mapv #(offers? screen %) ["begin" "recover" "replace" "discard"])))
      (holds (not (or (shows? screen recovery-token) (shows? screen "name=\"authorization\"")))))
    (testing "a senha é pedida de novo, e a autorização vem só do cookie"
      (let [begun (submit! w jar "replace" account)
            [received] (called w :begin)]
        (is (= 200 (status begun)))
        (holds (= recovery-token (:authorization received)))
        (holds (shows? begun "a autorização já saiu deste navegador"))
        (holds (= password (:password received)))
        (holds (not (contains? @jar recovery-name)))
        (holds (= proof-value (get @jar proof-name)))))))

;; Fontes, posse e vínculo.

(deftest the-sources-never-mix
  (let [w (world)
        jar (browser! w)
        _ (submit! w jar "recover" with-code)
        forged (swap! jar assoc proof-name proof-value)]
    (doseq [[action fields] [["begin" typed] ["recover" with-code] ["confirm" {"code" totp}]]]
      (testing action
        (is (= 403 (status (submit! w (atom forged) action fields))))))
    (is (= [0 1 0] (mapv #(count (called w %)) [:begin :recover :confirm])))
    (testing "descartar retira só a recuperação"
      (let [discarded (submit! w jar "discard" {})]
        (is (= 303 (status discarded)))
        (holds (not (contains? @jar recovery-name)))))
    (testing "sem o cookie, não há substituição por recuperação"
      (is (= 403 (status (submit! w jar "replace" account))))
      (is (= [] (called w :begin))))))

(deftest another-browser-with-its-own-csrf-and-no-proof-changes-nothing
  (let [w (world)
        original (browser! w)
        _ (submit! w original "begin" typed)
        other (browser! w)
        screen (visit! w other)
        copied (submit! w other "confirm" {"code" totp})
        borrowed (send! w (post-request (cookie-header @other)
                                        (encoded {"action" "confirm" "csrf" (get @original csrf-name) "code" totp})))]
    (holds (not= (get @original csrf-name) (get @other csrf-name)))
    (is (false? (offers? screen "confirm")))
    (is (= [403 403] [(status copied) (status borrowed)]))
    (is (= [] (called w :confirm)))
    (is (= 200 (status (submit! w original "confirm" {"code" totp}))) "o original ainda confirma")))

(deftest origin-csrf-query-type-and-body-reach-nothing
  (let [w (world)
        jar (browser! w)
        _ (submit! w jar "begin" typed)
        cookie (cookie-header @jar)
        csrf (get @jar csrf-name)
        good (encoded {"action" "confirm" "csrf" csrf "code" totp})
        without-csrf (cookie-header (dissoc @jar csrf-name))
        post (fn [sent-cookie sent-body & [options]]
               (status (send! w (post-request sent-cookie sent-body options))))]
    (testing "Origin exata"
      (doseq [value [nil "null" "https://outro.example.test" "http://idp.example.test"]]
        (testing (str value)
          (is (= 403 (post cookie good {:headers {"origin" value}}))))))
    (testing "CSRF forte, do próprio cookie"
      (is (= 403 (post without-csrf good)))
      (is (= 403 (post cookie (encoded {"action" "confirm" "csrf" proof "code" totp}))))
      (is (= 403 (post (str without-csrf "; " csrf-name "=abc")
                       (encoded {"action" "confirm" "csrf" "abc" "code" totp}))))
      (is (= 403 (post (str cookie "; " csrf-name "=" csrf) good)))
      (is (= 403 (post [cookie (str csrf-name "=" csrf)] good))))
    (testing "query, tipo e corpo estrito"
      (is (= 400 (post cookie good {:query "code=1"})))
      (is (= 400 (post cookie good {:headers {"content-type" "multipart/form-data"}})))
      (is (= 400 (post cookie good {:headers {"content-type" "application/x-www-form-urlencoded; charset=latin1"}})))
      (doseq [sent [(str good "&code=" totp) (str good "&extra=1") (str good "&sem-par")
                    (encoded {"action" "confirm" "csrf" csrf})
                    (encoded {"action" "apagar" "csrf" csrf})
                    (encoded {"csrf" csrf "code" totp})
                    (encoded {"action" "replace" "csrf" csrf "email" email "password" password
                              "authorization" authorization})]]
        (is (= 400 (post cookie sent)))))
    (is (= [1 0 0] (mapv #(count (called w %)) [:begin :confirm :recover])))))

(deftest ambiguous-or-malformed-flow-cookies-are-refused-before-the-operation
  (let [w (world)
        jar (browser! w)
        base (cookie-header @jar)
        post (fn [extra action fields]
               (status (send! w (post-request (str base "; " extra)
                                              (encoded (assoc fields "action" action "csrf" (get @jar csrf-name)))))))]
    (testing "prova"
      (doseq [extra [(str proof-name "=" proof-value "; " proof-name "=" proof-value)
                     (str proof-name "=" user "." attempt)
                     (str proof-name "=" user ".x." proof)
                     (str proof-name "=" user "." attempt "." (subs proof 1))
                     (str proof-name "=" proof-value "," proof-name "=" proof-value)
                     proof-name]]
        (is (= 403 (post extra "confirm" {"code" totp})))))
    (testing "recuperação"
      (doseq [extra [(str recovery-name "=" recovery-token "; " recovery-name "=" recovery-token)
                     (str recovery-name "=abc")]]
        (is (= [403 403 403]
               [(post extra "replace" account) (post extra "begin" typed) (post extra "recover" with-code)]))))
    (is (= [] @(:calls w)))))

;; Respostas e vazamento.

(deftest refusals-look-the-same-and-service-failures-are-sanitized
  (let [refused (constantly {:status :refused})
        w (world :begin refused :recover refused :confirm refused)
        jar (browser! w)
        _ (swap! jar assoc proof-name proof-value)
        results [(submit! w jar "begin" typed)
                 (submit! w jar "recover" with-code)
                 (submit! w jar "confirm" {"code" totp})
                 (submit! w jar "replace" account)]]
    (is (= [403 403 403 403] (mapv status results)))
    (holds (apply = (map body results)))
    (testing "a recusa não consome a prova"
      (holds (= proof-value (get @jar proof-name)))))
  (let [down (constantly {:status :unavailable :kind :factor-unreadable})
        w (world :begin down :recover down :confirm down)
        jar (browser! w)
        _ (swap! jar assoc proof-name proof-value)]
    (doseq [[action fields] [["begin" typed] ["recover" with-code] ["confirm" {"code" totp}]]]
      (testing action
        (let [result (submit! w jar action fields)]
          (is (= 503 (status result)))
          (is (= "Serviço temporariamente indisponível." (body result)))
          (is (= [] (set-cookies (:response result))))))))
  (let [w (world :begin #(throw (ex-info (str "detalhe " password) {:authorization authorization})))
        result (submit! w (browser! w) "begin" typed)]
    (holds (<= 500 (status result)))
    (holds (not-any? #(str/includes? (str (body result) (:log result)) %) [password authorization "detalhe"]))))

(deftest nothing-sensitive-reaches-the-log-or-a-location
  (let [w (world)
        jar (browser! w)
        results [(submit! w jar "begin" typed)
                 (submit! w jar "confirm" {"code" totp})
                 (submit! w jar "recover" with-code)
                 (submit! w jar "replace" account)]
        spoken (apply str (mapcat (juxt :log #(get-in % [:response :headers "location"])) results))]
    (is (= [200 200 303 200] (mapv status results)))
    (holds (not-any? #(str/includes? spoken %)
                     (into [email "pessoa%40" password authorization recovery-token proof secret totp recovery-code
                            (get @jar csrf-name)]
                           codes)))))
