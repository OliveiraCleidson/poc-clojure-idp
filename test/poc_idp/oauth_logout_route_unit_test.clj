(ns poc-idp.oauth-logout-route-unit-test
  "Rotas OAuth-14 pelo Ring completo. Persistência e hint são dublês; prova HMAC real e valores sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream InputStream StringWriter]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.util Base64]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private origin "https://idp.example.test")
(def ^:private other-origin "https://rp.example.test")
(def ^:private realm-id #uuid "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
(def ^:private start-path (str "/realms/" realm-id "/end-session"))
(def ^:private confirm-path (str start-path "/confirm"))
(def ^:private cancel-path (str start-path "/cancel"))
(def ^:private session-a (str (apply str (repeat 42 "a")) "A"))
(def ^:private session-b (str (apply str (repeat 42 "b")) "A"))
(def ^:private csrf-a (str (apply str (repeat 42 "c")) "A"))
(def ^:private legacy-csrf "csrf-legado")
(def ^:private issued-at 1766757600)
(def ^:private email "ana <synthetic>&@example.test")
(def ^:private realm-name "Realm <A&B>")
(def ^:private proof-key
  (logout-proof/proof-key (.encodeToString (Base64/getEncoder) (byte-array 32))))

(defn- cookie [& pairs]
  (str/join "; " pairs))

(defn- session-cookie [token]
  (str "idp_session_" realm-id "=" token))

(defn- csrf-cookie [token]
  (str "idp_csrf_" realm-id "=" token))

(defn- default-session [_ id token]
  (when (and (= id realm-id) (= token session-a))
    {:status :present :email email :issued-at issued-at}))

(defn- with-handler
  ([f] (with-handler {} f))
  ([options f]
   (let [public-origin (get options :origin origin)
         secure? (get options :secure? true)
         key (if (contains? options :proof-key) (:proof-key options) proof-key)
         signing-keys (:signing-keys options)
         realm-row (if (contains? options :realm-row)
                     (:realm-row options)
                     {:id realm-id :display_name realm-name :active true})
         session-result (or (:session-result options) default-session)
         end-result (get options :end-result {:status :ended})
         hint-result (get options :hint-result :verified)
         events (atom [])
         logs (atom [])]
     (with-redefs [realms/find-by-id (fn [_ id]
                                       (swap! events conj [:realm id])
                                       (when (= id realm-id) realm-row))
                   auth/logout-session (fn [ds id token]
                                         (swap! events conj [:session ds id token])
                                         (session-result ds id token))
                   auth/end-logout-session! (fn [ds id token second]
                                              (swap! events conj [:end ds id token second])
                                              (if (fn? end-result)
                                                (end-result ds id token second)
                                                end-result))
                   introspection-token/verify-logout-hint
                   (fn [keys issuer id client token]
                     (swap! events conj [:hint keys issuer id client token])
                     (if (fn? hint-result)
                       (hint-result keys issuer id client token)
                       hint-result))
                   db/log-json! (fn [line] (swap! logs conj line))]
       (let [app (server/handler ::ds public-origin secure? signing-keys key)]
         (f app events logs))))))

(defn- invoke [app request logs]
  (reset! logs [])
  (let [writer (StringWriter.)
        body (:body request)
        request (if (string? body)
                  (assoc request :body (ByteArrayInputStream.
                                        (.getBytes ^String body StandardCharsets/UTF_8)))
                  request)
        response (binding [*out* writer] (app request))]
    (assoc response :captured-output (str writer) :logged @logs)))

(defn- counted-stream [text]
  (let [source (ByteArrayInputStream. (.getBytes ^String text StandardCharsets/UTF_8))
        consumed (atom 0)
        extra-attempts (atom 0)
        touch! (fn [] (when (>= @consumed 8193) (swap! extra-attempts inc)))
        stream (proxy [InputStream] []
                 (read
                   ([] (touch!)
                       (let [value (.read source)]
                         (when-not (= -1 value) (swap! consumed inc))
                         value))
                   ([buffer offset requested] (touch!)
                                              (let [amount (.read source ^bytes buffer offset requested)]
                                                (when (pos? amount) (swap! consumed + amount))
                                                amount))))]
    {:stream stream :consumed consumed :extra-attempts extra-attempts}))

(defn- start-get [query]
  {:request-method :get :uri start-path :query-string query :headers {}})

(defn- start-post [body headers]
  {:request-method :post :uri start-path :headers headers :body body})

(defn- confirm-get [jar]
  {:request-method :get :uri confirm-path :headers {"cookie" jar}})

(defn- confirm-post [jar body headers]
  {:request-method :post :uri confirm-path
   :headers (merge {"origin" origin "content-type" "application/x-www-form-urlencoded; charset=utf-8"
                    "cookie" jar}
                   headers)
   :body body})

(defn- confirm-body [csrf proof]
  (str "csrf=" csrf "&proof=" proof))

(defn- hidden-value [body field]
  (second (re-find (re-pattern (str "<input type=\"hidden\" name=\"" field "\" value=\"([^\"]*)\">")) body)))

(defn- proof-for [token csrf second]
  (logout-proof/issue-proof proof-key {:public-origin origin :realm-id realm-id
                                       :session-token token :csrf csrf}
                            second))

(defn- no-session-cookie? [response]
  (not (str/starts-with? (or (get-in response [:headers "set-cookie"]) "") "idp_session_")))

(defn- no-secret-output? [response secrets]
  (let [output (str (:body response) (:captured-output response) (apply str (:logged response)))]
    (not-any? #(and (string? %) (not (empty? %)) (str/includes? output %)) secrets)))

(defn- event-values [events kind]
  (mapv #(subvec % 1) (filter #(= kind (first %)) @events)))

(deftest start-has-a-fixed-redirect-and-never-reads-a-session
  (with-handler
    (fn [app events logs]
      (let [responses [(invoke app (start-get nil) logs)
                       (invoke app (start-get "state=ignorado") logs)
                       (invoke app (start-post "" {"origin" other-origin
                                                   "content-type" "application/x-www-form-urlencoded"}) logs)]]
        (holds (= [303 303 303] (mapv :status responses)))
        (holds (= [confirm-path confirm-path confirm-path]
                  (mapv #(get-in % [:headers "location"]) responses)))
        (holds (every? #(nil? (get-in % [:headers "set-cookie"])) responses))
        (holds (every? #(= "no-referrer" (get-in % [:headers "referrer-policy"])) responses))
        (holds (every? #(= "no-store" (get-in % [:headers "cache-control"])) responses))
        (holds (every? #(not (str/includes? (str (:body %) (get-in % [:headers "location"])) "ignorado")) responses))
        (holds (empty? (event-values events :session)))
        (holds (empty? (event-values events :end)))
        (holds (empty? (event-values events :hint)))))))

(deftest start-decoding-rejects-empty-names-and-redirect-values
  (with-handler
    (fn [app events logs]
      (doseq [request [(start-get "=valor")
                       (start-get "=")
                       (start-post "=valor" {"content-type" "application/x-www-form-urlencoded"})
                       (start-post "=" {"content-type" "application/x-www-form-urlencoded"})
                       (assoc (start-post "" {"content-type" "application/x-www-form-urlencoded"})
                              :query-string "state=x")
                       (start-get "post_logout_redirect_uri=https%3A%2F%2Frp.example.test%2Fdone")]]
        (let [response (invoke app request logs)]
          (holds (= 400 (:status response)))
          (holds (nil? (get-in response [:headers "location"])))
          (holds (= "no-referrer" (get-in response [:headers "referrer-policy"])))
          (holds (no-session-cookie? response))
          (holds (nil? (get-in response [:headers "set-cookie"])))))
      (let [empty-hint (invoke app (start-get "id_token_hint=") logs)]
        (holds (= 303 (:status empty-hint)))
        (holds (= confirm-path (get-in empty-hint [:headers "location"]))))
      (holds (empty? (event-values events :session)))
      (holds (empty? (event-values events :end))))))

(deftest start-verifies-only-a-present-hint-and-keeps-it-out-of-the-redirect
  (with-handler {:signing-keys ::published-keys}
    (fn [app events logs]
      (let [hint "synthetic-hint"
            query (str "id_token_hint=" hint "&client_id=00000000-0000-4000-8000-0000000000aa")
            response (invoke app (start-get query) logs)]
        (holds (= 303 (:status response)))
        (holds (= confirm-path (get-in response [:headers "location"])))
        (holds (= [[::published-keys origin realm-id "00000000-0000-4000-8000-0000000000aa" hint]]
                  (event-values events :hint)))
        (holds (not (str/includes? (str (:body response) (get-in response [:headers "location"])) hint)))
        (holds (empty? (event-values events :session))))))
  (with-handler {:hint-result :invalid}
    (fn [app _ logs]
      (let [response (invoke app (start-get "id_token_hint=synthetic-hint") logs)]
        (holds (= 400 (:status response)))
        (holds (nil? (get-in response [:headers "location"])))
        (holds (no-secret-output? response ["synthetic-hint"])))))
  (with-handler {:hint-result :unavailable}
    (fn [app _ logs]
      (let [response (invoke app (start-get "id_token_hint=synthetic-hint") logs)]
        (holds (= 503 (:status response)))
        (holds (nil? (get-in response [:headers "location"])))
        (holds (no-secret-output? response ["synthetic-hint"]))))))

(deftest confirmation-page-is-same-origin-html-with-a-real-session-bound-proof
  (with-handler
    (fn [app events logs]
      (let [jar (cookie (session-cookie session-a) (csrf-cookie csrf-a))
            response (invoke app (confirm-get jar) logs)
            proof (hidden-value (:body response) "proof")]
        (holds (= 200 (:status response)))
        (holds (= [[::ds realm-id session-a]] (event-values events :session)))
        (holds (str/includes? (:body response) "Realm &lt;A&amp;B&gt;"))
        (holds (str/includes? (:body response) "ana &lt;synthetic&gt;&amp;@example.test"))
        (holds (str/includes? (:body response) "somente o login único (SSO) deste navegador neste realm"))
        (holds (not (str/includes? (:body response) "login.js")))
        (holds (= csrf-a (hidden-value (:body response) "csrf")))
        (holds (some? proof))
        (holds (= issued-at (logout-proof/verify-proof proof-key
                                                       {:public-origin origin :realm-id realm-id
                                                        :session-token session-a :csrf csrf-a}
                                                       proof)))
        (holds (nil? (get-in response [:headers "set-cookie"])))
        (holds (= "no-store" (get-in response [:headers "cache-control"])))
        (holds (= "same-origin" (get-in response [:headers "referrer-policy"])))
        (holds (str/includes? (get-in response [:headers "content-security-policy"]) "frame-ancestors 'none'"))
        (holds (no-secret-output? response [session-a]))
        (holds (empty? (event-values events :end)))))))

(deftest legacy-csrf-is-replaced-only-on-the-confirmation-get
  (with-handler
    (fn [app events logs]
      (let [response (invoke app (confirm-get (cookie (session-cookie session-a) (csrf-cookie legacy-csrf))) logs)
            set-cookie (get-in response [:headers "set-cookie"])
            csrf (second (re-find (re-pattern (str "^idp_csrf_" realm-id "=([A-Za-z0-9_-]{43});")) set-cookie))
            proof (hidden-value (:body response) "proof")
            post (invoke app (confirm-post (cookie (session-cookie session-a) (csrf-cookie csrf))
                                           (confirm-body csrf proof) {}) logs)]
        (holds (= 200 (:status response)))
        (holds (string? csrf))
        (holds (= csrf (hidden-value (:body response) "csrf")))
        (holds (= issued-at (logout-proof/verify-proof proof-key
                                                       {:public-origin origin :realm-id realm-id
                                                        :session-token session-a :csrf csrf}
                                                       proof)))
        (holds (no-session-cookie? response))
        (holds (= 200 (:status post)))
        (holds (nil? (get-in post [:headers "set-cookie"])))
        (holds (= [[::ds realm-id session-a issued-at]] (event-values events :end)))
        (holds (no-secret-output? post [session-a csrf proof]))))))

(deftest the-proof-from-s1-cannot-end-s2-with-the-same-csrf-or-on-replay
  (with-handler
    (fn [app events logs]
      (let [jar-a (cookie (session-cookie session-a) (csrf-cookie csrf-a))
            opened (invoke app (confirm-get jar-a) logs)
            proof (hidden-value (:body opened) "proof")
            first-post (invoke app (confirm-post jar-a (confirm-body csrf-a proof) {}) logs)
            jar-b (cookie (session-cookie session-b) (csrf-cookie csrf-a))
            replay (invoke app (confirm-post jar-b (confirm-body csrf-a proof) {}) logs)]
        (holds (= issued-at (logout-proof/verify-proof proof-key
                                                       {:public-origin origin :realm-id realm-id
                                                        :session-token session-a :csrf csrf-a}
                                                       proof)))
        (holds (= 200 (:status first-post)))
        (holds (nil? (get-in first-post [:headers "set-cookie"])))
        (holds (= 403 (:status replay)))
        (holds (nil? (get-in replay [:headers "location"])))
        (holds (no-session-cookie? replay))
        (holds (nil? (get-in replay [:headers "set-cookie"])))
        (holds (no-secret-output? first-post [session-a csrf-a proof]))
        (holds (= [[::ds realm-id session-a issued-at]] (event-values events :end)))
        (holds (no-secret-output? replay [session-a session-b csrf-a proof]))))))

(deftest confirmation-rejects-ambiguous-cookies-and-duplicate-origin-or-content-type
  (with-handler
    (fn [app events logs]
      (let [jar (cookie (session-cookie session-a) (csrf-cookie csrf-a))
            opened (invoke app (confirm-get jar) logs)
            proof (hidden-value (:body opened) "proof")
            body (confirm-body csrf-a proof)
            duplicate-origin (assoc (confirm-post jar body {}) :headers
                                    {"Origin" origin "origin" origin
                                     "content-type" "application/x-www-form-urlencoded; charset=utf-8" "cookie" jar})
            duplicate-type (assoc (confirm-post jar body {}) :headers
                                  {"origin" origin "Content-Type" "application/x-www-form-urlencoded; charset=utf-8"
                                   "content-type" "application/x-www-form-urlencoded; charset=utf-8" "cookie" jar})
            session-reads-before (count (event-values events :session))
            invalids [(confirm-post (cookie (session-cookie session-a) (session-cookie session-a) (csrf-cookie csrf-a))
                                    body {})
                      (confirm-post (cookie (session-cookie session-a) (csrf-cookie csrf-a) (csrf-cookie csrf-a))
                                    body {})
                      (confirm-post jar (confirm-body (str csrf-a "x") proof) {})
                      (confirm-post jar (str body "&extra=1") {})
                      (confirm-post jar (str body "&proof=" proof) {})
                      (assoc (confirm-post jar body {}) :query-string "x=1")
                      (confirm-post jar body {"origin" other-origin})
                      (confirm-post jar body {"content-type" "text/plain"})
                      duplicate-origin
                      duplicate-type]]
        (doseq [request [(confirm-get (cookie (session-cookie session-a) (session-cookie session-a)
                                              (csrf-cookie csrf-a)))
                         (confirm-get (cookie (session-cookie session-a) (csrf-cookie csrf-a)
                                              (csrf-cookie csrf-a)))
                         (assoc (confirm-get jar) :query-string "x=1")]]
          (let [response (invoke app request logs)]
            (holds (= 400 (:status response)))
            (holds (nil? (get-in response [:headers "location"])))
            (holds (no-session-cookie? response))
            (holds (nil? (get-in response [:headers "set-cookie"])))))
        (holds (= session-reads-before (count (event-values events :session))))
        (doseq [request invalids]
          (let [response (invoke app request logs)]
            (holds (= 403 (:status response)))
            (holds (nil? (get-in response [:headers "location"])))
            (holds (no-session-cookie? response))
            (holds (nil? (get-in response [:headers "set-cookie"])))
            (holds (no-secret-output? response [session-a csrf-a proof]))))
        (holds (empty? (event-values events :end)))))))

(deftest invalid-origin-is-refused-before-reading-the-confirmation-body
  (with-handler
    (fn [app events logs]
      (let [proof (proof-for session-a csrf-a issued-at)
            body (confirm-body csrf-a proof)
            {:keys [stream consumed]} (counted-stream body)
            jar (cookie (session-cookie session-a) (csrf-cookie csrf-a))
            request (assoc (confirm-post jar body {"origin" other-origin}) :body stream)
            response (invoke app request logs)]
        (holds (= 403 (:status response)))
        (holds (nil? (get-in response [:headers "set-cookie"])))
        (holds (zero? @consumed))
        (holds (empty? (event-values events :end)))
        (holds (no-secret-output? response [session-a csrf-a proof]))))))

(deftest repeated-content-type-on-start-is-rejected-but-cross-origin-start-is-allowed
  (with-handler
    (fn [app events logs]
      (let [duplicate (invoke app (start-post ""
                                              {"Origin" other-origin
                                               "Content-Type" "application/x-www-form-urlencoded; charset=utf-8"
                                               "content-type" "application/x-www-form-urlencoded; charset=utf-8"}) logs)
            positive (invoke app (start-post ""
                                             {"origin" other-origin
                                              "content-type" "application/x-www-form-urlencoded; charset=utf-8"}) logs)]
        (holds (= 400 (:status duplicate)))
        (holds (nil? (get-in duplicate [:headers "location"])))
        (holds (nil? (get-in duplicate [:headers "set-cookie"])))
        (holds (= 303 (:status positive)))
        (holds (= confirm-path (get-in positive [:headers "location"])))
        (holds (nil? (get-in positive [:headers "set-cookie"])))
        (holds (empty? (event-values events :session)))
        (holds (empty? (event-values events :end)))))))

(deftest disabled-configuration-does-not-read-the-body-and-valid-route-honors-the-body-limit
  (doseq [options [{:proof-key nil}
                   {:origin "http://idp.example.test" :secure? false}]]
    (with-handler options
      (fn [app events logs]
        (let [{:keys [stream consumed extra-attempts]} (counted-stream (apply str (repeat 8193 "x")))
              response (invoke app (start-post stream {"origin" other-origin
                                                       "content-type" "application/x-www-form-urlencoded"}) logs)]
          (holds (= 404 (:status response)))
          (holds (nil? (get-in response [:headers "set-cookie"])))
          (holds (zero? @consumed))
          (holds (zero? @extra-attempts))
          (holds (empty? (event-values events :session)))
          (holds (empty? (event-values events :end)))))))
  (with-handler
    (fn [app events logs]
      (let [{:keys [stream consumed extra-attempts]}
            (counted-stream (str "state=" (apply str (repeat 19994 "a"))))
            response (invoke app (start-post stream {"origin" other-origin
                                                     "content-type" "application/x-www-form-urlencoded"}) logs)]
        (holds (= 413 (:status response)))
        (holds (nil? (get-in response [:headers "set-cookie"])))
        (holds (= 8193 @consumed))
        (holds (zero? @extra-attempts))
        (holds (empty? (event-values events :session)))
        (holds (empty? (event-values events :end)))))))

(deftest absent-session-cancel-expiry-and-commit-failure-are-local
  (with-handler {:realm-row {:id realm-id :display_name realm-name :active false}}
    (fn [app events logs]
      (let [response (invoke app (confirm-get (cookie (session-cookie session-a) (csrf-cookie csrf-a))) logs)]
        (holds (= 404 (:status response)))
        (holds (empty? (event-values events :session)))
        (holds (empty? (event-values events :end))))))
  (with-handler {:session-result (fn [& _] {:status :absent})}
    (fn [app events logs]
      (let [response (invoke app (confirm-get (cookie (session-cookie session-a) (csrf-cookie csrf-a))) logs)]
        (holds (= 200 (:status response)))
        (holds (str/includes? (:body response) "Não há sessão de login único ativa"))
        (holds (nil? (get-in response [:headers "set-cookie"])))
        (holds (empty? (event-values events :end))))))
  (with-handler {:end-result {:status :reconfirm}}
    (fn [app events logs]
      (let [cancel (invoke app {:request-method :get :uri cancel-path :headers {}} logs)
            stale-proof (proof-for session-a csrf-a 1)
            stale (invoke app (confirm-post (cookie (session-cookie session-a) (csrf-cookie csrf-a))
                                            (confirm-body csrf-a stale-proof) {}) logs)]
        (holds (= 200 (:status cancel)))
        (holds (empty? (event-values events :session)))
        (holds (= 403 (:status stale)))
        (holds (= [[::ds realm-id session-a 1]] (event-values events :end)))
        (holds (no-session-cookie? stale))
        (holds (nil? (get-in stale [:headers "set-cookie"])))
        (holds (no-secret-output? stale [session-a csrf-a stale-proof])))))
  (with-handler {:end-result {:status :absent}}
    (fn [app events logs]
      (let [proof (proof-for session-a csrf-a issued-at)
            response (invoke app (confirm-post (cookie (session-cookie session-a) (csrf-cookie csrf-a))
                                               (confirm-body csrf-a proof) {}) logs)]
        (holds (= 200 (:status response)))
        (holds (nil? (get-in response [:headers "location"])))
        (holds (nil? (get-in response [:headers "set-cookie"])))
        (holds (= [[::ds realm-id session-a issued-at]] (event-values events :end)))
        (holds (no-secret-output? response [session-a csrf-a proof])))))
  (doseq [failure [(SQLException. "falha sintética") (ex-info "commit incerto" {:code :logout-commit-unknown})]]
    (with-handler {:end-result (fn [& _] (throw failure))}
      (fn [app events logs]
        (let [proof (proof-for session-a csrf-a issued-at)
              response (invoke app (confirm-post (cookie (session-cookie session-a) (csrf-cookie csrf-a))
                                                 (confirm-body csrf-a proof) {}) logs)]
          (holds (= 503 (:status response)))
          (holds (nil? (get-in response [:headers "location"])))
          (holds (nil? (get-in response [:headers "set-cookie"])))
          (holds (no-session-cookie? response))
          (holds (no-secret-output? response [session-a csrf-a proof]))
          (holds (= 1 (count (event-values events :end)))))))))

(deftest non-route-methods-and-paths-have-no-logout-effects
  (with-handler
    (fn [app events logs]
      (let [canonical (invoke app (start-get nil) logs)
            upper-path (str "/realms/" (str/upper-case (str realm-id)) "/end-session")]
        (holds (not= (str realm-id) (str/upper-case (str realm-id))))
        (holds (= 303 (:status canonical)))
        (doseq [request [{:request-method :delete :uri start-path :headers {}}
                         {:request-method :put :uri confirm-path :headers {}}
                         {:request-method :get :uri (str confirm-path "/extra") :headers {}}
                         {:request-method :get :uri upper-path :headers {}}]]
          (let [response (invoke app request logs)]
            (holds (= 404 (:status response)))
            (holds (no-session-cookie? response))))
        (holds (empty? (event-values events :session)))
        (holds (empty? (event-values events :end)))))))
