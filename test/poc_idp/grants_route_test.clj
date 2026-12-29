(ns poc-idp.grants-route-test
  "Borda Ring das telas de concessões, sem banco: realm, adaptador e sessão são substituídos, então nada aqui prova a
  V019. Sessão e CSRF sintéticos; as asserções comparam booleanos."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.auth :as auth]
            [poc-idp.oauth.grants :as oauth-grants]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream StringWriter]
           [java.nio.charset StandardCharsets]
           [java.sql SQLException]
           [java.time Instant]))

(def ^:private origin "https://idp.example.test")
(def ^:private realm-id #uuid "00000000-0000-4000-8000-000000000001")
(def ^:private first-grant #uuid "00000000-0000-4000-8000-00000000000a")
(def ^:private second-grant #uuid "00000000-0000-4000-8000-00000000000b")
(def ^:private client-id #uuid "00000000-0000-4000-8000-0000000000aa")
(def ^:private session (apply str (repeat 43 "s")))
(def ^:private csrf (apply str (repeat 43 "c")))
(def ^:private path (str "/realms/" realm-id "/grants"))
(def ^:private session-pair (str "idp_session_" realm-id "=" session))
(def ^:private csrf-pair (str "idp_csrf_" realm-id "=" csrf))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private concessions
  [{:grant-id second-grant :client-id client-id :application-name "<script>\"A&B'</script>" :resource-key "cursos"
    :environment "prod" :audience "https://api.example.test/cursos" :scopes #{"cursos:ler" "cursos:escrever"}
    :openid? true :granted-at (Instant/parse "2026-01-02T23:04:05Z")}
   {:grant-id first-grant :client-id client-id :application-name "Lena" :resource-key "pedidos" :environment "hml"
    :audience "https://api.example.test/pedidos" :scopes #{"pedidos:ler"} :openid? false
    :granted-at (Instant/parse "2026-01-01T03:04:05Z")}])

(defn- with-stubs
  "Chama (f chamadas) com realm, adaptador e sessão substituídos. chamadas guarda o que chegou ao adaptador."
  [{:keys [realm listed revoked]
    :or {realm {:id realm-id :display_name "Realm <Um>" :active true}
         listed {:status :ok :grants concessions}
         revoked (constantly {:status :ok})}}
   f]
  (let [calls (atom [])]
    (with-redefs [realms/find-by-id (fn [_ id] (when (= id realm-id) realm))
                  oauth-grants/list-grants (fn [_ r s]
                                             (swap! calls conj [:list r s])
                                             (if (fn? listed) (listed) listed))
                  oauth-grants/revoke! (fn [_ r s g c] (swap! calls conj [:revoke r s g c]) (revoked g))
                  auth/session-user (fn [& _] {:email "ana@example.test"})]
      (f calls))))

(defn- invoke [request]
  (let [app (server/handler ::ds origin true)
        writer (StringWriter.)
        response (binding [*out* writer]
                   (app (cond-> request
                          (:body request) (assoc :body (ByteArrayInputStream.
                                                        (.getBytes ^String (:body request)
                                                                   StandardCharsets/UTF_8))))))]
    (assoc response :log (str writer))))

(defn- cookies [& pairs]
  (str/join "; " pairs))

(defn- page [uri cookie]
  {:request-method :get :uri uri :headers {"cookie" cookie}})

(defn- revoke [grant-id]
  {:request-method :post
   :uri (str path "/" grant-id "/revoke")
   :headers {"origin" origin "content-type" "application/x-www-form-urlencoded"
             "cookie" (cookies session-pair csrf-pair)}
   :body (str "csrf=" csrf)})

(defn- occurrences [text part]
  (count (re-seq (re-pattern (java.util.regex.Pattern/quote part)) text)))

(defn- no-data? [{:keys [body]}]
  (not-any? #(str/includes? (str body) %) ["<section>" "Lena" "pedidos" (str client-id) (str first-grant) session]))

(deftest the-list-shows-what-tells-grants-apart-and-nothing-of-the-session
  (with-stubs {}
    (fn [calls]
      (let [{:keys [status headers body log]} (invoke (page path (cookies session-pair csrf-pair)))]
        (holds (= 200 status))
        (holds (= [[:list realm-id session]] @calls))
        (holds (= ["no-store" "same-origin" nil]
                  (mapv headers ["cache-control" "referrer-policy" "set-cookie"])))
        (holds (str/includes? (get headers "content-security-policy") "form-action 'self';"))
        (holds (not (str/includes? body "<script")))
        (doseq [expected ["Concessões em Realm &lt;Um&gt;" "&lt;script&gt;&quot;A&amp;B&#39;&lt;/script&gt;"
                          "<dd>Lena</dd>" (str client-id) "<dd>cursos</dd>" "<dd>pedidos</dd>" "<dd>prod</dd>"
                          "<dd>hml</dd>" "https://api.example.test/cursos" "https://api.example.test/pedidos"
                          "<li>cursos:escrever</li><li>cursos:ler</li>" "<li>pedidos:ler</li>"
                          "<dd>Sim</dd>" "<dd>Não</dd>" "02/01/2026 23:04:05 UTC" "01/01/2026 03:04:05 UTC"
                          "você continua conectado" "Tokens já emitidos podem continuar valendo até expirar"
                          (str "action=\"" path "/" first-grant "/revoke\"")
                          (str "action=\"" path "/" second-grant "/revoke\"")]]
          (holds (str/includes? body expected)))
        (holds (= 2 (occurrences body (str "name=\"csrf\" value=\"" csrf "\""))))
        (holds (= 2 (occurrences body "<button type=\"submit\" aria-describedby=\"grant-")))
        (holds (not (re-find #"(?i)name=\"proof\"|bearer|eyJ" body)))
        (holds (not (str/includes? (str body log) session)))
        (holds (not (str/includes? log csrf)))))))

(defn- sections [body]
  (vec (re-seq #"(?s)<section>.*?</section>" body)))

(defn- ids-of
  "O identificador exibido, o do elemento que descreve o botão, o que o botão referencia e o da ação."
  [section]
  (mapv #(second (re-find % section))
        [#"<dd id=\"grant-[0-9a-f-]{36}\">([0-9a-f-]{36})</dd>"
         #"<dd id=\"grant-([0-9a-f-]{36})\">"
         #"<button type=\"submit\" aria-describedby=\"grant-([0-9a-f-]{36})\">Revogar</button>"
         #"/grants/([0-9a-f-]{36})/revoke"]))

(defn- submission
  "O POST que o navegador faria com o formulário desta seção: ação e par nome=valor lidos dela, e o cookie do GET."
  [jar section]
  (let [[_ action inner] (re-find #"<form method=\"post\" action=\"([^\"]+)\">(.*?)</form>" section)
        [_ field value] (re-find #"^<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"><button " (str inner))]
    {:request-method :post
     :uri action
     :headers {"origin" origin "content-type" "application/x-www-form-urlencoded" "cookie" jar}
     :body (str field "=" value)}))

(deftest identical-entries-keep-their-own-id-and-action-and-only-the-chosen-one-leaves
  ;; Iguais em tudo, até no instante; o adaptador substituto só tira da lista a que recebeu.
  (let [twins (atom (mapv #(assoc (second concessions) :grant-id %) [first-grant second-grant]))
        drop-one (fn [grant-id]
                   (swap! twins (fn [all] (filterv #(not= grant-id (:grant-id %)) all)))
                   {:status :ok})]
    (with-stubs {:listed (fn [] {:status :ok :grants @twins}) :revoked drop-one}
      (fn [calls]
        (let [opened (invoke (page path session-pair))
              jar (cookies session-pair (first (str/split (get-in opened [:headers "set-cookie"]) #";" 2)))
              shown (fn [] (sections (:body (invoke (page path jar)))))
              [left right :as both] (sections (:body opened))
              id (str first-grant)
              other (str second-grant)]
          (holds (= 2 (count both)))
          (holds (= [[id id id id] [other other other other]] (mapv ids-of both)))
          (holds (= (str/replace left id "ID") (str/replace right other "ID")))
          (reset! calls [])
          (holds (= 303 (:status (invoke (submission jar right)))))
          (holds (= [[:revoke second-grant]] (mapv (juxt first #(nth % 3)) @calls)))
          (holds (= [[id id id id]] (mapv ids-of (shown)))))))))

(deftest a-missing-csrf-cookie-is-set-once-and-used-by-the-forms
  (with-stubs {}
    (fn [_]
      (let [{:keys [headers body]} (invoke (page path session-pair))
            set-cookie (get headers "set-cookie")
            value (second (re-find (re-pattern (str "^idp_csrf_" realm-id "=([A-Za-z0-9_-]{43});")) set-cookie))]
        (holds (str/includes? set-cookie (str "Path=/realms/" realm-id "/; Secure; SameSite=Lax")))
        (holds (= 2 (occurrences body (str "name=\"csrf\" value=\"" value "\""))))))))

(deftest the-empty-list-and-the-invalid-session
  (with-stubs {:listed {:status :ok :grants []}}
    (fn [_]
      (let [{:keys [status body]} (invoke (page path (cookies session-pair csrf-pair)))]
        (holds (= 200 status))
        (holds (str/includes? body "Nenhuma concessão vigente."))
        (holds (not (str/includes? body "<form"))))))
  (with-stubs {:listed {:status :session-invalid}}
    (fn [calls]
      (doseq [[cookie sent] [[(cookies session-pair csrf-pair) session] ["outro=1" nil]]]
        (reset! calls [])
        (let [response (invoke (page path cookie))]
          (holds (= [303 (str "/realms/" realm-id "/login") ""]
                    [(:status response) (get-in response [:headers "location"]) (:body response)]))
          (holds (= [[:list realm-id sent]] @calls)))))))

(deftest the-list-refuses-queries-and-ambiguous-cookies-without-reading
  (with-stubs {}
    (fn [calls]
      (doseq [request [(assoc (page path (cookies session-pair csrf-pair)) :query-string "a=1")
                       (page path (cookies session-pair session-pair csrf-pair))
                       (page path (cookies session-pair csrf-pair csrf-pair))
                       (page path (cookies session-pair (str csrf-pair ",outro=1")))
                       (page path (cookies (str "idp_session_" realm-id) csrf-pair))]]
        (let [response (invoke request)]
          (holds (= 403 (:status response)))
          (holds (no-data? response))))
      (holds (= [] @calls)))))

(deftest a-revocation-redirects-only-after-ok-with-a-server-correlation
  (with-stubs {}
    (fn [calls]
      (let [sent (assoc-in (revoke first-grant) [:headers "x-correlation-id"]
                           "ffffffff-ffff-4fff-8fff-ffffffffffff")
            {:keys [status headers log]} (invoke sent)
            [[action realm token grant correlation]] @calls]
        (holds (= [303 path "no-store" nil]
                  [status (get headers "location") (get headers "cache-control") (get headers "set-cookie")]))
        (holds (= [1 :revoke realm-id session first-grant] [(count @calls) action realm token grant]))
        (holds (= (str correlation) (get headers "x-correlation-id")))
        (holds (not= "ffffffff-ffff-4fff-8fff-ffffffffffff" (str correlation)))
        (holds (not-any? #(str/includes? log %) [session csrf])))))
  (testing "recusas do adaptador"
    (with-stubs {:revoked (constantly {:status :not-found})}
      (fn [_]
        (let [answers (mapv #(select-keys (invoke (revoke %)) [:status :body]) [first-grant second-grant])]
          (holds (= 404 (:status (first answers))))
          (holds (apply = answers))
          (holds (no-data? (first answers))))))
    (with-stubs {:revoked (constantly {:status :session-invalid})}
      (fn [_]
        (let [response (invoke (revoke first-grant))]
          (holds (= 401 (:status response)))
          (holds (nil? (get-in response [:headers "location"])))
          (holds (no-data? response)))))
    (with-stubs {:revoked (fn [_] (throw (SQLException. "sintética")))}
      (fn [_]
        (let [response (invoke (revoke first-grant))]
          (holds (= 503 (:status response)))
          (holds (nil? (get-in response [:headers "location"]))))))))

(deftest a-refused-form-never-reaches-the-adapter
  (with-stubs {}
    (fn [calls]
      (let [request (revoke first-grant)
            with (fn [header value] (assoc-in request [:headers header] value))
            jar (fn [& pairs] (with "cookie" (apply cookies pairs)))]
        (doseq [[label refused]
                [["sem Origin" (update request :headers dissoc "origin")]
                 ["outra origem" (with "origin" "https://attacker.example.test")]
                 ["origem nula" (with "origin" "null")]
                 ["sem TLS" (with "origin" "http://idp.example.test")]
                 ["outra porta" (with "origin" "https://idp.example.test:8443")]
                 ["sufixo no host" (with "origin" "https://idp.example.test.attacker.test")]
                 ["origem com caminho" (with "origin" "https://idp.example.test/x")]
                 ["sem csrf" (assoc request :body "")]
                 ["csrf errado" (assoc request :body (str "csrf=" session))]
                 ["csrf vazio" (assoc request :body "csrf=")]
                 ["campo a mais" (assoc request :body (str "csrf=" csrf "&extra=1"))]
                 ["campo repetido" (assoc request :body (str "csrf=" csrf "&csrf=" csrf))]
                 ["percent inválido" (assoc request :body (str "csrf=" csrf "&x=%zz"))]
                 ["query" (assoc request :query-string "csrf=1")]
                 ["texto" (with "content-type" "text/plain")]
                 ["multipart" (with "content-type" "multipart/form-data; boundary=x")]
                 ["sem cookie de CSRF" (jar session-pair)]
                 ["CSRF repetido" (jar session-pair csrf-pair csrf-pair)]
                 ["sessão repetida" (jar session-pair session-pair csrf-pair)]
                 ["vírgula no cookie" (jar session-pair (str csrf-pair ",outro=1"))]]]
          (testing label
            (let [response (invoke refused)]
              (holds (= 403 (:status response)))
              (holds (nil? (get-in response [:headers "location"])))
              (holds (no-data? response)))))
        (testing "corpo acima do limite"
          (holds (= 413 (:status (invoke (assoc request :body (str "csrf=" (apply str (repeat 8192 "c")))))))))
        (holds (= [] @calls))))))

(deftest only-the-listed-methods-and-paths-exist
  (with-stubs {}
    (fn [calls]
      (let [cookie (cookies session-pair csrf-pair)]
        (doseq [request [(page (str path "/" first-grant "/revoke") cookie)
                         (assoc (revoke first-grant) :uri path)
                         (assoc (revoke first-grant) :request-method :delete)
                         (page (str path "/" (str/upper-case (str first-grant)) "/revoke") cookie)
                         (page (str path "/x/revoke") cookie)]]
          (let [response (invoke request)]
            (holds (= 404 (:status response)))
            (holds (no-data? response))))
        (holds (= [] @calls))))))

(deftest an-unknown-or-inactive-realm-reads-nothing
  (doseq [[realm status] [[nil 404] [{:id realm-id :display_name "Parado" :active false} 403]]]
    (with-stubs {:realm realm}
      (fn [calls]
        (doseq [request [(page path (cookies session-pair csrf-pair)) (revoke first-grant)]]
          (let [response (invoke request)]
            (holds (= status (:status response)))
            (holds (no-data? response))))
        (holds (= [] @calls))))))

(deftest the-session-page-links-to-the-grants
  (with-stubs {}
    (fn [_]
      (let [{:keys [status body]} (invoke (page (str "/realms/" realm-id "/session") session-pair))]
        (holds (= 200 status))
        (holds (str/includes? body (str "<a href=\"" path "\">Concessões a aplicações</a>")))))))

(deftest the-log-of-a-grant-post-tells-the-size-refusal-from-the-handled-form
  (with-stubs {}
    (fn [calls]
      (let [answer (fn [request]
                     (let [{:keys [status log]} (invoke request)
                           line (json/read-str log)]
                       [status (contains? line "csrf_match") (get line "csrf_match")]))]
        (holds (= [303 true nil] (answer (revoke first-grant))))
        (holds (= [413 true false]
                  (answer (assoc (revoke first-grant) :body (str "csrf=" (apply str (repeat 8192 "c")))))))
        (holds (= 1 (count @calls)))))))

(deftest a-handler-built-beforehand-reads-the-vars-of-each-request
  (let [app (server/handler ::ds origin true)
        revocation (fn []
                     (let [request (revoke first-grant)
                           body (ByteArrayInputStream. (.getBytes ^String (:body request) StandardCharsets/UTF_8))]
                       (binding [*out* (StringWriter.)]
                         (:status (app (assoc request :body body))))))]
    (with-stubs {}
      (fn [calls]
        (holds (= 303 (revocation)))
        (with-redefs [server/same-origin? (constantly false)]
          (holds (= 403 (revocation))))
        (holds (= 303 (revocation)))
        (holds (= 2 (count @calls)))))))
