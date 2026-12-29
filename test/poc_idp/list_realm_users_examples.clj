(ns poc-idp.list-realm-users-examples
  "Caracteriza os exemplos JSON de ListRealmUsers contra o Ring handler da suíte de integração."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [java.time Instant OffsetDateTime]
           [java.sql Timestamp]
           [java.util UUID]
           [java.net URLEncoder]))

(def ^:private example-files
  ["200-default-page.json"
   "200-capped-limit.json"
   "200-empty-page.json"
   "200-search-filtered-page.json"
   "400-invalid-pagination.json"
   "401-no-session.json"
   "403-no-mandate.json"
   "404-unknown-realm.json"])

(def ^:private user-keys #{"id" "email" "active" "created_at"})
(def ^:private uuid-pattern
  #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(defn- instant-string [value]
  (cond
    (instance? OffsetDateTime value) (str (.toInstant ^OffsetDateTime value))
    (instance? Timestamp value) (str (.toInstant ^Timestamp value))))

(defn- fixture-user [ds {:keys [realm id email]}]
  (let [row (jdbc/execute-one! ds
                               ["SELECT active, created_at FROM realm_users WHERE realm_id = ? AND id = ?"
                                realm id]
                               {:builder-fn rs/as-unqualified-lower-maps})]
    {"id" (str id)
     "email" email
     "active" (:active row)
     "created_at" (instant-string (:created_at row))}))

(defn- expected-users [filename ds ana bruno]
  (case filename
    "200-default-page.json" [(fixture-user ds ana) (fixture-user ds bruno)]
    "200-capped-limit.json" [(fixture-user ds ana) (fixture-user ds bruno)]
    "200-empty-page.json" []
    "200-search-filtered-page.json" [(fixture-user ds ana)]
    nil))

(defn- identity-label [email]
  (first (str/split email #"[-@]")))

(defn- valid-instant? [value]
  (and (string? value)
       (try (Instant/parse value) true
            (catch Exception _ false))))

(defn- example-users-valid? [filename example ds ana bruno]
  (let [users (get-in example ["response" "body" "users"])
        fixtures (expected-users filename ds ana bruno)]
    (and (vector? users)
         (= (count users) (count fixtures))
         (every? true?
                 (map (fn [user fixture]
                        (and (map? user)
                             (= user-keys (set (keys user)))
                             (string? (get user "id"))
                             (re-matches uuid-pattern (get user "id"))
                             (string? (get user "email"))
                             (= (identity-label (get user "email"))
                                (identity-label (get fixture "email")))
                             (= (get user "active") (get fixture "active"))
                             (valid-instant? (get user "created_at"))))
                      users fixtures)))))

(defn- valid-example? [example]
  (let [request (get example "request")
        response (get example "response")
        query (get request "query")]
    (and (map? example)
         (every? #{"request" "response" "precondition"} (keys example))
         (or (not (contains? example "precondition"))
             (string? (get example "precondition")))
         (map? request)
         (= #{"method" "path" "query"} (set (keys request)))
         (= "GET" (get request "method"))
         (string? (get request "path"))
         (re-matches #"/realms/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/admin/users"
                     (get request "path"))
         (map? query)
         (every? #{"q" "limit" "offset"} (keys query))
         (every? string? (vals query))
         (map? response)
         (= #{"status" "headers" "body"} (set (keys response)))
         (integer? (get response "status"))
         (map? (get response "headers"))
         (every? string? (keys (get response "headers")))
         (every? string? (vals (get response "headers")))
         (re-matches uuid-pattern (get (get response "headers") "x-correlation-id"))
         (map? (get response "body")))))

(defn- encode-query [query]
  (->> query
       (sort-by key)
       (map (fn [[key value]]
              (str (URLEncoder/encode key "UTF-8") "="
                   (URLEncoder/encode value "UTF-8"))))
       (str/join "&")))

(defn- read-json [body]
  (try (json/read-str body)
       (catch Exception _ ::invalid-json)))

(defn- json-types? [body]
  (and (map? body)
       (vector? (get body "users"))
       (instance? Long (get body "total"))
       (instance? Long (get body "limit"))
       (instance? Long (get body "offset"))
       (every? (fn [user]
                 (and (map? user)
                      (= user-keys (set (keys user)))
                      (string? (get user "id"))
                      (string? (get user "email"))
                      (instance? Boolean (get user "active"))
                      (valid-instant? (get user "created_at"))))
               (get body "users"))))

(defn- request-for [app example realm token]
  (let [path (get-in example ["request" "path"])
        uri (str/replace path #"/realms/[0-9a-f-]+/admin/users"
                         (str "/realms/" realm "/admin/users"))
        query (encode-query (get-in example ["request" "query"]))
        headers (cond-> {} token
                        (assoc "cookie" (str "idp_session_" realm "=" token)))]
    (app {:request-method :get
          :uri uri
          :headers headers
          :query-string (when-not (empty? query) query)})))

(defn- example-context [filename realm admin-token nonadmin-token]
  (case filename
    "401-no-session.json" [realm nil]
    "403-no-mandate.json" [realm nonadmin-token]
    "404-unknown-realm.json" [(str (UUID/randomUUID)) admin-token]
    [realm admin-token]))

(defn- expected-body [filename example ds ana bruno]
  (let [body (get-in example ["response" "body"])]
    (if (str/starts-with? filename "200-")
      (assoc body "users" (expected-users filename ds ana bruno))
      body)))

(defn- header-checks? [expected actual]
  (and (map? expected)
       (map? actual)
       (every? (fn [[header value]]
                 (let [header (str/lower-case header)
                       actual-value (get actual header)]
                   (if (= header "x-correlation-id")
                     (boolean (and (string? actual-value)
                                   (re-matches uuid-pattern actual-value)))
                     (= value actual-value))))
               expected)))

(defn assert-examples! [app ds realm admin-token ana nonadmin-token bruno]
  (let [examples-dir (io/file (System/getProperty "user.dir") "contracts" "examples")]
    (testing "os oito exemplos JSON de ListRealmUsers existem e caracterizam o Ring handler"
      (is (boolean (and (.isDirectory examples-dir)
                        (every? #(.isFile (io/file examples-dir %)) example-files)))
          "todos os exemplos JSON previstos estão presentes")
      (doseq [filename example-files]
        (let [file (io/file examples-dir filename)]
          (when (.isFile file)
            (let [example (read-json (slurp file))
                  valid? (boolean (valid-example? example))
                  users-valid? (if (and valid? (str/starts-with? filename "200-"))
                                 (boolean (example-users-valid? filename example ds ana bruno))
                                 true)]
              (testing filename
                (is valid? "JSON e request são válidos antes do dispatch")
                (when (and valid? (str/starts-with? filename "200-"))
                  (is users-valid? "users do exemplo refletem fixture, ordem, tipos e campos"))
                (when (and valid? users-valid?)
                  (let [[request-realm token] (example-context filename realm admin-token nonadmin-token)
                        response (request-for app example request-realm token)
                        expected-status (get-in example ["response" "status"])
                        expected-headers (get-in example ["response" "headers"])
                        expected (expected-body filename example ds ana bruno)
                        actual (read-json (:body response))]
                    (is (boolean (= expected-status (:status response))) "status corresponde")
                    (is (boolean (header-checks? expected-headers (:headers response)))
                        "headers documentados correspondem e a correlação indicada é UUID válido")
                    (is (boolean (= expected actual)) "JSON bruto mantém exatamente o corpo documentado")
                    (when (str/starts-with? filename "200-")
                      (is (boolean (json-types? actual))
                          "tipos JSON e datas ISO_INSTANT correspondem"))))))))))))
