(ns poc-idp.test-support
  (:require [clojure.string :as str]))

(def roles [:migration :admin :runtime])

(defn- database-name [url]
  (try
    (when (and (string? url)
               (re-matches #"jdbc:postgresql://(?:127\.0\.0\.1|localhost):[1-9][0-9]{0,4}/poc_idp_[a-z0-9_]+_test" url))
      (let [uri (java.net.URI. (subs url 5))
            host (.getHost uri)
            name (last (str/split (or (.getPath uri) "") #"/"))]
        (when (and (contains? #{"localhost" "127.0.0.1" "::1"} host)
                   (nil? (.getUserInfo uri))
                   (nil? (.getQuery uri))
                   (nil? (.getFragment uri)))
          name)))
    (catch Exception _ nil)))

(defn config-error [env]
  (let [canonical (get env "POC_IDP_TEST_DATABASE_URL")
        db-name (when canonical (database-name canonical))
        role-urls (map (fn [role]
                         (get env (str "IDP_" (str/upper-case (name role)) "_DATABASE_URL")))
                       roles)
        generic-url (get env "IDP_DATABASE_URL")
        usernames (map #(get env (str "IDP_" (str/upper-case (name %)) "_DATABASE_USER")) roles)
        passwords (map #(get env (str "IDP_" (str/upper-case (name %)) "_DATABASE_PASSWORD")) roles)]
    (cond
      (not= "1" (get env "POC_IDP_TEST_DISPOSABLE")) :missing-disposable-marker
      (nil? canonical) :missing-test-database-url
      (not (and db-name (str/ends-with? db-name "_test"))) :unsafe-test-database-url
      (some nil? role-urls) :missing-role-database-url
      (not-every? #(= canonical %) role-urls) :conflicting-role-database-url
      (and generic-url (not= canonical generic-url)) :conflicting-generic-database-url
      (some str/blank? usernames) :missing-role-database-user
      (some str/blank? passwords) :missing-role-database-password
      (not= 3 (count (set usernames))) :roles-must-use-distinct-users
      (not= 3 (count (set passwords))) :roles-must-use-distinct-passwords
      :else nil)))

(defn assert-disposable! []
  (when-let [error (config-error (into {} (System/getenv)))]
    (throw (ex-info "Destino de teste recusado" {:code :unsafe-test-destination :reason error})))
  true)
