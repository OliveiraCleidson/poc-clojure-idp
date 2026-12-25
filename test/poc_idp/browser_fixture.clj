(ns poc-idp.browser-fixture
  (:require [clojure.data.json :as json]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.test-support :as test-support])
  (:import [java.util UUID]))

(def email "browser-fixture@example.test")
(def password-a "Synthetic-browser-A-pass-2026!")
(def password-b "Synthetic-browser-B-pass-2026!")

(defn -main [& _]
  (test-support/assert-disposable!)
  (with-open [migration-ds (db/datasource :migration)
              admin-ds (db/datasource :admin)]
    (migrations/migrate! migration-ds)
    (let [suffix (str (UUID/randomUUID))
          a (realms/create! admin-ds (str "Realm A " suffix))
          b (realms/create! admin-ds (str "Realm B " suffix))]
      (auth/provision! admin-ds (:id a) email (.toCharArray password-a))
      (auth/provision! admin-ds (:id b) email (.toCharArray password-b))
      (println (json/write-str {"realm_a" (str (:id a)) "realm_b" (str (:id b)) "email" email})))))
