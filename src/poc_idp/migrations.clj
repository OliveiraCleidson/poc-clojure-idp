(ns poc-idp.migrations
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [next.jdbc :as jdbc]))

(def migrations ["migrations/V001__create_realms.sql"
                 "migrations/V002__users_and_sessions.sql"
                 "migrations/V003__realm_session_epoch.sql"
                 "migrations/V004__realm_user_session_fk.sql"
                 "migrations/V005__user_lifecycle_audit.sql"
                 "migrations/V006__realm_administrators.sql"
                 "migrations/V007__applications.sql"
                 "migrations/V008__application_clients.sql"
                 "migrations/V009__application_access.sql"
                 "migrations/V010__application_invitations.sql"])

(defn migrate! [ds]
  (jdbc/with-transaction [tx ds]
    (jdbc/execute-one! tx ["SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" "poc-idp:migrations"])
    (doseq [migration migrations]
      (jdbc/execute! tx [(slurp (io/resource migration))])))
  {:migrations (mapv #(last (str/split % #"/")) migrations) :applied true})
