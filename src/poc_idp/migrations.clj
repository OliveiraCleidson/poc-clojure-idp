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
                 "migrations/V010__application_invitations.sql"
                 "migrations/V011__password_change.sql"
                 "migrations/V012__logout_all.sql"
                 "migrations/V013__invitation_delivery.sql"
                 "migrations/V014__password_recovery.sql"
                 "migrations/V015__api_resources.sql"
                 "migrations/V016__oauth_client_read.sql"
                 "migrations/V017__oauth_intents.sql"
                 "migrations/V018__oauth_redemptions.sql"
                 "migrations/V019__oauth_grants.sql"
                 "migrations/V020__oauth_confidential_clients.sql"
                 "migrations/V021__oauth_refresh_policy.sql"
                 "migrations/V022__oauth_refresh_rotation.sql"
                 "migrations/V023__oauth_introspection_credentials.sql"
                 "migrations/V024__oauth_access_introspection.sql"
                 "migrations/V025__oauth_userinfo.sql"
                 "migrations/V026__service_access.sql"
                 "migrations/V027__password_rehash.sql"
                 "migrations/V028__installation_master.sql"
                 "migrations/V029__mfa.sql"
                 "migrations/V030__oauth_authentication_controls.sql"
                 "migrations/V031__assertion_service_access.sql"
                 "migrations/V032__mfa_login_policy.sql"
                 "migrations/V033__installation_mfa_policy.sql"
                 "migrations/V034__realm_rename.sql"
                 "migrations/V035__oauth_target_mfa.sql"
                 "migrations/V036__realm_rename_reauthentication.sql"])

;; A fronteira da V006, sem cópia: repetida depois de todas as migrações, confere os objetos recém-criados
;; antes do commit.
(defn- boundary-check []
  (re-find #"(?s)-- >>> fronteira idp_api.*?-- <<< fronteira idp_api"
           (slurp (io/resource "migrations/V006__realm_administrators.sql"))))

(defn migrate! [ds]
  (jdbc/with-transaction [tx ds]
    (jdbc/execute-one! tx ["SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" "poc-idp:migrations"])
    (doseq [migration migrations]
      (jdbc/execute! tx [(slurp (io/resource migration))]))
    (jdbc/execute-one! tx ["SELECT set_config('poc_idp.installation_creation_lock_required', ?, true)"
                           (if (some #{"migrations/V033__installation_mfa_policy.sql"} migrations)
                             "true" "false")])
    (jdbc/execute-one! tx ["SELECT set_config('poc_idp.boundary_stage', 'final', true)"])
    (jdbc/execute! tx [(boundary-check)]))
  {:migrations (mapv #(last (str/split % #"/")) migrations) :applied true})
