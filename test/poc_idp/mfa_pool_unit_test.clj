(ns poc-idp.mfa-pool-unit-test
  "Configuração sintética e fronteiras do pool MFA; sem ambiente real ou banco."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.mfa-pool :as pool])
  (:import [java.util Arrays Base64]))

(def ^:private key-text (.encodeToString (Base64/getEncoder) (byte-array (repeat 32 (byte 7)))))
(def ^:private logout-key (.encodeToString (Base64/getEncoder) (byte-array 32)))
(def ^:private base-env
  {"IDP_RUNTIME_DATABASE_URL" "jdbc:postgresql://db.example.test/idp?sslmode=verify-full"
   "IDP_RUNTIME_DATABASE_USER" "runtime-user" "IDP_RUNTIME_DATABASE_PASSWORD" "synthetic-runtime-password"
   "IDP_ASSERTION_DATABASE_USER" "issuer-user" "IDP_ASSERTION_DATABASE_PASSWORD" "synthetic-issuer-password"
   "IDP_ADMIN_DATABASE_USER" "operator-user" "IDP_ADMIN_DATABASE_PASSWORD" "synthetic-operator-password"
   "IDP_LOGOUT_PROOF_KEY" logout-key})
(def ^:private mfa-env
  (assoc base-env "IDP_MFA_DATABASE_USER" "factor-user"
         "IDP_MFA_DATABASE_PASSWORD" "synthetic-factor-password"
         "IDP_MFA_ENCRYPTION_KEY" key-text))

(deftest configuration-is-optional-only-when-undeclared
  (is (false? (pool/enabled? (constantly nil))))
  (is (true? (pool/enabled? mfa-env)))
  (is (= "IDP_MFA_DATABASE" ((ns-resolve 'poc-idp.db 'variables-prefix) :mfa)))
  (is (= (base-env "IDP_RUNTIME_DATABASE_URL") (db/configured-url :mfa base-env)))
  (doseq [env [(assoc base-env "IDP_MFA_DATABASE_USER" "")
               (dissoc mfa-env "IDP_MFA_DATABASE_USER")
               (dissoc mfa-env "IDP_MFA_DATABASE_PASSWORD")
               (dissoc mfa-env "IDP_MFA_ENCRYPTION_KEY")
               (assoc mfa-env "IDP_MFA_DATABASE_URL" (base-env "IDP_RUNTIME_DATABASE_URL"))
               (assoc mfa-env "IDP_MFA_DATABASE_USER" "runtime-user")
               (assoc mfa-env "IDP_MFA_DATABASE_PASSWORD" "synthetic-issuer-password")
               (assoc mfa-env "IDP_MFA_ENCRYPTION_KEY" logout-key)
               (assoc mfa-env "IDP_MFA_ENCRYPTION_KEY" "not-base64")
               (assoc mfa-env "IDP_MFA_ENCRYPTION_KEY" (.encodeToString (Base64/getEncoder) (byte-array 31)))]]
    (let [failure (try (pool/enabled? env) nil (catch clojure.lang.ExceptionInfo e e))]
      (is (= :configuration (:code (ex-data failure))))
      (is (nil? (ex-cause failure)))
      (is (= "Configuração MFA inválida" (ex-message failure))))))

(def ^:private runtime-facts {:login "runtime" :plain true :not_mfa true :not_issuer true :reachable_functions true})
(def ^:private emitter-facts {:login "issuer" :not_mfa true :reachable_functions true})
(def ^:private verifier-facts {:login "factor" :own_role true :plain true :role_nologin true :role_plain true
                               :verifier_member true :not_operator true :not_issuer true :required_functions true
                               :only_mfa_functions true :dedicated true :no_admin_option true})

(deftest refusal-covers-effective-authority-and-admin-option
  (is (nil? (pool/refusal runtime-facts emitter-facts verifier-facts)))
  (is (nil? (pool/refusal runtime-facts nil verifier-facts)))
  (is (= :same-login (pool/refusal runtime-facts nil (assoc verifier-facts :login "runtime"))))
  (is (= :runtime-role-access (pool/refusal (assoc runtime-facts :reachable_functions false) nil verifier-facts)))
  (is (= :issuer-role-access (pool/refusal runtime-facts (assoc emitter-facts :reachable_functions false) verifier-facts)))
  (is (= :verifier-privileges (pool/refusal runtime-facts nil (assoc verifier-facts :no_admin_option false))))
  (is (= :verifier-privileges (pool/refusal runtime-facts nil (assoc verifier-facts :only_mfa_functions false))))
  (is (= :verifier-privileges (pool/refusal runtime-facts nil (assoc verifier-facts :required_functions false)))))

(deftest verifier-contract-adds-the-exact-recovery-signature
  (let [signatures @(ns-resolve 'poc-idp.mfa-pool 'mfa-functions)]
    (is (= ["idp_api.mfa_challenge(uuid,uuid,bigint,bigint)"
            "idp_api.publish_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea)"
            "idp_api.begin_mfa_enrollment(uuid,uuid,bigint,bigint,uuid,smallint,bytea,bytea,bytea,bytea)"
            "idp_api.mfa_enrollment_challenge(uuid,uuid,uuid,bytea)"
            "idp_api.confirm_mfa_enrollment(uuid,uuid,uuid,bytea,bigint,bytea[],uuid)"
            "idp_api.redeem_mfa_recovery_code(uuid,uuid,bigint,bigint,bytea,bytea,uuid)"
            "idp_api.publish_bound_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea,uuid,bytea,uuid)"]
           signatures))))

(deftest verify-refuses-effective-function-access-through-set-role-chain
  (let [by-connection (atom {})
        queries (atom [])]
    (with-redefs [jdbc/get-connection (fn [ds]
                                        (when-not ds (throw (Exception. "nil datasource")))
                                        (let [c (reify java.sql.Connection (close [_] nil))]
                                          (swap! by-connection assoc c ds) c))
                  jdbc/execute-one! (fn [connection [sql] _]
                                      (swap! queries conj sql)
                                      (case (@by-connection connection)
                                        :runtime (assoc runtime-facts :reachable_functions false)
                                        :verifier verifier-facts))
                  db/parameter-exposure (constantly nil)]
      (let [failure (try (pool/verify! :runtime nil :verifier) nil
                         (catch clojure.lang.ExceptionInfo e e))]
        (is (= :mfa-authority (:code (ex-data failure))))
        (is (= :runtime-role-access (:reason (ex-data failure))))
        (is (= 2 (count @queries)))
        (doseq [signature @(ns-resolve 'poc-idp.mfa-pool 'mfa-functions)]
          (is (some #(str/includes? % signature) @queries)))
        (is (some #(str/includes? % "pg_has_role(session_user, r.oid, 'MEMBER')") @queries))
        (is (some #(str/includes? % "p.oid <> ALL") @queries))
        ;; Sete, escrito aqui: a consulta deriva o número da lista.
        (is (some #(str/includes? % "count(*) = 7 AND bool_and") @queries))))))

(deftest verify-skips-nil-emitter-connection-and-checks-present-emitter
  (let [opened (atom [])
        facts-by-connection (atom {})
        connection (fn [ds]
                     (when (nil? ds) (throw (Exception. "nil datasource")))
                     (let [c (reify java.sql.Connection (close [_] nil))]
                       (swap! opened conj ds)
                       (swap! facts-by-connection assoc c ds)
                       c))]
    (with-redefs [jdbc/get-connection connection
                  jdbc/execute-one! (fn [conn _ _] (case (@facts-by-connection conn)
                                                     :runtime runtime-facts :issuer emitter-facts
                                                     :verifier verifier-facts))
                  db/parameter-exposure (constantly nil)]
      (is (nil? (pool/verify! :runtime nil :verifier)))
      (is (= [:runtime :verifier] @opened))
      (reset! opened [])
      (is (nil? (pool/verify! :runtime :issuer :verifier)))
      (is (= [:runtime :verifier :issuer] @opened)))))

(deftest open-passes-the-validated-config-and-closes-on-failure
  (let [seen (atom [])
        open (fn [fail?]
               (reset! seen [])
               (with-redefs [db/datasource (fn [purpose config] (swap! seen conj [:datasource purpose config]) :mfa-ds)
                             db/close! (fn [ds] (swap! seen conj [:close ds]))
                             pool/verify! (fn [runtime emitter verifier]
                                            (swap! seen conj [:verify runtime emitter verifier])
                                            (when fail? (throw (Exception. "hidden"))))]
                 (pool/open! :runtime nil mfa-env)))]
    (is (nil? (pool/open! :runtime nil (constantly nil))))
    (let [opened (open false)]
      (is (= :mfa-ds (:datasource opened)))
      (is (Arrays/equals (byte-array (repeat 32 (byte 7))) ^bytes (:encryption-key opened)))
      (is (= [:datasource :mfa {:url (base-env "IDP_RUNTIME_DATABASE_URL")
                                :user "factor-user" :password "synthetic-factor-password"}]
             (first @seen)))
      (is (= [:verify :runtime nil :mfa-ds] (second @seen))))
    (let [failure (try (open true) nil (catch clojure.lang.ExceptionInfo e e))]
      (is (= :mfa-authority (:code (ex-data failure))))
      (is (nil? (ex-cause failure)))
      (is (= :close (first (last @seen)))))))

(deftest issuer-query-failure-or-missing-facts-refuses-and-closes-everything
  (doseq [issuer-result [:throws :missing]]
    (let [opened (atom [])
          closed (atom [])
          by-connection (atom {})]
      (with-redefs [db/datasource (fn [_ _] :mfa-pool)
                    db/close! (fn [ds] (swap! closed conj ds))
                    jdbc/get-connection (fn [ds]
                                          (when (nil? ds) (throw (Exception. "nil datasource")))
                                          (let [connection (reify java.sql.Connection
                                                             (close [_] (swap! closed conj ds)))]
                                            (swap! opened conj ds)
                                            (swap! by-connection assoc connection ds)
                                            connection))
                    jdbc/execute-one! (fn [connection _ _]
                                        (case (@by-connection connection)
                                          :runtime runtime-facts
                                          :mfa-pool verifier-facts
                                          :issuer (case issuer-result
                                                    :throws (throw (java.sql.SQLException. "synthetic issuer query failure"))
                                                    :missing nil)))
                    db/parameter-exposure (constantly nil)]
        (let [failure (try (pool/open! :runtime :issuer mfa-env) nil
                           (catch clojure.lang.ExceptionInfo e e))]
          (is (= :mfa-authority (:code (ex-data failure))))
          (is (nil? (ex-cause failure)))
          (is (= [:runtime :mfa-pool :issuer] @opened))
          (is (= #{:runtime :mfa-pool :issuer} (set @closed))))))))

(deftest close-wipes-key-even-when-pool-close-fails
  (let [key (byte-array (repeat 32 (byte 9)))
        failure (with-redefs [db/close! (fn [_] (throw (Exception. "hidden")))]
                  (try (pool/close! {:datasource :mfa-ds :encryption-key key}) nil
                       (catch clojure.lang.ExceptionInfo e e)))]
    (is (= :mfa-close (:code (ex-data failure))))
    (is (nil? (ex-cause failure)))
    (is (every? zero? key))))

;; O SQL só se prova no banco; aqui se fixa o que a prontidão pergunta.
(deftest readiness-asks-about-the-whole-factor-schema-without-needing-the-pool
  (let [queries (atom [])
        answer (fn [_ [sql] _] (swap! queries conj sql) {:ok true})]
    (with-redefs [jdbc/execute-one! answer]
      (is (true? (db/ready? :runtime))))
    (let [asked (str/join "\n" @queries)]
      (doseq [table ["mfa_factors" "mfa_recovery_codes" "mfa_enrollment_authorizations" "mfa_enrollments"]]
        (is (str/includes? asked (str "'public." table "'")) table))
      (doseq [column ["recovery_attempts" "recovery_window_started_at"]]
        (is (str/includes? asked (str "'" column "'")) column))
      (doseq [function ["mfa_challenge" "publish_mfa_session" "begin_mfa_enrollment" "mfa_enrollment_challenge"
                        "confirm_mfa_enrollment" "redeem_mfa_recovery_code" "publish_bound_mfa_session"
                        "authorize_mfa_enrollment"]]
        (is (str/includes? asked (str "'" function "'")) function))
      (is (not (str/includes? asked "idp_mfa_login"))))))
