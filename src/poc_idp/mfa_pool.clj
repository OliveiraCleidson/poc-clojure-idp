(ns poc-idp.mfa-pool
  "Configuração e abertura do pool exclusivo de verificação humana; não integra fluxo de fator."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db])
  (:import [java.util Arrays Base64]))

(def ^:private mfa-functions
  ["idp_api.mfa_challenge(uuid,uuid,bigint,bigint)"
   "idp_api.publish_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea)"
   "idp_api.begin_mfa_enrollment(uuid,uuid,bigint,bigint,uuid,smallint,bytea,bytea,bytea,bytea)"
   "idp_api.mfa_enrollment_challenge(uuid,uuid,uuid,bytea)"
   "idp_api.confirm_mfa_enrollment(uuid,uuid,uuid,bytea,bigint,bytea[],uuid)"
   "idp_api.redeem_mfa_recovery_code(uuid,uuid,bigint,bigint,bytea,bytea,uuid)"
   "idp_api.publish_bound_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea,uuid,bytea,uuid)"])

(def ^:private function-oids
  (str "ARRAY[" (str/join ", " (map #(str "to_regprocedure('" % "')::oid") mfa-functions)) "]::oid[]"))

(def ^:private reachable-function-power
  (str "NOT EXISTS (SELECT 1 FROM pg_roles r JOIN pg_proc p ON p.oid = ANY(" function-oids ") "
       "WHERE (r.rolname = session_user OR pg_has_role(session_user, r.oid, 'MEMBER')) "
       "AND has_function_privilege(r.oid, p.oid, 'EXECUTE')) AS reachable_functions"))

(def ^:private runtime-facts
  (str "SELECT session_user::text AS login, "
       "(SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) "
       "FROM pg_roles WHERE rolname = session_user) AS plain, "
       "NOT coalesce(pg_has_role(session_user, to_regrole('idp_mfa_verifier'), 'MEMBER'), false) AS not_mfa, "
       "NOT coalesce(pg_has_role(session_user, to_regrole('idp_assertion_issuer'), 'MEMBER'), false) AS not_issuer, "
       reachable-function-power))

(def ^:private emitter-facts
  (str "SELECT session_user::text AS login, "
       "NOT coalesce(pg_has_role(session_user, to_regrole('idp_mfa_verifier'), 'MEMBER'), false) AS not_mfa, "
       reachable-function-power))

(def ^:private verifier-facts
  (str "SELECT session_user::text AS login, current_user = session_user AS own_role, "
       "(SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) "
       "FROM pg_roles WHERE rolname = session_user) AS plain, "
       "EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'idp_mfa_verifier' AND NOT rolcanlogin) AS role_nologin, "
       "coalesce((SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) "
       "FROM pg_roles WHERE rolname = 'idp_mfa_verifier'), false) AS role_plain, "
       "coalesce(pg_has_role(session_user, to_regrole('idp_mfa_verifier'), 'MEMBER'), false) AS verifier_member, "
       "NOT coalesce(pg_has_role(session_user, to_regrole('idp_operator'), 'MEMBER'), false) AS not_operator, "
       "NOT coalesce(pg_has_role(session_user, to_regrole('idp_assertion_issuer'), 'MEMBER'), false) AS not_issuer, "
       "coalesce((SELECT count(*) = " (count mfa-functions)
       " AND bool_and(has_function_privilege(session_user, p.oid, 'EXECUTE')) "
       "FROM unnest(" function-oids ") AS required(oid) JOIN pg_proc p ON p.oid = required.oid), false) "
       "AS required_functions, "
       "NOT EXISTS (SELECT 1 FROM pg_proc p, pg_roles r WHERE p.pronamespace = to_regnamespace('idp_api') "
       "AND p.oid <> ALL(" function-oids ") "
       "AND (r.rolname = session_user OR pg_has_role(session_user, r.oid, 'MEMBER')) "
       "AND has_function_privilege(r.oid, p.oid, 'EXECUTE')) AS only_mfa_functions, "
       "NOT EXISTS (SELECT 1 FROM pg_roles g WHERE g.rolname NOT IN (session_user, 'idp_mfa_verifier') "
       "AND pg_has_role(session_user, g.oid, 'MEMBER')) AS dedicated, "
       "NOT EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member "
       "WHERE m.roleid = to_regrole('idp_mfa_verifier') AND m.admin_option AND NOT r.rolsuper) "
       "AS no_admin_option"))

(defn- value [env key]
  (let [v (env key)] (when-not (str/blank? v) v)))

(defn- key-bytes [encoded]
  (try
    (let [decoded (.decode (Base64/getDecoder) ^String encoded)]
      (if (and (= 32 (alength decoded))
               (= encoded (.encodeToString (Base64/getEncoder) decoded)))
        decoded
        (do (Arrays/fill decoded (byte 0)) nil)))
    (catch IllegalArgumentException _ nil)))

(defn- configuration [env]
  (let [user (env "IDP_MFA_DATABASE_USER")
        password (env "IDP_MFA_DATABASE_PASSWORD")
        encoded (env "IDP_MFA_ENCRYPTION_KEY")
        own-url (env "IDP_MFA_DATABASE_URL")
        supplied? (some some? [user password encoded own-url])]
    (when supplied?
      (let [key (when encoded (key-bytes encoded))
            runtime-url (or (env "IDP_RUNTIME_DATABASE_URL") (env "IDP_DATABASE_URL"))
            runtime-user (value env "IDP_RUNTIME_DATABASE_USER")
            runtime-password (value env "IDP_RUNTIME_DATABASE_PASSWORD")
            others (for [prefix ["IDP_ASSERTION_DATABASE" "IDP_ADMIN_DATABASE" "IDP_OPERATOR_DATABASE"
                                 "IDP_CLI_OPERATOR_DATABASE"]
                         :let [u (value env (str prefix "_USER")) p (value env (str prefix "_PASSWORD"))]
                         :when (or u p)] [u p])]
        (try
          (when-not (and (string? user) (not (str/blank? user))
                         (string? password) (not (str/blank? password)) key
                         (nil? own-url) (string? runtime-url) (not (str/blank? runtime-url))
                         (not= user runtime-user) (not= password runtime-password)
                         (not= encoded (value env "IDP_LOGOUT_PROOF_KEY"))
                         (not-any? (fn [[u p]] (or (= user u) (= password p))) others))
            (throw (ex-info "Configuração MFA inválida" {:code :configuration})))
          (db/require-credential-free-url! runtime-url)
          {:url runtime-url :user user :password password :encryption-key key}
          (catch Throwable _
            (when key (Arrays/fill ^bytes key (byte 0)))
            (throw (ex-info "Configuração MFA inválida" {:code :configuration}))))))))

(defn enabled? [env]
  (if-let [{:keys [encryption-key]} (configuration env)]
    (do (Arrays/fill ^bytes encryption-key (byte 0)) true)
    false))

(defn refusal [runtime emitter verifier]
  (cond
    (or (= (:login runtime) (:login verifier))
        (and emitter (= (:login emitter) (:login verifier)))) :same-login
    (not (true? (:plain runtime))) :runtime-privileged
    (not (and (true? (:not_mfa runtime)) (true? (:not_issuer runtime))
              (true? (:reachable_functions runtime)))) :runtime-role-access
    (and emitter (not (and (true? (:not_mfa emitter)) (true? (:reachable_functions emitter)))))
    :issuer-role-access
    (not (and (true? (:own_role verifier)) (true? (:plain verifier)) (true? (:role_nologin verifier))
              (true? (:role_plain verifier)) (true? (:verifier_member verifier))
              (true? (:not_operator verifier)) (true? (:not_issuer verifier))
              (true? (:required_functions verifier))
              (true? (:only_mfa_functions verifier)) (true? (:dedicated verifier))
              (true? (:no_admin_option verifier)))) :verifier-privileges))

(defn- facts [connection sql]
  (jdbc/execute-one! connection [sql] {:builder-fn rs/as-unqualified-lower-maps}))

(defn verify! [runtime emitter verifier]
  (with-open [web (jdbc/get-connection runtime)
              factor (jdbc/get-connection verifier)]
    (let [runtime-facts (facts web runtime-facts)
          verifier-facts (facts factor verifier-facts)
          issuer-facts (when emitter
                         (with-open [issuer (jdbc/get-connection emitter)]
                           (facts issuer emitter-facts)))]
      (when (and emitter (nil? issuer-facts))
        (throw (ex-info "Fatos do emissor MFA ausentes"
                        {:code :mfa-authority :reason :issuer-facts-missing})))
      (when-let [reason (refusal runtime-facts issuer-facts verifier-facts)]
        (throw (ex-info "Logins MFA recusados" {:code :mfa-authority :reason reason})))
      (when-let [reason (db/parameter-exposure factor)]
        (throw (ex-info "Parâmetros MFA expostos" {:code :unsafe-database-logging :reason reason}))))))

(defn open!
  ([runtime emitter] (open! runtime emitter #(System/getenv %)))
  ([runtime emitter env]
   (when-let [{:keys [url user password encryption-key]} (configuration env)]
     (let [opened (atom nil)]
       (try
         (let [verifier (db/datasource :mfa {:url url :user user :password password})]
           (reset! opened verifier)
           (verify! runtime emitter verifier)
           {:datasource verifier :encryption-key encryption-key})
         (catch Throwable _
           (try (when @opened (db/close! @opened)) (catch Throwable _ nil))
           (Arrays/fill ^bytes encryption-key (byte 0))
           (throw (ex-info "Pool MFA recusado" {:code :mfa-authority}))))))))

(defn close! [{:keys [datasource encryption-key]}]
  (try
    (when datasource (db/close! datasource))
    (catch Throwable _
      (throw (ex-info "Pool MFA não pôde fechar" {:code :mfa-close})))
    (finally
      (when (instance? (Class/forName "[B") encryption-key)
        (Arrays/fill ^bytes encryption-key (byte 0)))))
  nil)
