;; Fica fora de server e cli, que não executam SQL, e de db, que não conhece papéis da emissão.
(ns poc-idp.assertion-pool
  "Pool dedicado da emissão por asserção: configuração opcional e conferência, na abertura, dos logins SQL efetivos.
  A matriz completa de privilégios continua no migrador e em grants.sql."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]))

(def ^:private emission
  (str "to_regprocedure('idp_api.issue_assertion_service_access(uuid,uuid,uuid,bytea,text,text,"
       "timestamptz,timestamptz,timestamptz,bytea,uuid)')::oid"))

(def ^:private key-read "to_regprocedure('idp_api.read_active_assertion_key(uuid,uuid,text)')::oid")

;; MEMBER é transitivo e independe de INHERIT: alcança o que o login pode assumir por SET ROLE.
(def ^:private runtime-facts
  (str "SELECT session_user::text AS login,
          (SELECT NOT (rolsuper OR rolcreaterole) FROM pg_roles WHERE rolname = session_user) AS plain,
          coalesce(pg_has_role(session_user, to_regrole('idp_assertion_issuer'), 'MEMBER'), false)
            OR EXISTS (SELECT 1 FROM pg_roles r
                        WHERE pg_has_role(session_user, r.oid, 'MEMBER')
                          AND has_function_privilege(r.oid, " emission ", 'EXECUTE')) AS can_emit,
          coalesce(has_function_privilege(session_user, " key-read ", 'EXECUTE'), false) AS reads_key"))

(def ^:private emitter-facts
  (str "SELECT session_user::text AS login,
          current_user = session_user AS own_role,
          (SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
             FROM pg_roles WHERE rolname = session_user) AS plain,
          EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'idp_assertion_issuer' AND NOT rolcanlogin) AS issuer_nologin,
          NOT EXISTS (SELECT 1 FROM pg_roles g
                       WHERE g.rolname NOT IN (session_user, 'idp_assertion_issuer')
                         AND pg_has_role(session_user, g.oid, 'MEMBER')) AS dedicated,
          coalesce(pg_has_role(session_user, to_regrole('idp_assertion_issuer'), 'USAGE')
                   AND has_function_privilege(session_user, " emission ", 'EXECUTE'), false) AS emits,
          NOT EXISTS (SELECT 1 FROM pg_proc p
                       WHERE p.pronamespace = to_regnamespace('idp_api') AND p.oid IS DISTINCT FROM " emission "
                         AND has_function_privilege(session_user, p.oid, 'EXECUTE')) AS only_emits"))

(defn enabled?
  "false sem nenhuma variável IDP_ASSERTION_DATABASE_*. true com login e senha próprios, diferentes dos do runtime, e a
  URL do runtime sem credencial embutida. Qualquer outra combinação recusa, sem levar valores."
  [env]
  (let [value #(let [v (env %)] (when-not (str/blank? v) v))
        url (value "IDP_ASSERTION_DATABASE_URL")
        user (value "IDP_ASSERTION_DATABASE_USER")
        password (value "IDP_ASSERTION_DATABASE_PASSWORD")]
    (if-not (or url user password)
      false
      (let [runtime-url (db/configured-url :runtime env)]
        (when-not (and user password
                       (or (nil? url) (= url runtime-url))
                       (not= user (value "IDP_RUNTIME_DATABASE_USER"))
                       (not= password (value "IDP_RUNTIME_DATABASE_PASSWORD")))
          (throw (ex-info "Configuração da emissão por asserção inválida" {:code :configuration})))
        (db/require-credential-free-url! runtime-url)
        true))))

(defn refusal
  "Primeiro motivo de recusa para os fatos lidos das duas conexões, ou nil. Fato ausente recusa."
  [runtime emitter]
  (cond
    (= (:login runtime) (:login emitter)) :same-login
    (not (true? (:plain runtime))) :runtime-privileged
    (not (false? (:can_emit runtime))) :runtime-can-emit
    (not (true? (:reads_key runtime))) :runtime-without-key-read
    (not (true? (:plain emitter))) :emitter-privileged
    (not (every? #(true? (% emitter)) [:own_role :dedicated :only_emits])) :emitter-not-dedicated
    (not (every? #(true? (% emitter)) [:issuer_nologin :emits])) :emitter-without-authority))

(defn- facts [connection sql]
  (jdbc/execute-one! connection [sql] {:builder-fn rs/as-unqualified-lower-maps}))

(defn verify!
  "Confere, numa conexão de cada pool, que o runtime não emite nem pode assumir quem emite, que o emissor é outro login,
  dedicado, e que os parâmetros dele não vão para o log."
  [runtime emitter]
  (with-open [web (jdbc/get-connection runtime)
              issuer (jdbc/get-connection emitter)]
    (when-let [reason (refusal (facts web runtime-facts) (facts issuer emitter-facts))]
      (throw (ex-info "Logins da emissão por asserção recusados" {:code :assertion-authority :reason reason})))
    (when-let [reason (db/parameter-exposure issuer)]
      (throw (ex-info "Parâmetros expostos" {:code :unsafe-database-logging :reason reason})))))

(defn open!
  "O pool do emissor já conferido contra o do runtime, ou nil com o método desligado. Uma recusa fecha o pool aberto."
  [runtime]
  (when (enabled? #(System/getenv %))
    (let [emitter (db/datasource :assertion)]
      (try
        (verify! runtime emitter)
        emitter
        (catch Throwable failure
          (try (db/close! emitter) (catch Throwable _ nil))
          (throw failure))))))
