(ns poc-idp.mfa-pool-test
  "Contraprova com banco descartável do pool do verificador: abertura real e autoridade conferida por verify!. Vínculos
  e concessões são do cluster: só o runner, com o container dele, fornece a conexão que os altera. Nenhuma asserção
  imprime chave, senha ou URL."
  (:require [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.mfa-pool :as pool])
  (:import [com.zaxxer.hikari HikariDataSource]
           [java.sql DriverManager]
           [java.util Base64]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})

;; Escritas aqui, sem ler a lista do produto.
(def ^:private confirm
  "idp_api.confirm_mfa_enrollment(uuid,uuid,uuid,bytea,bigint,bytea[],uuid)")
(def ^:private redeem
  "idp_api.redeem_mfa_recovery_code(uuid,uuid,bigint,bigint,bytea,bytea,uuid)")
(def ^:private publish-bound
  "idp_api.publish_bound_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea,uuid,bytea,uuid)")
(def ^:private verifier-signatures
  ["idp_api.mfa_challenge(uuid,uuid,bigint,bigint)"
   "idp_api.publish_mfa_session(uuid,uuid,uuid,bigint,bigint,bigint,bytea)"
   "idp_api.begin_mfa_enrollment(uuid,uuid,bigint,bigint,uuid,smallint,bytea,bytea,bytea,bytea)"
   "idp_api.mfa_enrollment_challenge(uuid,uuid,uuid,bytea)"
   confirm
   redeem
   publish-bound])

(def ^:private probe "idp_mfa_intermediate_probe")

(defn- root []
  (DriverManager/getConnection (System/getProperty "IDP_MIGRATION_DATABASE_URL")
                               (System/getProperty "POC_IDP_SUPERUSER")
                               (System/getProperty "POC_IDP_SUPERUSER_PASSWORD")))

(defn- one [connectable statement]
  (jdbc/execute-one! connectable statement options))

(defn- sql! [connectable statement]
  (jdbc/execute! connectable [statement]))

(defn- outcome
  ":accepted quando a conferência passa; na recusa, o motivo. Recusa sem motivo não se confunde com aceite."
  [runtime emitter verifier]
  (try (pool/verify! runtime emitter verifier)
       :accepted
       (catch clojure.lang.ExceptionInfo exception
         (or (:reason (ex-data exception))
             [:without-reason (:code (ex-data exception))]))))

(defn- false-facts
  "Quais fatos do login verificador não são verdadeiros, pela consulta do produto, numa conexão do próprio login."
  [verifier]
  (set (for [[fact value] (one verifier [@(ns-resolve 'poc-idp.mfa-pool 'verifier-facts)])
             :when (and (not= :login fact) (not (true? value)))]
         fact)))

(defn- may-execute [observer role signature]
  (:allowed (one observer ["SELECT has_function_privilege(?::name, to_regprocedure(?::text), 'EXECUTE') AS allowed"
                           role signature])))

(defn- may-use-schema [observer role]
  (:allowed (one observer ["SELECT has_schema_privilege(?::name, 'idp_api', 'USAGE') AS allowed" role])))

(defn- direct-grants [observer role signature]
  (:total (one observer [(str "SELECT count(*) AS total FROM pg_proc p, LATERAL aclexplode(p.proacl) a "
                              "WHERE p.oid = to_regprocedure(?::text) AND a.grantee = to_regrole(?::text) "
                              "AND a.privilege_type = 'EXECUTE'")
                         signature role])))

(defn- admin-option [observer]
  (:admin (one observer [(str "SELECT bool_or(admin_option) AS admin FROM pg_auth_members "
                              "WHERE roleid = 'idp_mfa_verifier'::regrole AND member = 'idp_mfa_login'::regrole")])))

(defn- synthetic-env
  "O ambiente que o produto leria, montado só com o que a fixture do runner criou."
  []
  (assoc (into {} (for [prefix ["IDP_RUNTIME_DATABASE" "IDP_ASSERTION_DATABASE" "IDP_ADMIN_DATABASE"
                                "IDP_OPERATOR_DATABASE" "IDP_MFA_DATABASE"]
                        suffix ["_URL" "_USER" "_PASSWORD"]
                        :let [variable (str prefix suffix)]
                        ;; A URL própria do MFA não é aceita pela configuração: ele usa a do runtime.
                        :when (not= variable "IDP_MFA_DATABASE_URL")]
                    [variable (System/getProperty variable)]))
         "IDP_MFA_ENCRYPTION_KEY" (.encodeToString (Base64/getEncoder) (byte-array (repeat 32 (byte 5))))))

(deftest open-builds-the-dedicated-pool-with-and-without-an-emitter-and-closes-it
  (with-open [runtime (db/datasource :runtime)
              emitter (db/datasource :assertion)]
    (doseq [[label issuer] [["sem emissor" nil] ["com emissor" emitter]]]
      (testing label
        (let [opened (pool/open! runtime issuer (synthetic-env))
              secret-key (:encryption-key opened)]
          (try
            (is (true? (instance? HikariDataSource (:datasource opened))))
            (is (true? (= 32 (alength ^bytes secret-key))))
            (is (= "idp_mfa_login" (:login (one (:datasource opened) ["SELECT session_user::text AS login"]))))
            (finally (pool/close! opened)))
          (is (true? (.isClosed ^HikariDataSource (:datasource opened))))
          (is (true? (every? zero? secret-key)) "a chave é apagada no encerramento"))))))

(deftest the-startup-check-isolates-each-excess-of-authority
  (with-open [runtime (db/datasource :runtime)
              emitter (db/datasource :assertion)
              verifier (db/datasource :mfa)
              admin (root)
              observer (root)]
    (let [accepted? (fn [label]
                      (is (= :accepted (outcome runtime emitter verifier)) label)
                      (is (= :accepted (outcome runtime nil verifier)) label)
                      (is (= #{} (false-facts verifier)) label))]
      (accepted? "partida")
      (testing "o login do runtime no lugar do verificador"
        (is (= :same-login (outcome runtime nil runtime))))

      (testing "ADMIN OPTION no vínculo do login verificador"
        (let [before (admin-option observer)]
          (try
            (sql! admin "GRANT idp_mfa_verifier TO idp_mfa_login WITH ADMIN OPTION")
            (is (true? (admin-option observer)))
            (is (= #{:no_admin_option} (false-facts verifier)))
            (is (= :verifier-privileges (outcome runtime emitter verifier)))
            (finally
              ;; Só o bit volta; o vínculo nunca é retirado.
              (sql! admin (if before
                            "GRANT idp_mfa_verifier TO idp_mfa_login WITH ADMIN OPTION"
                            "REVOKE ADMIN OPTION FOR idp_mfa_verifier FROM idp_mfa_login"))))
          (is (= before (admin-option observer)))
          (accepted? "ADMIN OPTION desfeita")))

      (testing "só a sexta, depois só a sétima assinatura ausente"
        (doseq [missing [redeem publish-bound]]
          (try
            (sql! admin (str "REVOKE EXECUTE ON FUNCTION " missing " FROM idp_mfa_verifier"))
            (is (= (mapv #(not= missing %) verifier-signatures)
                   (mapv #(may-execute observer "idp_mfa_verifier" %) verifier-signatures)))
            (is (= #{:required_functions} (false-facts verifier)) missing)
            (is (= :verifier-privileges (outcome runtime emitter verifier)) missing)
            (finally (sql! admin (str "GRANT EXECUTE ON FUNCTION " missing " TO idp_mfa_verifier"))))
          (accepted? "EXECUTE devolvido")))

      (testing "runtime que assume um intermediário com EXECUTE só em confirm_mfa_enrollment"
        (sql! admin (str "CREATE ROLE " probe " NOLOGIN NOINHERIT"))
        (try
          ;; Vínculo e USAGE ficam iguais do começo ao fim; só o EXECUTE varia.
          (sql! admin (str "GRANT USAGE ON SCHEMA idp_api TO " probe))
          (sql! admin (str "GRANT " probe " TO idp_runtime WITH INHERIT FALSE, SET TRUE"))
          (is (= {:inherit_option false :set_option true :admin_option false :can_set true :inherits false}
                 (one observer [(str "SELECT inherit_option, set_option, admin_option, "
                                     "pg_has_role('idp_runtime', roleid, 'SET') AS can_set, "
                                     "pg_has_role('idp_runtime', roleid, 'USAGE') AS inherits "
                                     "FROM pg_auth_members WHERE roleid = to_regrole(?::text) "
                                     "AND member = 'idp_runtime'::regrole")
                                probe])))
          (is (= (repeat (count verifier-signatures) false)
                 (map #(may-execute observer probe %) verifier-signatures)))
          (is (true? (may-use-schema observer probe)) "USAGE sem EXECUTE")
          (is (= :accepted (outcome runtime emitter verifier)) "vínculo sem EXECUTE")
          (is (true? (db/ready? runtime)) "vínculo sem EXECUTE")

          (sql! admin (str "GRANT EXECUTE ON FUNCTION " confirm " TO " probe))
          (is (= (mapv #(= confirm %) verifier-signatures)
                 (mapv #(may-execute observer probe %) verifier-signatures))
              "o intermediário alcança só a confirmação")
          (is (true? (may-use-schema observer probe)) "USAGE com EXECUTE")
          (is (= (repeat (count verifier-signatures) 0)
                 (map #(direct-grants observer "idp_runtime" %) verifier-signatures))
              "sem concessão direta ao runtime")
          (is (= (repeat (count verifier-signatures) false)
                 (map #(may-execute observer "idp_runtime" %) verifier-signatures))
              "nem efetiva antes do SET ROLE")
          (is (= :runtime-role-access (outcome runtime emitter verifier)))
          (is (false? (db/ready? runtime)))

          (sql! admin (str "REVOKE EXECUTE ON FUNCTION " confirm " FROM " probe))
          (is (false? (may-execute observer probe confirm)))
          (is (true? (may-use-schema observer probe)) "USAGE com o EXECUTE retirado")
          (is (= :accepted (outcome runtime emitter verifier)) "só o EXECUTE retirado")
          (is (true? (db/ready? runtime)) "só o EXECUTE retirado")
          (finally
            (sql! admin (str "REVOKE EXECUTE ON FUNCTION " confirm " FROM " probe))
            (sql! admin (str "REVOKE " probe " FROM idp_runtime"))
            (sql! admin (str "REVOKE USAGE ON SCHEMA idp_api FROM " probe))
            (sql! admin (str "DROP ROLE " probe))))
        (is (nil? (:found (one observer ["SELECT to_regrole(?::text)::text AS found" probe]))))
        (accepted? "intermediário removido")
        (is (true? (db/ready? runtime)))))))
