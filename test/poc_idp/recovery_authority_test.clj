(ns poc-idp.recovery-authority-test
  "AUTH-03/04 no banco: autoridades que nunca compartilham papel, e funções e tabela restritas por papel."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.recovery-test :refer [world!]])
  (:import [java.sql Connection]))

(def ^:private root! it/independent-query)

(deftest recovery-authorities-never-share-a-role
  (with-open [migration-ds (db/datasource :migration)]
    (let [script (fn [file]
                   (with-open [connection (d/superuser)]
                     (jdbc/execute! connection [(slurp (io/file "test/fixtures" file))])))
          paths {"bootstrap" #(script "api-bootstrap.sql")
                 "migrate" #(migrations/migrate! migration-ds)
                 "matriz" #(script "grants.sql")}
          catalog #(vector (root! "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                           (root! "SELECT nspacl::text FROM pg_namespace WHERE nspname = 'idp_api'")
                           (root! "SELECT roleid::regrole::text AS role, member::regrole::text AS member, set_option, inherit_option FROM pg_auth_members ORDER BY 1, 2"))
          link (fn [role member]
                 [(str "GRANT " role " TO " member " WITH INHERIT FALSE, SET TRUE") (str "REVOKE " role " FROM " member)])
          web "operação da web ao alcance de "
          emission "operação de emissão ao alcance de "]
      (doseq [[label [grant revoke] finding]
              [["o operador alcança a web" (link "idp_runtime" "idp_operator") (str web "idp_operator")]
               ["a web alcança o operador" (link "idp_operator" "idp_runtime") (str web "idp_runtime")]
               ["o emissor alcança a web" (link "idp_runtime" "idp_recovery_login") (str web "idp_recovery_login")]
               ["a web alcança a emissão" (link "idp_recovery_issuer" "idp_runtime") (str emission "idp_runtime")]
               ["o login de convites alcança a emissão" (link "idp_recovery_issuer" "idp_mailer_login") (str emission "idp_mailer_login")]
               ["o emissor alcança os convites" (link "idp_mailer" "idp_recovery_login") (str emission "idp_recovery_login")]
               ["o operador alcança a emissão" (link "idp_recovery_issuer" "idp_cli_operator") (str emission "idp_cli_operator")]]]
        (testing label
          (root! grant)
          (try
            (let [before (catalog)]
              (doseq [[path run] paths]
                (let [failure (try (run) nil
                                   (catch java.sql.SQLException e [(.getSQLState e) (ex-message e)]))]
                  (is (= "42501" (first failure)) path)
                  (is (str/includes? (str (second failure)) finding) (str path ": " (second failure))))
                (is (= before (catalog)) path)))
            (finally (root! revoke)))
          (testing "retirado só o vínculo, volta a aplicar"
            (doseq [[path run] paths]
              (is (some? (run)) path)))))
      (testing "o papel do emissor não conecta, não lê tabela nem recebe outra função"
        (doseq [[finding grant revoke]
                [["emissor de recuperação com atributo administrativo ou login"
                  "ALTER ROLE idp_recovery_issuer LOGIN" "ALTER ROLE idp_recovery_issuer NOLOGIN"]
                 ["emissor de recuperação com acesso direto"
                  "GRANT SELECT (email) ON realm_users TO idp_recovery_issuer" "REVOKE SELECT (email) ON realm_users FROM idp_recovery_issuer"]
                 ["emissor de recuperação executa além da emissão"
                  "GRANT EXECUTE ON FUNCTION idp_api.claim_invitation_delivery() TO idp_recovery_issuer"
                  "REVOKE EXECUTE ON FUNCTION idp_api.claim_invitation_delivery() FROM idp_recovery_issuer"]]]
          (root! grant)
          (try
            (let [failure (try (migrations/migrate! migration-ds) "aceitou"
                               (catch java.sql.SQLException e (ex-message e)))]
              (is (str/includes? failure finding) (str grant " -> " failure)))
            (finally (root! revoke))))
        (is (:applied (migrations/migrate! migration-ds)))))))

(deftest database-restricts-the-recovery-functions-and-table
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              runtime (d/connect "RUNTIME")
              issuer (d/connect "RECOVERY")
              mailer (d/connect "MAILER")
              operator (d/connect "OPERATOR")
              admin (d/connect "ADMIN")]
    (world! admin-ds runtime-ds "Banco")
    (let [web ["SELECT idp_api.request_password_recovery(gen_random_uuid(), 'x@example.test')"
               "SELECT idp_api.check_password_recovery(gen_random_uuid(), 'x')"
               "SELECT * FROM idp_api.consume_password_recovery(gen_random_uuid(), 'x', '$argon2id$x', gen_random_uuid())"]
          invitations ["SELECT * FROM idp_api.claim_invitation_delivery()"
                       "SELECT idp_api.finish_invitation_delivery(gen_random_uuid(), gen_random_uuid(), 'accepted', NULL, NULL)"]
          sender ["SELECT * FROM idp_api.claim_password_recovery()"
                  "SELECT * FROM idp_api.prepare_password_recovery(gen_random_uuid(), gen_random_uuid(), sha256('x'))"
                  "SELECT idp_api.finish_password_recovery(gen_random_uuid(), gen_random_uuid(), 'accepted', NULL, NULL)"]
          denied (fn [connection statements]
                   (doseq [statement statements]
                     (is (= "42501" (d/sql-state #(jdbc/execute! connection [statement]))) statement)))]
      (testing "cada papel só executa os seus atos"
        (denied runtime sender)
        (denied issuer (concat web invitations))
        (denied mailer (concat web sender))
        (denied mailer ["SET ROLE idp_recovery_issuer"])
        (denied issuer ["SET ROLE idp_mailer" "SET ROLE idp_runtime"])
        (denied operator (concat web sender))
        (denied admin (concat web sender)))
      (testing "ninguém alcança a tabela nem o dono"
        (doseq [connection [runtime issuer mailer operator admin]]
          (denied connection ["SELECT recovery_id FROM public.password_recoveries WHERE FALSE"
                              "INSERT INTO public.password_recoveries (realm_id) SELECT id FROM public.realms WHERE FALSE"
                              "UPDATE public.password_recoveries SET digest = NULL WHERE FALSE"
                              "DELETE FROM public.password_recoveries WHERE FALSE"
                              "SET ROLE idp_api_owner"])))
      (testing "isolamento"
        (doseq [level [Connection/TRANSACTION_REPEATABLE_READ Connection/TRANSACTION_SERIALIZABLE]
                [role statements] [["RUNTIME" web] ["RECOVERY" sender]]]
          (with-open [connection (d/connect role)]
            (.setTransactionIsolation connection level)
            (doseq [statement statements]
              (is (= "25000" (d/sql-state #(jdbc/execute! connection [statement]))) statement)))))
      (testing "argumentos"
        (doseq [[connection statement]
                [[runtime "SELECT idp_api.request_password_recovery(gen_random_uuid(), '  ')"]
                 [runtime "SELECT idp_api.request_password_recovery(NULL, 'x@example.test')"]
                 [runtime "SELECT idp_api.check_password_recovery(gen_random_uuid(), NULL)"]
                 [runtime "SELECT * FROM idp_api.consume_password_recovery(gen_random_uuid(), 'x', 'senha-em-claro', gen_random_uuid())"]
                 [issuer "SELECT * FROM idp_api.prepare_password_recovery(gen_random_uuid(), gen_random_uuid(), '\\x00')"]
                 [issuer "SELECT idp_api.finish_password_recovery(gen_random_uuid(), gen_random_uuid(), 'outro', NULL, NULL)"]]]
          (is (= "22023" (d/sql-state #(jdbc/execute! connection [statement]))) statement))))))
