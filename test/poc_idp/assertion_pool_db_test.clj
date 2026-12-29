(ns poc-idp.assertion-pool-db-test
  "Contraprova com banco descartável da conferência de logins na abertura dos pools. Os vínculos entre papéis são do
  cluster: só o runner, com o container dele, fornece a conexão que os altera."
  (:require [clojure.test :refer [deftest is testing]]
            [poc-idp.assertion-pool :as pool]
            [poc-idp.db :as db])
  (:import [java.sql DriverManager]))

(defn- superuser! [statement]
  (with-open [connection (DriverManager/getConnection (System/getProperty "IDP_MIGRATION_DATABASE_URL")
                                                      (System/getProperty "POC_IDP_SUPERUSER")
                                                      (System/getProperty "POC_IDP_SUPERUSER_PASSWORD"))
              sql (.createStatement connection)]
    (.execute sql statement)))

(defn- outcome
  ":accepted quando a conferência passa; na recusa, o motivo. Recusa sem motivo não se confunde com aceite."
  [web issuer]
  (try (pool/verify! web issuer)
       :accepted
       (catch clojure.lang.ExceptionInfo exception
         (or (:reason (ex-data exception))
             [:without-reason (:code (ex-data exception))]))))

;; O vínculo é confirmado para as outras conexões verem, num banco descartável, e desfeito em finally.
(defn- while-granted [grant revoke run]
  (superuser! grant)
  (try (run) (finally (superuser! revoke))))

(deftest the-startup-check-refuses-shared-or-reachable-emitters
  (with-open [runtime (db/datasource :runtime)
              emitter (db/datasource :assertion)
              twin (db/datasource :assertion)]
    (is (= :accepted (outcome runtime emitter)) "logins próprios e emissor dedicado passam")
    (testing "dois pools com a mesma credencial emissora"
      (is (= :same-login (outcome emitter twin))))
    (testing "o mesmo login do runtime nos dois pools"
      (is (= :same-login (outcome runtime runtime))))
    (testing "contas trocadas: quem serve a web emite"
      (is (= :runtime-can-emit (outcome emitter runtime))))
    (testing "runtime que pode assumir o papel emissor ou o login emissor, mesmo sem herdar"
      (doseq [role ["idp_assertion_issuer" "idp_assertion_login"]
              options ["" " WITH INHERIT FALSE"]]
        (while-granted (str "GRANT " role " TO idp_runtime" options)
                       (str "REVOKE " role " FROM idp_runtime")
                       #(is (= :runtime-can-emit (outcome runtime emitter)) (str role options)))
        (is (= :accepted (outcome runtime emitter)) (str "vínculo removido: " role options))))
    (testing "emissor com outro papel não é dedicado"
      (while-granted "GRANT pg_read_all_data TO idp_assertion_login"
                     "REVOKE pg_read_all_data FROM idp_assertion_login"
                     #(is (= :emitter-not-dedicated (outcome runtime emitter))))
      (is (= :accepted (outcome runtime emitter)) "vínculo removido: pg_read_all_data"))))
