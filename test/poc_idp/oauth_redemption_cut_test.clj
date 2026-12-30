(ns poc-idp.oauth-redemption-cut-test
  "OAuth-06, OAuth-07 e RES-11 parciais: o corte da V030. A matriz anterior concedeu V1, V2 e V3 ao runtime; o migrate
  que instala a V4 as retira e nada as reabre. Exige a V030. Usa o mesmo contêiner da integração, num banco descartável
  com login alternativo, e só dados sintéticos."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.delegation-test :as d]
            [poc-idp.migrations :as migrations]
            [poc-idp.protection-test :as protection-test]))

(def ^:private pool @#'protection-test/pool)
(def ^:private url-of @#'protection-test/url-of)
(def ^:private fixture @#'protection-test/fixture)
(def ^:private sql! @#'protection-test/sql!)
(def ^:private with-database @#'protection-test/with-database)
(def ^:private bootstrap! @#'protection-test/bootstrap!)
(def ^:private migrate! @#'protection-test/migrate!)
(def ^:private install! @#'protection-test/install!)
(def ^:private failure @#'protection-test/failure)
(def ^:private legacy-redemption @#'protection-test/legacy-redemption)
(def ^:private executes? @#'protection-test/executes?)

(def ^:private redemption-entry
  "idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)")

(def ^:private installation-predicate "idp_installation.is_installation_admin(uuid,uuid)")

(def ^:private legacy-calls
  ["SELECT * FROM idp_api.redeem_oauth_code(NULL, NULL, NULL, NULL, NULL, NULL)"
   "SELECT * FROM idp_api.redeem_oauth_code_v2(NULL, NULL, NULL, NULL, NULL, NULL, NULL)"
   "SELECT * FROM idp_api.redeem_oauth_code_v3(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)"])

(def ^:private entry-call
  "SELECT * FROM idp_api.redeem_oauth_code_v4(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)")

(deftest the-cut-reaches-an-alternative-login-and-nothing-reopens-it
  (let [database "poc_idp_redemption_cut_test"
        login "idp_web_cut"
        password "synthetic-web-cut-only"
        carrier "idp_legacy_carrier_synthetic"
        attempt-v2 "idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)"
        configured (url-of database (str "options=-c%20idp.runtime_login%3D" login))
        ;; A árvore sem a V030, sem a V035, que depende dela, e sem a V036, que depende da V035: a matriz sobre ela
        ;; concede V1, V2 e V3, como a instalação anterior ao corte.
        before-cut (vec (remove #(re-find #"/V0(30|35|36)__" %) migrations/migrations))]
    (with-open [root (d/superuser)]
      (sql! root (str "CREATE ROLE " login " LOGIN PASSWORD '" password "'")
            (str "CREATE ROLE " carrier " NOLOGIN")))
    (try
      (with-database database
        (fn [root]
          (let [matrix #(sql! root (fixture "test/fixtures/grants.sql" database login))
                closed (fn []
                         (doseq [routine legacy-redemption
                                 role [login "idp_runtime"]]
                           (is (false? (executes? root role routine)) (str role ", " routine))))]
            (with-redefs [migrations/migrations before-cut]
              (install! root database login))
            (testing "transição: o migrate que instala a V4 retira as três do login antes de qualquer matriz"
              (is (some #(str/includes? % "/V030__") migrations/migrations) "exige a V030")
              (is (every? #(executes? root login %) legacy-redemption) "base com as concessões antigas")
              ;; V028, quando a árvore a tiver: desde o primeiro migrate o predicado é só do login configurado.
              (when (:present (first (d/query root "SELECT to_regprocedure(?::text) IS NOT NULL AS present"
                                              installation-predicate)))
                (is (executes? root login installation-predicate))
                (is (false? (executes? root "idp_runtime" installation-predicate))))
              (is (migrate! database configured))
              (closed)
              (is (false? (executes? root login redemption-entry)) "a V4 é concedida só pela matriz")
              (is (false? (executes? root login attempt-v2)) "a V2 da tentativa é concedida só pela matriz")
              (matrix)
              (is (executes? root login redemption-entry))
              (is (executes? root login attempt-v2)))
            (testing "reaplicar bootstrap, migrate e matriz não reabre"
              (bootstrap! database login)
              (is (migrate! database configured))
              (matrix)
              (closed)
              (is (executes? root login redemption-entry)))
            (testing "na chamada do login alternativo, as antigas são negadas e a V4 entra"
              (with-open [runtime-ds (pool :runtime {:url (url-of database) :user login :password password})]
                (doseq [statement legacy-calls]
                  (is (= "42501" (d/sql-state #(jdbc/execute! runtime-ds [statement]))) statement))
                ;; Argumento nulo só é recusado depois de a chamada entrar na V4 e chegar à V2.
                (is (= "22023" (d/sql-state #(jdbc/execute! runtime-ds [entry-call]))))))
            (testing "sobra em V1, V2 ou V3 é recusada: do login, de papel que ele herda ou de PUBLIC"
              (sql! root (str "GRANT " carrier " TO " login))
              (doseq [[routine grantee function by-matrix]
                      (map vector legacy-redemption [login carrier "PUBLIC"]
                           ["redeem_oauth_code" "redeem_oauth_code_v2" "redeem_oauth_code_v3"]
                           ["resgate legado" "resgate legado" "resgate OAuth ao alcance de"])]
                (sql! root (str "GRANT EXECUTE ON FUNCTION " routine " TO " grantee))
                (let [boundary (str "ACL inesperada em " function ": " grantee)]
                  (doseq [[path finding apply!] [["bootstrap" boundary #(bootstrap! database login)]
                                                 ["migrate" boundary #(migrate! database configured)]
                                                 ["matriz" by-matrix matrix]]]
                    (let [[state message] (failure apply!)]
                      (is (= "42501" state) (str function ", " path))
                      (is (str/includes? (str message) finding) (str function ", " path ", motivo")))))
                (sql! root (str "REVOKE EXECUTE ON FUNCTION " routine " FROM " grantee)))
              (sql! root (str "REVOKE " carrier " FROM " login)))
            (testing "V4 retirada com o resto da V030 presente não volta a ser origem histórica"
              (sql! root (str "DROP FUNCTION " redemption-entry))
              (let [[state message] (failure matrix)]
                (is (= "55000" state))
                (is (str/includes? (str message) "instalação parcial")))
              (closed)
              (is (migrate! database configured))
              (matrix)
              (is (executes? root login redemption-entry))))))
      (finally
        (with-open [root (d/superuser)]
          (sql! root (str "DROP ROLE " login) (str "DROP ROLE " carrier)))))))
