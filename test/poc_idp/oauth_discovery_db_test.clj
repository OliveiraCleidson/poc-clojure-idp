(ns poc-idp.oauth-discovery-db-test
  "Descoberta e JWKS sobre o PostgreSQL da suíte, com a credencial do runtime: dois realms, desativação, realm sem chave
  e banco indisponível."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.db :as db]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.oauth.discovery :as discovery]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(defmacro ^:private holds [expression]
  `(is (try (boolean ~expression) (catch Exception _# false)) ~(pr-str expression)))

(def ^:private origin "https://idp.example.test")

(deftest only-an-active-realm-with-a-key-is-published
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [marker (str "Cadastro privado " (UUID/randomUUID))
          create! #(:id (realms/create! admin-ds (str marker " " (UUID/randomUUID))))
          first-realm (create!)
          second-realm (create!)
          keyless (create!)
          unregistered (UUID/randomUUID)
          [signing-keys private-values] (discovery-test/loaded-keys first-realm second-realm unregistered)
          ask (fn [ds realm-id endpoint] (discovery/response ds signing-keys origin realm-id endpoint))
          statuses (fn [realm-id] (mapv #(:status (ask runtime-ds realm-id %)) [:discovery :jwks]))]
      (holds (= [200 200] (statuses first-realm)))
      (holds (= [200 200] (statuses second-realm)))
      (holds (= [404 404] (statuses keyless)))
      (holds (= [404 404] (statuses unregistered)))
      (doseq [endpoint [:discovery :jwks]]
        (let [body (:body (ask runtime-ds first-realm endpoint))]
          (holds (not (str/includes? body marker)))
          (holds (not-any? #(str/includes? body %) private-values))))
      (testing "a desativação vale na leitura seguinte e não alcança o outro realm"
        (realms/set-active! admin-ds (str first-realm) false)
        (holds (= [404 404] (statuses first-realm)))
        (holds (= [200 200] (statuses second-realm)))
        (realms/set-active! admin-ds (str first-realm) true)
        (holds (= [200 200] (statuses first-realm))))
      (testing "pool encerrado"
        (let [closed (db/datasource :runtime)
              answer (atom nil)
              _ (.close ^java.io.Closeable closed)
              log (with-out-str (reset! answer (ask closed first-realm :jwks)))]
          (holds (= 503 (:status @answer)))
          (holds (str/includes? log "database_failure"))
          (holds (not (str/includes? (str (:body @answer) log) marker))))))))
