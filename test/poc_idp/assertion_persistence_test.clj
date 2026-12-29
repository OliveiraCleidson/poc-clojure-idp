(ns poc-idp.assertion-persistence-test
  "Fronteira SQL da emissão por asserção (V031). Não verifica assinatura nem HTTP: chave e resumos são sintéticos."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.applications :as apps]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.services :as services])
  (:import [java.sql DriverManager SQLException]
           [java.util UUID]))

(def ^:private options {:builder-fn rs/as-unqualified-lower-maps})
(def ^:private audience "https://issuer.invalid/management")

(defn- public-jwk [kid]
  {:kty "RSA" :use "sig" :alg "RS256" :kid kid :n "c3ludGhldGljLW1vZHVsdXM" :e "AQAB"})

(defn- superuser []
  (DriverManager/getConnection (System/getProperty "IDP_MIGRATION_DATABASE_URL")
                               (System/getProperty "POC_IDP_SUPERUSER")
                               (System/getProperty "POC_IDP_SUPERUSER_PASSWORD")))

(defn- execute! [connection sql]
  (with-open [statement (.createStatement connection)]
    (.execute statement sql))
  nil)

(defn- failure [run]
  (try (run) nil (catch SQLException e [(.getSQLState e) (ex-message e)])))

(defn- sqlstate [run]
  (first (failure run)))

(defn- digest []
  (it/token-hash (str (UUID/randomUUID))))

;; iat e nbf são o relógio do banco antes da chamada; exp fica seconds depois.
(defn- issue!
  ([connectable target jti seconds]
   (issue! connectable target jti seconds (UUID/randomUUID)))
  ([connectable {:keys [realm service key]} jti seconds correlation]
   (:decision (jdbc/execute-one!
               connectable
               ["SELECT idp_api.issue_assertion_service_access(?,?,?,?,?,'app:read',
                   c.t, c.t, c.t + make_interval(secs => ?), ?, ?) AS decision
                   FROM (SELECT clock_timestamp() AS t) c"
                realm service key jti audience (int seconds) (digest) correlation]
               options))))

(defn- effects [{:keys [service key]}]
  (first (it/independent-query
          "SELECT (SELECT count(*) FROM service_assertion_uses WHERE service_id=?) AS jti,
                  (SELECT count(*) FROM service_tokens WHERE credential_id=?) AS tokens,
                  (SELECT count(*) FROM service_events WHERE service_id=? AND action='issue') AS events,
                  (SELECT last_used_at IS NOT NULL FROM service_credentials WHERE id=?) AS used"
          service key service key)))

(defn- emissions [n]
  {:jti n :tokens n :events n :used (pos? n)})

(defn- authorship [correlation]
  (first (it/independent-query
          "SELECT service_id, actor, actor_role, connection_role, action, target
             FROM service_events WHERE correlation=?"
          correlation)))

(defn- population [service]
  (mapv #(it/independent-query % service)
        ["SELECT id, encode(digest,'hex') AS digest, assertion_kid, assertion_jwk::text AS jwk, last_used_at, revoked_at
            FROM service_credentials WHERE service_id=? ORDER BY id"
         "SELECT correlation, actor, actor_role, connection_role, action, target, occurred_at
            FROM service_events WHERE service_id=? ORDER BY correlation"
         "SELECT encode(jti_digest,'hex') AS jti, expires_at FROM service_assertion_uses WHERE service_id=? ORDER BY 1"
         "SELECT encode(t.digest,'hex') AS token, t.credential_id, t.expires_at FROM service_tokens t
            JOIN service_credentials k ON k.id=t.credential_id WHERE k.service_id=? ORDER BY 1"]))

(defn- active-key [connectable {:keys [realm service]} kid]
  (jdbc/execute-one! connectable ["SELECT key_version, jwk::text AS jwk FROM idp_api.read_active_assertion_key(?,?,?)"
                                  realm service kid]
                     options))

(defn- register! [admin service kid secret-digest jwk]
  (let [id (UUID/randomUUID)]
    (jdbc/execute-one! admin ["INSERT INTO public.service_credentials(id,service_id,digest,assertion_kid,assertion_jwk)
                                 VALUES(?,?,?,?,?::jsonb)" id service secret-digest kid jwk])
    id))

(defn- refused-registrations []
  (let [good (public-jwk "k2")
        encoded #(json/write-str %)
        registration (fn [label jwk] [label "k2" nil (encoded jwk)])]
    (concat
     [["nenhum método" nil nil nil]
      ["os dois métodos" "k2" (digest) (encoded good)]
      ["digest com kid" "k2" (digest) nil]
      ["kid SQL nulo" nil nil (encoded good)]
      ["JWK SQL nulo" "k2" nil nil]
      ["JWK JSON nulo" "k2" nil "null"]
      ["JWK que não é objeto" "k2" nil "[]"]
      ["kid com espaço" "k 2" nil (encoded (public-jwk "k 2"))]
      ["kid com barra" "k/2" nil (encoded (public-jwk "k/2"))]
      ["kid longo" (apply str (repeat 129 "x")) nil (encoded (public-jwk (apply str (repeat 129 "x"))))]]
     (for [field [:kty :use :alg :kid :n :e]
           [label jwk] [["sem " (dissoc good field)] ["nulo em " (assoc good field nil)]]]
       (registration (str label (name field)) jwk))
     (for [[label field value] [["kty alheio" :kty "EC"] ["use alheio" :use "enc"] ["alg alheio" :alg "PS256"]
                                ["kid divergente" :kid "K2"] ["n fora de base64url" :n "a+b="]
                                ["n vazio" :n ""] ["e numérico" :e 65537] ["campo extra" :key_ops ["verify"]]
                                ["membro privado" :d "c3ludGhldGlj"]]]
       (registration label (assoc good field value))))))

(defn- backend-pid [connectable]
  (:pid (jdbc/execute-one! connectable ["SELECT pg_backend_pid() AS pid"] options)))

(defn- behind-realm-lock
  "hold! toma a trava do realm em holder. waiter! só conclui depois do commit: a espera é confirmada no banco, e
  release! roda com ela ainda de pé. A conexão que espera leva barreiras explícitas, para que a resposta venha da
  função e não de um timeout; um SQLSTATE volta no lugar da decisão."
  [holder-ds waiter-ds hold! release! waiter!]
  (with-open [observer (superuser)
              waiter (jdbc/get-connection waiter-ds)]
    (let [waiter-pid (backend-pid waiter)]
      (try
        (jdbc/execute! waiter ["SET lock_timeout = '3s'"])
        (jdbc/execute! waiter ["SET statement_timeout = '5s'"])
        (let [pending (jdbc/with-transaction [tx holder-ds {:isolation :read-committed}]
                        (hold! tx)
                        (let [pending (future (try (waiter! waiter)
                                                   (catch SQLException e (.getSQLState e))))]
                          (is (it/wait-for-blocked-backend observer waiter-pid (backend-pid tx) 1500)
                              "o emissor espera a trava do realm")
                          (release! tx observer waiter-pid)
                          pending))]
          (deref pending 6000 :timeout))
        (finally
          (jdbc/execute! waiter ["RESET lock_timeout"])
          (jdbc/execute! waiter ["RESET statement_timeout"]))))))

(deftest assertion-issuance-is-restricted-atomic-and-single-use
  (with-open [admin (db/datasource :admin)
              runtime (db/datasource :runtime)
              emitter (db/datasource :assertion)
              other-emitter (db/datasource :assertion)
              migration (db/datasource :migration)]
    (let [{:keys [realm-id user-id]} (it/account-fixture! admin runtime "Asserção")
          app (:id (apps/create! admin (str realm-id) "Chave" (str user-id)))
          service (:service_id (services/operate! admin ["create" (str realm-id) (str app) "app:read"]))
          key (register! admin service "k1" nil (json/write-str (public-jwk "k1")))
          target {:realm realm-id :service service :key key}
          first-jti (digest)]
      (testing "uma credencial tem exatamente um método, com os seis campos públicos e kid único"
        (doseq [[label kid secret-digest jwk] (refused-registrations)]
          (is (= "23514" (sqlstate #(register! admin service kid secret-digest jwk))) label))
        (is (= "23505" (sqlstate #(register! admin service "k1" nil (json/write-str (public-jwk "k1")))))))
      (testing "a web lê a chave pública exata e não emite, mesmo com entradas válidas"
        (is (= key (:key_version (active-key runtime target "k1"))))
        (is (nil? (active-key runtime target "K1")))
        (is (= "42501" (sqlstate #(issue! runtime target first-jti 30))))
        (is (= (emissions 0) (effects target))))
      (testing "o emissor só emite: não lê chave nem tabela"
        (is (= "42501" (sqlstate #(active-key emitter target "k1"))))
        (is (= "42501" (sqlstate #(jdbc/execute! emitter ["SELECT 1 FROM public.service_credentials"])))))
      (testing "emissão única, ligada ao evento pela correlação: ator, alvo, papel e conexão"
        (is (= "invalid_client" (issue! emitter target first-jti 61)))
        (is (= (emissions 0) (effects target)))
        (let [correlation (UUID/randomUUID)]
          (is (= "ok" (issue! emitter target first-jti 30 correlation)))
          (is (= {:service_id service :actor (str service) :actor_role "idp_assertion_login"
                  :connection_role "idp_assertion_login" :action "issue" :target key}
                 (authorship correlation))))
        (is (= (emissions 1) (effects target)))
        (is (= "invalid_client" (issue! emitter target first-jti 30)))
        (is (= (emissions 1) (effects target))))
      (testing "com SET ROLE do emissor o papel é o assumido e a conexão continua a do login"
        (with-open [connection (jdbc/get-connection emitter)]
          (try
            (jdbc/execute! connection ["SET ROLE idp_assertion_issuer"])
            (let [correlation (UUID/randomUUID)]
              (is (= "ok" (issue! connection target (digest) 30 correlation)))
              (is (= ["idp_assertion_issuer" "idp_assertion_login"]
                     ((juxt :actor_role :connection_role) (authorship correlation)))))
            (finally (jdbc/execute! connection ["RESET ROLE"]))))
        (is (= (emissions 2) (effects target))))
      (testing "o mesmo jti em duas conexões vale uma vez"
        (let [jti (digest)]
          (is (= "invalid_client"
                 (behind-realm-lock emitter other-emitter
                                    #(is (= "ok" (issue! % target jti 30)))
                                    (fn [_ _ _])
                                    #(issue! % target jti 30))))
          (is (= (emissions 3) (effects target)))))
      (testing "expirada durante a espera: recusa na revalidação, sem consumir o jti"
        (let [jti (digest)]
          (is (= "invalid_client"
                 (behind-realm-lock
                  admin emitter
                  #(auth/lock-realm! % realm-id)
                  (fn [tx observer waiter-pid]
                    (is (true? (:valid (jdbc/execute-one!
                                        observer
                                        ["SELECT clock_timestamp() < query_start + interval '1 second' AS valid
                                            FROM pg_stat_activity WHERE pid=?" waiter-pid]
                                        options)))
                        "a espera começou antes de exp")
                    (jdbc/execute-one! tx ["SELECT pg_sleep(1.1)"]))
                  #(issue! % target jti 1))))
          (is (= (emissions 3) (effects target)))
          (is (= "ok" (issue! emitter target jti 30)) "o mesmo jti, dentro da validade, é aceito")
          (is (= (emissions 4) (effects target)))))
      (testing "revogada depois da seleção: recusa na revalidação"
        (is (= "invalid_client"
               (behind-realm-lock admin emitter
                                  (fn [tx]
                                    (auth/lock-realm! tx realm-id)
                                    (jdbc/execute-one! tx ["UPDATE public.service_credentials
                                                              SET revoked_at=clock_timestamp() WHERE id=?" key]))
                                  (fn [_ _ _])
                                  #(issue! % target (digest) 30))))
        (is (= (emissions 4) (effects target)))
        (is (nil? (active-key runtime target "k1"))))
      (testing "a web não se liga ao emissor: nem por conta própria, nem vê um vínculo não confirmado"
        (doseq [statement ["SET ROLE idp_assertion_issuer" "SET ROLE idp_assertion_login"
                           "GRANT idp_assertion_issuer TO idp_runtime"]]
          (is (= "42501" (sqlstate #(jdbc/execute! runtime [statement]))) statement))
        (doseq [[script finding] [[(#'migrations/boundary-check) "emissor por asserção acumula papel: idp_runtime"]
                                  [(slurp "test/fixtures/grants.sql") "idp_runtime acumula o papel idp_runtime"]]]
          (with-open [root (superuser)]
            (.setAutoCommit root false)
            (try
              (is (nil? (failure #(execute! root script))) "sem o vínculo, a conferência passa")
              (execute! root "GRANT idp_assertion_issuer TO idp_runtime")
              (is (= "42501" (sqlstate #(issue! runtime target (digest) 30))))
              (is (= "42501" (sqlstate #(jdbc/execute! runtime ["SET ROLE idp_assertion_issuer"]))))
              (let [[state message] (failure #(execute! root script))]
                (is (= "42501" state))
                (is (str/includes? (str message) finding)))
              (finally (.rollback root)))))
        (is (= [{:linked false}]
               (it/independent-query
                "SELECT pg_has_role('idp_runtime','idp_assertion_issuer','MEMBER') AS linked"))))
      (testing "o migrador reaplica sobre a base populada sem reescrever credenciais, eventos, jti ou tokens"
        (let [basic (digest)
              kid (str "a.B_9~-" (apply str (repeat 121 "x")))
              second-key (register! admin service kid nil (json/write-str (public-jwk kid)))
              correlation (UUID/randomUUID)]
          (register! admin service nil basic nil)
          (is (= "ok" (:decision (jdbc/execute-one!
                                  runtime
                                  ["SELECT idp_api.issue_service_access(?,?,?,?,'app:read',?,?) AS decision"
                                   realm-id service basic audience (digest) correlation]
                                  options))))
          (is (= [(str service) "idp_runtime" "idp_runtime"]
                 ((juxt :actor :actor_role :connection_role) (authorship correlation))))
          (let [before (population service)]
            (is (every? seq before))
            (is (:applied (migrations/migrate! migration)))
            (is (= before (population service))))
          (is (= "42501" (sqlstate #(issue! runtime (assoc target :key second-key) (digest) 30))))
          (is (= "ok" (issue! emitter (assoc target :key second-key) (digest) 30))))))))
