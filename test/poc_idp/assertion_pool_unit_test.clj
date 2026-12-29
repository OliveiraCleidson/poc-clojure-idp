(ns poc-idp.assertion-pool-unit-test
  "Configuração, decisão sobre os logins, ciclo de vida dos pools e composição, sem banco, servidor ou socket. O SQL da
  conferência só é provado com banco."
  (:require [clojure.data.json :as json]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.assertion-pool :as pool]
            [poc-idp.cli]
            [poc-idp.mfa-pool :as mfa-pool]
            [poc-idp.db :as db]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.server.introspection-endpoint :as introspection-endpoint]
            [poc-idp.server.token-endpoint :as token-endpoint]
            [poc-idp.server.userinfo-endpoint :as userinfo-endpoint]))

(def ^:private origin "https://idp.example.test")
(def ^:private realm "00000000-0000-4000-8000-00000000000a")
(def ^:private runtime-env
  {"IDP_RUNTIME_DATABASE_URL" "jdbc:postgresql://db.example.test/idp?sslmode=verify-full"
   "IDP_RUNTIME_DATABASE_USER" "runtime"
   "IDP_RUNTIME_DATABASE_PASSWORD" "sintetica-runtime"})
(def ^:private credential
  {"IDP_ASSERTION_DATABASE_USER" "emissor" "IDP_ASSERTION_DATABASE_PASSWORD" "sintetica-emissor"})

(defn- failure [run]
  (try (run) nil (catch clojure.lang.ExceptionInfo exception exception)))

(defn- code [run]
  (:code (ex-data (failure run))))

(deftest assertion-configuration-is-off-complete-or-refused
  (testing "sem as variáveis o método fica desligado, mesmo com o runtime incompleto"
    (doseq [env [{} runtime-env (assoc runtime-env "IDP_ASSERTION_DATABASE_USER" " ")]]
      (is (false? (pool/enabled? env)))))
  (testing "login e senha próprios sobre a URL canônica do runtime"
    (let [url (runtime-env "IDP_RUNTIME_DATABASE_URL")]
      (is (true? (pool/enabled? (merge runtime-env credential))))
      (is (true? (pool/enabled? (merge runtime-env credential {"IDP_ASSERTION_DATABASE_URL" url}))))
      (is (true? (pool/enabled? (merge (dissoc runtime-env "IDP_RUNTIME_DATABASE_URL")
                                       {"IDP_DATABASE_URL" url} credential))))
      (is (= url (db/configured-url :assertion (assoc runtime-env "IDP_ASSERTION_DATABASE_URL" "outra"))))))
  (testing "configuração parcial, conta igual, URL divergente ou com credencial recusam sem levar valor"
    (doseq [[label env]
            [["só a URL" (assoc runtime-env "IDP_ASSERTION_DATABASE_URL" (runtime-env "IDP_RUNTIME_DATABASE_URL"))]
             ["sem senha" (merge runtime-env (dissoc credential "IDP_ASSERTION_DATABASE_PASSWORD"))]
             ["sem usuário" (merge runtime-env (dissoc credential "IDP_ASSERTION_DATABASE_USER"))]
             ["usuário do runtime" (merge runtime-env credential {"IDP_ASSERTION_DATABASE_USER" "runtime"})]
             ["senha do runtime" (merge runtime-env credential
                                        {"IDP_ASSERTION_DATABASE_PASSWORD" "sintetica-runtime"})]
             ["URL divergente" (merge runtime-env credential
                                      {"IDP_ASSERTION_DATABASE_URL" "jdbc:postgresql://other.example.test/idp"})]
             ["sem URL do runtime" (merge (dissoc runtime-env "IDP_RUNTIME_DATABASE_URL") credential)]
             ["URL com user" (merge runtime-env credential
                                    {"IDP_RUNTIME_DATABASE_URL" "jdbc:postgresql://db.example.test/idp?user=runtime"})]
             ["URL com userinfo" (merge runtime-env credential
                                        {"IDP_RUNTIME_DATABASE_URL" "jdbc:postgresql://a:b@db.example.test/idp"})]]]
      (let [refused (failure #(pool/enabled? env))]
        (is (= :configuration (:code (ex-data refused))) label)
        (is (= [:code] (keys (ex-data refused))) label)
        (is (nil? (ex-cause refused)) label)
        (is (not (re-find #"sintetica|example" (ex-message refused))) label))))
  (testing "o datasource da emissão tem variáveis próprias e não usa as do runtime como reserva"
    (is (= "IDP_ASSERTION_DATABASE" ((ns-resolve 'poc-idp.db 'variables-prefix) :assertion)))))

(def ^:private web-facts {:login "runtime" :plain true :can_emit false :reads_key true})
(def ^:private issuer-facts
  {:login "emissor" :own_role true :plain true :issuer_nologin true :dedicated true :emits true :only_emits true})

(deftest the-effective-logins-decide-not-the-configured-names
  (is (nil? (pool/refusal web-facts issuer-facts)))
  (is (= :same-login (pool/refusal (assoc web-facts :login "emissor") issuer-facts)))
  (is (= :runtime-privileged (pool/refusal (assoc web-facts :plain false) issuer-facts)))
  (is (= :runtime-can-emit (pool/refusal (assoc web-facts :can_emit true) issuer-facts)))
  (is (= :runtime-without-key-read (pool/refusal (assoc web-facts :reads_key false) issuer-facts)))
  (is (= :emitter-privileged (pool/refusal web-facts (assoc issuer-facts :plain false))))
  (doseq [fact [:own_role :dedicated :only_emits]]
    (is (= :emitter-not-dedicated (pool/refusal web-facts (assoc issuer-facts fact false))) (name fact)))
  (doseq [fact [:issuer_nologin :emits]]
    (is (= :emitter-without-authority (pool/refusal web-facts (assoc issuer-facts fact false))) (name fact)))
  (testing "fato ausente recusa"
    (doseq [fact (keys (dissoc web-facts :login))]
      (is (some? (pool/refusal (dissoc web-facts fact) issuer-facts)) (name fact)))
    (doseq [fact (keys (dissoc issuer-facts :login))]
      (is (some? (pool/refusal web-facts (dissoc issuer-facts fact))) (name fact)))))

(deftest verification-reads-one-connection-of-each-pool-and-closes-both
  (let [closed (atom [])
        connection (fn [ds] (reify java.sql.Connection (close [_] (swap! closed conj ds))))
        opened (atom {})
        verify (fn [web issuer exposure]
                 (reset! closed [])
                 (with-redefs [jdbc/get-connection (fn [ds] (let [c (connection ds)] (swap! opened assoc ds c) c))
                               jdbc/execute-one! (fn [c & _] (if (= c (@opened ::web)) web issuer))
                               db/parameter-exposure (fn [c] (when (= c (@opened ::issuer)) exposure))]
                   (failure #(pool/verify! ::web ::issuer))))]
    (is (nil? (verify web-facts issuer-facts nil)))
    (is (= #{::web ::issuer} (set @closed)))
    (is (= {:code :assertion-authority :reason :same-login}
           (ex-data (verify (assoc web-facts :login "emissor") issuer-facts nil))))
    (is (= #{::web ::issuer} (set @closed)))
    (is (= {:code :unsafe-database-logging :reason :parameter-logging}
           (ex-data (verify web-facts issuer-facts :parameter-logging))))))

(deftest a-refused-emitter-pool-is-closed
  (let [log (atom [])
        open (fn [enabled? verify!]
               (reset! log [])
               (with-redefs [pool/enabled? (fn [_] enabled?)
                             db/datasource (fn [purpose] (swap! log conj [:open purpose]) ::issuer)
                             db/close! (fn [ds] (swap! log conj [:close ds]))
                             pool/verify! verify!]
                 (pool/open! ::web)))]
    (is (nil? (open false (fn [& _] (swap! log conj :verified)))))
    (is (= [] @log))
    (is (= ::issuer (open true (fn [web issuer] (swap! log conj [:verified web issuer])))))
    (is (= [[:open :assertion] [:verified ::web ::issuer]] @log))
    (is (= :assertion-authority
           (code #(open true (fn [& _] (throw (ex-info "recusado" {:code :assertion-authority})))))))
    (is (= [[:open :assertion] [:close ::issuer]] @log))))

(deftest every-pool-is-closed-on-startup-failure-and-shutdown
  (let [start-serving! (ns-resolve 'poc-idp.cli 'start-serving!)
        stop-serving! (ns-resolve 'poc-idp.cli 'stop-serving!)
        log (atom [])
        start (fn [assertion verifier start-result]
                (reset! log [])
                (with-redefs [db/datasource (fn [purpose] (swap! log conj [:open purpose]) ::web)
                              db/close! (fn [ds] (swap! log conj [:close ds]))
                              mfa-pool/open! (fn [runtime issuer]
                                               (swap! log conj [:mfa-open runtime issuer])
                                               (if (instance? Throwable verifier) (throw verifier) verifier))
                              mfa-pool/close! (fn [value] (swap! log conj [:mfa-close value]))
                              pool/open! (fn [_]
                                           (swap! log conj [:assertion-open])
                                           (if (instance? Throwable assertion) (throw assertion) assertion))
                              server/start! (fn [& args] (swap! log conj [:start (vec args)])
                                              (if (instance? Throwable start-result) (throw start-result) start-result))]
                  (start-serving!)))
        refused (ex-info "synthetic" {:code :configuration})]
    (is (= {:instance ::jetty :pools [[:runtime ::web] [:assertion ::issuer] [:mfa ::verifier]]}
           (start ::issuer ::verifier ::jetty)))
    (is (= [[:open :runtime] [:assertion-open] [:mfa-open ::web ::issuer]
            [:start [::web ::issuer ::verifier]]] @log))
    (is (= {:instance ::jetty :pools [[:runtime ::web]]} (start nil nil ::jetty)))
    (is (= {:instance ::jetty :pools [[:runtime ::web] [:assertion ::issuer]]}
           (start ::issuer nil ::jetty)))
    (is (= {:instance ::jetty :pools [[:runtime ::web] [:mfa ::verifier]]}
           (start nil ::verifier ::jetty)))
    (testing "falha real ao abrir emissor mantém a recusa mesmo se a limpeza também falhar"
      (reset! log [])
      (let [original (ex-info "issuer verification refused" {:code :assertion-authority})]
        (with-redefs [db/datasource (fn [purpose]
                                      (let [value (case purpose :runtime ::web :assertion ::issuer)]
                                        (swap! log conj [:open purpose]) value))
                      db/close! (fn [value] (swap! log conj [:close value]) (throw (Exception. "cleanup")))
                      pool/enabled? (constantly true)
                      pool/verify! (fn [& _] (throw original))
                      mfa-pool/open! (fn [& args] (swap! log conj [:mfa-open args]))
                      poc-idp.cli/emit! (fn [& _] nil)
                      server/start! (fn [& args] (swap! log conj [:start args]))]
          (is (identical? original (failure #(start-serving!)))))
        (is (= [[:open :runtime] [:open :assertion] [:close ::issuer] [:close ::web]] @log)
            "fecha o emissor uma vez e runtime, sem abrir MFA nem chamar Jetty")))
    (is (= :configuration (code #(start ::issuer refused ::jetty))))
    (is (= [[:close ::issuer] [:close ::web]] (subvec (vec @log) 3)))
    (is (= :configuration (code #(start ::issuer ::verifier refused))))
    (is (= [[:mfa-close ::verifier] [:close ::issuer] [:close ::web]]
           (subvec (vec @log) 4)))
    (testing "Jetty normal ou com erro fecha os pools depois da tentativa de parada"
      (doseq [stop-fails? [false true]]
        (reset! log [])
        (with-redefs [server/begin-draining! (fn [] (swap! log conj :drain))
                      server/stop! (fn [_] (swap! log conj :stop) (when stop-fails? (throw (Exception.))))
                      db/close! (fn [ds] (swap! log conj [:close ds]))
                      mfa-pool/close! (fn [v] (swap! log conj [:mfa-close v]))
                      poc-idp.cli/emit! (fn [& _] nil)]
          (stop-serving! {:instance ::jetty :pools [[:runtime ::web] [:assertion ::issuer] [:mfa ::verifier]]}))
        (is (= [:drain :stop [:mfa-close ::verifier] [:close ::issuer] [:close ::web]] @log))))
    (testing "erros ao limpar depois de falha do servidor não substituem o original"
      (reset! log [])
      (with-redefs [db/datasource (fn [_] ::web)
                    db/close! (fn [ds] (swap! log conj [:close ds]) (throw (Exception.)))
                    pool/open! (fn [_] ::issuer)
                    mfa-pool/open! (fn [& _] ::verifier)
                    mfa-pool/close! (fn [v] (swap! log conj [:mfa-close v]) (throw (Exception.)))
                    server/start! (fn [& _] (throw refused))
                    poc-idp.cli/emit! (fn [& _] nil)]
        (is (identical? refused (failure #(start-serving!))))
        (is (= [[:mfa-close ::verifier] [:close ::issuer] [:close ::web]] @log))))))

(defn- call [handler method path]
  (with-out-str (handler {:request-method method :uri path :headers {}})))

(deftest only-the-token-endpoint-receives-the-emitter-pool
  (let [seen (atom {})
        capture (fn [route] (fn [deps & _] (swap! seen assoc route deps) {:status 200 :headers {} :body ""}))
        base (str "/realms/" realm)]
    (with-redefs [token-endpoint/handle (capture :token)
                  introspection-endpoint/handle (capture :introspect)
                  userinfo-endpoint/handle (capture :userinfo)]
      (doseq [[app expected] [[(server/handler ::web origin true nil nil ::issuer) ::issuer]
                              [(server/handler ::web origin true) nil]]]
        (reset! seen {})
        (call app :post (str base "/token"))
        (call app :post (str base "/introspect"))
        (call app :get (str base "/userinfo"))
        (is (= #{:token :introspect :userinfo} (set (keys @seen))))
        (is (= expected (:assertion-ds (:token @seen))))
        (is (= (some? expected) (contains? (:token @seen) :assertion-ds)))
        (is (not-any? #(contains? % :assertion-ds) [(:introspect @seen) (:userinfo @seen)]))
        (is (= ::web (:ds (:token @seen))))))))

(deftest key-authentication-is-announced-only-when-the-token-route-accepts-it
  (let [[signing-keys _] (discovery-test/loaded-keys (parse-uuid realm))
        path (str "/realms/" realm "/.well-known/openid-configuration")
        announced (fn [logout-key assertion-ds]
                    (with-redefs [realms/find-by-id (constantly {:active true})]
                      (let [app (server/handler ::web origin true signing-keys logout-key assertion-ds)
                            answer (atom nil)]
                        (with-out-str (reset! answer (app {:request-method :get :uri path :headers {}})))
                        (mapv (json/read-str (:body @answer))
                              ["token_endpoint_auth_methods_supported"
                               "token_endpoint_auth_signing_alg_values_supported"
                               "introspection_endpoint_auth_methods_supported"
                               "introspection_endpoint_auth_signing_alg_values_supported"]))))
        off [["none" "client_secret_basic"] nil ["client_secret_basic"] nil]
        on [["none" "client_secret_basic" "private_key_jwt"] ["RS256"] ["client_secret_basic"] nil]]
    (doseq [logout-key [nil ::logout]]
      (testing "desligada: sem emissor, ou com o próprio pool do runtime, que a rota de token recusa"
        (is (= off (announced logout-key nil)))
        (is (= off (announced logout-key ::web))))
      (testing "ligada: método e RS256 só na autenticação de token, introspecção inalterada"
        (is (= on (announced logout-key ::issuer)))))))

(deftest the-startup-refusal-names-only-a-fixed-reason
  (let [error-info (ns-resolve 'poc-idp.cli 'error-info)
        public (error-info (ex-info "sintético" {:code :assertion-authority :reason :same-login}))]
    (is (= ["assertion_authority_error" 5] ((juxt :code :exit) public)))
    (is (re-find #"Motivo: same-login\.$" (:message public)))
    (let [mfa-public (error-info (ex-info "synthetic" {:code :mfa-authority :reason :unsafe}))]
      (is (= ["mfa_authority_error" 5] ((juxt :code :exit) mfa-public)))
      (is (not (re-find #"unsafe|synthetic" (:message mfa-public)))))))

(deftest the-enabled-method-requires-an-https-issuer
  (let [usable? (ns-resolve 'poc-idp.server 'usable-origin?)
        https {:origin "https://idp.coliveira.dev"}
        http {:origin "http://127.0.0.1:8080"}]
    (is (true? (usable? https ::issuer nil)) "emissor sozinho")
    (is (false? (usable? http ::issuer nil)) "emissor sozinho recusa HTTP")
    (is (true? (usable? https nil ::verifier)) "verificador sozinho")
    (is (false? (usable? http nil ::verifier)) "verificador sozinho recusa HTTP")
    (is (true? (usable? https ::issuer ::verifier)) "ambos")
    (is (false? (usable? http ::issuer ::verifier)) "ambos recusam HTTP")
    (is (true? (usable? http nil nil)) "MFA desligado mantém HTTP local")
    (is (false? (usable? nil nil nil)))))
