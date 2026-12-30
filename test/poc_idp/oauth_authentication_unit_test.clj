(ns poc-idp.oauth-authentication-unit-test
  "Controles de autenticação do pedido OIDC sem banco: o que cada peça envia, a fiação do login que vincula a sessão ao
  pedido, prompt=none e o que a rota responde. O with-transaction é o de verdade, sobre uma Connection de mentira;
  execute-one! e a conferência do log são trocados. As regras da V030 são do banco."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.oauth.authorization :as authorization]
            [poc-idp.oauth.client :as client]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.server.authorization-endpoint :as endpoint]
            [poc-idp.server.input :as input])
  (:import [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Connection SQLException Timestamp]
           [java.time Instant]))

;; Como nos testes vizinhos: token, digest e senha não vão ao relatório de uma falha.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(def ^:private realm (random-uuid))
(def ^:private client-id (random-uuid))
(def ^:private intent-id (random-uuid))
(def ^:private attempt (random-uuid))
;; O que a reserva devolve ao login quando o destino não exige segundo fator.
(def ^:private own-attempt {:attempt attempt :cookie-hash (byte-array 32 (byte 7)) :target-mfa-required? false})
(def ^:private origin "https://idp.example.test")
(def ^:private redirect-uri "https://app.example.test/cb")
(def ^:private audience "https://api.example.test/pedidos")
(def ^:private opaque (str (apply str (repeat 42 "o")) "A"))
(def ^:private browser {:intent-id intent-id :cookie opaque :proof opaque})
(def ^:private user {:id (random-uuid) :realm_id realm :session_epoch 1 :auth_epoch 1})
;; Senha conferida com um PHC a trocar: o vínculo tem de vir antes do rehash.
(def ^:private authenticated
  {:outcome :authenticated
   :account user
   :rehash-context {:verified-password-hash "phc-atual" :password-hash-update "phc-novo"}})

(defn- answer
  "Linhas do banco falso para abrir a sessão do login."
  [sql]
  (cond
    (str/includes? sql "SELECT session_epoch FROM realms") {:session_epoch 1}
    (str/includes? sql "SELECT id, password_hash, auth_epoch") {:id (:id user) :password_hash "phc-atual" :auth_epoch 1}
    (str/includes? sql "rehash_password_for_login") {:rehash_status "ok"}
    :else {:id 1}))

(defn- sha256 [^String text]
  (vec (.digest (MessageDigest/getInstance "SHA-256") (.getBytes text StandardCharsets/US_ASCII))))

(defn- connection
  "Anota commit e rollback."
  [events]
  (let [autocommit (atom true)]
    (reify Connection
      (getAutoCommit [_] @autocommit)
      (setAutoCommit [_ value] (reset! autocommit value))
      (getTransactionIsolation [_] Connection/TRANSACTION_READ_COMMITTED)
      (setTransactionIsolation [_ _])
      (isReadOnly [_] false)
      (commit [_] (swap! events conj [:commit]))
      (rollback [_] (swap! events conj [:rollback])))))

(defn- database
  "Roda f com o banco falso: answer recebe o SQL e devolve a linha. Devolve {:result|:thrown, :events}."
  [answer f]
  (let [events (atom [])
        ds (connection events)
        outcome (with-redefs [db/parameter-exposure (fn [_] nil)
                              jdbc/execute-one! (fn [_ [sql & params] & _]
                                                  (swap! events conj [:sql sql (vec params)])
                                                  (answer sql))]
                  (try {:result (f ds)}
                       (catch clojure.lang.ExceptionInfo e {:thrown (:code (ex-data e))})))]
    (assoc outcome :events @events)))

(defn- statements [outcome fragment]
  (filter (fn [[kind sql]] (and (= :sql kind) (str/includes? sql fragment))) (:events outcome)))

(defn- ends [outcome]
  (into [] (comp (map first) (filter #{:commit :rollback})) (:events outcome)))

(defn- steps
  "Ordem em que sessão, vínculo e rehash chegaram ao banco."
  [outcome]
  (keep (fn [[_ sql]]
          (some #(when (str/includes? (str sql) %) %)
                ["INSERT INTO realm_sessions" "vinculo-sintetico" "rehash_password_for_login"]))
        (:events outcome)))

(deftest the-session-exists-only-if-the-bind-accepts-it
  (let [issue (fn [options]
                (with-redefs [auth/authenticate-result! (fn [& _] authenticated)]
                  (database answer
                            #(auth/login-session! % realm "pessoa@example.test" (.toCharArray "senha sintética")
                                                  attempt options))))
        bind (fn [accepted? seen]
               (fn [tx digest]
                 (jdbc/execute-one! tx ["vinculo-sintetico"])
                 (reset! seen (vec digest))
                 accepted?))
        seen (atom nil)
        accepted (issue {:bind! (bind true seen)})
        refused (issue {:bind! (bind false (atom nil))})]
    (check "o vínculo recebe o digest da sessão devolvida" (= (sha256 (:session (:result accepted))) @seen))
    (is (= ["INSERT INTO realm_sessions" "vinculo-sintetico" "rehash_password_for_login"] (steps accepted)))
    (is (= [:commit] (ends accepted)))
    (is (= :login-attempt-superseded (:thrown refused)))
    (testing "a recusa desfaz a sessão já inserida"
      (is (= ["INSERT INTO realm_sessions" "vinculo-sintetico"] (steps refused)) "sem rehash")
      (is (= [:rollback] (ends refused))))
    (testing "o login comum continua sem vínculo"
      (let [plain (issue {})]
        (is (string? (:session (:result plain))))
        (is (= ["INSERT INTO realm_sessions" "rehash_password_for_login"] (steps plain)))
        (is (= [:commit] (ends plain)))))))

(defn- login
  "login! com a reserva e a senha trocadas e a sessão de verdade sobre o banco falso. :bound responde o vínculo;
  :missing é o trecho do SQL que não acha linha; :code é o segundo fator enviado, sem verificador."
  [{:keys [reserved bound missing code] :or {bound true}}]
  (let [calls (atom [])
        password (.toCharArray "senha sintética")
        outcome (with-redefs [intent/reserve-login-attempt! (fn [& _] reserved)
                              auth/authenticate-result! (fn [& _] (swap! calls conj :password) authenticated)]
                  (database (fn [sql]
                              (cond
                                (str/includes? sql "bind_oauth_login_session") {:bound bound}
                                (and missing (str/includes? sql missing)) nil
                                :else (answer sql)))
                            #(authorization/login! % realm browser "pessoa@example.test" password (random-uuid)
                                                   {:code code})))]
    (check "senha zerada" (every? #(= (char 0) %) password))
    (assoc outcome :calls @calls)))

(deftest the-login-binds-the-new-session-to-the-request-that-got-the-proof
  (testing "pedido que exige autenticação própria: vínculo na transação da sessão"
    (let [outcome (login {:reserved own-attempt})
          [[_ _ params]] (statements outcome "bind_oauth_login_session")]
      (is (= :session (get-in outcome [:result :outcome])))
      (check "realm, pedido e tentativa reservada" (= [realm intent-id attempt] (mapv params [0 1 3])))
      (check "o digest do cookie é o da reserva" (identical? (:cookie-hash own-attempt) (params 2)))
      (check "digest da sessão devolvida" (= (sha256 (get-in outcome [:result :session])) (vec (params 4))))
      (is (= [:commit] (ends outcome)))))
  (testing "tentativa superada: nenhuma sessão"
    (let [outcome (login {:reserved own-attempt :bound false})]
      (is (= {:outcome :local :reason :login-attempt-superseded} (:result outcome)))
      (is (= [:rollback] (ends outcome)))))
  (testing "reserva incompleta: nunca o caminho comum"
    (doseq [reserved [{} {:attempt nil} (assoc own-attempt :attempt nil) (assoc own-attempt :attempt "texto")
                      (dissoc own-attempt :cookie-hash) (assoc own-attempt :cookie-hash (byte-array 31))
                      (assoc own-attempt :cookie-hash opaque) (dissoc own-attempt :target-mfa-required?)
                      (assoc own-attempt :target-mfa-required? nil) (assoc own-attempt :target-mfa-required? "false")]
            code [nil "12345678"]]
      (let [outcome (login {:reserved reserved :code code})]
        (is (= {:outcome :local} (:result outcome)))
        (is (= [] (:calls outcome)))
        (is (= [] (:events outcome))))))
  (testing "segundo fator exigido e código ausente ou vazio: nem senha, nem banco"
    (doseq [code [nil ""]]
      (let [outcome (login {:reserved (assoc own-attempt :target-mfa-required? true) :code code})]
        (is (= {:outcome :local} (:result outcome)))
        (is (= [] (:calls outcome)))
        (is (= [] (:events outcome))))))
  (testing "prova recusada: a senha nem é conferida"
    (let [outcome (login {:reserved nil})]
      (is (= {:outcome :local} (:result outcome)))
      (is (= [] (:calls outcome)))))
  (testing "a conta ou o realm mudam entre a senha e a sessão: recusa local, sem vínculo"
    ;; A emissão do login por senha não distingue o realm da conta: os dois dão :account-unavailable.
    (doseq [missing ["INSERT INTO realm_sessions" "SELECT session_epoch FROM realms"]]
      (let [outcome (login {:reserved own-attempt :missing missing})]
        (is (= {:outcome :local :reason :account-unavailable} (:result outcome)))
        (is (empty? (statements outcome "bind_oauth_login_session")))
        (is (= [:rollback] (ends outcome)))))))

(deftest the-reservation-sends-only-digests
  (let [reserve (fn [row] (database (fn [_] row) #(intent/reserve-login-attempt! % realm browser)))
        readable (fn [outcome] (update (:result outcome) :cookie-hash vec))]
    (doseq [required [false true]]
      (let [outcome (reserve {:login_consumed true :login_attempt attempt :target_mfa_required required})
            [[_ _ params]] (statements outcome "consume_oauth_login_attempt_v2")]
        (check "tentativa própria leva o digest do cookie já conferido e a exigência"
               (= {:attempt attempt :cookie-hash (sha256 opaque) :target-mfa-required? required} (readable outcome)))
        (check "cookie e prova em digest" (= [(sha256 opaque) (sha256 opaque)] (mapv (comp vec params) [2 3])))))
    (is (nil? (:result (reserve {:login_consumed false :login_attempt nil :target_mfa_required nil}))))
    (testing "consumida sem os dois valores: o mapa sai como veio e o login recusa"
      (is (= {:attempt nil :cookie-hash (sha256 opaque) :target-mfa-required? nil}
             (readable (reserve {:login_consumed true})))))))

(deftest the-login-refuses-before-the-password-what-the-database-row-does-not-settle
  (doseq [row [{:login_consumed true :login_attempt nil :target_mfa_required false}
               {:login_consumed true :login_attempt attempt}
               {:login_consumed true :login_attempt attempt :target_mfa_required true}]]
    (let [calls (atom 0)
          password (.toCharArray "senha sintética")
          outcome (with-redefs [auth/login-session! (fn [& _] (swap! calls inc) nil)]
                    (database (fn [_] row)
                              #(authorization/login! % realm browser "pessoa@example.test" password)))]
      (is (= {:outcome :local} (:result outcome)))
      (is (zero? @calls))
      (is (= 1 (count (statements outcome "consume_oauth_login_attempt_v2"))) "a prova já foi gasta")
      (check "senha zerada" (every? #(= (char 0) %) password)))))

(def ^:private registered
  {:client {:id client-id :realm_id realm :application_id (random-uuid) :redirect_uri redirect-uri}
   :resource {:id (random-uuid) :realm_id realm :audience_uri audience}
   :scopes #{"pedidos:ler"}})

(deftest the-opening-writes-the-controls-only-when-the-request-has-them
  (let [request {:client-id client-id :redirect-uri redirect-uri :state "s" :openid? true :nonce "n"
                 :code-challenge "c" :scopes #{"pedidos:ler"}}
        opened (fn [controls]
                 (let [outcome (database (fn [_] {:intent_status "ok" :intent_id intent-id
                                                  :intent_expires_at (Timestamp/from (Instant/now))})
                                         #(intent/open! % realm opaque (merge request controls) registered))
                       [[_ sql params]] (statements outcome "open_oauth_intent")]
                   (is (= (count params) (count (re-seq #"\?" sql))))
                   [sql params]))
        [plain-sql plain] (opened {})
        [sql params] (opened {:prompt #{"login" "consent"} :max-age 0 :acr-values ["2" "1"]})]
    (is (str/includes? plain-sql "idp_api.open_oauth_intent("))
    (is (= 11 (count plain)))
    (is (str/includes? sql "idp_api.open_oauth_intent_v2("))
    (is (= ["consent" "login"] (vec (params 11))))
    (is (= 0 (params 12)))
    (check "acr_values na ordem recebida" (= ["2" "1"] (vec (params 13))))
    (let [[_ only-age] (opened {:max-age 60})]
      (is (= [nil 60 nil] (subvec only-age 11))))))

(defn- query [extra]
  (str/join "&" (for [[name value] (merge {"response_type" "code" "client_id" (str client-id)
                                           "redirect_uri" redirect-uri "state" "estado" "resource" audience
                                           "scope" "openid pedidos:ler" "nonce" "nonce-sintetico"
                                           "code_challenge" "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                                           "code_challenge_method" "S256"}
                                          extra)]
                  (str name "=" (URLEncoder/encode ^String value StandardCharsets/UTF_8)))))

(defn- start
  "start! com o parser de verdade; o cadastro, a conferência silenciosa e a abertura são trocados."
  [extra silent]
  (let [calls (atom [])
        outcome (with-redefs [client/read-client (fn [& _] registered)
                              intent/check-silent! (fn [_ _ request _ session]
                                                     (swap! calls conj [:silent (:max-age request) session])
                                                     (if (fn? silent) (silent) silent))
                              intent/open! (fn [& _] (swap! calls conj [:open])
                                             {:status :ok :intent-id intent-id :expires-at (Instant/now)})]
                  (database (fn [_] nil)
                            #(authorization/start! % origin realm (query extra) opaque)))]
    [(:result outcome) @calls]))

(defn- returned
  "O Location esperado, inteiro: o callback cadastrado com error, state e iss, e nada mais."
  [error]
  (str redirect-uri "?error=" error "&state=estado&iss="
       (URLEncoder/encode (str origin "/realms/" realm) StandardCharsets/UTF_8)))

(deftest prompt-none-answers-without-opening-a-request
  (doseq [[silent error] [[:login-required "login_required"] [:consent-required "consent_required"]
                          [:access-denied "access_denied"]]]
    (let [[result calls] (start {"prompt" "none" "max_age" "60"} silent)]
      (is (= {:outcome :redirect :location (returned error)} result))
      (is (= [[:silent 60 opaque]] calls))))
  (testing "cadastro que deixou de sustentar o pedido é recusa local"
    (let [[result calls] (start {"prompt" "none"} :unavailable)]
      (is (= {:outcome :local :reason :unavailable} result))
      (is (= 1 (count calls)))))
  (testing "destino fora do cadastro não recebe retorno nem chega à conferência da conta"
    (let [[result calls] (start {"prompt" "none" "redirect_uri" "https://outro.example.test/cb"} :access-denied)]
      (is (= {:outcome :local} result))
      (is (= [] calls))))
  (testing "falha da persistência não vira falta de acesso"
    (is (thrown? SQLException
                 (start {"prompt" "none"} #(throw (SQLException. "falha sintética"))))))
  (testing "os demais pedidos abrem a intenção, sem conferência silenciosa"
    (doseq [extra [{} {"prompt" "login"} {"max_age" "0"}]]
      (let [[result calls] (start extra :login-required)]
        (is (= :intent (:outcome result)))
        (is (= [[:open]] calls))))))

(deftest the-silent-check-sends-the-session-only-as-a-digest
  (let [outcome (database (fn [_] {:silent "consent_required"})
                          #(intent/check-silent! % realm {:client-id client-id :redirect-uri redirect-uri
                                                          :scopes #{"pedidos:ler"} :max-age 60}
                                                 registered opaque))
        [[_ sql params]] (statements outcome "check_oauth_silent")]
    (is (= :consent-required (:result outcome)))
    (is (= 8 (count params) (count (re-seq #"\?" sql))))
    (check "digest da sessão" (= (sha256 opaque) (vec (params 6))))
    (check "o token não vai ao banco" (not-any? #{opaque} params))))

(deftest the-route-hands-over-only-an-unambiguous-session-cookie
  (let [received (fn [cookie]
                   (let [seen (atom nil)]
                     (with-redefs [authorization/start! (fn [& args] (reset! seen (vec args)) {:outcome :local})]
                       (endpoint/start {:ds :ds :origin origin :secure? true} realm
                                       {:query-string "q" :headers {"cookie" cookie}}))
                     @seen))
        session (str "idp_session_" realm "=" opaque)]
    (check "cookie da sessão do realm" (= [:ds origin realm "q" opaque] (received session)))
    (is (nil? (peek (received (str session "; " session)))))
    (is (nil? (peek (received (str "idp_session_" (random-uuid) "=" opaque)))))))

(deftest the-route-answers-access-denied-with-303-and-nothing-else
  (let [response (with-redefs [client/read-client (fn [& _] registered)
                               intent/check-silent! (fn [& _] :access-denied)
                               intent/open! (fn [& _] (throw (IllegalStateException. "abriu intenção")))
                               jdbc/transact (fn [_ body & _] (body ::tx))]
                   (endpoint/start {:ds :ds :origin origin :secure? true} realm
                                   {:query-string (query {"prompt" "none"})
                                    :headers {"cookie" (str "idp_session_" realm "=" opaque)}}))]
    (is (= 303 (:status response)))
    (is (= (returned "access_denied") (get-in response [:headers "location"])))
    (is (= #{"location" "cache-control" "referrer-policy"} (set (keys (:headers response)))))
    (is (= "" (:body response)))))

(deftest the-login-route-does-not-tell-which-state-made-the-account-unavailable
  (let [answered (fn [reason]
                   (with-redefs [input/exact-form (fn [& _] {"email" "pessoa@example.test" "password" "x" "proof" opaque})
                                 authorization/login! (fn [& _] {:outcome :local :reason reason})]
                     (endpoint/handle {:ds :ds :origin origin :secure? true}
                                      [realm intent-id "login"]
                                      {:request-method :post :headers {"cookie" (str "idp_oauth=" opaque)}})))
        responses (mapv answered [:account-unavailable :realm-unavailable :login-attempt-superseded])]
    (is (apply = responses))
    (is (nil? (get-in (first responses) [:headers "set-cookie"])))
    (is (nil? (get-in (first responses) [:headers "location"])))))
