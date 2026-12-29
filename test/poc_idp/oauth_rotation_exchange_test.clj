(ns poc-idp.oauth-rotation-exchange-test
  "Contrato da troca com V3 e do giro do refresh token, sem banco: o SQL e os parâmetros enviados, o que o assinador
  recebe, o corpo entregue e o commit ou rollback. O with-transaction é o de verdade, sobre uma Connection de mentira;
  execute-one! e a conferência do log são trocados. As regras do banco e o assinador real são testados à parte."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.db :as db]
            [poc-idp.oauth.exchange :as exchange])
  (:import [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Array Connection SQLException Timestamp]
           [java.time Instant]))

;; Como nos testes vizinhos: segredo, token, digest e corpo não vão ao relatório de uma falha.
(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(def ^:private realm (random-uuid))
(def ^:private client (random-uuid))
(def ^:private subject (random-uuid))
(def ^:private issuance (random-uuid))
(def ^:private intent (random-uuid))
(def ^:private correlation (random-uuid))
(def ^:private audience "https://api.example.test/giro")
(def ^:private instant (Instant/parse "2026-01-01T00:00:00Z"))
(def ^:private authenticated (Instant/parse "2025-12-31T23:00:00Z"))
(def ^:private secret-hash (byte-array (repeat 32 (byte 7))))
;; Sintéticos, na forma que o pedido real teria.
(def ^:private code (apply str (repeat 43 "c")))
(def ^:private verifier (apply str (repeat 43 "v")))
(def ^:private presented (str (apply str (repeat 42 "r")) "A"))
(def ^:private token-form #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

(def ^:private public-grant
  {:client-id client :redirect-uri "https://app.example.test/cb" :code code :code-verifier verifier :resource nil})
(def ^:private basic-grant (assoc public-grant :secret-hash secret-hash))
(def ^:private rotation-grant
  {:grant-type :refresh-token :client-id client :secret-hash secret-hash :refresh-token presented :resource nil
   :scope nil :correlation correlation})

(defn- sha256 [^String text]
  (vec (.digest (MessageDigest/getInstance "SHA-256") (.getBytes text StandardCharsets/US_ASCII))))

(defn- row
  "A linha :ok do resgate e do giro."
  [extra]
  (merge {:redemption_status "ok"
          :redemption_intent intent
          :redemption_issuance issuance
          :redemption_issued_at (Timestamp/from instant)
          :redemption_subject subject
          :redemption_client client
          :redemption_audience audience
          :redemption_scopes (reify Array (getArray [_] (into-array String ["a:ler"])))
          :redemption_openid true
          :redemption_nonce nil}
         extra))

(def ^:private evidence
  {:redemption_auth_time (Timestamp/from authenticated) :redemption_second_factor false})

(def ^:private code-row (row (merge {:redemption_nonce "nonce-sintetico" :refresh_created true} evidence)))

(defn- response [{:keys [scopes openid? issuance-kind]}]
  (cond-> {"access_token" "acesso-sintetico"
           "token_type" "Bearer"
           "expires_in" 300
           "scope" (str/join " " (cond-> (vec (sort scopes)) openid? (conj "openid")))}
    (and openid? (not= :refresh issuance-kind)) (assoc "id_token" "id-sintetico")))

(defn- fake-connection
  "Anota o isolamento, o commit e o rollback; commit! roda no lugar do commit do banco."
  [events commit!]
  (let [autocommit (atom true)
        isolation (atom Connection/TRANSACTION_SERIALIZABLE)]
    (reify Connection
      (getAutoCommit [_] @autocommit)
      (setAutoCommit [_ value] (reset! autocommit value))
      (getTransactionIsolation [_] @isolation)
      (setTransactionIsolation [_ value]
        (swap! events conj [:isolation value])
        (reset! isolation value))
      (isReadOnly [_] false)
      (commit [_]
        (swap! events conj [:commit])
        (commit!))
      (rollback [_] (swap! events conj [:rollback])))))

(defn- trade
  "Uma troca com banco falso: :row responde o SQL, :issue é o assinador, :commit! o commit e :exposure o motivo que a
  conferência do log dá. Devolve {:result r} ou {:thrown t}, com os eventos em ordem e o que o assinador recebeu."
  ([grant] (trade grant {}))
  ([grant {answered :row :keys [issue commit! exposure] :or {issue response commit! (fn [])}}]
   (let [events (atom [])
         signed (atom [])
         outcome (with-redefs [db/parameter-exposure (fn [_] (swap! events conj [:exposure]) exposure)
                               jdbc/execute-one! (fn [_ [sql & params] & _]
                                                   (swap! events conj [:sql sql (vec params)])
                                                   (or answered (row {})))]
                   (try {:result (exchange/exchange! (fake-connection events commit!) realm grant
                                                     (fn [granted]
                                                       (swap! signed conj granted)
                                                       (swap! events conj [:sign])
                                                       (issue granted)))}
                        (catch Throwable failure {:thrown failure})))]
     (assoc outcome :events @events :signed @signed))))

(defn- steps [outcome]
  (vec (remove #{:isolation} (map first (:events outcome)))))

(defn- sent
  "[sql params] do único comando."
  [outcome]
  (let [[[_ sql params] & more] (filter #(= :sql (first %)) (:events outcome))]
    (is (and sql (nil? more)) "exatamente um comando")
    [sql params]))

(defn- body [outcome]
  (json/read-str (get-in outcome [:result :body])))

(def ^:private both-paths [["troca com V3" basic-grant] ["giro" rotation-grant]])

(deftest without-authentication-the-code-still-trades-through-v2
  (let [outcome (trade public-grant {:row (assoc code-row :refresh_created false)})
        [sql params] (sent outcome)]
    (is (str/includes? sql "FROM idp_api.redeem_oauth_code_v4("))
    (is (= 8 (count params) (count (re-seq #"\?" sql))))
    (is (nil? (peek params)) "sem digest de refresh a V4 usa a V2")
    (is (= [:isolation Connection/TRANSACTION_READ_COMMITTED] (first (:events outcome))))
    (is (= [:exposure :sql :sign :commit] (steps outcome)))
    (is (= #{"access_token" "token_type" "expires_in" "scope" "id_token"} (set (keys (body outcome)))))))

(deftest with-basic-the-code-trades-once-through-v3-and-delivers-the-new-token
  ;; :issuance-kind vindo de fora não chega ao assinador.
  (let [outcome (trade (assoc basic-grant :issuance-kind :refresh) {:row code-row})
        [sql params] (sent outcome)
        delivered (get (body outcome) "refresh_token")
        [granted] (:signed outcome)]
    (is (str/includes? sql "FROM idp_api.redeem_oauth_code_v4("))
    (is (= 8 (count params) (count (re-seq #"\?" sql))))
    (check "token novo na forma emitida" (re-matches token-form delivered))
    (check "o banco recebe o digest do token entregue" (= (sha256 delivered) (vec (peek params))))
    (is (= #{:status :sub :client-id :audience :scopes :openid? :nonce :jti :issued-at :intent-id :realm-id
             :auth-time :second-factor?}
           (set (keys granted))))
    (check "nem token nem digest chegam ao assinador"
           (and (not (str/includes? (pr-str granted) delivered)) (not-any? bytes? (vals granted))))
    (is (= #{"access_token" "token_type" "expires_in" "scope" "id_token" "refresh_token"}
           (set (keys (body outcome)))))
    (is (= [:exposure :sql :sign :commit] (steps outcome)))))

(deftest a-token-the-database-did-not-create-is-not-delivered
  (doseq [created [false nil]]
    (let [outcome (trade basic-grant {:row (assoc code-row :refresh_created created)})]
      (is (= :ok (get-in outcome [:result :status])))
      (check "sem refresh_token" (not (contains? (body outcome) "refresh_token")))
      (is (not (contains? (first (:signed outcome)) :refresh-created)))
      (is (= [:exposure :sql :sign :commit] (steps outcome))))))

(def ^:private code-paths [["sem autenticação" public-grant] ["com basic" basic-grant]])

(deftest only-an-openid-code-hands-the-evidence-of-the-same-row-to-the-signer
  (doseq [[path grant] code-paths
          factor [false true]]
    (let [outcome (trade grant {:row (assoc code-row :redemption_second_factor factor)})
          [granted] (:signed outcome)]
      (check (str path ": instante e fator")
             (= [authenticated factor] ((juxt :auth-time :second-factor?) granted)))
      (is (= [:exposure :sql :sign :commit] (steps outcome)) path)))
  (doseq [[path grant] code-paths]
    (let [outcome (trade grant {:row (row {:redemption_openid false :refresh_created false})})]
      (is (= :ok (get-in outcome [:result :status])) path)
      (check (str path ": OAuth puro sem evidência")
             (not-any? #(contains? (first (:signed outcome)) %) [:auth-time :second-factor?])))))

(deftest a-refusal-of-the-evidence-by-the-database-rolls-back-and-is-never-signed
  (doseq [[path grant] code-paths]
    (let [refused (SQLException. "recusa sintética" "55000")
          events (atom [])
          outcome (with-redefs [db/parameter-exposure (fn [_] nil)
                                jdbc/execute-one! (fn [& _] (throw refused))]
                    (try (exchange/exchange! (fake-connection events (fn [])) realm grant
                                             (fn [_] (swap! events conj [:sign])))
                         (catch SQLException failure failure)))]
      (check (str path ": a falha do banco sobe como veio") (identical? refused outcome))
      (is (= [:rollback] (vec (remove #{:isolation} (map first @events)))) path))))

(deftest the-rotation-sends-only-digests-and-answers-without-id-token
  (let [outcome (trade rotation-grant)
        [sql params] (sent outcome)
        delivered (get (body outcome) "refresh_token")
        [granted] (:signed outcome)]
    (is (str/includes? sql "FROM idp_api.rotate_oauth_refresh("))
    (is (str/includes? sql "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, ?::text, ?::text[], ?::uuid)"))
    (check "realm, cliente e digest do segredo" (= [realm client secret-hash] (subvec params 0 3)))
    (check "digest do apresentado" (= (sha256 presented) (vec (params 3))))
    (check "digest do novo" (= (sha256 delivered) (vec (params 4))))
    (is (= [nil nil correlation] (subvec params 5)))
    (check "token novo na forma emitida" (and (re-matches token-form delivered) (not= presented delivered)))
    (check "o assinador recebe o resultado do giro"
           (= {:status :ok :issuance-kind :refresh :sub subject :client-id client :audience audience :scopes #{"a:ler"}
               :openid? true :nonce nil :jti issuance :issued-at instant :intent-id intent :realm-id realm}
              granted))
    (is (= {"access_token" "acesso-sintetico" "token_type" "Bearer" "expires_in" 300 "scope" "a:ler openid"}
           (dissoc (body outcome) "refresh_token")))
    (is (= [:exposure :sql :sign :commit] (steps outcome))))
  (testing "sem openid na concessão"
    (let [outcome (trade rotation-grant {:row (row {:redemption_openid false})})]
      (is (= "a:ler" (get (body outcome) "scope")))
      (check "sem id_token" (not (contains? (body outcome) "id_token"))))))

(deftest a-rotation-response-with-anything-else-is-refused
  (doseq [[label change] [["id_token no giro" #(assoc % "id_token" "id-sintetico")]
                          ["refresh_token do assinador" #(assoc % "refresh_token" "refresh-sintetico")]
                          ["scope sem openid" #(assoc % "scope" "a:ler")]]]
    (let [outcome (trade rotation-grant {:issue (comp change response)})]
      (is (= :incomplete-issuance (:code (ex-data (:thrown outcome)))) label)
      (is (= [:exposure :sql :sign :rollback] (steps outcome)) label))))

;; Alvo e escopos nunca cortam o caminho até o banco: é ele que revoga a reutilização.
(deftest target-and-scope-always-reach-the-database
  (let [long-uri (str "https://api.example.test/" (apply str (repeat 2048 "x")))]
    (doseq [[label resource scope expected]
            [["omitidos" nil nil [nil nil]]
             ["literais" audience "openid a:ler" [audience ["openid" "a:ler"]]]
             ["repetidos" audience "a:ler a:ler" [audience ["a:ler"]]]
             ["espaços" "com espaço" "a:ler  openid" ["" [""]]]
             ["vazios" "" "" ["" [""]]]
             ["longos" long-uri (apply str (repeat 2049 "x")) ["" [""]]]
             ["aspas" audience "a:\"ler" [audience [""]]]
             ["espaço na ponta" audience "a:ler " [audience [""]]]
             ["NUL" (str audience (char 0)) (str "a:ler" (char 0)) ["" [""]]]]]
      (let [outcome (trade (assoc rotation-grant :resource resource :scope scope)
                           {:row {:redemption_status "invalid_grant"}})
            [_ params] (sent outcome)]
        (is (= expected [(params 5) (some-> (params 6) vec)]) label)
        (is (= {:status :invalid-grant} (:result outcome)) label)))))

(deftest refusals-are-committed-and-never-sign
  (doseq [[path grant] both-paths
          [status expected] (cond-> [["invalid_client" :invalid-client]
                                     ["invalid_grant" :invalid-grant]
                                     ["invalid_target" :invalid-target]]
                              (= "giro" path) (conj ["invalid_scope" :invalid-scope]))]
    (let [outcome (trade grant {:row {:redemption_status status}})]
      (is (= {:status expected} (:result outcome)) (str path " " status))
      (is (= [:exposure :sql :commit] (steps outcome)) (str path " " status)))))

(deftest an-unauthenticated-or-malformed-rotation-never-reaches-the-database
  (doseq [[label changes expected]
          [["sem autenticação" {:secret-hash nil} :invalid-client]
           ["sem token" {:refresh-token nil} :invalid-grant]
           ["curto" {:refresh-token (subs presented 1)} :invalid-grant]
           ["longo" {:refresh-token (str presented "A")} :invalid-grant]
           ["com padding" {:refresh-token (str presented "=")} :invalid-grant]
           ["último caractere não canônico" {:refresh-token (str (subs presented 0 42) "B")} :invalid-grant]
           ["alfabeto base64 comum" {:refresh-token (str "+" (subs presented 1))} :invalid-grant]
           ["cliente em texto" {:client-id (str client)} :invalid-grant]]]
    (let [outcome (trade (merge rotation-grant changes))]
      (is (= {:status expected} (:result outcome)) label)
      (is (= [:commit] (steps outcome)) label))))

(deftest a-failure-of-the-signer-or-of-the-json-rolls-back
  (doseq [[path grant] both-paths]
    (let [undone (fn [label outcome expected-steps]
                   (let [failure (:thrown outcome)]
                     (check (str label ": só código e classe")
                            (and (= :issuance-failed (:code (ex-data failure)))
                                 (= #{:code :class} (set (keys (ex-data failure))))
                                 (nil? (ex-cause failure))
                                 (not (str/includes? (pr-str (Throwable->map failure)) "SENTINELA"))))
                     (is (= expected-steps (steps outcome)) label)))]
      (testing path
        (undone "assinatura"
                (trade grant {:row code-row :issue (fn [_] (throw (IllegalStateException. "SENTINELA")))})
                [:exposure :sql :sign :rollback])
        (undone "AssertionError"
                (trade grant {:row code-row :issue (fn [_] (assert false "SENTINELA"))})
                [:exposure :sql :sign :rollback])
        (undone "JSON"
                (with-redefs [json/write-str (fn [& _] (throw (IllegalStateException. "SENTINELA")))]
                  (trade grant {:row code-row}))
                [:exposure :sql :sign :rollback])))))

(deftest an-uncertain-commit-delivers-nothing-and-is-not-retried
  (doseq [[path grant] both-paths]
    (let [lost (SQLException. "commit sintético perdido" "08006")
          outcome (trade grant {:row code-row :commit! #(throw lost)})]
      (check "a falha do commit sobe como veio" (identical? lost (:thrown outcome)))
      (is (nil? (:result outcome)) path)
      (is (= [:exposure :sql :sign :commit :rollback] (steps outcome)) path))))

(deftest unsafe-database-logging-stops-before-any-command
  (doseq [[path grant] both-paths]
    (let [outcome (trade grant {:exposure :parameter-logging})]
      (is (= :unsafe-database-logging (:code (ex-data (:thrown outcome)))) path)
      (is (= [:exposure :rollback] (steps outcome)) path))))
