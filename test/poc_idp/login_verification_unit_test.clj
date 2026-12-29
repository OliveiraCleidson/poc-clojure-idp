(ns poc-idp.login-verification-unit-test
  (:require [clojure.test :refer [deftest is]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.login-verification :as verification]
            [poc-idp.totp :as totp])
  (:import [java.lang.reflect InvocationHandler Proxy]
           [java.sql Connection]
           [java.util Arrays UUID]))

(defn- synthetic-bytes [n seed]
  (let [out (byte-array n)]
    (dotimes [i n] (aset-byte out i (unchecked-byte (+ seed i))))
    out))

(defn- connection [calls]
  (Proxy/newProxyInstance (.getClassLoader Connection) (into-array Class [Connection])
                          (reify InvocationHandler
                            (invoke [_ _ method _]
                              (case (.getName method)
                                "getAutoCommit" true
                                "getTransactionIsolation" Connection/TRANSACTION_READ_COMMITTED
                                "close" (do (swap! calls conj :closed) nil)
                                "isClosed" false
                                nil)))))

(deftest verifier-charges-before-decrypt-and-uses-the-returned-previous-step
  (let [realm (UUID/randomUUID) user (UUID/randomUUID) credential (UUID/randomUUID)
        key (synthetic-bytes 32 13) secret (synthetic-bytes 32 71) now 30000
        encrypted (totp/encrypt-secret key realm user credential secret)
        decrypt totp/decrypt-secret verify totp/verify-code
        calls (atom []) connection (connection calls) clear-secret (atom nil)
        execute (fn [_ _ _]
                  (swap! calls conj :charged)
                  {:challenge_credential credential :challenge_version (short (:version encrypted))
                   :challenge_nonce (:nonce encrypted) :challenge_ciphertext (:ciphertext encrypted)})
        account {:realm_id realm :id user :auth_epoch 3 :session_epoch 5}
        result (with-redefs [jdbc/get-connection (fn [_] connection)
                             jdbc/execute-one! execute
                             db/parameter-exposure (constantly nil)
                             totp/decrypt-secret (fn [& args]
                                                   (let [value (apply decrypt args)]
                                                     (reset! clear-secret value)
                                                     (swap! calls conj :decrypt)
                                                     value))
                             totp/verify-code (fn [value code at]
                                                (swap! calls conj [:verify code at])
                                                (verify value code at))]
                 (verification/verify-code! :verifier key account (totp/totp-code secret 0) (constantly now)))]
    (is (true? (= {:credential-id credential :step 0} result)))
    (is (true? (= [:charged :closed :decrypt :verify]
                  (vec (take 4 (map #(if (vector? %) (first %) %) @calls))))))
    (is (true? (every? zero? ^bytes @clear-secret)))
    (is (true? (some #(not (zero? %)) key)))
    (is (true? (= 3 (:auth_epoch account))))))

(deftest null-challenge-row-refuses-factor-login-without-password-fallback
  (let [account {:id (UUID/randomUUID) :realm_id (UUID/randomUUID) :auth_epoch 2 :session_epoch 3}
        password (char-array (repeat 20 (char 97)))
        auth-options (atom nil) decrypt-calls (atom 0) publish-calls (atom 0) password-session-calls (atom 0)
        calls (atom []) connection (connection calls)
        result (with-redefs-fn {#'auth/issue-login-session!
                                (fn [& _] (swap! password-session-calls inc) :password-session)}
                 #(with-redefs [jdbc/get-connection (fn [_] connection)
                                jdbc/execute-one! (fn [& _]
                                                    (swap! calls conj :charged)
                                                    {:challenge_credential nil :challenge_version nil
                                                     :challenge_nonce nil :challenge_ciphertext nil})
                                db/parameter-exposure (constantly nil)
                                auth/authenticate-result! (fn [_ _ _ _ options]
                                                            (reset! auth-options options)
                                                            {:outcome :authenticated :account account})
                                totp/decrypt-secret (fn [& _] (swap! decrypt-calls inc))
                                verification/publish-session! (fn [& _] (swap! publish-calls inc))]
                    (auth/login-session! :runtime :realm "synthetic@example.test" password :corr
                                         {:verifier {:datasource :verifier :encryption-key (byte-array 32)}
                                          :code (apply str (repeat 8 (char 120))) :clock (constantly 0)})))]
    (is (nil? result))
    (is (false? (:rehash? @auth-options)))
    (is (zero? @decrypt-calls))
    (is (zero? @publish-calls))
    (is (zero? @password-session-calls))
    (is (true? (every? #(= \u0000 %) password)))
    (is (true? (boolean (some #{:charged} @calls))))))

(deftest unreadable-cipher-is-a-sanitized-factor-refusal
  (let [account {:id (UUID/randomUUID) :realm_id (UUID/randomUUID) :auth_epoch 2 :session_epoch 3}
        credential (UUID/randomUUID) calls (atom []) connection (connection calls)
        observed (with-redefs [jdbc/get-connection (fn [_] connection)
                               jdbc/execute-one! (fn [& _]
                                                   {:challenge_credential credential :challenge_version (short 1)
                                                    :challenge_nonce (synthetic-bytes 12 7)
                                                    :challenge_ciphertext (synthetic-bytes 48 11)})
                               db/parameter-exposure (constantly nil)
                               totp/decrypt-secret (fn [& _] nil)]
                   (try
                     (verification/verify-code! :verifier (synthetic-bytes 32 3) account "" (constantly 0))
                     {:result :returned}
                     (catch clojure.lang.ExceptionInfo failure
                       {:data (ex-data failure) :cause (.getCause failure)})))]
    (is (= {:code :factor-unreadable} (:data observed)))
    (is (nil? (:cause observed)))))

(deftest incorrect-code-is-refused-and-decrypted-secret-is-wiped
  (let [realm (UUID/randomUUID) user (UUID/randomUUID) credential (UUID/randomUUID)
        key (synthetic-bytes 32 19) secret (synthetic-bytes 32 47)
        encrypted (totp/encrypt-secret key realm user credential secret)
        decrypt totp/decrypt-secret clear-secret (atom nil) calls (atom [])
        connection (connection calls)
        result (with-redefs [jdbc/get-connection (fn [_] connection)
                             jdbc/execute-one! (fn [& _]
                                                 {:challenge_credential credential :challenge_version (short (:version encrypted))
                                                  :challenge_nonce (:nonce encrypted)
                                                  :challenge_ciphertext (:ciphertext encrypted)})
                             db/parameter-exposure (constantly nil)
                             totp/decrypt-secret (fn [& args]
                                                   (let [value (apply decrypt args)]
                                                     (reset! clear-secret value)
                                                     value))]
                 (verification/verify-code! :verifier key
                                            {:realm_id realm :id user :auth_epoch 2 :session_epoch 3}
                                            (apply str (repeat 8 (char 120))) (constantly 0)))]
    (is (nil? result))
    (is (true? (every? zero? ^bytes @clear-secret)))
    (is (true? (some #(not (zero? %)) key)))))

(deftest publication-passes-version-generations-and-fresh-token-digest-with-rc
  (let [realm (UUID/randomUUID) user (UUID/randomUUID) credential (UUID/randomUUID)
        digest (synthetic-bytes 32 121) calls (atom []) connection (connection calls)
        account {:realm_id realm :id user :auth_epoch 11 :session_epoch 13}
        result (with-redefs [jdbc/get-connection (fn [_] connection)
                             db/parameter-exposure (constantly nil)
                             jdbc/execute-one! (fn [_ sql & _]
                                                 (swap! calls conj sql)
                                                 {:published true})]
                 (verification/publish-session! :verifier account credential 902 digest))
        sql (first @calls)]
    (is (true? result))
    (is (true? (and (string? (first sql))
                    (re-find #"publish_mfa_session" (first sql))
                    (= [realm user credential 902 11 13] (subvec (vec sql) 1 7))
                    (Arrays/equals digest ^bytes (nth sql 7)))))
    (is (true? (= :closed (last @calls))))))

(deftest password-failure-never-reaches-factor-or-session-issuance
  (let [password (.toCharArray "Synthetic-login-mfa-unit-2026")
        calls (atom 0)]
    (with-redefs [auth/authenticate-result! (fn [& _] {:outcome :invalid-credentials})
                  verification/verify-code! (fn [& _] (swap! calls inc))
                  verification/publish-session! (fn [& _] (swap! calls inc))]
      (is (nil? (auth/login-session! :runtime :realm "synthetic@example.test" password :corr
                                     {:code "12345678" :verifier {:datasource :verify :encryption-key (synthetic-bytes 32 4)}})))
      (is (zero? @calls))
      (is (true? (every? #(= \u0000 %) password))))))

(deftest absent-code-uses-password-bind-while-code-with-bind-refuses
  (let [captured (atom nil)
        bind (fn [& _] true)
        result (with-redefs [auth/authenticate-result! (fn [& _]
                                                         {:outcome :authenticated :account {:id :synthetic}})]
                 (with-redefs-fn {#'auth/issue-login-session!
                                  (fn [_ _ _ _ bind!] (reset! captured {:bind bind!}) :password-session)}
                   #(auth/login-session! :runtime :realm "synthetic@example.test"
                                         (.toCharArray "Synthetic-login-mfa-unit-2026") :corr
                                         {:code "" :bind! bind})))
        verifier-called (atom false)
        mfa-result (with-redefs [auth/authenticate-result! (fn [& _] {:outcome :authenticated :account {:id :synthetic}})
                                 verification/verify-code! (fn [& _] (reset! verifier-called true))]
                     (auth/login-session! :runtime :realm "synthetic@example.test"
                                          (.toCharArray "Synthetic-login-mfa-unit-2026") :corr
                                          {:code "12345678" :verifier {:datasource :verify :encryption-key (synthetic-bytes 32 7)}
                                           :bind! bind}))]
    (is (= :password-session result))
    (is (true? (identical? bind (:bind @captured))))
    (is (nil? mfa-result))
    (is (false? @verifier-called))))

(deftest bound-publication-uses-the-ten-argument-sql-contract-in-order
  (let [realm (UUID/randomUUID) user (UUID/randomUUID) credential (UUID/randomUUID)
        intent (UUID/randomUUID) attempt (UUID/randomUUID)
        digest (synthetic-bytes 32 31) cookie-hash (synthetic-bytes 32 91)
        account {:realm_id realm :id user :auth_epoch 17 :session_epoch 19}
        captured (atom nil) connection (connection (atom []))
        result (with-redefs [jdbc/get-connection (fn [_] connection)
                             db/parameter-exposure (constantly nil)
                             jdbc/execute-one! (fn [_ sql _]
                                                 (reset! captured sql)
                                                 {:published true})]
                 (verification/publish-session! :verifier account credential 23 digest
                                                {:intent-id intent :cookie-hash cookie-hash :attempt attempt}))
        sql @captured
        valid? (and (true? result)
                    (= 11 (count sql))
                    (boolean (re-find #"^SELECT idp_api\.publish_bound_mfa_session" (first sql)))
                    (= [realm user credential 23 17 19] (subvec (vec sql) 1 7))
                    (Arrays/equals digest ^bytes (nth sql 7))
                    (= intent (nth sql 8))
                    (Arrays/equals cookie-hash ^bytes (nth sql 9))
                    (= attempt (nth sql 10)))]
    (is (true? (boolean valid?)))))

(deftest bound-login-publishes-once-and-returns-only-on-publisher-success
  (doseq [published? [true false]]
    (let [account {:id (UUID/randomUUID) :realm_id (UUID/randomUUID) :auth_epoch 5 :session_epoch 7}
          binding {:intent-id (UUID/randomUUID) :cookie-hash (synthetic-bytes 32 43)
                   :attempt (UUID/randomUUID)}
          password (char-array (repeat 20 (char 98)))
          auth-options (atom nil) verifies (atom 0) publications (atom []) password-sessions (atom 0)
          result (with-redefs-fn {#'auth/issue-login-session!
                                  (fn [& _] (swap! password-sessions inc) :password-session)}
                   #(with-redefs [auth/authenticate-result! (fn [_ _ _ _ options]
                                                              (reset! auth-options options)
                                                              {:outcome :authenticated :account account})
                                  verification/verify-code! (fn [& _]
                                                              (swap! verifies inc)
                                                              {:credential-id :synthetic-credential :step 29})
                                  verification/publish-session! (fn [& args]
                                                                  (swap! publications conj args)
                                                                  published?)]
                      (auth/login-session! :runtime :realm "synthetic@example.test" password :correlation
                                           {:verifier {:datasource :verifier :encryption-key (synthetic-bytes 32 3)}
                                            :code (apply str (repeat 8 (char 49)))
                                            :clock (constantly 0) :mfa-binding binding})))
          publish-args (first @publications)
          session-hash (when (string? (:session result))
                         (.digest (java.security.MessageDigest/getInstance "SHA-256")
                                  (.getBytes ^String (:session result) java.nio.charset.StandardCharsets/UTF_8)))
          digest-matches? (and (= 6 (count publish-args)) session-hash
                               (Arrays/equals ^bytes session-hash ^bytes (nth publish-args 4)))
          digest-shape? (and (= 6 (count publish-args))
                             (instance? (Class/forName "[B") (nth publish-args 4))
                             (= 32 (alength ^bytes (nth publish-args 4))))
          binding-matches? (and (= 6 (count publish-args))
                                (identical? binding (nth publish-args 5)))
          returned? (and (map? result) (= account (:account result)) (string? (:session result)))]
      (is (true? (boolean (= published? returned?))))
      (is (true? (boolean (if published? digest-matches? digest-shape?))))
      (is (true? (boolean binding-matches?)))
      (is (= 1 @verifies))
      (is (= 1 (count @publications)))
      (is (false? (:rehash? @auth-options)))
      (is (zero? @password-sessions))
      (is (true? (every? #(= \u0000 %) password))))))

(deftest invalid-binding-shapes-refuse-before-authentication-or-publication
  (let [binding {:intent-id (UUID/randomUUID) :cookie-hash (synthetic-bytes 32 81)
                 :attempt (UUID/randomUUID)}
        verifier {:datasource :verifier :encryption-key (synthetic-bytes 32 9)}
        options [{:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding nil}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding (dissoc binding :attempt)}
                 {:verifier verifier :code (apply str (repeat 8 (char 49)))
                  :mfa-binding (assoc binding :cookie-hash (synthetic-bytes 31 1))}
                 {:verifier verifier :code (apply str (repeat 8 (char 49)))
                  :mfa-binding (assoc binding :intent-id :invalid)}
                 {:verifier verifier :code (apply str (repeat 8 (char 49)))
                  :mfa-binding (assoc binding :cookie (Object.))}
                 {:verifier verifier :mfa-binding binding}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding binding
                  :bind! (fn [& _] true)}
                 ;; A chave :bind! presente já basta, mesmo nil.
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :bind! nil}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding binding :bind! nil}
                 ;; Vínculo que não é mapa não pode chegar à desestruturação.
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding "texto"}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding 7}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding (vec (vals binding))}
                 {:verifier verifier :code (apply str (repeat 8 (char 49))) :mfa-binding (seq (vals binding))}
                 ;; Código sem verificador não vira login por senha.
                 {:code (apply str (repeat 8 (char 49)))}
                 {:code " "}
                 {:code (apply str (repeat 8 (char 49))) :verifier nil}]
        auth-calls (atom 0) verify-calls (atom 0) publish-calls (atom 0)]
    (with-redefs [auth/authenticate-result! (fn [& _]
                                              (swap! auth-calls inc)
                                              {:outcome :authenticated :account {}})
                  verification/verify-code! (fn [& _] (swap! verify-calls inc))
                  verification/publish-session! (fn [& _] (swap! publish-calls inc))]
      (doseq [options options]
        (let [password (char-array (repeat 16 (char 99)))
              result (auth/login-session! :runtime :realm "synthetic@example.test" password :correlation options)]
          (is (nil? result))
          (is (true? (every? #(= \u0000 %) password)))))
      (is (zero? @auth-calls))
      (is (zero? @verify-calls))
      (is (zero? @publish-calls)))))

(deftest only-nil-and-the-empty-string-mean-no-code
  (is (= [false false] (mapv auth/code-sent? [nil ""])))
  (is (every? auth/code-sent? [" " "  " "0" "abc" "1234567" (apply str (repeat 8 (char 49))) [""] false]))
  (let [password-sessions (atom 0) verifies (atom 0)]
    (with-redefs [auth/authenticate-result! (fn [& _] {:outcome :authenticated :account {:id :synthetic}})
                  verification/verify-code! (fn [& _] (swap! verifies inc) nil)
                  verification/publish-session! (fn [& _] (throw (ex-info "unexpected" {})))]
      (with-redefs-fn {#'auth/issue-login-session! (fn [& _] (swap! password-sessions inc) :password-session)}
        (fn []
          (let [login (fn [code]
                        (auth/login-session! :runtime :realm "synthetic@example.test" (char-array 16) :correlation
                                             {:code code :verifier {:datasource :verifier
                                                                    :encryption-key (synthetic-bytes 32 5)}}))]
            (is (= [:password-session :password-session] (mapv login [nil ""])))
            (is (= 0 @verifies))
            (is (every? nil? (mapv login [" " "abc" (apply str (repeat 8 (char 49)))])))
            (is (= 3 @verifies))
            (is (= 2 @password-sessions))))))))
