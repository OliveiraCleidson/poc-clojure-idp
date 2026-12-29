(ns poc-idp.password-policy-unit-test
  (:require [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.password-hash-provider :as provider]
            [poc-idp.password-policy :as policy]))

(deftest password-policy-counts-unicode-code-points-and-rejects-common-values
  (testing "the boundary counts Unicode code points, without trimming or normalizing"
    (is (true? (policy/valid? (.toCharArray "Synthetics-2026"))))
    (is (false? (policy/valid? (.toCharArray "abcdefghijklmn"))))
    (is (false? (policy/valid? (.toCharArray "😀😀😀😀😀😀😀😀"))))
    (is (true? (policy/valid? (.toCharArray " Password1234567")))))
  (testing "complete common values are rejected"
    (is (false? (policy/valid? (.toCharArray "Password1234567"))))
    (is (false? (policy/valid? (.toCharArray "password1234567"))))
    (is (true? (policy/valid? (.toCharArray "Synthetic-not-common-2026"))))
    (is (false? (policy/valid? (.toCharArray "aaaaaaaaaaaaaaa"))))
    (is (false? (policy/valid? (.toCharArray "123456789012345"))))
    (is (false? (policy/valid? (.toCharArray "qwertyuiopasdfgh"))))))

(deftest provider-verifies-old-phc-and-offers-update-only-on-valid-password
  (let [weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
        old-hash (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                   #(provider/hash-password (.toCharArray "Synthetic-old-password-2026")))
        valid-result (provider/verify-result old-hash (.toCharArray "Synthetic-old-password-2026") true)
        default-result (provider/verify-result old-hash (.toCharArray "Synthetic-old-password-2026"))
        wrong-result (provider/verify-result old-hash (.toCharArray "Synthetic-wrong-password-2026") true)
        current {:version 19 :iterations 3 :memory-kib 65536 :parallelism 1}]
    (is (true? (:valid? valid-result)))
    (is (true? (string? (:password-hash-update valid-result))))
    (is (false? (provider/needs-rehash? (:password-hash-update valid-result) current)))
    (is (true? (provider/needs-rehash? old-hash current)))
    (is (false? (contains? default-result :password-hash-update)))
    (is (false? (:valid? wrong-result)))
    (is (false? (contains? wrong-result :password-hash-update)))
    (is (true? (:valid? (provider/verify-result (:password-hash-update valid-result)
                                                (.toCharArray "Synthetic-old-password-2026")))))
    (is (false? (provider/needs-rehash? old-hash {:version 19 :iterations 5 :memory-kib 512 :parallelism 1})))
    (is (true? (provider/needs-rehash? old-hash {:version 19 :iterations 2 :memory-kib 131072 :parallelism 1})))
    (is (false? (provider/needs-rehash? old-hash {:version 19 :iterations 3 :memory-kib 65536}))))
  (let [current (provider/hash-password (.toCharArray "Synthetic-current-password-2026"))
        result (provider/verify-result current (.toCharArray "Synthetic-current-password-2026"))]
    (is (true? (:valid? result)))
    (is (false? (contains? result :password-hash-update)))))

(deftest password-input-is-wiped-after-policy-provider-and-quota-errors
  (let [rejected (.toCharArray "short")]
    (is (thrown? clojure.lang.ExceptionInfo (auth/hash-password rejected)))
    (is (true? (every? #(= \u0000 %) rejected))))
  (let [blocked (.toCharArray "Synthetic-blocked-password-2026")]
    (with-redefs-fn {#'poc-idp.password-hash-provider/hash-slots
                     (java.util.concurrent.Semaphore. 0)}
      #(is (thrown? clojure.lang.ExceptionInfo
                    (provider/verify-result "$argon2id$v=19$m=1024,t=1,p=1$AA$AA" blocked))))
    (is (true? (every? #(= \u0000 %) blocked)))))

(deftest auth-result-redacts-stored-hash-and-keeps-update-internal
  (let [old-hash (with-redefs-fn {#'poc-idp.password-hash-provider/parameters
                                  {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}}
                   #(provider/hash-password (.toCharArray "Synthetic-internal-result-2026")))
        user {:id :synthetic-user :password_hash old-hash :auth_epoch 7 :session_epoch 9}
        result (with-redefs [auth/allow-attempt? (fn [& _] true)
                             jdbc/execute-one! (fn [& _] user)]
                 (auth/authenticate-result! nil "00000000-0000-0000-0000-000000000000"
                                            "synthetic@example.test"
                                            (.toCharArray "Synthetic-internal-result-2026") {:rehash? true}))]
    (is (= :authenticated (:outcome result)))
    (is (false? (contains? (:account result) :password_hash)))
    (is (false? (contains? result :password-hash-update)))
    (is (true? (string? (get-in result [:rehash-context :password-hash-update]))))
    (is (true? (string? (get-in result [:rehash-context :verified-password-hash]))))))

(deftest authentication-limit-is-distinct-internally-but-publicly-generic
  (let [attempt-password (.toCharArray "Synthetic-rate-limited-2026")
        calls (atom 0)
        blocked (with-redefs [auth/allow-attempt? (fn [& _] false)
                              provider/verify-result (fn [& _] (swap! calls inc) {:valid? false})]
                  (auth/authenticate-result! nil (java.util.UUID/randomUUID)
                                             "blocked@example.test" attempt-password))
        absent-and-wrong
        (with-redefs [auth/allow-attempt? (fn [& _] true)
                      jdbc/execute-one! (fn [_ sql & _]
                                          (when (= "present@example.test" (nth sql 2 nil))
                                            {:id :synthetic-user :password_hash "synthetic-hash"}))
                      provider/verify-result (fn [& _] {:valid? false})]
          [(auth/authenticate-result! nil (java.util.UUID/randomUUID) "missing@example.test"
                                      (.toCharArray "Synthetic-invalid-credential-2026"))
           (auth/authenticate-result! nil (java.util.UUID/randomUUID) "present@example.test"
                                      (.toCharArray "Synthetic-invalid-credential-2026"))
           (auth/authenticate! nil (java.util.UUID/randomUUID) "missing@example.test"
                               (.toCharArray "Synthetic-invalid-credential-2026"))
           (auth/authenticate! nil (java.util.UUID/randomUUID) "present@example.test"
                               (.toCharArray "Synthetic-invalid-credential-2026"))])]
    (is (= :attempt-limit (:outcome blocked)))
    (is (= 0 @calls))
    (is (every? #(= \u0000 %) attempt-password))
    (is (= [:invalid-credentials :invalid-credentials] (mapv :outcome (take 2 absent-and-wrong))))
    (is (= [nil nil] (vec (drop 2 absent-and-wrong))))
    (with-redefs [auth/allow-attempt? (fn [& _] false)]
      (is (nil? (auth/authenticate! nil (java.util.UUID/randomUUID)
                                    "blocked@example.test" (.toCharArray "Synthetic-rate-limited-2026")))))))

(deftest optional-rehash-queue-exhaustion-keeps-authentication-and-cleans-input
  (let [weak {:version 19 :iterations 1 :memory-kib 1024 :parallelism 1}
        old-hash (with-redefs-fn {#'poc-idp.password-hash-provider/parameters weak}
                   #(provider/hash-password (.toCharArray "Synthetic-optional-rehash-2026")))
        attempts (atom 0)
        password (.toCharArray "Synthetic-optional-rehash-2026")
        result (with-redefs-fn {#'poc-idp.password-hash-provider/acquire!
                                (fn [] (when (= 2 (swap! attempts inc))
                                         (throw (ex-info "busy" {:code :authentication-overloaded}))))}
                 #(provider/verify-result old-hash password true))]
    (is (true? (:valid? result)))
    (is (false? (contains? result :password-hash-update)))
    (is (true? (every? #(= \u0000 %) password)))))
