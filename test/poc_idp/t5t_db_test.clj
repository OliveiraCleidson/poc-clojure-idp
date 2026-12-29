(ns poc-idp.t5t-db-test
  "Reconhecimento do invólucro de dupla falha. Só existe depois da correção; não roda na base."
  (:require [clojure.test :refer [deftest is testing]]
            [poc-idp.db :as db]
            [poc-idp.t5t-contract-test :as contract]))

(deftest recognizes-only-the-observed-idle-termination
  (testing "as duas cadeias observadas"
    (is (true? (db/idle-transaction-termination? (contract/get-failure))))
    (is (true? (db/idle-transaction-termination? (contract/post-failure)))))
  (doseq [[label make-failure] contract/preserved]
    (testing label
      (is (false? (db/idle-transaction-termination? (make-failure))))))
  (testing "fora do invólucro"
    (doseq [failure [nil
                     (contract/server-error "25P03")
                     (contract/terminated)
                     (contract/transaction-failure {:body (contract/terminated)})
                     (ex-info "externa" {} (contract/get-failure))]]
      (is (false? (db/idle-transaction-termination? failure))))))
