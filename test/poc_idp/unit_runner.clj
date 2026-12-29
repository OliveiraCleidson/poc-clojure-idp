(ns poc-idp.unit-runner
  (:require [clojure.test :as test]
            [poc-idp.t5t-contract-test]
            [poc-idp.t5t-db-test]
            [poc-idp.unit-test]))

(defn -main [& _]
  (let [{:keys [fail error]} (test/run-tests 'poc-idp.unit-test 'poc-idp.t5t-contract-test 'poc-idp.t5t-db-test)]
    (when (pos? (+ fail error))
      (System/exit 1))))
