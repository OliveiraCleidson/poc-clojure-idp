(ns poc-idp.unit-runner
  (:require [clojure.test :as test]
            [poc-idp.unit-test]))

(defn -main [& _]
  (let [{:keys [fail error]} (test/run-tests 'poc-idp.unit-test)]
    (when (pos? (+ fail error))
      (System/exit 1))))
