(ns poc-idp.unit-runner
  (:require [clojure.test :as test]
            [poc-idp.client-credential-unit-test]
            [poc-idp.client-refresh-unit-test]
            [poc-idp.introspection-credential-unit-test]
            [poc-idp.discovery-route-test]
            [poc-idp.grants-route-test]
            [poc-idp.oauth-discovery-test]
            [poc-idp.oauth-introspection-route-unit-test]
            [poc-idp.oauth-introspection-token-unit-test]
            [poc-idp.oauth-introspection-unit-test]
            [poc-idp.oauth-logout-proof-unit-test]
            [poc-idp.oauth-logout-route-unit-test]
            [poc-idp.oauth-request-test]
            [poc-idp.oauth-rotation-exchange-test]
            [poc-idp.oauth-signing-test]
            [poc-idp.oauth-userinfo-route-unit-test]
            [poc-idp.oauth-userinfo-unit-test]
            [poc-idp.t5t-contract-test]
            [poc-idp.t5t-db-test]
            [poc-idp.token-endpoint-test]
            [poc-idp.token-route-test]
            [poc-idp.unit-test]))

(defn -main [& _]
  (let [{:keys [fail error]} (test/run-tests 'poc-idp.unit-test 'poc-idp.t5t-contract-test 'poc-idp.t5t-db-test
                                             'poc-idp.oauth-request-test 'poc-idp.oauth-signing-test
                                             'poc-idp.oauth-discovery-test
                                             'poc-idp.token-endpoint-test
                                             'poc-idp.token-route-test
                                             'poc-idp.discovery-route-test
                                             'poc-idp.grants-route-test
                                             'poc-idp.client-credential-unit-test
                                             'poc-idp.client-refresh-unit-test
                                             'poc-idp.oauth-rotation-exchange-test
                                             'poc-idp.introspection-credential-unit-test
                                             'poc-idp.oauth-introspection-token-unit-test
                                             'poc-idp.oauth-introspection-unit-test
                                             'poc-idp.oauth-introspection-route-unit-test
                                             'poc-idp.oauth-userinfo-route-unit-test
                                             'poc-idp.oauth-userinfo-unit-test
                                             'poc-idp.oauth-logout-proof-unit-test
                                             'poc-idp.oauth-logout-route-unit-test)]
    (when (pos? (+ fail error))
      (System/exit 1))))
