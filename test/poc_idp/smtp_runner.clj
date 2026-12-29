(ns poc-idp.smtp-runner
  "Executa um namespace de testes SMTP, fora da unidade geral e da suíte de banco."
  (:require [clojure.test :as test]))

(defn -main [& [namespace-name]]
  (let [target (symbol namespace-name)]
    (require target)
    (let [{:keys [fail error]} (test/run-tests target)]
      (System/exit (if (pos? (+ fail error)) 1 0)))))
