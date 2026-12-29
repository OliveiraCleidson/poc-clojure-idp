(ns poc-idp.smtp-test
  "Validação sem rede: nenhuma entrada daqui chega a abrir conexão."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.smtp :as smtp]))

(def settings {:port 2525 :from "idp@example.test"})

(def message
  {:to "pessoa@example.test"
   :subject "Aviso sintético"
   :body "Texto sintético."
   :delivery-id #uuid "00000000-0000-4000-8000-000000000001"})

(defn- refused [field]
  {:status :permanent :stage :validation :field field})

(deftest recipient-validation
  (testing "um único destinatário sintético, sem lista, nome ou injeção"
    (doseq [to [nil "" 7 ["pessoa@example.test"] "pessoa" "pessoa@localhost" "@example.test"
                "pessoa@example.test,outra@example.test"
                "pessoa@example.test;outra@example.test"
                "pessoa@example.test outra@example.test"
                "Pessoa <pessoa@example.test>" "<pessoa@example.test>" "\"pessoa\"@example.test"
                "pessoa(comentario)@example.test" "pessoa@@example.test" "pes..soa@example.test"
                ".pessoa@example.test" "pessoa@-example.test" "pessoa@example..test"
                "pessoa@[127.0.0.1]" "pessoa%outra@example.test" "pessoá@example.test"
                "pessoa@example.test\n" "pessoa@example.test\r\nBcc: outra@example.test"
                "pessoa@gmail.com" "pessoa@example.test.br" "pessoa@example.co" "pessoa@notexample.com"
                (str (apply str (repeat 65 "a")) "@example.test")]]
      (is (= (refused :to) (smtp/send! settings (assoc message :to to))) (pr-str to)))))

(deftest subject-body-and-identity-validation
  (doseq [subject [nil "" "   " "a\r\nBcc: outra@example.test" "a\nb" "a\tb" "a\u0000b" "a\u0085b" "a\u2028b"
                   "Para pessoa@example.test" "Abra https://app.example.test/aceite?token=sintetico"
                   (apply str (repeat 201 "a"))]]
    (is (= (refused :subject) (smtp/send! settings (assoc message :subject subject))) (pr-str subject)))
  (doseq [body [nil "" " \n " "a\u0000b" (apply str (repeat 65537 "a"))]]
    (is (= (refused :body) (smtp/send! settings (assoc message :body body)))))
  (doseq [delivery-id [nil "" "00000000-0000-4000-8000-000000000001" "a>\r\nBcc: x@example.test" 1]]
    (is (= (refused :delivery-id) (smtp/send! settings (assoc message :delivery-id delivery-id)))))
  (testing "chave fora do contrato não é ignorada em silêncio"
    (doseq [extra [:cc :bcc :from :headers]]
      (is (= (refused :message) (smtp/send! settings (assoc message extra "outra@example.test"))))))
  (is (= (refused :message) (smtp/send! settings nil))))

(deftest configuration-validation
  (is (= {:port 2525 :from "idp@example.test"
          :connect-timeout-ms 2000 :read-timeout-ms 5000 :write-timeout-ms 5000}
         (smtp/config settings)))
  (is (= (smtp/config settings) (smtp/config (smtp/config settings))))
  (doseq [[change field] [[{:port nil} :port] [{:port 0} :port] [{:port 65536} :port] [{:port "2525"} :port]
                          [{:from nil} :from] [{:from "idp@provedor.com"} :from]
                          [{:from "idp@example.test\r\nRCPT TO:<x@example.test>"} :from]
                          [{:from "IdP <idp@example.test>"} :from]
                          [{:connect-timeout-ms 0} :connect-timeout-ms]
                          [{:read-timeout-ms 60001} :read-timeout-ms]
                          [{:write-timeout-ms nil} :write-timeout-ms]
                          [{:host "smtp.example.test"} :key]
                          [{:user "sintetico" :password "segredo-sintetico"} :key]]]
    (let [error (try (smtp/send! (merge settings change) message) nil
                     (catch clojure.lang.ExceptionInfo e e))]
      (is (= {:code :smtp-config :field field} (ex-data error)) (pr-str field))
      (is (= "Configuração SMTP inválida" (ex-message error)))
      (is (nil? (ex-cause error)))
      (is (not (str/includes? (pr-str error) "segredo-sintetico"))))))

(deftest preparation-failure-is-sanitized
  (let [fail (fn [& _] (throw (IllegalStateException. "sentinela-do-preparo pessoa@example.test")))
        expected {:status :temporary :stage :prepare :code nil}]
    (testing "falha ordinária antes da conexão vira resultado, sem o texto da exceção"
      (with-redefs [smtp/session fail]
        (is (= expected (smtp/send! settings message))))
      (with-redefs [smtp/mime-message fail]
        (is (= expected (smtp/send! settings message)))))))
