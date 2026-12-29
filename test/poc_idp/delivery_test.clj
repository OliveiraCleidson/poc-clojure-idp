(ns poc-idp.delivery-test
  "ACC-03: entrega do convite ao coletor sintético, com o emissor de credencial própria. O tempo avança
  envelhecendo os instantes gravados na fixture, sem dormir e sem relógio configurável no produto."
  {:clj-kondo/config '{:lint-as {poc-idp.delivery-test/with-collector clojure.core/let}}}
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.delivery :as delivery]
            [poc-idp.integration-test :as it]
            [poc-idp.migrations :as migrations]
            [poc-idp.realms :as realms]
            [poc-idp.server :as server]
            [poc-idp.smtp :as smtp]
            [poc-idp.smtp-collector :as collector])
  (:import [jakarta.mail Session]
           [jakarta.mail.internet MimeMessage]
           [java.io ByteArrayInputStream]
           [java.sql Connection]
           [java.util Properties UUID]))

(def ^:private from "idp@example.test")

(defn- holds
  "Confere sem levar os valores comparados ao relatório: mensagem, endereço, convite e tentativa ficam fora."
  [ok? label]
  (is ok? label))

(defn- settings [server]
  {:origin d/origin :smtp {:port (:port server) :from from}})

(defmacro ^:private with-collector [[server overrides] & body]
  `(let [~server (collector/start! ~overrides)]
     (try
       ~@body
       (finally (collector/stop! ~server)))))

(defn- messages [server]
  (:messages @(:state server)))

(defn parsed [raw]
  (let [message (MimeMessage. (Session/getInstance (Properties.))
                              (ByteArrayInputStream. (.getBytes ^String raw "ISO-8859-1")))]
    {:subject (.getSubject message)
     :to (mapv str (.getAllRecipients message))
     :message-id (.getMessageID message)
     :body (str (.getContent message))}))

(defn- root! [sql & params]
  (apply it/independent-query sql params))

(defn- clean!
  "Intenções e histórico de frequência dos outros testes saem do caminho."
  []
  (root! "DELETE FROM invitation_deliveries"))

(defn- world!
  "Realm A com duas contas e duas aplicações; realm B com uma conta, uma aplicação e um homônimo de ana."
  [admin-ds label]
  (clean!)
  (let [realm! #(:id (realms/create! admin-ds (str label " " % " " (UUID/randomUUID))))
        a (realm! "A")
        b (realm! "B")
        person! (fn [realm person]
                  (assoc (d/account! admin-ds realm person) :realm realm))
        ana (person! a "ana")
        carla (person! b "carla")
        homonym (assoc ana :realm b
                       :id (:id (auth/provision! admin-ds b (:email ana) (.toCharArray "Synthetic-homonym-1!"))))
        application! (fn [realm name owner]
                       (:id (applications/create! admin-ds (str realm) name (str (:id owner)))))]
    {:a a :b b :ana ana :bruno (person! a "bruno") :carla carla :homonym homonym
     :portal (application! a "Portal" ana)
     :painel (application! a "Painel" ana)
     :externa (application! b "Externa" carla)}))

(defn- invite!
  "Convida e devolve os identificadores do convite e da intenção criada com ele."
  [admin-ds application {:keys [realm id]}]
  (let [invitation (:invitation_id (access/invite! admin-ds (str realm) (str application) (str id)))]
    {:invitation invitation
     :delivery (:delivery_id (first (root! "SELECT delivery_id FROM invitation_deliveries WHERE invitation_id = ?"
                                           invitation)))}))

(defn- row [delivery]
  (first (root! "SELECT status, attempts, attempt_id, lease_expires_at, last_attempt_at, next_attempt_at, last_outcome, last_stage, last_code FROM invitation_deliveries WHERE delivery_id = ?"
                delivery)))

(defn- state [delivery]
  ((juxt :status :attempts :last_outcome) (row delivery)))

(defn- age!
  "Faz passar o tempo: recua os instantes das intenções."
  [seconds]
  (root! "UPDATE invitation_deliveries SET next_attempt_at = next_attempt_at - make_interval(secs => ?), lease_expires_at = lease_expires_at - make_interval(secs => ?), last_attempt_at = last_attempt_at - make_interval(secs => ?)"
         seconds seconds seconds))

(defn- claim [connection]
  (first (d/query connection "SELECT * FROM idp_api.claim_invitation_delivery()")))

(defn- finish
  ([connection claimed] (finish connection claimed "accepted"))
  ([connection {:keys [claim_delivery claim_attempt]} outcome]
   (:finish (first (d/query connection "SELECT idp_api.finish_invitation_delivery(?, ?, ?, NULL, NULL) AS finish"
                            claim_delivery claim_attempt outcome)))))

(defn- wait-until [condition]
  (loop [remaining 200]
    (cond
      (condition) true
      (zero? remaining) false
      :else (do (Thread/sleep 50) (recur (dec remaining))))))

(defn- run-mailer [ds server]
  (:results (delivery/deliver-pending! ds (settings server))))

(deftest new-invitation-records-one-intent-in-the-same-commit
  (with-open [admin-ds (db/datasource :admin)
              operator (d/connect "OPERATOR")]
    (let [{:keys [a ana portal painel]} (world! admin-ds "Intenção")
          {:keys [invitation delivery]} (invite! admin-ds portal ana)]
      (testing "uma intenção por convite, com identidade de entrega própria"
        (is (= [{:realm_id a :application_id portal :user_id (:id ana) :status "pending" :attempts 0 :max_attempts 5}]
               (root! "SELECT realm_id, application_id, user_id, status, attempts, max_attempts FROM invitation_deliveries WHERE invitation_id = ?"
                      invitation)))
        (is (not= invitation delivery)))
      (testing "vale também para o convite inserido por SQL pelo operador"
        (let [direct (:id (first (d/query operator "INSERT INTO application_invitations (realm_id, application_id, user_id, access_mark, correlation) VALUES (?, ?, ?, 0, gen_random_uuid()) RETURNING id"
                                          a painel (:id ana))))]
          (is (= [{:total 1}] (root! "SELECT count(*) AS total FROM invitation_deliveries WHERE invitation_id = ?" direct)))))
      (testing "sem intenção não há convite"
        (let [count-both #(root! "SELECT (SELECT count(*) FROM application_invitations) AS invitations, (SELECT count(*) FROM invitation_deliveries) AS deliveries")
              before (count-both)]
          (root! (str "ALTER TABLE invitation_deliveries ADD CONSTRAINT fixture_reject CHECK (realm_id <> '" a "') NOT VALID"))
          (try
            (is (= "23514" (d/sql-state #(access/invite! admin-ds (str a) (str portal) (str (:id ana))))))
            (is (= before (count-both)))
            (finally
              (root! "ALTER TABLE invitation_deliveries DROP CONSTRAINT fixture_reject"))))))))

(deftest invitation-reaches-the-collector-once-with-the-registered-context
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana portal]} (world! admin-ds "Fluxo")
          {:keys [invitation delivery]} (invite! admin-ds portal ana)]
      (with-collector [server {}]
        (is (= [{:delivery_id delivery :attempt 1 :send "accepted" :finish "recorded"}] (run-mailer mailer-ds server)))
        (let [[{:keys [subject to message-id body]} :as sent] (map parsed (messages server))]
          (is (= 1 (count sent)))
          (holds (= ["Convite de acesso" [(:email ana)] (str "<" delivery "@example.test>")] [subject to message-id])
                 "assunto, destinatário e Message-ID")
          (doseq [[label expected] [["aplicação" "Portal"]
                                    ["organização" "Fluxo A"]
                                    ["endereço de login" (str d/origin "/realms/" a "/login")]
                                    ["endereço de aceite" (str d/origin "/realms/" a "/invitations/" invitation "/accept")]]]
            (holds (str/includes? body expected) label)))
        (is (= ["delivered" 1 "accepted"] (state delivery)))
        (testing "entregue não volta à fila"
          (age! 3600)
          (is (= [] (run-mailer mailer-ds server)))
          (is (= 1 (count (messages server)))))
        (testing "a autoridade e o aceite seguem os da V010"
          (let [token (d/login runtime-ds ana)
                app (server/handler runtime-ds d/origin false)
                response (app {:request-method :post
                               :uri (str "/realms/" a "/invitations/" invitation "/accept")
                               :headers {"cookie" (str "idp_session_" a "=" token "; idp_csrf_" a "=synthetic-csrf")
                                         "origin" d/origin
                                         "x-csrf-token" "synthetic-csrf"}})]
            (holds (= 200 (:status response)) "aceite pelo handler")))))))

(deftest mailer-command-validates-configuration-and-prints-no-recipient
  (with-open [admin-ds (db/datasource :admin)]
    (let [{:keys [ana portal]} (world! admin-ds "Comando")
          {:keys [invitation delivery]} (invite! admin-ds portal ana)
          environment (fn [port] {"IDP_SMTP_PORT" port "IDP_SMTP_FROM" from "IDP_PUBLIC_ORIGIN" d/origin})]
      (with-collector [server {}]
        (testing "configuração inválida é recusada antes de reservar"
          (doseq [overrides [(environment "0") (environment "porta")
                             (assoc (environment (str (:port server))) "IDP_SMTP_FROM" "idp@empresa.com")
                             (assoc (environment (str (:port server))) "IDP_PUBLIC_ORIGIN" "ftp://local")
                             (assoc (environment (str (:port server))) "IDP_SMTP_READ_TIMEOUT_MS" "60001")]]
            (let [result (it/cli-with overrides "mailer" "run")]
              (is (= [5 "configuration_error"] [(:status result) (get-in result [:json "error" "code"])]))))
          (is (= ["pending" 0 nil] (state delivery)))
          (is (= 0 (:connections @(:state server)))))
        (testing "com log de parâmetros ligado, nem reserva nem gasta tentativa"
          (let [login (System/getProperty "IDP_MAILER_DATABASE_USER")
                setting #(root! (str "ALTER ROLE " login " IN DATABASE poc_idp_local_test " %))]
            (setting "RESET log_parameter_max_length")
            (try
              (let [result (it/cli-with (environment (str (:port server))) "mailer" "run")]
                (is (= [5 "unsafe_database_logging"] [(:status result) (get-in result [:json "error" "code"])])))
              (is (= ["pending" 0 nil] (state delivery)))
              (is (= 0 (:connections @(:state server))))
              (finally (setting "SET log_parameter_max_length = 0")))))
        (let [result (it/cli-with (environment (str (:port server))) "mailer" "run")
              output (str (:stdout result) (:stderr result))]
          (holds (= 0 (:status result)) "o comando terminou com sucesso")
          (holds (= {"results" [{"delivery_id" (str delivery) "attempt" 1 "send" "accepted" "finish" "recorded"}]}
                    (get-in result [:json "data"]))
                 "resultado sanitizado")
          (doseq [[label hidden] [["destinatário" (:email ana)] ["convite" (str invitation)] ["assunto" "Convite de acesso"]]]
            (holds (not (str/includes? output hidden)) (str "a saída não leva " label))))))))

(deftest unsafe-logging-at-conclusion-never-binds-the-attempt
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)]
    (let [{:keys [ana portal]} (world! admin-ds "Sigilo da conclusão")
          {:keys [delivery]} (invite! admin-ds portal ana)
          exposure db/parameter-exposure
          execute jdbc/execute-one!
          checks (atom 0)
          reserved (atom nil)
          concluded (atom false)]
      (with-collector [server {}]
        (let [failure (with-redefs [db/parameter-exposure (fn [connection]
                                                            (if (= 1 (swap! checks inc))
                                                              (exposure connection)
                                                              (do (reset! reserved (row delivery))
                                                                  :parameter-logging)))
                                    jdbc/execute-one! (fn [& args]
                                                        (when (str/includes? (first (second args)) "finish_invitation_delivery")
                                                          (reset! concluded true))
                                                        (apply execute args))]
                        (try (delivery/deliver-pending! mailer-ds (settings server)) nil
                             (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))]
          (is (= :unsafe-database-logging failure))
          (is (= 2 @checks))
          (holds (false? @concluded) "a tentativa não foi repassada ao JDBC")
          (holds (= "sending" (:status @reserved)) "a reserva segura foi confirmada antes")
          (holds (= @reserved (row delivery)) "reserva inteira intacta, sem resultado gravado"))))))

(deftest obsolete-or-unavailable-invitations-are-never-sent
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)
              mailer (d/connect "MAILER")]
    (with-collector [server {}]
      (doseq [[reason status make-obsolete]
              [["expired" "cancelled"
                (fn [_ {:keys [invitation]}]
                  (root! "UPDATE application_invitations SET (created_at, expires_at) = (SELECT t, t + interval '72 hours' FROM (SELECT clock_timestamp() - interval '73 hours' AS t) s) WHERE id = ?"
                         invitation))]
               ["consumed" "cancelled"
                (fn [{:keys [a ana portal]} {:keys [invitation]}]
                  (root! "INSERT INTO application_access_events (realm_id, application_id, user_id, action, changed, correlation, invitation_id) VALUES (?, ?, ?, 'grant', TRUE, gen_random_uuid(), ?)"
                         a portal (:id ana) invitation))]
               ["revoked" "cancelled"
                (fn [{:keys [a ana portal]} _]
                  (is (false? (:changed (access/revoke! admin-ds (str a) (str portal) (str (:id ana)))))))]
               ["unavailable" "failed"
                (fn [{:keys [a ana]} _]
                  (auth/set-user-active! admin-ds (str a) (str (:id ana)) false))]
               ["unavailable" "failed"
                (fn [{:keys [a]} _]
                  (realms/set-active! admin-ds (str a) false))]]]
        (testing reason
          (let [{:keys [ana portal] :as world} (world! admin-ds (str "Obsoleto " reason))
                invited (invite! admin-ds portal ana)]
            (make-obsolete world invited)
            (is (= [{:delivery_id (:delivery invited) :discarded reason}] (run-mailer mailer-ds server)))
            (is (= [status 0 reason] (state (:delivery invited))))
            (is (= "idle" (:claim_status (claim mailer)))))))
      (testing "a revogação entre duas tentativas cancela a segunda"
        (let [{:keys [a ana portal]} (world! admin-ds "Obsoleto entre tentativas")
              {:keys [delivery]} (invite! admin-ds portal ana)]
          (is (= "recorded" (finish mailer (claim mailer) "temporary")))
          (access/revoke! admin-ds (str a) (str portal) (str (:id ana)))
          (age! 3600)
          (is (= [{:delivery_id delivery :discarded "revoked"}] (run-mailer mailer-ds server)))))
      (is (= 0 (:connections @(:state server)))))))

(deftest failures-wait-stop-at-the-ceiling-and-keep-the-delivery-id
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)]
    (let [{:keys [ana portal]} (world! admin-ds "Falhas")
          waiting #(:seconds (first (root! "SELECT round(extract(epoch FROM next_attempt_at - clock_timestamp()))::int AS seconds FROM invitation_deliveries WHERE delivery_id = ?" %)))]
      (testing "temporária espera 1, 5, 15 e 60 minutos e encerra na quinta"
        (let [{:keys [delivery]} (invite! admin-ds portal ana)]
          (with-collector [server {:end "450 later"}]
            (doseq [[attempt seconds] [[1 60] [2 300] [3 900] [4 3600]]]
              (is (= [{:delivery_id delivery :attempt attempt :send "temporary" :stage "data" :code 450 :finish "recorded"}]
                     (run-mailer mailer-ds server)))
              (is (<= (- seconds 5) (waiting delivery) seconds))
              (is (= [] (run-mailer mailer-ds server)) "ainda não é devida")
              (age! (inc seconds)))
            (is (= 5 (:attempt (first (run-mailer mailer-ds server)))))
            (is (= ["failed" 5 "temporary"] (state delivery)))
            (age! 7200)
            (is (= [] (run-mailer mailer-ds server)))
            (is (= (repeat 5 (str "<" delivery "@example.test>")) (map (comp :message-id parsed) (messages server)))))))
      (testing "incerta também volta à fila"
        (clean!)
        (let [{:keys [delivery]} (invite! admin-ds portal ana)]
          (with-collector [server {:end :close}]
            (is (= [{:delivery_id delivery :attempt 1 :send "uncertain" :stage "data" :finish "recorded"}]
                   (run-mailer mailer-ds server)))
            (is (= ["pending" 1 "uncertain"] (state delivery))))))
      (testing "permanente para na primeira"
        (clean!)
        (let [{:keys [delivery]} (invite! admin-ds portal ana)]
          (with-collector [server {:rcpt "550 no"}]
            (is (= [{:delivery_id delivery :attempt 1 :send "permanent" :stage "envelope" :code 550 :finish "recorded"}]
                   (run-mailer mailer-ds server)))
            (age! 7200)
            (is (= [] (run-mailer mailer-ds server)))
            (is (= ["failed" 1 "permanent"] (state delivery)))))))))

(deftest only-the-current-unexpired-lease-concludes
  (with-open [admin-ds (db/datasource :admin)
              mailer (d/connect "MAILER")]
    (let [{:keys [ana portal]} (world! admin-ds "Posse")
          {:keys [delivery]} (invite! admin-ds portal ana)
          first-claim (claim mailer)]
      (is (= ["claimed" 1] ((juxt :claim_status :claim_attempt_number) first-claim)))
      (is (= "idle" (:claim_status (claim mailer))) "a reserva vigente não é retomada")
      (is (= [{:seconds 40}]
             (root! "SELECT extract(epoch FROM lease_expires_at - last_attempt_at)::int AS seconds FROM invitation_deliveries WHERE delivery_id = ?" delivery)))
      (age! 41)
      (testing "vencida e ainda não retomada: recusa sem alterar"
        (let [before (row delivery)]
          (is (= "stale" (finish mailer first-claim)))
          (holds (= before (row delivery)) "estado, tentativa, prazo e contador intactos")))
      (let [second-claim (claim mailer)
            before (row delivery)]
        (is (= ["claimed" 2 delivery] ((juxt :claim_status :claim_attempt_number :claim_delivery) second-claim)))
        (holds (not= (:claim_attempt first-claim) (:claim_attempt second-claim)) "cada reserva tem identificador próprio")
        (testing "com a segunda reserva ativa, a primeira não conclui"
          (is (= "stale" (finish mailer first-claim)))
          (holds (= before (row delivery)) "a segunda reserva segue intacta"))
        (is (= "recorded" (finish mailer second-claim)))
        (is (= ["delivered" 2 "accepted"] (state delivery)))
        (is (= "stale" (finish mailer second-claim)) "concluir duas vezes não tem efeito")))))

(deftest conclusion-that-waited-past-the-lease-is-refused
  (with-open [admin-ds (db/datasource :admin)
              mailer (d/connect "MAILER")
              holder (d/superuser)]
    (let [{:keys [ana portal]} (world! admin-ds "Espera da conclusão")
          {:keys [delivery]} (invite! admin-ds portal ana)
          claimed (claim mailer)]
      (root! "UPDATE invitation_deliveries SET lease_expires_at = clock_timestamp() + interval '2 seconds' WHERE delivery_id = ?" delivery)
      (.setAutoCommit ^Connection holder false)
      (d/query holder "SELECT delivery_id FROM invitation_deliveries WHERE delivery_id = ? FOR UPDATE" delivery)
      (let [pid #(:pid (first (d/query % "SELECT pg_backend_pid() AS pid")))
            holder-pid (pid holder)
            mailer-pid (pid mailer)
            before (row delivery)
            result (future (finish mailer claimed))]
        (is (wait-until #(seq (root! "SELECT 1 FROM pg_stat_activity WHERE pid = ? AND wait_event_type = 'Lock' AND ? = ANY (pg_blocking_pids(pid))"
                                     mailer-pid holder-pid)))
            "a conexão do emissor espera a linha presa pelo holder")
        (is (:valid (first (root! "SELECT lease_expires_at > clock_timestamp() AS valid FROM invitation_deliveries WHERE delivery_id = ?" delivery)))
            "começou a esperar dentro do prazo")
        (is (wait-until #(not (:valid (first (root! "SELECT lease_expires_at > clock_timestamp() AS valid FROM invitation_deliveries WHERE delivery_id = ?" delivery))))))
        ;; Libera sem criar versão nova da linha.
        (.rollback ^Connection holder)
        (is (= "stale" (deref result 5000 :timeout)))
        (holds (= before (row delivery)) "nada mudou")))))

(deftest acceptance-by-the-collector-may-repeat-without-repeating-the-grant
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)
              mailer (d/connect "MAILER")
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana portal]} (world! admin-ds "Reenvio")
          {:keys [invitation delivery]} (invite! admin-ds portal ana)]
      (with-collector [server {}]
        (testing "queda depois do aceite do coletor e antes da conclusão"
          (claim mailer)
          (is (= {:status :accepted}
                 (smtp/send! {:port (:port server) :from from}
                             {:to (:email ana) :subject delivery/subject :body "sintético" :delivery-id delivery}))))
        (age! 41)
        (is (= [{:delivery_id delivery :attempt 2 :send "accepted" :finish "recorded"}] (run-mailer mailer-ds server)))
        (is (= (repeat 2 (str "<" delivery "@example.test>")) (map (comp :message-id parsed) (messages server)))))
      (let [token (d/login runtime-ds ana)
            accept #(:accept_status (first (d/query runtime-ds "SELECT accept_status FROM idp_api.accept_invite(?, ?, ?, gen_random_uuid())" a invitation token)))]
        (is (= ["ok" "invalid_invitation"] [(accept) (accept)]))
        (is (= [{:total 1}] (root! "SELECT count(*) AS total FROM application_access_events WHERE realm_id = ? AND application_id = ? AND action = 'grant'" a portal)))))))

(deftest reservations-to-the-same-realm-and-recipient-are-30-seconds-apart
  (with-open [admin-ds (db/datasource :admin)
              mailer (d/connect "MAILER")]
    (testing "X em t0, Y de outra aplicação aos 31 s, X vencido aos 41 s só volta aos 61 s"
      (let [{:keys [ana portal painel]} (world! admin-ds "Frequência")
            x (:delivery (invite! admin-ds portal ana))
            x-claim (claim mailer)
            y (:delivery (invite! admin-ds painel ana))]
        (is (= x (:claim_delivery x-claim)))
        (is (= "idle" (:claim_status (claim mailer))) "Y está no intervalo do par")
        (is (= ["pending" 0 nil] (state y)) "o limite não gasta tentativa")
        (age! 31)
        (let [y-claim (claim mailer)]
          (is (= ["claimed" y] ((juxt :claim_status :claim_delivery) y-claim)))
          (is (= "recorded" (finish mailer y-claim))))
        (age! 10)
        (let [before (row x)]
          (is (= "idle" (:claim_status (claim mailer))) "X venceu, mas o par recebeu reserva há 10 s")
          (holds (= before (row x)) "X não muda nem gasta tentativa"))
        (age! 20)
        (is (= ["claimed" x 2] ((juxt :claim_status :claim_delivery :claim_attempt_number) (claim mailer))))))
    (testing "dois convites ao mesmo trio são ambos enviados, o segundo depois do intervalo"
      (let [{:keys [ana portal]} (world! admin-ds "Mesmo trio")
            first-delivery (:delivery (invite! admin-ds portal ana))
            second-delivery (:delivery (invite! admin-ds portal ana))]
        (is (= first-delivery (:claim_delivery (claim mailer))))
        (is (= "idle" (:claim_status (claim mailer))))
        (age! 31)
        (is (= second-delivery (:claim_delivery (claim mailer))))))))

(deftest occupied-recipient-or-realm-does-not-hold-the-others
  (with-open [admin-ds (db/datasource :admin)
              mailer (d/connect "MAILER")
              holder (d/superuser)]
    (.setAutoCommit ^Connection holder false)
    (testing "chave do par ocupada: outra conta e o homônimo do outro realm progridem"
      (let [{:keys [a ana bruno homonym portal externa]} (world! admin-ds "Chave ocupada")
            x (:delivery (invite! admin-ds portal ana))
            other (:delivery (invite! admin-ds portal bruno))
            twin (:delivery (invite! admin-ds externa homonym))]
        (d/query holder "SELECT pg_advisory_xact_lock(hashtext('poc-idp:delivery'), hashtext(?))"
                 (str a ":" (:email ana)))
        (is (= [other twin "busy"]
               [(:claim_delivery (claim mailer)) (:claim_delivery (claim mailer)) (:claim_status (claim mailer))]))
        (is (= ["pending" 0 nil] (state x)))
        (.rollback ^Connection holder)
        (is (= x (:claim_delivery (claim mailer))))))
    (testing "trava do realm ocupada: a reserva não espera e atende o outro realm"
      (let [{:keys [a ana carla portal externa]} (world! admin-ds "Realm ocupado")
            x (:delivery (invite! admin-ds portal ana))
            other (:delivery (invite! admin-ds externa carla))]
        (d/query holder "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" (str a))
        (is (= [other "busy"] [(:claim_delivery (claim mailer)) (:claim_status (claim mailer))]))
        (is (= ["pending" 0 nil] (state x)))
        (.rollback ^Connection holder)
        (is (= x (:claim_delivery (claim mailer))))))))

(deftest concurrent-reservations-respect-the-recipient-key-and-the-row-lock
  (with-open [admin-ds (db/datasource :admin)
              first-mailer (d/connect "MAILER")
              second-mailer (d/connect "MAILER")]
    (let [{:keys [ana carla portal painel externa]} (world! admin-ds "Concorrência")
          x (:delivery (invite! admin-ds portal ana))
          y (:delivery (invite! admin-ds painel ana))
          z (:delivery (invite! admin-ds externa carla))]
      (.setAutoCommit ^Connection first-mailer false)
      (is (= x (:claim_delivery (claim first-mailer))))
      (testing "antes do commit: a linha é pulada, o par está ocupado e o outro destinatário progride"
        (is (= z (:claim_delivery (claim second-mailer))))
        (is (= "busy" (:claim_status (claim second-mailer))))
        (is (= ["pending" 0 nil] (state y))))
      (.commit ^Connection first-mailer)
      (testing "depois do commit: o intervalo vale para o convite distinto"
        (is (= "idle" (:claim_status (claim second-mailer))))
        (is (= ["pending" 0 nil] (state y)))))))

(deftest fifth-abandoned-lease-is-exhausted-and-never-reclaimed
  (with-open [admin-ds (db/datasource :admin)
              mailer (d/connect "MAILER")]
    (let [{:keys [a ana portal]} (world! admin-ds "Esgotada")
          {:keys [delivery]} (invite! admin-ds portal ana)]
      (doseq [attempt (range 1 6)]
        (is (= ["claimed" attempt] ((juxt :claim_status :claim_attempt_number) (claim mailer))))
        (age! 41))
      (let [result (claim mailer)]
        (is (= ["discarded" "lease_expired"] ((juxt :claim_status :claim_reason) result)))
        (holds (nil? (:claim_recipient result)) "o descarte não devolve destinatário"))
      (is (= ["failed" 5 "lease_expired"] (state delivery)))
      (is (= "idle" (:claim_status (claim mailer))))
      (is (= :delivery-exhausted
             (try (delivery/retry! admin-ds (str a) (str delivery))
                  (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))))))

(deftest reprocessing-is-authorized-sanitized-and-bounded
  (with-open [admin-ds (db/datasource :admin)
              mailer-ds (db/datasource :mailer)
              mailer (d/connect "MAILER")
              runtime (d/connect "RUNTIME")]
    (let [{:keys [a b ana portal]} (world! admin-ds "Reprocesso")
          {:keys [invitation delivery]} (invite! admin-ds portal ana)
          retry (fn [realm] (it/cli-with it/alternative-operator "delivery" "retry" (str realm) (str delivery)))
          refusal (fn [realm] (get-in (retry realm) [:json "error" "code"]))]
      (is (= "delivery_not_failed" (refusal a)))
      (with-collector [server {:rcpt "550 no"}]
        (run-mailer mailer-ds server))
      (testing "diagnóstico sem destinatário, convite ou reserva"
        (let [result (it/cli-with it/alternative-operator "delivery" "list" (str a))
              [entry] (get-in result [:json "data" "deliveries"])]
          (holds (= 0 (:status result)) "a consulta terminou com sucesso")
          (holds (= [(str delivery) "failed" 1 5 "permanent" "envelope" 550]
                    (mapv entry ["delivery_id" "status" "attempts" "max_attempts" "last_outcome" "last_stage" "last_code"]))
                 "estado e último resultado")
          (doseq [[label hidden] [["destinatário" (:email ana)] ["convite" (str invitation)]
                                  ["coluna da tentativa" "attempt_id"] ["coluna do convite" "invitation_id"]]]
            (holds (not (str/includes? (:stdout result) hidden)) (str "o diagnóstico não leva " label)))
          (is (= [] (get-in (it/cli-with it/alternative-operator "delivery" "list" (str b)) [:json "data" "deliveries"])))))
      (testing "recusas não alteram a entrega"
        (let [before (row delivery)]
          (is (= "delivery_not_found" (refusal b)) "outro realm")
          (auth/set-user-active! admin-ds (str a) (str (:id ana)) false)
          (is (= "account_unavailable" (refusal a)))
          (auth/set-user-active! admin-ds (str a) (str (:id ana)) true)
          (is (= "42501" (d/sql-state #(d/query mailer "SELECT idp_api.retry_invitation_delivery(?, ?, gen_random_uuid())" a delivery))))
          (is (= "42501" (d/sql-state #(d/query runtime "SELECT idp_api.retry_invitation_delivery(?, ?, gen_random_uuid())" a delivery))))
          (holds (= before (row delivery)) "nada mudou")))
      (testing "reprocessar preserva contador e identidade e não dispensa o intervalo"
        (let [result (retry a)]
          (holds (= 0 (:status result)) "o reprocessamento terminou com sucesso")
          (is (= (get-in result [:json "data" "correlation"]) (get-in result [:json "correlation"])))
          (is (= [{:reprocessed_by "idp_cli_operator" :correlation (get-in result [:json "correlation"])}]
                 (root! "SELECT reprocessed_by, reprocess_correlation::text AS correlation FROM invitation_deliveries WHERE delivery_id = ?" delivery))))
        (is (= ["pending" 1 "permanent"] (state delivery)))
        (with-collector [server {}]
          (is (= [] (run-mailer mailer-ds server)) "reservada há menos de 30 s")
          (age! 31)
          (is (= [{:delivery_id delivery :attempt 2 :send "accepted" :finish "recorded"}] (run-mailer mailer-ds server))))
        (is (= "delivery_not_failed" (refusal a))))
      (testing "obsoleta não volta à fila"
        (root! "UPDATE invitation_deliveries SET status = 'failed' WHERE delivery_id = ?" delivery)
        (access/revoke! admin-ds (str a) (str portal) (str (:id ana)))
        (is (= "delivery_obsolete" (refusal a))))
      (testing "convite cancelado pela gestão não altera a entrega ao recusar retry"
        (let [{:keys [a ana portal]} (world! admin-ds "Convite cancelado na gestão")
              {:keys [invitation delivery]} (invite! admin-ds portal ana)]
          (with-collector [server {:rcpt "550 no"}]
            (run-mailer mailer-ds server))
          (root! "UPDATE application_invitations SET cancelled_at = clock_timestamp() WHERE id = ?" invitation)
          (let [before (row delivery)]
            (is (= "failed" (:status before)))
            (is (< (:attempts before) 5))
            (is (= :delivery-obsolete
                   (try (delivery/retry! admin-ds (str a) (str delivery))
                        (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))
                "a gestão recebe delivery_obsolete")
            (is (= before (row delivery)) "a recusa não altera a entrega")))))))

(deftest database-limits-each-credential-to-its-delivery-operations
  (with-open [admin-ds (db/datasource :admin)
              migration-ds (db/datasource :migration)
              mailer (d/connect "MAILER")
              runtime (d/connect "RUNTIME")
              operator (d/connect "OPERATOR")]
    (let [{:keys [ana portal]} (world! admin-ds "Privilégios")
          {:keys [delivery]} (invite! admin-ds portal ana)
          refused (fn [connection statements]
                    (doseq [statement statements]
                      (is (= "42501" (d/sql-state #(jdbc/execute! connection [statement]))) statement)))
          write "SELECT write_status FROM idp_api.account_write(gen_random_uuid(), gen_random_uuid(), 'suspend', NULL, gen_random_uuid())"]
      (testing "o emissor não lê nem escreve tabelas e não escreve contas"
        (refused mailer (concat
                         (for [table ["realms" "realm_users" "realm_sessions" "login_attempts" "applications"
                                      "application_invitations" "application_access_events" "invitation_deliveries"
                                      "user_admin_events" "realm_administrators"]]
                           (str "SELECT 1 FROM " table " WHERE FALSE"))
                         ["UPDATE invitation_deliveries SET status = status WHERE FALSE"
                          write
                          "SET ROLE idp_runtime"
                          "SET ROLE idp_operator"
                          "SET ROLE idp_api_owner"])))
      (testing "a web não reserva nem conclui e o operador não emite"
        (doseq [connection [runtime operator]]
          (refused connection ["SELECT * FROM idp_api.claim_invitation_delivery()"
                               "SELECT idp_api.finish_invitation_delivery(gen_random_uuid(), gen_random_uuid(), 'accepted', NULL, NULL)"]))
        (refused runtime ["SELECT delivery_id FROM invitation_deliveries"])
        (refused operator ["SELECT invitation_id FROM invitation_deliveries"
                           "SELECT attempt_id FROM invitation_deliveries"
                           "UPDATE invitation_deliveries SET status = 'pending' WHERE FALSE"
                           "DELETE FROM invitation_deliveries WHERE FALSE"
                           "INSERT INTO invitation_deliveries (invitation_id) SELECT id FROM application_invitations WHERE FALSE"])
        (is (= ["pending" 0 nil] (state delivery))))
      (testing "isolamento e argumentos"
        (with-open [connection (d/connect "MAILER")]
          (.setTransactionIsolation connection Connection/TRANSACTION_REPEATABLE_READ)
          (is (= "25000" (d/sql-state #(claim connection)))))
        (is (= "22023" (d/sql-state #(d/query mailer "SELECT idp_api.finish_invitation_delivery(?, NULL, 'accepted', NULL, NULL)" delivery))))
        (is (= "22023" (d/sql-state #(d/query mailer "SELECT idp_api.finish_invitation_delivery(?, ?, 'entregue', NULL, NULL)" delivery (UUID/randomUUID))))))
      (testing "parâmetros sem log, exigidos do emissor, não lhe dão a escrita de conta"
        (let [login (System/getProperty "IDP_MAILER_DATABASE_USER")]
          (is (:applied (migrations/migrate! migration-ds)))
          (root! (str "GRANT EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) TO " login))
          (try
            (is (= "42501" (d/sql-state #(migrations/migrate! migration-ds))))
            (finally
              (root! (str "REVOKE EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) FROM " login))))))
      (testing "papel assumível com escrita de conta é recusado sem vínculo de tabela nem acúmulo de papéis"
        (let [login (System/getProperty "IDP_MAILER_DATABASE_USER")
              signature "idp_api.account_write(uuid, uuid, text, text, uuid)"
              bootstrap #(with-open [connection (d/superuser)]
                           (jdbc/execute! connection [(slurp "test/fixtures/api-bootstrap.sql")]))
              paths {"bootstrap" bootstrap "migrate" #(migrations/migrate! migration-ds)}
              catalog #(vector (root! "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                               (root! "SELECT nspacl::text FROM pg_namespace WHERE nspname = 'idp_api'")
                               (root! "SELECT roleid::regrole::text AS role, member::regrole::text AS member, set_option, inherit_option FROM pg_auth_members ORDER BY 1, 2"))]
          (doseq [statement ["CREATE ROLE fixture_writer NOLOGIN"
                             "ALTER ROLE fixture_writer IN DATABASE poc_idp_local_test SET log_parameter_max_length = 0"
                             "ALTER ROLE fixture_writer IN DATABASE poc_idp_local_test SET log_parameter_max_length_on_error = 0"
                             "GRANT USAGE ON SCHEMA idp_api TO fixture_writer"
                             (str "GRANT EXECUTE ON FUNCTION " signature " TO fixture_writer")]]
            (root! statement))
          (try
            (doseq [[path run] paths]
              (is (some? (run)) (str "válido antes do vínculo: " path)))
            (root! (str "GRANT fixture_writer TO " login " WITH INHERIT FALSE, SET TRUE"))
            (let [before (catalog)]
              (doseq [[path run] paths]
                (let [failure (try (run) nil
                                   (catch java.sql.SQLException e [(.getSQLState e) (ex-message e)]))]
                  (is (= "42501" (first failure)) path)
                  (is (str/includes? (str (second failure)) "emissor executa além da entrega")
                      (str path ": " (second failure))))
                (is (= before (catalog)) path)))
            (root! (str "REVOKE fixture_writer FROM " login))
            (doseq [[path run] paths]
              (is (some? (run)) (str "válido sem o vínculo: " path)))
            (is (= [{:usage true :execute true :settings 2}]
                   (root! (str "SELECT has_schema_privilege('fixture_writer', 'idp_api', 'USAGE') AS usage, has_function_privilege('fixture_writer', '" signature "', 'EXECUTE') AS execute, cardinality(setconfig) AS settings FROM pg_db_role_setting WHERE setrole = 'fixture_writer'::regrole"))))
            (is (= [{:proname "claim_invitation_delivery"} {:proname "finish_invitation_delivery"}]
                   (root! "SELECT DISTINCT p.proname::text FROM pg_roles held JOIN pg_proc p ON p.pronamespace = 'idp_api'::regnamespace AND has_function_privilege(held.oid, p.oid, 'EXECUTE') WHERE pg_has_role(?, held.oid, 'MEMBER') ORDER BY 1"
                          login)))
            (finally
              (root! "DROP OWNED BY fixture_writer")
              (root! "DROP ROLE fixture_writer")))))
      (testing "a conferência recusa composição indevida e volta a aceitar o caminho válido"
        (doseq [[finding grant revoke]
                [["emissor acumula papel do serviço" "GRANT idp_mailer TO idp_runtime" "REVOKE idp_mailer FROM idp_runtime"]
                 ["emissor acumula papel do serviço" "GRANT idp_operator TO idp_mailer" "REVOKE idp_operator FROM idp_mailer"]
                 ["emissor com acesso direto" "GRANT SELECT (email) ON realm_users TO idp_mailer" "REVOKE SELECT (email) ON realm_users FROM idp_mailer"]
                 ["escrita direta do hash de senha" "GRANT UPDATE (password_hash) ON realm_users TO idp_mailer" "REVOKE UPDATE (password_hash) ON realm_users FROM idp_mailer"]
                 ["ACL inesperada em claim_invitation_delivery" "GRANT EXECUTE ON FUNCTION idp_api.claim_invitation_delivery() TO idp_runtime" "REVOKE EXECUTE ON FUNCTION idp_api.claim_invitation_delivery() FROM idp_runtime"]
                 ["ACL inesperada em finish_invitation_delivery" "GRANT EXECUTE ON FUNCTION idp_api.finish_invitation_delivery(uuid, uuid, text, text, integer) TO PUBLIC" "REVOKE EXECUTE ON FUNCTION idp_api.finish_invitation_delivery(uuid, uuid, text, text, integer) FROM PUBLIC"]
                 ["emissor com atributo administrativo ou login" "ALTER ROLE idp_mailer LOGIN" "ALTER ROLE idp_mailer NOLOGIN"]]]
          (root! grant)
          (try
            (let [failure (try (migrations/migrate! migration-ds) "aceitou"
                               (catch java.sql.SQLException e (ex-message e)))]
              (is (str/includes? failure finding) (str grant " -> " failure)))
            (finally (root! revoke))))
        (is (:applied (migrations/migrate! migration-ds)))
        (is (= "claimed" (:claim_status (claim mailer))))))))

(deftest existing-queue-access-is-refused-by-bootstrap-migration-and-grants
  (with-open [migration-ds (db/datasource :migration)]
    (clean!)
    (let [script (fn [file]
                   (with-open [connection (d/superuser)]
                     (jdbc/execute! connection [(slurp (io/file "test/fixtures" file))])))
          paths {"bootstrap" #(script "api-bootstrap.sql")
                 "migrate" #(migrations/migrate! migration-ds)
                 "grants" #(script "grants.sql")}
          catalog #(vector (root! "SELECT attname::text, attacl::text FROM pg_attribute WHERE attrelid = 'public.invitation_deliveries'::regclass AND attnum > 0 ORDER BY attnum")
                           (root! "SELECT relname::text, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace ORDER BY 1")
                           (root! "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1"))]
      (doseq [[label grant revoke]
              [["UPDATE por papel que o runtime assume sem herdar"
                ["CREATE ROLE fixture_reach NOLOGIN"
                 "GRANT UPDATE (status) ON invitation_deliveries TO fixture_reach"
                 "GRANT fixture_reach TO idp_runtime WITH INHERIT FALSE, SET TRUE"]
                ["DROP OWNED BY fixture_reach" "DROP ROLE fixture_reach"]]
               ["escrita do operador"
                ["GRANT UPDATE ON invitation_deliveries TO idp_operator"]
                ["REVOKE UPDATE ON invitation_deliveries FROM idp_operator"]]
               ["operador lê o convite"
                ["GRANT SELECT (invitation_id) ON invitation_deliveries TO idp_operator"]
                ["REVOKE SELECT (invitation_id) ON invitation_deliveries FROM idp_operator"]]
               ["operador lê a tentativa"
                ["GRANT SELECT (attempt_id) ON invitation_deliveries TO idp_operator"]
                ["REVOKE SELECT (attempt_id) ON invitation_deliveries FROM idp_operator"]]
               ["operador repassa o diagnóstico"
                ["GRANT SELECT (status) ON invitation_deliveries TO idp_operator WITH GRANT OPTION"]
                ["REVOKE GRANT OPTION FOR SELECT (status) ON invitation_deliveries FROM idp_operator"]]]]
        (testing label
          (run! root! grant)
          (try
            (let [before (catalog)]
              (doseq [[path run] paths]
                (let [failure (try (run) nil
                                   (catch java.sql.SQLException e [(.getSQLState e) (ex-message e)]))]
                  (is (= "42501" (first failure)) path)
                  (is (str/includes? (str (second failure)) "fila de entrega") (str path ": " (second failure))))
                (is (= before (catalog)) path)))
            (finally (run! root! revoke)))
          (doseq [[path run] paths]
            (is (some? (run)) path))))
      (testing "o diagnóstico continua permitido"
        (with-open [operator (d/connect "OPERATOR")]
          (is (= [] (d/query operator "SELECT delivery_id, status, attempts, last_outcome FROM invitation_deliveries"))))))))

(deftest queue-accepts-only-the-invitation-trigger
  (with-open [migration-ds (db/datasource :migration)
              root (d/superuser)]
    (clean!)
    (jdbc/execute! root ["CREATE TABLE public.fixture_origin (id uuid, realm_id uuid, application_id uuid, user_id uuid)"])
    (try
      (jdbc/execute! root ["CREATE TRIGGER fixture_origin AFTER INSERT ON public.fixture_origin FOR EACH ROW EXECUTE FUNCTION public.enqueue_invitation_delivery()"])
      (is (= "42501" (d/sql-state #(jdbc/execute! root ["INSERT INTO public.fixture_origin VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid())"]))))
      (let [failure (try (migrations/migrate! migration-ds) "aceitou"
                         (catch java.sql.SQLException e (ex-message e)))]
        (is (str/includes? failure "gatilho de entrega fora da origem") failure))
      (finally (jdbc/execute! root ["DROP TABLE public.fixture_origin"])))
    (is (:applied (migrations/migrate! migration-ds)))
    (testing "um segundo vínculo na própria origem é recusado"
      (jdbc/execute! root ["CREATE TRIGGER fixture_duplicate AFTER INSERT ON public.application_invitations FOR EACH ROW EXECUTE FUNCTION public.enqueue_invitation_delivery()"])
      (try
        (let [failure (try (migrations/migrate! migration-ds) "aceitou"
                           (catch java.sql.SQLException e (ex-message e)))]
          (is (str/includes? failure "gatilho de entrega fora da origem: application_invitations (fixture_duplicate)") failure))
        (finally (jdbc/execute! root ["DROP TRIGGER fixture_duplicate ON public.application_invitations"])))
      (is (:applied (migrations/migrate! migration-ds))))))

(deftest populated-v012-upgrades-without-retroactive-intents-and-reapplies
  (let [database "poc_idp_acc03_test"
        url #(str/replace (System/getProperty (str "IDP_" % "_DATABASE_URL")) "/poc_idp_local_test" (str "/" database))
        fixture #(-> (slurp (io/file "test/fixtures" %))
                     (str/replace "poc_idp_local_test" database)
                     (str/replace "ALTER SCHEMA public OWNER TO idp_migrator;" ""))]
    (with-open [superuser (d/superuser)]
      (jdbc/execute! superuser [(str "CREATE DATABASE " database)]))
    (try
      (with-open [root (d/superuser (url "ADMIN"))]
        (doseq [statement ["REVOKE ALL ON SCHEMA public FROM PUBLIC"
                           "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
                           "GRANT USAGE ON SCHEMA public TO idp_operator, idp_runtime"
                           (fixture "api-bootstrap.sql")]]
          (jdbc/execute! root [statement]))
        (with-open [migrator (d/connect "MIGRATION" (url "MIGRATION"))
                    operator (d/connect "OPERATOR" (url "OPERATOR"))]
          (doseq [migration (take 12 migrations/migrations)]
            (jdbc/execute! migrator [(slurp (io/resource migration))]))
          (jdbc/execute! root [(fixture "grants.sql")])
          (let [realm (str (UUID/randomUUID))
                user (str (UUID/randomUUID))]
            (jdbc/execute! root ["INSERT INTO realms (id, display_name) VALUES (?, 'Upgrade V012')" (parse-uuid realm)])
            (jdbc/execute! root ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, 'convidada@example.test', 'synthetic-hash')" (parse-uuid user) (parse-uuid realm)])
            (let [application (str (:id (applications/create! operator realm "Populada" user)))
                  issue #(access/invite! operator realm application user)
                  invitations #(d/query root "SELECT * FROM application_invitations ORDER BY created_at, id")
                  _ (issue)
                  before-upgrade (invitations)
                  catalog #(vector (d/query root "SELECT to_regclass('public.invitation_deliveries')::text AS queue, to_regprocedure('public.enqueue_invitation_delivery()')::text AS function")
                                   (d/query root "SELECT tgname::text FROM pg_trigger WHERE tgrelid = 'public.application_invitations'::regclass AND NOT tgisinternal")
                                   (d/query root "SELECT attrelid::regclass::text AS relation, attname::text, attacl::text FROM pg_attribute WHERE attacl IS NOT NULL ORDER BY 1, 2")
                                   (d/query root "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1"))
                  untouched (catalog)]
              ;; Sem a V015: a conferência dela recusaria antes o default em tabelas, e aqui o alvo é a da V006.
              (with-redefs [migrations/migrations (vec (take 14 migrations/migrations))]
                (testing "a prévia passa; a conferência final recusa o objeto novo e nada da V013 fica"
                  (doseq [[privilege objects finding]
                          [["SELECT" "TABLES" "fila de entrega: acesso indevido de idp_runtime (SELECT)"]
                           ["EXECUTE" "FUNCTIONS" "gatilho de entrega: EXECUTE indevido de idp_runtime"]]]
                    (let [defaults #(jdbc/execute! root [(str "ALTER DEFAULT PRIVILEGES FOR ROLE idp_migrator IN SCHEMA public "
                                                              % " " privilege " ON " objects " " %2 " idp_runtime")])]
                      (defaults "GRANT" "TO")
                      (try
                        (let [failure (try (migrations/migrate! migrator) nil
                                           (catch java.sql.SQLException e [(.getSQLState e) (ex-message e)]))]
                          (is (= "42501" (first failure)) finding)
                          (is (str/includes? (str (second failure)) "fronteira incompatível após criar os objetos") finding)
                          (is (str/includes? (str (second failure)) finding) (str (second failure))))
                        (holds (= untouched (catalog)) (str "catálogo intacto: " finding))
                        (holds (= before-upgrade (invitations)) (str "V012 preservada: " finding))
                        (finally (defaults "REVOKE" "FROM")))))))
              (is (:applied (migrations/migrate! migrator)))
              (testing "gatilho do migrador, sem EXECUTE alheio, ligado por linha depois do INSERT"
                (is (= [{:owner "idp_migrator" :grantees "idp_migrator" :definer true}]
                       (d/query root "SELECT p.proowner::regrole::text AS owner, (SELECT string_agg(x.grantee::regrole::text, ',') FROM aclexplode(p.proacl) x) AS grantees, p.prosecdef AS definer FROM pg_proc p WHERE p.oid = 'public.enqueue_invitation_delivery()'::regprocedure")))
                (is (= [{:relation "application_invitations" :kind 5 :enabled "O"}]
                       (d/query root "SELECT tgrelid::regclass::text AS relation, tgtype::int AS kind, tgenabled::text AS enabled FROM pg_trigger WHERE tgfoid = 'public.enqueue_invitation_delivery()'::regprocedure"))))
              (jdbc/execute! root [(fixture "grants.sql")])
              (holds (= before-upgrade (invitations)) "convites da V012 inalterados")
              (is (= [{:total 0}] (d/query root "SELECT count(*) AS total FROM invitation_deliveries")) "sem retroativos")
              (let [invitation (:invitation_id (issue))]
                (with-open [mailer (d/connect "MAILER" (url "MAILER"))]
                  (holds (= invitation (:claim_invitation (claim mailer))) "a reserva é a do convite novo")
                  (let [snapshot #(vector (d/query root "SELECT * FROM invitation_deliveries")
                                          (invitations)
                                          (d/query root "SELECT proname::text, proacl::text FROM pg_proc WHERE pronamespace = 'idp_api'::regnamespace ORDER BY 1")
                                          (d/query root "SELECT attrelid::regclass::text AS relation, attname::text, attacl::text FROM pg_attribute WHERE attacl IS NOT NULL ORDER BY 1, 2")
                                          (d/query root "SELECT relname::text, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1")
                                          (d/query root "SELECT tgname::text FROM pg_trigger WHERE tgrelid = 'public.application_invitations'::regclass AND NOT tgisinternal"))
                        before (snapshot)]
                    (is (:applied (migrations/migrate! migrator)))
                    (is (:applied (migrations/migrate! migrator)))
                    (jdbc/execute! root [(fixture "grants.sql")])
                    (holds (= before (snapshot)) "intenção, reserva, ACLs e gatilho inalterados"))))))))
      (finally
        (with-open [superuser (d/superuser)]
          (jdbc/execute! superuser [(str "DROP DATABASE " database " WITH (FORCE)")]))))))
