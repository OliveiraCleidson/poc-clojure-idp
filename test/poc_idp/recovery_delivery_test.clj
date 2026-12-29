(ns poc-idp.recovery-delivery-test
  "AUTH-03/04, etapa B: o emissor real entrega o código ao coletor sintético em 127.0.0.1 e o consumo passa pelo
  handler. O tempo avança envelhecendo os instantes da fila. Código, chave e endereço não entram em asserção que os
  imprima."
  {:clj-kondo/config '{:lint-as {poc-idp.recovery-delivery-test/with-collector clojure.core/let}}}
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.access :as access]
            [poc-idp.applications :as applications]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.delivery :as delivery]
            [poc-idp.delivery-test :refer [parsed]]
            [poc-idp.integration-test :as it]
            [poc-idp.recovery-test :refer [ask consume database-log holds new-secret rows-of signs-in? snapshot
                                           world!]]
            [poc-idp.server :as server]
            [poc-idp.smtp :as smtp]
            [poc-idp.smtp-collector :as collector])
  (:import [java.security MessageDigest]
           [java.util Arrays Base64 UUID]))

(def ^:private from "idp@example.test")

(defn- synthetic-key [byte-value]
  (.encodeToString (Base64/getEncoder) (byte-array 32 (byte byte-value))))

(def ^:private key-text (synthetic-key 7))

(defmacro ^:private with-collector [[server overrides] & body]
  `(let [~server (collector/start! ~overrides)]
     (try
       ~@body
       (finally (collector/stop! ~server)))))

(def ^:private root! it/independent-query)

(defn- settings
  ([server] (settings server key-text))
  ([server encoded]
   {:origin d/origin :smtp {:port (:port server) :from from} :recovery-key (delivery/recovery-key encoded)}))

(defn- emit
  ([ds server] (emit ds server key-text))
  ([ds server encoded] (:results (delivery/deliver-recoveries! ds (settings server encoded)))))

(defn- messages [server]
  (mapv parsed (:messages @(:state server))))

(defn- connections [server]
  (:connections @(:state server)))

(defn- code-in [{:keys [body]}]
  (re-find #"v1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}" body))

(defn- mac-of [code]
  (last (str/split code #"\.")))

(defn- queue
  "Emissões da conta, na ordem dos pedidos."
  [account]
  (mapv (fn [{:keys [recovery_id]}]
          (first (root! "SELECT recovery_id, status, attempts, digest, expires_at, last_outcome, attempt_id, round(extract(epoch FROM next_attempt_at - clock_timestamp()))::int AS due_in FROM password_recoveries WHERE recovery_id = ?"
                        recovery_id)))
        (rows-of account)))

(defn- state [account]
  (mapv (juxt :status :attempts :last_outcome) (queue account)))

(defn- age!
  "Faz passar o tempo das reservas e esperas; o prazo da emissão fica."
  [seconds]
  (root! "UPDATE password_recoveries SET next_attempt_at = next_attempt_at - make_interval(secs => ?), lease_expires_at = lease_expires_at - make_interval(secs => ?)"
         seconds seconds))

(defn- digest-of? [code digest]
  (Arrays/equals (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String code "UTF-8")) ^bytes digest))

(defn- request! [runtime-ds {:keys [realm email]}]
  (auth/request-recovery! runtime-ds realm email))

(defn- crash! [& _]
  (throw (ex-info "queda sintética" {:code :synthetic-crash})))

(defn- crashed? [f]
  (= :synthetic-crash (try (f) nil (catch clojure.lang.ExceptionInfo e (:code (ex-data e))))))

(defn- invite!
  "Um convite pendente para a conta, na fila da V013."
  [admin-ds {:keys [realm id]}]
  (root! "DELETE FROM invitation_deliveries")
  (let [application (:id (applications/create! admin-ds (str realm) "Portal" (str id)))]
    (access/invite! admin-ds (str realm) (str application) (str id))))

(defn- invitation-state []
  (mapv (juxt :status :attempts) (root! "SELECT status, attempts FROM invitation_deliveries")))

;; --- o comando noutra JVM ------------------------------------------------------

(defn- database-variables [prefix role]
  (into {} (for [suffix ["URL" "USER" "PASSWORD"]]
             [(str prefix "_" suffix) (System/getProperty (str "IDP_" role "_DATABASE_" suffix))])))

(defn- command-variables [server]
  (merge (database-variables "IDP_MAILER_DATABASE" "MAILER")
         {"IDP_SMTP_PORT" (str (:port server)) "IDP_SMTP_FROM" from "IDP_PUBLIC_ORIGIN" d/origin}))

(defn- recovery-variables []
  (assoc (database-variables "IDP_RECOVERY_DATABASE" "RECOVERY") "IDP_RECOVERY_CODE_KEY" key-text))

(defn- mailer-run
  "`mailer run` só com as variáveis IDP_ dadas."
  [variables]
  (let [builder (ProcessBuilder. ["clojure" "-M" "-m" "poc-idp.cli" "mailer" "run"])
        environment (.environment builder)]
    (doseq [variable (vec (filter #(str/starts-with? % "IDP_") (keys environment)))]
      (.remove environment variable))
    (doseq [[variable value] variables]
      (.put environment variable value))
    (let [process (.start builder)
          errors (future (slurp (.getErrorStream process)))
          output (slurp (.getInputStream process))
          status (.waitFor process)]
      {:status status
       :output (str output @errors)
       :json (json/read-str (if (str/blank? output) @errors output))})))

(deftest the-mailer-command-delivers-invitations-and-recovery-with-separate-credentials
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Comando")
          app (server/handler runtime-ds d/origin false)
          _ (invite! admin-ds ana)
          _ (request! runtime-ds ana)
          [{:keys [recovery_id expires_at]}] (queue ana)]
      (with-collector [server {}]
        (let [{:keys [status output] :as result} (mailer-run (merge (command-variables server) (recovery-variables)))
              data (get-in result [:json "data"])
              [invitation recovery] (messages server)
              code (code-in recovery)
              body (:body recovery)]
          (is (= 0 status))
          (testing "convites e recuperação no mesmo comando, cada um com a sua fila"
            (is (= [["accepted" "recorded"]] (mapv (juxt #(get % "send") #(get % "finish")) (get data "results"))))
            (holds (= {"results" [{"attempt" 1 "send" "accepted" "finish" "recorded"}]} (get data "recovery"))
                   "resultado sanitizado da recuperação")
            (is (= 2 (connections server)))
            (holds (nil? (code-in invitation)) "o convite não leva código"))
          (testing "assunto fixo, destinatário, identidade estável e contexto"
            (holds (= "Recuperação de senha" (:subject recovery)) "assunto fixo")
            (holds (= [(:email ana)] (:to recovery)) "vai ao e-mail da conta")
            (holds (= (str "<" recovery_id "@example.test>") (:message-id recovery)) "Message-ID é a emissão")
            (holds (str/includes? body "Comando A") "organização")
            (holds (str/includes? body (str d/origin "/realms/" a "/recovery-consume")) "endereço do POST")
            (holds (str/includes? body (str (.toInstant ^java.sql.Timestamp expires_at))) "validade da emissão"))
          (testing "o código vai à mensagem, fora de qualquer URL, e o banco guarda só o digest"
            (holds (some? code) "há um código")
            (holds (not (re-find #"://\S*v1\." body)) "nenhuma URL leva código")
            (holds (digest-of? code (:digest (first (queue ana)))) "digest do código enviado")
            (holds (not-any? #(str/includes? (:line %) (mac-of code))
                             (root! "SELECT to_jsonb(p)::text AS line FROM password_recoveries p"))
                   "a tabela não leva o código"))
          (testing "saída e log do banco sem código, emissão, destinatário, chave ou credencial"
            (doseq [[label hidden] [["código" (mac-of code)]
                                    ["localizador" (str/replace (str recovery_id) "-" "")]
                                    ["emissão" (str recovery_id)]
                                    ["destinatário" (:email ana)]
                                    ["chave" key-text]
                                    ["senha do emissor" (System/getProperty "IDP_RECOVERY_DATABASE_PASSWORD")]]]
              (holds (not (str/includes? output hidden)) (str "a saída não leva " label)))
            (let [log (database-log)]
              (holds (not (str/includes? log (mac-of code))) "o log do banco não leva o código")
              (holds (not (str/includes? log key-text)) "o log do banco não leva a chave")))
          (testing "o código recebido troca a senha uma única vez"
            (let [password (new-secret)]
              (is (= 303 (:status (consume app a code password))))
              (is (= 403 (:status (consume app a code (new-secret)))))
              (holds (signs-in? runtime-ds ana password) "a senha nova entra")
              (is (= [{:total 1}] (root! "SELECT count(*) AS total FROM user_admin_events WHERE realm_id = ? AND action = 'recover_password'" a))))))))))

(deftest recovery-configuration-is-validated-before-any-reservation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [ana]} (world! admin-ds runtime-ds "Configuração")
          _ (request! runtime-ds ana)
          untouched [["pending" 0 nil]]
          error (fn [result] [(:status result) (get-in result [:json "error" "code"])])]
      (with-collector [server {}]
        (let [base (command-variables server)
              full (merge base (recovery-variables))]
          (invite! admin-ds ana)
          (testing "chave inválida recusa o comando antes de reservar qualquer fila"
            (doseq [invalid [(.encodeToString (Base64/getEncoder) (byte-array 31 (byte 7))) "isto não é base64"]]
              (let [result (mailer-run (assoc full "IDP_RECOVERY_CODE_KEY" invalid))]
                (is (= [5 "configuration_error"] (error result)))
                (holds (not (str/includes? (:output result) invalid)) "a recusa não repete a chave")))
            (is (= untouched (state ana)))
            (is (= [["pending" 0]] (invitation-state)))
            (is (= 0 (connections server))))
          (testing "sem a chave ou sem a credencial, os convites seguem e a recuperação fica"
            (doseq [partial-config [(dissoc full "IDP_RECOVERY_CODE_KEY")
                                    (assoc base "IDP_RECOVERY_CODE_KEY" key-text)
                                    (dissoc full "IDP_RECOVERY_DATABASE_PASSWORD")]]
              (invite! admin-ds ana)
              (let [result (mailer-run partial-config)]
                (is (= 0 (:status result)))
                (holds (= {"status" "incomplete_configuration"} (get-in result [:json "data" "recovery"]))
                       "recuperação marcada como incompleta")
                (is (= [["delivered" 1]] (invitation-state)))))
            (is (= untouched (state ana))))
          (testing "sem nenhuma variável da recuperação, o resultado é o da V013"
            (invite! admin-ds ana)
            (let [result (mailer-run base)]
              (is (= ["results"] (keys (get-in result [:json "data"])))))
            (is (= untouched (state ana))))
          (testing "o login dos convites não serve para a recuperação"
            (let [result (mailer-run (merge full (database-variables "IDP_RECOVERY_DATABASE" "MAILER")))]
              (is (= [5 "database_permission_error"] (error result))))
            (is (= untouched (state ana))))
          (testing "com log de parâmetros no login da recuperação, nada é reservado"
            (let [login (System/getProperty "IDP_RECOVERY_DATABASE_USER")
                  setting #(root! (str "ALTER ROLE " login " IN DATABASE poc_idp_local_test " %))]
              (setting "RESET log_parameter_max_length")
              (try
                (is (= [5 "unsafe_database_logging"] (error (mailer-run full))))
                (is (= untouched (state ana)))
                (finally (setting "SET log_parameter_max_length = 0")))))
          (holds (not-any? #(= "Recuperação de senha" (:subject %)) (messages server))
                 "nenhum código saiu nas recusas"))))))

(defn- with-parameter [url parameter]
  (str url (if (str/includes? url "?") "&" "?") parameter))

(deftest credentials-inside-a-database-url-are-refused-before-any-reservation
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [{:keys [ana]} (world! admin-ds runtime-ds "URL")
          _ (request! runtime-ds ana)
          _ (invite! admin-ds ana)
          url (System/getProperty "IDP_MAILER_DATABASE_URL")
          services (java.io.File/createTempFile "poc-idp-servico" ".conf")]
      (spit services "[sintetico]\nuser=sentinela-usuario\npassword=sentinela-senha\n")
      (try
        (with-collector [server {}]
          (let [full (merge (command-variables server) (recovery-variables))
                tainted (fn [variable parameter]
                          (assoc full variable (with-parameter url parameter)))
                fallback (fn [variable parameter]
                           (-> full (dissoc variable) (assoc "IDP_DATABASE_URL" (with-parameter url parameter))))]
            (doseq [[label variables]
                    [["emissor, variável própria" (tainted "IDP_MAILER_DATABASE_URL" "user=sentinela-usuario")]
                     ["recuperação, variável própria" (tainted "IDP_RECOVERY_DATABASE_URL" "password=sentinela-senha")]
                     ["emissor, fallback" (fallback "IDP_MAILER_DATABASE_URL" "password=sentinela-senha")]
                     ["recuperação, fallback" (fallback "IDP_RECOVERY_DATABASE_URL" "user=sentinela-usuario")]
                     ["serviço do pgJDBC" (assoc (tainted "IDP_RECOVERY_DATABASE_URL" "service=sintetico")
                                                 "PGSERVICEFILE" (.getPath services))]]]
              (testing label
                (let [{:keys [status output] :as result} (mailer-run variables)]
                  (is (= [5 "configuration_error"] [status (get-in result [:json "error" "code"])]))
                  (holds (not-any? #(str/includes? output %) ["sentinela" "jdbc:" "poc_idp_local_test"])
                         "a recusa não leva URL, credencial nem causa")
                  (is (= [["pending" 0 nil]] (state ana)))
                  (is (= [["pending" 0]] (invitation-state))))))
            (is (= 0 (connections server)))
            (testing "o fallback sem credencial embutida serve aos dois emissores"
              (let [result (mailer-run (-> full
                                           (dissoc "IDP_MAILER_DATABASE_URL" "IDP_RECOVERY_DATABASE_URL")
                                           (assoc "IDP_DATABASE_URL" url)))]
                (is (= 0 (:status result)))
                (is (= [["delivered" 1]] (invitation-state)))
                (is (= [["delivered" 1 "accepted"]] (state ana)))))))
        (finally (.delete services))))))

(deftest each-recovery-operation-checks-the-log-before-binding
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (doseq [[unsafe-at statement sent row] [[2 "prepare_password_recovery" 0 ["sending" nil]]
                                            [3 "finish_password_recovery" 1 ["sending" :digest]]]]
      (testing statement
        (let [{:keys [ana]} (world! admin-ds runtime-ds (str "Log " unsafe-at))
              exposure db/parameter-exposure
              execute jdbc/execute-one!
              checks (atom 0)
              bound (atom false)]
          (request! runtime-ds ana)
          (with-collector [server {}]
            (let [failure (with-redefs [db/parameter-exposure (fn [connection]
                                                                (if (< (swap! checks inc) unsafe-at)
                                                                  (exposure connection)
                                                                  :parameter-logging))
                                        jdbc/execute-one! (fn [& args]
                                                            (when (str/includes? (first (second args)) statement)
                                                              (reset! bound true))
                                                            (apply execute args))]
                            (try (emit recovery-ds server) nil
                                 (catch clojure.lang.ExceptionInfo e (:code (ex-data e)))))]
              (is (= [:unsafe-database-logging unsafe-at false] [failure @checks @bound]))
              (is (= sent (connections server)))
              (is (= row ((juxt :status #(when (:digest %) :digest)) (first (queue ana))))))))))))

(deftest a-resend-after-a-crash-keeps-the-code-the-id-and-the-deadline
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Retomada")
          app (server/handler runtime-ds d/origin false)
          _ (request! runtime-ds ana)
          deadline (:expires_at (first (queue ana)))
          committed (atom nil)
          execute jdbc/execute-one!]
      (with-collector [server {}]
        (testing "queda antes do SMTP: a reserva e o digest já estavam confirmados"
          (holds (crashed? #(with-redefs [smtp/send! (fn [& _]
                                                       (reset! committed (first (queue ana)))
                                                       (crash!))]
                              (emit recovery-ds server)))
                 "a passada caiu")
          (is (= ["sending" 1] ((juxt :status :attempts) @committed)))
          (holds (some? (:digest @committed)) "digest gravado sob a posse, visível a outra conexão")
          (is (= 0 (connections server)))
          (holds (= [] (emit recovery-ds server)) "a reserva vigente não é retomada"))
        (age! 41)
        (testing "queda depois do aceite e antes da conclusão"
          (holds (crashed? #(with-redefs [jdbc/execute-one! (fn [& args]
                                                              (if (str/includes? (first (second args))
                                                                                 "finish_password_recovery")
                                                                (crash!)
                                                                (apply execute args)))]
                              (emit recovery-ds server)))
                 "a passada caiu")
          (is (= [["sending" 2 "lease_expired"]] (state ana))))
        (age! 41)
        (testing "a retomada reenvia o mesmo código com o mesmo Message-ID"
          (holds (= [{:attempt 3 :send "accepted" :finish "recorded"}] (emit recovery-ds server)) "terceira aceita")
          (let [[first-message second-message] (messages server)]
            (holds (= (code-in first-message) (code-in second-message)) "mesmo código")
            (holds (= (:message-id first-message) (:message-id second-message)) "mesmo Message-ID")
            (holds (= (:body first-message) (:body second-message)) "mesmo texto e validade")
            (holds (digest-of? (code-in first-message) (:digest (first (queue ana)))) "digest imutável")
            (holds (= deadline (:expires_at (first (queue ana)))) "o prazo não foi estendido")
            (is (= 303 (:status (consume app a (code-in first-message) (new-secret)))))))))))

(deftest a-changed-key-invalidates-the-emission-without-sending
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (let [{:keys [a ana]} (world! admin-ds runtime-ds "Chave trocada")
          app (server/handler runtime-ds d/origin false)
          _ (request! runtime-ds ana)
          before (snapshot ana)]
      (with-collector [server {:end :close}]
        (holds (= [{:attempt 1 :send "uncertain" :stage "data" :finish "recorded"}] (emit recovery-ds server))
               "primeira incerta")
        (age! 61)
        (holds (= [{:attempt 2 :discarded "digest_mismatch"}] (emit recovery-ds server (synthetic-key 9)))
               "descartada no preparo")
        (is (= 1 (connections server)))
        (is (= [["cancelled" 2 "digest_mismatch"]] (state ana)))
        (is (= 403 (:status (consume app a (code-in (first (messages server))) (new-secret)))))
        (holds (= before (snapshot ana)) "conta, sessões e auditoria intactas")))))

(deftest recovery-failures-wait-and-stop-without-extending-the-deadline
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (testing "temporária espera 1 e 5 minutos e encerra na terceira"
      (let [{:keys [ana]} (world! admin-ds runtime-ds "Temporária")
            _ (request! runtime-ds ana)
            deadline (:expires_at (first (queue ana)))]
        (with-collector [server {:end "450 later"}]
          (doseq [[attempt wait] [[1 60] [2 300]]]
            (holds (= [{:attempt attempt :send "temporary" :stage "data" :code 450 :finish "recorded"}]
                      (emit recovery-ds server))
                   "temporária registrada")
            (is (<= (- wait 5) (:due_in (first (queue ana))) wait))
            (holds (= [] (emit recovery-ds server)) "ainda não é devida")
            (age! (inc wait)))
          (is (= 3 (:attempt (first (emit recovery-ds server)))))
          (age! 3600)
          (holds (= [] (emit recovery-ds server)) "não há quarta")
          (is (= [["failed" 3 "temporary"]] (state ana)))
          (holds (= 1 (count (distinct (map code-in (messages server))))) "um código nas três")
          (holds (= deadline (:expires_at (first (queue ana)))) "o prazo não foi estendido"))))
    (testing "permanente para na primeira"
      (let [{:keys [ana]} (world! admin-ds runtime-ds "Permanente")]
        (request! runtime-ds ana)
        (with-collector [server {:rcpt "550 no"}]
          (holds (= [{:attempt 1 :send "permanent" :stage "envelope" :code 550 :finish "recorded"}]
                    (emit recovery-ds server))
                 "permanente registrada")
          (age! 3600)
          (holds (= [] (emit recovery-ds server)) "não volta")
          (is (= [["failed" 1 "permanent"]] (state ana))))))
    (testing "três reservas abandonadas esgotam"
      (let [{:keys [ana]} (world! admin-ds runtime-ds "Abandonada")]
        (request! runtime-ds ana)
        (with-collector [server {}]
          (dotimes [_ 3]
            (holds (crashed? #(with-redefs [smtp/send! crash!] (emit recovery-ds server))) "a passada caiu")
            (age! 41))
          (holds (= [{:discarded "lease_expired"}] (emit recovery-ds server)) "esgotada")
          (is (= [["failed" 3 "lease_expired"]] (state ana)))
          (is (= 0 (connections server))))))
    (testing "vencida não é enviada"
      (let [{:keys [ana]} (world! admin-ds runtime-ds "Vencida")]
        (request! runtime-ds ana)
        (root! "UPDATE password_recoveries SET expires_at = clock_timestamp()")
        (with-collector [server {}]
          (holds (= [{:discarded "expired"}] (emit recovery-ds server)) "vencida")
          (is (= 0 (connections server))))))))

(deftest logout-all-suppresses-the-pending-recovery
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (let [logout! (fn [{:keys [realm token]}] (auth/logout-all! runtime-ds realm token (UUID/randomUUID)))]
      (testing "antes da reserva"
        (let [{:keys [ana]} (world! admin-ds runtime-ds "SES-03 antes")]
          (request! runtime-ds ana)
          (logout! ana)
          (with-collector [server {}]
            (holds (= [{:discarded "superseded"}] (emit recovery-ds server)) "superada antes da reserva")
            (is (= 0 (connections server))))))
      (testing "entre a reserva e o preparo"
        (let [{:keys [ana]} (world! admin-ds runtime-ds "SES-03 no meio")
              derive-code delivery/recovery-code]
          (request! runtime-ds ana)
          (with-collector [server {}]
            (holds (= [{:attempt 1 :discarded "superseded"}]
                      (with-redefs [delivery/recovery-code (fn [& args]
                                                             (logout! ana)
                                                             (apply derive-code args))]
                        (emit recovery-ds server)))
                   "superada entre a reserva e o preparo")
            (is (= 0 (connections server))))))
      (testing "depois de uma entrega incerta: não reenvia e o código enviado não vale"
        (let [{:keys [a ana]} (world! admin-ds runtime-ds "SES-03 depois")
              app (server/handler runtime-ds d/origin false)]
          (request! runtime-ds ana)
          (with-collector [server {:end :close}]
            (emit recovery-ds server)
            (logout! ana)
            (age! 61)
            (holds (= [{:discarded "superseded"}] (emit recovery-ds server)) "não reenvia")
            (is (= 1 (connections server)))
            (is (= 403 (:status (consume app a (code-in (first (messages server))) (new-secret)))))))))))

(deftest a-new-request-keeps-the-previous-message-valid-and-realms-stay-apart
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              recovery-ds (db/datasource :recovery)]
    (let [{:keys [a b ana ana-b]} (world! admin-ds runtime-ds "Isolamento")
          app (server/handler runtime-ds d/origin false)
          status (fn [realm code] (:status (consume app realm code (new-secret))))]
      (with-collector [server {}]
        (testing "dois pedidos em A e um em B, para o mesmo endereço"
          (is (= 202 (:status (ask app a (:email ana)))))
          (is (= 202 (:status (ask app a (:email ana)))))
          (is (= 202 (:status (ask app b (:email ana-b)))))
          (is (= (repeat 3 "accepted") (map :send (emit recovery-ds server)))))
        (let [sent (messages server)
              of (fn [realm] (filterv #(str/includes? (:body %) (str "/realms/" realm "/recovery-consume")) sent))
              [older newer] (map code-in (of a))
              [other] (map code-in (of b))
              before-b (snapshot ana-b)]
          (holds (= 3 (count (distinct (map code-in sent))) (count (distinct (map :message-id sent))))
                 "um código e uma identidade por pedido")
          (testing "o código de um realm não serve no outro"
            (is (= [403 403] [(status b older) (status a other)])))
          (testing "o pedido mais novo não invalidou o anterior, e há um consumo só"
            (is (= 303 (status a older)))
            (is (= [403 403] [(status a older) (status a newer)])))
          (testing "o consumo em A não toca B, que segue com o próprio código"
            (holds (= before-b (snapshot ana-b)) "conta, sessões e auditoria de B intactas")
            (is (= 303 (status b other)))))))))
