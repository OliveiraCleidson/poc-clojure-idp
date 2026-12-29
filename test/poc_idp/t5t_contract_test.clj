(ns poc-idp.t5t-contract-test
  "Contrato HTTP de T5t sem banco: o next.jdbc real roda sobre uma Connection falsa e monta o mesmo invólucro
  observado no diagnóstico. Usa só API que existe na base, para rodar antes e depois da correção."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.db :as db]
            [poc-idp.server :as server])
  (:import [java.io ByteArrayInputStream EOFException]
           [java.sql Connection SQLException]
           [java.time Instant]
           [java.util UUID]
           [org.postgresql.util PSQLException PSQLState ServerErrorMessage]))

;; ---------------------------------------------------------------- exceções com a forma observada

;; marca que nunca pode chegar à resposta nem ao log
(def marker "SEGREDO-SINTETICO")

(defn server-error
  "PSQLException como a que o driver monta a partir de um erro do servidor, com o SQLState pedido."
  [state]
  (PSQLException. (ServerErrorMessage. (str "SFATAL\u0000C" state "\u0000M" marker " encerrado\u0000"))))

(defn io-error []
  (PSQLException. (str marker " falha de E/S") PSQLState/CONNECTION_FAILURE (EOFException.)))

(defn terminated
  "Primária 25P03, próxima 08006 com causa EOFException: a cadeia de `:handling` nos dois pedidos."
  []
  (doto (server-error "25P03") (.setNextException (io-error))))

(defn closed-connection []
  (PSQLException. (str marker " conexão fechada") PSQLState/CONNECTION_DOES_NOT_EXIST))

(defn transaction-failure
  "Exceção que sai de `jdbc/with-transaction` quando `body` ou `commit` falham e `rollback` pode falhar."
  [{:keys [body commit rollback]}]
  (let [connection (reify Connection
                     (getAutoCommit [_] true)
                     (getTransactionIsolation [_] Connection/TRANSACTION_READ_COMMITTED)
                     (isReadOnly [_] false)
                     (setAutoCommit [_ _])
                     (commit [_] (when commit (throw commit)))
                     (rollback [_] (when rollback (throw rollback))))]
    (try
      (jdbc/with-transaction [_ connection]
        (when body (throw body)))
      nil
      (catch Throwable t t))))

(defn get-failure
  "GET /session observado: o corpo conclui, o commit falha e o rollback falha com SQLException sem SQLState."
  []
  (transaction-failure {:commit (terminated) :rollback (SQLException. (str marker " rollback"))}))

(defn post-failure
  "POST /login observado: a operação falha e o rollback falha com 08003."
  []
  (transaction-failure {:body (terminated) :rollback (closed-connection)}))

(def preserved
  "Falhas que continuam 500: nenhuma prova que o servidor encerrou a transação por ociosidade."
  {"aplicação com rollback SQL" #(transaction-failure {:body (RuntimeException. "defeito") :rollback (closed-connection)})
   "primária desconhecida" #(transaction-failure {:body (server-error "XX000") :rollback (closed-connection)})
   "25P03 só no rollback" #(transaction-failure {:body (io-error) :rollback (server-error "25P03")})
   "25P03 só na exceção seguinte" #(transaction-failure
                                    {:body (doto (io-error) (.setNextException (server-error "25P03")))
                                     :rollback (closed-connection)})
   "desconexão ao confirmar, resultado indeterminado" #(transaction-failure
                                                        {:commit (io-error) :rollback (closed-connection)})
   "rollback isolado" #(ex-info "falha" {:rollback (closed-connection)})
   "sem dados" #(ex-info "falha" {})
   "primária ausente" #(ex-info "falha" {:handling nil :rollback (closed-connection)})
   "primária texto" #(ex-info "falha" {:handling "25P03" :rollback (closed-connection)})
   "primária mapa" #(ex-info "falha" {:handling {:sqlstate "25P03"} :rollback (closed-connection)})
   "primária SQLException genérica" #(ex-info "falha" {:handling (SQLException. "x" "25P03")
                                                       :rollback (closed-connection)})
   "rollback que não é SQLException" #(ex-info "falha" {:handling (terminated) :rollback (RuntimeException. "x")})
   "chave a mais" #(ex-info "falha" {:handling (terminated) :rollback (closed-connection) :outra 1})
   "invólucro com causa" #(ex-info "falha" {:handling (terminated) :rollback (closed-connection)}
                                   (RuntimeException. "causa"))
   "erro inesperado" #(RuntimeException. "defeito")})

;; ---------------------------------------------------------------- Ring sem banco

(def origin "http://127.0.0.1:8080")
(def realm {:id (UUID/fromString "00000000-0000-0000-0000-00000000000a") :display_name "Realm sintético" :active true})
(def session-token (apply str (repeat 43 "t")))
(def csrf "csrf-sintetico")
(def email "t5t@example.test")
(def password "Senha-sintetica-t5t")

(defn- request [method action]
  (let [id (str (:id realm))
        post? (= :post method)]
    (cond-> {:request-method method
             :uri (str "/realms/" id "/" action)
             ;; no GET não há cookie CSRF: o caminho de êxito criaria um, o de falha não pode criar
             :headers {"cookie" (str "idp_session_" id "=" session-token (when post? (str "; idp_csrf_" id "=" csrf)))}}
      post? (-> (update :headers assoc "origin" origin "content-type" "application/x-www-form-urlencoded")
                (assoc :body (ByteArrayInputStream.
                              (.getBytes (str "csrf=" csrf "&email=t5t%40example.test&password=" password) "UTF-8"))))
      ;; a API delegada recebe o CSRF no cabeçalho
      (str/starts-with? action "admin/") (assoc-in [:headers "x-csrf-token"] csrf))))

(defn exchange
  "Resposta e log de uma requisição com `redefs` no lugar do acesso ao banco."
  [method action redefs]
  (let [app (server/handler nil origin false)
        response (atom nil)
        log (with-redefs-fn (merge {(ns-resolve 'poc-idp.server.realm-request 'realm-row) (fn [_ _] realm)} redefs)
              #(with-out-str (reset! response (app (request method action)))))]
    {:response @response
     :log log
     :events (mapv json/read-str (remove str/blank? (str/split-lines log)))}))

(defn get-exchange [make-failure]
  (exchange :get "session" {#'auth/session-user (fn [& _] (throw (make-failure)))}))

(defn post-exchange [make-failure]
  (exchange :post "login" {#'auth/authenticate! (fn [& _] {:id (UUID/randomUUID) :session_epoch 1 :auth_epoch 1})
                           #'auth/issue-session! (fn [& _] (throw (make-failure)))}))

(defn logout-exchange [make-failure]
  (exchange :post "logout" {#'auth/revoke-session! (fn [& _] (throw (make-failure)))}))

(def target "00000000-0000-0000-0000-00000000000b")

(defn delegated-exchange
  "Suspensão pedida por administrador com sessão e CSRF; `writes` conta as invocações da escrita."
  [make-failure writes]
  (exchange :post (str "admin/users/" target "/suspend")
            {#'auth/delegated-write! (fn [& _] (swap! writes inc) (throw (make-failure)))}))

(defn- named [events event]
  (filter #(= event (get % "event")) events))

(defn- canonical-instant? [value]
  (and (string? value)
       (try
         (= value (str (Instant/parse value)))
         (catch Exception _ false))))

(defn- without-canonical-event-timestamps [log events]
  (let [lines (str/split-lines log)]
    (if (= (count lines) (count events))
      (str (str/join
            "\n"
            (map (fn [line event]
                   (let [timestamp (get event "timestamp")
                         encoded (json/write-str timestamp)
                         field-count (count (re-seq #"\"timestamp\"\s*:" line))
                         pattern (re-pattern (str "(\"timestamp\"\\s*:\\s*)("
                                                  (java.util.regex.Pattern/quote encoded) ")"))
                         matcher (re-matcher pattern line)]
                     (if (and (canonical-instant? timestamp)
                              (every? #(or (nil? %) (string? %) (number? %) (boolean? %)) (vals event))
                              (= line (json/write-str event))
                              (= 1 field-count)
                              (.find matcher))
                       (str (subs line 0 (.start matcher 2))
                            "\"\""
                            (subs line (.end matcher 2)))
                       line)))
                 lines events))
           (if (str/ends-with? log "\n") "\n" ""))
      log)))

(defn- privacy-search [response events log]
  (let [correlation (get-in response [:headers "x-correlation-id"])]
    (str (str/replace (str (:body response)) (str correlation) "")
         (str/replace (without-canonical-event-timestamps log events)
                      (str correlation) ""))))

(defn- assert-outcome [{:keys [response events log]} status event reason]
  (let [correlation (get-in response [:headers "x-correlation-id"])]
    (is (= status (:status response)) "status")
    (is (string? correlation) "correlacao")
    (is (= "no-store" (get-in response [:headers "cache-control"])) "cache")
    (is (nil? (get-in response [:headers "set-cookie"])) "cookie")
    (is (= (if event [event] [])
           (mapv #(get % "event") (concat (named events "database_failure") (named events "internal_error"))))
        "eventos")
    (when event
      (let [logged (first (named events event))]
        (is (= correlation (get logged "correlation")) "correlacao-do-evento")
        (is (= reason (get logged "reason")) "motivo")))
    (is (= [[correlation status]] (mapv (juxt #(get % "correlation") #(get % "status")) (named events "http_request")))
        "pedido")
    ;; a correlação e somente valores timestamp canônicos saem antes da busca
    (let [seen (privacy-search response events log)]
      (doseq [secret [marker "25P03" "08006" "08003" "Rollback failed" "handling" session-token csrf email password]]
        (is (not (str/includes? seen secret)) "sigilo")))))

(deftest privacy-search-excludes-only-canonical-timestamps
  (let [timestamp-08003 (str (Instant/parse "2026-12-26T00:00:00.000008003Z"))
        timestamp-08006 (str (Instant/parse "2026-12-26T00:00:00.000008006Z"))
        safe-timestamp (str (Instant/parse "2026-12-26T00:00:00.000000001Z"))
        correlation "corr-synthetic"
        header {"x-correlation-id" correlation}
        internal-event (fn [timestamp] {"timestamp" timestamp "level" "error" "source" "poc-idp.http"
                                        "event" "internal_error" "correlation" correlation})
        http-event (fn [timestamp] {"timestamp" timestamp "level" "error" "source" "poc-idp.http"
                                    "event" "http_request" "correlation" correlation "status" 500
                                    "origin_match" true "csrf_match" nil})
        internal-events [(internal-event timestamp-08003) (http-event safe-timestamp)]
        internal-log (str (str/join "\n" (map json/write-str internal-events)) "\n")
        internal-seen (privacy-search {:body "safe body" :headers header} internal-events internal-log)
        http-events [(internal-event safe-timestamp) (http-event timestamp-08006)]
        http-log (str (str/join "\n" (map json/write-str http-events)) "\n")
        http-seen (privacy-search {:body "safe body" :headers header} http-events http-log)]
    (is (canonical-instant? timestamp-08003) "instant-08003-valid")
    (is (canonical-instant? timestamp-08006) "instant-08006-valid")
    (is (not (str/includes? internal-seen timestamp-08003)) "internal-error-timestamp-excluded")
    (is (not (str/includes? http-seen timestamp-08006)) "http-request-timestamp-excluded")
    (is (not (str/includes? internal-seen correlation)) "internal-error-correlation-removed")
    (is (not (str/includes? http-seen correlation)) "http-request-correlation-removed")
    (is (str/includes? internal-seen "\"event\":\"internal_error\"") "event-preserved")
    (is (str/includes? http-seen "\"origin_match\":true") "http-request-fields-preserved")))

(deftest privacy-search-keeps-sensitive-text-outside-canonical-timestamp
  (let [timestamp (str (Instant/parse "2026-12-26T00:00:00.000008003Z"))
        correlation "corr-synthetic"
        events [{"timestamp" timestamp "level" "error" "source" "poc-idp.http"
                 "event" "internal_error" "correlation" correlation "reason" "08006" marker "present"}]
        log (str (json/write-str (first events)) "\n")
        body-seen (privacy-search {:body timestamp :headers {"x-correlation-id" correlation}} events log)
        field-seen (privacy-search {:body "safe" :headers {"x-correlation-id" correlation}} events log)
        malformed-events [{"timestamp" "malformed-08003" "level" "error" "source" "poc-idp.http"
                           "event" "internal_error" "correlation" correlation}]
        malformed-log (str (json/write-str (first malformed-events)) "\n")
        malformed-seen (privacy-search {:body "safe" :headers {"x-correlation-id" correlation}}
                                       malformed-events malformed-log)]
    (is (str/includes? body-seen timestamp) "body-identical-to-timestamp-preserved")
    (is (str/includes? field-seen "08006") "other-state-preserved")
    (is (str/includes? field-seen marker) "marker-preserved")
    (is (str/includes? malformed-seen "malformed-08003") "malformed-timestamp-preserved")))

(defn- assert-unavailable [outcome]
  (assert-outcome outcome 503 "database_failure" "database-unavailable")
  (is (= "text/plain; charset=utf-8" (get-in outcome [:response :headers "content-type"])) "tipo")
  (is (= "Serviço temporariamente indisponível." (get-in outcome [:response :body])) "corpo"))

;; ---------------------------------------------------------------- testes

(deftest fixtures-have-the-observed-shape
  (doseq [[label failure rollback-state] [["GET" (get-failure) nil] ["POST" (post-failure) "08003"]]]
    (testing label
      (let [{:keys [handling rollback] :as data} (ex-data failure)]
        (is (instance? clojure.lang.ExceptionInfo failure))
        (is (nil? (ex-cause failure)))
        (is (= #{:handling :rollback} (set (keys data))))
        (is (= "25P03" (.getSQLState ^SQLException handling)))
        (is (= "08006" (.getSQLState (.getNextException ^SQLException handling))))
        (is (instance? EOFException (ex-cause (.getNextException ^SQLException handling))))
        (is (= rollback-state (.getSQLState ^SQLException rollback)))))))

(deftest classifier-is-unchanged-for-the-wrapper
  ;; a CLI usa failure-kind: o invólucro continua genérico para ele, antes e depois da correção
  (is (= :database (db/failure-kind (get-failure))))
  (is (= :database (db/failure-kind (post-failure))))
  (is (= :database (db/failure-kind (server-error "25P03")))))

(deftest idle-termination-on-get-session-is-unavailable
  (assert-unavailable (get-exchange get-failure)))

(deftest idle-termination-on-post-login-is-unavailable
  (assert-unavailable (post-exchange post-failure)))

(deftest idle-termination-on-logout-is-unavailable
  (assert-unavailable (logout-exchange post-failure)))

(deftest idle-termination-on-delegated-write-is-unavailable
  (let [writes (atom 0)]
    (assert-unavailable (delegated-exchange post-failure writes))
    (is (= 1 @writes) "escritas")))

(deftest delegated-refusal-keeps-its-contract
  (let [writes (atom 0)
        refusal #(transaction-failure {:body (ex-info "Escrita de conta recusada" {:code :protected})})
        {:keys [response] :as outcome} (delegated-exchange refusal writes)]
    (is (= :protected (:code (ex-data (refusal)))) "a recusa chega ao handler com o tipo original")
    (assert-outcome outcome 403 nil nil)
    (is (= "application/json; charset=utf-8" (get-in response [:headers "content-type"])))
    (is (= {"error" {"code" "protected_by_operator"}} (json/read-str (:body response))))
    (is (= 1 @writes))))

(deftest delegated-uncertain-commit-stays-internal-error
  (let [writes (atom 0)
        uncertain #(transaction-failure {:commit (io-error) :rollback (closed-connection)})
        {:keys [response] :as outcome} (delegated-exchange uncertain writes)]
    (is (= :database (db/failure-kind (uncertain))))
    (assert-outcome outcome 500 "internal_error" nil)
    (is (= "text/html; charset=utf-8" (get-in response [:headers "content-type"])))
    (is (str/includes? (:body response) "Ocorreu um erro interno."))
    (is (= 1 @writes))))

(deftest unproven-failures-stay-internal-errors
  (doseq [[label make-failure] preserved
          [route outcome] [["GET" get-exchange] ["POST" post-exchange]]]
    (testing (str route " " label)
      (assert-outcome (outcome make-failure) 500 "internal_error" nil))))

(deftest domain-refusals-keep-their-contract
  (let [refusal #(ex-info "Conta indisponível" {:code :account-unavailable})]
    (testing "rollback concluído: 403"
      (assert-outcome (post-exchange #(transaction-failure {:body (refusal)})) 403 nil nil))
    (testing "rollback falhou: 500, como antes"
      (assert-outcome (post-exchange #(transaction-failure {:body (refusal) :rollback (closed-connection)}))
                      500 "internal_error" nil))))

(deftest direct-sql-and-overload-keep-their-contract
  (testing "SQLException direta: 503 com a categoria do classificador"
    (assert-outcome (get-exchange #(server-error "25P03")) 503 "database_failure" "database")
    (assert-outcome (get-exchange io-error) 503 "database_failure" "database-unavailable"))
  (testing "desconexão ao confirmar com rollback concluído sai como SQLException direta"
    (assert-outcome (get-exchange #(transaction-failure {:commit (io-error)}))
                    503 "database_failure" "database-unavailable"))
  (testing "sobrecarga de autenticação: 503 sem evento de banco"
    (assert-outcome (exchange :post "login"
                              {#'auth/authenticate! (fn [& _] (throw (ex-info "cheio" {:code :authentication-overloaded})))})
                    503 nil nil)))
