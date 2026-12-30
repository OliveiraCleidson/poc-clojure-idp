(ns poc-idp.oauth.intent
  "Persistência da intenção de autorização, da prova de cada etapa e da decisão (RES-05 a RES-07, OAuth-04 a
  OAuth-06), pelas funções da V017 e, no consentimento e na decisão, pelas _v2. Cookie, prova, sessão e código chegam
  opacos do chamador e vão ao banco só como digest. Não gera nenhum deles, não autentica, não cria sessão e não responde
  HTTP."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db])
  (:import [java.sql Array Connection Timestamp]
           [java.security MessageDigest]
           [java.nio.charset StandardCharsets]))

(def ^:private rows {:builder-fn rs/as-unqualified-lower-maps})
(def ^:private unavailable {:status :unavailable})

;; 32 bytes em base64url sem padding, a forma do token de sessão. Outro texto não é enviado ao banco.
(def ^:private opaque-pattern #"[A-Za-z0-9_-]{43}")

(defn- digest [value]
  (when (and (string? value) (re-matches opaque-pattern value))
    (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String value StandardCharsets/US_ASCII))))

(defn- status [value]
  (keyword (.replace ^String value "_" "-")))

(defn- require-silent-parameters!
  "Digests, state e nonce seguem como parâmetros: recusa antes do envio se a conexão puder registrá-los."
  [tx]
  (when-let [reason (db/parameter-exposure tx)]
    (throw (ex-info "Intenção recusada: o log do banco pode registrar parâmetros"
                    {:code :unsafe-database-logging :reason reason}))))

(defn- call!
  "Uma função numa transação própria READ COMMITTED, confirmada antes do retorno."
  [ds sql-params]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (jdbc/execute-one! tx sql-params rows)))

(defn- text-array [values]
  (when (seq values) (into-array String values)))

(defn open!
  "Grava o pedido aceito pela borda, por 5 minutos, ligado ao cookie opaco único do pedido. request é o :request de
  evaluate e registered o retorno de client/read-client que o sustentou; o banco revalida tudo depois da trava.
  :prompt, :max-age e :acr-values são gravados junto; acr_values só como preferência, na ordem recebida.

  {:status :ok :intent-id uuid :expires-at Instant}, {:status :unavailable} ou {:status :limit}."
  [ds realm-id cookie request registered]
  (if-let [cookie-hash (digest cookie)]
    (let [{:keys [client-id redirect-uri state openid? nonce code-challenge scopes prompt max-age acr-values]} request
          ;; Só o pedido com controles usa a entrada da V030; os demais seguem na da V017.
          controls? (boolean (or prompt max-age acr-values))
          row (call! ds (into [(str "SELECT intent_status, intent_id, intent_expires_at FROM idp_api."
                                    (if controls? "open_oauth_intent_v2" "open_oauth_intent")
                                    "(?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::text, ?::text, ?::boolean, ?::text, "
                                    "?::text, ?::text[], ?::bytea"
                                    (when controls? ", ?::text[], ?::integer, ?::text[]")
                                    ")")
                               realm-id (get-in registered [:client :application_id]) client-id
                               (get-in registered [:resource :id]) redirect-uri state openid? nonce code-challenge
                               (into-array String (sort scopes)) cookie-hash]
                              (when controls? [(text-array (sort prompt)) max-age (text-array acr-values)])))]
      (if (= "ok" (:intent_status row))
        {:status :ok
         :intent-id (:intent_id row)
         :expires-at (.toInstant ^Timestamp (:intent_expires_at row))}
        {:status (status (:intent_status row))}))
    unavailable))

(defn check-silent!
  "prompt=none: o que falta para atender sem tela o pedido já conferido pela borda, sem gravar intenção, gastar prova
  nem tocar a sessão. session é o valor do cookie, ou nil. :login-required, :consent-required, :access-denied ou
  :unavailable."
  [ds realm-id request registered session]
  (status (:silent (call! ds [(str "SELECT idp_api.check_oauth_silent(?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::text, "
                                   "?::text[], ?::bytea, ?::integer) AS silent")
                              realm-id (get-in registered [:client :application_id]) (:client-id request)
                              (get-in registered [:resource :id]) (:redirect-uri request)
                              (into-array String (sort (:scopes request))) (digest session) (:max-age request)]))))

(defn- prepare!
  "Com sessão é o consentimento, que tem função própria e a coluna intent_refresh_enabled a mais."
  [ds realm-id intent-id cookie-hash proof-hash session-hash]
  (let [[extra-column function] (if session-hash
                                  [", intent_refresh_enabled" "prepare_oauth_consent_v2"]
                                  ["" "prepare_oauth_intent"])
        row (call! ds [(str "SELECT intent_status, intent_realm_name, intent_subject_name, intent_application_name, "
                            "intent_client, intent_api_name, intent_environment, intent_audience, intent_scopes, "
                            "intent_openid, intent_redirect_uri, intent_expires_at" extra-column
                            " FROM idp_api." function "(?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea)")
                       realm-id intent-id cookie-hash proof-hash session-hash])]
    (if (= "ok" (:intent_status row))
      (cond-> {:status :ok
               :intent-id intent-id
               :expires-at (.toInstant ^Timestamp (:intent_expires_at row))
               :realm-name (:intent_realm_name row)
               :subject-name (:intent_subject_name row)
               :application-name (:intent_application_name row)
               :client-id (:intent_client row)
               :api-name (:intent_api_name row)
               :environment (:intent_environment row)
               :audience (:intent_audience row)
               :scopes (set (.getArray ^Array (:intent_scopes row)))
               :openid? (:intent_openid row)
               :registered-redirect-uri (:intent_redirect_uri row)}
        (true? (:intent_refresh_enabled row)) (assoc :refresh-enabled? true))
      {:status (status (:intent_status row))})))

(defn prepare-login!
  "Troca a prova da intenção por proof e a vincula à etapa de login, no prazo original. Devolve os dados de tela,
  com :subject-name nil, ou {:status :unavailable}."
  [ds realm-id {:keys [intent-id cookie proof]}]
  (let [cookie-hash (digest cookie)
        proof-hash (digest proof)]
    (if (and intent-id cookie-hash proof-hash)
      (prepare! ds realm-id intent-id cookie-hash proof-hash nil)
      unavailable)))

(defn prepare-consent!
  "Como prepare-login!, vinculando a prova à sessão vigente e ao titular dela, cujo e-mail volta em :subject-name.
  :refresh-enabled? true só aparece quando o banco devolve esse booleano; nos demais casos a chave não existe.
  Também recusa com {:status :session-invalid} ou {:status :access-denied}."
  [ds realm-id {:keys [intent-id cookie proof session]}]
  (let [cookie-hash (digest cookie)
        proof-hash (digest proof)
        session-hash (digest session)]
    (cond
      (not (and intent-id cookie-hash proof-hash)) unavailable
      (not session-hash) {:status :session-invalid}
      :else (prepare! ds realm-id intent-id cookie-hash proof-hash session-hash))))

(defn consume-login-proof!
  "Gasta a prova de login e confirma antes de o chamador autenticar. true só para a prova vigente deste pedido e
  cookie, na etapa de login e no prazo."
  [ds realm-id {:keys [intent-id cookie proof]}]
  (let [cookie-hash (digest cookie)
        proof-hash (digest proof)]
    (boolean
     (when (and intent-id cookie-hash proof-hash)
       (:consumed (call! ds ["SELECT idp_api.consume_oauth_login_proof(?::uuid, ?::uuid, ?::bytea, ?::bytea) AS consumed"
                             realm-id intent-id cookie-hash proof-hash]))))))

(defn reserve-login-attempt!
  "Como consume-login-proof! e, na mesma transação confirmada, reserva a tentativa deste login, que supera qualquer
  anterior do pedido. nil quando a prova não vale. :attempt é o uuid a vincular à sessão, :cookie-hash o digest do cookie
  conferido aqui e :target-mfa-required? o booleano do banco que diz se o destino do pedido exige segundo fator. Os
  valores do banco vão como vieram: quem chama confere antes de seguir."
  [ds realm-id {:keys [intent-id cookie proof]}]
  (let [cookie-hash (digest cookie)
        proof-hash (digest proof)]
    (when (and intent-id cookie-hash proof-hash)
      (let [row (call! ds [(str "SELECT login_consumed, login_attempt, target_mfa_required "
                                "FROM idp_api.consume_oauth_login_attempt_v2(?::uuid, ?::uuid, ?::bytea, ?::bytea)")
                           realm-id intent-id cookie-hash proof-hash])]
        (when (:login_consumed row)
          {:attempt (:login_attempt row) :cookie-hash cookie-hash
           :target-mfa-required? (:target_mfa_required row)})))))

(defn bind-login-session!
  "Na transação tx que cria a sessão, depois do último fator: vincula session-hash, o digest dela, ao pedido se a
  tentativa reservada ainda é a vigente e o pedido vale. cookie-hash é o da reserva. false manda o chamador desfazer a
  sessão."
  [^Connection tx realm-id intent-id cookie-hash attempt session-hash]
  (require-silent-parameters! tx)
  (boolean
   (:bound (jdbc/execute-one! tx ["SELECT idp_api.bind_oauth_login_session(?::uuid, ?::uuid, ?::bytea, ?::uuid, ?::bytea) AS bound"
                                  realm-id intent-id cookie-hash attempt session-hash]
                              rows))))

(defn- decide!
  "Decide na transação do chamador, sem confirmar. A trava do realm fica com ela até o fim."
  [^Connection tx realm-id {:keys [intent-id cookie proof session]} approve? code-hash]
  (when (.getAutoCommit tx)
    (throw (ex-info "A decisão exige a transação do chamador" {:code :transaction-required})))
  (let [cookie-hash (digest cookie)
        proof-hash (digest proof)
        session-hash (digest session)]
    (cond
      (not (and intent-id cookie-hash proof-hash)) unavailable
      (not session-hash) {:status :session-invalid}
      :else
      (do (require-silent-parameters! tx)
          (let [row (jdbc/execute-one!
                     tx
                     [(str "SELECT decision_status, decision_client, decision_redirect_uri, decision_state "
                           "FROM idp_api.decide_oauth_consent_v2("
                           "?::uuid, ?::uuid, ?::bytea, ?::bytea, ?::bytea, ?::boolean, ?::bytea)")
                      realm-id intent-id cookie-hash proof-hash session-hash approve? code-hash]
                     rows)
                result {:status (status (:decision_status row))}]
            (if (#{:approved :denied} (:status result))
              (assoc result
                     :client-id (:decision_client row)
                     :redirect-uri (:decision_redirect_uri row)
                     :state (:decision_state row))
              result))))))

(defn approve!
  "Aprova na transação tx do chamador (READ COMMITTED) e grava o digest de code, o código único de 60 s que o
  chamador gerou. Exige a mesma prova, o cookie e a mesma sessão de prepare-consent!.

  {:status :approved :client-id :redirect-uri :state}: o chamador relê o cliente em tx, confere o destino e só então
  confirma; lançar antes disso desfaz a decisão e preserva a prova. Depois do commit a decisão é terminal e o código
  não é reemitido. Recusas, sem destino: :session-changed, :session-invalid, :access-denied ou :unavailable.

  {:status :consent-changed}, também sem destino: a prova vale, mas a versão apresentada divergiu ou falta. O chamador
  confirma tx, para a prova antiga ficar invalidada sem decisão nem código, e reapresenta o pedido."
  [tx realm-id browser code]
  (let [code-hash (or (digest code)
                      (throw (ex-info "Código fora do formato" {:code :invalid-authorization-code})))]
    (decide! tx realm-id browser true code-hash)))

(defn deny!
  "Recusa terminal, sem consentimento nem código, com as mesmas exigências, o mesmo contrato de transação e o mesmo
  retorno de approve!, com :status :denied e sem :consent-changed."
  [tx realm-id browser]
  (decide! tx realm-id browser false nil))
