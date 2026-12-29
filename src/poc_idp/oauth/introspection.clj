(ns poc-idp.oauth.introspection
  "Decisão de introspecção de access token (OAuth-15), pelas duas funções da V024. São duas transações próprias: a
  primeira autentica a instância da API, a segunda relê tudo de um só retrato REPEATABLE READ READ ONLY. Entre elas o
  token é verificado só com as chaves locais, sem conexão presa. Não responde HTTP, não registra log, não guarda nem
  repete nada."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.request :as request])
  (:import [java.sql Array Connection Timestamp]
           [javax.sql DataSource]))

(def ^:private row-options {:builder-fn rs/as-unqualified-lower-maps})

(def ^:private state-query
  (str "SELECT pg_is_in_recovery() AS recovery, current_setting('transaction_isolation') AS isolation, "
       "current_setting('transaction_read_only') AS read_only"))

(def ^:private authentication-query
  "SELECT idp_api.authenticate_oauth_resource(?::uuid, ?::uuid, ?::bytea) AS audience")

(def ^:private decision-query
  (str "SELECT decision_status, decision_subject, decision_client, decision_audience, decision_scopes, "
       "decision_issued_at, decided_at FROM idp_api.introspect_oauth_access("
       "?::uuid, ?::uuid, ?::bytea, ?::text, ?::uuid)"))

(def ^:private fact-columns
  [:decision_subject :decision_client :decision_audience :decision_scopes :decision_issued_at])

(def ^:private active {:status :active})
(def ^:private inactive {:status :inactive})
(def ^:private invalid-client {:status :invalid-client})
(def ^:private unavailable {:status :unavailable})

(defn- refuse!
  "Interrompe sem valores: introspect! transforma em :unavailable."
  [reason]
  (throw (ex-info "Introspecção sem resposta confiável" {:code reason})))

;; --- banco ------------------------------------------------------------------

(defn- in-own-transaction
  "(work tx) numa conexão e transação próprias de ds, confirmada e devolvida ao pool antes do retorno."
  [^DataSource ds work]
  (with-open [^Connection connection (jdbc/get-connection ds)]
    ;; Fora de autocommit há trabalho de outro, que o commit daqui confirmaria.
    (when-not (.getAutoCommit connection)
      (refuse! :transaction-open))
    (jdbc/with-transaction [tx connection]
      (work tx))))

(defn- require-trusted-handle!
  "Antes de o digest ir como parâmetro: a transação está no estado esperado, sempre num primário, e o log do banco não
  registra parâmetros."
  [tx expected]
  (when-not (= expected (select-keys (jdbc/execute-one! tx [state-query] row-options) (keys expected)))
    (refuse! :unexpected-transaction))
  (when (db/parameter-exposure tx)
    (refuse! :unsafe-database-logging)))

(defn- authenticated-audience
  "A audiência literal da instância, ou nil quando o banco não reconhece a credencial."
  [ds realm-id resource-id secret-hash]
  (let [row (in-own-transaction
             ds
             (fn [tx]
               (require-trusted-handle! tx {:recovery false})
               (jdbc/execute-one! tx [authentication-query realm-id resource-id secret-hash] row-options)))
        audience (:audience row)]
    (when-not (and (contains? row :audience)
                   (or (nil? audience) (and (string? audience) (not (str/blank? audience)))))
      (refuse! :incoherent-result))
    audience))

(defn- decision-rows
  "As linhas da decisão, com o array já copiado enquanto a conexão está aberta. Sem :kind e :issuance-id na
  verificação, os dois vão como NULL tipado e o banco ainda reautentica."
  [ds realm-id resource-id secret-hash {:keys [kind issuance-id]}]
  (in-own-transaction
   ds
   (fn [tx]
     ;; Primeiro comando e só desta transação: a sessão devolvida ao pool não muda.
     (jdbc/execute! tx ["SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"])
     (require-trusted-handle! tx {:recovery false :isolation "repeatable read" :read_only "on"})
     (mapv (fn [row]
             (update row :decision_scopes #(some-> ^Array % .getArray vec)))
           (jdbc/execute! tx
                          [decision-query realm-id resource-id secret-hash (some-> kind name) issuance-id]
                          row-options)))))

;; --- decisão ----------------------------------------------------------------

(defn- issued-facts
  "Os fatos de um candidate para matches-issuance?, ou nil se algum faltar ou tiver outro tipo."
  [{:keys [kind issuance-id]}
   {:keys [decision_subject decision_client decision_audience decision_scopes decision_issued_at decided_at]}]
  (when (and (uuid? decision_subject)
             (uuid? decision_client)
             (string? decision_audience)
             (not (str/blank? decision_audience))
             (seq decision_scopes)
             (every? string? decision_scopes)
             (instance? Timestamp decision_issued_at))
    {:kind kind
     :issuance-id issuance-id
     :sub decision_subject
     :client-id decision_client
     :audience decision_audience
     :scopes (set decision_scopes)
     :issued-at (.toInstant ^Timestamp decision_issued_at)
     :decided-at (.toInstant ^Timestamp decided_at)}))

(defn- decided
  "O resultado da verificação local com as linhas do banco. Combinação que a V024 não produz é :unavailable."
  [verification issuer rows]
  (let [[row & others] rows
        {:keys [decision_status decided_at]} row
        local (:status verification)
        bare? (every? #(nil? (get row %)) fact-columns)]
    (cond
      (or others (not (instance? Timestamp decided_at))) unavailable
      ;; Vale mesmo sem chaves: a recusa da credencial vem antes do que se sabe do token.
      (= "invalid_client" decision_status) (if bare? invalid-client unavailable)
      (and (= "inactive" decision_status) bare? (contains? #{:invalid :verified} local)) inactive
      (and (= "candidate" decision_status) (= :verified local))
      (if-let [facts (issued-facts verification row)]
        (if (introspection-token/matches-issuance? verification issuer facts) active inactive)
        unavailable)
      :else unavailable)))

;; --- contrato ---------------------------------------------------------------

(defn introspect!
  "ds é o DataSource do runtime; Connection ou embrulho do next.jdbc não são aceitos. signing-keys é o retorno de
  signing/load-keys, ou nil, e public-origin o texto de IDP_PUBLIC_ORIGIN. resource-id e secret-hash, os 32 bytes do
  SHA-256 do segredo, são a credencial da instância da API, e token é o texto apresentado.

  Devolve sempre só {:status s}:
  :invalid-client  credencial fora do formato, sem ir ao banco, ou não reconhecida por ele numa das duas leituras.
  :active          token verificado, emissão ainda elegível no retrato e dentro do prazo pela hora do banco.
  :inactive        qualquer outro token, com a credencial confirmada e as chaves disponíveis.
  :unavailable     sem chaves ou emissor, falha técnica ou resposta incoerente do banco."
  [ds signing-keys public-origin realm-id {:keys [resource-id secret-hash token]}]
  (cond
    (not (and (uuid? realm-id) (uuid? resource-id) (bytes? secret-hash) (= 32 (alength ^bytes secret-hash))))
    invalid-client

    (not (instance? DataSource ds)) unavailable

    :else
    (try
      (if-let [audience (authenticated-audience ds realm-id resource-id secret-hash)]
        (let [verification (introspection-token/verify-token signing-keys public-origin realm-id audience token)
              rows (decision-rows ds realm-id resource-id secret-hash verification)]
          (decided verification (request/issuer public-origin realm-id) rows))
        invalid-client)
      ;; A exceção do banco, do pool ou da verificação pode citar valores: não sai e não é registrada.
      (catch Exception _ unavailable)
      (catch AssertionError _ unavailable))))
