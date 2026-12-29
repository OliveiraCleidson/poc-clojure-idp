(ns poc-idp.oauth.grants
  "Concessões OAuth do titular (RES-08, RES-09 e parte de OAuth-12), pelas funções da V019. A concessão é o resgate de
  um código. O token de sessão vai ao banco só como digest. Não autentica, não responde HTTP e não emite nem valida
  token.

  ds é o DataSource do runtime, ou uma Connection em autocommit. Antes de abrir a transação, Connection já em transação
  é recusada (:transaction-open), e outro conectável, inclusive os embrulhos de next.jdbc, também
  (:unsupported-connectable)."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db])
  (:import [java.sql Array Connection Timestamp]
           [java.security MessageDigest]
           [java.nio.charset StandardCharsets]
           [javax.sql DataSource]))

(def ^:private rows {:builder-fn rs/as-unqualified-lower-maps})
(def ^:private session-invalid {:status :session-invalid})

;; 32 bytes em base64url sem padding, a forma do token de sessão. Outro texto não é enviado ao banco.
(def ^:private opaque-pattern #"[A-Za-z0-9_-]{43}")

(defn- digest [value]
  (when (and (string? value) (re-matches opaque-pattern value))
    (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String value StandardCharsets/US_ASCII))))

(defn- require-own-transaction!
  "Só num DataSource, ou numa Connection em autocommit, o with-transaction daqui abre e confirma a própria transação.
  Um embrulho como o de jdbc/with-options repassa opções (:rollback-only devolveria sucesso sem commit) e, numa conexão
  em transação, o trabalho do chamador seria confirmado. Mesmo contrato de oauth.exchange."
  [ds]
  (when-not (instance? DataSource ds)
    (when-not (instance? Connection ds)
      (throw (ex-info "Concessões exigem DataSource ou Connection, sem embrulho" {:code :unsupported-connectable})))
    (when-not (.getAutoCommit ^Connection ds)
      (throw (ex-info "Concessões abrem a própria transação" {:code :transaction-open})))))

(defn- call!
  "Uma função numa transação própria READ COMMITTED, confirmada antes do retorno."
  [ds sql-params]
  (require-own-transaction! ds)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (when-let [reason (db/parameter-exposure tx)]
      (throw (ex-info "Concessões recusadas: o log do banco pode registrar parâmetros"
                      {:code :unsafe-database-logging :reason reason})))
    (jdbc/execute! tx sql-params rows)))

(defn- concession [row]
  {:grant-id (:grant_id row)
   :client-id (:client_id row)
   :application-id (:application_id row)
   :application-name (:application_name row)
   :resource-key (:resource_key row)
   :environment (:environment row)
   :audience (:audience_uri row)
   :scopes (set (.getArray ^Array (:scopes row)))
   :openid? (:openid row)
   :granted-at (.toInstant ^Timestamp (:granted_at row))})

(defn list-grants
  "As concessões vigentes do titular da sessão no realm, também as aprovadas em outras sessões ainda válidas dele, da
  mais nova para a mais antiga. session é o token de sessão.

  {:status :ok :grants [{:grant-id :client-id :application-id :application-name :resource-key :environment :audience
  :scopes :openid? :granted-at}]}, sem digest nem identificador de sessão, ou {:status :session-invalid}."
  [ds realm-id session]
  (if-let [session-hash (digest session)]
    (let [found (call! ds [(str "SELECT list_status, grant_id, client_id, application_id, application_name, "
                                "resource_key, environment, audience_uri, scopes, openid, granted_at "
                                "FROM idp_api.list_oauth_grants(?::uuid, ?::bytea)")
                           realm-id session-hash])]
      (if (= "session_invalid" (:list_status (first found)))
        session-invalid
        {:status :ok :grants (mapv concession found)}))
    session-invalid))

(defn revoke!
  "Revoga a concessão grant-id do titular da sessão, vigente ou não, e registra correlation na auditoria. A sessão do
  navegador, o acesso à aplicação e as outras concessões ficam.

  {:status :ok}, também quando já revogada; {:status :not-found} para a de outro titular, de outro realm ou
  inexistente; ou {:status :session-invalid}."
  [ds realm-id session grant-id correlation]
  (if-let [session-hash (digest session)]
    (let [[row] (call! ds [(str "SELECT idp_api.revoke_oauth_grant(?::uuid, ?::bytea, ?::uuid, ?::uuid) "
                                "AS revoke_status")
                           realm-id session-hash grant-id correlation])]
      (case (:revoke_status row)
        "ok" {:status :ok}
        "not_found" {:status :not-found}
        "session_invalid" session-invalid))
    session-invalid))
