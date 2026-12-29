(ns poc-idp.oauth.client-assertion-exchange
  "Bounded client_assertion flow for service client_credentials. Runtime reads one active public key; a separate
  privileged DataSource is reached only after Nimbus verifies the assertion."
  (:require [clojure.data.json :as json]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.oauth.client-assertion :as assertion]
            [poc-idp.oauth.request :as request]
            [poc-idp.services :as services])
  (:import [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.sql Timestamp]
           [java.util UUID]
           [org.postgresql.util PGobject]))

(def ^:private assertion-type "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
(def ^:private row-options {:builder-fn rs/as-unqualified-lower-maps})

(defn- server-client-id [value]
  (try
    (when (and (string? value) (= value (str (UUID/fromString value))))
      (UUID/fromString value))
    (catch IllegalArgumentException _ nil)))

(defn- safe! [tx]
  (when-let [reason (db/parameter-exposure tx)]
    (throw (ex-info "Parâmetros expostos" {:code :unsafe-database-logging :reason reason}))))

(defn- jwk-object [value]
  (try
    (cond
      (map? value) value
      (instance? PGobject value) (json/read-str (.getValue ^PGobject value))
      (string? value) (json/read-str value)
      :else nil)
    (catch Exception _ nil)))

(defn- active-key [ds realm-id client-id kid]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (safe! tx)
    (when-let [row (jdbc/execute-one!
                    tx
                    ["SELECT key_version, jwk FROM idp_api.read_active_assertion_key(?::uuid, ?::uuid, ?::text)"
                     realm-id client-id kid]
                    row-options)]
      (let [key-version (:key_version row)
            jwk (jwk-object (:jwk row))]
        (when (uuid? key-version)
          {:key-version key-version :jwk jwk})))))

(defn- digest-utf8 ^bytes [^String text]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes text StandardCharsets/UTF_8)))

(defn- invalid [status]
  {:status status})

(defn- verified-issue! [assertion-ds realm-id client-id key-version audience scopes facts correlation]
  (let [token (client-secret/generate)
        token-digest (client-secret/digest token)
        jti-digest (digest-utf8 (:jti facts))
        issued-at (:issued-at facts)
        valid-from (or (:valid-from facts) issued-at)
        expires-at (:expires-at facts)
        correlation-id (UUID/fromString correlation)]
    (when-not (and (uuid? realm-id) (uuid? client-id) (uuid? key-version)
                   (= 32 (alength token-digest)) (= 32 (alength jti-digest))
                   (instance? java.time.Instant issued-at)
                   (instance? java.time.Instant valid-from)
                   (instance? java.time.Instant expires-at)
                   (uuid? correlation-id) (string? scopes))
      (throw (ex-info "Parâmetros de emissão inválidos" {:code :assertion-issue-input})))
    (jdbc/with-transaction [tx assertion-ds {:isolation :read-committed}]
      (safe! tx)
      (let [status (:status
                    (jdbc/execute-one!
                     tx
                     ["SELECT idp_api.issue_assertion_service_access(?::uuid, ?::uuid, ?::uuid, ?::bytea, ?::text, ?::text, ?::timestamptz, ?::timestamptz, ?::timestamptz, ?::bytea, ?::uuid) AS status"
                      realm-id client-id key-version jti-digest audience scopes
                      (Timestamp/from issued-at) (Timestamp/from valid-from) (Timestamp/from expires-at)
                      token-digest correlation-id]
                     row-options))]
        (case status
          "ok" {:status :ok :body {"access_token" token "expires_in" 300 "scope" scopes "token_type" "Bearer"}}
          "invalid_client" (invalid :invalid-client)
          "invalid_target" (invalid :invalid-target)
          "invalid_scope" (invalid :invalid-scope)
          (throw (ex-info "Emissão de acesso indisponível" {:code :assertion-issue-failed})))))))

(defn issue!
  "Autentica o formulário client_assertion para client_credentials e emite via DataSource privilegiado separado.
  :ds só lê chave pública. :assertion-ds só é usado depois da verificação Nimbus."
  [{:keys [ds assertion-ds origin assertion-clock]} realm-id fields present correlation]
  (let [client-id (server-client-id (fields "client_id"))]
    (when (and assertion-ds (identical? ds assertion-ds))
      (throw (ex-info "DataSources de runtime e emissão precisam ser distintas"
                      {:code :assertion-datasource-not-isolated})))
    (cond
      (not assertion-ds) (invalid :invalid-client)
      (some present ["client_secret" "code" "refresh_token" "redirect_uri" "code_verifier"])
      (invalid :invalid-request)
      (not= assertion-type (fields "client_assertion_type")) (invalid :invalid-client)
      (not (and client-id (fields "client_assertion"))) (invalid :invalid-client)
      :else
      (if-let [issuer (request/issuer origin realm-id)]
        (if-let [parsed (assertion/read-header (fields "client_assertion"))]
          (if-let [{:keys [key-version jwk]} (active-key ds realm-id client-id (:kid parsed))]
            (let [facts (assertion/verify parsed {:client-id client-id
                                                  :kid (:kid parsed)
                                                  :issuer issuer
                                                  :public-jwk jwk
                                                  :now (if assertion-clock (assertion-clock) (java.time.Instant/now))})]
              (if (= :verified (:status facts))
                (let [allowed-audience (services/audience origin realm-id)
                      audience (when (= allowed-audience (fields "resource")) allowed-audience)]
                  (verified-issue! assertion-ds realm-id client-id key-version audience
                                   (or (fields "scope") "") facts correlation))
                (invalid :invalid-client)))
            (invalid :invalid-client))
          (invalid :invalid-client))
        (invalid :unavailable)))))
