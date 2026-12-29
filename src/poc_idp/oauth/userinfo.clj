(ns poc-idp.oauth.userinfo
  "Decisão local de UserInfo: valida o token com chaves e emissor locais, depois consulta uma emissão elegível num
  retrato próprio do primário. Não abre transporte HTTP, não retorna perfil, não registra valores nem retém conexão."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.oauth.introspection-token :as introspection-token]
            [poc-idp.oauth.request :as request])
  (:import [java.sql Connection Timestamp]
           [java.util UUID]
           [javax.sql DataSource]))

(def ^:private row-options {:builder-fn rs/as-unqualified-lower-maps})

(def ^:private state-query
  (str "SELECT pg_is_in_recovery() AS recovery, current_setting('transaction_isolation') AS isolation, "
       "current_setting('transaction_read_only') AS read_only"))

(def ^:private decision-query
  (str "SELECT issued_at, decided_at FROM idp_api.read_oauth_userinfo("
       "?::uuid, ?::uuid, ?::uuid, ?::uuid)"))

(def ^:private invalid-token {:status :invalid-token})
(def ^:private unavailable {:status :unavailable})

(defn- refuse! []
  (throw (ex-info "Consulta de UserInfo sem retrato confiável" {})))

(defn- require-trusted-handle! [tx]
  (let [state (jdbc/execute-one! tx [state-query] row-options)]
    (when-not (= {:recovery false :isolation "repeatable read" :read_only "on"}
                 (select-keys state [:recovery :isolation :read_only]))
      (refuse!)))
  (when (db/parameter-exposure tx)
    (refuse!)))

(defn- decision-rows [^DataSource ds realm-id issuance-id subject client-id]
  (with-open [^Connection connection (jdbc/get-connection ds)]
    (when-not (.getAutoCommit connection)
      (refuse!))
    (jdbc/with-transaction [tx connection]
      ;; Primeiro comando da transação; não altera o estado da sessão ao devolvê-la ao pool.
      (jdbc/execute! tx ["SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"])
      (require-trusted-handle! tx)
      (jdbc/execute! tx [decision-query realm-id issuance-id subject client-id] row-options))))

(defn- uuid-claim [claims key]
  (let [value (get claims key)]
    (when (and (string? value)
               (re-matches #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" value))
      (try (UUID/fromString value)
           (catch Exception _ nil)))))

(defn- verified-candidate [verified]
  (when (and (= :verified (:status verified))
             (= :code (:kind verified))
             (= "userinfo:read" (get-in verified [:claims "scope"]))
             (uuid? (:issuance-id verified)))
    (let [claims (:claims verified)
          subject (uuid-claim claims "sub")
          client-id (uuid-claim claims "client_id")]
      (when (and subject client-id)
        {:issuance-id (:issuance-id verified)
         :subject subject
         :client-id client-id
         :sub (get claims "sub")}))))

(defn- result-for-rows [verified issuer audience rows]
  (cond
    (not (vector? rows)) unavailable
    (empty? rows) invalid-token
    (not= 1 (count rows)) unavailable
    :else
    (let [row (first rows)]
      (if-not (and (map? row)
                   (= #{:issued_at :decided_at} (set (keys row)))
                   (instance? Timestamp (:issued_at row))
                   (instance? Timestamp (:decided_at row)))
        unavailable
        (let [{:keys [issuance-id subject client-id sub]} (verified-candidate verified)
              facts {:kind :code
                     :issuance-id issuance-id
                     :sub subject
                     :client-id client-id
                     :audience audience
                     :scopes #{"userinfo:read"}
                     :issued-at (.toInstant ^Timestamp (:issued_at row))
                     :decided-at (.toInstant ^Timestamp (:decided_at row))}]
          (if (introspection-token/matches-issuance? verified issuer facts)
            {:status :ok :sub sub}
            invalid-token))))))

(defn userinfo!
  "Decide se o access token de código pode ler UserInfo. Retorna somente {:status :ok :sub texto},
  {:status :invalid-token} ou {:status :unavailable}. A audiência lógica vem do UUID do realm, e o token não fornece
  destino nem parâmetros de consulta."
  [ds signing-keys public-origin realm-id token]
  (let [issuer (request/issuer public-origin realm-id)
        audience (request/userinfo-audience realm-id)]
    (if-not (and issuer audience)
      unavailable
      (let [verified (try
                       (introspection-token/verify-token signing-keys public-origin realm-id audience token)
                       (catch Exception _ unavailable)
                       (catch AssertionError _ unavailable))]
        (case (:status verified)
          :unavailable unavailable
          :invalid invalid-token
          :verified
          (if-let [candidate (verified-candidate verified)]
            (if-not (instance? DataSource ds)
              unavailable
              (try
                (result-for-rows verified issuer audience
                                 (decision-rows ds realm-id (:issuance-id candidate)
                                                (:subject candidate) (:client-id candidate)))
                (catch Exception _ unavailable)
                (catch AssertionError _ unavailable)))
            invalid-token)
          unavailable)))))
