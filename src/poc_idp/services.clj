(ns poc-idp.services
  "Serviços de uma aplicação. Só o operador cria autoridade. O runtime recebe decisões do banco."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.auth :as auth]
            [poc-idp.client-secret :as secret]
            [poc-idp.db :as db]
            [poc-idp.oauth.client-assertion :as client-assertion]
            [poc-idp.oauth.request :as request]
            [poc-idp.realms :as realms])
  (:import [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files LinkOption OpenOption Path]
           [java.sql SQLException]
           [java.util UUID]))

(def scopes #{"app:read" "app:rename" "users:read" "access:grant" "access:revoke"
              "invites:read" "invites:create" "invites:cancel" "invites:resend" "events:read"})

(defn audience [origin realm]
  (when-let [issuer (request/issuer origin realm)]
    (str issuer "/management")))

(defn- safe! [tx]
  (when-let [reason (db/parameter-exposure tx)]
    (throw (ex-info "Parâmetros expostos" {:code :unsafe-database-logging :reason reason}))))

(defn- one [tx sql]
  (jdbc/execute-one! tx sql {:builder-fn rs/as-unqualified-lower-maps}))

(defn- missing! []
  (throw (ex-info "Alvo ausente" {:code :catalog-not-found})))

(def ^:private max-key-bytes 8192)
(def ^:private flat-object #"\s*\{[^\[\]{}]*\}\s*")

(defn- parse-public-key
  "[kid jwk] em texto JSON, ou nil. Objeto plano, sem nome repetido, aceito pelo mesmo helper da verificação e com n e e
  no alfabeto que o banco exige."
  [text]
  (when (re-matches flat-object text)
    (let [names (volatile! 0)
          ;; on-extra-throw recusa até o fim de linha depois do objeto.
          jwk (json/read-str (str/trim text) :key-fn (fn [field] (vswap! names inc) field)
                             :extra-data-fn json/on-extra-throw)
          kid (get jwk "kid")]
      (when (and (= @names (count jwk))
                 (client-assertion/valid-public-jwk? kid jwk)
                 (every? #(re-matches #"[A-Za-z0-9_-]+" (get jwk %)) ["n" "e"]))
        [kid (json/write-str jwk)]))))

(defn- read-public-key
  "Lê um arquivo local regular e limitado. A recusa não leva caminho, conteúdo nem causa."
  [file]
  (or (try
        (let [path (Path/of file (make-array String 0))]
          (when (Files/isRegularFile path (make-array LinkOption 0))
            (with-open [stream (Files/newInputStream path (make-array OpenOption 0))]
              (let [octets (.readNBytes stream (inc max-key-bytes))]
                (when (<= (alength octets) max-key-bytes)
                  (parse-public-key
                   (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))))))))
        (catch Exception _ nil))
      (throw (ex-info "Chave pública recusada" {:code :assertion-key}))))

(defn validate! [[op realm target arg :as args]]
  (when-not (= (count args) ({"create" 4 "rotate" 4 "add-key" 4 "revoke" 4 "suspend" 3 "history" 3} op))
    (throw (ex-info "Uso inválido" {:code :usage})))
  (realms/parse-id realm)
  (realms/parse-id target)
  (case op
    "create" (let [requested (str/split arg #" " -1)]
               (when-not (and (every? scopes requested) (apply distinct? requested))
                 (throw (ex-info "Escopos inválidos" {:code :invalid-service-scope}))))
    "revoke" (realms/parse-id arg)
    "rotate" (secret/destination arg)
    "add-key" (read-public-key arg)
    nil))

(defn- rotate! [tx id credential file]
  (let [dest (secret/destination file)
        key (secret/generate)]
    (safe! tx)
    (one tx ["INSERT INTO public.service_credentials(id,service_id,digest) VALUES(?,?,?)"
             credential id (secret/digest key)])
    (secret/deliver! dest key)
    {:credential_id credential :secret_file (str dest)}))

;; Chave pública: nada secreto é enviado, e o retorno leva só a credencial. O kid não volta a ser usado no serviço.
(defn- add-key! [tx id credential [kid jwk]]
  (try
    (one tx ["INSERT INTO public.service_credentials(id,service_id,assertion_kid,assertion_jwk) VALUES(?,?,?,?::jsonb)"
             credential id kid jwk])
    {:credential_id credential}
    (catch SQLException exception
      (if (= "23505" (.getSQLState exception))
        (throw (ex-info "Identificador de chave em uso" {:code :assertion-key-exists}))
        (throw exception)))))

(defn- history [tx id]
  (:history (one tx ["SELECT jsonb_build_object('credentials',
                     coalesce((SELECT jsonb_agg(jsonb_build_object('id',id,'created',created_at,
                       'last_used',last_used_at,'revoked',revoked_at) ORDER BY created_at DESC)
                       FROM public.service_credentials WHERE service_id=?),'[]'),
                     'events',coalesce((SELECT jsonb_agg(e) FROM
                       (SELECT action,CASE WHEN actor IN (service_id::text,'cli:operator') THEN actor
                                            ELSE 'legacy:unknown' END AS actor,target,occurred_at,correlation
                          FROM public.service_events WHERE service_id=?
                         ORDER BY occurred_at DESC LIMIT 100) e),'[]'))::text AS history" id id])))

(defn operate! [ds [op realm target arg :as args]]
  (validate! args)
  (let [rid (realms/parse-id realm)
        app-or-service (realms/parse-id target)
        id (if (= op "create") (UUID/randomUUID) app-or-service)
        correlation (UUID/randomUUID)
        credential (case op ("rotate" "add-key") (UUID/randomUUID) "revoke" (realms/parse-id arg) nil)
        public-key (when (= op "add-key") (read-public-key arg))]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (auth/lock-realm! tx rid)
      (when (#{"create" "rotate" "add-key"} op) (auth/realm-active! tx rid))
      (when-not (= op "create")
        (when-not (one tx ["SELECT id FROM public.service_identities WHERE realm_id=? AND id=?
                              AND (? OR suspended_at IS NULL)" rid id (not (#{"rotate" "add-key"} op))])
          (missing!)))
      (let [result
            (case op
              "create" (do (when-not (one tx ["INSERT INTO public.service_identities(id,realm_id,application_id,scopes)
                                                SELECT ?,realm_id,id,string_to_array(?,' ') FROM public.applications
                                                 WHERE realm_id=? AND id=? RETURNING id" id arg rid app-or-service])
                             (missing!))
                           {:application_id app-or-service :scope arg})
              "rotate" (rotate! tx id credential arg)
              "add-key" (add-key! tx id credential public-key)
              "revoke" (if (one tx ["UPDATE public.service_credentials SET revoked_at=coalesce(revoked_at,clock_timestamp())
                                     WHERE id=? AND service_id=? RETURNING id" credential id])
                         {:credential_id credential :revoked true}
                         (missing!))
              "suspend" (do (one tx ["UPDATE public.service_identities SET suspended_at=coalesce(suspended_at,clock_timestamp())
                                       WHERE id=?" id])
                            {:suspended true})
              "history" (json/read-str (history tx id)))]
        (when-not (= op "history")
          ;; O operador atua sobre a credencial ou, sem ela, sobre o serviço.
          (one tx ["INSERT INTO public.service_events(correlation,service_id,action,target) VALUES(?,?,?,?)"
                   correlation id (if (= op "add-key") "rotate" op) (or credential id)]))
        (cond-> (assoc result :service_id id :realm_id rid)
          (not= op "history") (assoc :correlation correlation))))))

(defn issue! [ds realm {:keys [client-id secret-hash scope resource]} correlation]
  (let [token (secret/generate)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (safe! tx)
      (let [outcome (:decision (one tx ["SELECT idp_api.issue_service_access(?,?,?,?,?,?,?) AS decision"
                                        realm client-id secret-hash resource scope (secret/digest token) correlation]))]
        (if (= outcome "ok")
          {:access_token token :expires_in 300 :scope scope :token_type "Bearer"}
          {:error outcome})))))

(defn manage! [ds realm app token resource {:keys [action target name key limit offset]} correlation]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (safe! tx)
    (json/read-str (:result (one tx ["SELECT idp_api.manage_application(?,?,?,?,?,?,?,?,?,?,?)::text AS result"
                                     realm app (secret/digest token) resource action target name key
                                     (int limit) (int offset) correlation])))))
