(ns poc-idp.delivery
  "Entrega do convite (docs/convite.md) e do código de recuperação (docs/recuperacao-de-senha.md) ao coletor local.
  A reserva é confirmada antes do SMTP e só a tentativa vigente conclui. Sem web, sem espera até a próxima tentativa
  devida."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.db :as db]
            [poc-idp.realms :as realms]
            [poc-idp.smtp :as smtp])
  (:import [java.security MessageDigest]
           [java.sql Timestamp]
           [java.util Base64 UUID]
           [javax.crypto Mac]
           [javax.crypto.spec SecretKeySpec]))

(def subject "Convite de acesso")
(def recovery-subject "Recuperação de senha")

;; Limites de uma passada: candidatos tratados e repetições quando só há chave ou realm ocupados.
(def ^:private max-claims 100)
(def ^:private busy-retries 10)
(def ^:private busy-pause-ms 200)

(def ^:private rows {:builder-fn rs/as-unqualified-lower-maps})

(defn- message-body
  [origin {:keys [claim_realm claim_realm_name claim_application_name claim_invitation claim_expires_at]}]
  (str "Você foi convidado para acessar a aplicação " claim_application_name
       " na organização " claim_realm_name ".\n\n"
       "Entre na sua conta: " origin "/realms/" claim_realm "/login\n"
       "Depois confirme o convite (POST autenticado): "
       origin "/realms/" claim_realm "/invitations/" claim_invitation "/accept\n\n"
       "Válido até " (.toInstant ^Timestamp claim_expires_at) " (UTC).\n"))

;; O identificador da tentativa volta como parâmetro na conclusão. A conferência vem antes de reservar, para uma
;; configuração insegura não gastar tentativa, e de novo na conexão que o envia.
(defn- require-silent-parameters! [tx]
  (when-let [reason (db/parameter-exposure tx)]
    (throw (ex-info "Emissor recusado: o log do banco pode registrar parâmetros"
                    {:code :unsafe-database-logging :reason reason}))))

(defn- claim! [ds]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (jdbc/execute-one! tx ["SELECT * FROM idp_api.claim_invitation_delivery()"] rows)))

(defn- finish! [ds delivery attempt {:keys [status stage code]}]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (:finish (jdbc/execute-one! tx
                                ["SELECT idp_api.finish_invitation_delivery(?, ?, ?, ?, ?::integer) AS finish"
                                 delivery attempt (name status) (some-> stage name) code]
                                rows))))

(defn- deliver! [ds settings origin claim]
  (let [{:keys [claim_delivery claim_attempt claim_attempt_number claim_recipient]} claim
        sent (smtp/send! settings {:to claim_recipient
                                   :subject subject
                                   :body (message-body origin claim)
                                   :delivery-id claim_delivery})]
    (cond-> {:delivery_id claim_delivery
             :attempt claim_attempt_number
             :send (name (:status sent))
             :finish (finish! ds claim_delivery claim_attempt sent)}
      (:stage sent) (assoc :stage (name (:stage sent)))
      (:code sent) (assoc :code (:code sent)))))

(defn deliver-pending!
  "Uma passada: trata o que está elegível agora e termina. Valida a configuração SMTP antes de reservar; a origem
  pública é validada por quem chama. O resultado não leva destinatário, convite nem identificador de tentativa."
  [ds {:keys [origin] smtp-settings :smtp}]
  (let [settings (smtp/config smtp-settings)
        origin (str/replace origin #"/+$" "")]
    (loop [results []
           claims 0
           busy 0]
      (if (= claims max-claims)
        {:results results :more true}
        (let [{:keys [claim_status claim_reason claim_delivery] :as claim} (claim! ds)]
          (case claim_status
            "claimed" (recur (conj results (deliver! ds settings origin claim)) (inc claims) 0)
            "discarded" (recur (conj results {:delivery_id claim_delivery :discarded claim_reason}) (inc claims) 0)
            "busy" (if (< busy busy-retries)
                     (do (Thread/sleep (long busy-pause-ms))
                         (recur results claims (inc busy)))
                     {:results results :busy true})
            "idle" {:results results}))))))

(defn recovery-key
  "Chave do emissor em base64, com 32 bytes ou mais. A falha não leva o valor nem a causa."
  ^bytes [encoded]
  (let [decoded (try (.decode (Base64/getDecoder) (str encoded))
                     (catch IllegalArgumentException _ nil))]
    (when-not (and decoded (>= (alength ^bytes decoded) 32))
      (throw (ex-info "IDP_RECOVERY_CODE_KEY inválida" {:code :configuration})))
    decoded))

(defn recovery-code
  "Código da emissão, o mesmo para a mesma chave, realm e emissão: v1.<emissão>.<HMAC-SHA-256 em base64url>."
  [^bytes mac-key realm recovery]
  (let [mac (doto (Mac/getInstance "HmacSHA256")
              (.init (SecretKeySpec. mac-key "HmacSHA256")))
        context (str "poc-idp\u0000password-recovery\u0000v1\u0000" realm "\u0000" recovery)]
    (str "v1." (str/replace (str recovery) "-" "") "."
         (.encodeToString (.withoutPadding (Base64/getUrlEncoder))
                          (.doFinal mac (.getBytes context "UTF-8"))))))

;; O código não vai à URL: a mensagem traz o endereço do POST e, à parte, o código a enviar no corpo.
(defn- recovery-body
  [origin realm {:keys [prepare_realm_name prepare_expires_at]} code]
  (str "Recebemos um pedido de recuperação de senha na organização " prepare_realm_name ".\n\n"
       "Código: " code "\n\n"
       "Defina a nova senha enviando o código e a senha no corpo de um POST para:\n"
       origin "/realms/" realm "/recovery-consume\n"
       "O cookie de CSRF vem de " origin "/realms/" realm "/login\n\n"
       "Válido até " (.toInstant ^Timestamp prepare_expires_at) " (UTC). Se não foi você, ignore esta mensagem.\n"))

;; Uma transação breve por operação, com a conferência do log na própria conexão.
(defn- recovery-operation! [ds statement]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (jdbc/execute-one! tx statement rows)))

;; O preparo grava o digest sob a reserva vigente e confirma antes do SMTP; só ele devolve o destinatário.
(defn- deliver-recovery!
  [ds {:keys [settings origin mac-key]} {:keys [claim_recovery claim_attempt claim_attempt_number claim_realm]}]
  (let [code (recovery-code mac-key claim_realm claim_recovery)
        digest (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String code "UTF-8"))
        {:keys [prepare_status prepare_reason prepare_recipient] :as prepared}
        (recovery-operation! ds ["SELECT * FROM idp_api.prepare_password_recovery(?, ?, ?)"
                                 claim_recovery claim_attempt digest])]
    (case prepare_status
      "ready"
      (let [sent (smtp/send! settings {:to prepare_recipient
                                       :subject recovery-subject
                                       :body (recovery-body origin claim_realm prepared code)
                                       :delivery-id claim_recovery})
            {:keys [status stage]} sent
            finished (recovery-operation! ds ["SELECT idp_api.finish_password_recovery(?, ?, ?, ?, ?::integer) AS finish"
                                              claim_recovery claim_attempt (name status) (some-> stage name)
                                              (:code sent)])]
        (cond-> {:attempt claim_attempt_number
                 :send (name status)
                 :finish (:finish finished)}
          stage (assoc :stage (name stage))
          (:code sent) (assoc :code (:code sent))))
      "discarded" {:attempt claim_attempt_number :discarded prepare_reason}
      "stale" {:attempt claim_attempt_number :prepare "stale"})))

(defn deliver-recoveries!
  "Uma passada pelas recuperações, com o login de idp_recovery_issuer e a chave exclusiva. O resultado não leva
  destinatário, código, emissão nem identificador de tentativa: a emissão é o localizador do código."
  [ds {:keys [origin recovery-key] smtp-settings :smtp}]
  (let [context {:settings (smtp/config smtp-settings)
                 :origin (str/replace origin #"/+$" "")
                 :mac-key recovery-key}]
    (loop [results []]
      (if (= (count results) max-claims)
        {:results results :more true}
        (let [{:keys [claim_status claim_reason] :as claim}
              (recovery-operation! ds ["SELECT * FROM idp_api.claim_password_recovery()"])]
          (case claim_status
            "claimed" (recur (conj results (deliver-recovery! ds context claim)))
            "discarded" (recur (conj results {:discarded claim_reason}))
            "idle" {:results results}))))))

(defn- instant [value]
  (if (instance? Timestamp value) (.toInstant ^Timestamp value) value))

(defn list-deliveries
  "Diagnóstico do operador: estado e último resultado, sem destinatário, convite ou reserva."
  [ds realm-id]
  (let [realm-id (realms/parse-id realm-id)
        deliveries (jdbc/execute! ds
                                  ["SELECT delivery_id, application_id, user_id, status, attempts, max_attempts, next_attempt_at, last_attempt_at, last_outcome, last_stage, last_code, reprocessed_at, reprocessed_by, reprocess_correlation, created_at FROM invitation_deliveries WHERE realm_id = ? ORDER BY created_at, delivery_id"
                                   realm-id]
                                  rows)]
    {:realm_id realm-id
     :deliveries (mapv #(update-vals % instant) deliveries)
     :count (count deliveries)}))

(def ^:private refusals
  {"operator_required" [:operator-required "Operador não autorizado"]
   "not_found" [:delivery-not-found "Entrega não encontrada"]
   "not_failed" [:delivery-not-failed "Entrega sem falha a reprocessar"]
   "exhausted" [:delivery-exhausted "Entrega sem tentativas restantes"]
   "obsolete" [:delivery-obsolete "Convite obsoleto"]
   "unavailable" [:account-unavailable "Conta indisponível"]})

(defn retry!
  "Devolve à fila uma falha ainda válida, sem zerar tentativas nem dispensar o intervalo por destinatário."
  [ds realm-id delivery-id]
  (let [realm-id (realms/parse-id realm-id)
        delivery-id (realms/parse-id delivery-id)
        correlation (UUID/randomUUID)
        status (jdbc/with-transaction [tx ds {:isolation :read-committed}]
                 (:status (jdbc/execute-one! tx
                                             ["SELECT idp_api.retry_invitation_delivery(?, ?, ?) AS status"
                                              realm-id delivery-id correlation]
                                             rows)))]
    (when-let [[code message] (refusals status)]
      (throw (ex-info message {:code code})))
    {:realm_id realm-id
     :delivery_id delivery-id
     :status "pending"
     :correlation correlation}))
