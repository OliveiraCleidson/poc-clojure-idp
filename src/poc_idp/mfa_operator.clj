(ns poc-idp.mfa-operator
  "Operações do operador sobre o segundo fator. A autorização de inscrição ou troca do TOTP sai só para um arquivo novo
  dele, e a política de login liga ou desliga uma regra de realm, master, instalação, aplicação ou cliente. Resultado e falha levam
  apenas a correlação enviada à auditoria, o estado e, na autorização, a validade quando conhecida."
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.mfa-enrollment :as enrollment])
  (:import [java.sql SQLException]
           [java.util UUID]))

(def purposes {"enrollment" :enrollment "replacement" :replacement})
(def policy-scopes #{"realm" "master" "installation" "application" "client" "rename_realm"})
(def policy-requirements {"require" true "relax" false})

;; Respostas da função do banco que não gravam nada.
(def ^:private refusals
  {:operator-required :operator-required
   :account-unavailable :mfa-account-unavailable
   :purpose-mismatch :mfa-purpose-mismatch})

;; Falhas que o adaptador lança antes de o comando sair.
(def ^:private before-write
  {:configuration :configuration
   :database-schema :database-schema
   :unsafe-operator-logging :mfa-unsafe-logging})

;; Sem causa: nada do banco, do arquivo ou do token acompanha a falha.
(defn- failure [code correlation state expires-at]
  (ex-info "Autorização do segundo fator não concluída"
           (cond-> {:code code :operation-correlation correlation :state state}
             expires-at (assoc :expires-at expires-at))))

(defn- unknown [correlation]
  (failure :mfa-authorization-unknown correlation "unknown" nil))

(defn- destination! [file correlation]
  (try
    (client-secret/destination file)
    (catch clojure.lang.ExceptionInfo exception
      (throw (failure (:code (ex-data exception)) correlation "not_issued" nil)))))

(defn- issue!
  "A única chamada ao adaptador. Só a recusa da função e as falhas anteriores ao comando garantem que nada foi gravado;
  indisponibilidade, resposta desconhecida e qualquer outra exceção ficam incertas."
  [ds realm-id user-id purpose correlation]
  (let [result (try
                 (enrollment/authorize! ds realm-id user-id purpose correlation)
                 (catch Throwable thrown
                   (if-let [code (before-write (:code (ex-data thrown)))]
                     (throw (failure code correlation "not_issued" nil))
                     (throw (unknown correlation)))))]
    (cond
      (= :ok (:status result)) result
      (refusals (:reason result)) (throw (failure (refusals (:reason result)) correlation "not_issued" nil))
      :else (throw (unknown correlation)))))

(defn- deliver!
  "Depois da autorização gravada, falha no arquivo não desfaz nada nem pede repetição."
  [destination token correlation expires-at]
  (try
    (client-secret/deliver! destination token)
    (catch Throwable thrown
      (throw (failure (if (= :secret-file-exists (:code (ex-data thrown))) :mfa-delivery-collision :mfa-delivery-failed)
                      correlation "issued_not_delivered" expires-at)))))

(defn authorize!
  "`ds` é a fonte :admin, com o operador já conferido. Confere o destino, emite uma vez e entrega o token nele."
  [ds realm-id user-id purpose file]
  (let [correlation (UUID/randomUUID)
        destination (destination! file correlation)
        {:keys [authorization expires-at]} (issue! ds realm-id user-id (purposes purpose) correlation)]
    (deliver! destination authorization correlation expires-at)
    {:correlation correlation :state "delivered" :expires_at expires-at}))

(def ^:private policy-command
  (str "SELECT policy_status, policy_changed, sessions_removed "
       "FROM idp_installation.set_mfa_login_policy(?, ?, ?, ?)"))

(defn- policy-failure [code correlation state]
  (ex-info "Política de login do segundo fator sem aplicação confirmada"
           {:code code :operation-correlation correlation :state state}))

(defn- not-applied
  "Código da falha em que o banco respondeu sem gravar, ou nil quando o resultado é desconhecido."
  [thrown]
  (when (instance? SQLException thrown)
    (case (.getSQLState ^SQLException thrown)
      "42501" :operator-required
      ("22023" "25000") :mfa-policy-not-executed
      ("42883" "3F000") :database-schema
      ;; A V032 limita a espera pela trava: o banco abortou o comando sem gravar.
      "55P03" :mfa-policy-lock-unavailable
      nil)))

(defn set-login-policy!
  "`ds` é a fonte :admin, com o operador já conferido. Uma chamada, sem repetição: o que não for recusa confirmada fica
  como resultado desconhecido."
  [ds scope target required]
  (let [correlation (UUID/randomUUID)
        row (try
              (jdbc/execute-one! ds [policy-command scope target required correlation]
                                 {:builder-fn rs/as-unqualified-lower-maps})
              (catch Throwable thrown
                (if-let [code (not-applied thrown)]
                  (throw (policy-failure code correlation "not_applied"))
                  (throw (policy-failure :mfa-policy-unknown correlation "unknown")))))]
    (case (:policy_status row)
      "applied" {:correlation correlation :state "applied" :scope scope :target target :policy_required required
                 :policy_changed (:policy_changed row) :sessions_removed (:sessions_removed row)}
      "rejected" (throw (policy-failure :mfa-policy-rejected correlation "not_applied"))
      (throw (policy-failure :mfa-policy-unknown correlation "unknown")))))
