(ns poc-idp.oauth.authorization
  "Caso de uso da autorização com código e PKCE (OAuth-02 a OAuth-06): liga a borda (request), a leitura do cadastro
  (client), a intenção (intent) e a autenticação (auth). Não tem rota nem HTML, não registra log e não repete as regras
  da borda nem do banco.

  Todo resultado tem :outcome. :local nunca leva Location; o :reason, quando existe, serve à rota para escolher a
  página e não vai ao cliente OAuth. realm-id é o UUID do realm da rota e origin é o texto de IDP_PUBLIC_ORIGIN.
  browser é {:intent-id uuid :cookie :proof :session}, com o que o navegador efetivamente enviou."
  (:require [next.jdbc :as jdbc]
            [poc-idp.auth :as auth]
            [poc-idp.oauth.client :as client]
            [poc-idp.oauth.intent :as intent]
            [poc-idp.oauth.request :as request])
  (:import [java.security SecureRandom]
           [java.util Arrays Base64]))

(def ^:private random (SecureRandom.))
(def ^:private local {:outcome :local})

;; Só estes campos da preparação chegam à tela (contratos de authorization-login-page e authorization-decision-page).
;; :refresh-enabled? só existe na preparação quando é true.
(def ^:private login-fields [:realm-name])
(def ^:private consent-fields
  [:realm-name :subject-name :application-name :client-id :api-name :environment :audience :scopes :openid?
   :registered-redirect-uri :refresh-enabled?])

(defn- secret
  "32 bytes do SecureRandom em base64url sem padding: cookie do pedido, prova de cada etapa e código."
  []
  (let [octets (byte-array 32)]
    (.nextBytes ^SecureRandom random octets)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) octets)))

(defn- refusal [reason]
  {:outcome :local :reason reason})

(defn- redirect [location]
  (if location {:outcome :redirect :location location} local))

(defn- open [ds realm-id accepted registered]
  (let [cookie (secret)
        {:keys [status intent-id expires-at]} (intent/open! ds realm-id cookie accepted registered)]
    (if (= :ok status)
      {:outcome :intent :intent-id intent-id :cookie cookie :expires-at expires-at}
      (refusal status))))

(defn start!
  "Recebe o :query-string cru do pedido de autorização. Devolve {:outcome :local}; {:outcome :redirect :location} com o
  erro, só depois do destino conferido; ou {:outcome :intent :intent-id :cookie :expires-at}. A rota grava o cookie,
  que é só deste pedido. Recusa da persistência é local, com :reason :limit ou :unavailable."
  [ds origin realm-id query-string]
  (if-let [input (request/read-request query-string)]
    (let [registered (jdbc/with-transaction [tx ds {:isolation :read-committed}]
                       (client/read-client tx realm-id (:client-id input) (get-in input [:params "resource"])))
          checked (request/evaluate input origin realm-id (:client registered))
          checked (if (= :request (:outcome checked))
                    (request/verify-resource (:request checked) origin realm-id (:client registered)
                                             (:resource registered))
                    checked)
          accepted (:request checked)]
      (cond
        (not accepted) checked
        ;; Todos os escopos pedidos precisam estar permitidos ao cliente nesta API.
        (not-every? (:scopes registered) (:scopes accepted))
        (redirect (request/error-location accepted origin realm-id (:client registered) :invalid-scope))
        :else (open ds realm-id accepted registered)))
    local))

(defn- stage [outcome fields proof prepared]
  (if (= :ok (:status prepared))
    {:outcome outcome :proof proof :view (select-keys prepared fields)}
    (refusal (:status prepared))))

(defn show!
  "Prepara a tela do pedido pela sessão recebida: {:outcome :consent :proof :view}, ou {:outcome :login :proof :view}
  quando a sessão está ausente ou vencida. Cada chamada troca a prova. view traz só os campos que a tela usa: no login,
  :realm-name; no consentimento, os de consent-fields. A prova vai à parte."
  [ds realm-id {:keys [intent-id cookie session]}]
  (let [proof (secret)
        consent (intent/prepare-consent! ds realm-id {:intent-id intent-id :cookie cookie :proof proof
                                                      :session session})]
    (if (= :session-invalid (:status consent))
      (let [proof (secret)]
        (stage :login login-fields proof
               (intent/prepare-login! ds realm-id {:intent-id intent-id :cookie cookie :proof proof})))
      (stage :consent consent-fields proof consent))))

(defn login!
  "Gasta a prova de login, confirma e só então confere a senha, fora da trava do realm. Devolve {:outcome :session
  :session token} para a rota gravar e voltar a show!, ou :local. A prova não vale de novo, também com senha errada.
  Zera a senha em qualquer resultado."
  [ds realm-id browser email ^chars password]
  (try
    (if-not (intent/consume-login-proof! ds realm-id (select-keys browser [:intent-id :cookie :proof]))
      local
      (if-let [user (auth/authenticate! ds realm-id email password)]
        (try
          {:outcome :session
           :session (auth/issue-session! ds realm-id (:id user) (:session_epoch user) (:auth_epoch user))}
          (catch clojure.lang.ExceptionInfo exception
            (if (#{:realm-unavailable :account-unavailable} (:code (ex-data exception)))
              (refusal (:code (ex-data exception)))
              (throw exception))))
        (refusal :invalid-credentials)))
    (finally
      (when password (Arrays/fill password \u0000)))))

(defn- decided-location
  "Na transação da decisão: grava pela persistência, relê o cadastro e monta o retorno. Lança quando não há destino,
  para a decisão ser desfeita e a prova continuar valendo."
  [tx origin realm-id browser code]
  (let [{:keys [status client-id] :as decision} (if code
                                                  (intent/approve! tx realm-id browser code)
                                                  (intent/deny! tx realm-id browser))]
    (if-not (#{:approved :denied} status)
      ;; Só a aprovação reapresenta. O retorno normal confirma a transação que invalidou a prova antiga.
      (if (and code (= :consent-changed status))
        {:outcome :consent-changed}
        (refusal status))
      (let [registered (:client (client/read-client tx realm-id client-id nil))
            location (if (= :approved status)
                       (request/success-location decision origin realm-id registered code)
                       (request/error-location decision origin realm-id registered :access-denied))]
        (when-not location
          (throw (ex-info "Destino recusado depois da decisão" {::undo true})))
        {:outcome :redirect :location location}))))

(defn decide!
  "Decide o pedido: decision é \"allow\" ou \"deny\". O Location só é devolvido depois do commit. Uma aprovação sobre
  apresentação desatualizada devolve {:outcome :consent-changed}, já confirmado e sem código: a rota volta a show!.
  Sessão trocada ou vencida, acesso revogado, prova usada e qualquer outra recusa são locais. Sem destino válido a
  decisão é desfeita e o retorno é {:outcome :local :reason :destination}."
  [ds origin realm-id browser decision]
  (if-not (#{"allow" "deny"} decision)
    local
    (let [browser (select-keys browser [:intent-id :cookie :proof :session])
          code (when (= "allow" decision) (secret))]
      (try
        (jdbc/with-transaction [tx ds {:isolation :read-committed}]
          (auth/lock-realm! tx realm-id)
          (decided-location tx origin realm-id browser code))
        (catch clojure.lang.ExceptionInfo exception
          (if (::undo (ex-data exception))
            (refusal :destination)
            (throw exception)))))))
