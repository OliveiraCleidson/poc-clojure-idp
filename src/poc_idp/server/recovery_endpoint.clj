(ns poc-idp.server.recovery-endpoint
  "Recuperação de senha sem sessão: o pedido do código e a senha nova a partir dele."
  (:require [poc-idp.auth :as auth]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.realm-request :as realm-request])
  (:import [java.util UUID]))

(defn- recovery-post
  "Pedido anônimo de recuperação. A resposta é a mesma para conta ativa, ausente, suspensa ou limitada."
  [ds realm-id realm-name params]
  (let [email (get params "email")]
    (if-not (and (string? email) (auth/valid-email? email))
      (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
      (do (auth/request-recovery! ds realm-id email)
          (assoc (pages/html (str "<main><h1>" (pages/escape-html realm-name)
                                  "</h1><p>Se houver uma conta ativa para este e-mail, um código de recuperação pode ser enviado. "
                                  "Se ele não chegar em alguns minutos, tente pedir de novo mais tarde.</p>"
                                  "<a href=\"login\">Voltar ao login</a></main>"))
                 :status 202)))))

(def ^:private recovery-refusals
  {:password-policy [400 "A nova senha deve ter ao menos 15 caracteres Unicode e não pode ser comum."]
   :invalid-password [400 "Informe o código e a senha nova."]
   :recovery-refused [403 "Código inválido ou expirado."]})

(defn- recovery-consume-post
  "Senha nova a partir do código. Não cria sessão nem toca nos cookies de sessão do navegador."
  [ds realm-id realm-name base params correlation]
  (let [code (get params "code")
        new-password (get params "new_password")]
    (if-not (and (string? code) (string? new-password))
      (pages/error-page 400 realm-name "A solicitação contém campos inválidos.")
      (try
        (auth/recover-password! ds realm-id code (.toCharArray ^String new-password) correlation)
        {:status 303 :headers {"location" (str base "login") "cache-control" "no-store"} :body ""}
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status message] (recovery-refusals (:code (ex-data exception)))]
            (pages/error-page status realm-name message)
            (throw exception)))))))

(defn handle
  "Ações de recuperação do realm; id é o texto do caminho e correlation, o do UUID do pedido."
  [{:keys [ds] :as deps} request correlation id action]
  (realm-request/with-realm-form
    deps request id
    (fn [{:keys [realm realm-name base params origin-ok csrf-ok method]}]
      (cond
        (and (= :post method) (= "recovery" action))
        (if (and origin-ok csrf-ok)
          (recovery-post ds (:id realm) realm-name params)
          (pages/error-page 403 realm-name "A solicitação não pôde ser validada."))
        (and (= :post method) (= "recovery-consume" action))
        (if (and origin-ok csrf-ok)
          (recovery-consume-post ds (:id realm) realm-name base params (UUID/fromString correlation))
          (pages/error-page 403 realm-name "A solicitação não pôde ser validada."))
        :else (pages/error-page 404 realm-name "Página não encontrada.")))))
