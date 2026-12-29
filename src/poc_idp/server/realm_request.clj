(ns poc-idp.server.realm-request
  "O realm do caminho e o que os formulários dele leem antes de decidir."
  (:require [poc-idp.realms :as realms]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages]))

(defn realm-row [ds id]
  (when-let [uuid (parse-uuid id)]
    (realms/find-by-id ds uuid)))

(defn with-realm-form
  "Chama (respond contexto) num realm ativo. Sem o realm é 404 e, inativo, 403, antes de o método ou a ação serem
  olhados. :csrf é o do cookie ou um novo; :csrf-cookie-value fica nil quando o navegador não trouxe um."
  [{:keys [ds origin same-origin?]} request id respond]
  (if-let [realm (realm-row ds id)]
    (let [id (str (:id realm))
          csrf-name (str "idp_csrf_" id)
          csrf-cookie-value (input/present (cookies/cookie request csrf-name))
          csrf (or csrf-cookie-value (cookies/new-token))
          params (or (:form-params request) {})
          context {:realm realm
                   :id id
                   :realm-name (:display_name realm)
                   :base (str "/realms/" id "/")
                   :csrf-name csrf-name
                   :session-name (str "idp_session_" id)
                   :csrf-cookie-value csrf-cookie-value
                   :csrf csrf
                   :params params
                   :origin-ok (same-origin? origin (input/header request "origin"))
                   :csrf-ok (input/constant-equal? csrf (get params "csrf"))
                   :method (:request-method request)}]
      (if-not (:active realm)
        (pages/error-page 403 (:realm-name context) "Este realm está inativo.")
        (respond context)))
    (pages/error-page 404 "IdP" "Realm não encontrado.")))
