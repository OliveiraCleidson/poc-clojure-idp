(ns poc-idp.server.invitation-endpoint
  "Aceite de convite pela conta da sessão."
  (:require [poc-idp.auth :as auth]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.realm-request :as realm-request])
  (:import [java.util UUID]))

(def ^:private invitation-refusals
  {:session-invalid [401 "unauthenticated"]
   :invalid-invitation [404 "not_found"]})

(defn handle
  "Aceite de convite. A conta vem do cookie de sessão do realm da URL e a aplicação, do convite."
  [{:keys [ds origin same-origin?]} request correlation id invitation]
  (let [realm (realm-request/realm-row ds id)]
    (cond
      (or (not realm) (not= :post (:request-method request))) (pages/api-error 404 "not_found")
      (not (cookies/trusted-mutation? same-origin? origin request (:id realm))) (pages/api-error 403 "request_rejected")
      :else
      (try
        (pages/json-response 200 (auth/accept-invite! ds (:id realm) (cookies/cookie request (str "idp_session_" (:id realm)))
                                                      invitation (UUID/fromString correlation)))
        (catch clojure.lang.ExceptionInfo exception
          (if-let [[status code] (invitation-refusals (:code (ex-data exception)))]
            (pages/api-error status code)
            (throw exception)))))))
