(ns poc-idp.server.admin-endpoint
  "API JSON do administrador delegado."
  (:require [clojure.string :as str]
            [poc-idp.auth :as auth]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.server.input :as input]
            [poc-idp.server.pages :as pages]
            [poc-idp.server.realm-request :as realm-request])
  (:import [java.util UUID]))

(def ^:private default-page-size 20)

(def ^:private max-page-size 100)

;; Conta ausente, de outro realm ou administrativa saem pela mesma entrada :not-found.
(def ^:private delegated-refusals
  {:session-invalid [401 "unauthenticated"]
   :not-administrator [403 "forbidden"]
   :protected [403 "protected_by_operator"]
   :not-found [404 "not_found"]})

(defn- page-params
  "Lê q, limit e offset escalares, limitando a página ao teto; nil quando inválido."
  [params]
  (let [integer (fn [value default]
                  (cond (nil? value) default
                        (and (string? value) (re-matches #"[0-9]{1,9}" value)) (Long/parseLong value)))
        limit (integer (get params "limit") default-page-size)
        offset (integer (get params "offset") 0)
        search (get params "q" "")]
    (when (and limit offset (pos? limit) (string? search) (<= (count search) 254))
      {:search (input/lower-root (str/trim search)) :limit (min limit max-page-size) :offset offset})))

(defn handle
  "API JSON do administrador delegado. A identidade vem somente do cookie de sessão do realm da URL."
  [{:keys [ds origin same-origin?]} request correlation id target action]
  (let [realm (realm-request/realm-row ds id)]
    (cond
      (or (not realm) (not= (:request-method request) (if action :post :get)))
      (pages/smithy-error 404 "not_found")

      (and action (not (cookies/trusted-mutation? same-origin? origin request (:id realm))))
      (pages/smithy-error 403 "request_rejected")

      :else
      (let [realm-id (:id realm)
            token (cookies/cookie request (str "idp_session_" realm-id))]
        (try
          (cond
            action (pages/json-response 200 (auth/delegated-write! ds realm-id token target action (UUID/fromString correlation)))
            target (pages/json-response 200 {:user (auth/delegated-get ds realm-id token target)})
            :else (if-let [page (page-params (:query-params request))]
                    (pages/json-response 200 (auth/delegated-list ds realm-id token page))
                    (pages/smithy-error 400 "invalid_request")))
          (catch clojure.lang.ExceptionInfo exception
            (if-let [[status code] (delegated-refusals (:code (ex-data exception)))]
              (pages/smithy-error status code)
              (throw exception))))))))
