(ns poc-idp.installation
  (:require [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs]
            [poc-idp.realms :as realms])
  (:import [java.util UUID]))

(defn- uuid [value]
  (if (instance? UUID value) value (realms/parse-id value)))

(defn- change! [ds action master realm application client redirect target]
  (let [master (when master (uuid master))
        realm (when realm (uuid realm))
        application (when application (uuid application))
        client (when client (uuid client))
        target (when target (uuid target))
        correlation (UUID/randomUUID)
        row (jdbc/execute-one! ds
                               ["SELECT change_status AS status, result_master_id AS master_id, result_administrator_user_id AS administrator_user_id, mandate_changed AS changed FROM idp_installation.change_mandate(?, ?, ?, ?, ?, ?, ?, ?)"
                                action master realm application client redirect target correlation]
                               {:builder-fn rs/as-unqualified-lower-maps})]
    (when-not (= "applied" (:status row))
      (throw (ex-info "Mandato de instalação recusado" {:code :installation-rejected})))
    {:master_id (:master_id row)
     :administrator_user_id (:administrator_user_id row)
     :changed (:changed row)
     :correlation correlation}))

(defn initialize! [ds realm application client redirect target]
  (change! ds "initialize" (UUID/randomUUID) realm application client redirect target))

(defn revoke! [ds master]
  (change! ds "revoke" master nil nil nil nil nil))

(defn recover! [ds master target]
  (change! ds "recover" master nil nil nil nil target))
