(ns poc-idp.user-contract
  "Leitor de exemplo do JSON de `user get` e `user suspend`, compartilhado por unidade e integração.
  Recebe a linha publicada, lê só os campos que usa e não depende do produto nem de banco."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]))

(defn- field [envelope path valid?]
  (let [value (get-in envelope path)
        label (str/join "." path)]
    (when-not (and (some? value) (valid? value))
      (throw (ex-info (str "Campo de contrato ausente ou inválido: " label) {:field label})))
    value))

(defn- success [line]
  (let [envelope (json/read-str line)]
    (field envelope ["ok"] true?)
    envelope))

(defn read-get [line]
  (let [envelope (success line)
        active (field envelope ["data" "active"] boolean?)]
    {:ok true
     :decision (if active :suspend :nothing-to-do)
     :realm (field envelope ["data" "realm_id"] string?)
     :user (field envelope ["data" "id"] string?)
     :active active}))

(defn read-suspend [line]
  (let [envelope (success line)
        active (field envelope ["data" "user" "active"] boolean?)
        changed (field envelope ["data" "changed"] boolean?)]
    {:ok true
     :decision (cond active :still-active
                     changed :suspended-now
                     :else :already-suspended)
     :realm (field envelope ["data" "realm_id"] string?)
     :user (field envelope ["data" "user" "id"] string?)
     :active active
     :changed changed
     :sessions-revoked (field envelope ["data" "sessions_revoked"] nat-int?)
     :event (field envelope ["data" "event_id"] string?)
     :correlation (field envelope ["data" "correlation"] string?)}))

(defn contract-failure
  "Relê uma variante serializada e devolve [campo diagnóstico] quando o leitor a recusa."
  [reader envelope]
  (try (reader (json/write-str envelope))
       nil
       (catch clojure.lang.ExceptionInfo exception
         [(:field (ex-data exception)) (ex-message exception)])))
