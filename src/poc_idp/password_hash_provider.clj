(ns poc-idp.password-hash-provider
  (:require [poc-idp.credential :as credential])
  (:import [de.mkammerer.argon2 Argon2Factory Argon2Factory$Argon2Types]
           [java.util.concurrent Semaphore TimeUnit]))

(def ^:private parameters {:version 19 :iterations 3 :memory-kib 65536 :parallelism 1})
(def ^:private hash-slots (Semaphore. 2))
(def ^:private slot-timeout-ms 250)

(defn- argon [] (Argon2Factory/create Argon2Factory$Argon2Types/ARGON2id))

(defn- acquire! []
  (when-not (.tryAcquire hash-slots slot-timeout-ms TimeUnit/MILLISECONDS)
    (throw (ex-info "Serviço de autenticação ocupado" {:code :authentication-overloaded}))))

(defn hash-password [^chars password]
  (try
    (acquire!)
    (try
      (let [hasher (argon)]
        (.hash hasher (:iterations parameters) (:memory-kib parameters)
               (:parallelism parameters) password))
      (finally (.release hash-slots)))
    (finally (credential/wipe! password))))

(defn- encoded-parameters [encoded]
  (when-let [[_ version memory iterations parallelism]
             (and (string? encoded)
                  (re-matches #"\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$[^$]+\$[^$]+" encoded))]
    {:version (Long/parseLong version)
     :memory-kib (Long/parseLong memory)
     :iterations (Long/parseLong iterations)
     :parallelism (Long/parseLong parallelism)}))

(defn needs-rehash? [encoded desired]
  (let [stored (encoded-parameters encoded)]
    (and stored
         (map? desired)
         (= 19 (:version desired))
         (every? #(and (integer? %) (pos? %))
                 (map desired [:version :memory-kib :iterations :parallelism]))
         (<= (:version stored) (:version desired))
         (<= (:memory-kib stored) (:memory-kib desired))
         (<= (:iterations stored) (:iterations desired))
         (<= (:parallelism stored) (:parallelism desired))
         (or (< (:version stored) (:version desired))
             (< (:memory-kib stored) (:memory-kib desired))
             (< (:iterations stored) (:iterations desired))
             (< (:parallelism stored) (:parallelism desired))))))

(defn verify-result
  "Returns validity and, only for a valid old hash, an internal conditional update candidate."
  ([encoded password] (verify-result encoded password false))
  ([encoded ^chars password rehash?]
   (try
     (let [valid? (do
                    (acquire!)
                    (try
                      (let [hasher (argon)]
                        (if encoded
                          (.verify hasher encoded password)
                          (do (.hash hasher (:iterations parameters) (:memory-kib parameters)
                                     (:parallelism parameters) password)
                              false)))
                      (finally (.release hash-slots))))]
       (if (and rehash? valid? (needs-rehash? encoded parameters))
         (try
           (acquire!)
           (try
             {:valid? true
              :verified-password-hash encoded
              :password-hash-update (let [hasher (argon)]
                                      (.hash hasher (:iterations parameters) (:memory-kib parameters)
                                             (:parallelism parameters) password))}
             (finally (.release hash-slots)))
           (catch clojure.lang.ExceptionInfo exception
             (if (= :authentication-overloaded (:code (ex-data exception)))
               {:valid? true}
               (throw exception))))
         {:valid? (boolean valid?)}))
     (finally (credential/wipe! password)))))
