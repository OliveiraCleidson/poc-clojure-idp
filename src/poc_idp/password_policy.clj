(ns poc-idp.password-policy
  (:require [poc-idp.credential :as credential]))

(def minimum-code-points 15)

(def ^:private common-passwords
  (mapv #(.toCharArray ^String %)
        ["Password1234567" "WelcomeToOurApp2026" "ChangeMePlease2026"
         "CorrectHorseBattery1" "LetMeInPlease12345" "AdminPassword2026!"
         "CompanyName2026!!" "SummerVacation2026" "iloveyouforever123"
         "qwertyuiopasdfgh" "1qaz2wsx3edc4rfv" "aaaaaaaaaaaaaaa"
         "111111111111111" "123456789012345" "senhaMuitoComum123"
         "PasswordPassword1"]))

(defn valid? [^chars password]
  (and password
       (>= (credential/code-point-count password) minimum-code-points)
       (not-any? #(credential/same-common-value? password %) common-passwords)))

(defn require-valid! [^chars password]
  (when-not (valid? password)
    (throw (ex-info "Senha recusada pela política" {:code :password-policy})))
  password)
