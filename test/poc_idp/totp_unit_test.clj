(ns poc-idp.totp-unit-test
  (:require [clojure.test :refer [deftest is]]
            [poc-idp.totp :as totp])
  (:import [java.util Arrays UUID Base64]))

(defn- sample-bytes [n seed]
  (let [out (byte-array n)]
    (dotimes [i n] (aset-byte out i (unchecked-byte (mod (+ seed i) 256)))) out))

(defn- uuid [n] (UUID/fromString (format "00000000-0000-0000-0000-%012d" n)))

(deftest rfc6238-sha256-vectors
  (let [key (.getBytes "12345678901234567890123456789012" "US-ASCII")]
    (doseq [[seconds expected] [[59 "46119246"] [1111111109 "68084774"]
                                [1111111111 "67062674"] [1234567890 "91819424"]
                                [2000000000 "90698825"] [20000000000 "77737706"]]]
      (is (= expected (totp/totp-code key (quot seconds 30)))))))

(deftest verify-current-previous-format-and-time
  (let [key (sample-bytes 32 3) now 30000]
    (is (= 1 (totp/verify-code key (totp/totp-code key 1) now)))
    (is (= 0 (totp/verify-code key (totp/totp-code key 0) now)))
    (is (nil? (totp/verify-code key (totp/totp-code key 2) now)))
    (is (nil? (totp/verify-code nil "12345678" now)))
    (is (nil? (totp/verify-code (sample-bytes 31 0) "12345678" now)))
    (is (nil? (totp/verify-code key "1234567x" now)))
    (is (nil? (totp/verify-code key "1234567" now)))
    (is (nil? (totp/verify-code key "12345678" -1)))))

(deftest base32-and-secret-encryption-binding
  (let [key (sample-bytes 32 11) secret (sample-bytes 32 99)
        realm (uuid 1) account (uuid 2) credential (uuid 3)
        encrypted (totp/encrypt-secret key realm account credential secret)
        damaged (update encrypted :ciphertext (fn [^bytes value]
                                                (let [copy (aclone value)]
                                                  (aset-byte copy 0 (unchecked-byte (bit-xor 1 (aget copy 0))))
                                                  copy)))]
    (is (= "MZXW6" (totp/base32 (.getBytes "foo" "US-ASCII"))))
    (is (true? (Arrays/equals secret ^bytes (totp/decrypt-secret key realm account credential encrypted))))
    (is (nil? (totp/decrypt-secret key realm (uuid 4) credential encrypted)))
    (is (nil? (totp/decrypt-secret key realm account (uuid 4) encrypted)))
    (is (nil? (totp/decrypt-secret (sample-bytes 32 12) realm account credential encrypted)))
    (is (nil? (totp/decrypt-secret key realm account credential damaged)))
    (is (nil? (totp/decrypt-secret key realm account credential nil)))
    (is (nil? (totp/decrypt-secret key realm account credential (dissoc encrypted :nonce))))
    (is (nil? (totp/decrypt-secret key realm account credential (assoc encrypted :version 2))))
    (is (nil? (totp/decrypt-secret key realm account credential (assoc encrypted :nonce (byte-array 11)))))
    (is (nil? (totp/decrypt-secret key realm account credential (assoc encrypted :ciphertext (byte-array 47)))))
    (is (thrown? IllegalArgumentException (totp/encrypt-secret key "not-uuid" account credential secret)))))

(deftest recovery-codes-have-canonical-independent-digests
  (let [{:keys [codes digests]} (totp/new-recovery-codes)]
    (is (= 8 (count codes)))
    (is (= 8 (count (set codes))))
    (is (every? #(= 32 (alength ^bytes %)) digests))
    (is (every? #(= 16 (alength (.decode (Base64/getUrlDecoder) ^String %))) codes))
    (is (every? true? (map (fn [code digest]
                             (Arrays/equals ^bytes digest ^bytes (totp/recovery-code-digest code))) codes digests)))
    (is (nil? (totp/recovery-code-digest "bad")))
    (is (nil? (totp/recovery-code-digest "AAAAAAAAAAAAAAAAAAAAAA==")))))
