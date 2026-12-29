(ns poc-idp.totp
  "RFC 6238 TOTP and bound AES-GCM storage helpers. No clock or mutable local replay state."
  (:import [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest SecureRandom]
           [javax.crypto Cipher Mac]
           [javax.crypto.spec GCMParameterSpec SecretKeySpec]
           [java.util Base64 Locale UUID]))

(def ^:private random (SecureRandom.))
(def ^:private period-seconds 30)
(def ^:private format-version 1)
(def ^:private alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

(defn new-secret []
  (let [out (byte-array 32)] (.nextBytes random out) out))

(defn base32
  "RFC 4648 Base32, uppercase and unpadded, for enrollment display only."
  [^bytes input]
  (let [n (alength input)]
    (loop [i 0, buffer 0, bits 0, out (StringBuilder.)]
      (if (< i n)
        (let [buffer (bit-or (bit-shift-left buffer 8) (bit-and 0xff (aget input i)))
              bits (+ bits 8)
              take-bits (quot bits 5)
              remaining (- bits (* take-bits 5))]
          (dotimes [j take-bits]
            (.append out (.charAt alphabet (bit-and 31 (unsigned-bit-shift-right buffer (- bits (* (inc j) 5)))))))
          (recur (inc i) (bit-and buffer (dec (bit-shift-left 1 remaining))) remaining out))
        (do (when (pos? bits)
              (.append out (.charAt alphabet (bit-and 31 (bit-shift-left buffer (- 5 bits))))))
            (.toString out))))))

(defn- byte-array? [value] (instance? (Class/forName "[B") value))

(defn totp-code
  "Eight ASCII digits for an explicit nonnegative RFC 6238 step."
  [^bytes secret step]
  (when-not (and (byte-array? secret) (= 32 (alength ^bytes secret))
                 (integer? step) (<= 0 step Long/MAX_VALUE))
    (throw (IllegalArgumentException. "invalid TOTP input")))
  (let [mac (doto (Mac/getInstance "HmacSHA256")
              (.init (SecretKeySpec. secret "HmacSHA256")))
        hash (.doFinal mac (.array (doto (ByteBuffer/allocate 8) (.putLong (long step)))))
        offset (bit-and 0x0f (aget hash (dec (alength hash))))
        binary (bit-and 0x7fffffff
                        (bit-or (bit-shift-left (bit-and 0xff (aget hash offset)) 24)
                                (bit-shift-left (bit-and 0xff (aget hash (+ offset 1))) 16)
                                (bit-shift-left (bit-and 0xff (aget hash (+ offset 2))) 8)
                                (bit-and 0xff (aget hash (+ offset 3)))))
        value (mod binary 100000000)]
    (String/format Locale/ROOT "%08d" (to-array [(long value)]))))

(defn verify-code
  "Returns the matched step (current, then previous) or nil. now-ms is injected UTC epoch millis."
  [secret code now-ms]
  (when (and (byte-array? secret) (= 32 (alength ^bytes secret))
             (string? code) (re-matches #"[0-9]{8}" code)
             (integer? now-ms) (<= 0 now-ms Long/MAX_VALUE))
    (let [step (quot (long now-ms) (* period-seconds 1000))
          candidate (fn [s] (MessageDigest/isEqual (.getBytes ^String code StandardCharsets/US_ASCII)
                                                   (.getBytes ^String (totp-code secret s) StandardCharsets/US_ASCII)))]
      (cond (candidate step) step
            (and (pos? step) (candidate (dec step))) (dec step)
            :else nil))))

(defn- aad [realm account credential]
  (when-not (every? #(instance? UUID %) [realm account credential])
    (throw (IllegalArgumentException. "invalid credential binding")))
  (.getBytes (str "poc-idp:totp:v1\n" realm "\n" account "\n" credential) StandardCharsets/UTF_8))

(defn encrypt-secret
  "Returns {:version 1 :nonce bytes :ciphertext bytes}; key is an externally supplied 32-byte key."
  [^bytes key realm account credential ^bytes secret]
  (when-not (and (byte-array? key) (= 32 (alength ^bytes key))
                 (byte-array? secret) (= 32 (alength ^bytes secret)))
    (throw (IllegalArgumentException. "invalid encryption input")))
  (let [nonce (byte-array 12)]
    (.nextBytes random nonce)
    (let [cipher (doto (Cipher/getInstance "AES/GCM/NoPadding")
                   (.init Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. 128 nonce))
                   (.updateAAD (aad realm account credential)))]
      {:version format-version :nonce nonce :ciphertext (.doFinal cipher secret)})))

(defn decrypt-secret
  "Returns secret bytes or nil for malformed, altered, wrong-key, or wrong-binding input."
  [key realm account credential encrypted]
  (let [{:keys [version nonce ciphertext]} encrypted]
    (when (and (map? encrypted) (= #{:version :nonce :ciphertext} (set (keys encrypted)))
               (= format-version version) (byte-array? key) (= 32 (alength ^bytes key))
               (every? #(instance? UUID %) [realm account credential])
               (byte-array? nonce) (= 12 (alength ^bytes nonce))
               (byte-array? ciphertext) (= 48 (alength ^bytes ciphertext)))
      (try
        (let [cipher (doto (Cipher/getInstance "AES/GCM/NoPadding")
                       (.init Cipher/DECRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. 128 nonce))
                       (.updateAAD (aad realm account credential)))]
          (.doFinal cipher ciphertext))
        (catch javax.crypto.AEADBadTagException _ nil)))))

(declare recovery-code-digest)

(defn new-recovery-codes
  "Returns eight independent 128-bit Base64URL codes and SHA-256 byte digests for one-time storage."
  []
  (let [codes (repeatedly 8 #(let [bytes (byte-array 16)] (.nextBytes random bytes)
                                  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bytes)))]
    {:codes (vec codes)
     :digests (mapv recovery-code-digest codes)}))

(defn recovery-code-digest
  "Returns SHA-256 bytes for canonical unpadded Base64URL encoding of exactly 16 random bytes, or nil."
  [code]
  (when (and (string? code) (re-matches #"[A-Za-z0-9_-]{22}" code))
    (try
      (let [decoded (.decode (Base64/getUrlDecoder) ^String code)]
        (when (and (= 16 (alength decoded))
                   (= code (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) decoded)))
          (.digest (MessageDigest/getInstance "SHA-256") (.getBytes ^String code StandardCharsets/US_ASCII))))
      (catch IllegalArgumentException _ nil))))
