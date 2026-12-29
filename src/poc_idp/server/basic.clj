(ns poc-idp.server.basic
  "Leitura das credenciais Basic de cliente e de instância de API: só o UUID e o SHA-256 do segredo saem daqui."
  (:import [java.net URLDecoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Base64 UUID]))

(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

;; Cada parte das credenciais Basic vem em application/x-www-form-urlencoded: ASCII visível, com todo "%" seguido de
;; dois hexadecimais, porque o URLDecoder aceitaria "%+1".
(def ^:private form-encoded-pattern #"(?:[!-$&-~]|%[0-9A-Fa-f]{2})+")

;; O segredo emitido: 32 bytes em base64url sem padding, 43 caracteres, o último com os dois bits baixos em zero.
(def ^:private secret-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

(defn client-uuid
  "O UUID canônico em minúsculas, ou nil."
  [value]
  (when (and value (re-matches uuid-pattern value))
    (UUID/fromString value)))

(defn- form-decoded
  "O componente decodificado, ou nil. size é o tamanho aceito depois de decodificar: em percent-encoding integral são
  até três caracteres por um. O que passa disso não chega à expressão regular, que empilha um quadro por caractere."
  [^String part size]
  (when (and (<= (count part) (* 3 size)) (re-matches form-encoded-pattern part))
    (URLDecoder/decode part StandardCharsets/ISO_8859_1)))

(defn basic-client
  "{:client-id uuid :secret-hash bytes} das credenciais Basic, ou nil se não forem o base64 de um UUID e de um segredo
  na forma emitida. Do segredo só sai o SHA-256 do texto ASCII."
  [token68]
  (try
    (let [pair (String. (.decode (Base64/getDecoder) ^String token68) StandardCharsets/ISO_8859_1)
          [_ user password] (re-matches #"([^:]*):([^:]*)" pair)
          ;; UUID canônico: 36 caracteres. Segredo emitido: 43.
          client-id (some-> user (form-decoded 36) client-uuid)
          secret (some-> password (form-decoded 43))]
      (when (and client-id secret (re-matches secret-pattern secret))
        {:client-id client-id
         :secret-hash (.digest (MessageDigest/getInstance "SHA-256")
                               (.getBytes ^String secret StandardCharsets/US_ASCII))}))
    ;; Fora do alfabeto base64.
    (catch IllegalArgumentException _ nil)))
