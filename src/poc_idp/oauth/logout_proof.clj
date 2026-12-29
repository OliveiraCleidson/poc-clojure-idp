(ns poc-idp.oauth.logout-proof
  "Prova curta da confirmação do logout iniciado pelo RP (OAuth-14): HMAC-SHA-256 com chave dedicada sobre o emissor, a
  sessão exata, o CSRF e o segundo de emissão dado pelo banco. Funções puras: não leem ambiente, relógio nem banco, e
  não guardam nem registram nada. O prazo é decidido por quem exclui a sessão, com a hora do banco.

  context é {:public-origin texto :realm-id UUID :session-token texto :csrf texto}. public-origin é a origem confiável
  da configuração, nunca algo do pedido."
  (:require [poc-idp.oauth.request :as request])
  (:import [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Base64]
           [javax.crypto Mac]
           [javax.crypto.spec SecretKeySpec]))

(def ^:private algorithm "HmacSHA256")

;; 32 bytes em base64url sem padding, a forma em que o servidor gera o token de sessão e o CSRF.
(def ^:private opaque-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

(def ^:private proof-pattern #"v1\.(0|[1-9][0-9]{0,18})\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

;; "v1.", até 19 dígitos, "." e os 43 caracteres do MAC.
(def ^:private max-proof-chars 66)

(defn proof-key
  "Chave dedicada a partir do texto de IDP_LOGOUT_PROOF_KEY. nil, a variável ausente, devolve nil: recurso desligado.
  Texto presente tem de ser o Base64 padrão canônico, com padding, dos 32 bytes aleatórios fornecidos pelo operador. A
  falha não leva o valor nem a causa."
  [encoded]
  (when (some? encoded)
    (let [decoded (when (string? encoded)
                    (try (.decode (Base64/getDecoder) ^String encoded)
                         (catch IllegalArgumentException _ nil)))]
      (when-not (and decoded
                     (= 32 (alength ^bytes decoded))
                     (= encoded (.encodeToString (Base64/getEncoder) decoded)))
        (throw (ex-info "IDP_LOGOUT_PROOF_KEY inválida" {:code :configuration})))
      (SecretKeySpec. decoded algorithm))))

(defn- issuer-of
  "O emissor canônico do context. Sem chave ou sem emissor não há prova: é falha técnica, não divergência."
  [mac-key {:keys [public-origin realm-id]}]
  (or (when (instance? SecretKeySpec mac-key)
        (request/issuer public-origin realm-id))
      (throw (ex-info "Prova de logout indisponível" {:code :logout-proof-unavailable}))))

(defn- opaque? [value]
  (and (string? value) (some? (re-matches opaque-pattern value))))

(defn- bindable? [{:keys [session-token csrf]}]
  (and (opaque? session-token) (opaque? csrf)))

(defn- proof
  "Nenhum campo pode conter o NUL que os separa: o emissor passou por request/issuer, o token e o CSRF são base64url e o
  segundo é decimal."
  ^String [^SecretKeySpec mac-key issuer {:keys [session-token csrf]} issued-at]
  (let [mac (doto (Mac/getInstance algorithm)
              (.init mac-key))
        framed (str "poc-idp\u0000rp-logout\u0000v1\u0000end-sso\u0000" issuer "\u0000" session-token
                    "\u0000" csrf "\u0000" issued-at)]
    (str "v1." issued-at "."
         (.encodeToString (.withoutPadding (Base64/getUrlEncoder))
                          (.doFinal mac (.getBytes framed StandardCharsets/UTF_8))))))

(defn issue-proof
  "A prova v1.<segundo>.<MAC> para o context. issued-at é o segundo dado pelo banco, inteiro não negativo. Entrada
  malformada lança :logout-proof-input; sem chave ou emissor, :logout-proof-unavailable."
  [mac-key context issued-at]
  (let [issuer (issuer-of mac-key context)]
    (when-not (and (bindable? context) (int? issued-at) (not (neg? issued-at)))
      (throw (ex-info "Entrada inválida para a prova de logout" {:code :logout-proof-input})))
    (proof mac-key issuer context issued-at)))

(defn verify-proof
  "O segundo de emissão de uma prova autêntica para o context, ou nil quando a prova, o token ou o CSRF são malformados
  ou não conferem. Não julga o prazo. Falta de chave ou de emissor e falha da JCA lançam: nada disso é confirmação."
  [mac-key context candidate]
  (let [issuer (issuer-of mac-key context)]
    (when (and (bindable? context) (string? candidate) (<= (count candidate) max-proof-chars))
      (when-let [[_ digits] (re-matches proof-pattern candidate)]
        (when-let [issued-at (parse-long digits)]
          (when (MessageDigest/isEqual (.getBytes (proof mac-key issuer context issued-at) StandardCharsets/UTF_8)
                                       (.getBytes ^String candidate StandardCharsets/UTF_8))
            issued-at))))))
