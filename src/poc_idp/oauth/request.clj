(ns poc-idp.oauth.request
  "Borda do pedido de autorização com código e PKCE (OAuth-02, OAuth-03): funções puras sobre o texto recebido e sobre
  as linhas que o chamador já buscou. Nada consulta banco, busca URI ou chave, nem monta resposta HTTP.

  A query é lida uma vez (read-request) e avaliada contra o cliente resolvido (evaluate). Só há Location depois que a
  redirect_uri confere, texto a texto, com o cadastro, e com emissor válido: todo Location leva o iss (RFC 9207). Antes
  disso a recusa é local e não diz o motivo."
  (:require [clojure.string :as str]
            [poc-idp.clients :as clients]
            [poc-idp.resources :as resources])
  (:import [com.nimbusds.oauth2.sdk AuthorizationRequest]
           [com.nimbusds.oauth2.sdk.client RedirectURIValidator]
           [com.nimbusds.oauth2.sdk.pkce CodeChallenge CodeChallengeMethod CodeVerifier]
           [com.nimbusds.openid.connect.sdk AuthenticationRequest]
           [java.net URI URLDecoder URLEncoder]
           [java.nio ByteBuffer]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util UUID]))

(def ^:private max-query-chars 8192)
(def ^:private max-uri-chars 2048)
(def ^:private max-scope-chars 2048)

;; Só estes nomes chegam ao SDK.
(def ^:private profile-parameters
  ["response_type" "client_id" "redirect_uri" "state" "resource" "scope" "nonce" "code_challenge" "code_challenge_method"])

;; Controles conhecidos que mudariam o fluxo: ignorá-los quebraria o que o cliente espera.
(def ^:private unsupported-controls
  ["request" "request_uri" "registration" "prompt" "max_age" "id_token_hint" "claims" "claims_locales" "acr_values"
   "authorization_details" "dpop_jkt" "trust_chain"])

;; O que sai da leitura. response_mode e include_granted_scopes têm um valor neutro aceito.
(def ^:private known-parameters
  (into (conj profile-parameters "response_mode" "include_granted_scopes") unsupported-controls))

;; Nomes que a resposta acrescenta à redirect_uri (RFC 6749 §4.1.2, RFC 9207, JARM).
(def ^:private response-parameters #{"code" "state" "iss" "error" "error_description" "error_uri" "response"})

(def ^:private error-codes
  {:invalid-request "invalid_request"
   :unsupported-response-type "unsupported_response_type"
   :invalid-scope "invalid_scope"
   :invalid-target "invalid_target"
   :access-denied "access_denied"})

(def ^:private uuid-pattern #"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
(def ^:private userinfo-audience-pattern
  #"https://userinfo\.invalid/realms/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
;; 32 bytes em base64url sem padding: 43 caracteres, o último com os dois bits baixos em zero.
(def ^:private challenge-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
;; code_verifier (RFC 7636 §4.1): só caracteres não reservados.
(def ^:private verifier-pattern #"[A-Za-z0-9._~-]{43,128}")
(def ^:private state-pattern #"[ -~]{1,1024}")
(def ^:private nonce-pattern #"[ -~]{1,512}")
;; VSCHAR (RFC 6749, apêndice A.11). Quem gera o código decide o tamanho.
(def ^:private code-pattern #"[ -~]+")

(def ^:private local {:outcome :local})

(defn- matches? [pattern value]
  (and (string? value) (some? (re-matches pattern value))))

(defn- within? [limit value]
  (and (string? value) (<= (count value) limit)))

(defn- visible? [pattern value]
  (and (matches? pattern value) (not (str/blank? value))))

(defn- valid? [validator value]
  (try (validator value)
       true
       (catch clojure.lang.ExceptionInfo _ false)))

;; --- leitura da query -------------------------------------------------------

(defn- decode
  "Desfaz o percent-encoding de um trecho ASCII. Em ISO-8859-1 cada byte vira um caractere, sem perda; o UTF-8 é
  decodificado à parte porque o CharsetDecoder falha em byte malformado, em vez de trocá-lo por U+FFFD."
  [^String part]
  (let [octets (.getBytes (URLDecoder/decode part StandardCharsets/ISO_8859_1) StandardCharsets/ISO_8859_1)]
    (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap octets)))))

(defn- decoded-pairs
  "Pares decodificados, com as repetições; nil se o texto não tiver forma de query ou passar de limit caracteres."
  ([query]
   (decoded-pairs query max-query-chars))
  ([query limit]
   ;; ASCII visível, sem \"#\", e todo \"%\" seguido de dois hexadecimais: o URLDecoder aceitaria \"%+1\".
   (when (and (within? limit query)
              (not (re-find #"[^!-~]|#|%(?![0-9A-Fa-f]{2})" query)))
     (mapv (fn [part]
             (let [[name value] (str/split part #"=" 2)]
               [(decode name) (decode (or value ""))]))
           (remove #{""} (str/split query #"&"))))))

(defn- by-name
  "Mapa nome→valor, com os vazios; nil com nome repetido, conferido já decodificado e antes de reduzir."
  [pairs]
  (when (and pairs (or (empty? pairs) (apply distinct? (map first pairs))))
    (into {} pairs)))

(defn- parameters
  "by-name sem os parâmetros sem valor, que valem como omitidos (RFC 6749 §3.1)."
  [pairs]
  (some->> (by-name pairs) (into {} (remove (comp empty? second)))))

(defn read-request
  "Primeiro passo, sem cadastro: decodifica o :query-string cru do Ring uma única vez. Devolve
  {:client-id UUID :params {nome valor}}, só com os nomes conhecidos, para o chamador buscar o cliente por
  realm e client_id; ou nil, recusa local, quando a query é ambígua, malformada ou não identifica o cliente."
  [query-string]
  (try
    (let [params (parameters (decoded-pairs query-string))
          client-id (get params "client_id")]
      (when (matches? uuid-pattern client-id)
        {:client-id (UUID/fromString client-id)
         :params (select-keys params known-parameters)}))
    ;; A exceção do decodificador pode citar o texto recebido.
    (catch Exception _ nil)))

(defn read-form
  "Corpo application/x-www-form-urlencoded cru das telas do pedido, com a decodificação única e estrita da query.
  Devolve {nome valor} só se todo trecho for um par nome=valor bem formado e os nomes forem únicos já decodificados.
  Nada é descartado: valor vazio fica. nil é recusa local."
  [body]
  (try
    (when (and (string? body) (every? #(str/includes? % "=") (str/split body #"&" -1)))
      (when-let [pairs (decoded-pairs body)]
        (when (apply distinct? (map first pairs))
          (into {} pairs))))
    (catch Exception _ nil)))

(defn read-token-form
  "Corpo cru de POST /token (RFC 6749 §3.2 e apêndice B), com a decodificação estrita da query. Trecho vazio é
  ignorado, nome sem \"=\" tem valor vazio e nome repetido, conferido já decodificado, recusa antes de os vazios
  saírem. Devolve {nome valor}, só com os valores não vazios; nil é recusa."
  [body]
  (try
    (parameters (decoded-pairs body))
    (catch Exception _ nil)))

(defn read-introspection-form
  "Corpo cru de POST /introspect, com a leitura de read-token-form, mas até limit caracteres e com os valores vazios: um
  campo de credencial é recusado pela presença. Par de nome vazio (\"=valor\" ou \"=\") é forma inválida. nil é recusa."
  [body limit]
  (try
    (let [fields (by-name (decoded-pairs body limit))]
      (when-not (contains? fields "")
        fields))
    (catch Exception _ nil)))

;; --- emissor ----------------------------------------------------------------

(defn issuer
  "O emissor do realm, para o iss das respostas e para a descoberta: public-origin, sem a barra final, mais
  /realms/<uuid>. public-origin é o texto de IDP_PUBLIC_ORIGIN, nunca algo do pedido (Host, query), e é mantido como
  escrito, porque o cliente compara o emissor texto a texto. nil se não for uma origem HTTPS, sem caminho, query,
  fragmento ou credenciais, ou se realm-id não for UUID."
  [public-origin realm-id]
  (when (and (uuid? realm-id) (valid? clients/validate-redirect-uri public-origin))
    (let [uri (URI. public-origin)]
      (when (and (contains? #{"" "/"} (.getRawPath uri)) (nil? (.getRawQuery uri)))
        (str (str/replace public-origin #"/$" "") "/realms/" realm-id)))))

(defn userinfo-audience
  "A audiência lógica reservada de UserInfo. Não é o endpoint de transporte e não vem do pedido."
  [realm-id]
  (when (uuid? realm-id)
    (str "https://userinfo.invalid/realms/" realm-id)))

(defn- userinfo-resource? [resource]
  (= ["idp-userinfo" "internal"] [(:resource_key resource) (:environment resource)]))

(defn- reserved-userinfo-audience? [audience]
  (boolean (and (string? audience) (re-matches userinfo-audience-pattern audience))))

;; --- destino do retorno -----------------------------------------------------

(defn- response-collision? [redirect-uri]
  (some (fn [part] (response-parameters (decode (first (str/split part #"=" 2)))))
        (some-> (.getRawQuery (URI. redirect-uri)) (str/split #"&"))))

(defn- registered-destination?
  "A redirect_uri pode receber resposta: o cliente é o do pedido e do realm, o texto é o do cadastro, válido e sem
  colisão. O SDK ainda recusa code, state e response que apareçam só após uma segunda decodificação."
  [realm-id client client-id redirect-uri]
  (try
    (boolean
     (and (uuid? realm-id)
          (uuid? client-id)
          (= realm-id (:realm_id client))
          (= client-id (:id client))
          (= redirect-uri (:redirect_uri client))
          (within? max-uri-chars redirect-uri)
          ;; Texto igual: valida de uma vez o recebido e o cadastrado, inclusive o gravado por SQL direto.
          (clients/validate-redirect-uri redirect-uri)
          (not (response-collision? redirect-uri))
          (nil? (RedirectURIValidator/ensureLegal (URI. redirect-uri)))))
    (catch Exception _ false)))

(defn- return-issuer
  "O iss do retorno de um pedido já aceito: emissor válido, destino conferido e state presente e válido; senão nil.
  Perder o state depois da aceitação não é o mesmo que o navegador não tê-lo enviado."
  [{:keys [client-id redirect-uri state]} public-origin realm-id client]
  (when (and (registered-destination? realm-id client client-id redirect-uri)
             (visible? state-pattern state))
    (issuer public-origin realm-id)))

(defn- encoded
  "%20 em vez de \"+\": o valor volta igual decodificado como formulário ou como URI."
  [^String value]
  (str/replace (URLEncoder/encode value StandardCharsets/UTF_8) "+" "%20"))

(defn- location
  "Único ponto que monta Location: acrescenta a resposta e o iss à query cadastrada, sem reescrevê-la."
  [^String redirect-uri response iss]
  (let [query (.getRawQuery (URI. redirect-uri))]
    (str redirect-uri
         (cond (nil? query) "?"
               (or (= "" query) (str/ends-with? query "&")) ""
               :else "&")
         (str/join "&" (for [[name value] (conj response ["iss" iss])]
                         (str name "=" (encoded value)))))))

(defn error-location
  "Location de erro, sem descrição, para error em :invalid-request, :unsupported-response-type, :invalid-scope,
  :invalid-target ou :access-denied. intent traz :client-id, :redirect-uri e :state, os três obrigatórios: o pedido
  validado ou o que o chamador guardou dele, sem a query original. O cliente é conferido de novo, e a redirect_uri só
  é usada se for, texto a texto, a cadastrada. nil significa recusa local."
  [{:keys [redirect-uri state] :as intent} public-origin realm-id client error]
  (when-let [code (error-codes error)]
    (when-let [iss (return-issuer intent public-origin realm-id client)]
      (location redirect-uri [["error" code] ["state" state]] iss))))

(defn success-location
  "Location de sucesso com o código opaco que o chamador gerou e guardou. intent e cliente são conferidos como em
  error-location. Não gera, não guarda nem consome o código. nil significa recusa local."
  [{:keys [redirect-uri state] :as intent} public-origin realm-id client code]
  (when (visible? code-pattern code)
    (when-let [iss (return-issuer intent public-origin realm-id client)]
      (location redirect-uri [["code" code] ["state" state]] iss))))

;; --- avaliação --------------------------------------------------------------

(defn- openid? [scope]
  (boolean (some #{"openid"} (str/split scope #" "))))

(defn- api-scopes
  "Os escopos de API do pedido, ou nil. openid é indicador de protocolo e sai antes; o validador do cadastro recusa os
  demais nomes reservados do OIDC, que ainda não são suportados."
  [scope]
  (when (within? max-scope-chars scope)
    (try (not-empty (into #{} (comp (remove #{"openid"}) (map resources/validate-scope)) (str/split scope #" " -1)))
         (catch clojure.lang.ExceptionInfo _ nil))))

(defn- accepted-by-sdk? [params]
  (let [message (update-vals (select-keys params profile-parameters) vector)]
    (try (if (openid? (get params "scope"))
           (AuthenticationRequest/parse ^java.util.Map message)
           (AuthorizationRequest/parse ^java.util.Map message))
         true
         (catch Exception _ false))))

(defn- protocol-error
  "O primeiro erro do pedido, com o destino já conferido, ou nil."
  [params]
  (let [{:strs [response_type response_mode include_granted_scopes resource scope nonce
                code_challenge code_challenge_method]} params]
    (cond
      (some params unsupported-controls) :invalid-request
      (not (contains? #{nil "query"} response_mode)) :invalid-request
      (not (contains? #{nil "false"} include_granted_scopes)) :invalid-request
      (nil? response_type) :invalid-request
      (not= "code" response_type) :unsupported-response-type
      (not (and (= "S256" code_challenge_method) (matches? challenge-pattern code_challenge))) :invalid-request
      (not (valid? resources/validate-audience-uri resource)) :invalid-target
      (not (api-scopes scope)) :invalid-scope
      (not (if (openid? scope) (visible? nonce-pattern nonce) (nil? nonce))) :invalid-request
      (not (accepted-by-sdk? params)) :invalid-request)))

(defn- validated
  "O pedido, montado dos valores lidos e não do SDK: o Identifier dele apara as pontas de state e nonce."
  [client-id params]
  (let [{:strs [redirect_uri state resource scope nonce code_challenge]} params]
    {:client-id client-id
     :redirect-uri redirect_uri
     :state state
     :resource resource
     :scopes (api-scopes scope)
     :openid? (openid? scope)
     :nonce nonce
     :code-challenge code_challenge}))

(defn evaluate
  "Avalia a leitura contra a origem configurada (public-origin), o realm do emissor (realm-id) e a linha do cliente
  (:id :realm_id :redirect_uri) que o chamador buscou por realm e client_id. Devolve {:outcome :local};
  {:outcome :redirect :location url} com o erro de protocolo; ou {:outcome :request :request pedido}, ainda sem conferir
  a API nem decidir autorização. Sem emissor válido é sempre :local."
  [{:keys [client-id params]} public-origin realm-id client]
  (let [{redirect-uri "redirect_uri" state "state"} params
        iss (issuer public-origin realm-id)
        refused (fn [error response]
                  {:outcome :redirect
                   :location (location redirect-uri (into [["error" (error-codes error)]] response) iss)})]
    (cond
      (not (and iss (registered-destination? realm-id client client-id redirect-uri))) local
      ;; Ausência no pedido do navegador: a única resposta sem state, qualquer que seja o resto do pedido.
      (nil? state) (refused :invalid-request [])
      (not (visible? state-pattern state)) local
      :else (if-let [error (protocol-error params)]
              (refused error [["state" state]])
              {:outcome :request :request (validated client-id params)}))))

(defn verify-resource
  "Confere o recurso que o chamador buscou por realm e audience_uri. A única exceção reservada é a instância exata
  idp-userinfo/internal com a audiência lógica deste realm, que exige openid, userinfo:read exato e nonce válido."
  [request public-origin realm-id client resource]
  (let [logical-audience (userinfo-audience realm-id)
        valid-resource? (and (= realm-id (:realm_id resource))
                             (= (:resource request) (:audience_uri resource))
                             (valid? resources/validate-audience-uri (:audience_uri resource)))]
    (cond
      (not (return-issuer request public-origin realm-id client)) local

      (userinfo-resource? resource)
      (if (and valid-resource?
               (= logical-audience (:audience_uri resource))
               (= logical-audience (:resource request)))
        (if (and (true? (:openid? request))
                 (= #{"userinfo:read"} (:scopes request))
                 (visible? nonce-pattern (:nonce request)))
          {:outcome :request :request request}
          {:outcome :redirect :location (error-location request public-origin realm-id client :invalid-scope)})
        {:outcome :redirect :location (error-location request public-origin realm-id client :invalid-target)})

      (reserved-userinfo-audience? (:audience_uri resource))
      {:outcome :redirect :location (error-location request public-origin realm-id client :invalid-target)}

      valid-resource?
      {:outcome :request :request request}

      :else
      {:outcome :redirect :location (error-location request public-origin realm-id client :invalid-target)})))

;; --- resgate ----------------------------------------------------------------

(defn s256-challenge
  "O code_challenge S256 de um code_verifier, ou nil se ele sair dos 43 a 128 caracteres ou do alfabeto do RFC 7636
  §4.1. A conferência é sobre o texto recebido, antes do SDK: nada é aparado nem normalizado."
  [code-verifier]
  (when (matches? verifier-pattern code-verifier)
    (.getValue (CodeChallenge/compute CodeChallengeMethod/S256 (CodeVerifier. ^String code-verifier)))))

(defn valid-code-verifier?
  "PKCE S256 no resgate do código: o verifier recebido corresponde ao challenge guardado. Não há plain."
  [code-challenge code-verifier]
  (boolean
   (when (matches? challenge-pattern code-challenge)
     (when-let [computed (s256-challenge code-verifier)]
       (MessageDigest/isEqual (.getBytes ^String computed StandardCharsets/US_ASCII)
                              (.getBytes ^String code-challenge StandardCharsets/US_ASCII))))))
