(ns poc-idp.oauth.discovery
  "Leitura pública de um realm: os metadados de descoberta e o JWKS. Só devolve respostas Ring; não há rota aqui, e o
  servidor liga os dois GETs quando o endpoint de token existir."
  (:require [clojure.data.json :as json]
            [poc-idp.db :as db]
            [poc-idp.oauth.request :as request]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.realms :as realms])
  (:import [java.time Instant]))

(def ^:private not-found
  {:status 404
   :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
   :body "Não encontrado."})

(def ^:private unavailable
  {:status 503
   :headers {"content-type" "text/plain; charset=utf-8" "cache-control" "no-store"}
   :body "Serviço temporariamente indisponível."})

(defn metadata
  "Os metadados do emissor (RFC 8414 e OpenID Connect Discovery 1.0): só o que este perfil atende. Os falsos e as
  listas curtas substituem padrões da especificação que anunciariam mais. end-session? verdadeiro acrescenta o
  end_session_endpoint, só para quando o servidor atende o logout (OAuth-14). assertion? verdadeiro acrescenta
  private_key_jwt à rota de token, nunca à de introspecção, só para quando essa rota o aceita."
  [issuer & [end-session? assertion?]]
  (cond-> {"issuer" issuer
           "authorization_endpoint" (str issuer "/authorize")
           "token_endpoint" (str issuer "/token")
           "userinfo_endpoint" (str issuer "/userinfo")
           "introspection_endpoint" (str issuer "/introspect")
           "jwks_uri" (str issuer "/jwks")
           "response_types_supported" ["code"]
           "response_modes_supported" ["query"]
           "grant_types_supported" ["authorization_code" "refresh_token" "client_credentials"]
           "code_challenge_methods_supported" ["S256"]
           "token_endpoint_auth_methods_supported" ["none" "client_secret_basic"]
           "introspection_endpoint_auth_methods_supported" ["client_secret_basic"]
           "subject_types_supported" ["public"]
           "id_token_signing_alg_values_supported" ["RS256"]
           "scopes_supported" ["openid"]
           "authorization_response_iss_parameter_supported" true
           "request_parameter_supported" false
           "request_uri_parameter_supported" false}
    end-session? (assoc "end_session_endpoint" (str issuer "/end-session"))
    assertion? (-> (update "token_endpoint_auth_methods_supported" conj "private_key_jwt")
                   (assoc "token_endpoint_auth_signing_alg_values_supported" ["RS256"]))))

(defn published
  "A resposta 200 de um realm que pode ser publicado. CORS aberto e sem credenciais, porque o conteúdo é público."
  [endpoint issuer jwks & [end-session? assertion?]]
  {:status 200
   :headers {"content-type" "application/json"
             "cache-control" (if (= :jwks endpoint) "public, max-age=60" "no-store")
             "access-control-allow-origin" "*"}
   :body (json/write-str (if (= :jwks endpoint) jwks (metadata issuer end-session? assertion?)))})

(defn- realm
  "A linha do realm, nil sem ela ou ::unavailable se o banco falhar. Da falha só a categoria vai ao log."
  [ds realm-id]
  (try
    (realms/find-by-id ds realm-id)
    (catch Exception exception
      (db/log-json! (json/write-str {"timestamp" (str (Instant/now)) "level" "error"
                                     "source" "poc-idp.http" "event" "database_failure"
                                     "reason" (name (db/failure-kind exception))}))
      ::unavailable)))

(defn response
  "A resposta a GET /realms/<uuid>/.well-known/openid-configuration (endpoint :discovery) ou /realms/<uuid>/jwks
  (:jwks). realm-id é o UUID da rota, public-origin o texto de IDP_PUBLIC_ORIGIN e signing-keys o que
  signing/load-keys devolveu, ou nil.

  200 só para realm ativo, com chave carregada e origem HTTPS. Banco indisponível é 503; todo o resto é o mesmo 404,
  sem consultar o banco quando a configuração já basta para recusar. end-session? e assertion? seguem para metadata."
  [ds signing-keys public-origin realm-id endpoint & [end-session? assertion?]]
  (let [issuer (request/issuer public-origin realm-id)
        jwks (signing/public-jwks signing-keys realm-id)]
    (if-not (and issuer jwks (#{:discovery :jwks} endpoint))
      not-found
      (let [row (realm ds realm-id)]
        (cond
          (= ::unavailable row) unavailable
          (:active row) (published endpoint issuer jwks end-session? assertion?)
          :else not-found)))))
