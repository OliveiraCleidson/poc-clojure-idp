(ns poc-idp.oauth-confidential-token-test
  "client_secret_basic em POST /realms/<uuid>/token, do código ao JWT, sobre a V020: handler Ring real, assinador real e
  o PostgreSQL da suíte. Só dados sintéticos. Segredo, cabeçalho, digest, código, verifier e tokens não vão ao relatório
  de uma falha."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-exchange-signing-test :as junction-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth.signing :as signing]
            [poc-idp.protection-test :as protection-test]
            [poc-idp.server :as server]
            [poc-idp.smtp-collector-test :as smtp-test])
  (:import [java.io ByteArrayInputStream]
           [java.net URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.security MessageDigest]
           [java.util Base64 UUID]
           [java.util.logging Logger]))

(def ^:private fixture! @#'redemption-test/fixture!)
(def ^:private issue! @#'redemption-test/issue!)
(def ^:private secret @#'redemption-test/secret)
(def ^:private redemptions @#'redemption-test/redemptions)
(def ^:private confidential! @#'confidential-test/confidential!)
(def ^:private add! @#'confidential-test/add!)
(def ^:private retire! @#'confidential-test/retire!)
(def ^:private effects @#'confidential-test/effects)
(def ^:private redemption-count @#'confidential-test/redemption-count)
(def ^:private revoked? @#'confidential-test/revoked?)
(def ^:private ephemeral-keys @#'junction-test/ephemeral-keys)
(def ^:private opened @#'junction-test/opened)
(def ^:private capturing @#'smtp-test/capturing)
(def ^:private log-segment @#'protection-test/log-segment)
(def ^:private logged? @#'protection-test/logged?)

(def ^:private origin "https://idp.example.test")
(def ^:private app-origin "https://lena.example.test")
(def ^:private basic-challenge "Basic realm=\"poc-idp\"")

;; O preparo envia o verificador da credencial pelo login do operador. O runtime já vem protegido pelo bootstrap.
(use-fixtures :once (fn [run] (logging/with-limits 0 run)))

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- basic [client client-secret]
  (str "Basic " (.encodeToString (Base64/getEncoder)
                                 (.getBytes (str client ":" client-secret) StandardCharsets/US_ASCII))))

(defn- form [fields]
  (str/join "&" (for [[field value] fields]
                  (str (URLEncoder/encode ^String field StandardCharsets/UTF_8) "="
                       (URLEncoder/encode ^String value StandardCharsets/UTF_8)))))

(defn- fields-of
  "O corpo da troca, sem client_id."
  [{:keys [redirect-uri code code-verifier]}]
  {"grant_type" "authorization_code" "redirect_uri" redirect-uri "code" code "code_verifier" code-verifier})

(defn- post
  "POST no endpoint de token do realm. Devolve a resposta e o que o processo escreveu."
  [app {:keys [realm-id]} fields authorization sent-origin]
  (let [request {:request-method :post
                 :uri (str "/realms/" realm-id "/token")
                 :headers (cond-> {"content-type" "application/x-www-form-urlencoded"}
                            authorization (assoc "authorization" authorization)
                            sent-origin (assoc "origin" sent-origin))
                 :body (ByteArrayInputStream. (.getBytes ^String (form fields) StandardCharsets/UTF_8))}
        {:keys [result text]} (capturing #(app request))]
    {:response result :log text}))

(defn- outcome
  "[status error WWW-Authenticate Access-Control-Allow-Origin] de uma recusa."
  [{:keys [response]}]
  [(:status response)
   (get (json/read-str (:body response)) "error")
   (get-in response [:headers "www-authenticate"])
   (get-in response [:headers "access-control-allow-origin"])])

(def ^:private unauthenticated [401 "invalid_client" basic-challenge nil])
(def ^:private bad-grant [400 "invalid_grant" nil nil])
(def ^:private bad-request [400 "invalid_request" nil nil])

(defn- claims
  "[claims-do-acesso claims-do-id] do corpo, conferidos pelo JWKS do realm."
  [signing-keys {:keys [realm-id]} {:keys [response]}]
  (let [body (json/read-str (:body response))]
    (mapv #(second (opened signing-keys realm-id (get body %))) ["access_token" "id_token"])))

(deftest a-confidential-client-trades-its-code-only-with-its-own-current-secret
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [public (fixture! admin-ds runtime-ds "Troca confidencial")
          fx (confidential! admin-ds public)
          other (confidential! admin-ds public)
          retired (secret)
          retired-id (UUID/randomUUID)
          [signing-keys] (ephemeral-keys (:realm-id public))
          app (server/handler runtime-ds origin true signing-keys)
          {:keys [grant intent-id]} (issue! runtime-ds fx {:openid? true :nonce "nonce sintetico"})
          fields (fields-of grant)
          right (basic (:client fx) (:secret fx))
          wrong-verifier (assoc fields "code_verifier" (apply str (repeat 43 "a")))
          wrong-code (assoc fields "code" (secret))
          with-id #(assoc % "client_id" (str (:client fx)))
          refused (fn [label expected fields authorization sent-origin]
                    (check label (= expected (outcome (post app fx fields authorization sent-origin)))))]
      (is (= "ok" (add! admin-ds fx retired-id retired)))
      (is (= "ok" (retire! admin-ds fx retired-id)))
      (let [before (effects fx)]
        (testing "sem credencial válida do próprio cliente, com código e PKCE certos ou errados"
          (doseq [sent [fields wrong-verifier wrong-code]]
            (refused "credencial ausente" unauthenticated (with-id sent) nil nil)
            (refused "credencial ausente, com a origem do cliente" (assoc unauthenticated 3 app-origin)
                     (with-id sent) nil app-origin)
            (refused "segredo errado" unauthenticated sent (basic (:client fx) (secret)) nil)
            (refused "segredo retirado" unauthenticated sent (basic (:client fx) retired) nil)
            (refused "segredo de outro cliente" unauthenticated sent (basic (:client fx) (:secret other)) nil)
            (refused "segredo no id de outro cliente" unauthenticated sent (basic (:client other) (:secret fx)) nil)
            (refused "segredo no id do público" unauthenticated sent (basic (:client public) (:secret fx)) nil)))
        (testing "o perfil recusa antes do resgate"
          (refused "segredo no corpo" [400 "invalid_client" nil nil]
                   (assoc (with-id fields) "client_secret" (:secret fx)) nil nil)
          (refused "Basic com Origin" bad-request fields right app-origin)
          (refused "dois métodos" bad-request (assoc fields "client_secret" (:secret fx)) right nil)
          (refused "client_id divergente" bad-request (assoc fields "client_id" (str (:client other))) right nil))
        (testing "autenticado, o PKCE e o dono do código continuam valendo"
          (refused "verifier errado" bad-grant wrong-verifier right nil)
          (refused "código alheio" bad-grant fields (basic (:client other) (:secret other)) nil)
          (refused "público com o código do confidencial" bad-grant
                   (assoc fields "client_id" (str (:client public))) nil nil))
        (check "recusas sem efeito" (= before (effects fx)))
        (is (= 0 (redemption-count fx))))
      (testing "a troca correta emite para o cliente confidencial"
        (let [exchanged (post app fx fields right nil)]
          (check "200 sem CORS"
                 (and (= 200 (get-in exchanged [:response :status]))
                      (nil? (get-in exchanged [:response :headers "access-control-allow-origin"]))))
          (let [[access id] (claims signing-keys fx exchanged)]
            (check "cliente no acesso" (= (str (:client fx)) (get access "client_id")))
            (check "audiência do id_token" (= (str (:client fx)) (get id "aud"))))
          (is (= 1 (redemption-count fx)))
          (check "sem revogação" (not (revoked? intent-id)))))
      (testing "só a repetição autenticada e com a prova correta revoga"
        (let [before (effects fx)]
          (refused "sem credencial" unauthenticated (with-id fields) nil nil)
          (refused "segredo errado" unauthenticated fields (basic (:client fx) (secret)) nil)
          (refused "segredo retirado" unauthenticated fields (basic (:client fx) retired) nil)
          (refused "segredo alheio" unauthenticated fields (basic (:client fx) (:secret other)) nil)
          (refused "verifier errado" bad-grant wrong-verifier right nil)
          (refused "outro cliente autenticado" bad-grant fields (basic (:client other) (:secret other)) nil)
          (check "sem efeito" (= before (effects fx))))
        (refused "repetição comprovada" bad-grant fields right nil)
        (check "revogado" (revoked? intent-id))))))

(deftest retiring-every-secret-stops-the-exchange-until-a-new-one-exists
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds "Rotação"))
          [signing-keys] (ephemeral-keys (:realm-id fx))
          app (server/handler runtime-ds origin true signing-keys)
          {:keys [grant]} (issue! runtime-ds fx)
          fields (fields-of grant)
          replacement (secret)]
      (is (= "ok" (retire! admin-ds fx (:credential fx))))
      (let [before (effects fx)]
        (check "retirada" (= unauthenticated (outcome (post app fx fields (basic (:client fx) (:secret fx)) nil))))
        (check "sem efeito" (= before (effects fx))))
      (is (= "ok" (add! admin-ds fx (UUID/randomUUID) replacement)))
      (check "a nova troca o mesmo código"
             (= 200 (get-in (post app fx fields (basic (:client fx) replacement) nil) [:response :status])))
      (is (= 1 (redemption-count fx))))))

(deftest the-public-client-keeps-its-flow-and-nothing-crosses-realms
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)]
    (let [public (fixture! admin-ds runtime-ds "Público")
          neighbour (fixture! admin-ds runtime-ds "Público vizinho")
          fx (confidential! admin-ds public)
          [signing-keys] (ephemeral-keys (:realm-id public) (:realm-id neighbour))
          app (server/handler runtime-ds origin true signing-keys)
          {:keys [grant]} (issue! runtime-ds public)
          fields (assoc (fields-of grant) "client_id" (str (:client public)))
          {confidential-grant :grant} (issue! runtime-ds fx)
          right (basic (:client fx) (:secret fx))]
      (let [before [(effects public) (effects neighbour)]]
        (check "Basic não serve ao público"
               (= unauthenticated
                  (outcome (post app public (fields-of grant) (basic (:client public) (:secret fx)) nil))))
        (check "o confidencial não troca o código do público"
               (= bad-grant (outcome (post app public (fields-of grant) right nil))))
        (check "o confidencial não existe no outro realm"
               (= unauthenticated (outcome (post app neighbour (fields-of confidential-grant) right nil))))
        (check "o público não existe no outro realm"
               (= unauthenticated (outcome (post app neighbour fields nil nil))))
        (check "sem efeito" (= before [(effects public) (effects neighbour)])))
      (is (= [] (redemptions public)))
      (let [verifier (get fields "code_verifier")
            ;; Mesma forma e diferente por construção: só o primeiro caractere muda.
            other-verifier (str (if (str/starts-with? verifier "a") "b" "a") (subs verifier 1))
            state (fn []
                    [(effects public)
                     (it/independent-query
                      (str "SELECT o.id, o.xmin::text AS intent_version, c.xmin::text AS consent_version "
                           "FROM oauth_intents o JOIN oauth_consents c ON c.intent_id = o.id "
                           "WHERE o.realm_id = ? ORDER BY o.id")
                      (:realm-id public))])
            before (state)
            refused (post app public (assoc fields "code_verifier" other-verifier) nil app-origin)]
        (check "outro verifier com a origem do cliente: invalid_grant, sem desafio"
               (= [400 "invalid_grant" nil app-origin] (outcome refused)))
        (check "no CORS, só a origem"
               (= {"access-control-allow-origin" app-origin}
                  (into {}
                        (filter #(str/starts-with? (key %) "access-control-"))
                        (get-in refused [:response :headers]))))
        (is (= 2 (count (second before))) "controle: os dois consentimentos do realm estão no retrato")
        (check "sem consumo nem outro efeito" (= before (state))))
      (let [exchanged (post app public fields nil app-origin)]
        (check "o público troca sem autenticação, com CORS"
               (= [200 app-origin]
                  [(get-in exchanged [:response :status])
                   (get-in exchanged [:response :headers "access-control-allow-origin"])])))
      (is (= 1 (count (redemptions public)))))))

(defn- traces
  "O que não pode aparecer em lugar nenhum: o segredo, o cabeçalho e o digest dele."
  [client client-secret]
  (let [digest (.digest (MessageDigest/getInstance "SHA-256")
                        (.getBytes ^String client-secret StandardCharsets/US_ASCII))]
    [client-secret (subs (basic client client-secret) 6) (format "%064x" (BigInteger. 1 digest))]))

(defn- sql! [root statement]
  (d/query root statement))

(deftest nothing-of-the-credential-reaches-the-signer-the-output-or-the-database-log
  (with-open [admin-ds (db/datasource :admin)
              runtime-ds (db/datasource :runtime)
              root (d/superuser)]
    (let [fx (confidential! admin-ds (fixture! admin-ds runtime-ds "Registros"))
          [signing-keys] (ephemeral-keys (:realm-id fx))
          {:keys [grant]} (issue! runtime-ds fx)
          fields (fields-of grant)
          wrong (secret)
          sensitive (into [(:code grant) (:code-verifier grant)
                           ;; O digest do código também vai como parâmetro do resgate.
                           (format "%064x" (BigInteger. 1 (it/token-hash (:code grant))))]
                          (concat (traces (:client fx) (:secret fx)) (traces (:client fx) wrong)))
          role "ALTER ROLE idp_runtime IN DATABASE poc_idp_local_test "
          signed (atom [])
          real-signer signing/signer
          run (fn [authorization]
                (with-open [ds (db/datasource :runtime)]
                  (let [handler (server/handler ds origin true signing-keys)
                        ;; Dentro da própria captura do pedido: um registro da aplicação e um do driver.
                        app (fn [request]
                              (.finest (Logger/getLogger "controle.aplicacao") "sentinela-aplicacao")
                              (.finest (Logger/getLogger "org.postgresql.core.v3.QueryExecutorImpl") "sentinela-driver")
                              (handler request))
                        sent (atom nil)
                        server-log (log-segment root #(reset! sent (post app fx fields authorization nil)))]
                    (assoc @sent :server server-log))))
          printed (fn [{:keys [response log]}] (str (:headers response) (:body response) log))
          absent (fn [result]
                   (check "a captura vê o logger da aplicação" (str/includes? (:log result) "sentinela-aplicacao"))
                   (check "a captura não vê o driver" (not (str/includes? (:log result) "sentinela-driver")))
                   (check "fora da saída e da resposta" (not-any? #(str/includes? (printed result) %) sensitive))
                   (check "fora do log do banco" (not-any? #(logged? (:server result) %) sensitive)))]
      (try
        (testing "com todo comando registrado pelo banco"
          (sql! root (str role "SET log_statement = 'all'"))
          (with-redefs [signing/signer (fn [& args]
                                         (let [issue (apply real-signer args)]
                                           (fn [granted]
                                             (swap! signed conj granted)
                                             (issue granted))))]
            (let [refused (run (basic (:client fx) wrong))
                  accepted (run (basic (:client fx) (:secret fx)))]
              (is (= [401 200] (mapv #(get-in % [:response :status]) [refused accepted])))
              (doseq [result [refused accepted]]
                ;; Controles: a saída foi capturada e o banco registrou o comando do resgate.
                (check "linha do pedido capturada" (str/includes? (:log result) "http_request"))
                (check "comando no log do banco" (str/includes? (:server result) "redeem_oauth_code_v4"))
                (absent result))))
          (is (= 1 (count @signed)) "uma emissão chega ao assinador")
          (is (false? (:openid? (first @signed))) "o pedido sem openid permanece sem essa indicação")
          (is (= #{:status :sub :client-id :audience :scopes :openid? :nonce :jti :issued-at :intent-id :realm-id}
                 (set (mapcat keys @signed))))
          (check "o assinador não recebe a credencial"
                 (not-any? #(str/includes? (pr-str @signed) %) (traces (:client fx) (:secret fx)))))
        (testing "com o log podendo registrar parâmetros, o digest nem é enviado"
          (sql! root (str role "SET log_parameter_max_length = -1"))
          (let [result (run (basic (:client fx) (:secret fx)))]
            (is (= [503 "temporarily_unavailable" nil nil] (outcome result)))
            (check "motivo" (str/includes? (:log result) "unsafe_database_logging"))
            (check "nenhum comando de resgate ou de giro saiu"
                   (not-any? #(str/includes? (:server result) %)
                             ["redeem_oauth_code_v4" "rotate_oauth_refresh"]))
            (absent result)))
        (finally
          (sql! root (str role "RESET log_statement"))
          (sql! root (str role "SET log_parameter_max_length = 0")))))))
