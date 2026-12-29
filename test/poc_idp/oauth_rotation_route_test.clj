(ns poc-idp.oauth-rotation-route-test
  "Giro do refresh token em POST /realms/<uuid>/token, do consentimento ao JWT: handler Ring, consentimento v2 pelas
  rotas, assinador Nimbus e o PostgreSQL da suíte, com a V022. Cobre o que dublês não provam: o que o banco confirma ou
  desfaz, visto por outra conexão. Só dados sintéticos. Segredo, código, verifier, tokens, digests e linhas não vão ao
  relatório de uma falha."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.login-logging :as logging]
            [poc-idp.lost-commit-proxy :as proxy]
            [poc-idp.oauth-confidential-test :as confidential-test]
            [poc-idp.oauth-confidential-token-test :as token-test]
            [poc-idp.oauth-exchange-signing-test :as junction-test]
            [poc-idp.oauth-redemption-test :as redemption-test]
            [poc-idp.oauth-routes-test :as routes-test]
            [poc-idp.protection-test :as protection-test]
            [poc-idp.server :as server])
  (:import [java.sql Timestamp]
           [java.util HexFormat UUID]))

(def ^:private origin @#'routes-test/origin)
(def ^:private audience @#'routes-test/audience)
(def ^:private redirect @#'routes-test/confidential-redirect)
(def ^:private confidential! @#'routes-test/confidential!)
(def ^:private set-refresh! @#'routes-test/set-refresh!)
(def ^:private request! @#'routes-test/request!)
(def ^:private view @#'routes-test/view)
(def ^:private answer @#'routes-test/answer)
(def ^:private proof-from @#'routes-test/proof-from)
(def ^:private decision-screen? @#'routes-test/decision-screen?)
(def ^:private renewal-notice? @#'routes-test/renewal-notice?)
(def ^:private returned-code @#'routes-test/returned-code)
(def ^:private approved-with? @#'routes-test/approved-with?)
(def ^:private verifier @#'redemption-test/verifier)
(def ^:private add! @#'confidential-test/add!)
(def ^:private basic @#'token-test/basic)
(def ^:private post @#'token-test/post)
(def ^:private outcome @#'token-test/outcome)
(def ^:private ephemeral-keys @#'junction-test/ephemeral-keys)
(def ^:private opened @#'junction-test/opened)
(def ^:private failing-second @#'junction-test/failing-second)
(def ^:private sentinel @#'junction-test/sentinel)
(def ^:private log-segment @#'protection-test/log-segment)
(def ^:private logged? @#'protection-test/logged?)

(def ^:private app-origin "https://confidential.example.test")
(def ^:private token-pattern #"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
(def ^:private api-scopes #{"pedidos:ler" "pedidos:escrever"})
(def ^:private granted (conj api-scopes "openid"))
(def ^:private renewal-answer #{"access_token" "token_type" "expires_in" "scope" "refresh_token"})
(def ^:private code-answer (conj renewal-answer "id_token"))
(def ^:private bad-grant [400 "invalid_grant" nil nil])
(def ^:private unavailable [503 "temporarily_unavailable" nil nil])

;; O preparo envia o verificador da credencial pelo login do operador. O runtime já vem protegido pelo bootstrap.
(use-fixtures :once (fn [run] (logging/with-limits 0 run)))

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defn- hex-digest [value]
  (.formatHex (HexFormat/of) (client-secret/digest value)))

(defn- items [scope]
  (set (str/split (str scope) #" ")))

;; --- mundo ------------------------------------------------------------------

(defn- world!
  "Um realm novo com cliente confidencial, uma credencial, a renovação ligada e chaves efêmeras do realm."
  [admin-ds runtime-ds]
  (let [{:keys [realm-id client] :as world} (confidential! admin-ds runtime-ds)
        secret (client-secret/generate)
        [signing-keys] (ephemeral-keys realm-id)]
    (check "credencial gravada"
           (= "ok" (add! admin-ds {:realm-id realm-id :client (parse-uuid client)} (UUID/randomUUID) secret)))
    (check "renovação ligada" (set-refresh! world true))
    (assoc world :secret secret :signing-keys signing-keys
           :handler (server/handler runtime-ds origin true signing-keys))))

(defn- with-world
  "Roda run sobre um mundo novo. De uma exceção só a classe vai ao relatório: a mensagem pode citar a linha."
  [run]
  (try
    (with-open [admin-ds (db/datasource :admin)
                runtime-ds (db/datasource :runtime)
                superuser (d/superuser)]
      (run (assoc (world! admin-ds runtime-ds) :superuser superuser)))
    (catch Exception exception
      (is false (str "exceção " (.getName (class exception)))))))

;; --- o que o banco confirmou, por outra conexão -----------------------------

(defn- redemption
  "A raiz da família."
  [{:keys [intent-id]}]
  (first (it/independent-query
          "SELECT issuance_id, revoked_at, xmin::text AS version FROM oauth_redemptions WHERE intent_id = ?"
          intent-id)))

(defn- generations [{:keys [intent-id]}]
  (it/independent-query
   (str "SELECT generation, encode(digest, 'hex') AS digest, issuance_id, issued_at, used_at, reused_at, "
        "reuse_correlation, xmin::text AS version FROM oauth_refresh_generations "
        "WHERE intent_id = ? ORDER BY generation")
   intent-id))

(defn- stored [family]
  [(redemption family) (generations family)])

(defn- insert-count []
  (:n (first (it/independent-query
              "SELECT CASE WHEN is_called THEN last_value ELSE 0 END AS n FROM public.fixture_inserts"))))

(defn- with-insert-counter
  "Durante run, insert-count conta as gerações que o banco chegou a inserir: a sequência não volta no rollback. Prova
  que a escrita aconteceu antes de ser desfeita e que não houve segunda tentativa. Só neste banco descartável."
  [superuser run]
  (let [execute! (fn [statements] (run! #(d/query superuser %) statements))]
    (try
      (execute! ["CREATE SEQUENCE public.fixture_inserts"
                 (str "CREATE FUNCTION public.fixture_count() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
                      "SET search_path = pg_catalog AS $$ BEGIN PERFORM nextval('public.fixture_inserts'); "
                      "RETURN NULL; END $$")
                 (str "CREATE TRIGGER fixture_count AFTER INSERT ON public.oauth_refresh_generations "
                      "FOR EACH ROW EXECUTE FUNCTION public.fixture_count()")])
      (run)
      (finally
        (execute! ["DROP TRIGGER IF EXISTS fixture_count ON public.oauth_refresh_generations"
                   "DROP FUNCTION IF EXISTS public.fixture_count()"
                   "DROP SEQUENCE IF EXISTS public.fixture_inserts"])))))

;; --- pedidos ----------------------------------------------------------------

(defn- authorize!
  "Pedido, tela de consentimento que informa a renovação e aprovação, tudo pelas rotas. Devolve a intenção com :code."
  [world]
  (let [intent (request! world)
        screen (view world intent)
        _ (check "a tela informa a renovação" (and (decision-screen? screen) (renewal-notice? screen)))
        code (returned-code world (answer world intent "allow" (proof-from screen)))]
    (check "consentimento v2 com a renovação autorizada" (and code (approved-with? world intent code true)))
    (assoc intent :code code)))

(defn- code-fields [code]
  {"grant_type" "authorization_code" "redirect_uri" redirect "code" code "code_verifier" verifier})

(defn- refresh-fields
  ([token] (refresh-fields token {}))
  ([token extra] (merge {"grant_type" "refresh_token" "refresh_token" token} extra)))

(defn- token!
  "POST no token com o Basic do cliente e sem Origin, pelo app dado ou pelo que tem chave."
  ([world fields] (token! world (:handler world) fields))
  ([{:keys [client secret] :as world} app fields]
   (post app world fields (basic client secret) nil)))

(defn- body [{:keys [response]}]
  (json/read-str (:body response)))

(defn- issued
  "O corpo de um 200 sem CORS e com exatamente os campos esperados; senão nil."
  [{:keys [response] :as result} fields]
  (when (and (= 200 (:status response))
             (nil? (get-in response [:headers "access-control-allow-origin"])))
    (let [payload (body result)]
      (when (= fields (set (keys payload)))
        payload))))

(defn- family!
  "Uma família nova: autoriza e troca o código. Devolve a intenção com o corpo em :payload e o token em :refresh."
  [world]
  (let [{:keys [code] :as intent} (authorize! world)
        payload (issued (token! world (code-fields code)) code-answer)]
    (check "troca do código com Basic e PKCE" payload)
    (assoc intent :payload payload :refresh (get payload "refresh_token"))))

(defn- rotated!
  "Gira o token pelo app com chave e devolve o corpo."
  [world token]
  (let [payload (issued (token! world (refresh-fields token)) renewal-answer)]
    (check "giro" payload)
    payload))

(defn- access-claims
  "Claims do token de acesso, só se a assinatura confere pelo JWKS do realm."
  [{:keys [signing-keys realm-id]} payload]
  (second (opened signing-keys realm-id (get payload "access_token"))))

;; --- do consentimento ao giro -----------------------------------------------

(deftest a-code-after-informed-consent-renews-through-ring-with-real-keys-and-database
  (with-world
    (fn [{:keys [realm-id user-id client secret handler] :as world}]
      (let [{:keys [refresh payload] :as family} (family! world)
            root (redemption family)
            [zero & others] (generations family)
            claims (access-claims world payload)]
        (testing "troca do código: geração zero, jti da raiz"
          (check "token na forma emitida" (re-matches token-pattern (str refresh)))
          (check "scope com openid" (= granted (items (get payload "scope"))))
          (check "só a geração zero, sem emissão própria e viva"
                 (and (empty? others) (= 0 (:generation zero)) (= (hex-digest refresh) (:digest zero))
                      (nil? (:issuance_id zero)) (nil? (:issued_at zero)) (nil? (:used_at zero))))
          (check "jti é a emissão da raiz" (= (str (:issuance_id root)) (get claims "jti")))
          (check "scope do acesso sem openid" (= api-scopes (items (get claims "scope")))))
        (testing "giro com Origin: recusado sem CORS e sem consumir"
          (let [before (stored family)
                refused (post handler world (refresh-fields refresh) (basic client secret) app-origin)]
            (check "400" (= [400 "invalid_request" nil nil] (outcome refused)))
            (check "nada mudou" (= before (stored family)))))
        (testing "giro: geração um, jti r.UUID dela, openid no scope e sem id_token"
          (let [renewed (rotated! world refresh)
                claims (access-claims world renewed)
                [zero one & others] (generations family)
                iat (.getEpochSecond (.toInstant ^Timestamp (:issued_at one)))]
            (check "token novo na forma emitida"
                   (and (re-matches token-pattern (str (get renewed "refresh_token")))
                        (not= refresh (get renewed "refresh_token"))))
            (check "scope com openid" (= granted (items (get renewed "scope"))))
            (check "geração zero usada e a sucessora viva"
                   (and (empty? others) (some? (:used_at zero)) (nil? (:reused_at zero)) (= 1 (:generation one))
                        (= (hex-digest (get renewed "refresh_token")) (:digest one))
                        (some? (:issuance_id one)) (nil? (:used_at one))))
            (check "jti é r. e a emissão da geração" (= (str "r." (:issuance_id one)) (get claims "jti")))
            (check "instante da geração" (= [iat (+ iat 300)] [(get claims "iat") (get claims "exp")]))
            (check "emissor, titular, cliente e audiência"
                   (= [(str origin "/realms/" realm-id) (str user-id) client audience]
                      (mapv claims ["iss" "sub" "client_id" "aud"])))
            (check "scope do acesso sem openid" (= api-scopes (items (get claims "scope"))))
            (check "raiz intacta" (= root (redemption family)))))))))

(deftest a-divergent-target-or-scope-is-refused-without-consuming
  (with-world
    (fn [world]
      (let [{:keys [refresh] :as family} (family! world)
            before (stored family)
            other "https://api.example.test/outra"]
        (doseq [[label error extra]
                [["outra API" "invalid_target" {"resource" other}]
                 ["resource com espaço ao fim" "invalid_target" {"resource" (str audience " ")}]
                 ["alvo decide antes do scope" "invalid_target" {"resource" other "scope" "openid"}]
                 ["scope sem openid" "invalid_scope" {"scope" "pedidos:ler pedidos:escrever"}]
                 ["scope só de espaços" "invalid_scope" {"scope" "   "}]
                 ["escopo a mais" "invalid_scope" {"scope" "openid pedidos:ler pedidos:escrever pedidos:apagar"}]]]
          (testing label
            (check "recusa" (= [400 error nil nil] (outcome (token! world (refresh-fields refresh extra)))))
            (check "nada consumido" (= before (stored family)))))
        (testing "o mesmo token, com o alvo literal e o scope em outra ordem, gira"
          (let [extra {"resource" audience "scope" "pedidos:escrever openid pedidos:ler"}]
            (check "giro" (issued (token! world (refresh-fields refresh extra)) renewal-answer))))))))

;; --- o que é desfeito e o que é confirmado ----------------------------------

(deftest a-live-generation-without-a-signing-key-is-rolled-back
  (with-world
    (fn [{:keys [runtime-ds superuser] :as world}]
      (let [{:keys [refresh] :as family} (family! world)
            keyless (server/handler runtime-ds origin true)
            before (stored family)]
        (with-insert-counter superuser
          (fn []
            (let [result (token! world keyless (refresh-fields refresh))]
              (check "503 sem CORS" (= unavailable (outcome result)))
              (check "motivo no log"
                     (and (str/includes? (:log result) "token_failure")
                          (str/includes? (:log result) "\"reason\":\"internal\"")))
              (check "o giro chegou a ser escrito, uma vez" (= 1 (insert-count)))
              (check "e foi desfeito: outra conexão não vê mudança" (= before (stored family))))
            (check "com a chave, o mesmo token gira"
                   (issued (token! world (refresh-fields refresh)) renewal-answer))))))))

(deftest reuse-of-a-used-ancestor-revokes-only-its-root-even-without-a-key
  (with-world
    (fn [{:keys [runtime-ds] :as world}]
      (let [{:keys [refresh] :as family} (family! world)
            sibling (family! world)
            successor (get (rotated! world refresh) "refresh_token")
            [_ live] (generations family)
            sibling-before (stored sibling)
            keyless (server/handler runtime-ds origin true)
            divergent {"resource" "https://api.example.test/outra" "scope" "pedidos:apagar"}
            result (token! world keyless (refresh-fields refresh divergent))
            [zero one & others] (generations family)
            correlation (parse-uuid (str (get-in result [:response :headers "x-correlation-id"])))]
        (check "invalid_grant, não alvo, scope ou indisponibilidade" (= bad-grant (outcome result)))
        (check "raiz revogada e confirmada" (some? (:revoked_at (redemption family))))
        (check "a geração reapresentada guarda o reuso com a correlação do pedido"
               (and correlation (some? (:reused_at zero)) (= correlation (:reuse_correlation zero))))
        (check "a sucessora não muda e não nasce outra" (and (empty? others) (= live one)))
        (check "a outra família do mesmo cliente fica como estava" (= sibling-before (stored sibling)))
        (check "a sucessora da família revogada não vale" (= bad-grant (outcome (token! world
                                                                                        (refresh-fields successor)))))
        (rotated! world (:refresh sibling))))))

(defn- broken-keys
  "As chaves do realm com o JWSSigner trocado: lança quando a contagem de signatures chega a 2."
  [{:keys [signing-keys realm-id]} signatures]
  (update-in signing-keys [realm-id :signer] failing-second signatures))

(defn- with-broken-json
  "Só a serialização da resposta com refresh_token lança; o resto de json/write-str segue o real."
  [hits run]
  (let [real json/write-str]
    (with-redefs [json/write-str (fn [value & options]
                                   (if (and (map? value) (contains? value "refresh_token"))
                                     (do (swap! hits inc)
                                         (throw (IllegalStateException. ^String sentinel)))
                                     (apply real value options)))]
      (run))))

(defn- failing-once!
  "Um pedido que falha na emissão: 503, uma geração inserida, nada confirmado e a sentinela fora da saída."
  [world app family fields]
  (let [before (stored family)
        inserted (insert-count)
        result (token! world app fields)]
    (check "503 sem CORS" (= unavailable (outcome result)))
    (check "inseriu uma vez, sem nova tentativa" (= (inc inserted) (insert-count)))
    (check "nada confirmado" (= before (stored family)))
    (check "sem a sentinela" (not (str/includes? (str (:response result) (:log result)) sentinel)))))

(deftest a-signature-or-json-failure-rolls-back-and-leaves-code-and-token-usable
  (with-world
    (fn [{:keys [runtime-ds superuser handler] :as world}]
      (let [{:keys [code] :as family} (authorize! world)
            broken (fn [signatures] (server/handler runtime-ds origin true (broken-keys world signatures)))
            hits (atom 0)]
        (with-insert-counter superuser
          (fn []
            (testing "código: assinatura do id_token, depois da do acesso"
              (let [signatures (atom 0)]
                (failing-once! world (broken signatures) family (code-fields code))
                (check "duas assinaturas" (= 2 @signatures))))
            (testing "código: JSON da resposta"
              (with-broken-json hits #(failing-once! world handler family (code-fields code))))
            (let [token (get (issued (token! world (code-fields code)) code-answer) "refresh_token")
                  fields (refresh-fields token)]
              (check "o mesmo código troca depois das falhas" token)
              (testing "giro: assinatura"
                (let [signatures (atom 1)]
                  (failing-once! world (broken signatures) family fields)
                  (check "uma assinatura" (= 2 @signatures))))
              (testing "giro: JSON da resposta"
                (with-broken-json hits #(failing-once! world handler family fields)))
              (check "a falha do JSON foi injetada no código e no giro" (= 2 @hits))
              (check "o mesmo token gira depois das falhas"
                     (issued (token! world fields) renewal-answer)))))))))

(deftest a-rotation-whose-commit-answer-is-lost-is-not-retried
  (with-world
    (fn [{:keys [signing-keys superuser] :as world}]
      (let [{:keys [refresh] :as family} (family! world)]
        (with-insert-counter superuser
          (fn []
            (proxy/with-lost-commits
              (System/getProperty "IDP_RUNTIME_DATABASE_URL")
              (fn [url dropped]
                (let [lossy (jdbc/get-datasource
                             {:jdbcUrl url
                              :user (System/getProperty "IDP_RUNTIME_DATABASE_USER")
                              :password (System/getProperty "IDP_RUNTIME_DATABASE_PASSWORD")})
                      app (server/handler lossy origin true signing-keys)
                      result (token! world app (refresh-fields refresh))
                      [zero one & others] (generations family)]
                  (check "503 sem CORS" (= unavailable (outcome result)))
                  (check "nenhum token no corpo" (= {"error" "temporarily_unavailable"} (body result)))
                  (check "um commit sem resposta e uma inserção" (= [1 1] [@dropped (insert-count)]))
                  (check "o giro valeu no banco, com a raiz viva"
                         (and (empty? others) (some? (:used_at zero)) (some? one) (nil? (:used_at one))
                              (nil? (:revoked_at (redemption family))))))))
            (testing "o cliente que repete o token antigo cai no reuso"
              (check "invalid_grant" (= bad-grant (outcome (token! world (refresh-fields refresh)))))
              (check "raiz revogada" (some? (:revoked_at (redemption family))))
              (check "sem nova geração" (= 1 (insert-count))))))))))

;; --- segredo ----------------------------------------------------------------

(deftest no-secret-or-token-reaches-the-output-or-the-database-log
  (with-world
    (fn [{:keys [client secret signing-keys superuser] :as world}]
      (let [{:keys [code]} (authorize! world)
            role "ALTER ROLE idp_runtime IN DATABASE poc_idp_local_test "
            sent (atom nil)]
        (try
          (d/query superuser (str role "SET log_statement = 'all'"))
          (with-open [ds (db/datasource :runtime)]
            (let [app (server/handler ds origin true signing-keys)
                  server-log (log-segment
                              superuser
                              (fn []
                                (let [exchanged (token! world app (code-fields code))
                                      token (get (body exchanged) "refresh_token")
                                      renewed (token! world app (refresh-fields token))
                                      reused (token! world app (refresh-fields token))]
                                  (reset! sent {:results [exchanged renewed reused] :token token}))))
                  {:keys [results token]} @sent
                  [exchanged renewed] (mapv body results)
                  sensitive [secret (subs (basic client secret) 6) (hex-digest secret)
                             code verifier (hex-digest code)
                             token (hex-digest token)
                             (get renewed "refresh_token") (hex-digest (get renewed "refresh_token"))
                             (get exchanged "access_token") (get exchanged "id_token") (get renewed "access_token")]]
              (check "troca, giro e reuso" (= [200 200 400] (mapv #(get-in % [:response :status]) results)))
              (doseq [{:keys [response log]} results]
                (check "linha do pedido capturada" (str/includes? log "http_request"))
                (check "fora dos cabeçalhos e da saída do processo"
                       (not-any? #(str/includes? (str (:headers response) log) %) sensitive)))
              (check "fora do corpo da recusa"
                     (not-any? #(str/includes? (:body (:response (peek results))) %) sensitive))
              ;; Controles: o banco registrou os comandos, um por pedido.
              (check "troca no log do banco" (str/includes? server-log "redeem_oauth_code_v3"))
              (check "um comando de giro por pedido, sem repetição"
                     (= 2 (count (re-seq #"idp_api\.rotate_oauth_refresh\(" server-log))))
              (check "fora do log do banco" (not-any? #(logged? server-log %) sensitive))))
          (finally
            (d/query superuser (str role "RESET log_statement"))))))))
