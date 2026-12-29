(ns poc-idp.oauth-logout-route-test
  "Logout iniciado pela aplicação (OAuth-14) pelo server/handler, sobre PostgreSQL: descoberta, começo, confirmação,
  cancelamento e o que deixa de valer com a sessão encerrada. A e B são dois handlers no mesmo processo, sobre o mesmo
  primário e com a mesma chave de confirmação: não é prova de duas JVMs nem de navegador com HTTPS.

  Cadastro, consentimento, troca, giro e consultas vêm das fixtures dos testes de rota do UserInfo e da introspecção,
  e o banco é o de poc-idp.introspection-database. Cookie, CSRF, prova, token, segredo e linha não vão ao relatório de
  uma falha: cada afirmação leva só o rótulo."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is use-fixtures]]
            [poc-idp.client-secret :as client-secret]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-database :refer [database require-silent-superuser! with-database]]
            [poc-idp.oauth-discovery-test :as discovery-test]
            [poc-idp.oauth-introspection-route-test :as intro]
            [poc-idp.oauth-logout-session-test :as sessions]
            [poc-idp.oauth-userinfo-route-test :as ui]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.server :as server])
  (:import [java.net URI]
           [java.security SecureRandom]
           [java.util Base64]))

(def ^:private origin @#'ui/origin)
(def ^:private host @#'ui/host)
(def ^:private form-type @#'ui/form-type)
(def ^:private in-scenario @#'ui/in-scenario)
(def ^:private send! @#'ui/send!)
(def ^:private form @#'ui/form)
(def ^:private claims @#'ui/claims)
(def ^:private silent? @#'ui/silent?)
(def ^:private consents-of-session @#'ui/consents-of-session)
(def ^:private stored @#'sessions/stored)
(def ^:private db-second @#'sessions/db-second)

(def ^:private userinfo-world! @#'ui/world!)
(def ^:private userinfo-grant! @#'ui/grant!)
(def ^:private userinfo @#'ui/userinfo)
(def ^:private api-introspect @#'ui/introspect)
(def ^:private sensitive @#'ui/sensitive)
(def ^:private subject-answer @#'ui/subject-answer)
(def ^:private invalid-answer @#'ui/invalid-answer)
(def ^:private active-answer @#'ui/active-answer)
(def ^:private inactive-answer @#'ui/inactive-answer)

(def ^:private refresh-world! @#'intro/world!)
(def ^:private refresh-signing-keys! @#'intro/signing-keys!)
(def ^:private refresh-authorize! @#'intro/authorize!)
(def ^:private token! @#'intro/token!)
(def ^:private refresh-introspect @#'intro/introspect)
(def ^:private redirect @#'intro/redirect)
(def ^:private verifier @#'intro/verifier)

(use-fixtures :once with-database)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

;; --- mundo ------------------------------------------------------------------

(defn- with-both-sessions
  "O mundo de build, com :s2: it/account-fixture! abre duas sessões e as fixtures de mundo guardam só a primeira. A
  função real roda; só o retorno dela é anotado."
  [build]
  (let [real it/account-fixture!
        opened (atom nil)
        world (with-redefs [it/account-fixture! (fn [& args]
                                                  (let [account (apply real args)]
                                                    (reset! opened (:tokens account))
                                                    account))]
                (build))]
    (assoc world :s2 (second @opened))))

(defn- proof-key!
  "Chave de confirmação nova, só em memória."
  []
  (let [bytes (byte-array 32)]
    (.nextBytes (SecureRandom.) bytes)
    (logout-proof/proof-key (.encodeToString (Base64/getEncoder) bytes))))

(defn- replicas
  "[A B C]: A e B com a mesma chave de confirmação, C com outra. Os três sobre o mesmo runtime e as mesmas chaves de
  assinatura."
  [runtime-ds signing-keys]
  (let [shared (proof-key!)]
    (mapv #(server/handler runtime-ds origin true signing-keys %) [shared shared (proof-key!)])))

(defn- observer!
  "Prepara root para ler sessões: no banco descartável e sem registrar parâmetros, antes de receber o derivado."
  [root]
  (when-not (= database (:name (first (d/query root "SELECT current_database()::text AS name"))))
    (throw (ex-info "Conexão observadora fora do banco descartável" {})))
  (require-silent-superuser! root))

(defn- rows
  "As linhas destas sessões, com prazos e versão, por uma conexão que não é a do produto; nil para a que não existe."
  [root tokens]
  (mapv #(stored {:root root} %) tokens))

;; --- pedidos do logout ------------------------------------------------------

(defn- cookies [{:keys [realm]} session csrf]
  (str "idp_session_" realm "=" session (when csrf (str "; idp_csrf_" realm "=" csrf))))

(defn- visit
  "GET de um caminho do logout com os cookies dados."
  [world app path query session csrf]
  (send! world app (cond-> {:request-method :get :uri path
                            :headers {"host" host "cookie" (cookies world session csrf)}}
                     query (assoc :query-string query))))

(defn- end-session-path
  "O caminho do end_session_endpoint que app anuncia. Só é devolvido se o documento for o mapa exato com logout e o
  emissor e a URL forem os literais montados da origem confiável. Senão o cenário é interrompido, e a falha não leva o
  documento."
  [{:keys [realm] :as world} app]
  (let [issuer (str origin "/realms/" realm)
        literal (str issuer "/end-session")
        response (send! world app {:request-method :get :uri (str "/realms/" realm "/.well-known/openid-configuration")
                                   :headers {}})
        document (when (= 200 (:status response)) (json/read-str (:body response)))
        exact? (= (discovery-test/announced-with-logout issuer) document)
        trusted? (= [issuer literal] [(get document "issuer") (get document "end_session_endpoint")])]
    (check "descoberta exata, com logout, no issuer confiável" exact?)
    (check "emissor e end_session_endpoint são os literais" trusted?)
    (when-not (and exact? trusted?)
      (throw (ex-info "Descoberta fora do issuer confiável" {})))
    (.getRawPath (URI. literal))))

(defn- confirmation
  "GET da confirmação em app: a resposta e o que a tela leva."
  [world app path session csrf]
  (let [response (visit world app path nil session csrf)
        page (str (:body response))
        field #(second (re-find (re-pattern (str "name=\"" % "\" value=\"([^\"]+)\"")) page))]
    {:response response
     :action (second (re-find #"action=\"([^\"]+)\"" page))
     :cancel (second (re-find #"href=\"([^\"]+/cancel)\"" page))
     :csrf (field "csrf")
     :proof (field "proof")}))

(defn- confirm!
  "O POST do formulário de screen, como o navegador o envia, com a sessão dada no cookie."
  [world app {:keys [action csrf proof]} session]
  (send! world app {:request-method :post :uri action
                    :headers {"host" host "origin" origin "content-type" form-type
                              "cookie" (cookies world session csrf)}
                    :body (form {"csrf" csrf "proof" proof})}))

(defn- cookie-free? [response]
  (not-any? #(.equalsIgnoreCase "set-cookie" (str %)) (keys (:headers response))))

(defn- page?
  "Página local com este status e este texto, sem Location e sem Set-Cookie."
  [response status text]
  (and (= status (:status response))
       (str/includes? (str (:body response)) text)
       (nil? (get-in response [:headers "location"]))
       (cookie-free? response)))

(defn- refused? [response]
  (page? response 403 "A confirmação não pôde ser validada."))

(defn- ended? [response]
  (page? response 200 "O login único deste navegador neste realm foi encerrado."))

(defn- absent? [response]
  (page? response 200 "Não há sessão de login único ativa"))

(defn- redirected-to-confirmation? [response path]
  (and (= 303 (:status response))
       (= (str path "/confirm") (get-in response [:headers "location"]))
       (cookie-free? response)))

(defn- echoes?
  "Alguma resposta repete um destes valores."
  [responses values]
  (boolean (some (fn [response]
                   (let [text (str (:headers response) (:body response))]
                     (some #(str/includes? text %) values)))
                 responses)))

(defn- unexpired?
  "Todos os acessos ainda estão no prazo pelo relógio do primário, lido agora. Chamar depois das respostas que os
  recusam."
  [root tokens]
  (let [now (db-second {:root root})]
    (every? #(< now (get (claims %) "exp")) tokens)))

;; --- acessos ----------------------------------------------------------------

(defn- accesses
  "O UserInfo do consumidor e a introspecção da API irmã, por app."
  [world app own api-grant]
  [(userinfo world app :get (:access own))
   (api-introspect (assoc world :handler app) (:access api-grant))])

(defn- eligible [own]
  [(subject-answer (get (:identity own) "sub")) active-answer])

(def ^:private ineligible [invalid-answer inactive-answer])

(defn- renewable!
  "Uma concessão com renovação na sessão de world, já girada uma vez: o giro dela é permitido."
  [world]
  (let [{:keys [intent-id code]} (refresh-authorize! world)
        exchanged (token! world {"grant_type" "authorization_code" "redirect_uri" redirect "code" code
                                 "code_verifier" verifier})
        renewed (token! world {"grant_type" "refresh_token" "refresh_token" (get exchanged "refresh_token")})]
    {:intent-id intent-id :code code :spent (get exchanged "refresh_token")
     :access (get renewed "access_token") :refresh (get renewed "refresh_token")}))

(defn- refresh!
  "O status e o corpo de um giro por app, sem exigir sucesso."
  [{:keys [client-authorization paths] :as world} app token]
  (let [response (send! world app {:request-method :post :uri (:token paths)
                                   :headers {"content-type" form-type "authorization" client-authorization}
                                   :body (form {"grant_type" "refresh_token" "refresh_token" token})})]
    [(:status response) (json/read-str (:body response))]))

(defn- family
  "As gerações e a raiz da concessão, com a versão de cada linha, por outra conexão."
  [intent-id]
  {:generations (it/independent-query
                 (str "SELECT generation, used_at IS NULL AS unused, reused_at IS NULL AS unreused, "
                      "xmin::text AS version FROM oauth_refresh_generations WHERE intent_id = ? ORDER BY generation")
                 intent-id)
   :root (it/independent-query
          (str "SELECT revoked_at IS NULL AS live, xmin::text AS version FROM oauth_redemptions "
               "WHERE intent_id = ?")
          intent-id)})

(defn- current-refreshes
  "Quantas vezes este refresh é a geração vigente, a última e sem uso, da família. Ao banco vai só o digest, como no
  produto, numa conexão de root conferida de novo antes dele; daqui só sai a contagem."
  [root intent-id token]
  (require-silent-superuser! root)
  (:total (first (d/query root
                          (str "SELECT count(*) AS total FROM oauth_refresh_generations g "
                               "WHERE g.intent_id = ? AND g.digest = ? AND g.used_at IS NULL AND g.generation = "
                               "(SELECT max(m.generation) FROM oauth_refresh_generations m "
                               "WHERE m.intent_id = g.intent_id)")
                          intent-id (client-secret/digest token)))))

;; --- provas -----------------------------------------------------------------

(deftest logout-ends-only-the-confirmed-session-and-its-userinfo-and-introspection
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [realm-id user-id profile notes signing-keys] s1 :session s2 :s2 :as base}
           (with-both-sessions #(userinfo-world! admin-ds runtime-ds directory))
           _ (observer! root)
           [a b c] (replicas runtime-ds signing-keys)
           world (assoc base :handler a)
           elsewhere (:tokens (it/account-fixture! admin-ds runtime-ds "Logout outro realm"))
           second-session (assoc world :session s2)
           api-1 (userinfo-grant! world notes)
           own-1 (userinfo-grant! world profile)
           api-2 (userinfo-grant! second-session notes)
           own-2 (userinfo-grant! second-session profile)
           path (end-session-path world a)
           _ (check "B anuncia o mesmo destino" (= path (end-session-path world b)))
           sessions (into [s1 s2] elsewhere)
           before (rows root sessions)
           hint (form {"client_id" (:client profile) "id_token_hint" (:id-token own-1)})
           roots (fn [] (mapv #(:root (family %)) [(:intent-id api-1) (:intent-id own-1)]))]
       (check "há duas sessões da conta e duas de outro realm" (and (= 4 (count before)) (every? some? before)))
       (check "UserInfo e introspecção de S1 pendem de S1"
              (= 2 (consents-of-session realm-id user-id s1 (:intent-id api-1) (:intent-id own-1))))
       (check "os de S2 pendem de S2"
              (= 2 (consents-of-session realm-id user-id s2 (:intent-id api-2) (:intent-id own-2))))
       (doseq [app [a b]]
         (check "antes: os acessos de S1 valem" (= (eligible own-1) (accesses world app own-1 api-1)))
         (check "antes: os acessos de S2 valem" (= (eligible own-2) (accesses world app own-2 api-2))))

       (let [by-get (visit world a path hint s1 nil)
             by-post (send! world b {:request-method :post :uri path
                                     :headers {"host" host "origin" "https://app.example.test"
                                               "content-type" form-type "cookie" (cookies world s1 nil)}
                                     :body hint})]
         (check "começo por GET leva à confirmação" (redirected-to-confirmation? by-get path))
         (check "começo por POST leva à confirmação" (redirected-to-confirmation? by-post path))
         (check "o começo não toca sessão alguma" (= before (rows root sessions))))

       (let [confirm-path (str path "/confirm")
             screen (confirmation world a confirm-path s1 nil)
             csrf (:csrf screen)
             again (confirmation world b confirm-path s1 csrf)]
         (check "tela de A com formulário e cancelamento"
                (and (= 200 (:status (:response screen)))
                     csrf
                     (:proof screen)
                     (= [confirm-path (str path "/cancel")] ((juxt :action :cancel) screen))))
         (check "o CSRF criado em A vai no cookie"
                (str/starts-with? (str (get-in screen [:response :headers "set-cookie"]))
                                  (str "idp_csrf_" (:realm world) "=" csrf ";")))
         (check "B reaproveita o mesmo CSRF, sem novo cookie"
                (and (= 200 (:status (:response again))) (= csrf (:csrf again)) (cookie-free? (:response again))))
         (check "abrir a confirmação não renova nem altera sessão" (= before (rows root sessions)))

         (let [cancelled (visit world b (:cancel screen) nil s1 csrf)]
           (check "cancelar não sai" (page? cancelled 200 "Você não saiu."))
           (check "cancelar não toca sessão" (= before (rows root sessions)))
           (check "depois de cancelar os acessos de S1 valem"
                  (= (eligible own-1) (accesses world b own-1 api-1))))

         (let [crossed (confirm! world b screen s2)
               foreign (confirm! world c screen s1)]
           (check "prova de S1 com o cookie de S2 é recusada" (refused? crossed))
           (check "handler com outra chave recusa" (refused? foreign))
           (check "as duas sessões e o outro realm ficam como estavam" (= before (rows root sessions))))

         ;; A resposta fica retida: o efeito é lido por outra conexão antes de qualquer leitura dela.
         (let [roots-before (roots)
               held (confirm! world b screen s1)
               after (rows root sessions)]
           (check "S1 já não existe para outra conexão" (nil? (first after)))
           (check "S2 e o outro realm intactos" (= (subvec before 1) (subvec after 1)))

           ;; Até aqui só o primeiro POST confirmado agiu: nem repetição, nem prova trocada.
           (doseq [app [a b]]
             (check "primeiro POST: UserInfo de S1 é 401 e a introspecção, inativa"
                    (= ineligible (accesses world app own-1 api-1)))
             (check "primeiro POST: os acessos de S2 valem" (= (eligible own-2) (accesses world app own-2 api-2))))
           (check "primeiro POST: os tokens de S1 perderam o acesso ainda dentro do prazo"
                  (unexpired? root [(:access own-1) (:access api-1)]))
           (check "cada concessão de S1 tinha uma raiz única e viva antes de sair"
                  (= [[true] [true]] (mapv #(mapv :live %) roots-before)))
           (check "primeiro POST: as raízes de S1 seguem vivas e na mesma versão" (= roots-before (roots)))

           (check "a resposta retida confirma a saída sem Set-Cookie" (ended? held))

           (let [repeated (mapv #(confirm! world % screen s1) [a b])
                 stale (mapv #(confirm! world % screen s2) [a b])]
             (check "repetir com S1 ausente é idempotente" (every? absent? repeated))
             (check "a prova de S1 não derruba S2" (every? refused? stale))
             (check "nada mais mudou" (= after (rows root sessions)))
             (check "as respostas finais não repetem cookie, CSRF, prova nem ID token"
                    (not (echoes? (into [held] (concat repeated stale))
                                  [s1 s2 csrf (:proof screen) (:id-token own-1)])))))

         (doseq [app [a b]]
           (check "depois: UserInfo de S1 é 401 e a introspecção, inativa"
                  (= ineligible (accesses world app own-1 api-1)))
           (check "depois: os acessos de S2 valem" (= (eligible own-2) (accesses world app own-2 api-2))))
         (check "os tokens de S1 perderam o acesso ainda dentro do prazo"
                (unexpired? root [(:access own-1) (:access api-1)]))
         (check "nada sensível nos logs"
                (silent? world (into (sensitive world api-1 own-1 api-2 own-2)
                                     (concat sessions [csrf (:proof screen)])))))))))

(deftest logout-ends-the-refresh-of-the-confirmed-session-without-consuming-it
  (in-scenario
   (fn [admin-ds runtime-ds root directory]
     (let [{:keys [realm realm-id user-id api client-secret client-authorization] s1 :session s2 :s2 :as base}
           (with-both-sessions #(refresh-world! admin-ds runtime-ds directory))
           _ (observer! root)
           [a b _] (replicas runtime-ds (refresh-signing-keys! realm))
           world (assoc base :handler a)
           gone (renewable! world)
           kept (renewable! (assoc world :session s2))
           introspected (fn [app grant]
                          (refresh-introspect world app (:authorization api) (str "token=" (:access grant))))
           path (end-session-path world a)
           before (rows root [s1 s2])
           family-before (family (:intent-id gone))]
       (check "há duas sessões" (and (= 2 (count before)) (every? some? before)))
       (check "cada concessão pende da própria sessão"
              (= [1 1] [(consents-of-session realm-id user-id s1 (:intent-id gone) (:intent-id gone))
                        (consents-of-session realm-id user-id s2 (:intent-id kept) (:intent-id kept))]))
       (check "a família de S1 está viva, com a geração atual sem uso"
              (and (= [false true] (mapv :unused (:generations family-before)))
                   (= [true] (mapv :live (:root family-before)))))
       (check "o refresh de S1 a apresentar é o da geração vigente e sem uso"
              (= 1 (current-refreshes root (:intent-id gone) (:refresh gone))))
       (check "controle negativo: o refresh já gasto não passa"
              (= 0 (current-refreshes root (:intent-id gone) (:spent gone))))
       (doseq [app [a b]
               grant [gone kept]]
         (check "antes: introspecção ativa" (= active-answer (introspected app grant))))

       (let [started (visit world a path nil s1 nil)
             screen (confirmation world a (str (get-in started [:headers "location"])) s1 nil)
             held (confirm! world b screen s1)
             after (rows root [s1 s2])]
         (check "começo sem hint leva à confirmação" (redirected-to-confirmation? started path))
         (check "S1 já não existe para outra conexão" (nil? (first after)))
         (check "S2 intacta" (= (second before) (second after)))

         ;; Até aqui só o primeiro POST confirmado agiu: nenhum giro depois dele.
         (doseq [app [a b]]
           (check "primeiro POST: a introspecção de S1 fica inativa" (= inactive-answer (introspected app gone)))
           (check "primeiro POST: a introspecção de S2 segue ativa" (= active-answer (introspected app kept))))
         (check "primeiro POST: o token de S1 perdeu o acesso ainda dentro do prazo"
                (unexpired? root [(:access gone)]))
         (check "primeiro POST: a família de S1 não mudou" (= family-before (family (:intent-id gone))))

         (check "a resposta retida confirma a saída sem Set-Cookie" (ended? held))

         (doseq [app [a b]]
           (check "o giro antes permitido é recusado"
                  (= [400 {"error" "invalid_grant"}] (refresh! world app (:refresh gone))))
           (check "a introspecção de S1 fica inativa" (= inactive-answer (introspected app gone)))
           (check "a introspecção de S2 segue ativa" (= active-answer (introspected app kept))))
         (check "a recusa não consome geração nem revoga a raiz" (= family-before (family (:intent-id gone))))
         (check "o token de S1 perdeu o acesso ainda dentro do prazo" (unexpired? root [(:access gone)]))
         (check "o giro de S2 segue permitido em B"
                (get (token! (assoc world :handler b) {"grant_type" "refresh_token" "refresh_token" (:refresh kept)})
                     "refresh_token"))
         (check "nada sensível nos logs"
                (silent? world [s1 s2 (:csrf screen) (:proof screen) client-secret (subs client-authorization 6)
                                (:secret api) (subs (:authorization api) 6) verifier
                                (:code gone) (:spent gone) (:refresh gone) (:access gone)
                                (:code kept) (:spent kept) (:refresh kept) (:access kept)])))))))
