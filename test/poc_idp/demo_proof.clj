(ns poc-idp.demo-proof
  "Demos opt-in no PostgreSQL de teste. A jornada usa um processo Node e a renomeação de realm, um por tentativa. As
  entradas sintéticas vão só por stdin."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :as test :refer [is]]
            [poc-idp.access :as access]
            [poc-idp.applications :as apps]
            [poc-idp.auth :as auth]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.installation-policy-test :as installation-policy]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-credentials :as introspection]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-userinfo-route-test :as userinfo]
            [poc-idp.oauth.logout-proof :as logout]
            [poc-idp.realms :as realms]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.server.cookies :as cookies]
            [poc-idp.services :as services]
            [ring.adapter.jetty :as jetty])
  (:import [java.lang ProcessBuilder$Redirect]
           [java.nio.charset StandardCharsets]
           [java.security SecureRandom]
           [java.util Base64 UUID]
           [java.util.concurrent TimeUnit]))

(def ^:private origin "https://127.0.0.1:18443")
(def ^:private web "https://localhost:18444")
(def ^:private sso "https://localhost:18445")
(def ^:private api "https://localhost:18446")

(defn- legacy-create!
  "Deixa o create sintético como uma linha anterior à autoria, sem autor, papéis nem alvo e sem DDL."
  [service correlation]
  (when-not (= [{:correlation correlation}]
               (it/independent-query
                "UPDATE public.service_events SET actor = NULL, actor_role = NULL, connection_role = NULL, target = NULL
                  WHERE correlation = ? AND service_id = ? AND action = 'create' RETURNING correlation"
                correlation service))
    (throw (ex-info "Linha legada não simulada" {}))))

(defn- prepare! [admin runtime directory]
  (let [{:keys [realm-id user-id email password]} (it/account-fixture! admin runtime "Demos")
        guest (d/account! admin realm-id "guest")
        chief (d/account! admin realm-id "admin")
        realm (str realm-id)
        user (str user-id)
        file #(str (files/child directory %))
        profile (str (:id (resources/create! admin realm "idp-userinfo" "internal" (str "https://userinfo.invalid/realms/" realm))))
        resource (str (:id (resources/create! admin realm "demo" "prod" api)))
        register (fn [label at create]
                   (let [app (str (:id (apps/create! admin realm label user)))
                         client (str (:id (create admin realm app (str at "/callback"))))]
                     (access/grant! admin realm app user)
                     (resources/set-client-scopes! admin realm app client profile ["userinfo:read"])
                     (resources/set-client-scopes! admin realm app client resource ["demo:read"])
                     [app client]))]
    (auth/operator-write! admin realm-id (:id chief) "grant_admin")
    (resources/add-scope! admin realm resource "demo:read")
    (resources/add-scope! admin realm profile "userinfo:read")
    (introspection/add-credential! admin realm resource (file "api"))
    (let [[app client] (register "Web" web clients/create!)
          [other confidential] (register "SSO" sso clients/create-confidential!)
          mark (:scope_mark (resources/get-client-refresh admin realm other confidential resource))
          created (services/operate! admin ["create" realm app (str/join " " (sort services/scopes))])
          service (str (:service_id created))
          rotated (services/operate! admin ["rotate" realm service (file "m2m")])]
      (legacy-create! (:service_id created) (:correlation created))
      (clients/add-credential! admin realm other confidential (file "sso"))
      (resources/set-client-refresh! admin realm other confidential resource true (str mark))
      {:realm realm-id :user_id user :guest (:id guest) :email email :password password :session (d/login runtime chief)
       :audit {:create (:correlation created) :rotate (:correlation rotated) :credential (:credential_id rotated)}
       :env {:IDP_ORIGIN origin :REALM realm :WEB_ORIGIN web :SSO_ORIGIN sso :API_ORIGIN api
             :WEB_CLIENT client :SSO_CLIENT confidential :SSO_SECRET_FILE (file "sso")
             :VALIDATION "online" :RESOURCE_ID resource :RESOURCE_SECRET_FILE (file "api")
             :APPLICATION app :SERVICE service :SECRET_FILE (file "m2m")}})))

(defn- journey! [fixture]
  (let [builder (ProcessBuilder. ["node" "demos/journey.ts"])
        env (.environment builder)]
    (.clear env)
    (doseq [key ["PATH" "TLS_CERT" "TLS_KEY" "NODE_EXTRA_CA_CERTS" "OIDC_PROBE"]]
      (when-let [value (System/getenv key)] (.put env key value)))
    (.redirectOutput builder ProcessBuilder$Redirect/INHERIT)
    (.redirectError builder ProcessBuilder$Redirect/INHERIT)
    (let [process (.start builder)]
      (try
        (with-open [writer (.outputWriter process)] (.write writer (json/write-str fixture)))
        (when-not (and (.waitFor process 60 TimeUnit/SECONDS) (zero? (.exitValue process)))
          (throw (ex-info "Demos incompletas" {})))
        (finally (when (.isAlive process) (.destroyForcibly process) (.waitFor process)))))))

(defn- https! [handler]
  (jetty/run-jetty handler {:ssl? true :http? false :host "127.0.0.1" :ssl-port 18443
                            :keystore (System/getenv "DEMO_STORE") :key-password "synthetic" :join? false}))

(defn- exercise! [directory]
  (with-open [admin (db/datasource :admin)
              runtime (db/datasource :runtime)]
    (let [fixture (prepare! admin runtime directory)
          signing (#'userinfo/signing-keys! (:realm fixture))
          proof (logout/proof-key (.encodeToString (Base64/getEncoder) (.generateSeed (SecureRandom.) 32)))
          handler (server/handler runtime origin true signing proof)
          srv (https! handler)]
      (try (journey! fixture) (finally (.stop srv))))))

;; --- renomeação de realm pelo titular da instalação -----------------------------

(def ^:private rename-path #"/realms/[^/]+/installation/realms/[^/]+/rename")

;; A única linha que o filho pode escrever: a correlação canônica ou a palavra lost.
(def ^:private rename-line #"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|lost)\n?")

(defn- node-rename!
  "Um processo por tentativa. O pedido vai só por stdin, o ambiente leva o PATH e a CA e stderr é descartado. Devolve a
  linha de quem saiu com 0; qualquer outro fim lança sem repassar nada do que o filho escreveu."
  [input]
  (let [builder (ProcessBuilder. ["node" "demos/rename.ts"])
        env (.environment builder)]
    (.clear env)
    (doseq [key ["PATH" "NODE_EXTRA_CA_CERTS"]]
      (when-let [value (System/getenv key)] (.put env key value)))
    (.redirectError builder ProcessBuilder$Redirect/DISCARD)
    (let [process (.start builder)
          output (future (.readNBytes (.getInputStream process) 64))]
      (try
        (with-open [writer (.outputWriter process StandardCharsets/UTF_8)]
          (.write writer (json/write-str input)))
        (let [octets (when (and (.waitFor process 60 TimeUnit/SECONDS) (zero? (.exitValue process)))
                       (deref output 5000 nil))
              [_ line] (some->> ^bytes octets (#(String. ^bytes % StandardCharsets/UTF_8)) (re-matches rename-line))]
          (or line (throw (ex-info "Renomeação não comprovada" {}))))
        (finally
          (when (.isAlive process) (.destroyForcibly process) (.waitFor process))
          (future-cancel output))))))

(defn- observing
  "Guarda, só da rota de renomear, método, caminho, status e correlação de cada resposta."
  [app seen]
  (fn [{:keys [request-method uri] :as request}]
    (let [response (app request)]
      (when (re-matches rename-path (str uri))
        (swap! seen conj {:method request-method :path uri :status (:status response)
                          :correlation (get-in response [:headers "x-correlation-id"])}))
      response)))

(defn- require!
  "Só o booleano chega ao relatório. Falso reprova e para antes do passo seguinte: nada é repetido."
  [held label]
  (let [held (boolean held)]
    (is held label)
    (when-not held (throw (ex-info "Prova interrompida" {})))))

(defn- trail []
  (it/independent-query
   (str "SELECT actor_realm_id, actor_user_id, target_realm_id, result, changed, correlation "
        "FROM idp_installation.realm_rename_events ORDER BY id")))

(defn- realm-name [realm-id]
  (:display_name (first (it/independent-query "SELECT display_name FROM public.realms WHERE id = ?" realm-id))))

(defn- attempt!
  "Um processo com a sessão dada. Depois do fim dele, exige uma só chegada com status, na saída a correlação dela (ou
  lost), a trilha inteira igual a events, mais a linha desta tentativa quando há troca, e o nome do alvo. Devolve a
  trilha esperada."
  [{:keys [master target holder seen]} events {:keys [mode session new-name status changes? final-name]}]
  (let [before (count @seen)
        line (node-rename! {:origin origin :master (str master) :target (str target) :session session
                            :csrf (cookies/new-token) :name new-name :mode mode})
        arrivals (subvec @seen before)
        {:keys [path correlation] verb :method answered :status} (first arrivals)]
    (require! (= 1 (count arrivals)) (str mode ": uma só chegada"))
    (require! (and (= :post verb) (= path (str "/realms/" master "/installation/realms/" target "/rename")))
              (str mode ": POST na rota do alvo"))
    (require! (= status answered) (str mode ": status " status))
    (require! (parse-uuid (str correlation)) (str mode ": correlação do servidor"))
    (require! (= line (if (= "lost" mode) "lost" correlation)) (str mode ": saída do processo"))
    (let [events (cond-> events
                   changes? (conj {:actor_realm_id master :actor_user_id (:user-id holder) :target_realm_id target
                                   :result "ok" :changed true :correlation (parse-uuid correlation)}))]
      (require! (= events (trail)) (str mode ": trilha com ator, alvo, changed e correlação"))
      (require! (= final-name (realm-name target)) (str mode ": nome final do alvo"))
      events)))

(defn- rename!
  "Sobre a instalação pronta: um alvo novo, o handler de produção no mesmo endereço e certificado e três processos em
  série, do titular, da conta comum e do titular com a resposta perdida no cliente."
  [stage {:keys [admin runtime holder common]}]
  (let [master (:realm-id holder)
        target (:id (realms/create! admin (str "Alvo " (UUID/randomUUID))))
        [accepted refused unheard] (repeatedly 3 #(str "Renomeado " (UUID/randomUUID)))
        seen (atom [])
        context {:master master :target target :holder holder :seen seen}
        srv (https! (observing (server/handler runtime origin true) seen))]
    (try
      (let [events (reduce (fn [events step]
                             (reset! stage (:mode step))
                             (attempt! context events step))
                           []
                           [{:mode "ok" :session (:token holder) :new-name accepted
                             :status 200 :changes? true :final-name accepted}
                            {:mode "forbidden" :session (:token common) :new-name refused
                             :status 403 :changes? false :final-name accepted}
                            {:mode "lost" :session (:token holder) :new-name unheard
                             :status 200 :changes? true :final-name unheard}])]
        (require! (= 3 (count @seen) (count (set (map :correlation @seen))))
                  "exatos três pedidos, com correlações distintas")
        (require! (= 2 (count events) (count (trail))) "exatos dois eventos"))
      (finally (.stop srv)))))

;; --- sumário ---------------------------------------------------------------

(defn- journey-proof! []
  (logging/with-limits 0 #(files/with-private-directory exercise!)))

(defn- rename-proof!
  "A renomeação sobre a instalação de with-installation, uma vez. O callback tem de chegar ao fim: sem isso a prova
  falha, mesmo sem exceção."
  [stage]
  (let [completed (atom false)]
    (installation-policy/with-installation
      (fn [world]
        (rename! stage world)
        (reset! completed true)))
    (is (true? @completed) "a fixture da renomeação concluiu")))

(defn run-proof
  "Jornada e renomeação, nesta ordem, com o sumário de clojure.test para o runner. Exceção vira falha com a classe e a
  etapa, sem a mensagem."
  []
  (binding [test/*report-counters* (ref test/*initial-report-counters*)]
    (let [stage (atom "jornada")]
      (try
        (journey-proof!)
        (reset! stage "preparação da renomeação")
        (rename-proof! stage)
        (catch Throwable failure
          (is false (str "exceção " (.getSimpleName (class failure)) " na etapa " @stage))))
      (let [summary (assoc @test/*report-counters* :type :summary)]
        (test/do-report summary)
        summary))))
