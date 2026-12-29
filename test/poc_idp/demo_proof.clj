(ns poc-idp.demo-proof
  "Demos opt-in no PostgreSQL de teste. Um único processo Node lê as entradas sintéticas por stdin."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [poc-idp.access :as access]
            [poc-idp.applications :as apps]
            [poc-idp.auth :as auth]
            [poc-idp.client-credential-unit-test :as files]
            [poc-idp.clients :as clients]
            [poc-idp.db :as db]
            [poc-idp.delegation-test :as d]
            [poc-idp.integration-test :as it]
            [poc-idp.introspection-credentials :as introspection]
            [poc-idp.login-logging :as logging]
            [poc-idp.oauth-userinfo-route-test :as userinfo]
            [poc-idp.oauth.logout-proof :as logout]
            [poc-idp.resources :as resources]
            [poc-idp.server :as server]
            [poc-idp.services :as services]
            [ring.adapter.jetty :as jetty])
  (:import [java.lang ProcessBuilder$Redirect]
           [java.security SecureRandom]
           [java.util Base64]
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

(defn- exercise! [directory]
  (with-open [admin (db/datasource :admin)
              runtime (db/datasource :runtime)]
    (let [fixture (prepare! admin runtime directory)
          signing (#'userinfo/signing-keys! (:realm fixture))
          proof (logout/proof-key (.encodeToString (Base64/getEncoder) (.generateSeed (SecureRandom.) 32)))
          handler (server/handler runtime origin true signing proof)
          srv (jetty/run-jetty handler {:ssl? true :http? false :host "127.0.0.1" :ssl-port 18443
                                        :keystore (System/getenv "DEMO_STORE") :key-password "synthetic" :join? false})]
      (try (journey! fixture) (finally (.stop srv))))))

(defn run-proof []
  (logging/with-limits 0 #(files/with-private-directory exercise!))
  {:fail 0 :error 0})
