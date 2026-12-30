(ns poc-idp.auth
  (:require [clojure.string :as str]
            [poc-idp.credential :as credential]
            [poc-idp.password-policy :as password-policy]
            [poc-idp.password-hash-provider :as password-hash-provider]
            [poc-idp.db :as db]
            [poc-idp.login-verification :as login-verification]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import [java.security MessageDigest SecureRandom]
           [java.sql Connection]
           [java.util Base64 Locale UUID]
           [javax.sql DataSource]))

(def ^:private random (SecureRandom.))

(declare require-silent-parameters!)

(defn- realms-id [value]
  (if (instance? UUID value)
    value
    (try (UUID/fromString value)
         (catch Exception _ (throw (ex-info "UUID inválido" {:code :invalid-uuid}))))))

(defn lock-realm! [tx realm-id]
  (jdbc/execute-one! tx ["SELECT pg_advisory_xact_lock(hashtextextended(?, 0))" (str realm-id)]))

(def ^:private email-pattern
  #"(?i)[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")

(defn normalize-email [value]
  (let [email (when (string? value) (.toLowerCase ^String (str/trim value) Locale/ROOT))
        local-part (first (str/split (or email "") #"@" 2))]
    (if (and email (<= (count email) 254) (<= (count local-part) 64)
             (re-matches email-pattern email))
      email
      (throw (ex-info "E-mail inválido" {:code :invalid-email})))))

(defn valid-email? [value]
  (try (normalize-email value) true
       (catch clojure.lang.ExceptionInfo _ false)))

(defn hash-password [^chars password]
  (try
    (password-policy/require-valid! password)
    (password-hash-provider/hash-password password)
    (finally (credential/wipe! password))))

(defn provision! [ds realm-id email password]
  (try
    (let [realm-id (realms-id realm-id)
          email (normalize-email email)
          password-hash (hash-password password)
          user-id (UUID/randomUUID)]
      (jdbc/with-transaction [tx ds]
        (lock-realm! tx realm-id)
        (when-not (jdbc/execute-one! tx ["SELECT id FROM realms WHERE id = ? AND active = TRUE" realm-id])
          (throw (ex-info "Realm indisponível" {:code :not-found})))
        (or (jdbc/execute-one! tx
                               ["INSERT INTO realm_users (id, realm_id, email, password_hash) VALUES (?, ?, ?, ?) ON CONFLICT (realm_id, email) DO NOTHING RETURNING id"
                                user-id realm-id email password-hash]
                               {:builder-fn rs/as-unqualified-lower-maps})
            (jdbc/execute-one! tx ["SELECT id FROM realm_users WHERE realm_id = ? AND email = ?" realm-id email]
                               {:builder-fn rs/as-unqualified-lower-maps}))))
    (finally (credential/wipe! password))))

(defn allow-attempt? [ds realm-id email]
  (let [row (jdbc/execute-one! ds
                               ["INSERT INTO login_attempts (realm_id, email, attempts, window_started_at) VALUES (?, ?, 1, now()) ON CONFLICT (realm_id, email) DO UPDATE SET attempts = CASE WHEN login_attempts.window_started_at < now() - interval '15 minutes' THEN 1 ELSE login_attempts.attempts + 1 END, window_started_at = CASE WHEN login_attempts.window_started_at < now() - interval '15 minutes' THEN now() ELSE login_attempts.window_started_at END RETURNING attempts"
                                realm-id email]
                               {:builder-fn rs/as-unqualified-lower-maps})]
    (<= (:attempts row) 5)))

(defn authenticate-result!
  "Internal integration result. Login may request a conditional update candidate; account absence and bad password share an outcome."
  ([ds realm-id email password] (authenticate-result! ds realm-id email password {}))
  ([ds realm-id email password {:keys [rehash?]}]
   (try
     (let [realm-id (realms-id realm-id)]
       (if-not (valid-email? email)
         (do (password-hash-provider/verify-result nil password) {:outcome :invalid-credentials})
         (let [email (normalize-email email)]
           (if-not (allow-attempt? ds realm-id email)
             {:outcome :attempt-limit}
             (let [user (jdbc/execute-one! ds
                                           ["SELECT u.id, u.realm_id, u.password_hash, u.auth_epoch, r.session_epoch FROM realm_users u JOIN realms r ON r.id = u.realm_id WHERE u.realm_id = ? AND u.email = ? AND u.active = TRUE AND r.active = TRUE"
                                            realm-id email]
                                           {:builder-fn rs/as-unqualified-lower-maps})
                   result (password-hash-provider/verify-result (:password_hash user) password (boolean rehash?))]
               (if (and user (:valid? result))
                 (cond-> {:outcome :authenticated :account (dissoc user :password_hash)}
                   (:password-hash-update result)
                   (assoc :rehash-context {:realm-id realm-id
                                           :user-id (:id user)
                                           :auth-epoch (:auth_epoch user)
                                           :session-epoch (:session_epoch user)
                                           :verified-password-hash (:verified-password-hash result)
                                           :password-hash-update (:password-hash-update result)}))
                 {:outcome :invalid-credentials}))))))
     (finally (credential/wipe! password)))))

(defn authenticate! [ds realm-id email password]
  (let [{:keys [account outcome]} (authenticate-result! ds realm-id email password)]
    (when (= :authenticated outcome) account)))

(defn- digest [^String token]
  (.digest (MessageDigest/getInstance "SHA-256") (.getBytes token "UTF-8")))

(defn- new-session-token []
  (let [token-bytes (byte-array 32)]
    (.nextBytes random token-bytes)
    (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) token-bytes)))

(defn- issue-login-session! [ds account rehash-context correlation bind!]
  (let [realm-id (:realm_id account)
        user-id (:id account)
        token (new-session-token)
        token-hash (digest token)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (lock-realm! tx realm-id)
      (let [realm (jdbc/execute-one! tx ["SELECT session_epoch FROM realms WHERE id = ? AND active = TRUE" realm-id]
                                     {:builder-fn rs/as-unqualified-lower-maps})
            current (jdbc/execute-one! tx ["SELECT id, password_hash, auth_epoch FROM realm_users WHERE realm_id = ? AND id = ? AND active = TRUE"
                                           realm-id user-id]
                                       {:builder-fn rs/as-unqualified-lower-maps})]
        (when-not (and realm current
                       (= (:session_epoch account) (:session_epoch realm))
                       (= (:auth_epoch account) (:auth_epoch current)))
          (throw (ex-info "Conta indisponível" {:code :account-unavailable})))
        (when-not (jdbc/execute-one! tx
                                     ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) VALUES (?, ?, ?, statement_timestamp() + interval '30 minutes', statement_timestamp() + interval '8 hours') RETURNING token_hash"
                                      token-hash realm-id user-id]
                                     {:builder-fn rs/as-unqualified-lower-maps})
          (throw (ex-info "Conta indisponível" {:code :account-unavailable})))
        ;; Vínculo ao pedido que exige autenticação própria: mesma transação, depois do INSERT e antes do rehash.
        (when (and bind! (not (bind! tx token-hash)))
          (throw (ex-info "Tentativa de login superada" {:code :login-attempt-superseded})))
        ;; A same-epoch PHC change can only be a competing rehash; keep the authenticated login and discard ours.
        (when (and rehash-context
                   (= (:verified-password-hash rehash-context) (:password_hash current)))
          (require-silent-parameters! tx)
          (let [result (jdbc/execute-one! tx
                                          ["SELECT rehash_status FROM idp_api.rehash_password_for_login(?::uuid, ?::text, ?::uuid, ?::bigint, ?::text, ?::uuid)"
                                           realm-id token user-id (:auth_epoch account)
                                           (:password-hash-update rehash-context) correlation]
                                          {:builder-fn rs/as-unqualified-lower-maps})]
            (when-not (= "ok" (:rehash_status result))
              (throw (ex-info "Sessão indisponível" {:code :account-unavailable})))))))
    {:account account :session token}))

(defn code-sent?
  "Há segundo fator a conferir? Ausente ou literalmente vazio é login por senha; qualquer outro valor, inclusive só
  espaços, é código. Único ponto dessa escolha."
  [code]
  (not (contains? #{nil ""} code)))

(defn- binding-valid? [binding]
  (and (map? binding)
       (= #{:intent-id :cookie-hash :attempt} (set (keys binding)))
       (uuid? (:intent-id binding))
       (bytes? (:cookie-hash binding))
       (= 32 (alength ^bytes (:cookie-hash binding)))
       (uuid? (:attempt binding))))

(defn- options-valid?
  "Com código exige o verificador, recusa a chave :bind! mesmo nil e só aceita :mfa-binding completo. Sem código não há
  o que publicar vinculado, e a chave :mfa-binding é recusada."
  [{:keys [code verifier mfa-binding] :as options}]
  (let [bound? (contains? options :mfa-binding)]
    (if (code-sent? code)
      (and (some? verifier)
           (not (contains? options :bind!))
           (or (not bound?) (binding-valid? mfa-binding)))
      (not bound?))))

(defn- issue-factor-session!
  "Depois da senha: cobra e confere o código no verificador e publica a sessão num só comando. nil é recusa."
  [{:keys [datasource encryption-key]} account code clock mfa-binding]
  (when-let [{:keys [credential-id step]} (login-verification/verify-code! datasource encryption-key account code clock)]
    (let [token (new-session-token)]
      (when (login-verification/publish-session! datasource account credential-id step (digest token) mfa-binding)
        {:account account :session token}))))

(defn login-session!
  "Verifica a senha e abre sessão; o PHC validado fica apenas no contexto interno do rehash opcional. Devolve nil na
  recusa e zera a senha em qualquer resultado. Opções de composição interna:

  :code        código do segundo fator, conforme code-sent?. Sem :verifier, recusa sem consultar conta nem senha. Com
               ele, a senha é conferida sem rehash antes de o fator ser cobrado.
  :verifier    o mapa de poc-idp.mfa-pool/open!. :clock devolve os milissegundos UTC; por padrão, o do sistema.
  :bind!       só sem código: recebe a transação e o digest da sessão inserida, sob a trava do realm; devolver falso
               desfaz a sessão, dispensa o rehash e lança :login-attempt-superseded.
  :mfa-binding só com código: {:intent-id :cookie-hash :attempt}, publicado junto da sessão."
  ([ds realm-id email password correlation]
   (login-session! ds realm-id email password correlation {}))
  ([ds realm-id email password correlation {:keys [code verifier clock bind! mfa-binding] :as options}]
   (try
     (when (options-valid? options)
       (let [factor? (code-sent? code)
             {:keys [account outcome rehash-context]}
             (authenticate-result! ds realm-id email password {:rehash? (not factor?)})]
         (when (= :authenticated outcome)
           (if factor?
             (issue-factor-session! verifier account code (or clock #(System/currentTimeMillis)) mfa-binding)
             (issue-login-session! ds account rehash-context correlation bind!)))))
     (finally (credential/wipe! password)))))

(defn issue-session! [ds realm-id user-id expected-epoch expected-auth-epoch]
  (let [realm-id (realms-id realm-id)
        token (new-session-token)
        hash (digest token)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (lock-realm! tx realm-id)
      (when-not (jdbc/execute-one! tx ["SELECT id FROM realms WHERE id = ? AND active = TRUE AND session_epoch = ?" realm-id expected-epoch])
        (throw (ex-info "Realm indisponível" {:code :realm-unavailable})))
      (when-not (jdbc/execute-one! tx
                                   ["INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) SELECT ?, ?, u.id, statement_timestamp() + interval '30 minutes', statement_timestamp() + interval '8 hours' FROM realm_users u WHERE u.realm_id = ? AND u.id = ? AND u.active = TRUE AND u.auth_epoch = ? RETURNING token_hash"
                                    hash realm-id realm-id user-id expected-auth-epoch])
        (throw (ex-info "Conta indisponível" {:code :account-unavailable}))))
    token))

(defn- session-token? [token]
  (boolean (and token (re-matches #"[A-Za-z0-9_-]{40,50}" token))))

(defn- touch-session
  "Confirma a sessão vigente e renova o prazo ocioso. Chamar somente depois da trava do realm."
  [tx realm-id token]
  (jdbc/execute-one! tx
                     ["UPDATE realm_sessions AS s SET last_seen_at = statement_timestamp(), idle_expires_at = LEAST(statement_timestamp() + interval '30 minutes', s.absolute_expires_at) FROM realm_users AS u, realms AS r WHERE s.realm_id = ? AND s.token_hash = ? AND u.id = s.user_id AND u.realm_id = s.realm_id AND u.active = TRUE AND r.id = s.realm_id AND r.active = TRUE AND s.idle_expires_at > statement_timestamp() AND s.absolute_expires_at > statement_timestamp() RETURNING u.id, u.email"
                      realm-id (digest token)]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn session-user [ds realm-id token]
  (let [realm-id (realms-id realm-id)]
    (when (session-token? token)
      (jdbc/with-transaction [tx ds]
        (lock-realm! tx realm-id)
        (touch-session tx realm-id token)))))

(defn revoke-session! [ds realm-id token]
  (let [realm-id (realms-id realm-id)]
    (when token
      (jdbc/with-transaction [tx ds]
        (lock-realm! tx realm-id)
        (jdbc/execute! tx ["DELETE FROM realm_sessions WHERE realm_id = ? AND token_hash = ?" realm-id (digest token)])))))

(defn revoke-realm-sessions! [tx realm-id]
  (jdbc/execute! tx ["DELETE FROM realm_sessions WHERE realm_id = ?" realm-id]))

(defn realm-active! [tx realm-id]
  (when-not (jdbc/execute-one! tx ["SELECT id FROM realms WHERE id = ? AND active = TRUE" realm-id])
    (throw (ex-info "Realm indisponível" {:code :realm-unavailable}))))

(defn- user-by-id [tx realm-id user-id]
  (jdbc/execute-one! tx ["SELECT id, realm_id, email, active, created_at FROM realm_users WHERE realm_id = ? AND id = ?"
                         realm-id user-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn list-users [ds realm-id]
  (let [realm-id (realms-id realm-id)]
    (jdbc/with-transaction [tx ds]
      (realm-active! tx realm-id)
      (jdbc/execute! tx ["SELECT id, realm_id, email, active, created_at FROM realm_users WHERE realm_id = ? ORDER BY created_at, id" realm-id]
                     {:builder-fn rs/as-unqualified-lower-maps}))))

(defn get-user [ds realm-id target]
  (let [realm-id (realms-id realm-id)
        user-id (try (UUID/fromString target) (catch Exception _ nil))]
    (jdbc/with-transaction [tx ds]
      (realm-active! tx realm-id)
      (or (jdbc/execute-one! tx
                             (if user-id
                               ["SELECT id, realm_id, email, active, created_at FROM realm_users WHERE realm_id = ? AND id = ?"
                                realm-id user-id]
                               ["SELECT id, realm_id, email, active, created_at FROM realm_users WHERE realm_id = ? AND email = ?"
                                realm-id (normalize-email target)])
                             {:builder-fn rs/as-unqualified-lower-maps})
          (throw (ex-info "Conta não encontrada" {:code :not-found}))))))

(defn- write-account!
  "Escreve conta ou mandato pela função única, que trava o realm e decide depois da espera.
  Token nulo é o caminho do operador, conferido pelo login SQL; a recusa volta como :code."
  [tx realm-id user-id action token correlation]
  (let [row (jdbc/execute-one! tx
                               ["SELECT write_status, write_outcome, write_changed, write_sessions_revoked, write_event_id FROM idp_api.account_write(?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)"
                                realm-id user-id action token correlation]
                               {:builder-fn rs/as-unqualified-lower-maps})
        status (:write_status row)]
    (when-not (= "ok" status)
      (throw (ex-info "Escrita de conta recusada" {:code (keyword (str/replace status "_" "-"))})))
    {:realm_id realm-id
     :user (user-by-id tx realm-id user-id)
     :changed (:write_changed row)
     :outcome (:write_outcome row)
     :sessions_revoked (:write_sessions_revoked row)
     :event_id (:write_event_id row)
     :correlation correlation}))

(defn operator-write!
  "action: suspend, reactivate, grant_admin ou revoke_admin, com o login SQL do operador."
  [ds realm-id user-id action]
  (let [realm-id (realms-id realm-id)
        user-id (realms-id user-id)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (write-account! tx realm-id user-id action nil (UUID/randomUUID)))))

(defn set-user-active! [ds realm-id user-id active]
  (operator-write! ds realm-id user-id (if active "reactivate" "suspend")))

;; --- administrador delegado --------------------------------------------------

(defn- require-session! [token]
  (when-not (session-token? token)
    (throw (ex-info "Sessão inválida" {:code :session-invalid}))))

(defn- as-administrator
  "Executa a leitura na transação que trava o realm e confirma sessão e mandato vigentes."
  [ds realm-id token read-fn]
  (require-session! token)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (lock-realm! tx realm-id)
    (let [session (touch-session tx realm-id token)]
      (when-not session
        (throw (ex-info "Sessão inválida" {:code :session-invalid})))
      (when-not (jdbc/execute-one! tx ["SELECT user_id FROM realm_administrators WHERE realm_id = ? AND user_id = ?"
                                       realm-id (:id session)])
        (throw (ex-info "Conta sem mandato de administração" {:code :not-administrator})))
      (read-fn tx))))

;; Alcance do delegado: contas comuns do realm. Vale para consulta, página e total.
(def ^:private managed-accounts
  "SELECT u.id, u.email, u.active, u.created_at FROM realm_users u WHERE u.realm_id = ? AND NOT EXISTS (SELECT 1 FROM realm_administrators a WHERE a.realm_id = u.realm_id AND a.user_id = u.id) AND NOT idp_installation.is_installation_admin(u.realm_id, u.id)")

(defn delegated-get [ds realm-id token target]
  (as-administrator
   ds realm-id token
   (fn [tx]
     (or (jdbc/execute-one! tx [(str managed-accounts " AND u.id = ?") realm-id (parse-uuid target)]
                            {:builder-fn rs/as-unqualified-lower-maps})
         (throw (ex-info "Conta não encontrada" {:code :not-found}))))))

(defn delegated-list [ds realm-id token {:keys [search limit offset]}]
  (as-administrator
   ds realm-id token
   (fn [tx]
     ;; Um só comando: total e página vêm do mesmo instantâneo, inclusive quando a página é vazia.
     (let [rows (jdbc/execute! tx
                               [(str "WITH matched AS (" managed-accounts " AND strpos(u.email, ?) > 0) "
                                     "SELECT m.total, p.id, p.email, p.active, p.created_at FROM (SELECT count(*) AS total FROM matched) m "
                                     "LEFT JOIN LATERAL (SELECT * FROM matched ORDER BY created_at, id LIMIT ? OFFSET ?) p ON TRUE "
                                     "ORDER BY p.created_at, p.id")
                                realm-id search limit offset]
                               {:builder-fn rs/as-unqualified-lower-maps})]
       {:users (into [] (comp (filter :id) (map #(dissoc % :total))) rows)
        :total (:total (first rows))
        :limit limit
        :offset offset}))))

(defn- require-silent-parameters!
  "Token, convite e hash novo seguem como parâmetros até a função: recusa antes do envio se a conexão puder
  registrá-los."
  [tx]
  (when-let [reason (db/parameter-exposure tx)]
    (throw (ex-info "Escrita delegada recusada: o log do banco pode registrar parâmetros"
                    {:code :unsafe-database-logging :reason reason}))))

(defn logout-all! [ds realm-id token correlation]
  (let [realm-id (realms-id realm-id)]
    (require-session! token)
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (require-silent-parameters! tx)
      (let [row (jdbc/execute-one! tx
                                   ["SELECT logout_status, logout_sessions_revoked FROM idp_api.logout_all(?::uuid, ?::text, ?::uuid)"
                                    realm-id token correlation]
                                   {:builder-fn rs/as-unqualified-lower-maps})]
        (when-not (= "ok" (:logout_status row))
          (throw (ex-info "Sessão inválida" {:code :session-invalid})))
        {:sessions_revoked (:logout_sessions_revoked row)}))))

(defn delegated-write!
  "Suspende ou reativa em nome do titular da sessão. A função revalida sessão, mandato e alvo."
  [ds realm-id token target action correlation]
  ;; Token nulo seria lido pela função como operador: recusa antes de chamar.
  (require-session! token)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (let [result (write-account! tx realm-id (parse-uuid target) action token correlation)]
      (touch-session tx realm-id token)
      result)))

;; --- instalação ---------------------------------------------------------------

(def ^:private rename-refusals
  {"session_invalid" :session-invalid "forbidden" :forbidden "not_found" :not-found "invalid_request" :invalid-request
   "reauthentication_required" :reauthentication-required})

(defn rename-realm!
  "Troca o nome de target em nome do titular da instalação, com a sessão dele no realm master. A função revalida sessão,
  mandato, acesso e alvo e grava a auditoria: a recusa volta como estado e é confirmada, e a sessão não é tocada.
  Devolve {:status :ok :changed boolean} ou {:status :session-invalid, :forbidden, :not-found, :invalid-request ou :reauthentication-required}.
  Resposta ausente ou desconhecida lança e desfaz."
  [ds master-realm-id target-realm-id new-name token correlation]
  ;; A função recebe o token bruto, obrigatório: sem a forma de sessão não há chamada.
  (require-session! token)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (let [{status :rename_status changed :name_changed}
          (jdbc/execute-one! tx [(str "SELECT rename_status, name_changed FROM idp_api.rename_realm("
                                      "?::uuid, ?::uuid, ?::text, ?::text, ?::uuid)")
                                 master-realm-id target-realm-id new-name token correlation]
                             {:builder-fn rs/as-unqualified-lower-maps})]
      (cond
        (and (= "ok" status) (boolean? changed)) {:status :ok :changed changed}
        (contains? rename-refusals status) {:status (rename-refusals status)}
        :else (throw (ex-info "Resposta inesperada da troca de nome" {:code :unexpected-rename-result}))))))

;; --- convite ------------------------------------------------------------------

(defn accept-invite!
  "Aceita o convite em nome do titular da sessão. A função revalida tudo e tira a aplicação do convite;
  convite que não serve a esta conta agora volta sempre como :invalid-invitation."
  [ds realm-id token invitation correlation]
  (require-session! token)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (let [row (jdbc/execute-one! tx
                                 ["SELECT accept_status, accept_application, accept_user, accept_changed FROM idp_api.accept_invite(?::uuid, ?::uuid, ?::text, ?::uuid)"
                                  realm-id (parse-uuid invitation) token correlation]
                                 {:builder-fn rs/as-unqualified-lower-maps})
          status (:accept_status row)]
      (when-not (= "ok" status)
        (throw (ex-info "Aceite de convite recusado" {:code (keyword (str/replace status "_" "-"))})))
      (touch-session tx realm-id token)
      {:realm_id realm-id
       :application_id (:accept_application row)
       :user_id (:accept_user row)
       :granted true
       :changed (:accept_changed row)
       :correlation correlation})))

;; --- troca da própria senha ---------------------------------------------------

(defn- current-session
  "Conta da sessão vigente, só por leitura: não renova os prazos."
  [ds realm-id token]
  (jdbc/execute-one! ds
                     ["SELECT u.id, u.email FROM realm_sessions s JOIN realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id JOIN realms r ON r.id = s.realm_id WHERE s.realm_id = ? AND s.token_hash = ? AND u.active = TRUE AND r.active = TRUE AND s.idle_expires_at > statement_timestamp() AND s.absolute_expires_at > statement_timestamp()"
                      realm-id (digest token)]
                     {:builder-fn rs/as-unqualified-lower-maps}))

(defn change-password!
  "Troca a senha do titular da sessão e revoga todas as sessões da conta no realm, inclusive a usada.
  A senha atual passa por authenticate!, com o e-mail da sessão: mesma janela de tentativas do login, reservada
  antes do Argon2id. Verificação e hash novo ocorrem fora da trava; a função do banco revalida conta, geração,
  realm e sessão depois dela. Zera as duas senhas recebidas."
  [ds realm-id token ^chars current-password ^chars new-password correlation]
  (try
    (let [realm-id (realms-id realm-id)]
      (password-policy/require-valid! new-password)
      (when (zero? (alength current-password))
        (throw (ex-info "Senha vazia" {:code :invalid-password})))
      (require-session! token)
      (let [{:keys [id email]} (current-session ds realm-id token)
            _ (when-not id
                (throw (ex-info "Sessão inválida" {:code :session-invalid})))
            account (authenticate! ds realm-id email current-password)]
        (when-not (= id (:id account))
          (throw (ex-info "Senha atual recusada" {:code :current-password-refused})))
        (let [new-hash (hash-password new-password)]
          (jdbc/with-transaction [tx ds {:isolation :read-committed}]
            (require-silent-parameters! tx)
            (let [row (jdbc/execute-one! tx
                                         ["SELECT change_status, change_sessions_revoked FROM idp_api.change_password(?::uuid, ?::text, ?::uuid, ?::bigint, ?::text, ?::uuid)"
                                          realm-id token id (:auth_epoch account) new-hash correlation]
                                         {:builder-fn rs/as-unqualified-lower-maps})
                  status (:change_status row)]
              (when-not (= "ok" status)
                (throw (ex-info "Troca de senha recusada" {:code (keyword (str/replace status "_" "-"))})))
              {:sessions_revoked (:change_sessions_revoked row)})))))
    (finally
      (credential/wipe! current-password)
      (credential/wipe! new-password))))

;; --- recuperação de senha -----------------------------------------------------

(def ^:private recovery-code-pattern #"v1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")

(defn request-recovery!
  "Registra o pedido anônimo. A função do banco decide em silêncio: nada no retorno depende da conta."
  [ds realm-id email]
  (let [realm-id (realms-id realm-id)
        email (normalize-email email)]
    (jdbc/with-transaction [tx ds {:isolation :read-committed}]
      (require-silent-parameters! tx)
      (jdbc/execute-one! tx ["SELECT idp_api.request_password_recovery(?::uuid, ?::text)" realm-id email]))
    nil))

(defn- check-recovery!
  "Conta a verificação na emissão e diz se o código serve. Transação própria: a contagem não volta atrás."
  [ds realm-id code]
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (require-silent-parameters! tx)
    (:valid (jdbc/execute-one! tx
                               ["SELECT idp_api.check_password_recovery(?::uuid, ?::text) AS valid" realm-id code]
                               {:builder-fn rs/as-unqualified-lower-maps}))))

(defn recover-password!
  "Define a senha nova a partir do código, sem criar sessão. O banco verifica o código antes do Argon2id e revalida
  tudo no consumo, depois da trava. A conta sai da emissão. Zera a senha recebida."
  [ds realm-id code ^chars new-password correlation]
  (try
    (let [realm-id (realms-id realm-id)
          refused #(ex-info "Código recusado" {:code :recovery-refused})]
      (password-policy/require-valid! new-password)
      (when-not (and (re-matches recovery-code-pattern code) (check-recovery! ds realm-id code))
        (throw (refused)))
      (let [new-hash (hash-password new-password)]
        (jdbc/with-transaction [tx ds {:isolation :read-committed}]
          (require-silent-parameters! tx)
          (let [row (jdbc/execute-one! tx
                                       ["SELECT consume_status, consume_sessions_revoked FROM idp_api.consume_password_recovery(?::uuid, ?::text, ?::text, ?::uuid)"
                                        realm-id code new-hash correlation]
                                       {:builder-fn rs/as-unqualified-lower-maps})]
            (when-not (= "ok" (:consume_status row))
              (throw (refused)))
            {:sessions_revoked (:consume_sessions_revoked row)}))))
    (finally
      (credential/wipe! new-password))))

;; --- auditoria ----------------------------------------------------------------

(def ^:private event-columns
  "id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed, outcome, sessions_revoked, correlation, occurred_at")

(defn list-user-events [ds realm-id]
  (jdbc/execute! ds [(str "SELECT " event-columns " FROM user_admin_events WHERE realm_id = ? ORDER BY occurred_at DESC, id")
                     (realms-id realm-id)]
                 {:builder-fn rs/as-unqualified-lower-maps}))

(defn get-user-event [ds realm-id event-id]
  (or (jdbc/execute-one! ds
                         [(str "SELECT " event-columns " FROM user_admin_events WHERE realm_id = ? AND id = ?")
                          (realms-id realm-id) (realms-id event-id)]
                         {:builder-fn rs/as-unqualified-lower-maps})
      (throw (ex-info "Evento não encontrado" {:code :not-found}))))

;; --- logout iniciado pela aplicação -------------------------------------------
;; Leitura e exclusão para a futura rota de confirmação. Aqui não há prova assinada, CSRF, cookie nem HTTP: quem chama
;; autentica a prova e entrega o token do próprio cookie já conferido, o mesmo que vinculou à confirmação.

(def ^:private logout-state-query
  (str "SELECT pg_is_in_recovery() AS recovery, "
       "floor(extract(epoch FROM statement_timestamp()))::bigint AS db_second"))

(def ^:private logout-end-query
  ;; Uma instrução só: a vigência da sessão, o prazo de 300 s da prova e o DELETE usam o mesmo statement_timestamp().
  (str "WITH agora AS (SELECT floor(extract(epoch FROM statement_timestamp()))::bigint AS s), "
       "vigente AS (SELECT s.realm_id, s.token_hash, ? <= a.s AND ? > a.s - 300 AS no_prazo "
       "FROM realm_sessions s JOIN realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id "
       "JOIN realms r ON r.id = s.realm_id CROSS JOIN agora a "
       "WHERE s.realm_id = ? AND s.token_hash = ? AND u.active = TRUE AND r.active = TRUE "
       "AND s.idle_expires_at > statement_timestamp() AND s.absolute_expires_at > statement_timestamp()), "
       "encerrada AS (DELETE FROM realm_sessions d USING vigente v "
       "WHERE d.realm_id = v.realm_id AND d.token_hash = v.token_hash AND v.no_prazo RETURNING 1) "
       "SELECT v.no_prazo, EXISTS (SELECT 1 FROM encerrada) AS apagada FROM vigente v"))

(defn- require-datasource! [ds]
  (when-not (instance? DataSource ds)
    (throw (ex-info "O logout exige o DataSource do runtime, sem Connection nem embrulho"
                    {:code :unsupported-connectable}))))

(defn- in-logout-transaction
  "(work tx segundo-do-banco) numa conexão e transação próprias de ds. Antes de qualquer bind sensível, confere nessa
  conexão o log de parâmetros e que o banco é o primário."
  [^DataSource ds options work]
  (with-open [^Connection connection (jdbc/get-connection ds)]
    ;; Fora de autocommit há trabalho de outro, que o commit daqui confirmaria.
    (when-not (.getAutoCommit connection)
      (throw (ex-info "O logout abre a própria transação" {:code :transaction-open})))
    (jdbc/with-transaction [tx connection options]
      (require-silent-parameters! tx)
      (let [state (jdbc/execute-one! tx [logout-state-query] {:builder-fn rs/as-unqualified-lower-maps})]
        (when-not (false? (:recovery state))
          (throw (ex-info "O logout exige o banco primário" {:code :not-primary})))
        (work tx (:db_second state))))))

(defn logout-session
  "Sessão a confirmar, só por leitura: não renova os prazos. Devolve {:status :present :email e :issued-at s}, com s o
  instante do banco em segundos inteiros para a emissão da prova, ou {:status :absent}. Qualquer outra situação lança."
  [ds realm-id token]
  (let [realm-id (realms-id realm-id)]
    (require-datasource! ds)
    (or (when (session-token? token)
          (in-logout-transaction
           ds {:isolation :read-committed :read-only true}
           (fn [tx db-second]
             (when-let [{:keys [email]} (current-session tx realm-id token)]
               {:status :present :email email :issued-at db-second}))))
        {:status :absent})))

(defn end-logout-session!
  "Encerra somente a sessão de token, sob a trava do realm. issued-at é o instante de emissão da prova, em segundos
  inteiros, que o chamador já autenticou junto com sessão, realm, CSRF e ação. Devolve {:status :ended}, só depois do
  commit; {:status :absent}; ou {:status :reconfirm}, sem excluir, quando a sessão está vigente e a hora do banco,
  depois da trava, não atende issued-at <= agora < issued-at + 300. Qualquer outra situação lança, e com
  :logout-commit-unknown a sessão pode ter sido encerrada."
  [ds realm-id token issued-at]
  (let [realm-id (realms-id realm-id)]
    (require-datasource! ds)
    (when-not (int? issued-at)
      (throw (ex-info "Instante de emissão da prova inválido" {:code :logout-instant-invalid})))
    (if-not (session-token? token)
      {:status :absent}
      (let [committing (volatile! false)]
        (try
          (in-logout-transaction
           ds {:isolation :read-committed}
           (fn [tx _]
             (lock-realm! tx realm-id)
             (let [{:keys [no_prazo apagada] :as live}
                   (jdbc/execute-one! tx [logout-end-query issued-at issued-at realm-id (digest token)]
                                      {:builder-fn rs/as-unqualified-lower-maps})]
               (cond
                 (nil? live) {:status :absent}
                 (not no_prazo) {:status :reconfirm}
                 apagada (do (vreset! committing true) {:status :ended})
                 ;; Sessão vigente, dentro do prazo e não excluída: não é ausência.
                 :else (throw (ex-info "A sessão vigente não foi excluída" {:code :logout-not-applied}))))))
          (catch Exception exception
            (if @committing
              (throw (ex-info "Commit sem confirmação" {:code :logout-commit-unknown} exception))
              (throw exception))))))))
