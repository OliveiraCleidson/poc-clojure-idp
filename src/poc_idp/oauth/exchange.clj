(ns poc-idp.oauth.exchange
  "Caso de uso da troca do código de autorização (OAuth-06 e OAuth-07 parciais) e do giro do refresh token: abre a
  transação, resgata o código (V2, ou V3 com autenticação) ou gira o token e chama o assinador dentro dela. Não valida
  o pedido HTTP, não assina, não registra log e não responde HTTP."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [poc-idp.oauth.redemption :as redemption]
            [poc-idp.oauth.refresh :as refresh])
  (:import [java.sql Connection]
           [javax.sql DataSource]))

(def ^:private response-fields #{"access_token" "token_type" "expires_in" "scope"})

(defn- present? [value]
  (and (string? value) (not (str/blank? value))))

(defn- scope-of?
  "scope traz exatamente os itens de expected, um espaço entre eles, em qualquer ordem."
  [scope expected]
  (and (string? scope)
       (let [items (str/split scope #" " -1)]
         (and (= (count expected) (count items))
              (= expected (set items))))))

(defn- valid-response?
  "A resposta OAuth com exatamente os campos esperados, o scope concedido (mais openid quando pedido) e id_token se, e
  só se, há openid numa emissão por código: o giro nunca o traz."
  [response {:keys [openid? scopes issuance-kind]}]
  (let [id-token? (and openid? (not= :refresh issuance-kind))]
    (and (map? response)
         (= (set (keys response)) (cond-> response-fields id-token? (conj "id_token")))
         (present? (get response "access_token"))
         (= "Bearer" (get response "token_type"))
         (pos-int? (get response "expires_in"))
         (scope-of? (get response "scope") (cond-> scopes openid? (conj "openid")))
         (or (not id-token?) (present? (get response "id_token"))))))

(defn- issuance-failure
  "A falha do assinador pode trazer segredo: sai outra, só com o código e a classe, sem mensagem, dados nem causa."
  [failure]
  (ex-info "A emissão falhou" {:code :issuance-failed :class (.getName (class failure))}))

(defn- response-body
  "O JSON da resposta do assinador, ou nil quando recusada; refresh-token, quando há, entra depois de ela ser aceita.
  Exception e AssertionError dele ou da serialização saem como issuance-failure; os demais Error são falhas da JVM e
  sobem como vieram."
  [issue! granted refresh-token]
  (try
    (let [response (issue! granted)]
      (when (valid-response? response granted)
        (json/write-str (cond-> response refresh-token (assoc "refresh_token" refresh-token)))))
    (catch Exception failure
      (throw (issuance-failure failure)))
    (catch AssertionError failure
      (throw (issuance-failure failure)))))

(defn- require-own-transaction!
  "Só num DataSource, ou numa Connection em autocommit, o with-transaction daqui abre e confirma a própria transação.
  Um embrulho como o de jdbc/with-options repassa opções (:rollback-only devolveria sucesso sem commit) e, numa conexão
  em transação, o trabalho do chamador seria confirmado."
  [ds]
  (when-not (instance? DataSource ds)
    (when-not (instance? Connection ds)
      (throw (ex-info "A troca exige DataSource ou Connection, sem embrulho" {:code :unsupported-connectable})))
    (when-not (.getAutoCommit ^Connection ds)
      (throw (ex-info "A troca abre a própria transação" {:code :transaction-open})))))

(defn- consume!
  "O resultado do resgate ou do giro em tx e, se houver, o refresh token a entregar: [resultado token]."
  [tx realm-id {:keys [grant-type secret-hash] :as grant}]
  (cond
    (= :refresh-token grant-type)
    (let [{:keys [token digest]} (refresh/new-token)]
      [(refresh/rotate! tx realm-id grant digest) token])

    secret-hash
    (let [{:keys [token digest]} (refresh/new-token)
          result (redemption/redeem-with-refresh! tx realm-id grant digest)]
      [(dissoc result :refresh-created) (when (:refresh-created result) token)])

    :else
    [(redemption/redeem! tx realm-id grant) nil]))

(defn exchange!
  "Troca o código de grant numa transação READ COMMITTED própria. ds é um DataSource, ou uma Connection em autocommit.
  Antes de qualquer comando, Connection já em transação é recusada (:transaction-open), e outro conectável, inclusive
  os embrulhos de next.jdbc, também (:unsupported-connectable). grant é o de redemption/redeem! ou, com
  :grant-type :refresh-token, o de refresh/rotate!.

  issue! é o assinador local do emissor do realm: recebe o :ok do resgate ou do giro acrescido de :realm-id, o mesmo
  UUID enviado ao banco, com a trava do realm retida, e devolve o mapa de chaves string access_token, token_type
  \"Bearer\", expires_in (inteiro de segundos), scope e, só com openid numa emissão por código, id_token. O scope da
  resposta traz exatamente os :scopes recebidos, mais openid quando concedido, um espaço entre eles, em qualquer ordem.
  Só o claim scope do JWT de acesso omite openid.

  O corpo ganha refresh_token no giro e, na troca do código com autenticação, só quando o banco diz que o criou. Nem o
  token nem o digest passam por issue!.

  {:status :ok :body json} só depois do commit. {:status :invalid-grant}, {:status :invalid-target},
  {:status :invalid-client} e, no giro, {:status :invalid-scope} também são confirmados e não chamam issue!. Exception
  ou AssertionError de issue!
  (:issuance-failed), resposta incompleta ou com outro scope (:incomplete-issuance), os demais Error e falha do banco
  lançam: nada é entregue e nada é repetido. Antes do commit o código ou o token segue válido; se a falha for no
  próprio commit, o resultado é desconhecido e uma nova troca pode ser repetição."
  [ds realm-id grant issue!]
  (require-own-transaction! ds)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (let [[granted refresh-token] (consume! tx realm-id grant)]
      (if-not (= :ok (:status granted))
        granted
        (if-let [body (response-body issue! (assoc granted :realm-id realm-id) refresh-token)]
          {:status :ok :body body}
          (throw (ex-info "Resposta de emissão recusada" {:code :incomplete-issuance})))))))
