(ns poc-idp.oauth.exchange
  "Caso de uso da troca do código de autorização (OAuth-06 e OAuth-07 parciais): abre a transação, resgata pela V020 e
  chama o assinador dentro dela. Não valida o pedido HTTP, não assina, não grava token, não registra log e não responde
  HTTP."
  (:require [clojure.data.json :as json]
            [clojure.string :as str]
            [next.jdbc :as jdbc]
            [poc-idp.oauth.redemption :as redemption])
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
  só se, há openid."
  [response {:keys [openid? scopes]}]
  (and (map? response)
       (= (set (keys response)) (cond-> response-fields openid? (conj "id_token")))
       (present? (get response "access_token"))
       (= "Bearer" (get response "token_type"))
       (pos-int? (get response "expires_in"))
       (scope-of? (get response "scope") (cond-> scopes openid? (conj "openid")))
       (or (not openid?) (present? (get response "id_token")))))

(defn- issuance-failure
  "A falha do assinador pode trazer segredo: sai outra, só com o código e a classe, sem mensagem, dados nem causa."
  [failure]
  (ex-info "A emissão falhou" {:code :issuance-failed :class (.getName (class failure))}))

(defn- response-body
  "O JSON da resposta do assinador, ou nil quando recusada. Exception e AssertionError dele saem como issuance-failure;
  os demais Error são falhas da JVM e sobem como vieram."
  [issue! granted]
  (try
    (let [response (issue! granted)]
      (when (valid-response? response granted)
        (json/write-str response)))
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

(defn exchange!
  "Troca o código de grant numa transação READ COMMITTED própria. ds é um DataSource, ou uma Connection em autocommit.
  Antes de qualquer comando, Connection já em transação é recusada (:transaction-open), e outro conectável, inclusive
  os embrulhos de next.jdbc, também (:unsupported-connectable). grant é o de redemption/redeem!.

  issue! é o assinador local do emissor do realm: recebe o :ok do resgate acrescido de :realm-id, o mesmo UUID enviado
  ao resgate, com a trava do realm retida, e devolve o mapa de chaves string access_token, token_type \"Bearer\",
  expires_in (inteiro de segundos), scope e, só com openid, id_token. O scope da resposta traz exatamente os :scopes
  recebidos, mais openid quando pedido, um espaço entre eles, em qualquer ordem. Só o claim scope do JWT de acesso omite
  openid.

  {:status :ok :body json} só depois do commit. {:status :invalid-grant}, {:status :invalid-target} e
  {:status :invalid-client} também são confirmados e não chamam issue!. Exception ou AssertionError de issue!
  (:issuance-failed), resposta incompleta ou com outro scope (:incomplete-issuance), os demais Error e falha do banco
  lançam: nada é entregue e nada é repetido. Antes do commit o código segue válido; se a falha for no próprio commit, o
  resultado é desconhecido e uma nova troca pode ser repetição."
  [ds realm-id grant issue!]
  (require-own-transaction! ds)
  (jdbc/with-transaction [tx ds {:isolation :read-committed}]
    (let [granted (redemption/redeem! tx realm-id grant)]
      (if-not (= :ok (:status granted))
        granted
        (if-let [body (response-body issue! (assoc granted :realm-id realm-id))]
          {:status :ok :body body}
          (throw (ex-info "Resposta de emissão recusada" {:code :incomplete-issuance})))))))
