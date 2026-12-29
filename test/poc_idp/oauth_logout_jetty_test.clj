(ns poc-idp.oauth-logout-jetty-test
  "Logout iniciado pelo RP sobre o Jetty de start! e o configurador dele, em 127.0.0.1 e porta livre, sem banco: só o
  que o fio mostra (caixa do método, teto com corpo sem fim, cabeçalhos repetidos). A chave vem de um dublê da leitura
  de IDP_LOGOUT_PROOF_KEY e o fim da sessão é trocado. Do teste do UserInfo vêm o andaime do servidor e o leitor de
  resposta, sem nenhum caso. Valores sintéticos, e nenhuma falha imprime pedido ou resposta. Abre uma porta, por isso só
  roda no runner de integração."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [poc-idp.auth :as auth]
            [poc-idp.oauth.logout-proof :as logout-proof]
            [poc-idp.oauth-userinfo-jetty-test :as jetty-support])
  (:import [java.util Base64]
           [org.eclipse.jetty.server Server]))

;; Vars privadas do teste do UserInfo: (serving opções f) sobe por start!, captura a saída e para o servidor em qualquer
;; caso; (answer porta texto) manda o texto sem encerrar a escrita e lê até a resposta se completar, com prazo de 5 s.
(def ^:private serving @#'jetty-support/serving)
(def ^:private start @#'jetty-support/start)
(def ^:private answer @#'jetty-support/answer)
(def ^:private echoed? @#'jetty-support/echoed?)

(def ^:private realm #uuid "abcdefab-0000-4000-8000-00000000000b")
(def ^:private origin "https://idp.example.test")
(def ^:private settings {:origin origin :secure? true})
(def ^:private start-path (str "/realms/" realm "/end-session"))
(def ^:private confirm-path (str start-path "/confirm"))
(def ^:private cancel-path (str start-path "/cancel"))
(def ^:private form-type "application/x-www-form-urlencoded")

;; 32 bytes sintéticos; o token e o CSRF têm a forma canônica de 43 caracteres.
(def ^:private encoded-key
  (.encodeToString (Base64/getEncoder) (.getBytes "SENTINELA-chave-sintetica-de-32b" "US-ASCII")))
(def ^:private session-token (str "SENTINELA-sessao" (str/join (repeat 27 "A"))))
(def ^:private csrf (str "SENTINELA-csrf" (str/join (repeat 29 "A"))))
(def ^:private issued-at 1700000000)

(defmacro ^:private check [label form]
  `(let [ok# (boolean ~form)]
     (is ok# ~label)))

(defmacro ^:private safely [& body]
  `(try ~@body
        (catch Throwable failure#
          (is false (str "exceção inesperada " (.getSimpleName (class failure#)))))))

(defn- with-key
  "(f) com a leitura de IDP_LOGOUT_PROOF_KEY trocada: quem valida continua sendo proof-key, sobre encoded."
  [encoded f]
  (let [validate logout-proof/proof-key]
    (with-redefs [logout-proof/proof-key (fn [_] (validate encoded))]
      (f))))

;; --- o que vai pelo fio -----------------------------------------------------

(defn- request-text
  "headers são pares, para poderem se repetir. body vai como está: nenhum tamanho nem terminador é posto sozinho."
  [method target headers body]
  (str method " " target " HTTP/1.1\r\n"
       (str/join (for [[header value] (concat [["Host" "localhost"] ["Connection" "close"]] headers)]
                   (str header ": " value "\r\n")))
       "\r\n"
       body))

(defn- sized [^String body]
  [["Content-Type" form-type] ["Content-Length" (str (count body))]])

(def ^:private unfinished [["Content-Type" form-type] ["Transfer-Encoding" "chunked"]])

(defn- http-chunk
  "Um pedaço inteiro, sem o último chunk depois dele."
  [^String data]
  (str (Integer/toHexString (count data)) "\r\n" data "\r\n"))

(defn- form-of
  "Um corpo state=... de exatamente size bytes."
  [size]
  (let [head "state=SENTINELA"]
    (str head (str/join (repeat (- size (count head)) "a")))))

(defn- exchange
  "Um servidor, um pedido por caso [rótulo texto], em ordem: {rótulo resposta}."
  [cases]
  (let [{:keys [value]} (serving {:settings settings}
                                 (fn [port]
                                   (mapv (fn [[label text]] [label (answer port text)]) cases)))]
    (check "uma resposta por caso, com rótulos distintos" (= (count cases) (count (into {} value))))
    (into {} value)))

;; --- conferências -----------------------------------------------------------

(defn- check-response
  "Resposta inteira, com o status, sem cache, sem cookie algum, sem eco e com Location só no 303."
  [expected {:keys [status headers body complete]}]
  (check "resposta completa dentro do prazo" complete)
  (check (str "status " expected ", veio " status) (= expected status))
  (check "no-store" (= ["no-store"] (get headers "cache-control")))
  (check "sem Set-Cookie" (nil? (get headers "set-cookie")))
  (check "Location só no 303, fixo" (= (when (= 303 expected) [confirm-path]) (get headers "location")))
  (check "sem eco" (not (echoed? (str headers body)))))

(defn- check-ring
  "A resposta é da aplicação: leva a correlação."
  [expected response]
  (check-response expected response)
  (check "passou pelo Ring" (= 1 (count (get (:headers response) "x-correlation-id")))))

(defn- check-guard
  "A recusa do method-guard: 404 vazio e sem correlação."
  [response]
  (check-response 404 response)
  (check "vazia e sem correlação" (and (= "" (:body response))
                                       (nil? (get (:headers response) "x-correlation-id")))))

(defn- check-all [verify responses labels]
  (doseq [label labels]
    (testing label
      (verify (get responses label)))))

;; --- subida -----------------------------------------------------------------

(deftest an-invalid-proof-key-stops-start-before-listening
  (safely
   (with-key "SENTINELA-invalida"
     (fn []
       (let [chosen (atom nil)
             outcome (try {:server (start settings nil chosen)}
                          (catch clojure.lang.ExceptionInfo failure {:failure failure}))
             failure (:failure outcome)]
         (some-> ^Server (:server outcome) .stop)
         (check "start! falha como configuração" (= :configuration (:code (ex-data failure))))
         (check "sem o valor nem a causa"
                (not (echoed? (str (ex-message failure) (ex-data failure) (ex-cause failure)))))
         (check "o Jetty não foi chamado" (nil? @chosen)))))))

(deftest without-a-key-the-paths-are-404-without-waiting-for-the-body
  (safely
   (with-key nil
     (fn []
       (let [cases [["GET do começo" (request-text "GET" (str start-path "?state=SENTINELA") [] "")]
                    ["POST do começo com corpo sem fim"
                     (request-text "POST" start-path unfinished (http-chunk "SENTINELA"))]
                    ["GET da confirmação com corpo sem fim"
                     (request-text "GET" confirm-path unfinished (http-chunk "SENTINELA"))]
                    ["POST da confirmação com corpo sem fim"
                     (request-text "POST" confirm-path unfinished (http-chunk "SENTINELA"))]
                    ["GET do cancelamento" (request-text "GET" cancel-path [] "")]]]
         (check-all #(check-ring 404 %) (exchange cases) (map first cases)))))))

;; --- método -----------------------------------------------------------------

(deftest literal-methods-reach-ring-and-another-case-stops-at-jetty
  (safely
   (with-key encoded-key
     (fn []
       (let [body "state=SENTINELA"
             literal [["GET literal" (request-text "GET" (str start-path "?state=SENTINELA") [] "")]
                      ["POST literal" (request-text "POST" start-path (sized body) body)]]
             ;; Sem Origin: o 403 é a recusa da aplicação, em contraste com o 404 da guarda.
             forwarded ["POST literal da confirmação" (request-text "POST" confirm-path (sized "") "")]
             recased (concat (for [method ["get" "Get" "gET" "post" "Post" "pOST"]
                                   [place target] [["começo" start-path] ["confirmação" confirm-path]]]
                               [(str method " " place) (request-text method target (sized "") "")])
                             [["pOST com corpo sem fim"
                               (request-text "pOST" confirm-path unfinished (http-chunk "SENTINELA"))]])
             responses (exchange (concat literal [forwarded] recased))]
         (check-all #(check-ring 303 %) responses (map first literal))
         (check-all #(check-ring 403 %) responses [(first forwarded)])
         (check-all check-guard responses (map first recased)))))))

;; --- corpo e parâmetros -----------------------------------------------------

(deftest the-body-ceiling-and-the-empty-name-hold-on-the-wire
  (safely
   (with-key encoded-key
     (fn []
       (let [exact (form-of 8192)
             cases [["8192 bytes" (request-text "POST" start-path (sized exact) exact)]
                    ["8193 bytes sem terminador"
                     (request-text "POST" start-path unfinished (http-chunk (form-of 8193)))]
                    ["GET com nome vazio e sem valor" (request-text "GET" (str start-path "?=") [] "")]
                    ["GET com nome vazio" (request-text "GET" (str start-path "?=SENTINELA") [] "")]
                    ["POST com nome vazio"
                     (request-text "POST" start-path (sized "=SENTINELA") "=SENTINELA")]]
             responses (exchange cases)]
         (check-all #(check-ring 303 %) responses ["8192 bytes"])
         (check-all #(check-ring 413 %) responses ["8193 bytes sem terminador"])
         ;; A tela do logout, e não o texto do teto global: o excesso foi medido pela borda.
         (check "413 é a tela do fluxo"
                (str/starts-with? (str (first (get-in responses ["8193 bytes sem terminador" :headers "content-type"])))
                                  "text/html"))
         (check-all #(check-ring 400 %) responses
                    ["GET com nome vazio e sem valor" "GET com nome vazio" "POST com nome vazio"]))))))

;; --- confirmação ------------------------------------------------------------

(deftest ambiguous-confirmations-do-not-end-the-session-and-an-intact-one-does
  (safely
   (let [ended (atom [])
         mac-key (logout-proof/proof-key encoded-key)
         proof (logout-proof/issue-proof mac-key {:public-origin origin :realm-id realm
                                                  :session-token session-token :csrf csrf}
                                         issued-at)
         body (str "csrf=" csrf "&proof=" proof)
         session-pair (str "idp_session_" realm "=" session-token)
         csrf-pair (str "idp_csrf_" realm "=" csrf)
         both (str session-pair "; " csrf-pair)
         post (fn [headers] (request-text "POST" confirm-path (concat headers (sized body)) body))
         local ["Origin" origin]
         refused [["Origin repetido" (post [local local ["Cookie" both]])]
                  ["Origin repetido com outra caixa no nome" (post [local ["origin" origin] ["Cookie" both]])]
                  ["Cookie em dois cabeçalhos" (post [local ["Cookie" session-pair] ["Cookie" csrf-pair]])]
                  ["sessão repetida no mesmo cabeçalho"
                   (post [local ["Cookie" (str both "; idp_session_" realm "=SENTINELA")]])]
                  ["Origin repetido com corpo sem fim"
                   (request-text "POST" confirm-path (concat [local local ["Cookie" both]] unfinished)
                                 (http-chunk "csrf="))]]]
     (with-key encoded-key
       (fn []
         (with-redefs [auth/end-logout-session! (fn [ds realm-id token instant]
                                                  (swap! ended conj [ds realm-id token instant])
                                                  {:status :ended})]
           (let [responses (exchange (concat refused [["pedido íntegro" (post [local ["Cookie" both]])]]))]
             (check-all #(check-ring 403 %) responses (map first refused))
             (check-all #(check-ring 200 %) responses ["pedido íntegro"])
             (check "a tela do íntegro diz que encerrou"
                    (str/includes? (str (get-in responses ["pedido íntegro" :body])) "foi encerrado"))))))
     ;; Uma chamada só, a do íntegro: nenhuma recusa chegou ao fim da sessão.
     (check "fim da sessão chamado uma vez, com o cookie e o instante da prova"
            (= [[nil realm session-token issued-at]] @ended)))))
