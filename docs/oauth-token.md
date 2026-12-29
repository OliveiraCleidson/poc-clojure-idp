# Entrada HTTP da troca do código (OAuth-07, parcial)

`POST /realms/<uuid>/token` troca um código de autorização por token para o cliente público da V008, com PKCE S256. `poc-idp.server.token-endpoint` lê o pedido, decide CORS e traduz o resultado. Quem resgata o código e monta a resposta é `poc-idp.oauth.exchange/exchange!`; quem assina é o `issue!` de `poc-idp.oauth.signing/signer`.

**Estado.** Conferido por testes sobre o handler Ring e o PostgreSQL, do `authorize` ao token (`oauth_emission_test.clj`, foco `--oauth-emission-tests`). Não há prova em navegador, com TLS real ou dessa jornada por HTTP na rede. Sem `IDP_SIGNING_KEYS_DIR` toda troca válida responde 503 e nenhum código é consumido.

## Configuração

`IDP_SIGNING_KEYS_DIR` é opcional e lida uma vez, na subida (`start!`, o caminho do `serve`). Trocar chaves exige reiniciar. O formato do diretório e a rotação estão no [guia das chaves](oauth-assinatura.md#diretório-de-chaves).

| `IDP_SIGNING_KEYS_DIR` | Efeito |
| --- | --- |
| ausente | o servidor sobe; a troca responde 503 |
| declarada, com `IDP_PUBLIC_ORIGIN` HTTPS sem caminho e `signing/load-keys` aceitando o diretório | chaves em memória, antes de o Jetty abrir a porta |
| declarada em qualquer outro caso, inclusive vazia ou com origem `http` | o servidor não sobe: `configuration_error`, saída 5 |

A recusa é a mesma em todos os casos e não registra caminho, conteúdo, `:reason` nem causa. Para diagnosticar, chamar `signing/load-keys` num REPL local.

`(server/handler ds origin secure?)` continua válido e equivale a não ter chaves; o quarto argumento opcional é o retorno de `load-keys`. A cada pedido válido, `(signing/signer chaves origin realm-id)` roda antes da troca e o retorno é o `issue!` do mesmo realm. `:signer-unavailable` (realm sem chave) vira o mesmo 503, sem chamar a troca; outra falha do assinador é 503 com `token_failure`.

## Pedido

| Regra | Recusa |
| --- | --- |
| sem cabeçalho `Authorization` | 401 `invalid_client` ou 400 `invalid_request` ([perfil](#cabeçalho-authorization)) |
| sem query string, nem vazia | 400 `invalid_request` |
| `application/x-www-form-urlencoded`, sem charset ou com UTF-8 | 400 `invalid_request` |
| corpo de até 8192 bytes, lido uma vez | 413 `invalid_request` |
| todo trecho `nome=valor`, percent-encoding e UTF-8 válidos, nenhum nome repetido, conhecido ou não | 400 `invalid_request` |

Parâmetro vazio vale como omitido (RFC 6749 §3.2), inclusive `client_secret`. Um desconhecido presente uma vez é ignorado. As conferências seguem a ordem da tabela; depois vêm a origem (abaixo) e os campos:

| Campo | Regra | Recusa (400) |
| --- | --- | --- |
| `client_secret`, `client_assertion`, `client_assertion_type` | ausentes | `invalid_client` |
| `grant_type` | `authorization_code` | ausente: `invalid_request`; outro: `unsupported_grant_type` |
| `client_id` | UUID em minúsculas, como no `authorize` | `invalid_request` |
| `redirect_uri` | literal, a troca compara | `invalid_request` se ausente |
| `code`, `code_verifier` | a troca confere | `invalid_request` se ausentes |
| `resource` | opcional, literal | decidido pela troca |

## Cabeçalho `Authorization`

O cliente é público e não se autentica: qualquer `Authorization` é recusado antes de query, tipo, corpo e origem, sem ler o cadastro, sem consultar o assinador e sem resgatar o código.

| Valor | Status e `error` | `WWW-Authenticate` |
| --- | --- | --- |
| `Basic` + espaços + um token68, o esquema em qualquer caixa | 401 `invalid_client` | `Basic realm="poc-idp"` |
| `Bearer` + espaços + um token68, o esquema em qualquer caixa | 401 `invalid_client` | `Bearer realm="poc-idp"` |
| vazio, só o esquema, parâmetros `nome="valor"`, caractere ou espaço fora da forma, mais de um cabeçalho, outro esquema | 400 `invalid_request` | ausente |

O desafio é uma constante: esquema, credencial, parâmetro e valor bruto nunca voltam nem vão ao log, e a credencial não é decodificada. O `realm` do desafio é o do HTTP (RFC 7235), fixo, e não o realm da rota.

O RFC 6749 §5.2 pede 401 com o desafio do esquema usado, qualquer que ele seja. Este perfil cumpre isso para `Basic` e `Bearer`; um esquema diferente recebe 400, porque responder 401 com o mesmo nome exigiria repetir texto do pedido. Cabeçalhos `Authorization` repetidos chegam juntos, com vírgula, pelo adaptador do Ring, e caem no 400.

## CORS

O pedido é uma requisição simples: não há preflight, e `OPTIONS` continua 404. `authorize` e as demais rotas não ganham CORS.

- Sem `Origin`, o pedido segue e a resposta não traz `Access-Control-Allow-Origin`.
- Com `Origin`, ela é conferida **antes** do resgate: uma só, e igual à origem da `redirect_uri` cadastrada (`client/read-client`, V016) para o realm e o `client_id`, por `same-origin?` (esquema e host sem diferenciar caixa, porta padrão equivalente à omitida).
- `null`, vazia, múltipla, alheia, cliente desconhecido ou `client_id` ausente: 400 `invalid_request`, sem `Access-Control-Allow-Origin` e sem consumo.
- Conferida, a origem volta como veio, também nos erros seguintes e no 503.
- Nunca há `Access-Control-Allow-Credentials`, e cookies não são lidos.

As recusas anteriores à conferência (`Authorization`, query, tipo, limite, forma do corpo) não trazem CORS: o navegador não deixa a aplicação ler o corpo do erro.

A conferência lê o cadastro do momento, fora da transação do resgate (realm desativado não tem cliente). Ela só decide CORS: a troca decide de novo tudo o que autoriza.

## Respostas

Sempre `Content-Type: application/json`, `Cache-Control: no-store`, `Pragma: no-cache`, `Vary: Origin` e `x-correlation-id`. Um erro é só `{"error": "..."}`: nenhum campo do pedido volta.

| Situação | Status e `error` |
| --- | --- |
| `{:status :ok :body json}` | 200, o `body` como veio |
| `{:status :invalid-grant}` | 400 `invalid_grant` |
| `{:status :invalid-target}` | 400 `invalid_target` |
| `IDP_PUBLIC_ORIGIN` não HTTPS, ou realm sem chave | 503 `temporarily_unavailable`, troca não chamada |
| exceção, `Error` que não seja da JVM, ou `:status` desconhecido | 503 `temporarily_unavailable` |

`temporarily_unavailable` não está na lista do RFC 6749 §5.2, a do endpoint de token; o nome vem do §4.1.2.1, o da autorização.

Um 503 por exceção **depois** de chamar a troca não diz se o código foi gasto. O cliente não deve repetir o mesmo código: a repetição de um resgate concluído revoga (ver o [resgate](oauth-resgate.md)). Deve recomeçar a autorização.

## Falhas que são `Error`

A entrada captura `Error` além de `Exception` e responde o mesmo 503, registrando só a classe da falha em `token_failure`. `VirtualMachineError` (`OutOfMemoryError`, `StackOverflowError`, `InternalError`, `UnknownError`) e `ThreadDeath` não são capturados: sobem como vieram, da entrada ao servidor. `LinkageError` e `AssertionError` contam como falha comum.

O que escapa da aplicação chega ao Jetty, cuja página padrão (11.0.21) traz mensagem, causas e pilha. `start!` configura no `Server` um `ErrorHandler` de corpo fixo: o status é o que o Jetty escolheu e o corpo é `Erro interno.`, em `text/plain`, com `no-store`. Vale para qualquer rota e para requisição malformada. Respostas que a aplicação devolve não passam por ele. Métodos além de `GET`, `POST` e `HEAD` recebem o status sem corpo.

`token_jetty_test.clj` confere isso num Jetty local, em 127.0.0.1, com o mesmo configurador de `start!` e erros sintéticos; ele abre uma porta e por isso roda no runner de integração (`--oauth-jetty-tests`), não no de unidade.

**Limites:** uma falha fatal não deixa linha de log, porque o Jetty registra por SLF4J, ligado ao `slf4j-nop`, e o `http_request` não chega a ser escrito. Um `handler` montado em outro Jetty sem esse configurador continua com a página padrão.

## Contrato com quem chama e com a troca

| Ponto | Contrato |
| --- | --- |
| `(token-endpoint/realm-of request)` | UUID de um `POST /realms/<uuid minúsculo>/token`, senão `nil` |
| `(token-endpoint/handle deps realm-id request correlation)` | resposta Ring, sem `x-correlation-id`, que o servidor acrescenta |
| `deps` | `:ds :origin :signer-for :exchange! :same-origin? :form-type? :max-body-bytes` |
| `(signer-for realm-id)` | o `issue!` do realm, ou `nil` sem chave configurada |
| `(exchange! ds realm-id grant issue!)` | `{:status :ok :body json}`, `{:status :invalid-grant}` ou `{:status :invalid-target}` |
| `grant` | `{:client-id UUID :redirect-uri :code :code-verifier :resource}`; `:resource` `nil` se ausente |

O `deps` é montado a cada pedido em `server.clj`.

## Log

A linha `http_request` traz `status`, `correlation` e `csrf_match` nulo (não há CSRF: não há cookie). `origin_match` compara com a origem do próprio IdP, como nas demais rotas, e por isso é `false` numa troca legítima vinda da aplicação. Uma falha acrescenta `token_failure` com `correlation` e a classe (`internal`, `unsafe_database_logging` ou a do banco). Corpo, código, verifier, cabeçalhos e mensagem de exceção não são registrados.

## Limites

Não há limite de taxa, refresh token, introspecção nem revogação. A [descoberta e o JWKS](oauth-descoberta.md) são rotas de leitura à parte, sobre as mesmas chaves. O limite do corpo é conferido aqui, para o erro sair em JSON; o servidor não o aplica antes nesta rota.

## Desligar e retirar

Para desligar sem mudar código, remover `IDP_SIGNING_KEYS_DIR` e reiniciar todas as réplicas: a troca responde 503 sem consumir o código, e a [descoberta e o JWKS](oauth-descoberta.md) respondem 404. O `authorize` continua entregando códigos, que vencem sem uso. Tokens já emitidos valem até `exp` para quem só confere a assinatura com o JWKS em cache.

Para retirar o código, remover os registros dos testes nos runners, depois as três rotas e a carga das chaves em `server.clj`, depois `server/token_endpoint.clj` e os testes. Não há migração: a V018 e os resgates gravados permanecem, com [reversão própria](oauth-resgate.md#implantação-e-reversão).
