# Entrada HTTP do endpoint de token (OAuth-07, parcial)

`POST /realms/<uuid>/token` troca um código de autorização por token, com PKCE S256, para o cliente público e para o [confidencial](oauth-confidencial.md), que se autentica por `client_secret_basic`. A mesma rota [gira o refresh token](#giro-do-refresh-token) do confidencial. `poc-idp.server.token-endpoint` lê o pedido, decide CORS e traduz o resultado. Quem resgata o código e monta a resposta é `poc-idp.oauth.exchange/exchange!`; quem assina é o `issue!` de `poc-idp.oauth.signing/signer`.

**Estado.** Conferido por testes sobre o handler Ring e o PostgreSQL, do `authorize` ao token (`oauth_emission_test.clj`, foco `--oauth-emission-tests`); o confidencial, do código ao token (`oauth_confidential_token_test.clj`, foco `--oauth-confidential-token-tests`). O giro do refresh token entrou com a V022. A revisão atual vai até a V035: aplique o bootstrap, o `migrate` e a matriz desta revisão, [nesta ordem](oauth-userinfo.md#instalação-e-reaplicação). A subida não confere o esquema, e a falta do que uma rota usa só aparece na chamada dela. Quem vem da V021 segue também o [corte da V021 para a V022](oauth-renovacao.md#corte-da-v021-para-a-v022), escrito antes das migrações seguintes. As referências de teste deste parágrafo não cobrem o giro. A [jornada local](../demos/README.md) usa HTTPS, sem navegador. Sem `IDP_SIGNING_KEYS_DIR`, a troca de código responde 503 sem consumi-lo. A [emissão de serviço](gestao-servico.md#token) usa um token opaco e independe do assinador.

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
| `Authorization` ausente, ou `Basic` legível e sem `Origin` | 401 `invalid_client` ou 400 `invalid_request` ([perfil](#cabeçalho-authorization)) |
| sem query string, nem vazia | 400 `invalid_request` |
| `application/x-www-form-urlencoded`, sem charset ou com UTF-8 | 400 `invalid_request` |
| corpo de até 8192 bytes, o formulário inteiro (inclusive a asserção), lido uma vez | 413 `invalid_request` |
| percent-encoding e UTF-8 válidos, nenhum nome repetido, conhecido ou não | 400 `invalid_request` |

Trecho vazio (`&` no começo, no fim ou dobrado) é ignorado e nome sem `=` tem valor vazio; o nome repetido é conferido já decodificado, antes de vazios e desconhecidos saírem. Essa leitura é só de `/token`: os formulários das telas do `authorize` continuam exigindo `nome=valor` em todo trecho. Parâmetro vazio vale como omitido (RFC 6749 §3.2), inclusive `client_secret`. Um desconhecido presente uma vez é ignorado. As conferências seguem a ordem da tabela; depois vêm a origem (abaixo) e os campos:

| Campo | Regra | Recusa (400) |
| --- | --- | --- |
| `client_secret`, `client_assertion`, `client_assertion_type` | ausentes, salvo os dois de asserção em `client_credentials` pela [autenticação por chave](gestao-servico.md#pedido-com-asserção) | sem `Basic`: `invalid_client`; com `Basic`: `invalid_request` |
| `grant_type` | `authorization_code`, `refresh_token` pelas regras do [giro](#giro-do-refresh-token) ou `client_credentials` pelas regras de [serviço](gestao-servico.md#token) | ausente: `invalid_request`; outro: `unsupported_grant_type` |
| `client_id` | sem `Basic`: UUID em minúsculas, como no `authorize`; com `Basic`: ausente ou igual ao dele | `invalid_request` |
| `redirect_uri` | literal, a troca compara | `invalid_request` se ausente |
| `code`, `code_verifier` | a troca confere | `invalid_request` se ausentes |
| `resource` | opcional, literal | decidido pela troca |

## Giro do refresh token

`grant_type=refresh_token` segue a leitura do cabeçalho, da query, do tipo, do limite e do corpo da tabela acima. Depois vêm as conferências próprias, nesta ordem. O comportamento da família está no [guia da renovação](oauth-renovacao.md).

| Condição | Status e `error` |
| --- | --- |
| `Origin` presente | 400 `invalid_request` |
| `Basic` com `client_id` diferente ou com credencial no corpo | 400 `invalid_request` |
| credencial no corpo sem `Basic` | 400 `invalid_client` |
| sem `Basic` | 401 `invalid_client`, desafio `Basic` |
| sem `refresh_token` | 400 `invalid_request` |

`resource` e `scope` são opcionais. Quem os julga é o banco, depois de reconhecer um reuso. O giro não exige `redirect_uri`, `code` nem `code_verifier`, não tem CORS e não devolve `id_token`.

## Cabeçalho `Authorization`

O cliente confidencial se autentica por `client_secret_basic` (RFC 6749 §2.3.1): `Basic` + base64 de `client_id:segredo`, cada parte em `application/x-www-form-urlencoded`. O `client_id` é o UUID em minúsculas e o segredo, o texto de 43 caracteres base64url sem padding que foi emitido. O cliente público não envia o cabeçalho. O cabeçalho é lido antes de query, tipo e corpo.

| Valor | Status e `error` | `WWW-Authenticate` |
| --- | --- | --- |
| `Basic` legível, sem `Origin` | segue para o resgate, que autentica | conforme o resultado |
| `Basic` com `Origin` | 400 `invalid_request` | ausente |
| `Basic` com um token68 que não dá um `client_id` e um segredo nessa forma | 401 `invalid_client` | `Basic realm="poc-idp"` |
| `Bearer` + espaços + um token68, o esquema em qualquer caixa | 401 `invalid_client` | `Bearer realm="poc-idp"` |
| vazio, só o esquema, parâmetros `nome="valor"`, caractere ou espaço fora da forma, mais de um cabeçalho, outro esquema | 400 `invalid_request` | ausente |

Nenhuma dessas recusas lê o cadastro, consulta o assinador ou resgata o código. O desafio é uma constante: esquema, credencial, parâmetro e valor bruto nunca voltam nem vão ao log. O `realm` do desafio é o do HTTP (RFC 7235), fixo, e não o realm da rota.

Do segredo só o SHA-256 do texto ASCII segue para o resgate, como `:secret-hash`; o texto não sai da leitura do cabeçalho. O assinador não recebe nem o segredo nem o digest, e o resgate e o giro só enviam o digest depois de conferir que a conexão não registra parâmetros.

Com `Basic`, o corpo não pode trazer outra credencial nem um `client_id` diferente (RFC 6749 §2.3 e §5.2: `invalid_request`). `client_secret` vazio vale como omitido.

O resgate responde `invalid_client` (401, com o desafio `Basic`) quando a autenticação não serve ao cliente: confidencial sem cabeçalho; segredo errado, retirado ou de outro cliente; público com `Basic`; cliente que o realm não tem; confidencial de realm desativado. Nada é consultado sobre o código, consumido ou revogado, e o motivo não se distingue.

**Mudança em relação ao perfil só público:** um `client_id` desconhecido ou de outro realm, sem autenticação, respondia 400 `invalid_grant` e passa a responder 401 `invalid_client`. A V020 não o distingue de um confidencial sem credencial.

`client_id`, `redirect_uri`, `code` ou `code_verifier` fora da forma respondem 400 `invalid_grant` sem ir ao banco, qualquer que seja a credencial.

O RFC 6749 §5.2 pede 401 com o desafio do esquema usado, qualquer que ele seja. Este perfil cumpre isso para `Basic` e `Bearer`; um esquema diferente recebe 400, porque responder 401 com o mesmo nome exigiria repetir texto do pedido. Cabeçalhos `Authorization` repetidos chegam juntos, com vírgula, pelo adaptador do Ring, e caem no 400.

**TLS.** O Jetty daqui fala HTTP: o TLS que protege o cabeçalho é o do proxy à frente dele. A troca exige `IDP_PUBLIC_ORIGIN` HTTPS, mas o servidor não vê por qual transporte o pedido chegou. Não expor a porta fora do proxy.

## CORS

Sem `Authorization`, o pedido é uma requisição simples: não há preflight, e `OPTIONS` continua 404. `authorize` e as demais rotas não ganham CORS. Não há CORS para `Basic`: o confidencial troca de servidor para servidor.

- Sem `Origin`, o pedido segue e a resposta não traz `Access-Control-Allow-Origin`.
- Com `Origin`, ela é conferida **antes** do resgate: uma só, e igual à origem da `redirect_uri` cadastrada (`client/read-client`, V016) para o realm e o `client_id`, por `same-origin?` (esquema e host sem diferenciar caixa, porta padrão equivalente à omitida).
- `null`, vazia, múltipla, alheia, cliente desconhecido ou `client_id` ausente: 400 `invalid_request`, sem `Access-Control-Allow-Origin` e sem consumo.
- Conferida, a origem volta como veio, também nos erros seguintes e no 503.
- Nunca há `Access-Control-Allow-Credentials`, e cookies não são lidos.

As recusas anteriores à conferência (`Authorization`, query, tipo, limite, forma do corpo) e as respostas a `Basic` não trazem CORS: o navegador não deixa a aplicação ler o corpo do erro.

A conferência lê o cadastro do momento, fora da transação do resgate (realm desativado não tem cliente). Ela só decide CORS: a troca decide de novo tudo o que autoriza.

## Respostas

Sempre `Content-Type: application/json`, `Cache-Control: no-store`, `Pragma: no-cache`, `Vary: Origin` e `x-correlation-id`. Um erro é só `{"error": "..."}`: nenhum campo do pedido volta.

| Situação | Status e `error` |
| --- | --- |
| `{:status :ok :body json}` | 200, o `body` como veio |
| `{:status :invalid-grant}` | 400 `invalid_grant` |
| `{:status :invalid-target}` | 400 `invalid_target` |
| `{:status :invalid-client}` | 401 `invalid_client`, `WWW-Authenticate: Basic realm="poc-idp"` |
| `{:status :invalid-scope}`, só no giro | 400 `invalid_scope` |
| troca do código com `IDP_PUBLIC_ORIGIN` não HTTPS ou realm sem chave | 503 `temporarily_unavailable`, troca não chamada |
| giro de geração viva nas mesmas condições | 503 `temporarily_unavailable`, giro desfeito |
| exceção, `Error` que não seja da JVM, ou `:status` desconhecido | 503 `temporarily_unavailable` |

`temporarily_unavailable` não está na lista do RFC 6749 §5.2, a do endpoint de token; o nome vem do §4.1.2.1, o da autorização.

Um 503 por exceção **depois** de chamar a troca não diz se o código foi gasto. O cliente não deve repetir o mesmo código: a repetição de um resgate concluído revoga (ver o [resgate](oauth-resgate.md)). Deve recomeçar a autorização.

No giro, o cliente também não deve reenviar o mesmo refresh token depois de um 503 ou sem confirmação. O giro pode ter sido confirmado, e o reenvio conta como [reuso](oauth-renovacao.md#reuso-e-revogação).

## Falhas que são `Error`

A entrada captura `Error` além de `Exception` e responde o mesmo 503, registrando só a classe da falha em `token_failure`. `VirtualMachineError` (`OutOfMemoryError`, `StackOverflowError`, `InternalError`, `UnknownError`) e `ThreadDeath` não são capturados: sobem como vieram, da entrada ao servidor. `LinkageError` e `AssertionError` contam como falha comum.

O que escapa da aplicação chega ao Jetty, cuja página padrão (11.0.21) traz mensagem, causas e pilha. `start!` configura no `Server`, por `configure-jetty!` em `server/jetty.clj`, um `ErrorHandler` de corpo fixo: o status é o que o Jetty escolheu e o corpo é `Erro interno.`, em `text/plain`, com `no-store`. Vale para qualquer rota e para requisição malformada. Respostas que a aplicação devolve não passam por ele. Métodos além de `GET`, `POST` e `HEAD` recebem o status sem corpo.

`token_jetty_test.clj` confere isso num Jetty local, em 127.0.0.1, com o mesmo configurador de `start!` e erros sintéticos; ele abre uma porta e por isso roda no runner de integração (`--oauth-jetty-tests`), não no de unidade.

**Limites:** uma falha fatal não deixa linha de log, porque o Jetty registra por SLF4J, ligado ao `slf4j-nop`, e o `http_request` não chega a ser escrito. Um `handler` montado em outro Jetty sem esse configurador continua com a página padrão.

## Contrato com quem chama e com a troca

| Ponto | Contrato |
| --- | --- |
| `(routes/token-realm request)`, em `server/routes.clj` | UUID de um `POST /realms/<uuid minúsculo>/token`, senão `nil` |
| `(token-endpoint/handle deps realm-id request correlation)` | resposta Ring, sem `x-correlation-id`, que o servidor acrescenta |
| `deps` | `:ds :origin :signer-for :exchange! :same-origin? :form-type? :max-body-bytes`; com a asserção ligada, também `:assertion-ds` |
| `(signer-for realm-id)` | o `issue!` do realm, ou `nil` sem chave configurada |
| `(exchange! ds realm-id grant issue!)` | `{:status :ok :body json}`, `{:status :invalid-grant}`, `{:status :invalid-target}`, `{:status :invalid-scope}` ou `{:status :invalid-client}` |
| `grant` | `{:client-id UUID :redirect-uri :code :code-verifier :resource}`; `:resource` `nil` se ausente; com `Basic`, também `:secret-hash` (32 bytes). No giro, `{:grant-type :refresh-token :refresh-token :resource :scope :correlation :client-id :secret-hash}` |

O `deps` é montado a cada pedido em `server.clj`. O reconhecimento do pedido e as políticas de limite de corpo, `wrap-params` e `csrf_match` ficam em `server/routes.clj`.

## Log

A linha `http_request` traz `status`, `correlation` e `csrf_match` nulo (não há CSRF: não há cookie). `origin_match` compara com a origem do próprio IdP, como nas demais rotas, e por isso é `false` numa troca legítima vinda da aplicação. Uma falha acrescenta `token_failure` com `correlation` e a classe (`internal`, `unsafe_database_logging` ou a do banco). Corpo, código, verifier, cabeçalhos, segredo, digest e mensagem de exceção não são registrados.

## Limites

- **Taxa.** Não há limite de taxa em `/token`, na troca do código e no giro, nem em `/introspect`, inclusive para tentativas de segredo.
- **Refresh token.** O [giro](#giro-do-refresh-token) existe só para o cliente confidencial, que se autentica por `client_secret_basic`.
- **Introspecção.** É outra [rota](oauth-introspeccao.md#rota-http). Quem se autentica nela é a instância da API, com a [credencial própria](oauth-introspeccao-credenciais.md), e não o cliente. Ela não dá refresh token por ativo.
- **O que não existe.** `client_secret_post` e endpoint de revogação.
- **Corpo de `/token`.** O próprio endpoint confere o teto, para o erro sair em JSON. O servidor não o aplica antes nessa rota.

A [descoberta e o JWKS](oauth-descoberta.md) são rotas de leitura à parte, sobre as mesmas chaves.

## Desligar e retirar

Para desligar sem mudar código, remover `IDP_SIGNING_KEYS_DIR` e reiniciar todas as réplicas: a troca responde 503 sem consumir o código, o giro de uma geração viva responde 503 sem consumi-la e um reuso continua revogando. A [introspecção](oauth-introspeccao.md#rota-http) responde 503 a uma credencial reconhecida. A [descoberta e o JWKS](oauth-descoberta.md) respondem 404. O `authorize` continua entregando códigos, que vencem sem uso. Tokens já emitidos valem até `exp` para quem só confere a assinatura com o JWKS em cache.

Só em banco que parou na V020, voltar o servidor anterior, que não autentica cliente, exige [suspender antes os confidenciais](oauth-confidencial.md#recuo-do-servidor-mantendo-a-v020). Essa receita de suspensão é histórica, exclusiva da V020, e não se aplica à V021 nem a versões posteriores.

A rota de introspecção compartilha com a troca o `basic-client`, de `server/basic.clj`, e as mesmas chaves. Antes de retirar este código, faça o [recuo só da rota HTTP](oauth-introspeccao.md#recuo-só-da-rota-http).

Para retirar o código, remover os registros dos testes nos runners, depois as três rotas e a carga das chaves em `server.clj`, com `token-realm`, as entradas dele nas políticas e `discovery-route`, em `server/routes.clj`, depois `server/token_endpoint.clj` e os testes. `server/basic.clj` fica enquanto a introspecção o usar. Numa árvore com UserInfo ou logout, a carga das chaves e `discovery-route` ficam, porque os dois usam as chaves e são anunciados na descoberta. O roteiro não foi ensaiado nessa árvore. Não há migração: a V018 e os resgates gravados permanecem, com [reversão própria](oauth-resgate.md#implantação-e-reversão).

Com a V024, retirar código não é recuar o esquema. Preserve dados, ACLs, guardas e migrador e não execute `migrate`, bootstrap ou matriz de revisão anterior. O recuo documentado é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação).
