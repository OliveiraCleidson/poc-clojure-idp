# Renovação do acesso com refresh token (OAuth-09 e OAuth-10, parciais)

O cliente confidencial troca um refresh token por um novo token de acesso em `POST /realms/<uuid>/token`. A V022, o adaptador `poc-idp.oauth.refresh` e o [endpoint de token](oauth-token.md) fazem a emissão e o giro. A [descoberta](oauth-descoberta.md) anuncia o grant `refresh_token`, o que não dispensa a política ligada no vínculo nem o consentimento.

Este guia descreve o que o código faz. Ele não é registro de validação. **Mantenha a política de renovação desligada fora dos ensaios.**

## Quando o refresh token é emitido

A troca do código entrega `refresh_token` somente quando todas as condições valem.

- O cliente é confidencial e se autentica por `client_secret_basic`. O cliente público nunca recebe.
- O código passa em todas as regras do [resgate](oauth-resgate.md).
- O titular aprovou o consentimento na tela que apresentou o aviso de renovação.
- A versão dos escopos aprovada ainda é a última do vínculo e está [ligada](recursos-e-escopos.md#política-de-renovação-por-vínculo).

Uma troca que já seria válida e não cumpre alguma condição de renovação responde como antes, sem `refresh_token` e sem erro. Um pedido que seria recusado continua recusado. Não há escopo `offline_access`. O nome continua reservado.

O resgate cria no máximo uma **família** de tokens, cuja raiz é ele mesmo. O token são 32 bytes aleatórios em base64url sem padding, 43 caracteres. O banco guarda só o SHA-256 dele, uma linha por geração. A primeira geração nasce na mesma transação do resgate. Se a gravação falhar, o código não é consumido.

## Giro

| Campo | Regra |
| --- | --- |
| `Authorization` | `Basic` obrigatório, com a mesma forma da troca do código |
| `grant_type` | `refresh_token` |
| `refresh_token` | obrigatório |
| `client_id` | opcional. Se vier, é o mesmo do `Basic` |
| `resource` | opcional. Se vier, é a audiência autorizada, texto a texto |
| `scope` | opcional. Se vier, é o conjunto concedido inteiro, com `openid` quando concedido, separado por um espaço, em qualquer ordem, até 2048 caracteres |

Parâmetro vazio vale como omitido. O giro não reduz nem amplia o conjunto. Um pedido com `Origin` é recusado e a resposta nunca traz CORS.

A resposta `200` traz `access_token`, `token_type`, `expires_in`, `scope` e o novo `refresh_token`. Ela **não traz `id_token`**, mesmo com `openid` concedido. O token apresentado deixa de valer no mesmo commit.

O token de acesso do giro tem os campos do emitido pelo código, com `iat` no instante do giro e `exp` 300 segundos depois. O `jti` muda de forma conforme a origem.

| Origem do token de acesso | `jti` |
| --- | --- |
| troca do código | o UUID da emissão |
| giro | `r.` seguido do UUID da geração |

### Ordem das recusas

O giro exige uma credencial vigente do mesmo cliente. Ela pode substituir a usada na emissão, porque a família não se prende a uma credencial.

O pedido é conferido nesta ordem. A primeira condição que valer decide.

| | Condição | Status e `error` | Efeito |
| --- | --- | --- | --- |
| 1 | cabeçalho, query, tipo, tamanho ou forma do corpo recusados, `Origin` presente, `Basic` ausente, `client_id` divergente, credencial no corpo ou `refresh_token` ausente | os do [endpoint](oauth-token.md#pedido) | nenhum |
| 2 | `refresh_token` fora da forma emitida | 400 `invalid_grant` | nenhum, sem consultar o banco |
| 3 | cliente que não é confidencial de realm ativo, ou segredo que não é de uma credencial vigente dele | 401 `invalid_client` | nenhum, o token não é consultado |
| 4 | token desconhecido, de outro cliente ou de outro realm | 400 `invalid_grant` | nenhum |
| 5 | **geração já usada** | 400 `invalid_grant` | revoga a raiz e a família |
| 6 | raiz revogada, concessão que não vale mais ou política que não autoriza | 400 `invalid_grant` | nenhum, o token não é consumido |
| 7 | `resource` diferente da audiência | 400 `invalid_target` | nenhum |
| 8 | `scope` diferente do concedido | 400 `invalid_scope` | nenhum |

O reuso vem antes das conferências de elegibilidade, de `resource` e de `scope`. Ele revoga mesmo com a política desligada ou sem chave de assinatura no realm. Numa geração viva, a falta da chave ou uma falha de assinatura desfaz o giro e responde 503.

## Reuso e revogação

Reapresentar uma geração usada, com o cliente autenticado, grava `revoked_at` no resgate. A partir daí nenhuma geração da família gira, inclusive a mais nova, e a concessão sai da [lista do titular](oauth-concessoes.md). Outras famílias ficam. Não há janela de tolerância.

Outros dois caminhos revogam a mesma raiz e encerram a família, a [revogação pelo titular](oauth-concessoes.md#tela) e a repetição válida do código ([resgate](oauth-resgate.md#revogação)). Os tokens de acesso já assinados continuam aceitos por quem só confere a assinatura, até `exp`.

## O que interrompe a renovação

Cada giro confere de novo a concessão e a política, sob a trava do realm.

| Evento | Resposta a uma geração viva | Volta a valer |
| --- | --- | --- |
| `set-scopes`, mesmo repetindo o conjunto | `invalid_grant` | não |
| `set-refresh off` que grava versão, ou `on` depois dele | `invalid_grant` | não |
| revogar o acesso da conta à aplicação | `invalid_grant` | não, mesmo concedendo de novo |
| sair, encerrar todas as sessões, trocar ou recuperar a senha, suspender a conta, sessão vencida | `invalid_grant` | não |
| desativar o realm | `invalid_client` | não, as sessões são apagadas |
| suspender o cliente por SQL (a [receita histórica](oauth-confidencial.md#recuo-do-servidor-mantendo-a-v020) é exclusiva da V020) | `invalid_grant` | sim, ao retirar a suspensão, se o resto ainda valer |
| retirar a credencial que o cliente apresenta | `invalid_client` | sim, com uma credencial vigente do mesmo cliente, que pode ser substituta |

`set-refresh` que responde `unchanged` não grava versão e não muda nada. Desligar não revoga. A concessão continua na lista enquanto a sessão e o cadastro a sustentarem. Ligar de novo não reaproveita famílias antigas. É preciso um consentimento novo.

**A renovação não prolonga a sessão.** O giro não toca a sessão que aprovou o consentimento, que vale 30 minutos sem atividade e no máximo 8 horas. Sem outra atividade que a renove, a família para de girar quando ela vence.

## O que o cliente precisa fazer

1. **Serializar por família.** Um giro de cada vez, também entre processos e réplicas do cliente. Dois pedidos com o mesmo token fazem o segundo contar como reuso e revogam a família.
2. **Guardar o token novo antes de usar o token de acesso** e descartar o anterior.
3. **Não reenviar após `503` ou perda da confirmação**, como timeout ou conexão encerrada. O servidor pode ter confirmado o giro, e o reenvio revoga a família. Recomece a autorização.
4. Tratar `invalid_grant` como fim da família e recomeçar a autorização.

## Auditoria

Cada geração guarda o digest, o identificador da emissão, o instante e a marca de uso. No reuso que de fato revoga, a geração reapresentada recebe `reused_at` e a correlação da requisição. Se a raiz já estava revogada, nada é anotado. O reuso não grava linha na auditoria de revogação do titular.

As recusas sem efeito não ficam registradas no banco. O log HTTP não traz token, segredo nem digest. Nenhum serviço lê a tabela e não há comando de consulta.

## Banco e privilégios

`oauth_refresh_generations` é do migrador e guarda uma única geração viva por família. O dono da API tem só as colunas que as funções usam. Nenhum serviço nem `PUBLIC` a acessa.

| Função | Quem executa |
| --- | --- |
| `idp_api.redeem_oauth_code_v4` | runtime, pela matriz; é a que a troca chama |
| `idp_api.redeem_oauth_code_v3` | só o dono desde o [corte da V030](oauth-resgate.md#corte-das-entradas-antigas-v030); a V4 a aplica quando há digest de refresh |
| `idp_api.rotate_oauth_refresh` | runtime, pela matriz |
| `idp_api.oauth_refresh_policy` | nenhum serviço |

O resgate e o giro exigem `READ COMMITTED` e tomam a trava do realm. A política é lida sob essa trava.

## Retenção e limites

- O serviço não apaga gerações, resgates nem consentimentos. A tabela cresce uma linha por giro. Não apague linhas à mão, porque o reuso depende das gerações usadas.
- O refresh token não tem prazo próprio. Ele depende da sessão e das demais condições.
- Não há endpoint de revogação, limite de taxa nem vínculo do token a uma chave do cliente (DPoP ou mTLS). A [introspecção](oauth-introspeccao.md#rota-http) só dá por ativo um access token, nunca um refresh token.
- O giro assina com a trava do realm retida. As conexões do runtime têm `lock_timeout` de 2 s e `statement_timeout` de 5 s, e a espera excedida vira `503`.

## Corte da V021 para a V022

A primeira instalação só acontece com **nenhum vínculo ligado** na última versão, inclusive de realm inativo ou cliente suspenso. A migração confere e recusa. Ela não desliga nada sozinha. Assim um consentimento anterior ao corte nunca gera refresh.

1. **Congele.** Retire o tráfego dos servidores e bloqueie toda escrita de escopos e de política, por pessoas, automações, tarefas de implantação, CLIs e SQL direto. Deixe um só operador controlado.
2. **Drene.** Espere os comandos e transações em andamento terminarem, inclusive uma habilitação ainda sem commit.
3. Com a CLI da V021, desligue com `set-refresh ... off` cada vínculo que a [consulta dos vínculos ligados](recursos-e-escopos.md#recuo-de-binário-com-o-banco-na-v021) devolver, também em realm inativo ou com cliente suspenso.
4. Repita a consulta. Siga somente se não vier nenhuma linha.
5. Aplique, nesta ordem e da mesma versão, o bootstrap ([api-bootstrap.sql](../test/fixtures/api-bootstrap.sql), como DBA), o `migrate` (como `idp_migrator`) e a matriz ([grants.sql](../test/fixtures/grants.sql)).
6. Reabra somente quando todos os processos web e CLI estiverem na versão compatível com a V022.
7. Nos ensaios, ligue de novo por vínculo com a marca vigente e obtenha um **consentimento novo**.

O `migrate` reaplica todas as migrações numa única transação, com o isolamento padrão da conexão, que precisa ser `READ COMMITTED`. Ele espera as travas das transações em andamento, e o produto não define `lock_timeout` para o migrador. A conferência do corte lê depois de obter a trava sobre `client_scope_sets`, e uma habilitação confirmada durante a espera também é vista. A recusa desfaz a transação inteira.

| Recusa do `migrate` | SQLSTATE | Na CLI |
| --- | --- | --- |
| há vínculo ligado na primeira instalação | `55000` | `database_error` |
| isolamento diferente de `READ COMMITTED` | `25000` | `database_error` |

A mensagem completa fica no log do PostgreSQL.

Um código aprovado antes do corte e ainda no prazo de 60 s pode ser trocado, sem `refresh_token`. Uma tela de consentimento aberta antes de um `off` é reapresentada.

O servidor da V021 já usa o consentimento v2 e grava a autorização de renovação, mas não gira nem entrega refresh. O da V020, legado, decide pela assinatura da V017 e nunca grava essa autorização. Não ligue a política com frota mista.

## Reaplicar a V022

Com a estrutura instalada, o `migrate` não exige a política desligada. Ele confere antes de substituir as funções e recusa sem recriar nem corrigir nada.

| Achado | SQLSTATE |
| --- | --- |
| instalação parcial, com tabela ou função ausente | `55000` |
| tipo, dono, coluna, restrição ou índice divergente | `55000` |
| segurança por linha habilitada ou forçada | `55000` |
| privilégio além do previsto na tabela | `42501` |

A conferência não compara corpo de função nem recusa objeto a mais. Ela não desliga a segurança por linha e não revoga o que não concedeu.

## Recuo do binário para a V021

**Contexto histórico da V022.** Este recuo vale só para um banco que parou na V022, antes da V023 e da V024, e não foi revisto para elas. Não o aplique a um banco com a V023 ou a V024, nem rode sobre ele `migrate`, bootstrap ou matriz antigos. O recuo da introspecção está no [guia dela](oauth-introspeccao.md#recuo-só-da-aplicação).

Este é um plano. Ele não foi executado e não promete reversão de esquema. Voltam só os binários. Ficam o esquema, a matriz e o migrador da V022. Não rode o `migrate` anterior, inclusive por tarefa automática, nem aplique a matriz ou o inventário anteriores. Não apague tabelas nem funções.

1. Retire o tráfego dos servidores e exclua os outros escritores de escopos e política, como no passo 1 do corte.
2. Drene os comandos e transações em andamento.
3. Antes de trocar qualquer binário, desligue com a CLI em serviço cada vínculo ligado, também em realm inativo ou com cliente suspenso.
4. Confirme que a consulta não devolve linhas.
5. Troque todos os binários com o tráfego fechado e reabra sem misturar versões. Mantenha o bloqueio de `set-refresh on` enquanto a V021 estiver em serviço.

Efeitos esperados depois da troca.

- `grant_type=refresh_token` responde `unsupported_grant_type`. O cliente recomeça a autorização e recebe só o que a V021 entrega.
- O servidor da V021 não reconhece reuso.
- Tokens de acesso já emitidos valem até `exp`.
- Gerações e revogações permanecem no banco.
- Voltar à V022 não reativa as famílias anteriores ao `off`. Ligar de novo exige toda a frota compatível e um consentimento novo.
