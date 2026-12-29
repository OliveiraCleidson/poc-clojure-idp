# Logout iniciado pela aplicação

`/realms/<uuid>/end-session` encerra, depois de uma confirmação do titular, a sessão de login único (SSO) **daquele navegador naquele realm** (OAuth-14, do primeiro marco). Não é logout global: não encerra as sessões das aplicações, de outros navegadores ou de outros realms, e não devolve o navegador à aplicação.

Este guia descreve o contrato do código. Ele não relata execução nem operação.

## Rotas

| Método e caminho | Faz | Escreve |
| --- | --- | --- |
| `GET` ou `POST /realms/<uuid>/end-session` | confere o pedido da aplicação e leva à confirmação | não |
| `GET /realms/<uuid>/end-session/confirm` | mostra conta, realm e o botão de sair | não |
| `POST /realms/<uuid>/end-session/confirm` | encerra a sessão do cookie do próprio pedido | sim |
| `GET /realms/<uuid>/end-session/cancel` | informa que nada mudou | não |

O `<uuid>` é o canônico, em minúsculas. As rotas de saída das telas do IdP (`/logout` e `/logout-all`, [sessões](ses-03.md)) são outras e não mudam.

## Ligar

O logout só existe com `IDP_LOGOUT_PROOF_KEY` e com `IDP_PUBLIC_ORIGIN` HTTPS. Sem um dos dois, os três caminhos respondem 404 sem ler o corpo, e a [descoberta](oauth-descoberta.md) não anuncia `end_session_endpoint`.

- A chave são 32 bytes aleatórios, dedicados a este uso, em Base64 padrão canônico, com padding. Gere e guarde num cofre de segredos. Ela não vai para o repositório, a imagem, a linha de comando nem o log.
- Chave presente e inválida impede a subida. A falha não mostra o valor.
- Conferir um `id_token_hint` exige as chaves de assinatura do realm (`IDP_SIGNING_KEYS_DIR`, [formato](oauth-assinatura.md)). Sem elas, um pedido com hint recebe 503.

### Entre réplicas

Todas as réplicas precisam da mesma `IDP_LOGOUT_PROOF_KEY`, da mesma `IDP_PUBLIC_ORIGIN`, escrita igual, do mesmo conjunto de chaves de assinatura e do mesmo banco primário.

- Com chaves de prova diferentes, a confirmação aberta numa réplica é recusada na outra com 403.
- Não há sobreposição de duas chaves de prova. Na troca, as confirmações abertas com a chave anterior são recusadas, e basta abrir outra.
- Uma réplica sem a chave responde 404 e anuncia uma descoberta diferente das demais.

## Contrato da aplicação que inicia

1. Leia `end_session_endpoint` na descoberta do emissor configurado. Sem o campo, o logout não está disponível.
2. Encerre a sessão da própria aplicação por conta própria. O IdP não avisa nem encerra aplicações.
3. Leve o navegador do titular, como navegação de página, ao endpoint. Não use chamada em segundo plano nem do servidor da aplicação.
4. Não envie `post_logout_redirect_uri`, mesmo que registrado em outro lugar: o pedido é recusado. Não há retorno, e `state` não volta.
5. Não presuma que a saída aconteceu. O titular pode cancelar ou fechar a tela, e a aplicação não recebe o resultado.

| Parâmetro | Uso |
| --- | --- |
| `id_token_hint` | opcional. Só um indício: válido ou ausente, o destino é o mesmo |
| `client_id` | opcional. Com o hint, precisa ser igual ao `aud` dele. Sem o hint, não é conferido |
| `post_logout_redirect_uri` | recusado quando tem valor |

No `POST`, o corpo é `application/x-www-form-urlencoded` em UTF-8, com um só `Content-Type` e sem query. Ele pode vir de outro site, sem `Origin` local. Prefira o `POST` quando houver hint: ele tira o token da URL, e só da URL. O corpo continua levando o token, então nem o proxy nem a aplicação podem capturar corpo de pedido. Parâmetro sem valor vale como ausente, nome vazio ou repetido é recusado, e nomes desconhecidos são ignorados.

O sucesso é 303 para o caminho de confirmação, sem levar nada do pedido.

### O `id_token_hint`

O hint é um ID token emitido por este emissor para o fluxo de código com `openid`. É conferido só localmente: assinatura RS256 com uma chave do conjunto atual do realm, `typ` `JWT`, emissor, `aud` e `sub` como UUID canônico, `nonce` de 1 a 512 caracteres ASCII visíveis ou espaços, e não só espaços, `iat`, `exp` e as claims como a emissão as escreve. Claims adicionais só passam se forem valores simples, nunca lista ou objeto. A exceção é o `amr`: ausente, como nos tokens anteriores à claim, ou exatamente `["pwd"]` ou `["pwd","otp"]`; `null` é recusado. O hint não prova o fator usado.

O prazo do token **não** é conferido: um ID token vencido continua servindo de indício. Depois que a chave que o assinou sai do conjunto, ele é recusado. O hint não escolhe sessão, não autoriza e não dispensa a confirmação.

## Confirmação

O `GET` da confirmação lê o realm e a sessão sem renovar os prazos dela. Sem sessão, informa que não há sessão ativa. Com sessão, mostra a conta e o realm e um formulário com o token CSRF e a prova.

O `POST` exige um só `Origin`, o local, sem query, formulário em UTF-8 só com os campos `csrf` e `proof`, cookies sem ambiguidade, CSRF igual ao cookie e a prova ligada à sessão daquele pedido.

### Cookies

| Cookie | No logout |
| --- | --- |
| `idp_session_<uuid>` | só lido. O logout não o cria nem o apaga: ele sobra apontando para uma sessão que já não existe |
| `idp_csrf_<uuid>` | reaproveitado quando válido. Criado pelo `GET` da confirmação quando falta, com `Path=/realms/<uuid>/`, `Secure` e `SameSite=Lax` |

### Prova e prazo

A prova é um HMAC-SHA-256, com a chave dedicada, sobre o emissor, a sessão exata, o CSRF e o segundo de emissão dado pelo banco. Ela vale por **300 segundos pela hora do banco**: o segundo de emissão não pode estar no futuro, e a exclusão confere o prazo depois de tomar a trava do realm, na mesma instrução que apaga. O relógio das réplicas não entra. Os prazos da sessão também são os do banco.

### Reapresentação

- A prova não é marcada como usada. Enquanto a mesma sessão existir e o prazo valer, reenviar o mesmo `POST` encerra essa sessão. Isso permite repetir depois de um 503.
- Depois de encerrada, o reenvio informa que não há sessão.
- A prova de uma sessão não encerra outra: com outro cookie de sessão, a resposta é 403.

## Respostas

A rota decide na ordem abaixo e responde no primeiro passo que recusa.

Antes de olhar o pedido:

1. Nos três caminhos, um método que só difere de `GET` ou `POST` na caixa, como `get` ou `Post`, recebe do Jetty de `start!` um 404 vazio, antes do Ring.
2. Sem `IDP_LOGOUT_PROOF_KEY` ou sem origem HTTPS: 404, sem ler o corpo.
3. Outro método num dos três caminhos, como `PUT`, ou `POST` no cancelamento: 404, sem ler o corpo. Outro caminho não chega à rota.

Depois, por pedido:

| Pedido | Recusas, em ordem | Sem recusa |
| --- | --- | --- |
| começo por `GET` | corpo acima do teto: 413; corpo que não se lê: 400. Query malformada, longa demais, com nome vazio ou repetido, ou `post_logout_redirect_uri` com valor: 400. Hint recusado: 400; sem como verificá-lo: 503 | 303 |
| começo por `POST` | query ou `Content-Type` fora da forma: 400, sem ler o corpo. Depois, como no `GET`, com o corpo no lugar da query | 303 |
| `GET` da confirmação | corpo: 413 ou 400. Query, mesmo vazia: **400**, sem consultar o banco. Realm desconhecido ou inativo: 404. Cookie de sessão ou de CSRF ambíguo: **400** | 200, com a tela ou o aviso de que não há sessão |
| `POST` da confirmação | `Origin` ausente, repetido ou de outro site, query ou `Content-Type` fora da forma: **403**, sem ler o corpo. Corpo: 413 ou 400. Campos além ou aquém de `csrf` e `proof`, cookie ambíguo ou ausente, CSRF diferente ou prova que não confere: **403**. Prova fora do prazo com a sessão ainda vigente: 403 | 200, encerrada ou sem sessão |
| cancelamento | corpo: 413 ou 400 | 200 |

Query e cookie ambíguo dão 400 no `GET` da confirmação e 403 no `POST`. O `POST` não responde 404 a um realm inativo: com prova válida, informa que não há sessão. O começo e o cancelamento não consultam o realm. Sem chaves de assinatura, um começo com hint recebe 503, e um sem hint segue.

Em qualquer pedido, falha do banco ou resultado inesperado é 503.

As respostas não têm script e levam `Cache-Control: no-store`. Os textos são fixos. Só a tela de confirmação mostra dados: a conta, o realm, a prova e o CSRF, reaproveitado do cookie quando válido. O **503 não confirma nada**: num commit sem confirmação a sessão pode ter sido encerrada. Abra a confirmação para ver a situação.

A rota não registra log próprio. Fica a linha `http_request`, sem o motivo da recusa. O 404 da caixa do método, no Jetty, não passa por ela.

## O que acontece com os tokens

Encerrar a sessão alcança o que o IdP confere online para as autorizações aprovadas por ela:

- a [introspecção](oauth-introspeccao.md#condições-de-invalidação) passa a responder inativo;
- o [UserInfo](oauth-userinfo.md) passa a recusar;
- o [giro do refresh](oauth-renovacao.md) passa a recusar.

Quem confere o access token ou o ID token só pela assinatura continua aceitando até `exp`. A sessão de cada aplicação continua como estava.

## Limites

- Corpo até 8192 bytes, inclusive no `GET`, que não o interpreta. Query ou corpo do começo até 8192 caracteres.
- Linha da requisição e cabeçalhos até o limite do Jetty, 8192 bytes. Um hint longo não cabe bem em `GET`.
- Só `GET` e `POST` literais, nos caminhos exatos. O Jetty que `start!` configura recusa o método em outra caixa antes do Ring.
- Não há limite de taxa. Exponha só atrás de TLS verificado, com limite de taxa e sem registrar query, corpo, `Cookie` nem `Set-Cookie`, no proxy ou na aplicação. O proxy também não deve guardar as respostas em cache nem trocar o `Cache-Control`.
- No começo por `GET`, o `id_token_hint` vai na URL: fica no histórico do navegador e em todo log que grave a URL. O `POST` só tira o hint da URL: a proibição de capturar o corpo, no proxy e na aplicação, continua.
- Não há front-channel, back-channel, `post_logout_redirect_uri` nem registro de clientes para o logout.

## Testes

| Prova | Arquivo |
| --- | --- |
| unidade da prova assinada | `oauth_logout_proof_unit_test.clj` |
| unidade do `id_token_hint`, casos `logout-hint*` | `oauth_introspection_token_unit_test.clj` |
| unidade Ring: a rota pelo handler, com sessão e banco em dublê | `oauth_logout_route_unit_test.clj` |
| Jetty: socket, pelo servidor de `start!`, sem banco | `oauth_logout_jetty_test.clj` |
| fluxo sobre PostgreSQL: duas sessões, UserInfo, introspecção e refresh | `oauth_logout_route_test.clj` |
| sessão e prazo sobre banco | `oauth_logout_session_test.clj` |

Os arquivos ficam em `test/poc_idp/`. No fluxo, os handlers rodam na mesma JVM; no Jetty, a persistência é simulada. As provas não passam por rede real, TLS, navegador nem réplicas em processos separados.

## Desligar

Retire `IDP_LOGOUT_PROOF_KEY` de todas as réplicas e reinicie. Os três caminhos passam a responder 404 e o anúncio sai da descoberta. Não há migração a reverter. Sessões já encerradas continuam encerradas.

Retirar o código é outra coisa e não tem roteiro. As dependências correm nos dois sentidos.

**O logout usa o que é de outras frentes.** Recuar a [introspecção](oauth-introspeccao.md#recuo-só-da-rota-http) ou o [UserInfo](oauth-userinfo.md#recuo-na-v025) não pode levar:

- `verify-logout-hint`, em `oauth/introspection_token.clj`, e `read-introspection-form`, em `oauth/request.clj`;
- `method-guard`, em `server/jetty.clj`, com os `import` de `HttpServletRequest` e `HandlerWrapper`, e o que o ramo do logout recebe em `server.clj`: as funções de `server/pages.clj`, `server/cookies.clj` e `server/input.clj` e `same-origin?`;
- as vars privadas que os testes dele tomam das suítes do UserInfo, da introspecção e da sessão. Sem elas o `test_runner` não carrega ([o que soltar antes](oauth-userinfo.md#só-a-rota-http-do-userinfo)).

**Retirar o logout mexe fora dos arquivos dele:** o ramo e a leitura da chave em `server.clj`, `logout-path`, `logout-route` e as entradas dele nas políticas em `server/routes.clj`, a guarda `recased-logout-method?` em `server/jetty.clj`, `logout-session` e `end-logout-session!` em `auth.clj`, `end_session_endpoint` na descoberta, `announced-with-logout` e as provas que ligam a chave, em `oauth_discovery_test` e `discovery_route_test`, e os registros e seletores nos dois executores. Se `verify-logout-hint` sair, saem também os casos dele no teste unitário do token. `method-guard` fica enquanto a introspecção ou o UserInfo o usarem.

## Onde conferir

| Assunto | Arquivo |
| --- | --- |
| rotas e respostas | `src/poc_idp/server/logout_endpoint.clj` |
| prova assinada | `src/poc_idp/oauth/logout_proof.clj` |
| sessão e prazo | `logout-session` e `end-logout-session!`, em `src/poc_idp/auth.clj` |
| hint | `verify-logout-hint`, em `src/poc_idp/oauth/introspection_token.clj` |
| composição e leitura da chave | `src/poc_idp/server.clj` |
| reconhecimento e políticas de corpo, parsing e `csrf_match` | `src/poc_idp/server/routes.clj` |
| recusa de método em outra caixa | `configure-jetty!`, em `src/poc_idp/server/jetty.clj` |
