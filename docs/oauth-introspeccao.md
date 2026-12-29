# Introspecção de access token

A rota `POST /realms/<uuid>/introspect` diz a uma API se um access token continua valendo para ela (OAuth-15). Por trás da rota, `poc-idp.oauth.introspection/introspect!` e a V024 decidem dentro do IdP. **A [descoberta](oauth-descoberta.md) anuncia a rota** em `introspection_endpoint`. O anúncio não cadastra credencial nem dispensa as [condições de exposição](#antes-de-expor).

Quem valida o token offline, pela assinatura e pelo JWKS, não enxerga uma revogação, um acesso ou escopo retirado, uma saída nem uma suspensão. Ele segue aceitando o token enquanto as conferências locais dele o tiverem por elegível, ele ainda confiar na chave que assinou, inclusive por um JWKS em cache, e o `exp` não tiver passado, contada a tolerância de relógio que ele aplicar. A consulta só alcança quem a faz e não reduz o resíduo de quem continua apenas offline.

Este guia descreve o contrato. Ele não relata execução, teste nem operação.

## Rota HTTP

### Como a API consulta

O endereço é o issuer HTTPS do realm com `/introspect` anexado ao caminho, como em `https://idp.example.com/realms/<realm-uuid>/introspect`. O servidor da API guarda esse issuer na própria configuração. Ele não obtém o destino do token, de `Host` nem de outro cabeçalho, e não segue redirecionamento.

A API se autentica por HTTP Basic. O usuário é o UUID da instância da API, e a senha é o segredo da [credencial de introspecção](oauth-introspeccao-credenciais.md), que o servidor da API lê do arquivo entregue. Essa credencial e a de um [cliente confidencial](oauth-confidencial.md) são cadastros distintos no servidor, e uma não serve no lugar da outra.

```http
POST /realms/<realm-uuid>/introspect HTTP/1.1
Host: idp.example.com
Authorization: Basic <base64 de recurso-uuid:segredo>
Content-Type: application/x-www-form-urlencoded

token=<access-token>
```

O `token` vai como campo de formulário, codificado em UTF-8. `token_type_hint` e campos a mais são aceitos e não mudam a decisão.

### Ordem das respostas

A rota confere na ordem abaixo e responde no primeiro passo que recusa.

| Passo | Condição | Resposta |
| --- | --- | --- |
| 1 | `IDP_PUBLIC_ORIGIN` sem origem HTTPS | 503 `temporarily_unavailable`, antes de olhar a credencial |
| 2 | query, mesmo vazia, `Origin`, `Content-Encoding`, tipo que não seja `application/x-www-form-urlencoded` em UTF-8 ou `Authorization` com vírgula | 400 `invalid_request`, sem ler o corpo |
| 3 | leitura do corpo | 413 `invalid_request` acima de 65536 bytes, 400 se a leitura falhar |
| 4 | forma inválida, nome repetido depois de decodificado, par de nome vazio (`=valor` ou `=`), `client_secret`, `client_assertion` ou `client_assertion_type` no corpo, mesmo vazios, ou `token` ausente ou vazio | 400 `invalid_request` |
| 5 | Basic ausente, ilegível, de outro esquema ou credencial que o IdP não reconhece no realm | 401 `invalid_client`, com `WWW-Authenticate: Basic realm="poc-idp"` |
| 6 | decisão conclusiva | 200 `{"active":true}` ou `{"active":false}` |
| 7 | indisponibilidade ou resultado inesperado | 503 `temporarily_unavailable` |

O emissor vem só da configuração. `Host`, `Forwarded` e o esquema do trecho entre o proxy e a aplicação não provam TLS e não contam. O corpo é lido antes de a credencial ser conferida, mas o token só é verificado e decidido depois de ela ser reconhecida. Sem chaves de assinatura do realm, uma credencial reconhecida recebe 503 e uma não reconhecida recebe 401.

Toda resposta da rota é JSON com `Cache-Control: no-store`. O erro traz só `error`, sem `active`. A resposta 200 traz só `active`, sem claims, escopos, titular nem motivo. Não há CORS, cookie nem eco do pedido.

A rota atende `POST` no caminho exato, com o UUID do realm em minúsculas. O que acontece com outra caixa no nome do método está em [transporte e aplicação](#transporte-e-aplicação). A rota não registra log próprio. Fica a linha `http_request` de sempre, com `status` e `correlation`, o mesmo valor do cabeçalho `x-correlation-id`. Um 503 não deixa o motivo no log.

### Tamanho do corpo

O teto é de 65536 bytes do corpo cru, como ele chega. Contam o nome e o valor de cada campo, o percent-encoding, `token_type_hint` e as extensões. O access token não tem teto próprio, e audiência e escopos longos o alongam. Por isso não há garantia de que todo token emitido caiba numa consulta.

### O que a API faz com a resposta

- `active` verdadeiro não autoriza a operação. A resposta não traz escopos. A API verifica o access token ela mesma, confere localmente os escopos que a operação exige e só então atende.
- Em qualquer outro caso ela nega, inclusive com `active` falso, 401, 503, tempo esgotado ou resposta fora desta forma. Não há volta para a validação só offline.
- Depois do commit de uma retirada ou revogação, uma consulta nova a enxerga. Uma consulta já em curso pode não enxergar, conforme [relógio, retrato e commit](#relógio-retrato-e-commit). Quem valida só offline continua aceitando o token até `exp`, como descrito no começo deste guia.

### Transporte e aplicação

O contrato acima é o da rota. O servidor HTTP trata a requisição antes dela, e nesses casos a resposta não é a da tabela.

- Método em outra caixa no caminho exato da rota, como `post` ou `Post`. O Jetty que `start!` configura responde 404 com corpo vazio e `Cache-Control: no-store`, antes do Ring, sem a linha `http_request` e sem correlação. Quem recusa é o configurador do Jetty, não o Ring. O Ring passa o nome do método para minúsculas e, sozinho, entregaria o pedido à rota. Um servidor montado só com `handler`, sem esse configurador, não faz a recusa. O 404 especial é só para variantes de caixa de `POST` no caminho exato. `GET`, `PUT` e outros métodos, caminhos inexatos e as outras rotas não passam por ele.
- Uma requisição malformada ou com cabeçalhos grandes demais pode ser recusada pelo servidor HTTP com resposta própria, sem o JSON desta rota nem a linha `http_request`.
- Cabeçalhos repetidos chegam à aplicação juntos, separados por vírgula.
- Um erro grave da JVM não vira resposta da rota.

## Antes de expor

Estas são condições para publicar a rota. A aplicação não as cumpre, e este guia não afirma que alguma já esteja implantada.

- TLS verificado até o IdP, com certificado e nome conferidos pela API. A aplicação não termina TLS.
- Nenhum registro do corpo, do `Authorization` ou do token, inclusive no proxy.
- Limite de taxa.
- Limite de tempo para ler a requisição. A rota lê até 65537 bytes antes de autenticar, e um corpo lento ocupa uma thread do servidor.

## Chamada

A rota chama `introspect!`, que decide.

```clojure
(introspection/introspect! ds signing-keys public-origin realm-id
                           {:resource-id resource-id :secret-hash secret-hash :token token})
```

| Argumento | O que é |
| --- | --- |
| `ds` | `DataSource` do runtime. `Connection`, embrulho do next.jdbc ou conexão fora de autocommit respondem `:unavailable` |
| `signing-keys` | o retorno de `signing/load-keys`, ou `nil`; só a parte pública é usada |
| `public-origin` | o texto de `IDP_PUBLIC_ORIGIN`, uma [origem HTTPS](oauth-assinatura.md) |
| `realm-id` | UUID do realm |
| `resource-id` | UUID da instância da API, a mesma da [credencial](oauth-introspeccao-credenciais.md) |
| `secret-hash` | os 32 bytes do SHA-256 do texto do segredo da credencial |
| `token` | o texto apresentado |

**O limite de tamanho é do chamador.** Nem `introspect!` nem o verificador limitam o `token`, e a emissão não garante um teto, porque audiência e escopos longos alongam o token. A rota impõe o [teto do corpo](#tamanho-do-corpo). Outro chamador que receba conteúdo externo precisa impor o próprio limite antes de chamar. Não há limite de taxa em nenhum dos dois.

## Respostas

A resposta é sempre só `{:status s}`, sem claims, titular, cliente, escopos nem motivo.

| `:status` | Quando |
| --- | --- |
| `:active` | credencial reconhecida nas duas leituras, token verificado, emissão persistida ainda elegível e dentro do prazo |
| `:inactive` | credencial confirmada e chaves disponíveis, mas qualquer outro token: forma, assinatura, `kid`, emissor ou audiência que não conferem, ID token, refresh token, prazo vencido ou concessão que não vale mais |
| `:invalid-client` | `realm-id`, `resource-id` ou `secret-hash` fora do formato, sem ir ao banco; ou credencial não reconhecida: desconhecida, retirada, de outra instância ou realm, ou realm inativo |
| `:unavailable` | não há resposta confiável. Não é o mesmo que `:inactive`: nada foi decidido sobre o token |

A rota só aceita o mapa exato `{:status s}`. Com `:active` ou `:inactive` ela responde 200, e com `:invalid-client` responde 401. `:unavailable`, outro status, outra forma de retorno ou um mapa com chave a mais, mesmo de status conhecido, viram 503.

`:invalid-client` vale mesmo sem chaves. A resposta `:unavailable` cobre os casos abaixo.

- Falta de emissor ou de um conjunto público íntegro do realm, ou falha do verificador.
- Falha do banco ou do pool, inclusive esquema sem a V024 ou `EXECUTE` não concedido.
- Conexão numa réplica.
- Conexão que poderia levar parâmetros ao log do servidor (`db/parameter-exposure`).
- `ds` inadequado ou resposta incoerente do banco.

`Exception` e `AssertionError` viram `:unavailable` sem registro em log. Outros `Error` não são capturados.

**Falta de chaves e `kid` desconhecido são casos diferentes**, ambos com a credencial reconhecida. Sem `signing-keys`, sem chave do realm, com um conjunto público que não é íntegro ou sem origem HTTPS, nada se sabe do token e a resposta é `:unavailable`. Com o conjunto do realm íntegro, um `kid` que não está nele responde `:inactive`.

## Verificação e reautenticação

1. Confere o formato dos argumentos da credencial.
2. **Primeira transação.** Confere que está no primário e sem log de parâmetros, e chama `idp_api.authenticate_oauth_resource`, que devolve a audiência literal da instância ou nada. Confirma e devolve a conexão.
3. **Sem conexão presa.** Verifica o token só com as chaves locais (RS256, `kid` conhecido, `typ` `at+jwt`) e exige as claims exatamente como a emissão as escreve, com a audiência da instância autenticada.
4. **Segunda transação, `REPEATABLE READ READ ONLY`.** A função `idp_api.introspect_oauth_access` autentica a credencial de novo e relê a emissão e a elegibilidade. Ela roda também para token recusado.
5. Compara os fatos persistidos com as claims e aplica o prazo.

Uma credencial retirada entre as duas transações é recusada na segunda.

## Relógio, retrato e commit

- **Relógio.** A hora é o `clock_timestamp()` do primário, lido na função de decisão. O token vale quando `iat <= hora < exp`, em segundos inteiros. A emissão dá 300 segundos.
- **Retrato único.** As leituras decisivas enxergam um só estado do primário. A primeira leitura da segunda transação, inclusive a da guarda que confere primário, isolamento e log de parâmetros, pode fixar esse retrato.
- **Réplica de leitura.** Uma réplica de leitura do PostgreSQL é outro servidor de banco, que segue o primário e pode estar atrasado. Ela não responde, porque o adaptador e as duas funções a recusam.
- **Duas instâncias da aplicação.** Isso é diferente de uma réplica de leitura. Instâncias ligadas ao mesmo primário leem a mesma origem, e uma mudança confirmada nele é vista por uma consulta nova em qualquer delas.
- **O que é visto.** Uma retirada ou revogação com commit confirmado até a fixação do retrato decisivo é vista.
- **Sobreposição.** Uma mudança ainda sem commit, ou confirmada depois de fixado o retrato, pode não aparecer. A chamada ainda pode responder `:active` mesmo que quem mudou já tenha recebido a confirmação. Uma chamada nova enxerga a mudança confirmada.
- **Esperas.** A consulta não pede a trava consultiva do realm. Ela ainda pode esperar por um lock de tabela ou por uma conexão do pool, e essa espera pode terminar em `:unavailable`. Os prazos são os do `DataSource` recebido, e o adaptador não define nenhum.
- `:active` descreve o retrato decisivo e a hora da decisão. O que o chamador fizer depois está fora dessa garantia.

## Sem toque

A consulta não grava nada, porque as duas funções só leem. Ela não renova a sessão, não consome código nem refresh token, não marca uso da credencial, não grava auditoria, e o adaptador não registra log.

## Escopo da API

A credencial é de **uma instância** (uma API num ambiente). `:active` só sai para um access token, emitido por código ou por giro, cuja concessão é daquela instância e cujo `aud` é a audiência dela. A credencial de um ambiente usada com o `resource-id` de outro responde `:invalid-client`. Um token de outra API responde `:inactive`.

`introspect!` não decide autorização. A API continua responsável por conferir o que o `scope` do token permite.

## Condições de invalidação

| Condição | Resposta | Volta a valer? |
| --- | --- | --- |
| credencial de introspecção retirada | `:invalid-client` | não |
| realm inativo | `:invalid-client` | a credencial volta ao reativar. Os tokens seguem `:inactive` se o realm foi desativado pela CLI, que apaga as sessões |
| sessão que aprovou encerrada ou vencida: saída, saída de todas, troca ou recuperação de senha, suspensão da conta, desativação do realm, inatividade ou prazo absoluto | `:inactive` | não |
| titular inativo | `:inactive` | a suspensão pelo produto apaga as sessões: não |
| revogação pelo titular, repetição válida do código ou reuso de refresh | `:inactive` | não |
| acesso da conta à aplicação revogado | `:inactive` | não, mesmo concedendo de novo |
| escopo consentido retirado numa versão posterior | `:inactive` | não, mesmo repondo |
| cliente confidencial suspenso (`suspended_at`) | `:inactive` | sim, ao liberar, se o restante continuar valendo |
| chave que assinou fora do conjunto local, com o realm ainda tendo chaves, ou outro emissor | `:inactive` | ao restaurar a chave ou a origem, dentro do prazo |

Um access token já emitido não é invalidado por um novo giro, por desligar a [política de renovação](oauth-renovacao.md), por retirar credencial de cliente nem por encerrar outra sessão do titular.

## Execução e gestão

A V024 não concede nada ao runtime. O `EXECUTE` nas duas funções vem da [matriz](../test/fixtures/grants.sql), depois do `migrate`, e, entre os logins do serviço, só o configurado para o runtime pode tê-lo. As guardas recusam que ele chegue a outro login ou aos papéis de operador, administração, envio e recuperação. Superusuário e migrador são a manutenção confiável, fora dessa regra. A matriz nomeia `idp_runtime` literalmente. Com outro login, adapte o destinatário das concessões, como no [login alternativo](convite.md). Esse login também precisa estar sem log de parâmetros, o que o [bootstrap](../test/fixtures/api-bootstrap.sql) configura.

A tabela abaixo separa a gestão da consulta.

| Papel | Credencial | Funções de consulta |
| --- | --- | --- |
| operador | cria e retira pelas funções e lê o cadastro, nunca o verificador | não executa |
| runtime | não lê a tabela nem gere | executa as duas, depois da matriz |

A consulta lê o verificador dentro das funções, com os direitos de `idp_api_owner`. O dono da tabela e o superusuário também o alcançam.

## Avanço

A V024 não cria tabela. Ela concede ao dono da API a leitura de três colunas e cria as duas funções. Aplique os três passos abaixo, da mesma revisão e na ordem em que aparecem.

1. O bootstrap ([api-bootstrap.sql](../test/fixtures/api-bootstrap.sql), como DBA).
2. O `migrate` (como `idp_migrator`, em `READ COMMITTED`).
3. A matriz ([grants.sql](../test/fixtures/grants.sql)).

Na primeira instalação, até a matriz, `introspect!` responde `:unavailable` a uma credencial de formato válido, e a rota responde 503. A rota não muda o esquema nem a matriz.

## Recuo só da rota HTTP

Não há downgrade de esquema. Este recuo leva a aplicação de volta à verificação interna da V024, sem a rota, e **mantém o esquema, o migrador, o bootstrap, a matriz e as guardas atuais**. Ele só serve a um banco que já tem a V024. O roteiro não foi ensaiado.

Depois dele a rota deixa de existir, e a API que a consulta não recebe mais decisão. Ela precisa negar, sem voltar à validação só offline.

A [descoberta](oauth-descoberta.md) anuncia a rota: o recuo também retira `introspection_endpoint` e `introspection_endpoint_auth_methods_supported` de `oauth/discovery.clj` e ajusta as provas que conferem o documento. Numa árvore com [UserInfo](oauth-userinfo.md#introspecção-numa-árvore-com-userinfo) e [logout](oauth-logout.md#desligar), como esta, os passos abaixo valem com estes ajustes:

- No passo 2, **ficam** `method-guard` e os dois `import`. Saem só o que é da introspecção: as duas funções citadas e a chamada delas.
- O passo 4 não se aplica: o logout lê query e corpo por `read-introspection-form`.
- Antes do passo 5, saem também os usos da rota nas provas que ficam, na mesma revisão:

| Arquivo | Sai | Fica |
| --- | --- | --- |
| `oauth_discovery_test.clj` | os dois campos da introspecção em `announced`. `announced-with-logout` deriva dele | os demais campos e provas |
| `oauth_userinfo_route_test.clj` | o caminho, no par `introspection_endpoint` de `discovered`; as chamadas, na função `introspect` e nos usos dela; os controles HTTP, em `active-answer`, `inactive-answer` e nas asserções que os usam, nos casos do `sub`, das recusas e das duas revogações | o cadastro e a credencial da API irmã, o UserInfo, a sessão, a revogação conferida por outra conexão e a leitura SQL |
| `oauth_logout_route_test.clj` | os aliases `api-introspect`, `active-answer`, `inactive-answer` e `refresh-introspect`; a metade da introspecção em `accesses`, `eligible` e `ineligible`; a função local `introspected` e as asserções dela | as sessões, o UserInfo, as leituras SQL de sessões, raízes e famílias e o giro |

- O teste do logout toma de `oauth-introspection-route-test` o apoio `world!`, `signing-keys!`, `authorize!`, `token!`, `redirect` e `verifier`. Leve essas vars, com o que elas usam, para um namespace de apoio, sem o par `introspection_endpoint` no `discovered` dele, e troque o `require`. Só então apague o namespace.

1. Desfaça o roteamento da rota. De `server.clj` saem os `require` de `poc-idp.oauth.introspection` e `poc-idp.server.introspection-endpoint` e o ramo do despacho. De `server/routes.clj` saem `introspection-path`, `introspection-realm` e as entradas dele em `reads-own-body?`, `reads-own-form?` e `csrf-match-omitted?`, que são o limite de corpo, o desvio de `wrap-params` e o `csrf_match` nulo. A guarda do passo 2 chama `introspection-realm`: faça os dois passos na mesma revisão. A docstring de `handler` e os comentários deixam de citar a introspecção.
2. Em `server/jetty.clj`, retire a guarda do Jetty. Saem as duas funções, `recased-introspection-post?` e `introspection-method-guard`, a chamada `insertHandler` da guarda em `configure-jetty!`, a menção a ela na docstring e, se nenhuma outra guarda os usar, `method-guard` e os `import` de `HttpServletRequest` e `HandlerWrapper`. O `StatisticsHandler`, a página de erro e o prazo de parada ficam.
3. Apague `server/introspection_endpoint.clj`. `server/basic.clj` fica: a troca do código usa `basic-client` e `client-uuid`.
4. Em `oauth/request.clj`, retire `read-introspection-form`, a aridade de `decoded-pairs` com limite e a função `by-name`, devolvendo a conferência de nome repetido a `parameters`. Os outros leitores mantêm o comportamento. Retire a entrada `read-introspection-form` de `project-pure-rules`.
5. Retire os testes da rota e os registros deles. São `oauth-introspection-route-unit-test`, em `unit_runner`, e `oauth-introspection-route-test` e `oauth-introspection-jetty-test`, em `test_runner`, com os seletores `--oauth-introspection-route-tests` e `--oauth-introspection-jetty-tests`. Os testes do adaptador e das funções SQL ficam.
6. A ajuda em `cli.clj` e a docstring de `poc-idp.introspection-credentials` voltam a dizer que não há consulta online, e o teste unitário da ajuda volta a exigir essa informação. Os comandos de credencial ficam.
7. Revalide antes de publicar.

   ```sh
   bash scripts/aptidao.sh
   clojure -M:test
   clojure -M:test-integration
   ```

8. Este recuo não reverte o banco e não pede `migrate`, bootstrap nem matriz. Não rode os de uma revisão anterior à V024.

## Recuo só da aplicação

Este recuo tira também a verificação interna. Faça antes o [recuo só da rota HTTP](#recuo-só-da-rota-http), porque a rota depende do adaptador.

Não há downgrade de esquema. O recuo tira o código da aplicação e **mantém o esquema e as guardas atuais**, ou seja, o SQL da V024, a V024 em `migrations.clj`, a fronteira da V006, `api-bootstrap.sql` e `grants.sql`. Sem a rota não há chamador, e este segundo recuo não muda nenhuma resposta HTTP. O runtime continua com o `EXECUTE` que a matriz deu.

1. Retire `poc-idp.oauth.introspection` e `poc-idp.oauth.introspection-token`. Numa árvore com UserInfo ou logout, o `introspection-token` e o teste unitário dele [ficam](oauth-userinfo.md#introspecção-numa-árvore-com-userinfo).
2. Ajuste, na mesma revisão, o que os chama. São os testes unitários `oauth-introspection-unit-test` e `oauth-introspection-token-unit-test`, os integrados `oauth-introspection-test` e `oauth-introspection-concurrency-test`, além dos registros deles em `unit_runner` e `test_runner`. Há neles provas das funções SQL e das guardas. Preserve-as, sem esvaziar namespace para a suíte passar. O `delegation-test` e o `protection-test` ficam.
3. Revalide antes de publicar.

   ```sh
   bash scripts/aptidao.sh
   clojure -M:test
   clojure -M:test-integration
   ```

4. Não rode `migrate`, bootstrap ou matriz de uma revisão anterior à V024. As guardas antigas recusam funções e concessões que não conhecem.

## Onde conferir

| Assunto | Arquivo |
| --- | --- |
| rota HTTP | `src/poc_idp/server/introspection_endpoint.clj` |
| reconhecimento e políticas de corpo, parsing e `csrf_match` | `src/poc_idp/server/routes.clj` |
| composição e linha `http_request` | `src/poc_idp/server.clj` |
| `Basic` compartilhado com o token | `src/poc_idp/server/basic.clj` |
| recusa de método em outra caixa | `configure-jetty!`, em `src/poc_idp/server/jetty.clj` |
| testes da rota | `test/poc_idp/oauth_introspection_route_unit_test.clj`, `oauth_introspection_route_test.clj` e `oauth_introspection_jetty_test.clj` |
| contrato e transações | `src/poc_idp/oauth/introspection.clj` |
| verificação local e prazo | `src/poc_idp/oauth/introspection_token.clj` |
| autenticação e decisão | `resources/migrations/V024__oauth_access_introspection.sql` |
| elegibilidade | `oauth_grant_eligible` (V018) e `oauth_scope_mark` (V020) |
| comportamento coberto por testes | `test/poc_idp/oauth_introspection_test.clj` e `oauth_introspection_concurrency_test.clj` |
