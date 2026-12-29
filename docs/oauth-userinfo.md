# UserInfo

`GET` e `POST /realms/<uuid>/userinfo` devolvem o `sub` do titular de um access token emitido para essa finalidade (OAuth-13, do primeiro marco). A decisão é de **uma instância UserInfo por emissor**, num laboratório isolado. **A [descoberta](oauth-descoberta.md) anuncia a rota** em `userinfo_endpoint`. O anúncio diz onde ela está, não que um consumidor esteja pronto para usá-la: cada um precisa fazer a [conferência do `sub`](#o-que-o-consumidor-faz).

Este guia descreve o contrato do código desta revisão. Ele não relata execução nem operação.

## Nomes

| Nome | Valor | Para que serve |
| --- | --- | --- |
| emissor | `<IDP_PUBLIC_ORIGIN sem a barra final>/realms/<uuid-do-realm>` | `iss` dos tokens, conferido pelo servidor |
| endpoint de transporte | `<emissor>/userinfo` | publicado em `userinfo_endpoint`, é para onde o consumidor chama |
| audiência lógica | `https://userinfo.invalid/realms/<uuid-do-realm>` | `aud` do access token e `resource` do pedido |
| instância | chave `idp-userinfo`, ambiente `internal` | cadastro da API no realm |
| escopo | `userinfo:read` | único escopo de API da instância |

O `<uuid-do-realm>` é o canônico, em minúsculas, como a CLI o devolve.

A audiência lógica é um identificador e nunca é acessada na rede. O consumidor toma o endereço da própria configuração ou do `userinfo_endpoint` na descoberta do emissor configurado. Ele não vem do `aud`, de outra claim, de `Host` nem de redirecionamento.

## Pré-requisitos

- A V025 aplicada e a [matriz](../test/fixtures/grants.sql) reaplicada, da mesma revisão do servidor.
- `IDP_PUBLIC_ORIGIN` com origem HTTPS e `IDP_SIGNING_KEYS_DIR` com o conjunto de chaves do realm ([formato](oauth-assinatura.md)).
- TLS numa borda, com certificado e nome conferidos pelo consumidor. A aplicação não termina TLS.

## Cadastro

Com as variáveis e a role `idp_operator` dos [comandos de APIs e escopos](recursos-e-escopos.md):

```sh
clojure -M -m poc-idp.cli resource create '<realm-uuid>' 'idp-userinfo' 'internal' 'https://userinfo.invalid/realms/<realm-uuid>'
clojure -M -m poc-idp.cli resource add-scope '<realm-uuid>' '<recurso-uuid>' 'userinfo:read'
clojure -M -m poc-idp.cli client set-scopes '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>' 'userinfo:read'
clojure -M -m poc-idp.cli access grant '<realm-uuid>' '<app-uuid>' '<user-uuid>'
```

- Nenhum desses argumentos é segredo.
- O cadastro é definitivo. Não há comando para alterar ou remover a instância.
- Não ligue a renovação desse vínculo nem cadastre credencial de introspecção para essa instância. O banco recusa os dois.
- Uma recusa da reserva ou do perfil aparece na CLI como erro genérico de banco. Chave ou audiência repetidas seguem as [recusas do cadastro](recursos-e-escopos.md#recusas).

## O que a V025 garante

**Reserva nos dois sentidos.** O par (`idp-userinfo`, `internal`) só entra com a audiência lógica do próprio realm, e essa audiência só entra com o par. Uma audiência no mesmo formato com o UUID de outro realm é recusada em qualquer chave. A comparação é literal. Um outro host com caminho terminado em `/userinfo` não é capturado. A identidade de uma instância reservada não muda, e um registro anterior não vira reservado por atualização.

**Perfil da instância.** Cada dependente é conferido na inserção, pela API pai, lida por realm e id:

| Dependente | Na instância UserInfo |
| --- | --- |
| escopo da API | só `userinfo:read` |
| conjunto de escopos do cliente | nunca com renovação ligada |
| credencial de introspecção | nenhuma |
| pedido de autorização | só com `openid`, `nonce` e exatamente `userinfo:read` |

As demais instâncias do realm seguem sem mudança. Um dependente cuja API não é visível para a transação também é recusado.

A autorização aplica a mesma regra antes de persistir a intenção: ela busca a API e recusa o pedido fora do perfil sem gravar nada. Para essa instância ela exige `openid`, `nonce` e exatamente `userinfo:read`. Sem `openid` e sem `nonce`, ou com outro escopo, a resposta é `invalid_scope`. O `nonce` ausente com `openid`, ou presente sem ele, já é `invalid_request` pela [regra do pedido](oauth-pedido.md#parâmetros). Outra API com audiência no formato reservado recebe `invalid_target`.

**Privilégio.** A V015, com as tabelas e a auditoria dela, fica como estava, e a V024 não muda. A V025 não concede nada em tabela. A leitura `idp_api.read_oauth_userinfo` roda com os direitos de `idp_api_owner`, sem `PUBLIC`, e só o login do runtime recebe `EXECUTE`, pela matriz. As funções das guardas não são executáveis por `PUBLIC`.

Dono das tabelas ou superusuário podem desligar os gatilhos. A reaplicação confere gatilhos e dados.

## Instalação e reaplicação

Use o bootstrap, o migrador e a matriz da mesma revisão, nesta ordem:

1. O bootstrap ([api-bootstrap.sql](../test/fixtures/api-bootstrap.sql), como DBA).
2. O `migrate` (como `idp_migrator`, em `READ COMMITTED`).
3. A matriz ([grants.sql](../test/fixtures/grants.sql)). Ela nomeia `idp_runtime`. Com outro login, adapte o destinatário, como no [login alternativo](convite.md).

Até a matriz, um access token que passa na verificação local recebe 503.

**Quando o `migrate` recusa, o bootstrap do passo 1 já foi confirmado.** Ele é uma transação própria, anterior, e a recusa do migrador não o desfaz. Não aplique a matriz do passo 3 depois de uma recusa. Resolva a causa e recomece pelo passo 1: o bootstrap é reaplicável.

**Primeira aplicação.** A V025 recusa qualquer registro anterior no espaço reservado, mesmo idêntico ao que se cadastraria: o par em qualquer realm, ou uma audiência no formato reservado. Ela não atualiza nem promove esse registro. A recusa é `V025: cadastro anterior ocupa a reserva do UserInfo` (SQLSTATE `55000`), e o `migrate` inteiro não é confirmado.

**Prevenção da colisão.** Não cadastre o par nem uma audiência nesse formato antes da V025. Antes de avançar, procure o par em cada realm ativo com `resource find '<realm-uuid>' 'idp-userinfo' 'internal'`. A CLI não procura por audiência e não consulta realm desativado, então falta ao DBA uma leitura de `api_resources` em todos os realms. Como o produto não remove cadastro, uma colisão encontrada impede a instalação e pede uma decisão à parte.

**Reaplicação.** Cada `migrate` reaplica todas as migrações. Com os objetos da V025 presentes e os dados válidos, ela só confere estrutura, funções, gatilhos, dados e permissões, sem criar, substituir ou revogar. Deriva faz o `migrate` falhar sem reparo: `55000` para estrutura ou dados divergentes, `42501` para permissão incompatível. Mudar uma função ou um gatilho da V025 exige outra migração.

**Travas.** A V025 toma `SHARE ROW EXCLUSIVE` em `api_resources`, `api_resource_scopes`, `client_scope_sets`, `oauth_introspection_credentials`, `oauth_intents`, `oauth_consents` e `oauth_refresh_generations`. Essa trava barra a escrita nelas até o commit e, sozinha, não barra a leitura.

Isso não vale para o `migrate` inteiro. Ele reaplica as migrações anteriores na mesma transação, e os `ALTER TABLE` delas pedem `ACCESS EXCLUSIVE`, que barra também a leitura até o commit. A V003, por exemplo, faz isso em `realms`, e a V021 em três das tabelas acima. Conte com requisições em espera ou com erro durante o `migrate` e rode-o numa janela de manutenção.

## Autorização

O consumidor faz uma autorização **separada** da de login, no fluxo de código ([borda do pedido](oauth-pedido.md), [rotas](oauth-intencao.md#rotas)):

| Parâmetro | Valor |
| --- | --- |
| `response_type` | `code` |
| `scope` | `openid userinfo:read` |
| `resource` | a audiência lógica do realm |
| `state`, `nonce` | novos a cada pedido |
| `code_challenge`, `code_challenge_method` | PKCE com `S256` |

Com a sessão do realm aberta, o titular não informa a senha de novo (SSO) e ainda decide o consentimento. A aprovação é uma concessão própria, independente da concessão de login: cada uma é listada e revogada à parte ([concessões](oauth-concessoes.md#tela)).

A troca do código no [endpoint de token](oauth-token.md) devolve o access token e o ID token dessa autorização. Não há refresh token. Os dois vencem em 300 segundos. Depois disso, uma nova autorização é necessária.

## Chamada

```http
GET /realms/<realm-uuid>/userinfo HTTP/1.1
Host: idp.example.com
Authorization: Bearer <access-token>
```

`POST` usa o mesmo cabeçalho e corpo vazio, com ou sem `Content-Type`. O token vai **só** no cabeçalho, nunca em query ou formulário. Não há credencial de API.

A chamada é do servidor do consumidor. A rota recusa `Origin` e não responde CORS, então JavaScript de outra origem não a usa.

## Respostas

A rota confere na ordem abaixo e responde no primeiro passo que recusa.

| Passo | Condição | Resposta |
| --- | --- | --- |
| 1 | query, mesmo vazia, `Origin`, `Content-Encoding`, `Authorization` repetida ou com vírgula, ou corpo não vazio | 400 `invalid_request` |
| 2 | `Authorization` ausente ou de outro esquema | 401, sem código de erro e sem corpo |
| 3 | `Bearer` sem token ou com sintaxe fora da RFC 6750 | 400 `invalid_request` |
| 4 | sem origem HTTPS configurada ou sem chaves carregadas | 503 `temporarily_unavailable` |
| 5 | token recusado | 401 `invalid_token` |
| 6 | sucesso | 200 `{"sub":"<uuid>"}` |
| 7 | indisponibilidade ou resultado inesperado | 503 `temporarily_unavailable` |

- O esquema `Bearer` aceita qualquer caixa e um ou mais espaços. O token não é decodificado antes de ser verificado.
- O 401 do passo 2 leva `WWW-Authenticate: Bearer realm="poc-idp"`. Os de 400 e 401 com código acrescentam `error="invalid_request"` ou `error="invalid_token"`, com o JSON `{"error":"..."}`.
- O 503 não tem desafio.
- Toda resposta da rota leva `Cache-Control: no-store`. Não há cookie, redirecionamento, CORS nem eco do pedido.
- Não há 403. A autorização e a V025 não deixam emitir para essa instância um token com permissão menor.
- A resposta 200 traz só `sub`: sem `iss`, perfil ou e-mail.

## Como a decisão é tomada

1. O token é verificado com as chaves locais: RS256, `kid` do realm, `typ` `at+jwt` e as claims exatamente como a emissão as escreve, com o emissor do realm e a audiência lógica.
2. Só segue um access token **emitido por código**, com `scope` `userinfo:read`. ID token, refresh token e access token de giro são recusados.
3. O servidor abre uma conexão própria no primário, numa transação `REPEATABLE READ READ ONLY`, e recusa uma conexão que possa registrar parâmetros.
4. `idp_api.read_oauth_userinfo` confere, num só retrato: emissão não revogada, `openid` no pedido de origem, realm, titular e cliente da concessão, realm ativo, instância e audiência reservadas, consentimento sem renovação e a elegibilidade da concessão. Ela devolve só a hora da emissão e a hora da decisão.
5. Os fatos são comparados com o token já validado, e o prazo é conferido pela hora do banco. Só então o `sub` sai.

Recebem 401 `invalid_token` um token malformado, de outra assinatura, audiência ou emissor, com `kid` que não está no conjunto do realm, vencido, revogado ou cuja concessão não vale mais. As condições de elegibilidade são as da [tabela de invalidação](oauth-introspeccao.md#condições-de-invalidação) que dizem respeito à concessão, como saída, suspensão, revogação, acesso retirado e escopo retirado.

Recebem 503 a falta do conjunto de chaves do realm, a falha do banco ou do pool, o esquema sem a V025, a falta de `EXECUTE`, uma réplica, o risco de log de parâmetros e uma resposta incoerente.

A consulta não grava nada e não toma a trava do realm, então não se ordena com uma revogação em andamento. Uma revogação confirmada antes do retrato é vista. Uma confirmada depois pode não aparecer naquela chamada.

## O que o consumidor faz

A **sessão original** é a sessão da aplicação, aberta pelo login, que já guarda o par `iss` e `sub` do ID token daquele login e que pede a autorização separada. O consumidor liga a ela o `state`, o `nonce` e o `code_verifier` do pedido.

1. No retorno, confere que o `state` é o dessa sessão e que o `iss` do retorno é o emissor configurado. Sem a sessão original, ou com outra no lugar, não troca o código.
2. Valida o ID token desta troca, como no login: assinatura, `iss`, `aud`, `nonce` e prazo. O `iss` e o `sub` dele têm de ser os do par da sessão original.
3. Chama o endpoint configurado, com TLS verificado e sem seguir redirecionamento.
4. Compara o `sub` recebido, **texto a texto**, com o `sub` do par da sessão original e com o do ID token desta troca. A resposta não traz `iss`: o emissor da comparação é o configurado, para o qual a chamada foi feita.
5. Se algo divergir, ou diante de 401, 503 ou tempo esgotado, descarta a resposta UserInfo inteira. Nenhum campo dela é aproveitado, e a sessão original não muda nem passa a outra conta.

Para a [introspecção](oauth-introspeccao.md), a API usa a instância dela, com a credencial dela, nunca a instância UserInfo. O `refresh_token` anunciado na descoberta é condicional e não vale para a instância UserInfo.

O login continua independente, pelo ID token. Uma falha do UserInfo não cria, não troca e não encerra sessão. O access token não vai para log nem para armazenamento durável.

## Transporte e limites

| Limite | Valor | Fonte |
| --- | --- | --- |
| corpo | a rota lê no máximo um byte, com ou sem `Content-Length` | `empty-body?`, em `server/userinfo_endpoint.clj` |
| linha da requisição e cabeçalhos | 8192 bytes | padrão `:request-header-size` do `ring-jetty-adapter` 1.12.2, que `start!` não altera |
| ociosidade da conexão | 200 000 ms | padrão `:max-idle-time` do mesmo adaptador, que `start!` não altera |
| prazo do token | 300 s | `lifetime-seconds`, em `oauth/signing.clj` |
| taxa | não há | nenhum limite no código |

- O verificador não impõe tamanho ao token. Quem limita o que chega é o teto de cabeçalhos. Acima dele o servidor HTTP responde por conta própria, sem o JSON da rota.
- A rota atende `GET` e `POST` literais no caminho exato. Variantes de caixa, como `get` ou `Post`, recebem 404 vazio do Jetty que `start!` configura, antes do Ring. Um servidor montado só com `handler` não faz essa recusa. Outros métodos e caminhos inexatos não chegam à rota.
- Cabeçalhos repetidos chegam juntos, separados por vírgula.
- Um erro grave da JVM não vira resposta da rota.
- A rota não registra log próprio. Fica a linha `http_request`, com `status`, `correlation`, `csrf_match` nulo e `origin_match`, que é `false` num `POST` sem `Origin`. Um 503 não deixa o motivo.

Antes de expor, garanta TLS verificado, nenhum registro do `Authorization` inclusive no proxy, limite de taxa e prazo curto para ler a requisição. A aplicação não cumpre essas condições.

## Testes

Os arquivos ficam em `test/poc_idp/`.

| Prova | Arquivo |
| --- | --- |
| reserva do pedido e adaptador, com dublês | `oauth_userinfo_unit_test.clj` |
| rota pelo handler, com a decisão em dublê | `oauth_userinfo_route_unit_test.clj` |
| rota em socket, pelo Jetty de `start!`, com a decisão em dublê | `oauth_userinfo_jetty_test.clj` |
| fluxo sobre banco, com adaptador e leitura reais: sessão, recusa sem `openid`, leitura exata e revogação | `oauth_userinfo_route_test.clj` |
| privilégios e deriva da V025 | `delegation_test.clj`, `protection_test.clj` |
| recusa da guarda separada da recusa da FK | `resource_test.clj`, `introspection_credential_test.clj` |
| guardas sobre banco: reserva, pai não visível, CLI e concorrência | `oauth_userinfo_guard_test.clj` |

Essas provas não cobrem TLS real, um consumidor de verdade, réplica real, a rota no Jetty com a decisão real nem os recuos. O logout tem [provas próprias](oauth-logout.md#testes).

## Desligar

- Sem `IDP_SIGNING_KEYS_DIR`, depois de reiniciar, um `Bearer` de forma válida recebe 503. A troca de código também.
- Para um cliente só, `client set-scopes` sem escopos nessa instância derruba a concessão: os tokens dele passam a 401, mesmo que o escopo seja reposto.

## Recuo na V025

Não há downgrade de esquema. Os roteiros abaixo tiram código da aplicação e **mantêm a V025, o migrador, o bootstrap, a matriz e as guardas**. Não rode sobre um banco com a V025 o bootstrap, o `migrate` ou a matriz de uma revisão anterior: a fronteira antiga recusa a função nova. Os roteiros não foram ensaiados.

Os dois executores carregam no `ns` os namespaces que registram. Um `require` de namespace apagado, ou um `@#'` de var que saiu, impede o executor inteiro de carregar, com qualquer seletor. Há testes que tomam vars privadas de outros, entre eles os do [logout](oauth-logout.md#testes).

### Só a rota HTTP do UserInfo

1. Desfaça o roteamento da rota. De `server.clj` saem os `require` de `poc-idp.oauth.userinfo` e `poc-idp.server.userinfo-endpoint` e o ramo do despacho. De `server/routes.clj` saem `userinfo-path`, `userinfo-realm` e as entradas dele em `reads-own-body?`, `reads-own-form?` e `csrf-match-omitted?`. Nessas políticas saem só as entradas do UserInfo: as do logout ficam, assim como as funções que o ramo dele recebe em `server.clj`. A guarda do passo 2 chama `userinfo-realm`: faça os dois passos na mesma revisão.
2. Em `server/jetty.clj`, saem a função `recased-userinfo-method?` e o `insertHandler` dela em `configure-jetty!`. **Ficam** `method-guard` e os `import` de `HttpServletRequest` e `HandlerWrapper`, que a introspecção e o logout usam.
3. Apague `server/userinfo_endpoint.clj`.
4. Antes de apagar ou reduzir testes, solte o que o logout empresta deles:
   - `oauth_logout_jetty_test.clj` toma `serving`, `start`, `answer` e `echoed?` de `oauth-userinfo-jetty-test`. Leve as quatro, com o que elas usam, para o teste do logout ou para um namespace de apoio que não exija nada do UserInfo, e troque o `require`.
   - `oauth_logout_route_test.clj` toma de `oauth-userinfo-route-test` o cenário, o cadastro e a troca, e também `userinfo`, `subject-answer` e `invalid-answer`. No teste do logout saem essas três e a metade UserInfo de `accesses`, `eligible` e `ineligible`. As provas de sessão, introspecção e refresh ficam. A de que o logout derruba o UserInfo se perde, a menos que seja reescrita sobre o adaptador.
5. Só então retire os testes que só existem pela rota, com os arquivos e os registros: `oauth-userinfo-route-unit-test`, no `unit_runner`, e `oauth-userinfo-jetty-test`, no `test_runner`, com o seletor `--oauth-userinfo-jetty-tests`. O `oauth-userinfo-unit-test` fica, porque o adaptador fica.
6. No fluxo sobre banco, `oauth-userinfo-route-test`, saem as chamadas à rota, as asserções sobre a resposta dela, o par `userinfo_endpoint` de `discovered` e a asserção que confere esse campo do documento. Ficam a recusa sem `openid`, a leitura exata, o que o teste do logout ainda toma dele e, nos demais casos, o que se confere sobre sessão, descoberta, leitura e API irmã. Mantenha o namespace, o registro no `test_runner` e o seletor `--oauth-userinfo-route-tests`.
7. Na [descoberta](oauth-descoberta.md), retire `userinfo_endpoint` de `oauth/discovery.clj` e de `announced`, em `oauth_discovery_test`. `announced-with-logout` e as provas do documento inteiro derivam dele.
8. Ajuste as docstrings e os guias, e revalide:

   ```sh
   bash scripts/aptidao.sh
   clojure -M:test
   clojure -M:test-integration --oauth-userinfo-route-tests
   clojure -M:test-integration --oauth-logout-route-tests
   clojure -M:test-integration --oauth-logout-jetty-tests
   clojure -M:test-integration
   ```

Os consumidores deixam de chamar a rota. O login pelo ID token não muda. A autorização continua emitindo o token dessa instância, que deixa de ter onde ser usado.

### Só a aplicação

Faça o recuo da rota e retire também `src/poc_idp/oauth/userinfo.clj`. **Fica** a reserva em `oauth/request.clj`, que mantém na autorização a mesma regra das guardas do banco.

No `oauth_userinfo_unit_test.clj`, fica o caso `the-reserved-request-needs-openid-the-exact-api-scope-and-a-nonce`, que prova essa reserva. Saem os casos do adaptador, os auxiliares e os `require` que só eles usam. O namespace segue no `unit_runner`.

Ficam o SQL da V025, a entrada dela em `migrations.clj`, a fronteira da V006, `api-bootstrap.sql`, `grants.sql` e as provas do banco: `delegation_test`, `protection_test`, os casos da V025 em `resource_test` e `introspection_credential_test`, o fluxo já reduzido e as provas de guardas. Revalide com os comandos do recuo da rota.

### Voltar a um executável anterior

Os recuos acima partem da árvore atual. O executável que sai dela mantém a V025 nas fronteiras de manutenção e é o que roda bootstrap, `migrate` e matriz dali em diante.

Um executável anterior à V025 **não serve para manutenção**. A imagem repassa o argumento à CLI, então o `migrate` continua disponível nele, e a fronteira antiga recusa a função nova. Não rode com ele bootstrap, `migrate` nem a matriz dele.

Só para servir, a subida não confere o esquema, o que não é compatibilidade comprovada. Ele não tem a rota nem a reserva em `oauth/request.clj`: um pedido sem `openid` para a instância UserInfo chega à guarda do banco em vez de receber o redirect de erro. Prefira a árvore recuada.

### Introspecção numa árvore com UserInfo

Os [recuos da introspecção](oauth-introspeccao.md#recuo-só-da-rota-http) e o [dos comandos de credencial](oauth-introspeccao-credenciais.md#recuo-só-dos-comandos) afetam o UserInfo e o [logout](oauth-logout.md#desligar). O da rota e o da aplicação não se aplicam como estão:

- Em `server/jetty.clj`, ficam `method-guard` e os dois `import` citados acima. Saem só `recased-introspection-post?`, `introspection-method-guard` e a chamada dela.
- Fica `read-introspection-form`, com o que ela usa em `oauth/request.clj`: o logout lê query e corpo por ela.
- Fica `poc-idp.oauth.introspection-token`, com o teste unitário dele. O UserInfo verifica o access token por ele, e o logout, o `id_token_hint`. No recuo da aplicação saem só `introspection.clj` e as provas do adaptador.
- Os testes de rota do UserInfo e do logout chamam `POST /introspect`, e o do logout toma apoio de `oauth-introspection-route-test`. O [recuo só da rota](oauth-introspeccao.md#recuo-só-da-rota-http) lista, por arquivo, o que sai e o que fica.

Há também duas provas do UserInfo que dependem da introspecção:

- O fluxo sobre banco consulta `POST /introspect` e prepara a credencial da API irmã por `poc-idp.introspection-credentials`, o namespace dos comandos.
- A prova de guardas, `oauth_userinfo_guard_test`, usa os comandos `add-introspection-credential` e `retire-introspection-credential`. A recusa na instância UserInfo só conta com status 5 e `database_error`. Sem o comando, a CLI responde `usage_error`, status 2, que `refused-cli?` rejeita, e o caso falha. Não afrouxe o predicado nem passe a esperar `usage_error`, que aprovaria sem provar a guarda. No recuo dos comandos saem o caso da CLI, com a asserção sobre o arquivo dele, e, no controle da API vizinha, a criação da credencial e a retirada na limpeza. Ficam o controle SQL por `idp_api.add_oauth_introspection_credential`, as contagens e os demais controles.

## Onde conferir

| Assunto | Arquivo |
| --- | --- |
| rota HTTP | `src/poc_idp/server/userinfo_endpoint.clj` |
| decisão | `src/poc_idp/oauth/userinfo.clj` |
| verificação local do token | `src/poc_idp/oauth/introspection_token.clj` |
| reserva no pedido | `verify-resource`, em `src/poc_idp/oauth/request.clj` |
| reconhecimento e políticas de corpo, parsing e `csrf_match` | `src/poc_idp/server/routes.clj` |
| composição e linha `http_request` | `src/poc_idp/server.clj` |
| recusa de método em outra caixa | `configure-jetty!`, em `src/poc_idp/server/jetty.clj` |
| reserva, guardas e leitura | `resources/migrations/V025__oauth_userinfo.sql` |
| testes | [Testes](#testes) |
