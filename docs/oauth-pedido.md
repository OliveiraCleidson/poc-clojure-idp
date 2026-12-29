# Pedido de autorização: borda (OAuth-02, OAuth-03)

`poc-idp.oauth.request` confere o pedido do fluxo de código com PKCE e monta o `Location` dos erros e do sucesso, sempre com `iss` (RFC 9207). São funções puras: não autenticam, não consentem, não emitem, não respondem HTTP nem acessam URI. Quem as expõe são as [rotas do pedido](oauth-intencao.md#rotas). Dependem dos validadores de `poc-idp.resources` (V015).

## Contrato

| Função | Entrada | Saída |
| --- | --- | --- |
| `(read-request query-string)` | `:query-string` cru do Ring, não `:params` nem `:query-params` | `{:client-id UUID :params {…}}` ou `nil` |
| `(issuer public-origin realm-id)` | texto de `IDP_PUBLIC_ORIGIN`; UUID do realm | emissor ou `nil` |
| `(read-form body)` | corpo `application/x-www-form-urlencoded` cru das telas do pedido | `{nome valor}` ou `nil` |
| `(evaluate input public-origin realm-id client)` | o retorno de `read-request`; origem; UUID do realm emissor; linha do cliente (`:id :realm_id :redirect_uri`) buscada por `(realm, client_id)` | resultado |
| `(requested-audience params realm-id)` | os `:params` de `read-request`; UUID do realm | a audiência a buscar no cadastro, ou `nil`; [não autoriza](#destino-do-acesso) |
| `(verify-resource request public-origin realm-id client resource)` | pedido de `evaluate`; linha da API (`:realm_id :audience_uri`) buscada por `(realm, audience_uri)` | resultado |
| `(error-location intent public-origin realm-id client error)` | `{:client-id :redirect-uri :state}`; cliente relido | URL ou `nil` |
| `(success-location intent public-origin realm-id client code)` | a mesma intenção; cliente relido; código opaco que o chamador gerou e guardou | URL ou `nil` |
| `(s256-challenge code-verifier)` | verifier recebido no resgate | o `code_challenge` S256, ou `nil` fora de 43 a 128 caracteres não reservados, sem aparar nem normalizar |
| `(valid-code-verifier? code-challenge code-verifier)` | challenge guardado e verifier recebido no resgate | `true` ou `false` |

Resultado:

| `:outcome` | Significado | Resposta da rota |
| --- | --- | --- |
| `:local` | não há destino confiável | página própria, sem `Location` |
| `:redirect` | destino conferido, pedido recusado | `:location` |
| `:request` | pedido em `:request` | seguir |

O pedido é `{:client-id :redirect-uri :state :resource :scopes #{…} :openid? :nonce :code-challenge}`. `:scopes` traz só os escopos de API; `openid` vira `:openid?`; `:nonce` é `nil` sem OIDC. O `nil` de `read-request` é recusa local; `evaluate` o aceita e devolve `:local`.

A query é lida uma vez, em `read-request`; `evaluate` trabalha sobre os pares já decodificados.

## Emissor e `iss`

`issuer` devolve `<origem sem a barra final>/realms/<uuid>`. É a única montagem do emissor: as respostas já a usam, e a descoberta deve chamar a mesma função, porque o cliente compara o `iss` com o `issuer` dos metadados texto a texto.

- `public-origin` vem só de `IDP_PUBLIC_ORIGIN`, lida pelo chamador. Nada do pedido (`Host`, query) entra; as assinaturas não recebem o pedido HTTP.
- Vale somente origem HTTPS com host, sem credenciais, caminho (além de `/`), query, fragmento ou `*`. O texto é mantido como escrito (caixa, porta `:443` explícita), sem normalizar: mudar a escrita da variável muda o emissor.
- `realm-id` precisa ser `UUID` (não texto) e sai na forma canônica.
- **Sem emissor válido não há retorno:** `evaluate` e `verify-resource` devolvem `:local`, `error-location` e `success-location` devolvem `nil`, inclusive para pedido correto. O `serve` hoje aceita `http://` (laboratório local); com essa origem, toda resposta OAuth é local.
- Todo `Location` leva `iss` exatamente uma vez, como último parâmetro, nos erros (inclusive sem `state`) e no sucesso. Uma `redirect_uri` cadastrada que já tenha `iss` na query é recusada.

## Destino do retorno

Só há `Location` quando tudo isto vale: emissor válido; `realm-id` UUID igual ao `:realm_id` do cliente; `:id` do cliente igual ao `client_id`; `redirect_uri` igual, **texto a texto**, à cadastrada (caixa, porta, barra final, percent-encoding e ordem da query fazem diferença); texto aceito por `clients/validate-redirect-uri`, inclusive o gravado por `INSERT` direto, com até 2048 caracteres; nenhum parâmetro `code`, `state`, `iss`, `error`, `error_description`, `error_uri` ou `response` na query dele. A API não participa dessa decisão.

**`state`.** Só `evaluate`, sobre o pedido do navegador, responde sem ele: ausente ou vazio, com o destino conferido, é `invalid_request` sem `state`, qualquer que seja o resto do pedido. Presente e inválido, ou repetido, é local. Depois de aceito o pedido, `verify-resource`, `error-location` e `success-location` exigem o `state`: pedido ou intenção que o perdeu recebe `:local` ou `nil`, sem `Location`.

Qualquer falha aí, assim como query ambígua ou malformada, é local e não diz o motivo.

## Destino do acesso

O acesso vai para a API do `resource`. Há um destino padrão: com `scope` exatamente `openid` e **sem** `resource`, o pedido é para o [UserInfo](oauth-userinfo.md) do próprio realm.

- `resource` presente e vazio não é ausência: `read-request` o preserva, e o pedido é `invalid_target`. Outro escopo junto de `openid`, sem `resource`, também. `openid` sozinho com um `resource`, mesmo o do UserInfo, é `invalid_scope`.
- O pedido validado leva a audiência lógica do realm em `:resource`, `:scopes #{"userinfo:read"}` e `:default-userinfo? true`. `nonce`, PKCE e a `redirect_uri` cadastrada continuam exigidos.
- `requested-audience` dá a mesma audiência para a consulta inicial e para o pedido validado. A consulta só escolhe o que ler. Quem decide é `verify-resource`, que exige a instância `idp-userinfo`/`internal` do realm, e o caso de uso, que exige `userinfo:read` na versão ativa do vínculo do cliente. Sem a instância, `invalid_target`. Sem o vínculo, `invalid_scope`. Nunca há troca por outra API.
- A tela de consentimento mostra a audiência, `userinfo:read` e o que o UserInfo informa. Não há refresh token para essa instância.
- Na troca do código, omitir `resource` mantém a audiência autorizada; outra é `invalid_target`, sem consumir o código.

## Erros com destino conferido

O `Location` é a URI cadastrada, sem reescrita, mais `error`, `state` e `iss` (só falta `state` quando o navegador não o enviou). Não há `error_description`, `error_uri` nem parâmetro do pedido. Nos valores, espaço vai como `%20`, para voltar igual decodificado como formulário ou como URI.

| `error` | Quando |
| --- | --- |
| `unsupported_response_type` | `response_type` diferente de `code` |
| `invalid_scope` | `scope` ausente ou inválido, sem escopo de API (salvo no destino padrão), ou com nome reservado |
| `invalid_target` | `resource` vazio ou inválido, ou ausente fora do [destino padrão](#destino-do-acesso); API não encontrada ou divergente |
| `invalid_request` | os demais: sem `state` (antes de qualquer outra conferência do pedido), sem `response_type`, PKCE ausente ou diferente de S256, `nonce` fora da regra, controle não suportado |
| `access_denied` | só por `error-location`, para a recusa decidida depois |

Nenhum desses caminhos gera código.

**Decisão posterior.** Depois do consentimento, a rota não usa a query original nem parâmetro de retorno vindo do navegador: chama `error-location` ou `success-location` com a intenção guardada no banco e o cliente relido. A URI da intenção só é usada se ainda for a cadastrada, e sem o `state` guardado não há `Location`. A guarda da intenção (inclusive `state` literal) é da [persistência](oauth-intencao.md).

## Sucesso

`success-location` devolve a URI cadastrada mais `code`, `state` e `iss`. O código é um texto de ASCII visível ou espaço (`VSCHAR`), não só espaços; `nil` se faltar. A função **não** gera, guarda, expira, vincula nem consome o código, e não decide consentimento nem acesso: quem chama já fez isso. O `Location` leva o código: não registrar em log.

## Parâmetros

A decodificação é em UTF-8 estrito: byte malformado recusa o pedido; um `U+FFFD` escrito pelo cliente (`%EF%BF%BD`) é caractere válido. Antes de qualquer redução, nome repetido recusa o pedido, inclusive escrito com outro percent-encoding, desconhecido ou sem valor. Depois, parâmetro sem valor vale como omitido (RFC 6749 §3.1).

| Parâmetro | Regra |
| --- | --- |
| `response_type` | exatamente `code` |
| `client_id` | UUID em minúsculas, como a CLI o devolve |
| `redirect_uri` | obrigatória; até 2048 caracteres; `clients/validate-redirect-uri`; sem `code`, `state`, `iss`, `error`, `error_description`, `error_uri` ou `response` na query |
| `state` | obrigatório; 1 a 1024 ASCII visíveis ou espaço, não só espaços; devolvido literal, com os espaços das pontas |
| `resource` | um só; `resources/validate-audience-uri` (HTTPS, sem `?` nem `#`, até 2048); pode faltar só no [destino padrão](#destino-do-acesso) |
| `scope` | obrigatório; até 2048 caracteres; separado por um espaço; ao menos um escopo de API (`resources/validate-scope`, até 128 bytes), salvo `openid` sozinho no destino padrão |
| `nonce` | obrigatório com `openid` e proibido sem ele; 1 a 512, na mesma forma e preservação do `state` |
| `code_challenge` | S256: base64url canônico de 32 bytes (43 caracteres) |
| `code_challenge_method` | exatamente `S256`; a ausência não vira `plain` |

A query inteira vai até 8192 caracteres, só ASCII visível, sem `#`, com todo `%` seguido de dois hexadecimais e UTF-8 válido.

`openid` é indicador de protocolo. `offline_access`, `profile`, `email`, `address` e `phone` são reservados e ainda não suportados; a lista tem fonte única em `resources/validate-scope`. Tudo diferencia maiúsculas: `OpenID` é um nome de escopo de API.

## Extensões

- **Recusadas com `invalid_request` quando têm valor**, porque ignorá-las mudaria o fluxo: `request`, `request_uri`, `registration`, `id_token_hint`, `claims`, `authorization_details`, `dpop_jkt`, `trust_chain`, `response_mode` diferente de `query` e `include_granted_scopes` diferente de `false` (o `true` pede ampliação indireta dos escopos).
- **Controles OIDC** (`prompt`, `max_age`, `acr_values`, `claims_locales`): só com `openid`; sem ele, `invalid_request`. `prompt` aceita `none`, `login`, `consent` e `select_account`, com `none` sozinho; `max_age` é um inteiro de 0 a 2147483647; `claims_locales` não muda o pedido. O efeito de cada um está na [intenção](oauth-intencao.md#controles-de-autenticação-oidc).
- **Ignoradas**: qualquer outro nome, inclusive `login_hint`, `display` e `ui_locales`. São descartadas em `read-request`.

`verify-resource` não confere ambiente, escopos da API nem escopos permitidos ao cliente, e `evaluate` não confere realm ativo nem acesso da conta: essas decisões são do chamador.

## O que o caso de uso faz

1. `start!`: `read-request`; ler cliente, API e escopos permitidos com [`poc-idp.oauth.client/read-client`](recursos-e-escopos.md#leitura-para-o-pedido-de-autorização-v016), passando o `client_id` lido e a audiência de `requested-audience`.
2. `evaluate` com a linha `:client`; aceito o pedido, `verify-resource` com a linha `:resource`. As conferências de `:id` e `:realm_id` sobre essa linha repetem os argumentos da leitura: quem restringe o cliente ao realm é a consulta.
3. Decidir os escopos contra os `:scopes` lidos; recusados, responder `error-location` com `:invalid-scope`. Aceitos, abrir a [intenção](oauth-intencao.md), ainda sem código.
4. `decide!`: na aprovação, gerar o código; na transação da decisão, gravar o digest dele e montar `success-location` ou `error-location` com o cliente relido. Nem a query-string nem o `Location` vão ao log.
5. No resgate do código: [`poc-idp.oauth.redemption/redeem!`](oauth-resgate.md), que deriva o S256 com `s256-challenge` e confere os vínculos no banco.

As nove funções (`read-request`, `read-form`, `issuer`, `evaluate`, `verify-resource`, `error-location`, `success-location`, `s256-challenge`, `valid-code-verifier?`) estão em `project-pure-rules` de `test/architecture/aptidao.clj`.

## Limites conhecidos

- **Só a query.** O OIDC Core §3.1.2.1 exige também `POST` no endpoint de autorização.
- **Erros específicos do OIDC** (`login_required`, `request_not_supported`) não são usados: tudo isso volta como `invalid_request`.
- **Cadastro aceita o que a autorização recusa.** `client create` aceita URI com `?state=…` ou `?code=…`. O SDK ainda decodifica a query da URI duas vezes e recusa, por exemplo, `?x=%26code%3D1`.
- **Tamanho no HTTP.** O Jetty limita o cabeçalho (8192 bytes por padrão, com a linha da requisição), então os máximos por parâmetro não cabem todos juntos numa requisição real.
- **Sem limite de taxa** nesta borda.

## Dependência

`com.nimbusds/oauth2-oidc-sdk` 11.39.1 (Apache 2.0), a versão estável mais recente no Maven Central em 2026-12-26. Confere a mensagem tipada, repete a checagem de colisão na `redirect_uri` e calcula o S256. O mapa devolvido vem dos valores já conferidos, porque o `Identifier` do SDK apara espaços nas pontas de `state` e `nonce`. A conferência de entrada é do namespace, não do SDK: o parser de URL dele descarta em silêncio pares mal codificados, e o `parse` aceita `request` e `request_uri`, guarda parâmetros extras e admite `resource` repetido.

Riscos:

- O SDK declara `nimbus-jose-jwt` 10.11; existe a 10.11.1 (2026-12-10), que endurece `DefaultJWTClaimsVerifier` e `DefaultResourceRetriever`. Esta borda não usa nenhum dos dois. `deps.edn` fixa a 10.11.1 desde o [assinador](oauth-assinatura.md#dependência).
- Entram `json-smart` e `asm` no classpath. Esta borda não interpreta JSON nem JWT do pedido. O projeto passa a ter duas bibliotecas JSON (`data.json` e `json-smart`), além do Gson embutido no `nimbus-jose-jwt`.

## Implantação e reversão

A borda pura não tem migração nem variável nova (`IDP_PUBLIC_ORIGIN` já existe e é passada como argumento); o conjunto em que ela chega tem a V016, a V017 e a V018. Integrar depois da V015. As rotas têm [reversão própria](oauth-intencao.md#implantação-e-reversão).

Para reverter, voltar ao conjunto compatível de uma mesma revisão anterior: código, dependência, testes, runners, regras de aptidão e migrador. Antes de usar o migrador ou o bootstrap anterior, desfazer o banco nesta ordem: primeiro a [reversão da persistência OAuth](oauth-intencao.md#implantação-e-reversão), que reverte a V018, com a espera de 60 s, antes da V017; só depois a [reversão da V016](recursos-e-escopos.md#reversão), para voltar à V015.

Essa sequência de banco é histórica e só se aplica ao esquema V018, antes da V019. Não a execute em um banco V024 ou V025 nem rode nele migrador, bootstrap ou matriz de revisão anterior. Na V024 e na V025, preserve os dados, ACLs, guardas e migrador atuais. O recuo documentado é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco; na V025, vale também o [recuo do guia UserInfo](oauth-userinfo.md#recuo-na-v025).
