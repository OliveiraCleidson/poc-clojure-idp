# Descoberta e JWKS

`poc-idp.oauth.discovery` monta as respostas públicas de um realm. O servidor serve os dois `GET` com as mesmas chaves e a mesma origem da [troca do código](oauth-token.md).

## Contrato

`(response ds signing-keys public-origin realm-id endpoint & [end-session? assertion?])` devolve uma resposta Ring. `realm-id` é o UUID da rota, `public-origin` o texto de `IDP_PUBLIC_ORIGIN` e `signing-keys` o que [`signing/load-keys`](oauth-assinatura.md#carga) devolveu, ou `nil`. `end-session?` verdadeiro acrescenta `end_session_endpoint` aos metadados e `assertion?` acrescenta `private_key_jwt` à autenticação de token; nenhum dos dois muda o JWKS, os cabeçalhos nem as recusas.

| `endpoint` | Rota | Cabeçalhos do `200` |
| --- | --- | --- |
| `:discovery` | `GET /realms/<uuid>/.well-known/openid-configuration` | `application/json`, `no-store`, `Access-Control-Allow-Origin: *` |
| `:jwks` | `GET /realms/<uuid>/jwks` | `application/json`, `public, max-age=60`, `Access-Control-Allow-Origin: *` |

- `200` só para realm **ativo**, com chave carregada e origem HTTPS.
- Banco indisponível: `503` genérico; o log leva só `database_failure` e a categoria.
- Todo o resto (realm inexistente, desativado ou sem chave, origem ausente ou não HTTPS, outro `endpoint`): o mesmo `404` sem CORS e sem cache. Quando a configuração já basta para recusar, o banco não é consultado.

O CORS é aberto e sem `Access-Control-Allow-Credentials`: não há cookie nem segredo na resposta. Vale só para o `200` destes dois `GET`; não há resposta a preflight.

## Metadados

Com `issuer` = `<IDP_PUBLIC_ORIGIN>/realms/<uuid>`:

| Campo | Valor |
| --- | --- |
| `issuer` | `issuer` |
| `authorization_endpoint`, `token_endpoint`, `jwks_uri` | `issuer` + `/authorize`, `/token`, `/jwks` |
| `userinfo_endpoint`, `introspection_endpoint` | `issuer` + `/userinfo`, `/introspect` |
| `end_session_endpoint` | `issuer` + `/end-session`, só com a chave do logout; sem ela o campo não existe |
| `response_types_supported`, `response_modes_supported` | `["code"]`, `["query"]` |
| `grant_types_supported` | `["authorization_code", "refresh_token", "client_credentials"]` |
| `code_challenge_methods_supported` | `["S256"]` |
| `token_endpoint_auth_methods_supported` | `["none", "client_secret_basic"]`; com o [emissor de asserção](gestao-servico.md#emissor-no-banco) ligado, também `private_key_jwt` |
| `token_endpoint_auth_signing_alg_values_supported` | `["RS256"]`, só com o emissor de asserção ligado; sem ele o campo não existe |
| `introspection_endpoint_auth_methods_supported` | `["client_secret_basic"]` |
| `subject_types_supported` | `["public"]` |
| `id_token_signing_alg_values_supported` | `["RS256"]` |
| `scopes_supported` | `["openid"]` |
| `authorization_response_iss_parameter_supported` | `true` |
| `request_parameter_supported`, `request_uri_parameter_supported` | `false` |

Os escopos das APIs são cadastrados por cliente e não são listados. O `end_session_endpoint` depende da chave do logout, e `private_key_jwt` com o algoritmo de assinatura dependem do emissor de asserção; os demais campos saem em todo `200`. Não há registro dinâmico nem endpoint de revogação. **O IdP não é um provedor OpenID Connect completo nem certificado.**

### O que o anúncio não dispensa

Um campo anunciado diz que a rota ou o grant existe, não que todo cliente pode usá-lo.

- **Serviços.** `client_credentials` exige [identidade de serviço](gestao-servico.md) com audiência de gestão e escopos explícitos.
- **Introspecção.** A [rota](oauth-introspeccao.md#rota-http) autentica só a instância da API, por `client_secret_basic`: o UUID da instância e o segredo da [credencial de introspecção](oauth-introspeccao-credenciais.md) dela. O segredo de login de um cliente confidencial não serve, e não há fallback para ele.
- **Giro de refresh.** `refresh_token` é condicional e só do cliente confidencial, autenticado por `client_secret_basic`: exige a [política de renovação](oauth-renovacao.md) ligada no vínculo e o consentimento dado na tela que a informou. O cliente público nunca recebe.
- **UserInfo.** O pedido de autorização usa a instância reservada `idp-userinfo`/`internal` do realm, com `resource` igual à audiência lógica `https://userinfo.invalid/realms/<uuid>`, `scope` com `openid` e `userinfo:read`, sem outro, e `nonce`. Essa audiência `.invalid` não é um endereço: quem recebe o access token é o `userinfo_endpoint` HTTPS publicado. A resposta traz só `sub`, o token tem de vir da troca do código e a instância não admite renovação. O consumidor compara esse `sub`, texto a texto, com o do ID token da mesma troca e com o par `iss` e `sub` da sessão original que pediu a autorização, e descarta a resposta inteira se algo diferir ([guia](oauth-userinfo.md#o-que-o-consumidor-faz)). A instância UserInfo não tem credencial de introspecção: para introspecção a API usa a instância dela.
- **Logout.** O `end_session_endpoint` só é anunciado quando o servidor subiu com `IDP_LOGOUT_PROOF_KEY`, a chave dedicada da confirmação. Uma chave inválida impede a subida. O logout encerra só o login único daquele navegador no realm, sem sair das aplicações nem voltar a elas ([guia](oauth-logout.md)).

## Cache e sobreposição de chaves

O JWKS pode ficar 60 s em cache. Na [rotação](oauth-assinatura.md#rotação):

1. publicar a pública nova em todas as réplicas e esperar mais de 60 s antes de assinar com ela;
2. depois de trocar a que assina em todas as réplicas, manter a antiga publicada por 300 s, a vida do token, mais a folga de relógio dos verificadores.

Um verificador que ignore `max-age` e guarde o JWKS por mais tempo precisa de espera maior. A desativação do realm vale na próxima leitura do servidor, mas um cache pode manter as chaves por até 60 s, e tokens já emitidos valem até `exp` para quem só confere a assinatura.

## Ligação no servidor

`discovery-route`, em `server/routes.clj`, reconhece só `GET` nos dois caminhos, com o UUID do realm em minúsculas, e `server.clj` chama `response` com o `ds`, as `signing-keys` e a origem do `handler`. Com a chave do logout, passa também `end-session?`, e as rotas do logout passam a responder. Com o pool do emissor de asserção, distinto do `ds`, passa também `assertion?`: é a mesma condição em que a rota de token aceita a asserção. Outro método, caminho com barra final ou UUID em outra forma segue para o 404 de sempre. As chaves são as lidas na subida: sem `IDP_SIGNING_KEYS_DIR`, os dois respondem 404 sem consultar o banco.

`discovery_route_test.clj` confere a ligação pelo handler, sem HTTP real e sem banco: com o handler de descoberta real, chave sintética e a leitura do realm substituída, segue o `jwks_uri` anunciado até o `200` do JWKS do mesmo realm e confere que só o `end_session_endpoint` depende da chave do logout. `oauth_userinfo_route_test.clj` e `oauth_introspection_route_test.clj`, com o banco, conferem o mapa inteiro contra o emissor da configuração e usam os caminhos anunciados nos fluxos pelo handler. `oauth_logout_route_test.clj` confere o mapa com `end_session_endpoint` e segue o caminho anunciado. `oauth_emission_test.clj` repete o caminho com o banco e confere com essas chaves os tokens emitidos.

## Limites

- Sem limite de taxa: cada `GET` de um realm configurado faz uma consulta ao banco.
- O log da falha de banco não leva o identificador de correlação da requisição, que a assinatura da função não recebe.
- Não há prova por HTTP, em navegador ou de um cliente OpenID consumindo os metadados.
