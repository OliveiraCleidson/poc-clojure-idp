# Descoberta e JWKS

`poc-idp.oauth.discovery` monta as respostas públicas de um realm. O servidor serve os dois `GET` com as mesmas chaves e a mesma origem da [troca do código](oauth-token.md).

## Contrato

`(response ds signing-keys public-origin realm-id endpoint)` devolve uma resposta Ring. `realm-id` é o UUID da rota, `public-origin` o texto de `IDP_PUBLIC_ORIGIN` e `signing-keys` o que [`signing/load-keys`](oauth-assinatura.md#carga) devolveu, ou `nil`.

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
| `response_types_supported`, `response_modes_supported` | `["code"]`, `["query"]` |
| `grant_types_supported` | `["authorization_code"]` |
| `code_challenge_methods_supported` | `["S256"]` |
| `token_endpoint_auth_methods_supported` | `["none", "client_secret_basic"]` |
| `subject_types_supported` | `["public"]` |
| `id_token_signing_alg_values_supported` | `["RS256"]` |
| `scopes_supported` | `["openid"]` |
| `authorization_response_iss_parameter_supported` | `true` |
| `request_parameter_supported`, `request_uri_parameter_supported` | `false` |

Os escopos das APIs são cadastrados por cliente e não são listados. A descoberta não anuncia o [giro de refresh](oauth-renovacao.md), que o endpoint de token aceita do cliente confidencial. Não há `userinfo_endpoint`, registro, endpoint de introspecção (a [verificação interna](oauth-introspeccao.md) não tem rota), endpoint de revogação nem logout. **o IdP não é um provedor OpenID Connect completo nem certificado.**

## Cache e sobreposição de chaves

O JWKS pode ficar 60 s em cache. Na [rotação](oauth-assinatura.md#rotação):

1. publicar a pública nova em todas as réplicas e esperar mais de 60 s antes de assinar com ela;
2. depois de trocar a que assina em todas as réplicas, manter a antiga publicada por 300 s, a vida do token, mais a folga de relógio dos verificadores.

Um verificador que ignore `max-age` e guarde o JWKS por mais tempo precisa de espera maior. A desativação do realm vale na próxima leitura do servidor, mas um cache pode manter as chaves por até 60 s, e tokens já emitidos valem até `exp` para quem só confere a assinatura.

## Ligação no servidor

`server.clj` reconhece só `GET` nos dois caminhos, com o UUID do realm em minúsculas, e chama `response` com o `ds`, as `signing-keys` e a origem do `handler`. Outro método, caminho com barra final ou UUID em outra forma segue para o 404 de sempre. As chaves são as lidas na subida: sem `IDP_SIGNING_KEYS_DIR`, os dois respondem 404 sem consultar o banco.

`discovery_route_test.clj` confere a ligação pelo handler, sem HTTP real e sem banco: com o handler de descoberta real, chave sintética e a leitura do realm substituída, segue o `jwks_uri` anunciado até o `200` do JWKS do mesmo realm. `oauth_emission_test.clj` repete o caminho com o banco e confere com essas chaves os tokens emitidos.

## Limites

- Sem limite de taxa: cada `GET` de um realm configurado faz uma consulta ao banco.
- O log da falha de banco não leva o identificador de correlação da requisição, que a assinatura da função não recebe.
- Não há prova por HTTP, em navegador ou de um cliente OpenID consumindo os metadados.
