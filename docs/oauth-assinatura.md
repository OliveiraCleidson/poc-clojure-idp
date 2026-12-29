# Chaves de assinatura e tokens

`poc-idp.oauth.signing` lê as chaves de cada realm de um diretório local e assina os tokens a partir do `:ok` do [resgate do código](oauth-resgate.md) ou do [giro do refresh token](oauth-renovacao.md). Quem o chama é o [endpoint de token](oauth-token.md), e as públicas saem pela [descoberta e pelo JWKS](oauth-descoberta.md). Ele não gera chave, não lê o ambiente, não acessa a rede e não traz verificador de tokens.

## Diretório de chaves

Um arquivo por realm, `<uuid-do-realm>.jwks.json`, com o UUID em minúsculas. Nomes iniciados por ponto são ignorados; qualquer outra entrada recusa a carga, para que um nome errado não deixe um realm sem chave em silêncio. Links simbólicos são seguidos.

Cada arquivo é um JWK Set (RFC 7517) com:

- **exatamente uma chave RSA privada**, a que assina;
- zero ou mais chaves **públicas** sobrepostas, só publicadas.

```json
{"keys": [{"kty": "RSA", "n": "…", "e": "AQAB", "d": "…", "p": "…", "q": "…", "dp": "…", "dq": "…", "qi": "…"},
          {"kty": "RSA", "n": "…", "e": "AQAB"}]}
```

Em toda chave: módulo de 2048 bits ou mais; expoente ímpar e de 65537 ou mais; `use`, se houver, `sig`; `alg`, se houver, `RS256`; sem `key_ops`. O `kid` é a impressão digital SHA-256 da parte pública (RFC 7638): pode ser omitido e, se vier, precisa ser ela. Outros campos não são publicados.

A privada precisa corresponder à pública: na carga o Nimbus assina uma sonda e a confere. Nenhum módulo se repete, no mesmo arquivo ou entre realms.

O diretório guarda segredo: acesso só ao usuário do servidor, fora do repositório, da imagem e de backups sem cifra. O carregador não confere permissões.

## Carga

`(load-keys directory)` lê tudo de uma vez e devolve o que `signer` e `public-jwks` recebem; a chave privada fica só dentro do assinador, sem forma de imprimi-la. Qualquer defeito recusa o diretório inteiro com `ex-info` `"Chaves de assinatura inválidas"`, `:code :signing-keys-invalid`, `:reason` e, quando o arquivo é de um realm, `:realm-id`. O erro não leva caminho, conteúdo, nome de arquivo nem causa.

| `:reason` | Quando |
| --- | --- |
| `:unreadable-directory` | diretório não informado, ausente ou ilegível |
| `:no-keys` | nenhum arquivo de realm |
| `:unexpected-entry` | entrada fora do nome esperado, ou que não é arquivo |
| `:invalid-format` | ilegível, não é JWK Set ou tem entrada que não é chave RSA |
| `:invalid-key` | tamanho, expoente, `use`, `alg`, `key_ops` ou `kid` recusados |
| `:private-key-count` | nenhuma ou mais de uma privada |
| `:key-pair-mismatch` | a parte privada não corresponde à pública |
| `:repeated-material` | módulo repetido |

`(public-jwks keys realm-id)` devolve `{"keys" [...]}`, a que assina primeiro, só com `kty`, `use`, `alg`, `kid`, `n` e `e`; `nil` para realm sem chave.

## Tokens

`(signer keys public-origin realm-id)` liga o assinador ao emissor do realm (`request/issuer`: `IDP_PUBLIC_ORIGIN` HTTPS mais `/realms/<uuid>`). Sem emissor ou sem chave lança `:signer-unavailable`.\n\nA função devolvida aceita só o `:ok` completo do resgate ou do giro com `:realm-id` igual, como UUID, ao realm ligado. Os adaptadores não devolvem esse campo. Quem chama o anota com o UUID que enviou ao banco. Sem ele, com outro realm ou com qualquer outra falta, lança `:grant-not-signable` antes de assinar, para que um resgate de um realm não saia assinado pelo emissor de outro. Devolve:

| Campo | Valor |
| --- | --- |
| `access_token` | JWT `typ` `at+jwt`: `iss`, `sub`, `aud` (audiência da API, texto), `client_id`, `scope` (só da API), `jti`, `iat`, `exp`. O `jti` é o UUID da emissão na troca do código e `r.` seguido do UUID da geração no giro |
| `token_type` | `Bearer` |
| `expires_in` | `300` |
| `scope` | os concedidos, em ordem, com `openid` entre eles quando concedido |
| `id_token` | só na troca do código com `openid`, nunca no giro. JWT `typ` `JWT`: `iss`, `sub`, `aud` (cliente), `iat`, `exp`, `nonce`, `auth_time`, `acr`, `amr` |

`iat` é o instante do banco no resgate ou no giro (segundos) e `exp` é `iat` + 300. O `nonce` sai como foi pedido, com espaços e `+`. Os dois tokens são RS256, com `kid`.

`auth_time` é o `created_at` (segundos) da sessão que aprovou o código: o instante que o banco grava ao abrir a sessão, depois da autenticação. A V029 grava o relógio lido depois da trava do realm, não o início da transação. Não é o `iat` e o toque da sessão não o muda. `acr` é `urn:poc-idp:acr:pwd` com `amr` `["pwd"]`, ou `urn:poc-idp:acr:pwd-totp` com `amr` `["pwd","otp"]` quando a sessão registra segundo fator. Os valores de `acr` são locais desta POC e não declaram nível externo de garantia. A evidência vem na resposta do próprio resgate (`idp_api.redeem_oauth_code_v4`, V030); sem ela o banco desfaz o resgate, nada é emitido e o código não é consumido. O token de acesso e o UserInfo não mudam.

Quem confere um token de acesso precisa exigir `typ` `at+jwt`, `iss`, `aud` e `exp` (RFC 9068): a assinatura sozinha não separa os dois tipos.

## Ligação no servidor

`server.clj` lê `IDP_SIGNING_KEYS_DIR` uma vez, na subida ([configuração](oauth-token.md#configuração)). `GET /realms/<uuid>/jwks` publica o que `public-jwks` devolve. Em `POST /realms/<uuid>/token` com código, `signer` é criado antes da transação, para uma falha não gastar o código, e passado a `poc-idp.oauth.exchange/exchange!`, que abre a transação, resgata, anota `:realm-id` no `:ok` e assina dentro dela. O mesmo `realm-id` vai aos dois. No giro, o `signer` só é criado depois de o banco aceitar o token. Assim um reuso é revogado mesmo sem chave, e a falta dela numa geração viva desfaz o giro.

`{:status :ok :body json}` só volta depois do commit, com o JSON já montado; uma falha do assinador chega como `:issuance-failed` e desfaz o consumo. Repetir o `POST` de uma troca concluída responde `invalid_grant` e grava `revoked_at`. A assinatura é local e roda com a trava do realm.

## Rotação

As chaves são lidas uma vez e ficam na memória: mudar ou apagar o arquivo não altera um processo em execução, que só as relê ao reiniciar. Todas as réplicas precisam do mesmo diretório. Para nenhum verificador receber `kid` que ainda não conhece:

1. Acrescentar a **pública** nova ao arquivo do realm e reiniciar todas as réplicas. Elas publicam a nova e assinam com a atual.
2. Esperar o cache de JWKS dos verificadores (a rota anuncia 60 s). Trocar: a nova entra privada e a atual fica só pública. Reiniciar.
3. Depois de 300 s da última réplica trocada, mais a folga de relógio dos verificadores, remover a antiga e reiniciar.

**Chave privada exposta:** pôr uma nova no lugar, sem manter a comprometida nem como pública, e reiniciar todas as réplicas. Isso não é instantâneo. Cada processo só deixa de publicá-la e de aceitá-la quando reinicia, e um verificador com o JWKS antigo em cache continua aceitando assinaturas dela até renovar a cópia: a rota anuncia 60 s, mas ele pode guardar por mais tempo. O `exp` não limita o risco, porque quem tem a privada assina tokens novos com o `exp` que quiser. Force a renovação do cache em cada verificador em que isso for possível.

Para desfazer uma troca, restaurar o arquivo da fase 1 e reiniciar todas as réplicas. A pública que chegou a assinar só sai depois de 300 s da última assinatura com ela, mais a folga de relógio dos verificadores.

**Não provado:** os testes carregam um diretório por fase num só processo. A sequência com réplicas em serviço, reinício gradual e verificadores com cache ainda precisa de prova própria.

## Dependência

`com.nimbusds/nimbus-jose-jwt` 10.11.1, fixado em `deps.edn` acima do 10.11 que o `oauth2-oidc-sdk` declara.

## Limites

- Sem HSM ou KMS: a privada fica em arquivo local e na memória do processo.
- Sem recarga em execução, comando de geração ou alerta de idade da chave.
- Sem revogação de token já assinado. Para quem confere só a assinatura, ele vale até `exp`. Quem precisa enxergar a revogação consulta a [rota de introspecção](oauth-introspeccao.md#rota-http).
