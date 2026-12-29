# Resgate do código de autorização (OAuth-06 e OAuth-07 parciais, RES-11 parcial)

A V018 e o adaptador `poc-idp.oauth.redemption` trocam, uma única vez, o código da [decisão](oauth-intencao.md) pelos dados que um assinador precisará. A prova do código é o PKCE S256; o [cliente confidencial](oauth-confidencial.md) (V020) precisa além disso do segredo dele.

As [rotas do pedido](oauth-intencao.md#rotas) entregam o código e o [endpoint de token](oauth-token.md) chama o resgate; o CORS e a assinatura ficam fora dele. O runtime não ganha acesso a tabela: só `EXECUTE` na entrada do resgate. O adaptador chama `idp_api.redeem_oauth_code_v4` (V030). Sem autenticação ela usa `idp_api.redeem_oauth_code_v2`; com ela, `idp_api.redeem_oauth_code_v3`, que aplica a V2 e, quando a política autoriza, cria a primeira geração do [refresh token](oauth-renovacao.md). Com `openid` e resgate aceito, a V4 devolve na mesma chamada o instante da autenticação da sessão aprovada e se ela registra segundo fator, para o [ID token](oauth-assinatura.md#tokens); sem o vínculo exato o comando falha (`55000`) e o resgate é desfeito. Desde a V030 a V4 é a única entrada do runtime, também no OAuth sem OIDC; `idp_api.redeem_oauth_code`, `_v2` e `_v3` ficam só com o dono ([corte](#corte-das-entradas-antigas-v030)).

## Contrato

`(redeem! tx realm-id grant)`, com `grant` = `{:client-id uuid :redirect-uri :code :code-verifier :resource}` e `:resource` `nil` quando o pedido não o traz. `:secret-hash`, os 32 bytes do SHA-256 do segredo, entra só quando o pedido traz autenticação; sem ele o cliente tem de ser público. Credencial ilegível é recusada por quem chama e não chega como ausente.

`tx` é a transação `READ COMMITTED` do caso de uso. Conexão em autocommit é recusada (`:transaction-required`), outro isolamento é recusado pelo banco (`25000`) e conexão que possa registrar parâmetros é recusada antes do envio (`:unsafe-database-logging`).

| Retorno | Quando | Efeito |
| --- | --- | --- |
| `{:status :ok …}` | primeiro uso, tudo válido | grava o resgate |
| `{:status :invalid-client}` | autenticação que não serve ao cliente: cliente ausente no realm, confidencial sem segredo ou com segredo que não vale, público com segredo | nenhum; o código não é consultado |
| `{:status :invalid-grant}` | código, cliente, `redirect_uri` ou PKCE divergentes, ou fora da forma | nenhum |
| `{:status :invalid-grant}` | prova correta e código já trocado, mesmo vencido, com qualquer `resource` | grava a revogação daquele resgate |
| `{:status :invalid-grant}` | primeiro uso com código vencido, ou sessão, conta, realm, cliente, acesso ou escopos que não sustentam mais a decisão | nenhum |
| `{:status :invalid-target}` | primeiro uso elegível e `resource` diferente, texto a texto, da audiência autorizada | nenhum: o código não é consumido |

A ordem é a da tabela, exceto que `client_id`, `redirect_uri`, código ou verifier fora da forma dão `invalid-grant` sem ir ao banco, qualquer que seja a credencial. A prova de uso do código é realm, cliente, código, URI e PKCE, depois da autenticação. `resource` não faz parte dela: só restringe o destino, e é a última conferência antes de gravar o resgate. Por isso um alvo errado nunca esconde a revogação de uma repetição nem transforma um código morto em `invalid-target`.

Com `:ok` vêm, além de `:status`: `:sub` (conta), `:client-id`, `:audience`, `:scopes` (só os consentidos), `:openid?`, `:nonce` (literal, ou `nil`), `:jti` (identificador aleatório da emissão), `:issued-at` (relógio do banco depois da trava) e `:intent-id` (liga a emissão ao resgate).

Ao banco vão `realm`, `client_id`, o `:secret-hash` ou `NULL`, `redirect_uri`, o SHA-256 do código, o `code_challenge` derivado no processo por `request/s256-challenge` e o `resource`. Código, verifier e segredo não saem do processo. Verifier fora de 43 a 128 caracteres não reservados é recusado como recebido, sem aparar.

## O que o caso de uso precisa fazer

1. Abrir a transação e chamar `redeem!`.
2. Em `:ok`, assinar **dentro** dela e confirmar. Se a assinatura falhar, lançar: o `rollback` desfaz o consumo e o código continua valendo até o prazo. Só responder depois do commit.
3. Em `:invalid-grant`, **confirmar**, sem lançar: é nessa transação que a repetição válida grava a revogação. `:invalid-target` e `:invalid-client` não gravam nada.

A trava do realm fica com a transação até o fim. A assinatura precisa ser local e rápida, sem E/S de rede.

**Resposta perdida depois do commit:** o código foi gasto. A nova tentativa do cliente é uma repetição válida e revoga a emissão; o usuário recomeça o pedido.

## Regras do primeiro uso

Tudo é lido depois da trava do realm, com o relógio do banco medido depois da espera. Fora o prazo, a conferência é a de `idp_api.oauth_grant_eligible`, interna, que a [lista de concessões](oauth-concessoes.md) usa também.

- Código dentro dos 60 s.
- A sessão da decisão ainda existe e está nos dois prazos; o titular está ativo.
- O cadastro ainda sustenta o pedido, pela mesma conferência da decisão (`idp_api.oauth_scope_mark`): realm ativo, cliente da aplicação com a mesma `redirect_uri`, API e escopos consentidos na última versão.
- O acesso (V009) está concedido e não há revogação posterior à marca do consentimento. Conceder de novo não a apaga; conceder repetido, sem revogação, não atrapalha.
- Nenhuma versão de escopos (V015) posterior à marca, deste cliente nesta API, sem algum escopo consentido, inclusive vazia. Repor o escopo não a apaga. Ampliar o conjunto não amplia o que se emite.

### Premissa: ordem das escritas do operador

“Posterior à marca” compara identificadores de sequência (`id > access_mark`, `id > scope_mark`). Isso só segue a ordem dos commits porque toda escrita de acesso e de escopos pela CLI toma a trava do realm **antes** de inserir, e a decisão e o resgate tomam a mesma trava. SQL direto do operador que insira um evento ou uma versão sem `pg_advisory_xact_lock` do realm pode confirmar um `id` menor que a marca depois dela: o histórico após a marca não o vê. O estado vigente (acesso concedido e última versão) continua conferido.

## Revogação

A tabela `oauth_redemptions` tem um registro por `intent_id`: identificador da emissão, instante e, depois de uma repetição válida, `revoked_at`. Só a primeira repetição escreve; as seguintes são recusadas sem tocar na linha. Nenhum token é guardado.

Só revoga quem repete a prova de uso: mesmo realm, cliente, código, `redirect_uri` e prova PKCE (o verifier); o confidencial, também autenticado. `resource` não entra nela: a repetição revoga sem ele ou com qualquer valor. Um código interceptado, sem o verifier, não derruba a emissão legítima. A revogação encerra também a [família de refresh](oauth-renovacao.md#reuso-e-revogação) daquele resgate.

## Privilégios

A tabela é do migrador. Nenhum serviço nem `PUBLIC` a acessa; o dono da API lê `intent_id`, `issuance_id` e `revoked_at` (e, pela V019, `redeemed_at`), insere `intent_id`, `realm_id` e `redeemed_at` e altera só `revoked_at`. Para o resgate ele passa a ler também `nonce` e `code_challenge` da intenção e, do consentimento, `intent_id`, `realm_id`, `user_id`, `session_hash`, `access_mark`, `scope_mark`, `code_hash` e `code_expires_at`. Pela V030 ele lê também `created_at` e `mfa_credential_id` da sessão. A fronteira da V006 (repetida no `api-bootstrap.sql`), a matriz `grants.sql` e as conferências de ACL da V017 e da V018 recusam alcance indevido; no PostgreSQL 17 ou superior, também `MAINTAIN`.

## Corte das entradas antigas (V030)

Antes da V030 a matriz concede V1, V2 e V3 ao runtime, e bootstrap, `migrate` e matriz continuam aceitando essa origem. O `migrate` que instala a V4 retira, na mesma transação, o `EXECUTE` das três do login configurado em `idp.runtime_login` (`idp_runtime` na falta dele). Dali em diante a fronteira e a matriz recusam qualquer concessão delas além do dono, direta, por papel ou por `PUBLIC`. Se a V4 ou a leitura do fator faltar depois disso, a matriz recusa a instalação pela metade (`55000`) em vez de reabrir as três. `rotate_oauth_refresh` não muda.

Não há convivência de versões na troca do código: o servidor anterior perde o resgate quando o `migrate` confirma, e o atual só resgata depois da matriz. Ordem:

1. Retirar o tráfego do `POST /token` de todos os processos, ou parar os servidores web, e drenar as trocas em andamento.
2. Aplicar, da mesma versão, o bootstrap, o `migrate` com o login configurado e a matriz.
3. Conferir a prontidão e o inventário do `ops-check.sh`.
4. Subir somente binários que chamam a V4 e reabrir.

Um `migrate` recusado não muda nada, e o servidor anterior continua servindo.

**Recuo.** Só de binário, para uma versão que também chame a V4, preservando esquema, matriz e migrador. Binário anterior à V4 não tem recuo suportado sobre banco com a V030: ele chama entradas que o runtime não executa. Não regrave a concessão à mão; a fronteira e a matriz a recusam.

## Implantação e reversão

Aplicar `migrate` e depois reaplicar a matriz. Reaplicar é seguro e preserva os dados.

**Esta receita retira a V018 e só vale para o esquema V018, antes da V019. Com a V022, V023 ou V024 aplicada, não execute a reversão abaixo.** O [recuo](oauth-renovacao.md#recuo-do-binário-para-a-v021) é só de binário. Na V024, preserve dados, ACLs, guardas e migrador. Use só o [recuo da aplicação](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco.

Para reverter, com a V019 aplicada, [recuar a V019 antes](oauth-concessoes.md#recuo-à-revisão-anterior) e ler o que o [recuo além da V018](oauth-concessoes.md#recuo-além-da-v018) exige. Depois, parar o uso pelo runtime, **esperar 60 s** e, como `idp_migrator`, numa transação (o teste `reapplies-populated-refuses-undue-reach-and-reverts-to-v017` a executa):

```sql
SET LOCAL ROLE idp_api_owner;
DROP FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text);
RESET ROLE;
DROP TABLE public.oauth_redemptions;
REVOKE SELECT (nonce, code_challenge) ON public.oauth_intents FROM idp_api_owner;
REVOKE SELECT (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at) ON public.oauth_consents FROM idp_api_owner;
```

**A tabela é a memória dos códigos gastos.** Apagá-la e reaplicar a V018 antes de os códigos vencerem permitiria trocar de novo um código já trocado; por isso a espera. Ela também apaga os resgates e as revogações: antes, exportar com acesso restrito e verificar a recuperação. Os tokens de acesso já emitidos valem até `exp` para quem só confere a assinatura. Só então voltar o código (migração, fronteira, matriz, guarda da V017 e adaptador): a fronteira anterior recusa a função que não conhece.

## Limites

- **Recuperação e invalidação.** Sair, trocar ou recuperar a senha, suspender a conta ou desativar o realm apagam a sessão da decisão, e o código não trocado deixa de valer; o usuário recomeça o pedido.
- **A [lista de concessões](oauth-concessoes.md), o [giro do refresh token](oauth-renovacao.md#giro) e a [verificação interna](oauth-introspeccao.md) consultam `revoked_at`.** Um token já assinado continua aceito por quem só confere a assinatura, até expirar.
- O adaptador não distingue parâmetro ausente de inválido: o endpoint precisará responder `invalid_request` ao que faltar antes de chamá-lo.
- Não há limite de taxa nas tentativas de troca.
- Resgates não são apagados.
