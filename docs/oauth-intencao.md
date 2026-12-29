# Intenção de autorização, consentimento e código (RES-05 a RES-07, OAuth-04 a OAuth-06)

A persistência é a V017, com o consentimento e a decisão estendidos pela [V021](#consentimento-e-política-de-renovação-v021), e o adaptador `poc-idp.oauth.intent`: guardam o pedido já aceito pela [borda](oauth-pedido.md) e a decisão sobre ele. Eles não autenticam, não criam sessão, não geram valores opacos e não montam destino. O runtime não ganha acesso a tabela: só `EXECUTE` em funções.

O caso de uso `poc-idp.oauth.authorization` liga a borda, o adaptador e a autenticação central:

- `start!` valida o pedido, gera o cookie e abre a intenção; `show!` gera a prova da etapa, login ou consentimento;
- `login!` gasta a prova, autentica pela autenticação central e emite a sessão;
- `decide!` gera o código opaco na aprovação e valida o destino, na aprovação e na recusa, antes do commit.

As [rotas](#rotas) usam o caso de uso. O [resgate do código](oauth-resgate.md) é a etapa seguinte (V018), chamada pelo [endpoint de token](oauth-token.md).

## Contrato do adaptador

Os valores opacos (cookie, prova, código) são gerados pelo chamador, cada um com 32 bytes em base64url sem padding (43 caracteres), a forma do token de sessão. Ao banco vão só os SHA-256. `browser` é `{:intent-id :cookie :proof}`, mais `:session` no consentimento e na decisão.

| Função | Transação | Retorno |
| --- | --- | --- |
| `(open! ds realm-id cookie request registered)` | própria | `{:status :ok :intent-id :expires-at}`, `:unavailable` ou `:limit` |
| `(prepare-login! ds realm-id browser)` | própria | dados de tela ou `:unavailable` |
| `(prepare-consent! ds realm-id browser)` | própria | dados de tela, `:unavailable`, `:session-invalid` ou `:access-denied` |
| `(consume-login-proof! ds realm-id browser)` | própria | `true` ou `false` |
| `(approve! tx realm-id browser code)` | **do chamador** | `{:status :approved :client-id :redirect-uri :state}` ou recusa |
| `(deny! tx realm-id browser)` | **do chamador** | o mesmo, com `:denied` |

As recusas são `{:status …}`, sem outros dados. A decisão pode recusar com `:session-changed`, `:session-invalid`, `:access-denied` ou `:unavailable`.

`request` é o `:request` de `evaluate` (depois de `verify-resource` e da decisão de escopos) e `registered` o retorno de `client/read-client` que o sustentou. Os dados de tela são `:status :intent-id :expires-at :realm-name :subject-name :application-name :client-id :api-name :environment :audience :scopes :openid? :registered-redirect-uri`. `:subject-name` é o e-mail da sessão, `nil` no login; `:api-name` é o `resource_key`. Não há `state` nem credencial. No consentimento pode haver também `:refresh-enabled? true`. A recusa `:consent-changed` é só de `approve!`.

## Regras

- **Prazo.** 5 minutos a partir da abertura, sem renovação. Os parâmetros do pedido não mudam: o dono da API não tem `UPDATE` neles.
- **Pedido e cookie.** Cada operação após `open!` casa `realm`, `:intent-id` e digest do cookie na mesma cláusula. Divergindo, nada é lido nem muda. O `Path` do cookie só limita o que o navegador envia; quem isola uma aba da outra é o `:intent-id`.
- **Prova.** Cada preparação substitui a anterior, só daquele pedido, e a liga à etapa: login, sem sessão, ou consentimento, à sessão vigente e ao titular. A prova de uma etapa não vale na outra.
- **Login.** `consume-login-proof!` confirma antes da autenticação. Login perdido ou recusado: uma nova preparação emite outra prova, no prazo original.
- **Decisão.** Uma só. Exige a prova de consentimento, o cookie e a mesma sessão; sessão diferente, mesmo do mesmo titular, não decide. Depois da trava do realm relê prazo, sessão, cadastro (realm, cliente, `redirect_uri`, API e escopos pedidos) e acesso.
- **Aprovação.** Insere o consentimento, que só recebe `INSERT`, com o evento de acesso (V009) e a versão dos escopos (V015) vigentes na decisão (a versão tem de ser a apresentada), o digest da sessão e o digest do código, válido por 60 s. O código nunca é reemitido.
- **Recusa.** Terminal, sem consentimento.
- **Limite.** 1000 pedidos abertos por realm. Cada abertura que o cadastro sustenta apaga até 100 vencidos sem decisão daquele realm.
- **Logout.** Não há FK para a sessão. Sair apaga a sessão normalmente, e a decisão passa a recusar.
- **Nonce.** Presente se e somente se o pedido é OIDC; o banco confere.
- **Diagnóstico.** Na abertura e na decisão, violação de restrição é relançada só com o nome dela, sem os valores da linha. O adaptador recusa conexão que possa registrar parâmetros (`:unsafe-database-logging`).

## Consentimento e política de renovação (V021)

A [política de renovação](recursos-e-escopos.md#política-de-renovação-por-vínculo) pertence à versão dos escopos. O consentimento usa `prepare_oauth_consent_v2` e `decide_oauth_consent_v2`; o login continua em `prepare_oauth_intent`.

- **Prova e versão.** Cada preparação do consentimento liga à prova a versão vigente (`presented_scope_mark`). Uma preparação de login, ou pela assinatura da V017, limpa essa marca.
- **Aviso.** `prepare-consent!` devolve `:refresh-enabled? true`, e a tela mostra o aviso de renovação, só quando a versão apresentada está ligada. Nos demais casos a chave não existe e não há aviso.
- **Aprovação.** Exige que a versão vigente seja a apresentada. Se for outra, mesmo com os mesmos escopos (política mudada ou `set-scopes` repetido), ou se não houver marca, o resultado é `consent_changed`: a prova é gasta, sem decisão, código ou consentimento, e o pedido continua aberto no prazo original.
- **Commit e reapresentação.** `decide!` confirma a transação e só então devolve `{:outcome :consent-changed}`; a rota responde `303` para o próprio `<pedido>`, que prepara o consentimento de novo, com outra prova. Não há retorno ao cliente. Sem a confirmação do commit não há esse `303`: recarregar `<pedido>` emite outra prova.
- **Sessão, escopo e acesso.** São conferidos antes da versão. Sessão trocada ou vencida, escopo pedido retirado ou acesso revogado respondem `:session-changed`, `:session-invalid`, `:unavailable` ou `:access-denied`, e não `consent_changed`.
- **Recusa.** Não compara a versão: continua terminal mesmo que ela tenha mudado. As demais conferências valem.
- **Registro.** `oauth_consents.refresh_authorized` é verdadeiro só na aprovação pela v2 de uma versão ligada. Consentimentos anteriores à V021 e aprovações por `decide_oauth_intent` ficam sem autorização de renovação, ainda que o vínculo esteja ligado.

**A emissão e o giro são da V022**, no [guia da renovação](oauth-renovacao.md). O resgate autenticado só entrega `refresh_token` quando `refresh_authorized` é verdadeiro e a versão aprovada continua sendo a última, ligada. A descoberta anuncia o grant `refresh_token`, que continua condicional a essas regras. Mantenha a política desligada fora dos ensaios.

**Frota mista.** Não ligue a política enquanto houver servidores antigos e novos em serviço. Há dois servidores anteriores diferentes. O da V020 é legado e decide pela assinatura da V017. Mesmo com a política desligada, uma aprovação preparada por ele e decidida com o consentimento v2 responde `consent_changed` e reapresenta o pedido, e a decidida por ele nunca autoriza renovação. O da V021 já usa o consentimento v2, como o da V022. Ele grava `refresh_authorized` quando a versão apresentada está ligada, mas não emite nem gira refresh token. Na passagem da V021 para a V022 vale o [corte](oauth-renovacao.md#corte-da-v021-para-a-v022), com reabertura só na frota compatível.

## A decisão no caso de uso

`decide!` abre a transação em `READ COMMITTED`, toma a trava do realm, chama `approve!` ou `deny!`, relê o cliente na mesma transação e monta o destino com `request/success-location` (aprovação) ou `request/error-location` com `:access-denied` (recusa). Sem destino, desfaz a decisão e devolve `{:outcome :local :reason :destination}`. O `Location` só é devolvido depois do commit. Em `:consent-changed` não há destino: confirma e devolve `{:outcome :consent-changed}`.

- A trava do realm fica com a transação até o fim: não fazer E/S lenta nem Argon2id dentro dela. `login!` confere a senha fora dela.
- **Falha antes do commit** (inclusive destino recusado): o `rollback` desfaz a decisão e preserva a prova, que pode decidir de novo no prazo.
- **Resposta perdida depois do commit:** a decisão é terminal e o código não volta. O usuário recomeça o pedido.

## Rotas

Sobre o caso de uso: `server/routes.clj` reconhece os caminhos, `server/authorization_endpoint.clj` monta as telas e `server.clj` faz o despacho. Exigem `IDP_PUBLIC_ORIGIN` HTTPS: com origem `http://` (laboratório local) tudo é recusa local. O servidor não termina TLS. `<pedido>` é `/realms/<realm>/authorize/<intenção>`, com os dois UUIDs em minúsculas.

| Método e caminho | Entrada | Resposta |
| --- | --- | --- |
| `GET /realms/<realm>/authorize` | query crua do pedido | `303` para `<pedido>`, com o cookie dele; `303` ao cliente nos erros com destino conferido; ou página local |
| `GET <pedido>` | cookie do pedido e sessão, se houver; sem query | tela de login ou de decisão, ou página local |
| `POST <pedido>/login` | `email`, `password`, `proof` | `303` de volta a `<pedido>`, com o cookie de sessão, ou página local |
| `POST <pedido>/decision` | `decision` (`allow` ou `deny`), `proof` | `303` ao cliente; `303` de volta a `<pedido>` se a versão apresentada mudou; ou página local |

Os `POST` exigem `Origin` igual à configurada, `application/x-www-form-urlencoded` (sem charset ou UTF-8), nenhuma query e exatamente os campos da tabela, decodificados uma vez em UTF-8 estrito. Corpo acima de 8 KiB é `413`. As recusas são páginas locais com `200`, sem `Location`; falha do banco é `503`. A proteção do formulário é a prova de uso único de cada tela, o `Origin` e o `SameSite=Lax`; o cookie CSRF do login comum não participa. As telas não carregam script; a de decisão libera em `form-action` só a origem cadastrada do retorno.

### Login separado e cookies

O login do pedido é uma tela própria, que volta ao pedido em vez de ir a `/session`. A autenticação é a central, com o mesmo limite de 5 tentativas em 15 minutos por e-mail no realm.

| Cookie | Atributos | Papel |
| --- | --- | --- |
| `idp_oauth` | `Path=<pedido>`; `Max-Age` até 300 s; `HttpOnly`; `Secure`; `SameSite=Lax` | liga o navegador a um pedido; cada aba tem o seu |
| `idp_session_<realm>` | `Path=/realms/<realm>/`; `HttpOnly`; `Secure`; `SameSite=Lax`; sem `Max-Age` | a sessão do IdP, a mesma do login comum: 30 min ociosa, 8 h no máximo |

Cookie de um desses nomes repetido ou sem `=`, ou qualquer vírgula no cabeçalho `Cookie`, recusa: outra aplicação no mesmo host que grave cookie com vírgula impede as telas do pedido.

### Ampliação de permissões (RES-10)

Pedir mais do que antes é um pedido novo, com `state` e verifier próprios, e `nonce` quando leva `openid` (sem `openid`, o `nonce` é recusado). A intenção dele nasce ao abrir o pedido, e a decisão é nova:

- A tela apresenta o conjunto inteiro pedido, não só o que foi acrescentado.
- Recusar não altera a concessão anterior: o consentimento, o resgate e o token já emitido continuam como estavam.
- Aprovar gera outro consentimento, outro código e outros tokens, só com o conjunto daquela intenção. Nada se soma entre concessões: um pedido menor, feito depois de um maior, recebe só o menor.
- `include_granted_scopes` só é aceito ausente, vazio ou `false`. Com `true`, a resposta é `invalid_request` e nenhum pedido é aberto.
- Se o conjunto permitido ao cliente for reduzido entre a tela e a decisão, e algum escopo pedido sair dele, a decisão é recusada com página local, sem código. Um pedido novo dentro do limite reduzido segue normalmente.

Ampliar não substitui nem revoga o token anterior: ele vale, com o escopo que já tinha, até expirar. A API protegida decide pelo `scope` do token que recebeu.

### SSO e seus limites

- Uma sessão vigente do realm, deste login ou do comum, leva direto à tela de decisão, para qualquer aplicação do realm, sem senha.
- O consentimento é pedido a cada vez; nada é lembrado.
- As telas do pedido não renovam o prazo ocioso da sessão.
- Não há SSO entre realms, `prompt`, `max_age` nem `id_token_hint` (são recusados), nem troca de conta na tela: para trocar, sair em `/realms/<realm>/session` antes.
- Sair do IdP não avisa nem encerra a sessão das aplicações.

### Recuperação

- **Recarregar** `<pedido>` emite outra prova e invalida a anterior, no prazo original. Vale para senha errada, resposta de login perdida e decisão recusada ainda não gravada.
- **Decisão gravada e resposta perdida:** é terminal; recomeçar pela aplicação.
- **Pedido vencido** (5 minutos): recomeçar pela aplicação.
- **Senha esquecida:** a tela não leva à [recuperação](recuperacao-de-senha.md), que é só `POST` e não tem página. Depois dela, recomeçar o pedido.

### Invalidação

| Evento | Efeito |
| --- | --- |
| sair, encerrar todas as sessões, trocar ou recuperar a senha, suspender a conta | a sessão é apagada: o pedido volta a pedir login, a decisão recusa e o código ainda não trocado não vale |
| desativar o realm | apaga as sessões; nada abre, prepara, decide ou troca |
| revogar o acesso ou retirar escopo consentido | a decisão recusa; o [resgate](oauth-resgate.md) recusa o código |
| regravar os escopos mantendo os pedidos, ou mudar a política de renovação, entre a tela e a decisão | a aprovação reapresenta o consentimento; a recusa continua valendo |
| repetir um código já trocado, com a mesma prova | marca o resgate como revogado; a sessão continua, a concessão sai da [lista](oauth-concessoes.md) e a família de refresh deixa de girar |

### Privilégio e o que não está provado

As rotas não pedem privilégio novo: das funções de `idp_api`, chamam só as da V016, as da V017 e as `_v2` da V021. O runtime também tem `EXECUTE` em `redeem_oauth_code`, da V018, concedido pela matriz `grants.sql`; nenhuma destas rotas a chama: quem resgata é o [endpoint de token](oauth-token.md). Não há prova em navegador, com TLS real ou por HTTP com banco.

## Privilégios

As tabelas `oauth_intents` e `oauth_consents` são do migrador. Nenhum serviço nem `PUBLIC` as acessa; o dono da API tem só as colunas usadas e o `DELETE` na intenção, que a abertura usa para os vencidos. A V021 dá ao dono `SELECT` e `UPDATE` em `presented_scope_mark` e só `INSERT` em `refresh_authorized`. Pela matriz, o runtime executa `open_oauth_intent`, `prepare_oauth_intent`, `consume_oauth_login_proof`, `decide_oauth_intent`, `prepare_oauth_consent_v2` e `decide_oauth_consent_v2`; `oauth_scope_mark`, `prepare_oauth_consent_core` e `decide_oauth_consent_core` são internas, sem `EXECUTE` para serviço. No PostgreSQL 17 ou superior, `MAINTAIN` nessas tabelas também é recusado, ao serviço e ao dono da API. A fronteira da V006 (repetida no `api-bootstrap.sql`), a matriz `grants.sql` e a conferência de ACL da própria V017 recusam alcance indevido.

## Implantação e reversão

A revisão atual vai até a V025. Para prepará-la, aplicar o bootstrap, o `migrate` e reaplicar a matriz, nessa ordem e os três da mesma revisão ([detalhes](oauth-userinfo.md#instalação-e-reaplicação)). Reaplicar é seguro e preserva os dados. Faça isso antes de subir: a subida não confere o esquema, e a falta do que uma rota usa só aparece na chamada dela. Quem vem da V021 segue também o [corte da V021 para a V022](oauth-renovacao.md#corte-da-v021-para-a-v022), escrito antes das migrações seguintes. O giro do refresh token entrou com a V022: o consentimento chama as funções `_v2`, e o endpoint de token, o resgate `_v3` e o giro.

As rotas não têm migração. Para tirá-las, remover só o que é delas, sem voltar arquivos compartilhados inteiros: em `server.clj`, o `require` de `poc-idp.server.authorization-endpoint`, os dois ramos do despacho e, no log da recusa por tamanho, a consulta a `oversize-csrf-match-omitted?`; em `server/routes.clj`, `authorization-route`, `authorization-start-realm`, `authorization-uri?`, com `start-realm` e `authorization-start-path`, que só elas usam, os usos nas políticas e `oversize-csrf-match-omitted?`; e o arquivo `server/authorization_endpoint.clj`. Ficam `server/pages.clj`, inclusive `authorization-html`, `server/cookies.clj` e `server/input.clj`, que as concessões e o logout usam, e portanto `read-form` e a regra de aptidão dele. A correção do charset desconhecido nas rotas comuns permanece (`wrap-form-params` e o teste `unknown-form-charset-is-a-client-error-only-while-reading-parameters`). Saem também `oauth_routes_test.clj` e suas entradas no runner, e o teste `authorization-presentation-pages-are-contained-and-escaped`: pedidos abertos vencem em 5 minutos e as sessões emitidas continuam válidas. O roteiro não foi ensaiado numa árvore com troca, introspecção, UserInfo e logout: os testes de fluxo deles passam por essas telas, e `oauth_emission_test` e `oauth_rotation_route_test` tomam vars privadas de `oauth_routes_test`. Ajuste-os na mesma revisão, ou o `test_runner` não carrega. O que segue reverte a persistência.

**Com a V021, V022, V023, V024 ou V025 aplicada, não execute a reversão abaixo nem a da V018**, e não rode o `migrate` anterior: o recuo é só de binário, pelo [roteiro do guia de recursos](recursos-e-escopos.md#recuo-de-binário-com-o-banco-na-v021), ou, com a V022 aplicada, pelo [guia da renovação](oauth-renovacao.md#recuo-do-binário-para-a-v021). Com a V025, vale o [recuo do guia UserInfo](oauth-userinfo.md#recuo-na-v025), que mantém o esquema, o bootstrap, o migrador e a matriz. O que segue vale para banco sem a V021.

O SQL abaixo é histórico para o esquema V017, após retirar a V018 e antes da V019. Não o execute no esquema V024 nem no V025: na V025, siga o [guia UserInfo](oauth-userinfo.md#recuo-na-v025). Na V024, preserve dados, ACLs, guardas e migrador. O recuo é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco.

Para reverter, com a V018 aplicada, [reverta-a antes](oauth-resgate.md#implantação-e-reversão). Depois, parar o uso pelo runtime e, como `idp_migrator`, numa transação (o teste `reapplies-keeping-data-refuses-undue-reach-and-reverts` a executa):

```sql
SET LOCAL ROLE idp_api_owner;
DROP FUNCTION idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea);
DROP FUNCTION idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea);
DROP FUNCTION idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea);
DROP FUNCTION idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea);
DROP FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[]);
RESET ROLE;
DROP TABLE public.oauth_consents;
DROP TABLE public.oauth_intents;
```

**Isso apaga o registro dos consentimentos:** antes, exportar com acesso restrito e verificar a recuperação. Só então voltar o código (migração, fronteira, matriz, adaptador e caso de uso): a fronteira anterior recusa funções que não conhece.

## Fora desta etapa

- A emissão e o giro de refresh têm [guia próprio](oauth-renovacao.md), e o anúncio é da [descoberta](oauth-descoberta.md).
- `POST` no endpoint de autorização. O resgate, o [token](oauth-token.md) e a [descoberta](oauth-descoberta.md) têm guias próprios.
- **Limite de taxa.** Pedidos anônimos podem ocupar os 1000 de um realm por até 5 minutos.
- **Retenção.** Pedidos decididos e consentimentos não são apagados. Vencidos sem decisão de um realm sem novas aberturas ficam.
- `access_denied` na preparação não devolve destino: a rota responde com página local, sem avisar o cliente.
