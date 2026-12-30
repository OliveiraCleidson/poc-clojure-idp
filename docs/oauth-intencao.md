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
| `(reserve-login-attempt! ds realm-id browser)` | própria | `nil`, ou `:attempt`, `:cookie-hash` e `:target-mfa-required?` |
| `(approve! tx realm-id browser code)` | **do chamador** | `{:status :approved :client-id :redirect-uri :state}` ou recusa |
| `(deny! tx realm-id browser)` | **do chamador** | o mesmo, com `:denied` |

As recusas são `{:status …}`, sem outros dados. A decisão pode recusar com `:session-changed`, `:session-invalid`, `:access-denied` ou `:unavailable`.

`request` é o `:request` de `evaluate` (depois de `verify-resource` e da decisão de escopos) e `registered` o retorno de `client/read-client` que o sustentou. Os dados de tela são `:status :intent-id :expires-at :realm-name :subject-name :application-name :client-id :api-name :environment :audience :scopes :openid? :registered-redirect-uri`. `:subject-name` é o e-mail da sessão, `nil` no login; `:api-name` é o `resource_key`. Não há `state` nem credencial. No consentimento pode haver também `:refresh-enabled? true`. A recusa `:consent-changed` é só de `approve!`.

## Regras

- **Prazo.** 5 minutos a partir da abertura, sem renovação. Os parâmetros do pedido não mudam: o dono da API não tem `UPDATE` neles.
- **Pedido e cookie.** Cada operação após `open!` casa `realm`, `:intent-id` e digest do cookie na mesma cláusula. Divergindo, nada é lido nem muda. O `Path` do cookie só limita o que o navegador envia; quem isola uma aba da outra é o `:intent-id`.
- **Prova.** Cada preparação substitui a anterior, só daquele pedido, e a liga à etapa: login, sem sessão, ou consentimento, à sessão vigente e ao titular. A prova de uma etapa não vale na outra.
- **Login.** As telas usam `reserve-login-attempt!`, que gasta a prova, reserva a tentativa e confirma antes da autenticação. Login perdido ou recusado: uma nova preparação emite outra prova, no prazo original.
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
| `POST <pedido>/login` | `email`, `password`, `proof` e, opcionalmente, `totp` | `303` de volta a `<pedido>`, com o cookie de sessão, ou página local |
| `POST <pedido>/decision` | `decision` (`allow` ou `deny`), `proof` | `303` ao cliente; `303` de volta a `<pedido>` se a versão apresentada mudou; ou página local |

Os `POST` exigem `Origin` igual à configurada, `application/x-www-form-urlencoded` (sem charset ou UTF-8), nenhuma query e exatamente os campos da tabela, decodificados uma vez em UTF-8 estrito. No login, `totp` ausente ou vazio é login só por senha; qualquer outro valor, inclusive espaços, é um código do segundo fator e nunca vira login só por senha. Quando o destino exige segundo fator, vale também o [que segue](#segundo-fator-por-aplicação-ou-cliente). Corpo acima de 8 KiB é `413`. As recusas são páginas locais com `200`, sem `Location`; falha do banco é `503`, como a de um fator ilegível ou de um verificador mal configurado. A proteção do formulário é a prova de uso único de cada tela, o `Origin` e o `SameSite=Lax`; o cookie CSRF do login comum não participa. As telas não carregam script; a de decisão libera em `form-action` só a origem cadastrada do retorno.

### Login separado e cookies

O login do pedido é uma tela própria, que volta ao pedido em vez de ir a `/session`. A autenticação é a central, com o mesmo limite de 5 tentativas em 15 minutos por e-mail no realm.

| Cookie | Atributos | Papel |
| --- | --- | --- |
| `idp_oauth` | `Path=<pedido>`; `Max-Age` até 300 s; `HttpOnly`; `Secure`; `SameSite=Lax` | liga o navegador a um pedido; cada aba tem o seu |
| `idp_session_<realm>` | `Path=/realms/<realm>/`; `HttpOnly`; `Secure`; `SameSite=Lax`; sem `Max-Age` | a sessão do IdP, a mesma do login comum: 30 min ociosa, 8 h no máximo |

Cookie de um desses nomes repetido ou sem `=`, ou qualquer vírgula no cabeçalho `Cookie`, recusa: outra aplicação no mesmo host que grave cookie com vírgula impede as telas do pedido.

### Segundo fator por aplicação ou cliente

A [política de login forte](politica-login-forte.md#exigência-por-aplicação-ou-cliente) pode exigir o segundo fator de uma aplicação ou de um cliente (V035), com ou sem `openid` e controles no pedido. Não há caminho novo.

- **Sessão do realm.** A forte vigente segue para a decisão, como no SSO de sempre. A só de senha continua existindo, mas a tela do pedido leva ao login. A decisão confere de novo, e `prompt=none` responde `login_required` antes de consultar o acesso.
- **Tentativa.** Todo `POST` de login com prova válida reserva uma tentativa, que supera a anterior do pedido, mesmo sem controles. A reserva (`consume_oauth_login_attempt_v2`) já diz se o destino exige.
- **Sem código.** Se a reserva diz que exige e `totp` faltou ou veio vazio, a resposta é a mesma página de recusa do login, sem conferir a senha e sem gastar a cota. A prova já foi gasta: recarregue `<pedido>`. Só nesse caso a exigência preserva a cota; espaços são um envio de código.
- **Vínculo.** Depois do último fator, ele confere de novo, sob a trava do realm, se a sessão basta. Se a regra passou a exigir depois de conferida a senha, a sessão não é criada, e a cota cobrada continua cobrada.

### Ampliação de permissões (RES-10)

Pedir mais do que antes é um pedido novo, com `state` e verifier próprios, e `nonce` quando leva `openid` (sem `openid`, o `nonce` é recusado). A intenção dele nasce ao abrir o pedido, e a decisão é nova:

- A tela apresenta o conjunto inteiro pedido, não só o que foi acrescentado.
- Recusar não altera a concessão anterior: o consentimento, o resgate e o token já emitido continuam como estavam.
- Aprovar gera outro consentimento, outro código e outros tokens, só com o conjunto daquela intenção. Nada se soma entre concessões: um pedido menor, feito depois de um maior, recebe só o menor.
- `include_granted_scopes` só é aceito ausente, vazio ou `false`. Com `true`, a resposta é `invalid_request` e nenhum pedido é aberto.
- Se o conjunto permitido ao cliente for reduzido entre a tela e a decisão, e algum escopo pedido sair dele, a decisão é recusada com página local, sem código. Um pedido novo dentro do limite reduzido segue normalmente.

Ampliar não substitui nem revoga o token anterior: ele vale, com o escopo que já tinha, até expirar. A API protegida decide pelo `scope` do token que recebeu.

### SSO e seus limites

- Uma sessão vigente do realm, deste login ou do comum, leva direto à tela de decisão, para qualquer aplicação do realm, sem senha, salvo os controles do pedido e a [exigência do destino](#segundo-fator-por-aplicação-ou-cliente).
- O consentimento é pedido a cada vez; nada é lembrado.
- As telas do pedido não renovam o prazo ocioso da sessão.
- Não há SSO entre realms nem `id_token_hint` (é recusado). Fora de `prompt=login` e `select_account`, não há troca de conta na tela: para trocar, sair em `/realms/<realm>/session` antes.
- Sair do IdP não avisa nem encerra a sessão das aplicações.

### Controles de autenticação OIDC

Valem só em pedido com `openid` (V030). O que veio no pedido é gravado junto da intenção e não muda.

| Pedido | Efeito |
| --- | --- |
| sem controles, ou só `acr_values` | o fluxo de sempre |
| `prompt=consent` | o fluxo de sempre: o consentimento já é pedido a cada vez |
| `prompt=login`, `prompt=select_account` ou `max_age=0` | só serve a sessão criada por um login feito neste pedido; o SSO e a sessão obtida em outro pedido levam à tela de login |
| `max_age` maior que zero | a autenticação da sessão não pode ter mais que esse número de segundos, na tela e de novo na decisão |
| `prompt=none` | não abre intenção, não grava cookie e não mostra tela: responde à aplicação |

- A idade conta do login que criou a sessão (`realm_sessions.created_at`), não do último uso. Um `max_age` curto pode vencer entre a tela e a decisão, que então recusa com página local; retomar o pedido leva ao login.
- Em todo login das telas do pedido, com ou sem controles, a transação que gasta a prova reserva uma tentativa de uso único. A sessão só é criada se, depois do último fator, essa tentativa ainda é a vigente e o pedido e o cookie valem no prazo; outra tentativa no mesmo pedido a supera. O vínculo é da sessão criada com o pedido que recebeu a prova, e o `GET` seguinte não o troca.
- `prompt=none`, depois de conferidos pedido, cliente e destino: sem sessão vigente no realm, ou mais antiga que `max_age` (sempre com `max_age=0`), ou só de senha quando o destino exige segundo fator, `error=login_required`, sem consultar o acesso; com sessão suficiente e sem acesso à aplicação, `error=access_denied`; com sessão e acesso, `error=consent_required`, porque nenhuma aprovação é lembrada. O retorno é um `303` à `redirect_uri` cadastrada com `error`, `state` e `iss`, sem cookie, intenção, código ou dado da conta: a aplicação distingue a falta de acesso do consentimento pendente. Destino que não passa na conferência não recebe retorno, e falha do banco é erro do servidor, não `access_denied`. A sessão não é tocada.
- `acr_values` é guardado na ordem recebida, como preferência: não comprova nem eleva a autenticação. A troca do código com `openid` emite no `id_token` [`auth_time`, `acr` e `amr`](oauth-assinatura.md#tokens) da sessão efetiva, a que aprovou o código: só com senha, `acr` `urn:poc-idp:acr:pwd` e `amr` `["pwd"]`; com senha e TOTP, `urn:poc-idp:acr:pwd-totp` e `["pwd","otp"]`. O token de acesso não leva essas claims, e o giro do refresh token não devolve `id_token`.
- `select_account` é um novo login: o perfil local não tem seletor de contas.

#### Onde o login se vincula ao pedido

`auth/login-session!` aceita `{:bind! f}`, com `f` no formato `(fn [tx digest-da-sessão])`, chamada na transação que cria a sessão, depois do `INSERT` e antes da troca do hash de senha, com a trava do realm; falso desfaz a sessão, dispensa a troca e lança `:login-attempt-superseded`. Ela vale só sem código: com código, a chave `:bind!` é recusada e o vínculo vai em `{:mfa-binding {:intent-id :cookie-hash :attempt}}`, com o digest do cookie devolvido por `reserve-login-attempt!`. Um caminho de login que crie a sessão de outro modo precisa chamar `bind_oauth_login_session` na mesma transação, depois do último fator e do `INSERT`, com o digest da sessão criada; sem isso, o pedido que exige login não se conclui. O vínculo também exige que a sessão exista e baste para o destino.

#### Segundo fator

Com segundo fator, quem cria a sessão é o verificador, que não executa `bind_oauth_login_session`. No login das telas do pedido há sempre tentativa reservada, e ele chama `publish_bound_mfa_session`, restrita a `idp_mfa_verifier`: os sete argumentos de `publish_mfa_session`, na mesma ordem, e depois a intenção, o digest do cookie e a tentativa.

```
idp_api.publish_bound_mfa_session(p_realm uuid, p_user uuid, p_credential uuid, p_step bigint,
    p_auth_epoch bigint, p_session_epoch bigint, p_token_hash bytea,
    p_intent uuid, p_cookie_hash bytea, p_attempt uuid) RETURNS boolean
```

A sessão publicada e a vinculada são a mesma, pelo mesmo realm e digest; não há segundo token. `false` quer dizer que nada ficou gravado: a publicação recusou, ou o vínculo falhou (tentativa superada, outro cookie, pedido decidido ou vencido, cadastro que não o sustenta) e a sessão e o passo do TOTP foram desfeitos por uma subtransação. O passo continua disponível para a tentativa vigente. A cota gasta por `mfa_challenge`, em transação anterior, continua confirmada. Outros erros sobem sem tratamento. Exige `READ COMMITTED`. O login comum do realm usa `publish_mfa_session`. Na JVM, `auth/login-session!` chama uma das duas depois de conferir a senha e o código, e só quando o handler recebe o verificador já aberto. Ao iniciar `serve`, a CLI abre e confere o pool opcional e entrega o verificador ao handler; sem verificador, a tela não mostra o campo e um código enviado é recusado sem conferir a senha. `ready?` consulta o runtime e não garante disponibilidade contínua dos pools opcionais.

### Recuperação

- **Recarregar** `<pedido>` emite outra prova e invalida a anterior, no prazo original. Vale para senha errada, resposta de login perdida e decisão recusada ainda não gravada.
- **Decisão gravada e resposta perdida:** é terminal; recomeçar pela aplicação.
- **Pedido vencido** (5 minutos): recomeçar pela aplicação.
- **Senha esquecida:** a tela não leva à [recuperação](recuperacao-de-senha.md), que é só `POST` e não tem página. Depois dela, recomeçar o pedido.

### Invalidação

| Evento | Efeito |
| --- | --- |
| sair, encerrar todas as sessões, trocar ou recuperar a senha, suspender a conta, confirmar inscrição ou substituição do segundo fator | a sessão é apagada: o pedido volta a pedir login, a decisão recusa e o código ainda não trocado não vale |
| desativar o realm | apaga as sessões; nada abre, prepara, decide ou troca |
| passar a exigir segundo fator na aplicação ou no cliente | a sessão só de senha volta ao login; o consentimento pendente dela é descartado; a aprovação atingida é marcada, e resgate, refresh, introspecção e UserInfo a recusam, mesmo depois de `relax` |
| revogar o acesso ou retirar escopo consentido | a decisão recusa; o [resgate](oauth-resgate.md) recusa o código |
| regravar os escopos mantendo os pedidos, ou mudar a política de renovação, entre a tela e a decisão | a aprovação reapresenta o consentimento; a recusa continua valendo |
| repetir um código já trocado, com a mesma prova | marca o resgate como revogado; a sessão continua, a concessão sai da [lista](oauth-concessoes.md) e a família de refresh deixa de girar |

### Privilégio e o que não está provado

Das funções de `idp_api`, as rotas do pedido chamam `open_oauth_intent` ou `open_oauth_intent_v2`, `prepare_oauth_intent` ou `prepare_oauth_consent_v2`, `consume_oauth_login_attempt_v2`, `bind_oauth_login_session`, `check_oauth_silent` e `decide_oauth_consent_v2`; o login também pode chamar `rehash_password_for_login` (V027). Nenhuma resgata o código: isso é do [endpoint de token](oauth-token.md), que desde o [corte](oauth-resgate.md#corte-das-entradas-antigas-v030) só usa `redeem_oauth_code_v4`; V1, V2 e V3 ficam só com o dono. Não há prova em navegador, com TLS real ou por HTTP com banco.

## Privilégios

As tabelas `oauth_intents` e `oauth_consents` são do migrador. Nenhum serviço nem `PUBLIC` as acessa; o dono da API tem só as colunas usadas e o `DELETE` na intenção, que a abertura usa para os vencidos. A V021 dá ao dono `SELECT` e `UPDATE` em `presented_scope_mark` e só `INSERT` em `refresh_authorized`. Pela matriz, o runtime executa `open_oauth_intent`, `prepare_oauth_intent`, `consume_oauth_login_proof`, `decide_oauth_intent`, `prepare_oauth_consent_v2` e `decide_oauth_consent_v2` e, da V030, `open_oauth_intent_v2`, `consume_oauth_login_attempt`, `bind_oauth_login_session` e `check_oauth_silent`, e o verificador do segundo fator executa só `publish_bound_mfa_session`, sem alcançar o vínculo avulso nem o hash da senha; `oauth_scope_mark`, `prepare_oauth_consent_core`, `decide_oauth_consent_core` e `oauth_authentication_current` são internas, sem `EXECUTE` para serviço. No PostgreSQL 17 ou superior, `MAINTAIN` nessas tabelas também é recusado, ao serviço e ao dono da API. A fronteira da V006 (repetida no `api-bootstrap.sql`), a matriz `grants.sql` e a conferência de ACL da própria V017 recusam alcance indevido. A V030 acrescenta `oauth_intent_controls`, com a mesma regra.

A V035 dá ao dono da API `SELECT` em `mfa_invalidation_event_id`, que só o migrador escreve, e nas colunas `event_id`, `scope`, `target_id`, `result`, `required` e `changed` de `idp_installation.login_policy_events`. Pela matriz, o runtime passa a executar `consume_oauth_login_attempt_v2`; a V1 segue concedida na transição, e o produto não recorre a ela. `oauth_target_mfa_required` é interna, sem `EXECUTE` para serviço.

## Implantação e reversão

A V030 entra antes do binário, com o bootstrap, o `migrate` e a matriz da mesma revisão: na revisão dela, o login das telas do pedido chamava `consume_oauth_login_attempt`. Com ela aplicada, o recuo é só de binário, para uma versão que também resgate pela V4 e, com o [mandato de instalação](mandato-instalacao.md) inicializado, aplique o predicado de titularidade; não rodar o `migrate` nem a matriz anteriores, que não conhecem essas funções. Essas são as condições que vieram com a V030; a orientação completa do recuo, com o verificador e a chave de cifra dos fatores, está abaixo, no parágrafo **Com a V021 ou qualquer migração posterior**. Um pedido aberto com login exigido não se conclui num binário que não vincula a sessão: vence em 5 minutos.

A revisão atual vai até a V036. A V036 não muda o OAuth; a regra que ela acrescenta à renomeação de realm tem [transição própria](mandato-instalacao.md#ativação). Para preparar a revisão, o DBA aplica o bootstrap; o comando `migrate` usa a conexão de migração, não a credencial do runtime, com [`idp.runtime_login`](convite.md#banco) apontando para o mesmo login de runtime informado no bootstrap; e o DBA aplica a matriz adaptada a esse login. Os três vão nessa ordem e são da mesma revisão, seguindo a [ordem do corte da V030](oauth-resgate.md#corte-das-entradas-antigas-v030) ([detalhes de instalação](oauth-userinfo.md#instalação-e-reaplicação)). Reaplicar os três, nessa ordem, preserva os dados quando são da mesma revisão e a matriz está adaptada a esse login; isso não vale para bootstrap, `migrate` ou matriz anteriores. Faça isso antes de subir: a subida não confere o esquema, e a falta do que uma rota usa só aparece na chamada dela. Quem vem da V021 segue também o [corte da V021 para a V022](oauth-renovacao.md#corte-da-v021-para-a-v022), escrito antes das migrações seguintes. O giro do refresh token entrou com a V022: o consentimento chama as funções `_v2`, e o endpoint de token, o resgate V4, que compõe a V2 ou a V3, e o giro.

Com a V035, o login das telas do pedido chama só a V2, sem recurso à V1: bootstrap, `migrate` e matriz vêm antes do binário. Termine de trocar os servidores e retire os leitores incompatíveis antes de [ativar regra de aplicação ou cliente](politica-login-forte.md#v035-e-transição). O recuo de binário não foi demonstrado. Um binário anterior usa a V1: o banco segue recusando a sessão só de senha no destino que exige, mas a tela pode abri-la e gastar a cota antes da recusa. Relaxe essas regras antes de voltar o binário, preservando esquema e matriz.

As rotas não têm migração. Para tirá-las, remover só o que é delas, sem voltar arquivos compartilhados inteiros: em `server.clj`, o `require` de `poc-idp.server.authorization-endpoint`, os dois ramos do despacho e, no log da recusa por tamanho, a consulta a `oversize-csrf-match-omitted?`; em `server/routes.clj`, `authorization-route`, `authorization-start-realm`, `authorization-uri?`, com `start-realm` e `authorization-start-path`, que só elas usam, os usos nas políticas e `oversize-csrf-match-omitted?`; e o arquivo `server/authorization_endpoint.clj`. Ficam `server/pages.clj`, inclusive `authorization-html`, `server/cookies.clj` e `server/input.clj`, que as concessões e o logout usam, e portanto `read-form` e a regra de aptidão dele. A correção do charset desconhecido nas rotas comuns permanece (`wrap-form-params` e o teste `unknown-form-charset-is-a-client-error-only-while-reading-parameters`). Saem também `oauth_routes_test.clj` e suas entradas no runner, e o teste `authorization-presentation-pages-are-contained-and-escaped`: pedidos abertos vencem em 5 minutos e as sessões emitidas continuam válidas. O roteiro não foi ensaiado numa árvore com troca, introspecção, UserInfo e logout: os testes de fluxo deles passam por essas telas, e `oauth_emission_test` e `oauth_rotation_route_test` tomam vars privadas de `oauth_routes_test`. Ajuste-os na mesma revisão, ou o `test_runner` não carrega. O que segue reverte a persistência.

**Com a V021 ou qualquer migração posterior aplicada, inclusive as desta revisão (até a V036), não execute a reversão abaixo nem a da V018**, e não rode `migrate`, bootstrap ou matriz anteriores. Com a V030, o recuo é só de binário, para uma versão que também resgate pela V4, preservando esquema, matriz e migrador ([corte](oauth-resgate.md#corte-das-entradas-antigas-v030)); com o [mandato de instalação](mandato-instalacao.md) inicializado, essa versão também precisa aplicar o predicado de titularidade. Com [política de login](politica-login-forte.md) ativa ou contas com fator confirmado, ela precisa ainda exigir o segundo fator: mantenha o verificador configurado e a mesma [chave de cifra dos fatores](segundo-fator.md#pool-do-verificador-implantação-e-recuo). Os recuos descritos para a V021 a V025 nos guias de recursos, renovação e UserInfo voltam a binários anteriores à V4 e não servem para este banco.

### Roteiro histórico: esquema V017

**Não é um recuo válido para esta revisão.** O SQL abaixo é histórico para o esquema V017, após retirar a V018 e antes da V019. Não o execute em banco com a V021 ou posterior. O bloco também remove funções de migrações posteriores porque o teste o aplica a um banco descartável que tem todas elas.

Para reverter, com a V018 aplicada, [reverta-a antes](oauth-resgate.md#implantação-e-reversão). Depois, parar o uso pelo runtime e, como `idp_migrator`, numa transação (o teste `reapplies-keeping-data-refuses-undue-reach-and-reverts` a executa):

```sql
SET LOCAL ROLE idp_api_owner;
-- Só com a V030 aplicada:
DROP FUNCTION idp_api.publish_bound_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid);
DROP FUNCTION idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer);
DROP FUNCTION idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea);
DROP FUNCTION idp_api.consume_oauth_login_attempt(uuid, uuid, bytea, bytea);
-- Só com a V035 aplicada:
DROP FUNCTION idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea);
DROP FUNCTION idp_api.oauth_target_mfa_required(uuid, uuid, uuid);
DROP FUNCTION idp_api.open_oauth_intent_v2(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea, text[], integer, text[]);
DROP FUNCTION idp_api.oauth_authentication_current(uuid, uuid, bytea, bytea);
DROP FUNCTION idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea);
DROP FUNCTION idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea);
DROP FUNCTION idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea);
DROP FUNCTION idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea);
DROP FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[]);
RESET ROLE;
DROP TABLE public.oauth_consents;
DROP TABLE public.oauth_intent_controls; -- só com a V030
DROP TABLE public.oauth_intents;
```

**Isso apaga o registro dos consentimentos:** antes, exportar com acesso restrito e verificar a recuperação. Só então voltar o código (migração, fronteira, matriz, adaptador e caso de uso): a fronteira anterior recusa funções que não conhece.

## Fora desta etapa

- A emissão e o giro de refresh têm [guia próprio](oauth-renovacao.md), e o anúncio é da [descoberta](oauth-descoberta.md).
- `POST` no endpoint de autorização. O resgate, o [token](oauth-token.md) e a [descoberta](oauth-descoberta.md) têm guias próprios.
- **Limite de taxa.** Pedidos anônimos podem ocupar os 1000 de um realm por até 5 minutos.
- **Retenção.** Pedidos decididos e consentimentos não são apagados. Vencidos sem decisão de um realm sem novas aberturas ficam.
- `access_denied` na preparação não devolve destino: a rota responde com página local, sem avisar o cliente.
