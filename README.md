# PoC de IdP independente

Entrega local com ciclo de vida de realms e login no próprio IdP. Realm e tenant são o mesmo conceito; o UUID é a referência exclusiva e o nome de exibição pode se repetir. A gestão e o provisionamento são globais, via CLI local do operador, que acessa PostgreSQL diretamente. A conta provisionada é comum e não recebe privilégios administrativos; só o operador pode nomeá-la [administradora do próprio realm](#administrador-delegado-do-realm-v006), com uma API JSON restrita. O nome exibido não seleciona realm.

## Requisitos

- Java 21, Clojure CLI e PostgreSQL 16+ para execução local (o bootstrap da V006 usa `GRANT ... WITH INHERIT FALSE, SET TRUE`; testado em 17.6).
- Docker BuildKit para construir a imagem OCI.
- Para a suíte local autocontida: `initdb`, `pg_ctl`, `psql`, Node.js/npm, Python 3 e Chromium Google Chrome. A suíte não usa o perfil do navegador do usuário.
- Conta de banco e conexão configuradas por ambiente. Credenciais não são argumentos de CLI.

## Configuração e papéis

O web usa `IDP_RUNTIME_DATABASE_URL`, `IDP_RUNTIME_DATABASE_USER` e `IDP_RUNTIME_DATABASE_PASSWORD`; o migrador usa `IDP_MIGRATION_DATABASE_*`; a CLI usa `IDP_ADMIN_DATABASE_*`; o emissor de convites usa `IDP_MAILER_DATABASE_*`, com um login membro só de `idp_mailer` ([configuração](docs/convite.md#entrega-por-e-mail-v013)); o mesmo comando envia a recuperação de senha com `IDP_RECOVERY_DATABASE_*`, login membro só de `idp_recovery_issuer`, e a chave `IDP_RECOVERY_CODE_KEY` ([configuração](docs/recuperacao-de-senha.md#envio-por-e-mail)). A autenticação de serviço por chave usa um login emissor próprio, com `IDP_ASSERTION_DATABASE_USER` e `_PASSWORD` ([configuração](docs/gestao-servico.md#emissor-no-banco)). Os sufixos são sempre `_URL`, `_USER` e `_PASSWORD`. Uma role por função é recomendada: runtime sem DDL e com SELECT de realms/usuários/sessões e `SELECT, INSERT, UPDATE` em `login_attempts`, além de DML limitado a sessões/tentativas; administração com DML de realm e provisionamento; migrador com DDL restrito. A aplicação não cria logins nem senhas. Antes de V005, o DBA cria o papel NOLOGIN `idp_operator`; para comandos `user`, o login SQL configurado em `IDP_ADMIN_DATABASE_USER` precisa de membership explícita nesse papel de capacidade. V005 concede permissões de conta e auditoria a `idp_operator`, não ao nome de um login administrativo, e não concede membership. O DBA escolhe quais logins recebem essa associação fora da migração.

**Bootstrap de `USAGE` do operador, depois de `migrate`.** O dono do schema `public` (ou um DBA/papel habilitado, com `USAGE WITH GRANT OPTION` ou superusuário) executa `GRANT USAGE ON SCHEMA public TO idp_operator;`. A V005 declara o mesmo `GRANT`, mas ele só tem efeito quando o migrador é dono do schema ou pode repassá-lo. Fora disso o PostgreSQL emite apenas `WARNING: no privileges were granted for "public"`, a migração termina com sucesso e um login que dependa só de `idp_operator` falha em todo comando `user` com `database_schema_error`. O operador não recebe `CREATE`; não é necessário ampliar `PUBLIC`, conceder a um login nominal nem dar superusuário ou posse ao migrador. Confira com `SELECT has_schema_privilege('idp_operator','public','USAGE'), has_schema_privilege('idp_operator','public','CREATE');`, que deve devolver `t` e `f`. O login também precisa de `CONNECT` no banco: o PostgreSQL concede a `PUBLIC` por padrão e, se isso tiver sido revogado, o DBA concede. A matriz `test/fixtures/grants.sql` já inclui o `USAGE`, pode ser reaplicada e exige que `idp_operator` exista; é um único comando e recusa, sem aplicar nada, se `idp_admin` puder inserir em `realm_users` além das colunas do provisionamento; ela também transfere o schema ao migrador, uma escolha da fixture que o operador não requer.

**Bootstrap da API de escrita, antes de `migrate`.** Para banco novo ou existente, planeje papéis e logins da mesma revisão. Depois da parada dos escritores e da fixação do ponto de recuperação, o DBA confere os pré-requisitos e aplica [test/fixtures/api-bootstrap.sql](test/fixtures/api-bootstrap.sql). O script cria `idp_api_owner` como `NOLOGIN`, o schema `idp_api`, permite ao migrador assumir esse papel sem herdá-lo e zera neste banco os dois limites de log de parâmetros do login de runtime configurado. Exige superusuário e login já criado, é uma transação e recusa estado preexistente incompatível. A escrita delegada recusa conexões que possam registrar o token. A V006 recusa quando faltam seus pré-requisitos, mas deixar de reaplicar o bootstrap em banco já preparado não implica falha detectável. A coerência de `idp.runtime_login` no bootstrap, na conexão de migração e na matriz é parte da [sequência V036](docs/validacao-operacional.md#sequência-de-mudança-v036), obrigatória por revisão e também para atualizar banco existente.

Cada conexão JDBC aceita parâmetros PostgreSQL na URL. Para TLS de produção, use `sslmode=verify-full` e `sslrootcert` apontando a CA montada no processo; configure hostname correspondente ao certificado. Segredos devem ser referências a variáveis no ambiente de execução. Rotacione as credenciais de cada papel e reinicie os processos que usam a referência.

Variáveis de runtime:

| Nome | Tipo | Obrigatória | Uso |
| --- | --- | --- | --- |
| `IDP_RUNTIME_DATABASE_URL` | URL JDBC | sim | web e readiness |
| `IDP_RUNTIME_DATABASE_USER` | referência de segredo | sim | role runtime |
| `IDP_RUNTIME_DATABASE_PASSWORD` | referência de segredo | sim | role runtime |
| `IDP_ASSERTION_DATABASE_USER` | referência de segredo | não | liga a [autenticação por chave](docs/gestao-servico.md#autenticação-por-chave); login dedicado, diferente do runtime |
| `IDP_ASSERTION_DATABASE_PASSWORD` | referência de segredo | com o usuário | login emissor |
| `IDP_ASSERTION_DATABASE_URL` | URL JDBC | não | se existir, igual à URL do runtime |
| `IDP_MFA_DATABASE_USER` | referência de segredo | não | liga o [segundo fator](docs/segundo-fator.md), sempre com as outras duas `IDP_MFA_*`; login dedicado, diferente do runtime, do emissor e do operador |
| `IDP_MFA_DATABASE_PASSWORD` | referência de segredo | com o usuário | login do verificador, que usa a URL do runtime |
| `IDP_MFA_ENCRYPTION_KEY` | referência de segredo | com o usuário | Base64 canônico de 32 bytes, chave dedicada e igual em todas as réplicas |
| `IDP_ADMIN_DATABASE_URL` | URL JDBC | para CLI/admin | realm e provisionamento |
| `IDP_ADMIN_DATABASE_USER` | referência de segredo | para CLI/admin | role administrativa |
| `IDP_ADMIN_DATABASE_PASSWORD` | referência de segredo | para CLI/admin | role administrativa |
| `IDP_MIGRATION_DATABASE_URL` | URL JDBC | para migrate | endpoint writer |
| `IDP_MIGRATION_DATABASE_USER` | referência de segredo | para migrate | role DDL restrita |
| `IDP_MIGRATION_DATABASE_PASSWORD` | referência de segredo | para migrate | role DDL restrita |
| `IDP_PUBLIC_ORIGIN` | origem canônica | sim para serve | compara scheme, host e porta efetiva; ativa Secure quando scheme é HTTPS, sem distinção de caixa |
| `IDP_LOGOUT_PROOF_KEY` | referência de segredo | não | liga o [logout iniciado pela aplicação](docs/oauth-logout.md#ligar); igual em todas as réplicas |
| `IDP_HTTP_HOST` | endereço | não, padrão `127.0.0.1` | bind HTTP |
| `IDP_HTTP_PORT` | inteiro | não, padrão `8080` | porta HTTP |

`IDP_DATABASE_URL` é aceito como fallback da URL quando a URL por papel não está definida. Usuário e senha são sempre específicos por papel; não há fallback de credenciais genéricas. As três conexões fixam `search_path=public`, mesmo se a URL declarar `currentSchema` diferente. Testes exigem URLs explícitas por papel e credenciais sintéticas distintas; qualquer URL conflitante é recusada antes de abrir conexão.

## Migrar, gerir e executar

Com as variáveis de migration:

```sh
clojure -M -m poc-idp.cli migrate
```

Com as variáveis administrativas:

```sh
clojure -M -m poc-idp.cli realm create 'Organização A'
clojure -M -m poc-idp.cli realm list
clojure -M -m poc-idp.cli realm get '<uuid>'
clojure -M -m poc-idp.cli realm rename '<uuid>' 'Nome atualizado'
clojure -M -m poc-idp.cli realm deactivate '<uuid>'
clojure -M -m poc-idp.cli realm activate '<uuid>'
clojure -M -m poc-idp.cli user provision '<uuid>' 'pessoa@example.test'
clojure -M -m poc-idp.cli user list '<uuid>'
clojure -M -m poc-idp.cli user get '<uuid>' 'pessoa@example.test'
clojure -M -m poc-idp.cli user suspend '<uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli user reactivate '<uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli user grant-admin '<uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli user revoke-admin '<uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli user events '<uuid>'
clojure -M -m poc-idp.cli user event '<uuid>' '<event-uuid>'
clojure -M -m poc-idp.cli mfa authorize '<uuid>' '<user-uuid>' enrollment '<arquivo-novo>'
clojure -M -m poc-idp.cli mfa policy realm '<uuid>' require
clojure -M -m poc-idp.cli mfa policy installation '<installation-uuid>' require
clojure -M -m poc-idp.cli mfa policy client '<client-uuid>' require
clojure -M -m poc-idp.cli mfa policy rename_realm '<realm-master-uuid>' require
clojure -M -m poc-idp.cli app create '<uuid>' 'Portal' '<user-uuid>'
clojure -M -m poc-idp.cli app get '<uuid>' '<app-uuid>'
clojure -M -m poc-idp.cli client create '<uuid>' '<app-uuid>' 'https://app.example.test/callback'
clojure -M -m poc-idp.cli client get '<uuid>' '<app-uuid>' '<client-uuid>'
clojure -M -m poc-idp.cli access grant '<uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli access get '<uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli access revoke '<uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli access invite '<uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli delivery list '<uuid>'
clojure -M -m poc-idp.cli delivery retry '<uuid>' '<delivery-uuid>'
clojure -M -m poc-idp.cli mailer run
```

**Troca de nome do realm.** `realm rename <uuid> <nome>` exige o UUID completo, com os 36 caracteres e em maiúsculas ou minúsculas. Formas abreviadas como `1-1-1-1-1`, antes completadas com zeros, agora são recusadas com `invalid_uuid` antes de abrir conexão; os demais comandos não mudaram. Cada execução emite uma única linha de resultado: `command_complete`, com `ok=true`, na saída padrão, ou `command_failed`, com `ok=false`, em stderr. Se o fechamento do pool falhar, o resultado se mantém e sai também em stderr o aviso `pool_close_failed`, sem `ok` e com correlação própria; o mesmo vale para `mfa`. Numa falha, selecione a única linha `command_failed` com `ok=false`: a `correlation` dela, quando a chamada ao banco foi tentada, é a da operação, e a do aviso não é. Uma falha de banco depois da chamada, como `database_unavailable`, deixa o resultado incerto, e o comando não repete: antes de decidir de novo, confira o nome atual com `realm get` e procure a `correlation` da falha na trilha de auditoria.

Aplicações e responsável: [docs/app01-aplicacoes.md](docs/app01-aplicacoes.md). Cliente público e URI: [docs/app03-clientes.md](docs/app03-clientes.md). Cliente confidencial e credenciais (V020): [comandos do operador](docs/oauth-credenciais-cli.md) e [banco](docs/oauth-confidencial.md); a troca, com `client_secret_basic`, está no [endpoint de token](docs/oauth-token.md). Para credenciais de introspecção por API (V023), há a [gestão pela CLI](docs/oauth-introspeccao-credenciais.md), com cadastro, listagem e retirada. A API consulta o IdP com elas pela [rota de introspecção](docs/oauth-introspeccao.md) (V024). Acesso de conta a aplicação: [docs/acesso-direto.md](docs/acesso-direto.md). APIs do realm, audiências e escopos permitidos por cliente (V015), e a leitura deles para o pedido de autorização (V016): [docs/recursos-e-escopos.md](docs/recursos-e-escopos.md). Convite e aceite pelo destinatário (V010) e entrega ao coletor local (V013): [docs/convite.md](docs/convite.md). Troca da própria senha (V011): [docs/troca-de-senha.md](docs/troca-de-senha.md). Recuperação de senha por e-mail ao coletor local (V014): [docs/recuperacao-de-senha.md](docs/recuperacao-de-senha.md). Encerramento de todas as sessões do titular (V012): [docs/ses-03.md](docs/ses-03.md).

**Segundo fator (TOTP).** O operador emite a autorização com `mfa authorize` (`enrollment` para conta sem fator, `replacement` para conta com fator), e o titular inscreve, substitui ou recupera o fator em `/realms/<realm>/mfa`. A rota só existe com o verificador configurado e `IDP_PUBLIC_ORIGIN` HTTPS. Ver os guias do [segundo fator](docs/segundo-fator.md) e da [inscrição pelo titular](docs/inscricao-mfa.md).

**Política de login.** `mfa policy <realm|master|installation|application|client|rename_realm> <uuid> <require|relax>` liga ou desliga uma política. Nos cinco primeiros escopos, é a exigência de segundo fator. `realm` recebe o UUID do realm; `master` e `installation` recebem o da instalação já inicializada e são regras independentes: `master` vale para o realm master, e `installation`, para todos os realms, inclusive os criados depois. `application` e `client` recebem o UUID do próprio alvo e valem só no uso humano OAuth: `application` alcança os clientes atuais e futuros dela; `client`, só o indicado. Elas não apagam sessões do realm, mas, ao passar a exigir, invalidam o que sessões só de senha deixaram pendente ou aprovado no alvo. As políticas vêm desativadas e se somam entre si e aos outros requisitos: `relax` desliga só a indicada, e conta com fator confirmado e titular do mandato seguem exigindo o segundo fator. Um `relax` bem-sucedido não garante login só com senha e não reativa sessões encerradas. Para exigir em `realm` ou `master`, é preciso haver conta ativa apta, com fator confirmado; no realm master, o titular ativo do mandato também precisa ter fator, inclusive quando o pedido é `realm` com o UUID dele. `application` e `client` pedem a mesma aptidão do realm do alvo, sem conferir quem tem acesso à aplicação. A saída informa se a regra mudou e quantas sessões foram removidas; `policy_required` descreve só a regra pedida. O comando depende da V032; o escopo `installation`, também da V033; `application` e `client`, da V035; `rename_realm`, da V036. Autoridade, efeitos, auditoria e recuo estão no guia da [política de login forte](docs/politica-login-forte.md).

**Login recente para renomear realm.** `rename_realm` recebe o UUID do realm de origem da master vigente, não o `master.id`. Ligada, a renomeação pela web passa a exigir, além de tudo o que já exige, sessão de segundo fator aberta há menos de 5 minutos. A regra vem desligada e não alcança a CLI `realm rename`. Antes de ativar, leia o [mandato da instalação](docs/mandato-instalacao.md#login-recente-v036).

Autorização com código e PKCE, só com `IDP_PUBLIC_ORIGIN` HTTPS: `GET /realms/<realm>/authorize`, login e decisão próprios, com SSO pela sessão do realm ([rotas, cookies, limites, recuperação e reversão](docs/oauth-intencao.md#rotas); [borda do pedido](docs/oauth-pedido.md); [resgate do código](docs/oauth-resgate.md); [concessões do titular](docs/oauth-concessoes.md#tela), com tela para listar e revogar). O consentimento avisa quando a política de [renovação do acesso](docs/oauth-renovacao.md) do vínculo está ligada.

**Emissão de tokens.** `POST /realms/<realm>/token` troca o código, com PKCE, por `access_token` (e `id_token` com `openid`) de 300 s; o [cliente confidencial](docs/oauth-confidencial.md) se autentica por `client_secret_basic`, e o público não se autentica. Com a política ligada e o consentimento dela, o confidencial recebe também um [refresh token](docs/oauth-renovacao.md). Mantenha a política desligada fora dos ensaios. A [descoberta e o JWKS](docs/oauth-descoberta.md) publicam as chaves públicas do realm.

**Introspecção.** `POST /realms/<realm>/introspect` diz à API, autenticada com a credencial da instância dela, se um access token continua valendo. Exige `IDP_PUBLIC_ORIGIN` HTTPS e a V024. Não exponha a rota sem as [condições do guia](docs/oauth-introspeccao.md#antes-de-expor), que incluem TLS verificado, limites de taxa e de tempo de leitura e cuidado com logs, inclusive no proxy.

**UserInfo.** `GET` e `POST /realms/<realm>/userinfo` devolvem só o `sub` de um access token emitido para essa finalidade. Exigem a V025 e a matriz. Antes de expor, cumpra as [condições do guia](docs/oauth-userinfo.md#transporte-e-limites): TLS verificado, nenhum registro do `Authorization`, inclusive no proxy, limite de taxa e prazo curto de leitura. Ver o [guia do UserInfo](docs/oauth-userinfo.md).

**Logout iniciado pela aplicação.** `/realms/<realm>/end-session` encerra, após confirmação, só o login único daquele navegador naquele realm, sem sair das aplicações nem voltar a elas. Só existe com `IDP_LOGOUT_PROOF_KEY`. Antes de expor: TLS verificado, limite de taxa e nenhum registro de query, corpo nem cookies, no proxy ou na aplicação ([limites](docs/oauth-logout.md#limites)). Ver o [guia do logout](docs/oauth-logout.md).

- **Configuração:** `IDP_PUBLIC_ORIGIN` HTTPS e `IDP_SIGNING_KEYS_DIR`, um diretório fora do repositório e da imagem com um `<uuid-do-realm>.jwks.json` por realm ([formato e rotação](docs/oauth-assinatura.md)). O IdP não gera chaves. Sem a variável, a troca responde 503 sem consumir o código e a leitura pública responde 404; declarada e inválida, o servidor não sobe. O esquema atual é o V036: use o bootstrap, o `migrate` e a matriz desta revisão, [nesta ordem](docs/oauth-userinfo.md#instalação-e-reaplicação). A subida não confere o esquema, e a falta do que uma rota usa só aparece na chamada dela. Quem vem da V021 segue também o [corte da V021 para a V022](docs/oauth-renovacao.md#corte-da-v021-para-a-v022), escrito antes das migrações seguintes.
- **Limites:** a descoberta anuncia o giro de refresh, a introspecção e o UserInfo, e o anúncio não dispensa [as condições de cada um](docs/oauth-descoberta.md#o-que-o-anúncio-não-dispensa). Sem revogação de JWT já emitido nem limite de taxa. Retirar uma chave de assinatura exposta não vale na hora para quem verifica com o JWKS em cache ([rotação](docs/oauth-assinatura.md#rotação)). Não é um provedor OpenID Connect certificado. CORS do token só para a origem da `redirect_uri` do cliente; um esquema de `Authorization` diferente de `Basic` e `Bearer` recebe 400. Sem prova em navegador, com TLS real ou com réplicas. Detalhes no [guia do token](docs/oauth-token.md).
- **Desligar:** remover `IDP_SIGNING_KEYS_DIR` e reiniciar; não há migração a reverter ([retirar o código](docs/oauth-token.md#desligar-e-retirar)).

O comando `realm create` retorna o UUID em `data.id`; use exatamente esse UUID na URL canônica `http://127.0.0.1:8080/realms/<data.id>/login`, substituindo `<data.id>` pelo valor JSON e configurando `IDP_PUBLIC_ORIGIN=http://127.0.0.1:8080`. A URL não usa o nome de exibição do realm.

Provisionamento pede senha e confirmação em terminal, sem eco e sem senha em argumento. Repetir o provisionamento do mesmo e-mail no realm devolve a conta existente sem alterar a senha. E-mail é normalizado para minúsculas e unicidade vale somente dentro do realm. O web é iniciado com `clojure -M -m poc-idp.cli serve`; só esse comando abre HTTP. A origem precisa ser explícita, por exemplo `IDP_PUBLIC_ORIGIN=http://127.0.0.1:8080`. HTTPS na origem ativa `Secure` nos cookies de sessão e CSRF, inclusive quando scheme está em caixa alta; portas HTTPS padrão explícitas e implícitas são equivalentes para Origin; o TLS deve terminar numa borda autorizada, ainda não definida.

A forma correta é `user provision <uuid> <email>`. `user x provision <uuid> <email>` é erro de uso, código de saída 2, antes de solicitar senha ou executar escrita. CLI, servidor e formulário aceitam o mesmo formato ASCII de e-mail, validado antes de persistir; espaços externos são removidos, o valor é normalizado para minúsculas, e endereços com local-part pontuado e domínio com pelo menos dois rótulos são aceitos. A validação do navegador é apenas feedback: o servidor e a CLI repetem a validação.

`user get` consulta por UUID estável ou e-mail dentro do realm; `user list` retorna contas e contagem filtradas pelo UUID do realm. Suspender/reativar aceita somente o UUID da conta e exige `idp_operator` verificado pelo PostgreSQL, inclusive para consultas e eventos. O runtime não recebe UPDATE de conta nem acesso aos eventos. A migration V005 marca as contas existentes como ativas, cria `auth_epoch` por conta e concede ao papel de capacidade somente `UPDATE(active, auth_epoch)`, além de leitura/inserção na tabela de eventos; não altera e-mail ou hash de senha. A V006 revoga essa escrita direta: conta e auditoria passam a mudar somente pela função `idp_api.account_write`.

Suspender incrementa `auth_epoch` e remove as sessões da conta na mesma transação. Autenticação consulta estado e geração antes da verificação de senha; a emissão exige que a geração ainda corresponda sob o mesmo advisory lock de realm usado pela suspensão e reativação. Assim, autenticação iniciada antes da suspensão não pode emitir sessão depois de uma reativação. Uma repetição na mesma situação registra evento `changed=false` sem incrementar a geração; uma reativação repetida após login preserva a sessão nova. O realm precisa estar ativo para suspender/reativar uma conta; `realm activate` continua sendo o caminho para reativar o próprio realm.

Cada mudança ou repetição grava um evento na mesma transação, com conta, realm, ação, resultado, quantidade de sessões removidas, horário e correlação. O JSON de sucesso só é emitido após o commit e retorna `event_id` e `correlation`; `user event` consulta a linha persistida. No envelope, só `user suspend`, `user reactivate`, `user grant-admin` e `user revoke-admin` repetem a correlação gravada. Cada consulta (`get`, `list`, `events`, `event`) recebe no envelope uma correlação própria, e `data.correlation` de um evento preserva a da escrita. `actor_role` é o papel SQL efetivo de quem chamou e `connection_role` é `session_user` do PostgreSQL; são papéis técnicos. Na ação delegada, `actor_user_id` identifica a conta que agiu; na do operador fica nulo. Falha na inserção do evento reverte também o estado e a revogação de sessões.

Depois de V005, uma versão anterior do aplicativo ignora a nova suspensão: ela não filtra `realm_users.active` ao autenticar ou validar sessão e pode voltar a emitir sessão para a conta. Faça a migração e atualize todos os processos web e CLI antes de oferecer suspensão. Não reative uma conta suspensa nem volte a um binário incompatível para contornar a transição. Preserve suspensões e revogações durante a recuperação com uma versão compatível e plano ensaiado.

O runtime tem pool Hikari de até 4 conexões por processo, timeout de aquisição de 3 s e Jetty com até 16 threads. CLI/admin e migration têm pool de uma conexão por processo. O Argon2id usa 3 iterações, 64 MiB e paralelismo 1, com até 2 hashes simultâneos por JVM. O contador de tentativa limita 5 tentativas por realm/e-mail por janela de 15 minutos no PostgreSQL. Hash caro acontece fora de transação e sem conexão ocupada. Não foram medidos throughput, espera de pool ou carga.

Sucesso e erro da CLI são uma linha JSON com timestamp, nível, origem, evento, correlação e `ok`; o resultado fica em `data`, ou o erro em `error.code`/`error.message`. Códigos de saída: 2 uso, 3 entrada, 4 realm ausente/inativo e 5 configuração/banco. O contrato JSON publicado mantém literalmente `database_tls_error`, `database_access_policy_error` e `database_unavailable`; keywords Clojure como `:database-tls` e `:database-access-policy` são nomes internos. HTTP registra uma linha JSON por requisição com status, correlação e indicadores booleanos de origem/CSRF, sem caminho, corpo, e-mail, senha, token ou cookie. Os handlers JUL ficam desativados para evitar que pgJDBC escreva linhas fora do formato; eventos da aplicação continuam via `log-json!`. Duração, saturação de pool, métricas e contexto W3C não estão implementados.

## Administrador delegado do realm (V006)

Um papel fixo por vínculo (realm, conta), dado e retirado somente pelo operador. Com a sessão opaca do próprio IdP, o administrador usa, no seu realm e apenas sobre contas comuns:

| Rota | Efeito |
| --- | --- |
| `GET /realms/<realm>/admin/users?q=&limit=&offset=` | lista e pesquisa, ordem `created_at, id`, página de 20 (teto 100) e `total` |
| `GET /realms/<realm>/admin/users/<conta>` | consulta |
| `POST /realms/<realm>/admin/users/<conta>/suspend` \| `reactivate` | exige `Origin` e o cabeçalho `x-csrf-token` igual ao cookie CSRF do realm |

Conta ausente, de outro realm ou administrativa responde o mesmo `404`. Suspensão feita ou confirmada pelo operador só o operador desfaz. Consulte o [guia de delegação](docs/v006-delegacao.md) para as regras, a ordem de implantação, a reversão e os limites.

## Imagem OCI local

Construção e referência local:

```sh
docker build -t poc-clojure-idp:local .
docker image inspect poc-clojure-idp:local --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Size}}'
```

A imagem usa Clojure CLI com JDK 21, UID/GID 10001, sem shell de login; a entrada copia a aplicação para `/tmp/poc-idp-runtime` e usa `exec`, preservando sinais para a JVM. JNA e Argon2 são extraídos durante o build para `/opt/poc-idp/native`, em camada somente leitura, e os caminhos são passados como opções `-J-D` da JVM sem mensagem de inicialização não JSON; isso mantém `/tmp` `noexec` sem extração de biblioteca executável no runtime. Direcione a imagem para o mesmo comando do host: `docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --memory=512m --cpus=1 poc-clojure-idp:local serve`; troque `serve` por `migrate`, `realm ...` ou `user provision ...` para as tarefas correspondentes. Monte variáveis e CA como referências no runtime. A CLI se conecta diretamente ao PostgreSQL e precisa da permissão da função escolhida; ela não chama interface privada e não usa token Kubernetes.

Para identificar a revisão, execute `git rev-parse HEAD` e confira as alterações locais com `git status --short` na raiz deste repositório. O Dockerfile fixa a imagem de construção por digest.

## Teste automatizado descartável

Para criar e descartar automaticamente um PostgreSQL local exclusivo, execute:

```sh
test/e2e/run-local.sh
```

O script cria um diretório temporário próprio, PostgreSQL local `poc_idp_local_test` e Chromium headless com contexto descartável, removendo apenas recursos próprios no encerramento. `create-roles.sql` declara três logins (`idp_migrator`, `idp_admin` e `idp_runtime`) e `idp_operator NOLOGIN`; o bootstrap acrescenta capacidades separadas. Antes de migrar, injeta URL de runtime conflitante e exige saída 1 com o motivo `:conflicting-role-database-url`; em seguida verifica que `public` continua sem tabelas. Esse preflight não observa tentativas de conexão nem mudanças gerais no catálogo. O runner de unidade `clojure -M:test` não lê configuração de banco e não migra.

A leitura de `run-local.sh` mostra que ele chama o `migrate` da árvore duas vezes em paralelo e duas vezes em série. A suíte Clojure separada usa PostgreSQL descartável com Testcontainers para casos SQL próprios, como expiração de sessão, FK composta entre realms e disputa entre leitura e desativação. A jornada Chromium usa o mesmo e-mail em realms distintos, cookies por realm, Origin, logout local, desativação/reativação e reinício; a jornada TTY verifica provisionamento sintético sem eco, senha vazia e sintaxe inválida. A existência dessas chamadas no script não comprova aqui uma execução bem-sucedida nem o mecanismo do advisory lock. Referências antigas a V001–V004 e V003/V004 descrevem recortes históricos. O catálogo atual está em `src/poc_idp/migrations.clj` até V036, com pré-condições e efeitos próprios por migração. O E2E da imagem tem fluxo diferente e não cobre logout nem reinício. Veja o [guia operacional](docs/validacao-operacional.md) para escopos e limites.

Para testar a imagem reconstruída com root filesystem somente leitura e `/tmp` `noexec`:

```sh
test/e2e/run-image-local.sh
```

Esse roteiro reconstrói e etiqueta uma imagem `linux/arm64`, usa PostgreSQL `17.6-alpine` em rede Docker interna sem porta publicada, executa migrate, cria realm, provisiona em pseudo-terminal e testa login e sessão HTTP. Ele não testa logout nem reinício do web. Não trate a imagem reconstruída pelo roteiro como a imagem de uma revisão já identificada.

Consulte os guias de [validação operacional](docs/validacao-operacional.md) e [testes entre duas réplicas](docs/replicas-validacao.md). Guarde os resultados locais em `.local/`, fora do Git e do contexto de construção da imagem.

## Operação local por unidade

| Unidade | Escala horizontal | Estado e concorrência | Sobreposição |
| --- | --- | --- | --- |
| Web/IdP | não para este perfil. Operar com uma réplica | sessões no PostgreSQL, Argon2 e limite de tentativas; uma JVM validada contra corrida local | parar completamente a instância anterior antes de iniciar a substituta, com indisponibilidade prevista. Sobreposição exige validar chaves, limites e concorrência entre réplicas/revisões |
| Migration | não; serial | catálogo V001–V036; há chamadas paralelas e reaplicações no script E2E, sem prova isolada do mecanismo de lock nem garantia geral de recuperação | uma execução por instalação; siga o [roteiro operacional](docs/validacao-operacional.md) |
| Administração/provisionamento | não; serial recomendado | acesso direto ao banco; provisionamento idempotente por realm/e-mail | uma execução por operador |

Saúde: pelo código, `GET /api/health/live` responde `200` com `{"status":"live"}` sem consultar SQL. `GET /api/health/ready` responde `200` com `{"status":"ready"}` se não está drenando e `db/ready?` passa; responde `503` com `{"status":"draining"}` durante a drenagem ou `{"status":"unready"}` quando a checagem falha. `ready` não certifica que todo o esquema até V036 está aplicado nem a disponibilidade contínua dos pools opcionais. Esses endpoints não provam roteamento externo, origem HTTPS, TLS, chaves JWKS nem cada jornada. Os ensaios locais históricos observaram recuperação de `ready` quando SQL retorna num processo já iniciado, encerramento por Hikari na partida indisponível (código 5), espera progressiva do supervisor de 1, 2, 4 e 8 segundos e drenagem local de `SIGTERM` até 5 segundos, com saída até 8; isso não é garantia de capacidade ou comportamento em outro ambiente. O [guia de validação operacional](docs/validacao-operacional.md) distingue esses sinais do que os ensaios cobrem. As referências históricas a reversão de aplicação após V003/V004 não cobrem o catálogo atual. Migrações têm efeitos próprios; não presuma que todas sejam aditivas, que repetir `migrate` recupere dados ou que o recuo de binário/esquema seja automático. Consulte o guia da migração correspondente antes de qualquer mudança.

## Delimitação

A interface de login identifica claramente o realm pelo UUID na URL e mostra seu nome. Realm desconhecido falha sem fallback; inativos bloqueiam login e a administração pode reativar. Cookie é opaco, escopado por caminho/realm, HttpOnly, SameSite=Lax e Secure quando a origem canônica é HTTPS. Login/logout exigem Origin com mesmo scheme, host e porta efetiva da origem configurada, além de token CSRF de dupla submissão; diferenças de caixa em scheme/host e porta padrão explícita/implícita são aceitas, enquanto outra origem é recusada. Um script local mínimo envia os formulários no mesmo origin para que o navegador inclua Origin, sem adicionar uma etapa de build de frontend. Sessões persistem fora da JVM, expiram após 30 min de inatividade ou 8 h absolutas e são revogadas ao sair/desativar. Sessões anteriores à desativação não voltam após reativação; a geração também bloqueia emissão atrasada de login. Não há Svelte.

## Contratos Smithy e SDK

A [gestão de serviço](docs/gestao-servico.md) usa `client_credentials` e permissões por operação em uma única aplicação. O contrato Smithy cobre a listagem administrativa de usuários e as dez operações de gestão delegada. Veja as [convenções de consumo](contracts/CONVENCOES.md), as [demos de Web, SSO, API, administração e serviço](demos/README.md) e a [comparação OIDC da linha de base 2.1.1](docs/oidc-comparacao.md).

O [mandato da instalação e seus comandos locais](docs/mandato-instalacao.md) descrevem a autoridade administrativa separada do realm.

Para validar o modelo, comparar gerações e compilar/importar o consumidor, use o [comando único de aptidão](docs/aptidao-clojure.md#verificação-do-contrato-smithy). A chamada contra o IdP é uma [prova HTTP separada](contracts/prova-http/README.md).

## Regressão Clojure

As versões do Clojure e das ferramentas de desenvolvimento estão em [deps.edn](deps.edn). Consulte as [verificações de arquitetura](docs/aptidao-clojure.md) para interpretar os resultados e executar os autocontroles.

Para carregar um namespace sem acionar `main-opts` de um alias, use o classpath base, por exemplo `clojure -M -e '(require (quote poc-idp.server.token-endpoint))'`. Não combine `-e` ou `-i` com `-M:test-integration`: esse alias define um runner em `main-opts` e pode iniciar a integração durante a carga. Ao acrescentar um seletor de integração, adicione somente seu ramo adiado em `select-suite`; mantenha `[]` como a suíte integral e deixe `test/architecture/aptidao.clj` conferir esse ramo.

Execute cada comando de forma independente, em zsh normal:

```sh
bash scripts/aptidao.sh
clojure -M:lint --lint src test
clojure -M:fmt check src test
clojure -M:test
clojure -M:test-integration
```

Para corrigir formatação detectada, use `clojure -M:fmt fix src test` e rode novamente lint, fmt e as duas suítes separadamente. A unidade roda sem banco e sem Docker. A integração inicia PostgreSQL 17.6 descartável por Testcontainers e exercita papéis de migration, administração, runtime, operador e uma role de teste com grants sobrepostos sem membership; encerra os recursos do contêiner no encerramento. Hikari limita aquisição a 3 s. Somente runtime impõe `lock_timeout=2s` e `statement_timeout=5s`, também após opções JDBC conflitantes; migration e admin preservam os padrões PostgreSQL de papel/banco. As três conexões principais fixam `search_path=public`, mesmo com `currentSchema=shadow`. Argon2 aceita até duas operações em paralelo e espera no máximo 250 ms por vaga; requisições acima de 8.192 bytes retornam 413 antes do parser de formulário. Se Docker não estiver acessível, a JVM falha com código diferente de zero; não há fallback para banco local.

A regressão de upgrade e a prova de timeout usam bancos distintos dentro do mesmo PostgreSQL descartável, portanto podem rodar em ambas as ordens; `clojure -M:test-integration --upgrade-tests-reversed` exercita a ordem inversa. A regressão SQL separada prepara dados incompatíveis sob V003, comprova que V004 falha especificamente pela FK composta (SQLSTATE `23503`), preserva a linha e não deixa nenhuma das constraints parciais, remove somente a linha sintética e reaplica as migrations. Readiness retorna 503 no esquema V003 e 200 depois de V004 validada; relações homônimas em outro schema não alteram a checagem. As suítes são separadas da jornada Chromium/TTY/drenagem, cuja execução usa `bash test/e2e/run-local.sh`.
