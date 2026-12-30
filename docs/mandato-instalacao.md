# Mandato da instalação

O mandato identifica uma instalação por UUID imutável, sem relação com nome do realm, primeira conta ou acesso a uma aplicação. O console usa aplicação dedicada, client cadastrado e callback exato. A gestão dessa aplicação não deve ser delegada a serviços da V026.

Antes de inicializar, o operador prepara um realm dedicado, a aplicação, o client, a callback HTTPS e um vínculo vigente entre conta ativa e aplicação. A conta não pode ter mandato de administrador local. Esses cadastros não criam autoridade de instalação.

Os comandos administrativos usam conexão autenticada como membro de `idp_operator` e exigem que o papel efetivo também tenha `USAGE`:

```sh
clojure -M -m poc-idp.cli master initialize <realm-uuid> <console-app-uuid> <client-uuid> <callback-exato> <user-uuid>
clojure -M -m poc-idp.cli master revoke <master-uuid>
clojure -M -m poc-idp.cli master recover <master-uuid> <user-uuid>
```

A migração verifica realm e conta ativos, ausência de mandato local, vínculo efetivo, client disponível e correspondência exata de realm, aplicação, client e callback. `initialize` cria o único master e invalida as sessões e a geração de autenticação do titular. `revoke` retira o titular. `recover` só aceita conta ativa do mesmo realm com vínculo vigente e sem mandato local. Ambas revalidam sob as travas da instalação e do realm. A política implementada recusa uma recuperação quando a retirada do vínculo obtém primeiro a trava do realm.

As transições registram ator SQL, conexão, alvo, resultado, correlação e horário em `idp_installation.events`. A função administrativa exige `READ COMMITTED`, vínculo da conexão com `idp_operator` e `USAGE` efetivo do papel. O operador mantém consulta ao titular. A administração delegada deve ocultá-lo na pesquisa, total, página e detalhe, e trata ações delegadas sobre ele como conta ausente. A recusa não altera `user_admin_events`.

O DBA cria `idp_installation` no bootstrap antes da primeira migração, com dono `idp_migrator` e sem concessão a `PUBLIC`. A V028 verifica dono, ACL e propriedade de objetos antes de instalar funções. O migrador não recebe `CREATE` no banco. O runtime configurado recebe apenas `USAGE` no schema e execução do predicado booleano de titularidade. Ele não recebe leitura das tabelas de mandato ou auditoria, callback, nem poder de transição. A função de transição fica disponível ao operador SQL.

Antes de inicializar a master, retire da composição de runtime qualquer leitor antigo que consulte diretamente `realm_users` para listar ou detalhar contas sem aplicar o predicado de titularidade. A migração protege a delegação usada por `managed-accounts` e `account_write`, mas não consegue neutralizar uma leitura direta existente fora desses caminhos. O operador SQL conserva a consulta administrativa prevista.

## Renomear outro realm pela web (V034)

`initialize`, `revoke` e `recover` continuam só na CLI. Pela web, o titular exerce o mandato trocando o nome de outro realm:

```text
POST /realms/<master-uuid>/installation/realms/<alvo-uuid>/rename
{"name": "Nome novo"}
```

A rota só aceita `POST` e exige origem pública HTTPS; fora disso responde `404`. Os dois UUIDs vão completos, em minúsculas, e precisam ser distintos: por aqui o master não renomeia a si mesmo. Antes de consultar o banco, o pedido precisa de um único cabeçalho `Cookie`, com um único cookie de sessão `idp_session_<master-uuid>` e um único cookie de CSRF `idp_csrf_<master-uuid>`, um único `Origin`, igual à origem pública, um único `X-CSRF-Token`, igual ao valor do cookie de CSRF, e nenhum `Authorization`. O token CSRF é conferido só entre o cabeçalho e o cookie: o banco não o guarda nem o liga à sessão. Sem o cookie de sessão ou o token CSRF, a resposta é `403`, não `401`.

O `Content-Type`, único, é `application/json`, com `charset=utf-8` opcional, e a query string é recusada. O corpo inteiro tem até 2048 bytes em UTF-8, contando espaços e escapes, e é um objeto só com o campo `name`. O nome, depois de decodificado, tem de 1 a 120 escalares Unicode, não é só de espaços, não tem controles nem surrogate sem par, e não é normalizado.

A cada pedido o banco relê a autoridade: sessão dentro dos dois prazos, realm e conta ativos, conta titular do mandato, segundo fator da sessão igual ao fator atual da conta e console com client ativo, callback exato e vínculo vigente. O console é condição de acesso, não origem da sessão: o pedido não exige nem registra login nele. Também não se exige MFA recente. A rota não cria, renova nem apaga cookie.

| Resposta | Significado |
| --- | --- |
| `200 {"changed": true}` ou `false` | autorizado; `false` quando o nome já era esse |
| `400 invalid_request` | UUID, query string, tipo, corpo ou nome inválido |
| `401 unauthenticated` | sessão da master inválida ou vencida |
| `403 request_rejected` ou `forbidden` | guarda do pedido ou falta de autoridade, sem revelar se o alvo existe |
| `404 not_found` | alvo ausente, informado só depois da autorização |
| `503 unavailable` | falha; o resultado é incerto |

### Trilha e resultado incerto

Toda tentativa autorizada grava uma linha em `idp_installation.realm_rename_events`, inclusive com nome igual ou alvo ausente. Recusas de sessão, autoridade ou entrada não gravam. A linha traz ator, papel SQL, conexão, alvo, resultado, `changed`, correlação e horário, sem o nome. O `idp_operator` consulta.

Na web, o servidor gera a correlação e a devolve em `x-correlation-id`; a enviada pelo cliente é ignorada. Trate-a como opcional na consulta, porque quem perdeu a resposta não a tem. Um `503`, uma queda de rede ou a resposta perdida não dizem se a troca foi confirmada. Não há repetição automática. Antes de decidir por um novo pedido, confira o nome atual com `realm get` e consulte a trilha por ator, alvo e intervalo:

```sql
SELECT id, result, changed, correlation, occurred_at
  FROM idp_installation.realm_rename_events
 WHERE actor_realm_id = '<master-uuid>' AND actor_user_id = '<user-uuid>'
   AND target_realm_id = '<alvo-uuid>'
   AND occurred_at >= '<início>' AND occurred_at < '<fim>'
 ORDER BY occurred_at, id;
```

A falta de linha não distingue recusa, falha antes do commit e pedido ainda em andamento. Sem a correlação, tentativas iguais no mesmo intervalo também não se distinguem.

### CLI do `idp_admin`

`realm rename` é outro caminho: usa a conexão de `idp_admin` e chama `idp_installation.rename_realm`, sem sessão nem mandato. Vale também para o realm master e antes da inicialização, e mantém o contrato de nome anterior, sem o teto de 120 nem a recusa de controles. Grava na mesma trilha com `actor_user_id` nulo; consulte por `connection_role`, alvo e intervalo. Os comandos estão no [README](../README.md#migrar-gerir-e-executar).

### Implantação

A V034, a CLI e a matriz `test/fixtures/grants.sql` saem juntas; a rota web vem na mesma revisão. Valem os pré-requisitos acima, com os papéis e o bootstrap da API já exigidos. Mandato e fator do titular são necessários para usar a rota, não para migrar. Siga a [ordem de implantação](oauth-intencao.md#implantação-e-reversão), com todas as etapas da mesma revisão: o DBA aplica o bootstrap; o `migrate` usa a conexão de migração, não a credencial do runtime, com [`idp.runtime_login`](convite.md#banco) configurado para o login do runtime, o mesmo informado ao bootstrap; o DBA aplica a matriz adaptada a esse login; e só então sobem os binários compatíveis. Na revisão da V034, ela era a única migração nova. A atual vai até a V035, na mesma ordem, e a [política por aplicação ou cliente](politica-login-forte.md#v035-e-transição) só se ativa depois da transição.

A V034 concede a renomeação web ao login de runtime configurado. Na conversão, só o `idp_admin` que tinha `UPDATE` direto de tabela em `public.realms`, concedido a ele próprio, sem contar `PUBLIC`, herança ou coluna, passa a ter `UPDATE` apenas de `active` e `session_epoch` e o `EXECUTE` da função da CLI. Sem essa concessão a migração não lhe dá nada; em base nova quem provisiona é a matriz.

Depois, a migração e a matriz conferem a escrita que restou. São examinados o `idp_admin` e cada login associado a ele: não superusuário, diferente de `idp_migrator`, membro de `idp_admin` e capaz de assumir, ele mesmo incluído, um papel que herda os direitos de `idp_admin`. Para esses, basta que algum papel assumível por `SET ROLE`, mesmo outro, sem relação com `idp_admin`, possa escrever `display_name` (por tabela, coluna, `PUBLIC` ou herança) para haver recusa com `42501`. A concessão feita a terceiros não é revogada: o DBA a retira e repete o passo.

A CLI anterior escreve o nome direto na tabela. Depois do corte, espera-se que o `realm rename` dela falhe por permissão: não a mantenha como caminho alternativo.

### Troca do login do runtime

O login novo é o do runtime, informado em `idp.runtime_login`, e não a credencial de migração: o bootstrap e a matriz são do DBA, e o `migrate` usa a conexão de migração. A configuração segue o que já vale para [`idp.runtime_login` e a adaptação da matriz](convite.md#banco), que passa a nomear o login novo. Com o web parado e antes dos procedimentos com o novo runtime configurado, o DBA retira manualmente também estas permissões do login anterior, a da renomeação e a da V2 do login OAuth (V035). Cada retirada e cada verificação abaixo valem só se a função existir: na V034, a V2 ainda não existe.

```sql
REVOKE EXECUTE ON FUNCTION idp_api.rename_realm(uuid, uuid, text, text, uuid) FROM <login-anterior>;
REVOKE EXECUTE ON FUNCTION idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea) FROM <login-anterior>;
```

Depois do `migrate` e da matriz adaptada, a consulta da ACL direta abaixo deve devolver uma única linha, com o login configurado e sem repasse:

```sql
SELECT coalesce(r.rolname, 'PUBLIC') AS login, a.is_grantable
  FROM pg_proc p
 CROSS JOIN LATERAL aclexplode(p.proacl) a
  LEFT JOIN pg_roles r ON r.oid = a.grantee
 WHERE p.oid = 'idp_api.rename_realm(uuid, uuid, text, text, uuid)'::regprocedure
   AND a.grantee <> p.proowner;
```

Repita com `'idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)'::regprocedure`, com o mesmo resultado esperado. A consulta mostra só as concessões diretas na função, não quem a alcança por herança ou `SET ROLE`.

Os dois `REVOKE` são adicionais: o login anterior também precisa perder o alcance direto e indireto das demais funções exclusivas do runtime, inclusive a V1 da reserva de login, que entre os consumidores fica só com o login de runtime configurado. A conferência da V006 recusa o alcance que sobrar nas funções que ela confere. Esses `REVOKE` não removem o login anterior, e a troca não pede concessão além das que os guias já descrevem.

### Recuo

O recuo de binário não foi demonstrado. O previsto, com a V034 aplicada, é voltar só os binários e preservar esquema, trilha e matriz. Não rode bootstrap, `migrate` nem matriz de revisão anterior. Em especial, nunca reaplique um `grants.sql` antigo nem devolva à mão o `UPDATE` de tabela em `realms`: a matriz é executada à parte do `migrate` (como em `scripts/ops-check.sh`), e a versão antiga reabriria a escrita do nome sem trilha. Com binários anteriores, considere a renomeação indisponível e não execute a CLI antiga. Com a V035 aplicada, valem também as condições da [implantação do OAuth](oauth-intencao.md#implantação-e-reversão): não há recuo de esquema nem de matriz, e nenhum servidor anterior é dado como compatível.

## Verificação e composição

O catálogo aplica V026 a V035 em ordem: a V027 antes da V028 e a V029 depois dela. A V029 instala o esquema do fator e a V032 passa a exigir sessão forte do titular vigente do mandato. A V033 serializa criações de realm com a inicialização da master e amplia a política de login ao escopo installation. As transições do mandato não exigem que o alvo já tenha fator: o operador autoriza a primeira inscrição do titular depois delas. A V034 acrescenta a trilha e as duas funções de renomeação, e a V035, a política por aplicação ou cliente, sem mudar o mandato. Pela web não há transição de mandato: a rota de renomear apenas o exerce.

### Verificações do produto

Rodam a partir da raiz do repositório, uma de cada vez. A unidade dispensa banco e Docker, e nela os testes da rota usam adaptador substituído e JDBC falso. A integração exige Docker e cria o próprio PostgreSQL descartável. A última linha é a lista integral, que inclui os três focais.

```sh
clojure -M:test
clojure -M:test-integration --installation-admin-tests
clojure -M:test-integration --installation-rename-tests
clojure -M:test-integration --v010-runtime-login-acl
clojure -M:test-integration
```

`--installation-admin-tests` cobre as transições do mandato: a autoridade para o mandato, a ocultação do titular na administração delegada, que grant repetido não promove, a preservação da conta de controle, a invalidação de sessões, a retirada de acesso que vence a recuperação concorrente e a reaplicação com master populado. Sobre a [política de login forte](politica-login-forte.md), verifica que o titular sem fator não abre sessão por senha nem permite endurecer, que ele pode se inscrever depois do mandato e entrar com segundo fator, que as políticas de realm e master se somam e que a perda da resposta depois do commit fica como resultado desconhecido, com um único evento.

Limites de `--installation-admin-tests`: a corrida cobre uma só ordem, a perda da resposta é simulada no próprio processo, sem queda de rede, não há rota HTTP para as transições do mandato e a renomeação fica de fora. A cobertura relacionada à V026 verifica apenas que cadastro ou grant não promovem uma conta sem inicialização explícita; não chama uma rota V026.

`--installation-rename-tests` chama em memória o handler da rota web, com PostgreSQL real, e confere a trilha; não abre HTTP nem TLS. Cobre acesso ao console retirado em disputa com o pedido, administrador local sem mandato, disputa com a função SQL da CLI, retirada do mandato e a recusa ao titular numa sessão só de senha. Essa sessão simula uma anterior à V032 e é inserida pela fixture: o teste confere a recusa da renomeação, não a emissão dela por um login. Não cobre o comando Clojure da CLI, a troca do login, a conversão do `idp_admin`, a corrida pelo alvo ausente nem o estouro dos prazos de trava.

`--v010-runtime-login-acl` cobre a troca do login. Nele, o superusuário da fixture retira as funções restritas do login anterior e concede à mão ao novo o `EXECUTE` de um conjunto delas, que inclui a assinatura web da renomeação. Depois, com o novo runtime configurado, o superusuário aplica o bootstrap e a matriz, e a conexão de migração executa o `migrate`. Na revisão da V034, a única chamada feita com a conexão do novo runtime era a `consume_oauth_login_attempt`. Para a renomeação, o teste verifica que o `EXECUTE` é preservado para o novo e está ausente para o anterior: não mostra revogação automática nem usa a função. Por preparar antes, também não isola a concessão feita pela V034. O mesmo teste mantém `idp_runtime` como papel preexistente do cluster e não prova que todos os grants legados permitem remover esse papel.

A matriz de privilégios efetivos, que inclui `rename_realm`, e a prontidão ficam em `delegation-test`, na lista integral e em `--ses03-tests`. A prontidão responde `503` enquanto o runtime tem `UPDATE` na coluna `display_name` e volta a `200` sem a concessão. Isso não comprova que a função de renomear existe: o `ready` não a confere.

A jornada das demos (`demos/smoke.sh`, com `--demo-tests`) também renomeia, pela SDK gerada, sobre TLS em loopback; o preparo está em [Demos locais do IdP](../demos/README.md#jornada-reproduzível).

Em PostgreSQL descartável, para a V034, passaram o teste de privilégios efetivos e prontidão de `delegation-test`, o de troca do login de `--v010-runtime-login-acl` e o de `--installation-rename-tests`. Cada resultado vale só para o que o respectivo teste confere; a lista integral e `--installation-admin-tests` ficam fora dessa evidência.

Também na V034, à parte, a prova local sobre HTTPS em loopback, também com PostgreSQL descartável, passou pelo seletor `--demo-tests`, com a renomeação pela SDK gerada: a conta titular do mandato, com sessão de segundo fator, foi autorizada; a conta comum foi recusada; e, em outro pedido do titular, o cliente descartou a resposta depois do `200`, uma perda simulada no próprio cliente. O handler deu uma resposta a cada pedido, a trilha ficou com dois eventos de alteração e a escrita cuja resposta se perdeu não foi repetida. Essa evidência não inclui a execução de `demos/smoke.sh`, navegador, implantação nem falha real de rede.

### Prova local de conversão, fora do produto

A conversão a partir da V033 foi provada em PostgreSQL descartável por um roteiro local que não faz parte do repositório: nenhum comando acima a reproduz. Cada caso usou uma base própria, criada com o bootstrap e o migrador da V033, sem mandato inicializado.

- na base da conversão, depois do `migrate` e da matriz da revisão da V034, o `UPDATE` direto do nome foi recusado, e a CLI nova, em processo próprio, trocou um nome e gravou o evento com a correlação da operação;
- em bases à parte, onde um papel paralelo, ou uma associação por papel intermediário, mantinha a escrita do nome, a migração recusou com `42501` e desfez a transação. No segundo caso, a matriz da V034 também recusou e desfez o que aplicava;
- na base convertida, já sem o `EXECUTE` das duas funções novas nos logins, o migrador da V033 foi recusado na fronteira da V006. A recusa preservou os objetos e privilégios conferidos, o nome e a trilha. Ela cita `rename_realm`, mas a fronteira antiga também estranha os privilégios novos, e não há causa única a atribuir.

### Sem demonstração

- reaplicar o bootstrap da revisão da V034 sobre uma base antiga, como pede a ordem de implantação: a prova de conversão manteve o bootstrap da V033;
- converter uma base com mandato já inicializado;
- servidor e CLI anteriores sobre a V034, logo o recuo de binário; não reaplique a matriz antiga;
- a rota web sobre base convertida e o HTTPS de uma implantação, com o proxy dela;
- a corrida pelo alvo ausente e o estouro dos prazos de trava.

A conferência de escrita também não examina associação só com `ADMIN OPTION`, escrita indireta por função `SECURITY DEFINER` nem concessões feitas depois.
