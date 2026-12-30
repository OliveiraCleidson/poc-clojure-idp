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
POST /realms/<realm-master-uuid>/installation/realms/<alvo-uuid>/rename
{"name": "Nome novo"}
```

A rota só aceita `POST` e exige origem pública HTTPS; fora disso responde `404`. `<realm-master-uuid>` é o UUID do realm de origem da master vigente, não o `master.id`. Os dois UUIDs vão completos, em minúsculas, e precisam ser distintos: por aqui o master não renomeia a si mesmo. Antes de consultar o banco, o pedido precisa de um único cabeçalho `Cookie`, com um único cookie de sessão `idp_session_<realm-master-uuid>` e um único cookie de CSRF `idp_csrf_<realm-master-uuid>`, um único `Origin`, igual à origem pública, um único `X-CSRF-Token`, igual ao valor do cookie de CSRF, e nenhum `Authorization`. O token CSRF é conferido só entre o cabeçalho e o cookie: o banco não o guarda nem o liga à sessão. Sem o cookie de sessão ou o token CSRF, a resposta é `403`, não `401`.

O `Content-Type`, único, é `application/json`, com `charset=utf-8` opcional, e a query string é recusada. O corpo inteiro tem até 2048 bytes em UTF-8, contando espaços e escapes, e é um objeto só com o campo `name`. O nome, depois de decodificado, tem de 1 a 120 escalares Unicode, não é só de espaços, não tem controles nem surrogate sem par, e não é normalizado.

A cada pedido o banco relê a autoridade: sessão dentro dos dois prazos, realm e conta ativos, conta titular do mandato, segundo fator da sessão igual ao fator atual da conta e console com client ativo, callback exato e vínculo vigente. O console é condição de acesso, não origem da sessão: o pedido não exige nem registra login nele. Por padrão, também não se exige MFA recente; a regra opcional de [login recente](#login-recente-v036) passa a exigir. A rota não cria, renova nem apaga cookie.

| Resposta | Significado |
| --- | --- |
| `200 {"changed": true}` ou `false` | autorizado; `false` quando o nome já era esse |
| `400 invalid_request` | UUID, query string, tipo, corpo ou nome inválido |
| `401 unauthenticated` | sessão da master inválida ou vencida |
| `403 request_rejected` ou `forbidden` | guarda do pedido ou falta de autoridade, sem revelar se o alvo existe |
| `403 reauthentication_required` | regra de [login recente](#login-recente-v036) ativa e sessão forte, com autoridade inteira, fora da janela |
| `404 not_found` | alvo ausente, informado só depois da autorização |
| `503 unavailable` | falha; o resultado é incerto |

### Login recente (V036)

A regra é opcional e vem desligada. O operador SQL a liga e desliga para o realm de origem da master vigente:

```sh
clojure -M -m poc-idp.cli mfa policy rename_realm '<realm-master-uuid>' require
clojure -M -m poc-idp.cli mfa policy rename_realm '<realm-master-uuid>' relax
```

O UUID é o do realm, não o `master.id`. Com a regra ligada, continua valendo tudo o que está acima, e a sessão forte apresentada precisa atender `created_at <= agora < created_at + 5 minutos`, pelo relógio do banco. Isso vale também para sessões abertas antes da regra. Não é proteção de uso único: a mesma sessão faz várias trocas dentro da janela, e o uso não a estende. Não há confirmação adicional por pedido.

Só quem tem sessão forte e autoridade inteira, mas está fora da janela, recebe `403` com `error.code` `reauthentication_required` e a correlação de sempre, com o alvo presente ou ausente. Não há troca nem evento. Sessão inválida ou vencida continua `401 unauthenticated`; falta de autoridade ou do fator atual, `403 forbidden`; a guarda do pedido, `403 request_rejected`. O banco confere antes das travas, depois delas e outra vez após a espera pela linha do alvo, então um pedido que começou dentro da janela pode ser recusado se ela vencer durante a espera.

#### Novo login

Para continuar, o titular faz um login comum no realm master, com senha e TOTP, e decide de novo se ainda quer a troca, conferindo o nome atual e o alvo. O `POST` recusado não é repetido: nada o reenvia sozinho, e o pedido seguinte, se houver, nasce da decisão nova.

- O TOTP precisa ser de um passo ainda não usado. Logo depois de outro login, espere o próximo código.
- O login emite um cookie de sessão novo. Crie de novo o cliente, SDK ou script, com os cookies atuais, de sessão e de CSRF. Atualizar o cookie fora dele não basta quando ele guardou os valores: o transporte das demos os copia e congela na criação ([`demos/sdk.ts`](../demos/sdk.ts)), e o cliente antigo continua sendo recusado.
- O login novo não encerra a sessão anterior. Sem uso, ela vence por inatividade (30 minutos), dentro do teto de 8 horas; o `logout-all` encerra todas.
- As cotas são as de qualquer login e são compartilhadas entre os logins da conta: 5 tentativas de senha por e-mail no realm e 5 desafios TOTP por fator a cada 15 minutos, contando os que deram certo. Logins repetidos podem esgotá-las e bloquear a entrada até o período passar.

A CLI `realm rename`, do `idp_admin`, é uma via separada e não passa por esta regra.

Sem verificador, fator utilizável ou cota, o novo login pode falhar. Uma sessão forte ainda recente, com a autoridade inteira, continua servindo. O `relax` retira só o limite de idade da sessão: não resolve a perda do fator, não revalida uma sessão inválida e não supre a falta de mandato.

#### Ativação

O verificador em operação é pré-requisito, e o banco não o confere. Para passar a exigir, o realm master precisa estar ativo, e o titular vigente, ativo e com fator confirmado. Ligar ou desligar não remove sessões (`sessions_removed` é 0) nem muda quem precisa de segundo fator. A função que o banco usa para ler a regra é interna: nenhum serviço nem `PUBLIC` a executa.

Antes de ligar, siga a [ordem de implantação](oauth-intencao.md#implantação-e-reversão): o DBA aplica o bootstrap; o `migrate` usa a conexão de migração, com `idp.runtime_login` apontando para o login do runtime; e o DBA aplica a matriz adaptada. Atualize então os leitores, a SDK e todos os servidores, e só depois o operador liga a regra. Pela leitura do código, sem prova com binário, um servidor anterior, como o da V035, não reconheceria a recusa com a regra ativa e responderia `503 unavailable`, sem efeito, a quem está fora da janela.

### Trilha e resultado incerto

Toda tentativa autorizada grava uma linha em `idp_installation.realm_rename_events`, inclusive com nome igual ou alvo ausente. Recusas de sessão, autoridade, entrada ou login recente não gravam. A linha traz ator, papel SQL, conexão, alvo, resultado, `changed`, correlação e horário, sem o nome. O `idp_operator` consulta.

Na web, o servidor gera a correlação e a devolve em `x-correlation-id`; a enviada pelo cliente é ignorada. Trate-a como opcional na consulta, porque quem perdeu a resposta não a tem. Um `503`, uma queda de rede ou a resposta perdida não dizem se a troca foi confirmada. Não há repetição automática. Antes de decidir por um novo pedido, confira o nome atual com `realm get` e consulte a trilha por ator, alvo e intervalo:

```sql
SELECT id, result, changed, correlation, occurred_at
  FROM idp_installation.realm_rename_events
 WHERE actor_realm_id = '<realm-master-uuid>' AND actor_user_id = '<user-uuid>'
   AND target_realm_id = '<alvo-uuid>'
   AND occurred_at >= '<início>' AND occurred_at < '<fim>'
 ORDER BY occurred_at, id;
```

A falta de linha não distingue recusa, falha antes do commit e pedido ainda em andamento. Sem a correlação, tentativas iguais no mesmo intervalo também não se distinguem.

### CLI do `idp_admin`

`realm rename` é outro caminho: usa a conexão de `idp_admin` e chama `idp_installation.rename_realm`, sem sessão nem mandato. Vale também para o realm master e antes da inicialização, e mantém o contrato de nome anterior, sem o teto de 120 nem a recusa de controles. Grava na mesma trilha com `actor_user_id` nulo; consulte por `connection_role`, alvo e intervalo. Os comandos estão no [README](../README.md#migrar-gerir-e-executar).

### Implantação

A V034, a CLI e a matriz `test/fixtures/grants.sql` saem juntas; a rota web vem na mesma revisão. Valem os pré-requisitos acima, com os papéis e o bootstrap da API já exigidos. Mandato e fator do titular são necessários para usar a rota, não para migrar. Siga a [ordem de implantação](oauth-intencao.md#implantação-e-reversão), com todas as etapas da mesma revisão: o DBA aplica o bootstrap; o `migrate` usa a conexão de migração, não a credencial do runtime, com [`idp.runtime_login`](convite.md#banco) configurado para o login do runtime, o mesmo informado ao bootstrap; o DBA aplica a matriz adaptada a esse login; e só então sobem os binários compatíveis. Na revisão da V034, ela era a única migração nova. A atual vai até a V036, na mesma ordem. A [política por aplicação ou cliente](politica-login-forte.md#v035-e-transição) e a regra de [login recente](#ativação) só se ativam depois das respectivas transições.

A V034 concede a renomeação web ao login de runtime configurado. Na conversão, só o `idp_admin` que tinha `UPDATE` direto de tabela em `public.realms`, concedido a ele próprio, sem contar `PUBLIC`, herança ou coluna, passa a ter `UPDATE` apenas de `active` e `session_epoch` e o `EXECUTE` da função da CLI. Sem essa concessão a migração não lhe dá nada; em base nova quem provisiona é a matriz.

Depois, a migração e a matriz conferem a escrita que restou. São examinados o `idp_admin` e cada login associado a ele: não superusuário, diferente de `idp_migrator`, membro de `idp_admin` e capaz de assumir, ele mesmo incluído, um papel que herda os direitos de `idp_admin`. Para esses, basta que algum papel assumível por `SET ROLE`, mesmo outro, sem relação com `idp_admin`, possa escrever `display_name` (por tabela, coluna, `PUBLIC` ou herança) para haver recusa com `42501`. A concessão feita a terceiros não é revogada: o DBA a retira e repete o passo.

A CLI de revisões anteriores à V034 escreve o nome direto na tabela. Depois do corte, espera-se que o `realm rename` dela falhe por permissão: não a mantenha como caminho alternativo.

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

O recuo de binário não foi demonstrado. O previsto, com a V034 aplicada, é voltar só os binários e preservar esquema, trilha e matriz. Não rode bootstrap, `migrate` nem matriz de revisão anterior. Em especial, nunca reaplique um `grants.sql` anterior à V034 nem devolva à mão o `UPDATE` de tabela em `realms`: a matriz é executada à parte do `migrate` (como em `scripts/ops-check.sh`), e a anterior à V034 reabriria a escrita do nome sem trilha. Com binários anteriores à V034, considere a renomeação indisponível e não execute a CLI deles. Com a V035 aplicada, valem também as condições da [implantação do OAuth](oauth-intencao.md#implantação-e-reversão): não há recuo de esquema nem de matriz, e nenhum servidor anterior é dado como compatível.

Com a V036 aplicada, para recuar da regra de login recente use `relax` em `rename_realm`. Ele retira só essa regra: tudo o que a V034 exige continua valendo, e o esquema fica como está. Não rode o migrador anterior. Não há promessa de recuo de binário. Pela leitura do código, sem prova com binário, um servidor anterior com a regra ainda ativa responderia `503` fora da janela.

## Verificação e composição

O catálogo aplica V026 a V036 em ordem: a V027 antes da V028 e a V029 depois dela. A V029 instala o esquema do fator e a V032 passa a exigir sessão forte do titular vigente do mandato. A V033 serializa criações de realm com a inicialização da master e amplia a política de login ao escopo installation. As transições do mandato não exigem que o alvo já tenha fator: o operador autoriza a primeira inscrição do titular depois delas. A V034 acrescenta a trilha e as duas funções de renomeação; a V035, a política por aplicação ou cliente, e a V036, a regra opcional de login recente, sem mudar o mandato. Pela web não há transição de mandato: a rota de renomear apenas o exerce.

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

`--installation-rename-tests` chama em memória o handler da rota web, com PostgreSQL real, e confere a trilha; não abre HTTP nem TLS. Cobre acesso ao console retirado em disputa com o pedido, administrador local sem mandato, disputa com a função SQL da CLI, retirada do mandato e a recusa ao titular numa sessão só de senha. Essa sessão simula uma anterior à V032 e é inserida pela fixture: o teste confere a recusa da renomeação, não a emissão dela por um login. Não cobre o comando Clojure `realm rename`, a troca do login, a conversão do `idp_admin`, a corrida pelo alvo ausente nem o estouro dos prazos de trava.

A mesma seleção tem uma segunda var, `rename-recency-refuses-only-the-web-rename-and-keeps-the-session`, para a regra de login recente. O comando é o mesmo, `clojure -M:test-integration --installation-rename-tests`, com Docker, o handler em memória e o PostgreSQL descartável. As duas vars usam a mesma base sintética e rodam uma depois da outra. O roteiro:

- **Preparo:** o titular recebe o mandato e inscreve o fator, sem fazer o login forte; um código fica guardado para o login novo. As sessões antiga, vencida e só de senha são sintéticas, inseridas pelo superusuário da fixture com o relógio do banco. A antiga é forte e aberta há uma hora.
- **Sem a regra:** a antiga renomeia. O `mfa policy` recusa o `master.id` e um realm alheio, e ela continua renomeando.
- **`require` no realm de origem:** a função SQL devolve `reauthentication_required` sem mudança, e o handler responde `403` com o alvo presente e ausente, sem efeito nem linha na trilha.
- **Espera pela linha:** a fixture deixa a antiga a cerca de 1,5 segundo do limite. O pedido entra dentro da janela e espera a linha do alvo, presa por outra transação, até a recência vencer.
- **Login comum novo:** senha e TOTP emitem outra sessão, que faz uma troca. A antiga continua recusada.
- **Toque:** `session-user` renova o prazo ocioso da antiga sem mudar `created_at`, e ela continua recusada.
- **Janela:** com a abertura ajustada pela fixture para quatro minutos atrás, a mesma sessão troca duas vezes.
- **Autoridade:** com a regra ligada, a sessão só de senha recebe `403 forbidden`; a vencida, `401 unauthenticated`; e o titular sem acesso ao console, `403 forbidden`.
- **`relax`:** a antiga volta a renomear; a só de senha continua recusada.
- **Espera pela ativação:** com a linha do alvo presa, o pedido aguarda uma ativação ainda sem commit. Depois do commit, é recusado com a linha ainda presa.

O roteiro depende de tempo: a margem de 1,5 segundo é curta, e o código guardado só vale no passo dele e no seguinte. Uma máquina lenta faz o teste falhar. A var não exercita `403 request_rejected` nem o instante exato dos 5 minutos. Na prova local, as duas vars passaram em série: 49 asserções de autoridade e 95 de recência, com handler em memória, chamada de `mfa policy` por `cli/execute` na mesma JVM e sessões antigas sintéticas.

`--v010-runtime-login-acl` cobre a troca do login. Nele, o superusuário da fixture retira as funções restritas do login anterior e concede à mão ao novo o `EXECUTE` de um conjunto delas, que inclui a assinatura web da renomeação. Depois, com o novo runtime configurado, o superusuário aplica o bootstrap e a matriz, e a conexão de migração executa o `migrate`. Na revisão da V034, a única chamada feita com a conexão do novo runtime era a `consume_oauth_login_attempt`. Para a renomeação, o teste verifica que o `EXECUTE` é preservado para o novo e está ausente para o anterior: não mostra revogação automática nem usa a função. Por preparar antes, também não isola a concessão feita pela V034. O mesmo teste mantém `idp_runtime` como papel preexistente do cluster e não prova que todos os grants legados permitem remover esse papel.

A matriz de privilégios efetivos, que inclui `rename_realm`, e a prontidão ficam em `delegation-test`, na lista integral e em `--ses03-tests`. A prontidão responde `503` enquanto o runtime tem `UPDATE` na coluna `display_name` e volta a `200` sem a concessão. Isso não comprova que a função de renomear existe: o `ready` não a confere.

A jornada das demos (`demos/smoke.sh`, com `--demo-tests`) também renomeia, pela SDK gerada, sobre TLS em loopback; o preparo está em [Demos locais do IdP](../demos/README.md#jornada-reproduzível).

Em PostgreSQL descartável, para a V034, passaram o teste de privilégios efetivos e prontidão de `delegation-test`, o de troca do login de `--v010-runtime-login-acl` e o de `--installation-rename-tests`. Cada resultado vale só para o que o respectivo teste confere; a lista integral e `--installation-admin-tests` ficam fora dessa evidência.

Também na V034, à parte, a prova local sobre HTTPS em loopback, também com PostgreSQL descartável, passou pelo seletor `--demo-tests`, com a renomeação pela SDK gerada: a conta titular do mandato, com sessão de segundo fator, foi autorizada; a conta comum foi recusada; e, em outro pedido do titular, o cliente descartou a resposta depois do `200`, uma perda simulada no próprio cliente. O handler deu uma resposta a cada pedido, a trilha ficou com dois eventos de alteração e a escrita cuja resposta se perdeu não foi repetida. Essa evidência não inclui a execução de `demos/smoke.sh`, navegador, implantação nem falha real de rede.

Essa jornada HTTPS é da V034 e não liga a regra de login recente. Para a V036, a unidade (`clojure -M:test`) cobre, com adaptador substituído e JDBC falso, o `require` e o `relax` pela CLI, o estado do banco virando `:reauthentication-required` e o `403` com correlação. Ela não executa SQL; o roteiro em PostgreSQL é o da segunda var de `--installation-rename-tests`, descrita acima.

### Prova local de conversão, fora do produto

A conversão a partir da V033 foi provada em PostgreSQL descartável por um roteiro local que não faz parte do repositório: nenhum comando acima a reproduz. Cada caso usou uma base própria, criada com o bootstrap e o migrador da V033, sem mandato inicializado.

- na base da conversão, depois do `migrate` e da matriz da revisão da V034, o `UPDATE` direto do nome foi recusado, e a CLI nova, em processo próprio, trocou um nome e gravou o evento com a correlação da operação;
- em bases à parte, onde um papel paralelo, ou uma associação por papel intermediário, mantinha a escrita do nome, a migração recusou com `42501` e desfez a transação. No segundo caso, a matriz da V034 também recusou e desfez o que aplicava;
- na base convertida, já sem o `EXECUTE` das duas funções novas nos logins, o migrador da V033 foi recusado na fronteira da V006. A recusa preservou os objetos e privilégios conferidos, o nome e a trilha. Ela cita `rename_realm`, mas a fronteira antiga também estranha os privilégios novos, e não há causa única a atribuir.

### Sem demonstração

- reaplicar o bootstrap da revisão da V034 sobre uma base antiga, como pede a ordem de implantação: a prova de conversão manteve o bootstrap da V033;
- converter da V033 para a V034 uma base com mandato já inicializado;
- servidor e CLI anteriores sobre a V034, logo o recuo de binário; não reaplique a matriz antiga;
- a rota web sobre base convertida e o HTTPS de uma implantação, com o proxy dela;
- a corrida pelo alvo ausente e o estouro dos prazos de trava.

Na prova local da regra de recência, seis vars foram executadas uma vez, com 356 asserções, incluindo duas textuais, sem falhas. A prova não cobre HTTP real, o instante exato do limite de cinco minutos, recuo de servidor ou implantação.

Em uma prova separada, um roteiro local fora do repositório converteu uma base V035 com dados e mandato já inicializado para a V036 em PostgreSQL descartável. A aplicação do bootstrap, da migração e da matriz da V036 preservou a sessão forte antiga e manteve a regra de recência desligada. Após a ativação explícita, a sessão recebeu `reauthentication_required` sem mudança de nome nem evento de renomeação. O migrador V035 foi recusado na fronteira da V006 (`42501`). A mesma sessão continuou impedida de renomear logo após essa tentativa e depois de duas reaplicações da migração V036 seguidas de uma reaplicação da matriz. Com `relax`, a sessão voltou a renomear. A prova cobre as funções SQL e o estado conferido. Ela não demonstra o recuo do servidor nem identifica uma causa única para a recusa do migrador.

A conferência de escrita também não examina associação só com `ADMIN OPTION`, escrita indireta por função `SECURITY DEFINER` nem concessões feitas depois.
