# V006 — administrador delegado do realm

## Regras

| Tema | Regra |
| --- | --- |
| Mandato | Um papel fixo por vínculo `(realm_id, user_id)`. Só o operador nomeia e retira, por IDs estáveis. Sem concessão automática. |
| Nomear / retirar | Nomear exige realm e conta ativos. Retirar vale também em realm inativo. |
| Efeito do mandato | Mudança real avança `auth_epoch` e apaga só as sessões do titular. Repetir grava evento `no_change` e não mexe em geração nem sessões. |
| Alcance delegado | `get`, lista/pesquisa e `suspend`/`reactivate` de contas comuns do próprio realm. Ausente, outro realm e administrativa (inclusive a própria) respondem o mesmo `404`. |
| Proteção | `suspension_protection`: nulo (ativa), `delegated` ou `operator_required`. Suspensão do operador nasce `operator_required`; a delegada, `delegated`. |
| Confirmação | `user suspend` do operador sobre `delegated` devolve `outcome=suspension_confirmed`, `changed=false`, sem nova geração nem revogação. Nada reduz a proteção; só `reactivate` do operador a remove. |
| Escrita | Uma função `idp_api.account_write` (`SECURITY DEFINER`, `READ COMMITTED` obrigatório) para operador e delegado. Trava o realm, só então resolve sessão, mandato, alvo e expiração (`clock_timestamp`), e grava estado, geração, revogação e auditoria no mesmo commit. |
| Identidade | Operador: login SQL com `idp_operator`. Delegado: o token opaco da sessão; o hash armazenado não é aceito. Nenhum ator, realm ou privilégio vem do cliente. |
| Envio do token | Só na escrita delegada, e só se a conexão não puder registrá-lo (veja [Log do banco](#log-do-banco)). |
| Provisionamento | `idp_admin` insere em `realm_users` apenas `id`, `realm_id`, `email` e `password_hash`; `active`, `auth_epoch` e `suspension_protection` ficam no padrão. A matriz recusa se ele puder inserir além delas. |
| Auditoria | `actor_user_id` (nulo para operador), `actor_role`, `connection_role`, `action`, `outcome`, correlação. Na ação HTTP a correlação é a do cabeçalho `x-correlation-id`. |

Desfechos na CLI e na API: `state_changed`, `suspension_confirmed`, `no_change`. O JSON da V005 só ganhou campos (`outcome`; em eventos, também `actor_user_id`), e o leitor de exemplo continua passando.

API: `401 unauthenticated`, `403 forbidden` (sem mandato), `403 protected_by_operator`, `403 request_rejected` (Origin/CSRF), `404 not_found`, `400 invalid_request`, `503` para falha de banco ou log inseguro. Todas com `no-store`. Uma leitura aceita renova o prazo ocioso da sessão, como a página de sessão.

As respostas acima são `application/json`. Há duas exceções nas rotas administrativas, mantidas como estavam: `413` (corpo acima de 8 KiB) e `503` são `text/plain; charset=utf-8`, sem `error.code`. A recusa por log inseguro usa esse mesmo `503`.

## Operação

Ordem de implantação, por banco:

1. **DBA:** `psql -X -v ON_ERROR_STOP=1 -d <banco> -f test/fixtures/api-bootstrap.sql`. Requisitos abaixo. Reinicie o web se ele já estiver no ar: a configuração só vale para conexões novas.
2. **Migrador:** `clojure -M -m poc-idp.cli migrate`. Não precisa de superusuário nem da posse de `public`. Contas já suspensas pela V005 viram `operator_required`, sem mudar estado, geração, sessões ou histórico.
3. **DBA:** grants do runtime, que a matriz `test/fixtures/grants.sql` inclui: `SELECT` em `realm_administrators`, `USAGE` em `idp_api` e `EXECUTE` em `account_write`.
4. Atualize **web e CLI** juntos.

### Requisitos do DBA

- PostgreSQL 16+, superusuário (os parâmetros de log e o `ALTER ROLE ... IN DATABASE` exigem).
- `idp_migrator`, `idp_operator` e o login do runtime já existentes. O login é `idp_runtime`; outro nome vai em `PGOPTIONS='-c idp.runtime_login=<login>'`, e os grants do passo 3 usam esse nome. Outros nomes para migrador ou operador exigem adaptar a fixture.
- A V006 sozinha não prepara o banco: não cria o papel nem o schema, não zera os limites e não concede ao runtime. O preparo pelo DBA continua necessário.
- O bootstrap abre e confirma a própria transação. Aplique-o sozinho, nunca dentro de outra transação, que seria confirmada junto.
- O bootstrap é atômico: com `idp_api_owner` já existente, recusa ou erro não muda papel, vínculo, schema, concessão nem configuração; em agrupamento sem o papel, falha no último passo não deixa papel, schema nem configuração.
- Nada é dado ao migrador ou ao web além do que já havia: o migrador assume `idp_api_owner` sem herdar, não é dono de `public` e não vira superusuário.

### Estado preexistente

O bootstrap e a V006 (o mesmo bloco, comparado por teste) leem o catálogo antes de alterar e recusam com `42501` `idp_api: fronteira incompatível: <achados>`:

- `idp_api_owner` com atributo administrativo ou login, ou membro de outro papel;
- vínculo para o dono com `ADMIN OPTION`, mesmo com `INHERIT` e `SET` falsos, ou com `INHERIT`; `SET` só para `idp_migrator` e superusuários;
- papel do serviço com cadeia de vínculos até o dono, com quaisquer opções: `idp_operator` e seus membros, o login do runtime e os logins com os dois limites zerados neste banco;
- posse ou concessão do dono fora de `idp_api`, das tabelas do IdP e do `USAGE` em `public`;
- privilégio efetivo do dono em tabela ou coluna além da lista (inclusive via `PUBLIC`), ou com opção de repasse;
- schema `idp_api` ou função com outro dono, outra função ou relação no schema, ou ACL nominal para quem não é `idp_operator`, o login do runtime ou um login configurado.

**Manutenção confiável:** superusuários e `idp_migrator`. Quem puder assumir `idp_migrator` está dentro dessa fronteira, porque o migrador já é dono das tabelas; um papel do serviço nessa cadeia é recusado.

A inspeção dos objetos de `idp_api` cobre funções (`pg_proc`) e relações (`pg_class`). Tipos, operadores e outros objetos do schema não são inspecionados. Também ficam fora o `CREATE` que `PUBLIC` tenha em `public` (a função usa `search_path = pg_catalog, pg_temp`; a matriz do ambiente o retira) e objetos do dono em outros bancos.

O `CREATE OR REPLACE` preserva a ACL da função, por isso a conferência se repete na migração. Ela não corrige nada: o DBA revisa o achado e desfaz, por exemplo com `REVOKE ADMIN OPTION FOR idp_api_owner FROM <papel>`. Se o PostgreSQL responder `dependent privileges exist`, há concessões feitas por esse papel: com `CASCADE` elas também são removidas, inclusive a do migrador, e o bootstrap precisa ser reaplicado.

### Reaplicação em uma instalação com V006

O DBA reaplica o bootstrap e os grants, o pool é renovado (reinicie o web) e a escrita delegada é validada. O bootstrap, a V006 e os grants recusam `ADMIN OPTION` sobre o dono, cadeia de papel do serviço até ele e `INSERT` excessivo; a recusa não altera o banco.

O `503` do controle de log depende de a **conexão** estar efetivamente insegura, e não de o bootstrap ter deixado de rodar:

- **Limites efetivos já em `0`:** a escrita delegada autorizada responde `200` sem reaplicar o bootstrap. No PostgreSQL 17.6, o padrão de `log_parameter_max_length_on_error` já é `0`.
- **Algum controle inseguro** (limite diferente de `0` por servidor, banco, papel ou URL, modo simples, `debug_print_plan`, `auto_explain`): `503`, `delegated_write_refused` e nenhum efeito. Testes: `unsafe-logging-refuses-before-the-token-is-sent` e `alternative-runtime-login-is-protected-only-after-bootstrap`.

Mesmo quando a escrita já funciona, reaplique: o bootstrap fixa os dois limites para o login neste banco, de modo que uma configuração posterior de banco ou servidor não os substitua. Se um login além do informado tiver `EXECUTE` sem os dois limites fixados neste banco, o bootstrap recusa: revogue o `EXECUTE`, ou fixe nele os dois limites com `ALTER ROLE <login> IN DATABASE <banco> SET`.

Entre 2 e 4, o web V005 segue funcionando; a CLI V005 responde `operator_required` a todo comando `user`, inclusive `get` e `events`. O web V006 fica `unready` até o passo 3 (a prontidão não exige `EXECUTE`).

```sh
clojure -M -m poc-idp.cli user grant-admin  '<realm>' '<conta>'
clojure -M -m poc-idp.cli user revoke-admin '<realm>' '<conta>'
clojure -M -m poc-idp.cli user events '<realm>'   # histórico de mandatos e suspensões
```

O administrador entra pela tela de login do realm. Para chamar a API, envie os cookies `idp_session_<realm>` e, nas mutações, `idp_csrf_<realm>`, o cabeçalho `x-csrf-token` com o mesmo valor e `Origin` igual a `IDP_PUBLIC_ORIGIN`.

## Log do banco

A função recebe o token opaco; o hash armazenado não serve como credencial. Comportamento no PostgreSQL 17.6, chamando a própria função:

| Configuração da sessão | O valor chega ao log? |
| --- | --- |
| dois limites em `0`, protocolo estendido, sucesso e falha | não |
| `log_parameter_max_length = -1` | sim |
| `log_parameter_max_length_on_error = -1` (em erro) | sim |
| `preferQueryMode=simple` (valor no texto do SQL) | sim |
| `debug_print_plan = on` | sim, como bytes decimais |
| `auto_explain` ativo, mesmo só no comando de topo | sim |
| `debug_print_parse`, `debug_print_rewritten`, `log_min_messages = debug5`, log de duração | não |

No padrão de fábrica, `log_parameter_max_length` é `-1` (inseguro) e `log_parameter_max_length_on_error` é `0`.

Antes de enviar o token, na conexão da própria transação, o aplicativo exige: protocolo estendido no driver, `log_parameter_max_length = 0`, `log_parameter_max_length_on_error = 0`, `debug_print_plan = off` e `auto_explain` ausente ou `-1`. Caso contrário desfaz a transação, responde `503` e registra `delegated_write_refused` com `reason` (`simple-query-mode`, `parameter-logging`, `parameter-logging-on-error`, `plan-logging`, `auto-explain`), sem valores. A prontidão não muda: login, sessão, leituras e CLI continuam.

`log_parameter_max_length_on_error` e `debug_print_plan` podem ser alterados pela própria sessão, inclusive por `options` na URL; por isso a conferência é na conexão usada, e não só no bootstrap. Nenhum log global é desligado e o runtime não ganha privilégio.

Limites do log:

- Cobre os canais acima. `pgaudit` (`pgaudit.log_parameter`) e outras extensões que registrem parâmetros **não foram avaliadas**.
- Um superusuário pode mudar a configuração depois da conferência (recarga do arquivo para `debug_print_plan` ou `auto_explain`), capturar o tráfego ou a memória. A proteção é contra registro por configuração, não contra quem administra o banco.
- Tráfego e TLS são outra fronteira; veja a receita operacional.

## Reversão

| Objetivo | Ação | Efeito |
| --- | --- | --- |
| Desligar só a escrita delegada | `REVOKE EXECUTE ON FUNCTION idp_api.account_write(uuid,uuid,text,text,uuid) FROM idp_runtime` | mutação `503`; leituras e prontidão `200`; o operador segue funcionando |
| Tirar o poder de alguém | `user revoke-admin` | durável |
| Voltar o web à V005 | reimplantar o web anterior; o banco fica na V006 | ready, login e sessão respondem |
| Voltar a CLI à V005 | **não suportado**: mantenha a CLI V006 | a CLI V005 responde `operator_required` |
| Tirar os limites fixados no login | `ALTER ROLE <login> IN DATABASE <banco> RESET ALL` | passa a valer o que papel, banco ou servidor definirem; a escrita delegada só é recusada se algum limite deixar de ser `0` |

Não há downgrade de schema. **Não rode `migrate` da V005 depois da V006:** ele reconcede ao `idp_operator` o `UPDATE (active, auth_epoch)` em `realm_users` **e o `INSERT` em `user_admin_events`**. A constraint de proteção ainda recusa a reativação direta, mas não impede eventos de auditoria forjados nem alteração de `auth_epoch`; o `migrate` da V006 volta a revogar. Com contas suspensas, nunca reverta abaixo da V005.

## Limites

- Quem tiver a credencial SQL do runtime já podia forjar sessões; com a V006, forjar a de um administrador permite suspender e reativar o que for `delegated`. Não permite nomear, desfazer `operator_required` nem escrever as tabelas direto.
- Suspender a conta de um administrador não retira o mandato: ao ser reativada, o poder volta no próximo login. Para encerrar, `revoke-admin`.
- Lista e consulta seguram a trava do realm, a mesma do login. Não há medição de carga; em realm grande, `count` e pesquisa por substring atrasam logins (o runtime tem `lock_timeout` de 2 s).
- Paginação por `offset`: total e página são consistentes dentro de um pedido, não entre pedidos.
- Não há tela, limite de taxa na API, listagem de mandatos (use `user events`) nem registro em `user_admin_events` das tentativas recusadas (só o log HTTP, com status e correlação).
- A conferência de `INSERT` vale no momento da aplicação e olha os privilégios nas colunas de `realm_users`; não vigia concessões posteriores nem outras rotas de escrita, como views ou funções `SECURITY DEFINER`. Ela é conservadora: conta qualquer vínculo do `idp_admin`, mesmo sem `INHERIT` e `SET`.
- Testado só em PostgreSQL 17.6. PostgreSQL gerenciado sem superusuário não foi verificado.

## Testes

| Comportamento | Teste (`delegation_test.clj`, salvo indicação) |
| --- | --- |
| Matriz de autorização, mesmo e-mail em A e B, resposta indistinguível, identidade forjada, Origin/CSRF, `no-store`, sem segredo no log, página/total/vazia/teto | `delegated-reads-and-targets-are-confined-to-common-accounts-of-the-own-realm` |
| Só operador gerencia vínculo, `EXECUTE` sem membership, mudança real × repetição, perda e recuperação sem ressuscitar sessão, login antigo, realm inativo, vizinhos | `mandates-are-operator-only-explicit-and-revoke-only-the-holder` |
| Confirmação, proteção após mandato e realm, delegado desfaz só `delegated`, auditoria e correlação | `suspension-protection-is-durable-and-only-the-operator-lifts-it` |
| Suspensão × confirmação × reativação nas duas ordens, com backend comprovadamente bloqueado | `suspension-and-confirmation-serialize-in-both-orders` |
| Retirada de mandato × escrita e leitura nas duas ordens | `mandate-removal-and-delegated-action-serialize-in-both-orders` |
| Sessão vence (ociosa e absoluta) na fila | `session-expiring-while-queued-is-refused` |
| Falha injetada na auditoria reverte estado, proteção, geração, mandato e sessões (seis ações) | `injected-audit-failure-rolls-back-state-mandate-sessions-and-protection` |
| ACL efetiva por tabela e coluna, herança, `SET ROLE`, escrita direta `42501`, `REPEATABLE READ`/`SERIALIZABLE` recusados, prontidão | `effective-database-privileges-allow-only-the-function` |
| Desligamento por `REVOKE EXECUTE` | `revoking-runtime-execute-disables-only-delegated-writes` |
| Upgrade populado V005→V006, falha atômica sem bootstrap, reaplicação sem reclassificar nem reabrir grants, migrador sem superusuário | `populated-v005-upgrades-atomically-and-reapplies-without-reclassifying` |
| `USAGE` mínimo sem transferir `public`, mandato pela CLI nessa topologia | `integration_test.clj`: `operator-capability-alone-works-after-owner-bootstrap` |
| Paginação e recusa de token ausente antes do banco | `unit_test.clj` |

### Log, preparo e privilégios (`protection_test.clj`)

| Comportamento | Teste | O que prova |
| --- | --- | --- |
| Dois limites no pool efetivo e em conexão física nova | `effective-pool-and-new-physical-connections-have-both-limits-at-zero` | duas conexões simultâneas do pool e uma fora dele, três PIDs distintos, `0` e `0` |
| Log real, sucesso e falha tardia | `database-log-shows-success-and-late-failure-without-the-token` | `log_statement=all` só no banco do ensaio; o comando aparece com `$1` nos dois caminhos e o erro de auditoria também; o token não aparece em texto nem em bytes; log da aplicação sem token; configuração do banco não supera a do login |
| Recusa antes do envio | `unsafe-logging-refuses-before-the-token-is-sent` | modo simples, cada limite isolado (um também por `options` na URL), `debug_print_plan`, `auto_explain`; função não chamada, estado igual, e um controle com marcador que **vaza** na mesma configuração |
| Login alternativo | `alternative-runtime-login-is-protected-only-after-bootstrap` | protegido após o bootstrap; sem a configuração do login, a do banco não basta |
| Preparo incompatível | `incompatible-preexisting-state-is-refused-without-partial-grants` | achados sintéticos recusados pelo bootstrap e pela migração, schema alheio antes do primeiro bootstrap e erro no último passo; catálogo (ACL, vínculos, inclusive de terceiros, configuração) idêntico antes e depois; reaplicação válida |
| Mesmo bloco nos dois arquivos | `bootstrap-and-migration-check-the-same-boundary` | texto idêntico |
| `INSERT` por coluna | `admin-insert-is-restricted-to-provisioning-columns` | caminho limpo e grant amplo anterior retirado na reaplicação: privilégio efetivo só em quatro colunas, provisionamento normal e `42501` para `active`, `auth_epoch`, `suspension_protection` |
| `413` e `503` | `administrative-413-and-503-stay-plain-text` e os de log | `text/plain; charset=utf-8` |
| Vínculo `ADMIN` sem `INHERIT` nem `SET` | `incompatible-preexisting-state-is-refused-without-partial-grants` | terceiro, superusuário e migrador com `ADMIN` recebem `42501` no bootstrap e na V006; superusuário com vínculo sem `ADMIN` segue aceito |
| Cadeias até o dono | idem | operador pelo migrador e runtime por dois vínculos são recusados |
| `INSERT` excessivo | `excessive-effective-insert-refuses-the-whole-matrix` | herdado do operador, via `PUBLIC` e assumível sem herança: `42501` e catálogo idêntico |
| Atomicidade em JDBC | idem | em autocommit e dentro de transação externa; matriz válida seguida de `ROLLBACK` não deixa nada |

A instalação em agrupamento sem `idp_api_owner` é a do próprio `test_runner`. Nenhuma asserção imprime token, marcador ou log, e o log morre com o contêiner.

## Execução

```sh
bash scripts/aptidao.sh
bash scripts/aptidao.sh --self-test
clojure -M:lint --lint src test
clojure -M:fmt check src test
clojure -M:test
clojure -M:test-integration
clojure -M:test-integration --upgrade-tests-reversed
```

A integração usa PostgreSQL 17.6 por Testcontainers. Os roteiros de navegador, imagem e operação estão em [validacao-operacional.md](validacao-operacional.md).
