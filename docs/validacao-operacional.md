# Validação operacional local

Como exercitar a aplicação localmente, o que cada roteiro verifica e como operar a imagem. Tudo usa Docker ou PostgreSQL locais com dados sintéticos descartáveis; não é validação em cluster.

## Como executar

```sh
bash scripts/aptidao.sh
bash scripts/aptidao.sh --self-test
clojure -M:lint --lint src test
clojure -M:fmt check src test
clojure -M:test
clojure -M:test-integration
clojure -M:test-integration --upgrade-tests-reversed
bash test/e2e/run-local.sh
saida="$(test/e2e/run-image-local.sh)" && printf '%s\n' "$saida" &&
  OPS_IMAGE="$(printf '%s\n' "$saida" | sed -n 's/^image_id=\(sha256:[0-9a-f]\{64\}\) .*/\1/p')" bash scripts/ops-check.sh
```

Para corrigir formatação: `clojure -M:fmt fix src test`. O E2E não chama as suítes Clojure, nem elas o E2E. `run-local.sh` exige `initdb`, `pg_ctl`, `psql`, `clojure`, `node`, `npm`, `python3`, `perl` e Chrome (ou `CHROMIUM_PATH`); cria banco e `node_modules` em temporário próprio e não usa Docker nem os `IDP_*_DATABASE_*` do chamador.

`ops-check.sh` exige `docker`, `openssl`, `curl`, `expect`, `perl`, `python3` e `shasum`. Ele não constrói, etiqueta nem remove a imagem informada. Sai com `0` no aceite completo, `1` se houver `FAIL` e `2` se faltar pré-condição. `OPS_KEEP=1` preserva o diretório temporário, que contém segredos fictícios; apague depois.

## O que o `ops-check.sh` verifica

- **TLS e partida:** recusa com configuração ausente, credencial inválida, CA errada, nome errado no certificado e conexão sem TLS, com diagnósticos distintos; `verify-ca` com nome errado fica pronto, como controle.
- **Categorias e saídas da CLI:** `configuration_error`, `database_credentials_error`, `database_access_policy_error`, `database_tls_error`, `database_permission_error`, `database_schema_error` e `database_unavailable`; saída 2 para uso, 3 para entrada, 4 para realm ausente e 5 para banco.
- **Migrações:** banco vazio e repetição; upgrade a partir da V003, em que a V004 falha com `23503` diante de linha incompatível, sem constraint parcial, e reaplica após a correção; migradores concorrentes esperando a trava.
- **Privilégios:** `test/fixtures/grants.sql` inteiro; runtime, admin e operador sem `CREATE` herdado de `PUBLIC`; runtime impedido de migrar, criar tabela, escrever em `realms` e `realm_users` e ler os eventos administrativos.
- **Operação:** provisionamento por TTY, repetido e concorrente; isolamento de sessão entre realms; desativação; suspensão e reativação pelo operador; queda e retorno do banco; reinício, logout e revogação; partida sem SQL sob supervisor.
- **Término:** `SIGTERM` com requisição em curso, nos casos curto e longo.
- **Logs:** somente JSON, sem senha, token, e-mail ou URL de banco.

O roteiro não exercita a API do administrador delegado; ela é coberta por `delegation_test.clj` e `protection_test.clj` ([V006](v006-delegacao.md)).

## O que a drenagem prova

- **Caso curto:** requisição observada em espera no PostgreSQL e liberada antes do `lock_timeout` de 2 s; 303 e sessão utilizável na instância seguinte.
- **Caso longo:** barreira fora do SQL. O corpo é retido após `100 Continue` e enviado byte a byte. O controle sem `SIGTERM` retém 8 s e conclui com 303; com `SIGTERM`, a requisição cai só depois de 4,5 s, sem sessão, com `server_drain_deadline` no log.
- **Limite:** o caso longo prova o prazo do Jetty sobre uma requisição ainda lendo o corpo, não o abandono de uma requisição presa no SQL por mais de 5 s.

## O que não é medido

- Contenção com um migrador real como detentor da trava, nem DDL longo da V004.
- Interrupção (processo morto) no meio da V004. A falha por FK prova o rollback desse erro, não o de uma interrupção.
- Fechamento do pool antes da saída; as conexões são contadas depois.
- Cookie `Secure` por HTTPS real e expiração de sessão no navegador.
- `linux/amd64`, duas réplicas, PgBouncer, backup, restauração, rotação de credenciais, retorno de imagem e carga.
- `run-image-local.sh` não exercita drenagem.

## Ficha de operação

| Unidade | Comando | Escala horizontal | Atualização |
| --- | --- | --- | --- |
| Web | `serve` (única com HTTP, porta 8080) | **não**; 1 réplica | sem sobreposição, com interrupção |
| Migração | `migrate` | não; serial (o concorrente espera a trava) | com o web parado |
| Admin | `realm …`, `user …` (provisionamento exige TTY) | não; serial | sob demanda, direto no writer |

**Ordem:** bootstrap da API pelo DBA ([V006](v006-delegacao.md#operação)) → `migrate` → grants → `realm create` e `user provision` → `serve`. O papel `idp_operator` existe antes do `migrate`.

| Papel | `realms` | `realm_users` | `realm_sessions` | `login_attempts` |
| --- | --- | --- | --- | --- |
| migrador | dono; `USAGE, CREATE` em `public` | dono | dono | dono |
| admin | SELECT, INSERT, UPDATE | SELECT; INSERT só em `id`, `realm_id`, `email`, `password_hash` | SELECT, DELETE | nenhum |
| runtime | SELECT | SELECT | SELECT, INSERT, UPDATE, DELETE | SELECT, INSERT, UPDATE |

Além da tabela, o runtime tem `SELECT` em `realm_administrators`, `USAGE` em `idp_api` e `EXECUTE` em `account_write`; os logins de operação usam a membership em `idp_operator`. A matriz completa é `test/fixtures/grants.sql`.

- **Prontidão:** `ready` exige o schema atual com as constraints da V004 validadas e os privilégios do runtime; falha se o runtime tiver `CREATE` em `public`, escrita em `realms`, `realm_users`, `realm_administrators` ou `user_admin_events`, ou for membro de `idp_operator` ou `idp_api_owner`. Não exige `EXECUTE`.
- **Limites:** aquisição de conexão 3 s; só no runtime, `lock_timeout` 2 s e `statement_timeout` 5 s; 2 vagas de Argon2 com espera de 250 ms (excesso responde 503); corpo acima de 8.192 bytes responde 413.
- **Execução:** não root, raiz somente leitura, `/tmp` de 64 MiB `noexec`; os roteiros usam 1 CPU e 512 MiB.
- **Sondas:** `/api/health/live` e `/api/health/ready`.
- **Supervisor obrigatório:** sem SQL na partida o `serve` sai com 5.
- **Término:** drenagem de 5 s; reservar ao menos 8 s antes do `SIGKILL`.
- **Banco:** `sslmode=verify-full` com CA montada; web 4 conexões, CLI 1, migração 1.
- **Configuração:** um segredo por papel, cada unidade só com o seu; `IDP_PUBLIC_ORIGIN`, `IDP_HTTP_HOST`, `IDP_HTTP_PORT`.
- **Saídas da CLI:** 2 uso, 3 entrada, 4 realm ausente ou inativo, 5 banco ou configuração.
- **Retorno:** não há downgrade de schema; recupere seguindo adiante. Veja [Reversão](v006-delegacao.md#reversão).
