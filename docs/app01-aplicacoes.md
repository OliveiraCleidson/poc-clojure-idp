# Aplicações do realm (APP-01, recorte TEN-06)

O operador cadastra uma aplicação com um responsável e a consulta. Usa as variáveis `IDP_ADMIN_DATABASE_*` e exige a mesma role `idp_operator` dos comandos `user`.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V007
clojure -M -m poc-idp.cli app create '<realm-uuid>' 'Portal' '<responsavel-uuid>'
clojure -M -m poc-idp.cli app get '<realm-uuid>' '<app-uuid>'
```

`data` traz `id`, `realm_id`, `name`, `created_at` e `responsible` (`id`, `email`, `active`). No cadastro, `data.correlation` é a correlação gravada na auditoria e se repete no envelope.

## Regras

- O realm precisa estar ativo para cadastrar e para consultar.
- O responsável é uma conta ativa do mesmo realm, conferida sob a trava do realm. Suspendê-la depois não altera a aplicação; a consulta mostra `active: false`.
- Ser responsável não concede acesso, sessão, mandato nem privilégio.
- O `id` é gerado no cadastro, não muda e independe de clientes OAuth futuros.
- Nome não é único e repetir o `create` cadastra outra aplicação. Antes de repetir um comando sem resposta, confira no banco.

| Recusa | `error.code` | Saída |
| --- | --- | --- |
| login sem `idp_operator` | `operator_required` | 4 |
| realm desativado ou ausente | `realm_unavailable` | 4 |
| conta ausente ou de outro realm; aplicação ausente ou de outro realm | `not_found` | 4 |
| conta suspensa | `account_unavailable` | 4 |

## Banco

A V007 cria `applications` e `application_registrations` (auditoria: ator SQL, papel de conexão, correlação e horário). A FK composta prende o responsável ao realm, e uma FK adiada recusa no commit a aplicação sem auditoria. `idp_operator` lê `applications` e insere só as colunas do cadastro; ator e horário vêm do banco. Runtime não recebe nada. A auditoria não tem comando de consulta; é lida por quem administra o banco.

**Limite.** Só a CLI confere, sob a trava do realm, que o realm está ativo e que o responsável está ativo. O banco não repete essa checagem de estado: quem tem a role `idp_operator` e faz `INSERT` por SQL direto nas duas tabelas pode cadastrar uma aplicação para conta suspensa ou em realm desativado, como já ocorre no `user provision` com o realm. O que o banco garante sozinho é o responsável no mesmo realm (`applications_responsible_fk`) e a existência da auditoria (`applications_registration_fk`).

## Prova de reaplicação

O teste `reapplying-migrations-on-a-populated-database-preserves-applications-and-privileges` cadastra pela CLI em um banco próprio, reexecuta `migrate` e compara aplicação, responsável, auditoria, correlação e ACLs de tabela e coluna. No mesmo banco roda as consultas de tabelas e privilégios lidas de `scripts/ops-check.sh`. Isso não executa o roteiro completo, que exige uma imagem reconstruída com a V007.

## Implantação e reversão

Aplique a V007 antes de usar os comandos; sem ela eles respondem `database_schema_error`. Para reverter, volte o código: as duas tabelas ficam sem uso e não afetam a versão anterior.
