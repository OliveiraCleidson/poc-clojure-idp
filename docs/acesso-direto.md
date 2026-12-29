# Acesso direto de conta a aplicação

O operador concede, consulta e revoga o acesso de uma conta a uma aplicação do mesmo realm. Vale para a aplicação inteira, independente de cliente. Usa as mesmas variáveis e a mesma role `idp_operator` dos comandos [`app`](app01-aplicacoes.md). Ainda não há OAuth: nada consulta esse acesso para autenticar ou emitir. A conta também pode receber o acesso aceitando um [convite](convite.md).

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V009
clojure -M -m poc-idp.cli access grant  '<realm-uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli access get    '<realm-uuid>' '<app-uuid>' '<user-uuid>'
clojure -M -m poc-idp.cli access revoke '<realm-uuid>' '<app-uuid>' '<user-uuid>'
```

`data` traz `realm_id`, `application_id`, `user_id`, `granted` e `effective`. `grant` e `revoke` trazem também `changed` e `correlation`, a gravada na auditoria.

## Vínculo e acesso efetivo

`granted` é o vínculo registrado. `effective` é o vínculo com conta ativa e realm ativo, e é o que uma etapa futura deve consultar.

| Situação | `grant` | `revoke` | `get` |
| --- | --- | --- | --- |
| conta ativa, realm ativo | concede | revoga | mostra |
| conta suspensa | recusa `account_unavailable` | revoga | `effective: false`, vínculo mantido |
| realm desativado | recusa `realm_unavailable` | revoga | recusa `realm_unavailable` |

Reativar a conta ou o realm devolve o efeito dos vínculos que não foram revogados. Há um vínculo por trio: repetir `grant` ou `revoke` não muda o estado, responde `changed: false` e fica registrado. Revogar não encerra sessões do IdP e o responsável pela aplicação não recebe acesso por isso. Nenhum acesso dá mandato ou privilégio administrativo.

Aplicação ou conta ausente ou de outro realm responde `not_found`, sem distinção. Login sem `idp_operator` recebe `operator_required`.

A consulta não toma a trava do realm e usa uma transação REPEATABLE READ: realm, conta e vínculo saem do mesmo instantâneo. Uma desativação ou revogação confirmada durante a consulta não aparece nela, só na seguinte. A resposta é o estado daquele instante, não uma garantia para depois; `grant` e `revoke` continuam em READ COMMITTED sob a trava.

## Banco e reuso

A V009 cria só `application_access_events`, que recebe apenas `INSERT`: o vínculo do trio é o último registro, e o próprio registro é a auditoria (ação, `changed`, ator SQL, papel de conexão, correlação e horário). As FKs compostas prendem aplicação e conta ao realm. `idp_operator` lê a tabela e insere só realm, aplicação, conta, ação, `changed` e correlação; ordem, ator e horário vêm do banco, e não há `UPDATE` nem `DELETE`. Runtime não recebe nada. A auditoria não tem comando de consulta.

`poc-idp.access/write!` faz a operação dentro da transação de quem chama, em READ COMMITTED, tomando a trava do realm. O aceite de [convite](convite.md) não passa por ela: o runtime não escreve nesta tabela, então a função `idp_api.accept_invite` (V010) grava o `grant`, com o aceitante revalidado, a mesma regra de `changed` e o convite em `invitation_id`. Um `revoke` do trio anula os convites pendentes, mesmo com `changed: false`.

**Limite.** Só a CLI confere, sob a trava do realm, o realm e a conta ativos, e calcula `changed`. Quem tem `idp_operator` e faz `INSERT` direto pode registrar vínculo para conta suspensa ou realm desativado, ou um `changed` falso; escopo, ator, horário e histórico continuam garantidos pelo banco.

## Implantação e reversão

Aplique a V009 antes de usar os comandos; sem ela eles respondem `database_schema_error`. Para reverter, volte o código: a tabela fica sem uso e não afeta a versão anterior. Com a V010 já aplicada há antes um passo do DBA, descrito em [convite](convite.md#implantação-e-reversão).
