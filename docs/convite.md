# Convite de conta a aplicação

O operador convida uma conta ativa que já existe para uma aplicação do mesmo realm. Só essa conta, autenticada no próprio realm, aceita. O aceite concede o mesmo [acesso direto](acesso-direto.md). Não há envio de e-mail, criação de conta, OAuth nem tela.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V010
clojure -M -m poc-idp.cli access invite '<realm-uuid>' '<app-uuid>' '<user-uuid>'   # variáveis administrativas
```

`data` traz `invitation_id`, `realm_id`, `application_id`, `user_id`, `expires_at` e `correlation`. O operador entrega o `invitation_id` por fora. O UUID não é credencial: sem a sessão do destinatário ele não serve para nada. A saída da CLI é o único lugar em que o produto o escreve. Emissão exige `idp_operator`, realm ativo e conta ativa; aplicação ou conta ausente ou de outro realm responde `not_found`.

## Aceite

`POST /realms/<realm-uuid>/invitations/<invitation-uuid>/accept`, com o cookie de sessão desse realm, `Origin` igual a `IDP_PUBLIC_ORIGIN` e o cabeçalho `x-csrf-token` igual ao cookie CSRF, como na [API administrativa](v006-delegacao.md). O corpo é ignorado: a conta vem da sessão e a aplicação, do convite.

| Resposta | Quando |
| --- | --- |
| `200` | `realm_id`, `application_id`, `user_id`, `granted: true`, `changed`, `correlation` |
| `401 unauthenticated` | sem sessão válida no realm da rota, inclusive conta suspensa ou realm desativado |
| `403 request_rejected` | `Origin` ou CSRF |
| `404 not_found` | convite inexistente, de outra conta ou realm, vencido, revogado ou já usado; realm inexistente; método diferente de `POST` |
| `503` | banco indisponível, falha ao gravar ou conexão que possa registrar parâmetros (`delegated_write_refused` no log) |

O log HTTP registra status, `origin_match` e `csrf_match`, sem caminho, convite, token ou cookie. CSRF ausente, vazio ou só com espaços é recusado, mesmo que cookie e cabeçalho coincidam; vale também para login, logout e administração. Antes de enviar token e convite ao banco, o aplicativo confere na mesma conexão que os parâmetros não são registrados. Uma violação de integridade dentro da função é relançada só com o nome da restrição, para o `DETAIL` não levar o convite ao log do PostgreSQL.

## Validade

- Prazo fixo de 72 horas, calculado pelo banco.
- Um aceite por convite. Vale também para quem já tinha o acesso: o convite é consumido e o evento sai com `changed: false`.
- Na emissão fica registrado o último evento de acesso do trio. **Qualquer `access revoke` do trio depois disso anula o convite**, mesmo sem mudança (`changed: false`) e mesmo que haja um `grant` posterior. Para anular um convite pendente, revogue; para convidar de novo, emita outro.
- A função revalida, depois da trava do realm e pelo relógio do banco, sessão, realm, conta, destinatário, prazo, consumo e revogação. Exige READ COMMITTED.

## Banco

A V010 cria `application_invitations` (destinatário, emissor, correlação, marca, emissão e prazo), que só recebe `INSERT`, e acrescenta `invitation_id` a `application_access_events`: único, preso ao mesmo trio por FK composta e permitido só em `grant`. **O próprio evento é o consumo, a concessão e a auditoria**, num commit: `user_id` é o aceitante revalidado, `actor_role` o papel chamador e `connection_role` o login.

| Papel | Convites | Eventos de acesso | `idp_api.accept_invite` |
| --- | --- | --- | --- |
| `idp_operator` | `SELECT`; `INSERT` de realm, aplicação, conta, marca e correlação | como na V009, sem `invitation_id` | não executa |
| `idp_runtime` | nada | nada | `EXECUTE` |
| `idp_api_owner` (dono da função) | `SELECT` das colunas que ela lê | `SELECT` e `INSERT` das colunas que ela usa | dono |

A conferência da fronteira `idp_api` (V006 e bootstrap) aceita só `account_write` e `accept_invite`, com essas assinaturas, dono e ACL. No aceite, fora o dono, só o login do runtime configurado tem `EXECUTE`, sem repasse: os limites de log de parâmetros não autorizam ninguém. `EXECUTE` para `idp_operator`, `PUBLIC` ou terceiros, ou qualquer outra função ou privilégio do dono, faz bootstrap e `migrate` recusarem com `42501`.

**Login do runtime diferente de `idp_runtime`.** A conferência o lê de `idp.runtime_login`, no bootstrap (como antes) e agora também no `migrate`. Essa configuração não redireciona os `GRANT`s: `test/fixtures/grants.sql` nomeia literalmente `idp_runtime`, então o DBA também precisa adaptar o destinatário dessas concessões para o mesmo login alternativo. Sem isso, com o `EXECUTE` já concedido ao login alternativo, o `migrate` recusa com `ACL inesperada em accept_invite`. Passe na URL de migração (`options=-c%20idp.runtime_login%3D<login>`) ou o DBA fixa uma vez no banco: `ALTER DATABASE <banco> SET idp.runtime_login = '<login>';`.

**Limite.** A CLI confere realm e conta e calcula a marca sob a trava. Quem tem `idp_operator` e insere direto pode escolher uma marca que ignore revogações, o que não dá mais do que o `INSERT` direto de acesso já permite.

## Implantação e reversão

1. DBA: o bootstrap da V006 precisa existir; não há passo novo nele.
2. `migrate` com o código novo aplica a V010.
3. DBA: reaplicar a matriz de grants, que dá `EXECUTE` ao runtime. Sem isso o aceite responde `503`. A matriz continua aplicável a um banco anterior à V010.

Voltar o código não basta: a conferência antiga não conhece a função nem os privilégios novos e o `migrate` anterior recusa o banco. Antes dele, o DBA executa:

```sql
BEGIN;
DROP FUNCTION idp_api.accept_invite(uuid, uuid, text, uuid);
REVOKE ALL ON public.application_invitations, public.application_access_events FROM idp_api_owner;
COMMIT;
```

A tabela de convites e a coluna `invitation_id` ficam sem uso, com o histórico preservado. Os acessos já concedidos continuam. Convites pendentes deixam de ser aceitáveis; ao voltar à V010, os que ainda estiverem no prazo e sem revogação voltam a valer.
