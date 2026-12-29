# SES-03 · encerrar as sessões da conta

Na página de sessão, **Encerrar todas as minhas sessões** é uma ação separada de **Sair**. Ambas exigem POST, Origin da aplicação e CSRF do formulário. O titular vem somente do cookie da sessão e do realm da URL; não há senha nem seletor de conta. No sucesso, a resposta expira o cookie apresentado.

`POST /realms/{id}/logout-all` chama `auth/logout-all!` em READ COMMITTED. A função `idp_api.logout_all(uuid, text, uuid)` recebe apenas realm, token e correlação. Depois da trava do realm, valida sessão, prazos, conta e realm, deriva o titular, incrementa somente seu `auth_epoch`, remove suas sessões nesse realm e insere um evento `logout_all`, tudo na mesma transação. Senha, hash, contador e início da janela de tentativas não são alterados. `session_epoch`, demais contas e realms permanecem independentes.

Uma emissão autenticada antes da operação ainda precisa passar pela trava e conferir o `auth_epoch`: ela falha para o titular revogado e pode passar para outra conta no realm. Uma solicitação posterior com cookie antigo recebe 401 sem `Set-Cookie`, preservando um cookie novo que o navegador já tenha recebido.

## Verificações incluídas

- `logout-all-preserves-authentication-state-and-refuses-old-cookies`: revogação seletiva, hash, tentativas e janela, `session_epoch`, emissão tardia, login POST real e recusa do segundo cookie antigo.
- `logout-all-origin-csrf-and-log-guards`: validação de Origin e CSRF, correlação e ausência do token nos logs.
- `concurrent-logout-all-revokes-once-and-rechecks-expiry-after-the-lock`: pedidos concorrentes e vencimento enquanto o pedido espera a trava.
- `logout-all-late-audit-failure-rolls-back-epoch-and-sessions`: falha de auditoria no fim da transação, rollback e sucesso depois de retirar a falha.
- `populated-v010-upgrades-and-reapplies-keeping-the-audit`: V012 aplicada sobre evento `change_password` real, reaplicação de migrações, bootstrap e grants, seguida de novo encerramento.
- `effective-database-privileges-allow-only-the-function`: quatro funções da fronteira `idp_api`, EXECUTE restrito e ausência de escrita direta.

Os casos focados rodam com `clojure -M:test-integration --ses03-tests`; a suíte completa roda com `clojure -M:test-integration`.

## Composição

- `resources/migrations/V012__logout_all.sql` e `src/poc_idp/migrations.clj` definem a migração e a função.
- `src/poc_idp/auth.clj` implementa o caso de uso. `src/poc_idp/server/session_endpoint.clj` tem o formulário, a ação e a expiração do cookie; `src/poc_idp/server/routes.clj` reconhece a rota e `src/poc_idp/server.clj` faz o despacho.
- A lista de assinaturas em `resources/migrations/V006__realm_administrators.sql` e `test/fixtures/api-bootstrap.sql` deve permanecer idêntica. `test/fixtures/grants.sql` concede EXECUTE ao runtime.
- `test/poc_idp/password_test.clj` cobre o fluxo; `test/poc_idp/delegation_test.clj` cobre a fronteira e a ACL.
- A CLI não recebe rota nem SQL para esta ação. A recuperação e o SMTP não mudam.
