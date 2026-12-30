# Convite de conta a aplicação

O operador convida uma conta ativa que já existe para uma aplicação do mesmo realm. Só essa conta, autenticada no próprio realm, aceita. O aceite concede o mesmo [acesso direto](acesso-direto.md). O convite novo é [enviado por e-mail](#entrega-por-e-mail-v013) a um coletor local. Não há envio real, criação de conta, OAuth nem tela.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V010
clojure -M -m poc-idp.cli access invite '<realm-uuid>' '<app-uuid>' '<user-uuid>'   # variáveis administrativas
```

`data` traz `invitation_id`, `realm_id`, `application_id`, `user_id`, `expires_at` e `correlation`. O UUID não é credencial: sem a sessão do destinatário ele não serve para nada. O produto o escreve só na saída desta CLI e no corpo da mensagem ao destinatário. Emissão exige `idp_operator`, realm ativo e conta ativa; aplicação ou conta ausente ou de outro realm responde `not_found`.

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

A conferência da fronteira `idp_api` (V006 e bootstrap) aceita só as funções conhecidas, com assinatura, dono e ACL exatos. No aceite, fora o dono, só o login do runtime configurado tem `EXECUTE`, sem repasse: os limites de log de parâmetros não autorizam ninguém. `EXECUTE` para `idp_operator`, `PUBLIC` ou terceiros, ou qualquer outra função ou privilégio do dono, faz bootstrap e `migrate` recusarem com `42501`.

**Login do runtime diferente de `idp_runtime`.** A conferência o lê de `idp.runtime_login`, no bootstrap (como antes) e agora também no `migrate`. Essa configuração não redireciona os `GRANT`s: `test/fixtures/grants.sql` nomeia literalmente `idp_runtime`, então o DBA também precisa adaptar o destinatário dessas concessões para o mesmo login alternativo. Sem isso, com o `EXECUTE` já concedido ao login alternativo, o `migrate` recusa com `ACL inesperada em accept_invite`. Passe na URL de migração (`options=-c%20idp.runtime_login%3D<login>`) ou o DBA fixa uma vez no banco: `ALTER DATABASE <banco> SET idp.runtime_login = '<login>';`.

**Limite.** A CLI confere realm e conta e calcula a marca sob a trava. Quem tem `idp_operator` e insere direto pode escolher uma marca que ignore revogações, o que não dá mais do que o `INSERT` direto de acesso já permite.

## Implantação e reversão

1. DBA: o bootstrap da V006 precisa existir; não há passo novo nele.
2. `migrate` com o código novo aplica a V010.
3. DBA: reaplicar a matriz de grants, que dá `EXECUTE` ao runtime. Sem isso o aceite responde `503`. A matriz continua aplicável a um banco anterior à V010.

**Com a V035, não use a receita de recuo abaixo.** Não remova `accept_invite` nem revogue a leitura de `application_access_events`. Preserve o esquema e as permissões e siga a [implantação e reversão do OAuth](oauth-intencao.md#implantação-e-reversão).

**Recuo histórico da V010.** O restante desta seção vale só para esse recuo. Voltar o código não basta: a conferência antiga não conhece a função nem os privilégios novos e o `migrate` anterior recusa o banco. Antes dele, o DBA executa:

```sql
BEGIN;
DROP FUNCTION idp_api.accept_invite(uuid, uuid, text, uuid);
REVOKE ALL ON public.application_invitations, public.application_access_events FROM idp_api_owner;
COMMIT;
```

A tabela de convites e a coluna `invitation_id` ficam sem uso, com o histórico preservado. Os acessos já concedidos continuam. Convites pendentes deixam de ser aceitáveis; ao voltar à V010, os que ainda estiverem no prazo e sem revogação voltam a valer.

## Entrega por e-mail (V013)

Todo convite novo registra, no mesmo commit, uma intenção de entrega em `invitation_deliveries`, inclusive quando inserido por SQL. Convites anteriores à V013 não são enviados. A autoridade e o aceite continuam os da V010.

```sh
clojure -M -m poc-idp.cli mailer run   # credencial própria do emissor
clojure -M -m poc-idp.cli delivery list '<realm-uuid>'   # variáveis administrativas
clojure -M -m poc-idp.cli delivery retry '<realm-uuid>' '<delivery-uuid>'
```

| Variável do emissor | Uso |
| --- | --- |
| `IDP_MAILER_DATABASE_URL`, `_USER`, `_PASSWORD` | login membro de `idp_mailer`; a URL aceita o fallback `IDP_DATABASE_URL` |
| `IDP_SMTP_PORT` | porta do [coletor local](smtp-local.md), sempre em `127.0.0.1` |
| `IDP_SMTP_FROM` | remetente fixo, em domínio reservado de teste |
| `IDP_PUBLIC_ORIGIN` | origem usada nos endereços da mensagem |
| `IDP_SMTP_READ_TIMEOUT_MS` | opcional, de 1 a 60000, padrão 5000 |

O mesmo comando envia depois a [recuperação de senha](recuperacao-de-senha.md#envio-por-e-mail), com login e chave próprios, quando configurada.

Toda a configuração é validada antes de abrir o banco. Antes de reservar e antes de concluir, o emissor confere que a conexão não registra parâmetros; caso contrário sai com `unsafe_database_logging`, sem gastar tentativa na reserva.

A mensagem tem assunto fixo `Convite de acesso`, vai ao e-mail da conta e traz organização, aplicação, endereços de login e de aceite e a validade. Destinatário fora dos domínios reservados é falha permanente antes de qualquer conexão.

### Uma passada

`mailer run` trata o que está elegível **agora** e termina. Não dorme até a próxima espera: quem opera o executa de novo. Uma passada trata no máximo 100 candidatos (`data.more: true` se parou nisso). Se restarem apenas candidatos com chave ou realm ocupados, repete até 10 vezes a cada 200 ms e encerra com `data.busy: true`.

`data.results` traz, por item, `delivery_id` e `attempt`, `send` (`accepted`, `temporary`, `permanent` ou `uncertain`), `stage`, `code` e `finish` (`recorded` ou `stale`), ou `delivery_id` e `discarded`. Não traz destinatário, convite nem identificador de tentativa.

### Elegibilidade

A cada reserva a função revalida, com a trava do realm, o que o aceite exigiria:

| Situação | Estado | `last_outcome` |
| --- | --- | --- |
| convite vencido, consumido ou com `revoke` posterior, mesmo sem mudança | `cancelled`, definitivo | `expired`, `consumed`, `revoked` |
| conta suspensa ou realm desativado | `failed`, reprocessável | `unavailable` |
| quinta reserva vencida sem conclusão | `failed` | `lease_expired` |

A revalidação vale no momento da reserva. Uma revogação confirmada depois dela e antes do aceite do coletor não impede a mensagem; o aceite do convite continua recusado.

### Reserva e prazos

- A reserva dura 40 s e é por entrega. `lease_expires_at` é calculado pelo relógio do banco **dentro** da reserva; ela só fica visível aos outros no commit, um pouco depois. O emissor confirma esse commit antes de falar SMTP.
- Cada reserva tem identificador próprio. Só a tentativa vigente e não vencida conclui; o vencimento é avaliado depois de travar a linha. Conclusão vencida ou antiga devolve `stale` e não altera nada.
- **Reserva abandonada** (queda antes ou depois do envio): não há conclusão. Volta a ser elegível quando os 40 s vencem, respeitado o intervalo do destinatário, e gasta nova tentativa.
- **Falha registrada**, temporária ou incerta: espera 1, 5, 15 e 60 minutos depois das tentativas 1 a 4. Permanente para na primeira.
- O teto é de 5 reservas. Não há sexta automática. A linha de uma quinta abandonada só muda na próxima passada do emissor.
- Entre reservas concedidas ao mesmo **(realm, e-mail normalizado)** há no mínimo 30 s, somadas todas as aplicações, convites e tentativas do par. Quem está no intervalo é pulado sem mudar de estado nem gastar tentativa. Outro destinatário, e o homônimo de outro realm, seguem.

O limite é de espaçamento entre reservas. Não promete espaçamento de chegada, e não é um limite global por caixa postal: o mesmo endereço em dois realms tem dois limites.

**Duplicata é possível.** Se o coletor aceitar e o emissor cair antes de concluir, ou concluir depois do prazo, outra passada reenvia com o mesmo `Message-ID` (`<delivery_id@domínio do remetente>`). O efeito no acesso continua único: o convite só é consumido uma vez.

### Diagnóstico e reprocessamento

`delivery list` mostra estado, contadores, próxima tentativa, último resultado e autoria do reprocessamento, sem destinatário, convite ou tentativa. `delivery retry` devolve à fila somente uma entrega `failed` cujo convite, conta e realm ainda valham e que tenha tentativas restantes. Preserva `delivery_id` e contador e não dispensa o intervalo. Recusas: `delivery_not_found`, `delivery_not_failed`, `delivery_exhausted`, `delivery_obsolete`, `account_unavailable`. Esgotada, emita outro convite.

### Autoridade

| Papel | Fila | Funções |
| --- | --- | --- |
| `idp_mailer` (login dedicado) | nada, como em qualquer tabela | `claim_invitation_delivery`, `finish_invitation_delivery` |
| `idp_operator` | `SELECT` das colunas de diagnóstico | `retry_invitation_delivery` |
| `idp_runtime` | nada | nenhuma destas |
| `idp_api_owner` | colunas que as funções usam, sem `INSERT` | dono |

O gatilho `application_invitations_delivery` insere na fila com a autoridade do dono das tabelas; a função dele recusa outra origem e não tem `EXECUTE` para terceiros.

Bootstrap, `migrate` e a matriz de grants recusam com `42501`, sem revogar nada: acesso à fila além da tabela acima (por `PUBLIC`, herança ou `SET ROLE`); emissor somado a outro papel do serviço, com tabela ou com outra função de `idp_api` por qualquer papel assumível; escrita do hash de senha; `EXECUTE` alheio, dono diferente, vínculo extra ou ausente do gatilho. O `migrate` repete a conferência depois de criar os objetos, na mesma transação, o que alcança `ALTER DEFAULT PRIVILEGES`; nesse caso a mensagem diz `após criar os objetos` e nada é aplicado. A aplicação manual dos arquivos por `psql` não faz essa repetição.

### Implantação

1. DBA: reaplicar o bootstrap, que cria o papel `NOLOGIN` `idp_mailer`.
2. DBA: criar o login do emissor, conceder `GRANT idp_mailer TO <login>` e zerar os dois limites neste banco: `ALTER ROLE <login> IN DATABASE <banco> SET log_parameter_max_length = 0;` e o mesmo para `log_parameter_max_length_on_error`.
3. `migrate` com o código novo aplica a V013.
4. DBA: reaplicar a matriz de grants, que dá `CONNECT`, `USAGE` e `EXECUTE` a `idp_mailer`.

### Reversão

Pare o emissor. Antes de usar o código anterior, o DBA executa:

```sql
BEGIN;
DROP TRIGGER application_invitations_delivery ON public.application_invitations;
DROP FUNCTION public.enqueue_invitation_delivery();
DROP FUNCTION idp_api.claim_invitation_delivery();
DROP FUNCTION idp_api.finish_invitation_delivery(uuid, uuid, text, text, integer);
DROP FUNCTION idp_api.retry_invitation_delivery(uuid, uuid, uuid);
REVOKE USAGE ON SCHEMA idp_api FROM idp_mailer;
REVOKE ALL ON public.invitation_deliveries FROM idp_api_owner, idp_operator;
REVOKE ALL ON public.applications FROM idp_api_owner;
REVOKE SELECT (display_name) ON public.realms FROM idp_api_owner;
REVOKE SELECT (email) ON public.realm_users FROM idp_api_owner;
COMMIT;
```

A tabela fica sem uso, com o histórico preservado, e `idp_mailer` fica sem privilégios. Convites criados enquanto revertida não geram intenção, nem depois. Ao voltar à V013, intenções pendentes ainda válidas voltam a ser elegíveis.
