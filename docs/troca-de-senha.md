# Troca da própria senha

Uma conta autenticada no realm troca a própria senha informando a atual (AUTH-05). Não há recuperação por e-mail, tela própria nem troca de senha de terceiros.

## Pedido

`POST /realms/<realm-uuid>/password`, com o cookie de sessão desse realm e `Origin` igual a `IDP_PUBLIC_ORIGIN`. O corpo é `application/x-www-form-urlencoded`, com três campos:

| Campo | Conteúdo |
| --- | --- |
| `csrf` | o mesmo valor do cookie CSRF do realm, como no login e no logout |
| `current_password` | senha atual |
| `new_password` | senha nova |

A conta sai somente da sessão. Identificadores no corpo são ignorados, e senha na URL não é lida.

| Resposta | Quando |
| --- | --- |
| `303` para `login`, com o cookie de sessão expirado | senha trocada |
| `400` | senha ausente, vazia ou campo repetido |
| `401` | sem sessão válida no realm, inclusive conta suspensa, ou contexto que mudou durante a troca |
| `403` | `Origin` ou CSRF; realm inativo; senha atual errada ou limite de tentativas, com a mesma página |
| `404` | realm inexistente ou método diferente de `POST` |
| `413` | corpo acima de 8 KiB |
| `503` | banco indisponível, falha ao gravar, hashing ocupado ou conexão que possa registrar parâmetros (`delegated_write_refused` no log) |

`400`, o `403` de `Origin`/CSRF e o `401` de um pedido que já chega sem sessão válida não consomem tentativa. O `401` de um contexto que mudou durante a troca consome. Uma recusa não renova os prazos da sessão. O log HTTP registra status, `origin_match` e `csrf_match`, sem caminho, corpo, e-mail, senha, hash, token ou cookie.

## O que acontece

1. A sessão é lida sem renovação.
2. A senha atual passa pela mesma autenticação do login: a tentativa é reservada e confirmada em transação própria, antes do Argon2id.
3. O hash novo é calculado fora de transação e da trava do realm.
4. Numa transação READ COMMITTED, `idp_api.change_password` toma a trava do realm e revalida conta, geração (`auth_epoch`), realm e sessão.
5. No mesmo commit: grava o hash, incrementa `auth_epoch`, apaga **todas** as sessões da conta no realm, inclusive a usada, e audita.

Com duas trocas simultâneas da mesma conta, uma grava e a outra recebe `401`. Um login iniciado com a senha antiga não emite sessão depois da troca, porque a geração mudou. O mesmo e-mail em outro realm é outra conta e não muda.

## Limite de tentativas

É a janela do login: cinco tentativas em quinze minutos por realm e e-mail, **inclusive as certas**, somando login e troca. Trocar a senha não zera o contador. Se a troca for a quinta tentativa, a próxima entrada, já com a senha nova, pode precisar esperar o restante da janela.

## Auditoria

O evento entra em `user_admin_events` com `action: change_password`, `user_id` e `actor_user_id` iguais ao titular, `actor_role` e `connection_role` do runtime, `result: changed`, `outcome: state_changed`, `sessions_revoked` e a correlação da requisição (`x-correlation-id`). O operador o lê com `user events` e `user event`. Recusas não geram evento. Senha e hash não são gravados na auditoria.

## Banco

A V011 amplia a restrição de ação de `user_admin_events`, concede ao dono da função `UPDATE` somente da coluna `password_hash`, sem `SELECT` dela, e cria a função. A restrição mantém o nome `user_admin_events_action_v006_check`: a V006 recria a lista antiga quando não a encontra.

| Papel | `realm_users.password_hash` | `idp_api.change_password` |
| --- | --- | --- |
| `idp_runtime` | `SELECT`, sem `UPDATE` | `EXECUTE` |
| `idp_operator` | `SELECT`, sem `UPDATE` | não executa |
| `idp_api_owner` | `UPDATE`, sem `SELECT` | dono |

A conferência da fronteira `idp_api` (V006 e bootstrap) aceita a função só com essa assinatura, dono e ACL: fora o dono, apenas o login do runtime configurado executa. Ela e a matriz de grants também recusam com `42501` qualquer `UPDATE` de `password_hash` alcançável por `PUBLIC`, runtime, operador ou provisionador, inclusive por tabela, coluna, herança, papel assumível com `SET ROLE` ou pelo migrador. Superusuários e `idp_migrator` são a manutenção confiável. A recusa não revoga nada: o DBA retira o desvio. Antes de enviar token e hash, o aplicativo confere na mesma conexão que parâmetros não são registrados. Uma violação de integridade dentro da função é relançada só com o nome da restrição, porque o `DETAIL` do PostgreSQL levaria parte do hash novo ao log.

As três guardas (bootstrap, V006 no `migrate` e matriz de grants) conferem o estado no momento em que executam e não monitoram concessões feitas depois. Um `UPDATE` concedido em seguida passa despercebido por elas até uma nova execução.

Login do runtime diferente de `idp_runtime`: vale o cuidado descrito no [convite](convite.md#banco), e agora também para `change_password`. Em `test/fixtures/grants.sql`, adaptar o destinatário dos `GRANT`s não basta: o DBA também acrescenta o login alternativo à lista de serviços da conferência de `password_hash` (`g.rolname IN ('idp_runtime', 'idp_operator', 'idp_admin')`). Sem isso, a matriz não examina um `UPDATE` concedido a esse login, a menos que ele seja membro de um dos três papéis. Ao trocar o login, o DBA retira o `EXECUTE` do anterior nas duas funções.

## Implantação

1. DBA: o bootstrap da V006 precisa existir; não há passo novo. Se for reaplicado, use o desta versão, que conhece a função nova.
2. `migrate` com o código novo aplica a V011.
3. DBA: reaplicar a matriz de grants, que dá `EXECUTE` ao runtime. Sem isso a troca responde `503`, depois de consumir a tentativa.

## Reversão

Voltar o código não basta: a conferência anterior não conhece a função nem o privilégio e o `migrate` antigo recusa o banco. Antes dele, o DBA executa:

```sql
BEGIN;
DROP FUNCTION idp_api.change_password(uuid, text, uuid, bigint, text, uuid);
REVOKE UPDATE (password_hash) ON public.realm_users FROM idp_api_owner;
COMMIT;
```

A restrição ampliada e os eventos `change_password` ficam: o código anterior não a recria, por encontrar o nome. Senhas já trocadas continuam valendo, no mesmo formato. Para voltar além da V010, faça esta reversão antes da descrita no convite.

## Limites

- O banco não consegue provar que a senha foi conferida. O runtime é o papel confiável da verificação e da comparação do PHC lido antes do rehash; um runtime comprometido poderia trocar a senha de qualquer conta.
- Rehash só ocorre depois de senha válida, antes de limpar o `char[]` e antes de adquirir a trava do realm. Sob a trava, mudança de geração recusa a sessão; PHC alterado na mesma geração descarta o candidato e mantém o login. A função V027 exige a sessão recém-inserida, não altera `auth_epoch` nem sessões anteriores e audita `rehash_password` sem armazenar PHC.
- A política nova vale ao provisionar, trocar ou recuperar senha. Login legado não exige 15 pontos de código nem aplica a lista comum; senhas legadas válidas continuam aceitas. Durante convivência de versões, réplicas antigas podem aceitar senhas que a versão nova recusaria em uma definição, e parâmetros Argon2id inferiores nunca devem ser implantados para reduzir hashes novos.
- Não há aviso ao titular (não há SMTP). Encerrar sessões sem trocar a senha (SES-03) não faz parte deste caso.
- Troca e rehash usam o mesmo provedor Argon2id e as mesmas duas vagas globais do processo; falta de vaga para o rehash opcional não invalida o login já verificado.
