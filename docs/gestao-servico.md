# Gestão delegada de uma aplicação

Um operador concede a uma identidade de serviço um conjunto fechado de permissões em uma única aplicação de um realm. Exemplo de uso típico é consultar as contas vinculadas sem poder procurar usuários do realm inteiro. A identidade usa `client_credentials` e só recebe tokens para a gestão dessa aplicação. As sessões humanas continuam independentes.

## Preparação

Use o bootstrap, o migrador e a [matriz de privilégios](../test/fixtures/grants.sql) da mesma revisão, [nessa ordem](oauth-userinfo.md#instalação-e-reaplicação). Execute o migrador completo. Ele reaplica as definições de fronteira, aceite e entrega de convite antes de instalar a V026. Executar a V026 avulsa deixaria as definições anteriores em uso. O runtime recebe execução de duas funções, sem acesso direto às quatro tabelas de serviço.

A CLI usa o login de operador. Para emitir uma credencial e para operar o serviço, mantenha os [limites de log de parâmetros](oauth-credenciais-cli.md#antes-de-emitir) zerados nas conexões correspondentes. Use uma origem HTTPS configurada, proteja o transporte até o IdP e exclua credenciais e corpos dos logs. O servidor usa o valor configurado de `IDP_PUBLIC_ORIGIN`.

## Operação

Com `REALM` e `APPLICATION` já cadastrados, crie uma identidade com o mínimo necessário. Guarde o `data.service_id` como `SERVICE`. Cada comando é independente.

```sh
clojure -M -m poc-idp.cli service create "$REALM" "$APPLICATION" 'app:read users:read'
```

Use um arquivo novo em diretório privado fora da árvore versionada. `rotate` também emite a primeira credencial. Anote o `data.credential_id` e entregue o arquivo somente ao processo consumidor.

```sh
clojure -M -m poc-idp.cli service rotate "$REALM" "$SERVICE" "$SECRET_FILE"
clojure -M -m poc-idp.cli service history "$REALM" "$SERVICE"
```

O banco guarda o resumo da credencial. O arquivo é criado com modo 0600 sem sobrescrever. Se a entrega falhar, confira o histórico antes de tentar de novo. Um arquivo residual por si só não comprova a emissão. Para girar, use outro arquivo, mude o consumidor e confira no histórico a emissão de token com a nova credencial. Se a troca falhar, a anterior continua válida até ser revogada.

```sh
clojure -M -m poc-idp.cli service revoke "$REALM" "$SERVICE" "$OLD_CREDENTIAL"
```

A revogação retira a credencial e os tokens emitidos com ela. Em incidente com a identidade inteira, use `clojure -M -m poc-idp.cli service suspend "$REALM" "$SERVICE"`. Confira o evento no histórico e o 401 na próxima tentativa. A suspensão é definitiva nesta versão. Para mudar o teto de permissões, crie uma nova identidade e suspenda a anterior. O histórico traz as credenciais, a última emissão por credencial e até 100 eventos recentes. O uso de um token já emitido não altera o instante de emissão.

## Token

Envie `POST /realms/{realm}/token` com HTTP Basic do serviço (UUID e segredo), sem `Origin`, como formulário UTF-8. Campos obrigatórios:

- `grant_type=client_credentials`
- `resource` igual ao emissor do realm seguido de `/management`
- `scope` com um ou mais escopos delegados, sem duplicação, separados por espaço

O resultado contém `access_token` opaco, `token_type=Bearer`, `scope` e `expires_in=300`. O serviço solicita outro token antes de vencer. Não há sessão, ID token ou refresh token. A API verifica o resumo do token, a audiência, a validade, o realm ativo e sua geração, a credencial, o serviço, a aplicação e o escopo em cada operação. A mesma trava transacional do realm ordena as alterações e a revogação. O custo é uma consulta ao banco por uso e contenção por realm. Nenhum cache compartilhado adicional é necessário.

## Operações da SDK

O [modelo Smithy](../contracts/list-realm-users.smithy) define os caminhos e campos. O prefixo é `/realms/{realm}/management/{application}`. A autenticação usa apenas Bearer de serviço. A API recusa pedidos com `Origin`.

| Comando gerado | Escopo | Resultado |
| --- | --- | --- |
| GetApplication | app:read | Nome, aplicação, identidade e permissões do token |
| RenameApplication | app:rename | Altera somente o nome, até 120 caracteres |
| ListApplicationUsers | users:read | Usuários vinculados, inclusive o indicador de conta ativa |
| GrantAccess, RevokeAccess | access:grant, access:revoke | Concede ou remove o vínculo do usuário nesta aplicação |
| InviteUser | invites:create | Convite para uma conta ativa existente |
| ListInvitations | invites:read | Estado e validade dos convites |
| CancelInvitation, ResendInvitation | invites:cancel, invites:resend | Cancela ou substitui um convite pendente |
| ListApplicationEvents | events:read | Eventos de serviços desta aplicação, incluindo emissões e escritas |

As listas aceitam `limit` (20 por padrão, teto 100) e `offset` (0 por padrão). O resultado inclui `items`, `total`, `limit` e `offset`. A paginação é por identificador, sem garantia de fotografia entre pedidos. O histórico cobre as identidades de serviço. Concessões e convites que o operador faz pela CLI de contas ficam fora dele.

Escritas exigem `Idempotency-Key` com UUID por intenção. Se a resposta se perder, repita a mesma operação e argumentos com a mesma chave. Antes do replay, a API revalida o token, o realm, a credencial, o serviço, a aplicação e o escopo. Depois devolve o resultado guardado, ou 409 se a intenção mudou, sem conferir de novo o estado do alvo. O registro acompanha o evento no PostgreSQL, sem expiração automática nesta PoC. `RevokeAccess` grava evento mesmo com `changed=false` e invalida os convites anteriores do usuário nesta aplicação. O replay com a mesma chave não grava outro evento, portanto preserva convites criados depois da primeira chamada. O reenvio cria um novo convite e invalida o anterior. O cancelamento impede o aceite mesmo se o e-mail já estiver em trânsito.

Os [erros JSON](../contracts/CONVENCOES.md) usam 400 para entrada inválida, 401 para autenticação recusada, 403 para token válido sem o escopo ou de outra aplicação, 404 para alvo indisponível, 409 para conflito de repetição e 503 para indisponibilidade. Registre status, código e `x-correlation-id`. Não repita escritas com uma chave nova depois de um resultado incerto.

## Autoria e alvos do histórico

`ListApplicationEvents` e `service history` identificam o autor da mesma forma.

| Ator | Significado |
| --- | --- |
| UUID do serviço | A identidade autenticada agiu com sua credencial ou seu token |
| `cli:operator` | Um operador usou a CLI. O valor não identifica a pessoa |
| `legacy:unknown` | A linha foi gravada antes de o banco registrar autoria |

| Ação | Autor | Alvo |
| --- | --- | --- |
| create, suspend | operador | identidade de serviço |
| rotate, revoke | operador | credencial |
| issue | serviço | credencial usada |
| access:grant, access:revoke, invites:create | serviço | conta |
| invites:resend, invites:cancel | serviço | convite substituído ou cancelado |
| app:rename | serviço | aplicação |

Na API, o campo `service` informa a identidade à qual o evento pertence. Nos eventos de operador, é o serviço sobre o qual ele agiu. Linhas antigas podem não ter `target`.

O PostgreSQL grava também o papel efetivo em `actor_role` e o login da conexão em `connection_role`. Os dois são derivados no banco. O operador não escolhe esses valores nem o autor, e não tem leitura das duas colunas de papel de `service_events`. A API e a CLI não as mostram. A consulta fica com o DBA. Numa instalação que já tinha eventos, as linhas antigas ficam com o autor e os dois papéis vazios, inclusive depois de reaplicar o migrador.

Os registros de convite e de acesso escritos pelo serviço guardam, nas colunas de mesmo nome, o papel efetivo e o login da conexão. Eles não guardam a identidade do serviço. Para saber qual serviço agiu, ligue o registro ao evento de mesma `correlation` em `service_events`. Convites e concessões feitos pela CLI de contas não têm evento de serviço com essa correlação. `ListApplicationEvents` e `service history` continuam mostrando somente eventos de serviço, sem papéis.

Registros já gravados não são reescritos. Um convite criado pelo serviço numa revisão anterior pode trazer `idp_api_owner` em `actor_role`, e um evento de acesso pode trazer `service:<UUID>`. Nesses casos a correlação continua levando ao evento, e o `service_id` dele identifica o serviço.

## Alcance sobre contas

`ListApplicationUsers` mostra as contas vinculadas à aplicação, inclusive administradores vinculados, sem expor nem alterar mandato. A listagem humana `ListRealmUsers` mostra somente contas comuns, com administradores fora do detalhe, da busca, da página e do total.

## Verificação local

A [jornada das demos](../demos/README.md) cobre o uso pela SDK. O seletor `--service-tests` da integração verifica, adicionalmente, retirada de credenciais, suspensão, isolamento, repetição, rejeição de convites obsoletos, autoria e alvos do histórico, linhas antigas e o administrador vinculado. Não há envio real de e-mail. Para interromper a exposição, suspenda as identidades, retire a rota de gestão do acesso externo e preserve o esquema e as guardas de cancelamento ao recuar o binário.
