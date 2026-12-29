# Gestão delegada de uma aplicação

Um operador concede a uma identidade de serviço um conjunto fechado de permissões em uma única aplicação de um realm. Exemplo de uso típico é consultar as contas vinculadas sem poder procurar usuários do realm inteiro. A identidade usa `client_credentials` e só recebe tokens para a gestão dessa aplicação. As sessões humanas continuam independentes.

## Preparação

Use o bootstrap, o migrador e a [matriz de privilégios](../test/fixtures/grants.sql) da mesma revisão, [nessa ordem](oauth-userinfo.md#instalação-e-reaplicação). Execute o migrador completo. Ele reaplica as definições de fronteira, aceite e entrega de convite antes de instalar a V026 e a V031. Executar uma delas avulsa deixaria as definições anteriores em uso. O runtime recebe execução de três funções, sem acesso direto às cinco tabelas de serviço.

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

Envie `POST /realms/{realm}/token` com HTTP Basic do serviço (UUID e segredo), ou com [asserção de chave](#autenticação-por-chave), sem `Origin`, como formulário UTF-8. Campos obrigatórios:

- `grant_type=client_credentials`
- `resource` igual ao emissor do realm seguido de `/management`
- `scope` com um ou mais escopos delegados, sem duplicação, separados por espaço

O resultado contém `access_token` opaco, `token_type=Bearer`, `scope` e `expires_in=300`. O serviço solicita outro token antes de vencer. Não há sessão, ID token ou refresh token. A API verifica o resumo do token, a audiência, a validade, o realm ativo e sua geração, a credencial, o serviço, a aplicação e o escopo em cada operação. A mesma trava transacional do realm ordena as alterações e a revogação. O custo é uma consulta ao banco por uso e contenção por realm. Nenhum cache compartilhado adicional é necessário.

## Autenticação por chave

Além do segredo por HTTP Basic, uma identidade de serviço pode ter uma chave pública RSA cadastrada para `private_key_jwt` (RFC 7523). É um perfil local e restrito. A rota de token aceita a asserção, e a [descoberta](oauth-descoberta.md) anuncia o método, somente quando o servidor subiu com o [emissor no banco](#emissor-no-banco) conferido. A introspecção continua só com `client_secret_basic`.

### Perfil

| Item | Regra |
| --- | --- |
| Cabeçalho | somente `alg=RS256`, `typ=client-authentication+jwt` e `kid` |
| Afirmações | `iss`, `sub`, `aud`, `jti`, `iat`, `exp` e, opcional, `nbf`; nenhuma outra |
| `iss` e `sub` | o UUID do serviço |
| `aud` | o emissor do realm, `<IDP_PUBLIC_ORIGIN>/realms/<uuid>` |
| Validade | até 60 s entre `iat` e `exp`, sem tolerância de relógio |
| `jti` | 1 a 128 caracteres ASCII visíveis, uso único por serviço |
| Tamanho | o formulário inteiro tem até 8192 bytes, e a asserção divide esse teto com os demais campos |

O IdP usa somente a chave cadastrada. Não busca chave por URL, cabeçalho ou cadeia de certificados.

### Pedido com asserção

`POST /realms/{realm}/token`, sem `Authorization` e sem `Origin`, com o formulário:

| Campo | Valor |
| --- | --- |
| `grant_type` | `client_credentials` |
| `client_id` | o UUID do serviço, em minúsculas |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | o JWT assinado |
| `resource` | o emissor do realm seguido de `/management` |
| `scope` | os escopos delegados, separados por espaço |

O corpo inteiro, já codificado, tem o teto de 8192 bytes. Acima dele a resposta é 413 `invalid_request`.

| Situação | Resposta |
| --- | --- |
| aceita | 200, o mesmo corpo do token por `Basic` |
| método desligado, cliente, chave, assinatura ou afirmações recusados, `jti` já usado | 400 `invalid_client`, sem `WWW-Authenticate` |
| `resource` diferente | 400 `invalid_target` |
| escopo fora do delegado, repetido ou ausente | 400 `invalid_scope` |
| `Origin`, `Authorization: Basic` junto, `client_secret` ou campos de outro grant | 400 `invalid_request` |
| banco, verificador ou emissor indisponível | 503 `temporarily_unavailable` |

`invalid_target` e `invalid_scope` não consomem o `jti`: a mesma asserção, corrigido o campo e ainda válida, é aceita uma vez. Depois de um 200, ou de um 503 sem confirmação, assine outra, com outro `jti`.

### Cadastro e troca de chave

O cliente gera o par e entrega só a parte pública, em um objeto JSON com exatamente `kty` (`RSA`), `use` (`sig`), `alg` (`RS256`), `kid`, `n` e `e`. O `kid` tem de 1 a 128 caracteres entre letras, dígitos, `.`, `_`, `~` e `-`. O módulo tem 2048 bits ou mais e o expoente é ímpar, a partir de 65537. O arquivo é local, regular e tem até 8192 bytes. Nome repetido, membro extra, parte privada ou objeto aninhado são recusados.

```sh
clojure -M -m poc-idp.cli service add-key "$REALM" "$SERVICE" "$PUBLIC_JWK_FILE"
```

O retorno traz o `credential_id`, e o histórico registra `rotate` com esse alvo. O `kid` não volta a ser usado no mesmo serviço, nem depois da revogação. Chaves e segredos Basic convivem, o que permite trocar de método ou de chave sem parada: cadastre a nova, mude o consumidor, confira a emissão no histórico e revogue a anterior com `service revoke`. A suspensão do serviço vale para os dois métodos.

### Emissor no banco

A emissão por asserção usa um login próprio. O login do runtime não executa a função de emissão nem pode assumir um papel que a execute.

| Variável | Conteúdo |
| --- | --- |
| `IDP_ASSERTION_DATABASE_USER`, `_PASSWORD` | login dedicado; diferentes dos do runtime |
| `IDP_ASSERTION_DATABASE_URL` | opcional; se existir, igual à URL do runtime |

A conexão usa a URL do runtime (`IDP_RUNTIME_DATABASE_URL` ou `IDP_DATABASE_URL`), sem usuário ou senha embutidos, com os mesmos limites de espera. Sem nenhuma das três variáveis o método fica desligado e nada muda.

Com qualquer uma delas, o servidor só sobe se a configuração estiver completa, a origem pública for HTTPS e, numa conexão de cada pool:

- os dois logins efetivos forem diferentes;
- o runtime não for superusuário nem tiver `CREATEROLE`, ler a chave pública e não alcançar a emissão, por herança ou `SET ROLE`;
- o emissor não tiver atributo administrativo nem outro papel além de `idp_assertion_issuer` (`NOLOGIN`), execute a emissão e nenhuma outra função de `idp_api`;
- os parâmetros do emissor não forem para o log.

Só o pool conferido chega à rota de token. O servidor nunca emite por asserção com a conexão do runtime. A recusa fecha os pools e não mostra usuário, senha nem URL. A conferência acontece na abertura. A matriz completa continua com o migrador e com `grants.sql`, que também recusam um vínculo criado depois.

Provisionamento: aplique bootstrap, migrador e matriz da mesma revisão. Um superusuário cria o login, concede somente `idp_assertion_issuer`, zera `log_parameter_max_length` e `log_parameter_max_length_on_error` para ele e entrega o segredo por canal próprio. Um criador sem superusuário, só com `CREATEROLE`, fica ligado ao login criado, e a fronteira recusa esse vínculo.

### Origens e confiança

A origem pública prevista é `https://idp.coliveira.dev`. O TLS pode terminar no ingress, com HTTP interno protegido; `IDP_PUBLIC_ORIGIN` continua com a origem HTTPS, da qual saem o emissor do realm e a audiência esperada. Nenhum cabeçalho do pedido muda esse valor.

O banco não verifica a assinatura. Quem verifica é o servidor, e o banco confia no login emissor para isso: com essa credencial é possível emitir para uma chave cadastrada sem ter a parte privada. Trate o segredo dela como o de maior alcance do processo. A separação protege contra o uso indevido da conexão web no SQL, não contra o comprometimento do processo do servidor, que tem os dois segredos.

### Recuo

Retire as variáveis `IDP_ASSERTION_DATABASE_*` e reinicie: o pool não abre, a rota recusa a asserção com 400 `invalid_client` e a descoberta deixa de anunciar o método. Depois revogue as credenciais de chave por ID, o que também retira os tokens emitidos com elas, e mantenha os segredos Basic. O esquema pode ficar. A reversão do esquema não foi testada.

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

A [jornada das demos](../demos/README.md) cobre o uso pela SDK. O seletor `--service-tests` da integração verifica, adicionalmente, retirada de credenciais, suspensão, isolamento, repetição, rejeição de convites obsoletos, autoria e alvos do histórico, linhas antigas e o administrador vinculado. O seletor `--assertion-integration-tests` verifica a autenticação por chave com banco descartável: a conferência dos logins na abertura, a jornada pela rota, a reaplicação do migrador sobre base populada e a matriz de privilégios. Não há envio real de e-mail. Para interromper a exposição, suspenda as identidades, retire a rota de gestão do acesso externo e preserve o esquema e as guardas de cancelamento ao recuar o binário.
