# APIs, audiências e escopos por cliente (RES-01 a RES-04, recorte TEN-06)

O operador cadastra uma API do realm em um ambiente, define os escopos dela e escolhe quais um cliente pode pedir. Usa as mesmas variáveis e a mesma role `idp_operator` dos comandos [`app`](app01-aplicacoes.md). Só existe a CLI: nada autentica, pede consentimento, emite token nem acessa a audiência.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica todas as migrações
clojure -M -m poc-idp.cli resource create '<realm-uuid>' 'lena' 'prod' 'https://api.example.test/lena'
clojure -M -m poc-idp.cli resource add-scope '<realm-uuid>' '<recurso-uuid>' 'cursos:ler'
clojure -M -m poc-idp.cli resource get  '<realm-uuid>' '<recurso-uuid>'
clojure -M -m poc-idp.cli resource find '<realm-uuid>' 'lena' 'prod'          # recupera o id
clojure -M -m poc-idp.cli client set-scopes '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>' 'cursos:ler'
clojure -M -m poc-idp.cli client get-scopes '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>'
```

| Comando | `data` |
| --- | --- |
| `resource create`, `get`, `find`, `add-scope` | `id`, `realm_id`, `resource_key`, `environment`, `audience_uri`, `created_at`, `scopes` |
| `client get-scopes` | `realm_id`, `application_id`, `client_id`, `resource_id`, `scopes` |
| `client set-scopes` | o mesmo, mais `changed` |

As escritas trazem também `correlation`, a gravada na auditoria, repetida no envelope. `scopes` vem em ordem.

## Modelo

- Há um cadastro por realm, chave lógica e ambiente. A chave identifica a API e o ambiente é sempre informado; o mesmo ambiente tem várias APIs. Cada cadastro é uma **instância**, com audiência e escopos próprios.
- A instância é do realm, não de uma aplicação. Um cliente de qualquer aplicação do realm pode receber escopos dela.
- O mesmo nome de escopo em duas instâncias são dois escopos. Um cliente autorizado em `dev` e em `prod` tem dois conjuntos, gravados e lidos à parte. Nada soma entre instâncias.
- A permissão do cliente não é acesso de conta. Uma emissão futura precisa dos dois: o [acesso da conta à aplicação](acesso-direto.md) e o escopo permitido ao cliente. Este recorte não altera o acesso.

## Conjunto permitido

`client set-scopes` **substitui** o conjunto do cliente naquela instância pelo que vier no comando. Sem nenhum escopo, o conjunto fica vazio e nega tudo: confira o comando antes de executar, porque um comando truncado retira permissão. Nome repetido conta uma vez. Um escopo não definido na instância recusa o comando inteiro, sem alterar o conjunto anterior. Cliente sem nenhuma substituição também tem conjunto vazio.

Repetir o mesmo conjunto responde `changed: false` e fica registrado.

**Todo `client set-scopes` desliga a [renovação do vínculo](#política-de-renovação-por-vínculo), mesmo repetindo o conjunto.** `changed` fala só dos escopos: `changed: false` não quer dizer que a política foi preservada. A versão nova também encerra em definitivo a renovação das [famílias já emitidas](oauth-renovacao.md#o-que-interrompe-a-renovação).

## Política de renovação por vínculo

Cada vínculo (cliente e instância de API) tem um indicador de renovação, desligado por padrão. Com o vínculo ligado, a tela de consentimento mostra o aviso de renovação, e a aprovação permite ao cliente confidencial receber um [refresh token](oauth-renovacao.md). **Mantenha-o desligado fora dos ensaios.** A primeira instalação da V022 exige todos os vínculos desligados, e nenhum consentimento anterior a ela gera refresh.

```sh
clojure -M -m poc-idp.cli client get-refresh '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>'
clojure -M -m poc-idp.cli client set-refresh '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>' on '<marca>'
clojure -M -m poc-idp.cli client set-refresh '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<recurso-uuid>' off
```

| Comando | `data` |
| --- | --- |
| `client get-refresh` | `realm_id`, `application_id`, `client_id`, `resource_id`, `scopes`, `scope_mark`, `refresh_enabled`, `refresh_changed` |
| `client set-refresh` | os quatro IDs, `policy_status`, `scope_mark`, `refresh_enabled` e, quando gravou, `correlation` |

`get-refresh` lê num só instantâneo a versão vigente do vínculo: os escopos em ordem, a marca (`scope_mark`, o número da versão) e o indicador. `refresh_changed` diz se o indicador difere do da versão anterior, contando versão ausente como desligada. Assim aparece uma renovação desligada por `set-scopes`, mesmo por uma CLI antiga e com os mesmos escopos. Ele olha só as duas últimas versões: outra substituição depois disso volta a `false`. Sem versão, `scope_mark` é nulo, `scopes` vazio e os dois indicadores são `false`.

**Ligar** é sempre explícito e sobre uma versão conferida:

1. rode `get-refresh` e confira os escopos;
2. rode `set-refresh ... on <marca>` com o `scope_mark` lido.

A marca precisa ser a da versão vigente, mesmo que o indicador já esteja ligado. Se outra escrita passou na frente, o comando responde `stale_scope_mark` e não altera nada: consulte de novo, confira os escopos e decida. A CLI não repete a ativação sozinha. Ligar exige realm ativo, cliente confidencial não suspenso, versão existente e conjunto de escopos não vazio.

**Desligar** não leva marca e vale sobre o estado mais recente, inclusive com o realm desativado ou o cliente suspenso, e pode ser repetido. Vínculo válido sem versão responde `unchanged`, com `scope_mark` nulo e `refresh_enabled` falso. Quando grava versão, o `off` encerra a renovação das famílias já emitidas, e ligar de novo não as reativa. Ele não revoga a concessão nem tokens de acesso já assinados.

### Ordem das respostas de `set-refresh`

Primeiro a forma dos argumentos (`usage_error`, `invalid_uuid`, `invalid_scope_mark`), sem abrir o banco; em seguida, a autoridade do login (`operator_required`). Depois, a primeira condição que valer:

| | Condição | `on` | `off` |
| --- | --- | --- | --- |
| 1 | vínculo inválido ou ausente, ou cliente público | `refresh_unavailable` | `refresh_unavailable` |
| 2 | realm inativo, cliente suspenso ou vínculo sem versão, **qualquer que seja a marca** | `refresh_unavailable` | segue para a 5 |
| 3 | marca diferente da vigente, mesmo que a versão vigente esteja vazia ou já ligada | `stale_scope_mark` | não se aplica |
| 4 | versão vigente sem escopos | `refresh_unavailable` | segue para a 5 |
| 5 | o valor pedido já é o vigente (sem versão, o vigente é desligado) | `unchanged` | `unchanged` |
| 6 | nenhuma das anteriores | `ok` | `ok` |

Assim, repetir `on` com a marca vigente de um vínculo ligado responde `refresh_unavailable`, não `unchanged`, enquanto o realm estiver inativo ou o cliente suspenso. Um conjunto esvaziado depois da consulta responde `stale_scope_mark` à marca antiga e `refresh_unavailable` à nova.

`get-refresh` só responde com o realm ativo, como `get-scopes`; com ele inativo, `off` continua disponível. A linha 1 é de `set-refresh`: `get-refresh` de um cliente público responde com `refresh_enabled` falso, e de um vínculo ausente, `not_found`.

`policy_status` é `ok` (gravou uma versão nova) ou `unchanged` (já era o valor pedido; nada foi gravado e não há `correlation`). A versão nova copia os escopos vigentes, com `changed` falso, ator, login de conexão e correlação; o histórico não muda. Como a marca muda a cada gravação, a anterior deixa de servir.

`commit_unknown` significa que o banco pode ter gravado. A CLI não reenvia o pedido sozinha.

- **Realm ativo:** consulte o estado atual com `client get-refresh`.
- **Pedido `off` e a intenção de desligar continua:** pode repetir o `set-refresh ... off`, mesmo com o realm inativo. É idempotente e não exige reativar o realm.

A consulta mostra o estado vigente, e a repetição do `off` responde `ok` ou `unchanged` sobre ele. Nenhuma das duas diz se a tentativa anterior chegou a confirmar.

## O que é imutável

Não há comando para alterar ou remover instância, chave, ambiente, audiência ou escopo do catálogo. Um nome errado fica. Para deixar de usar um escopo, retire-o dos conjuntos dos clientes. Uma audiência ocupada não é liberada.

## Valores aceitos

Os valores são gravados e comparados como foram escritos, sem normalizar. Passe-os entre aspas no shell.

- **Chave e ambiente:** 1 a 63 caracteres entre `a-z`, `0-9` e hífen, sem começar por hífen. Maiúsculas são recusadas, não convertidas.
- **Audiência:** URI `https` absoluta, com host, ASCII visível, até 2048 bytes. São recusados credenciais, query (mesmo um `?` vazio), fragmento e `*`. Não há busca na rede. É única no realm, inclusive entre ambientes e chaves. A comparação é literal: `https://api.example.test/lena`, `.../lena/`, `https://API.example.test/lena` e `https://api.example.test:443/lena` são quatro audiências diferentes. Quem validar `aud` no futuro precisa usar exatamente o texto cadastrado.
- **Escopo:** `scope-token` da [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3) sem `*`, de 1 a 128 caracteres ASCII visíveis, sem espaço, aspas ou barra invertida. Sensível à caixa e sem hierarquia ou curinga.
- **Nomes reservados pelo perfil local:** `openid`, `offline_access`, `profile`, `email`, `address` e `phone` são recusados, para o cadastro imutável não ocupar nomes do OpenID Connect. A recusa é exata: `conta:email` e `Email` são aceitos.

## Recusas

| Recusa | `error.code` | Saída |
| --- | --- | --- |
| chave, ambiente, audiência ou escopo fora das regras (o texto não é ecoado) | `invalid_resource_key`, `invalid_environment`, `invalid_audience_uri`, `invalid_scope` | 3 |
| chave já cadastrada no ambiente | `resource_exists` | 4 |
| audiência já usada no realm | `audience_in_use` | 4 |
| escopo já definido na instância | `scope_exists` | 4 |
| conjunto com escopo não definido na instância | `unknown_scope` | 4 |
| login sem `idp_operator` | `operator_required` | 4 |
| instância, aplicação ou cliente ausente ou de outro escopo | `not_found` | 4 |
| realm desativado ou ausente | `realm_unavailable` | 4 |
| marca que não é um inteiro positivo dentro do `bigint` (o texto não é ecoado) | `invalid_scope_mark` | 3 |
| `set-refresh on` com marca que não é a vigente | `stale_scope_mark` | 4 |
| `set-refresh` em vínculo ausente, cliente público ou sem condições de ligar | `refresh_unavailable` | 4 |
| commit de `set-refresh` sem confirmação | `commit_unknown` | 5 |

Com o realm desativado, só `client set-scopes` sem escopos e `client set-refresh ... off` são aceitos, como o `revoke` de acesso. Cadastrar, definir escopo, conceder, reduzir parcialmente, ligar a renovação e consultar são recusados. Os conjuntos continuam gravados e voltam a ser consultados na reativação.

`set-refresh` não distingue vínculo ausente de cliente que não pode ligar: os dois respondem `refresh_unavailable`, e um `off` em cliente público também.

## Banco

A V015 cria cinco tabelas, e a V021 acrescenta `client_scope_sets.refresh_enabled`. O `idp_operator` lê as tabelas e insere só nas colunas que a V015 concede; não há `UPDATE`, `DELETE` nem `TRUNCATE`. Ele lê `refresh_enabled`, mas não a informa: o cabeçalho que insere por SQL direto nasce desligado, e a política muda por `idp_api.set_client_refresh`, que entre os serviços só ele executa. Runtime, emissores e `PUBLIC` não recebem nada nas tabelas; o runtime só chega a elas por funções de `idp_api`, como a [leitura da V016](#leitura-para-o-pedido-de-autorização-v016).

| Tabela | Papel | Ligações |
| --- | --- | --- |
| `api_resources` | instância | única por chave e ambiente e por audiência no realm |
| `api_resource_registrations` | auditoria do cadastro | FK adiada recusa instância sem auditoria |
| `api_resource_scopes` | catálogo; a linha é a auditoria | instância do mesmo realm |
| `client_scope_sets` | uma linha por substituição; é a auditoria | trio realm, aplicação e cliente; instância do mesmo realm |
| `client_scope_set_items` | escopos daquela versão | versão e catálogo pela mesma instância |

Vale a última linha de `client_scope_sets` do cliente na instância, pela ordem de `id`. As anteriores ficam como histórico. Um item só entra na transação que criou a versão: a FK inclui o xid e o instante da transação, que o banco preenche e o operador não informa. Depois do commit a versão fica fechada, também para SQL direto.

A auditoria guarda ator SQL, papel de conexão, correlação e horário. Não tem comando de consulta. Em `client_scope_sets` o horário é o do início da transação.

### Ordem das versões e cópia da política (V021)

Todo `INSERT` de cabeçalho em `client_scope_sets`, inclusive por SQL direto, passa por um gatilho que exige `READ COMMITTED` (fora dele, SQLSTATE `25000`) e toma a trava do realm, a mesma de `set-scopes`. Se, depois da espera, o vínculo já tem versão com `id` igual ou maior, o número foi reservado antes da trava e o `INSERT` é recusado com `40001`. Releia o estado e decida de novo antes de repetir: repetir às cegas aplica uma decisão tomada sobre a versão superada. A CLI e `set_client_refresh` travam antes de alocar o número.

- **Cópia pela CLI:** `set-refresh` grava só por `set_client_refresh`, e a versão nova tem exatamente os escopos da vigente.
- **Versão ligada:** só o dono da API, por essa função, insere itens nela. Outro papel recebe `42501`, mesmo na transação que criou a versão.
- **Versão desligada**, inclusive a cópia do `off`: essa proteção não vale. Com SQL direto, o operador ainda pode acrescentar um escopo do catálogo na mesma transação que criou a versão. A cópia exata do `off` é a do comando da CLI, não uma garantia do banco contra SQL direto.

### Conferência de privilégios

Ao fim da V015, o `migrate` confere o dono e as ACLs das cinco tabelas e da sequência de `client_scope_sets`, por tabela e coluna. São admitidas as do `idp_operator` acima e, para o `idp_api_owner`, por coluna, a leitura da V016 e, da V021, `SELECT` de `refresh_enabled` e `INSERT` nas colunas da versão e dos itens que a cópia grava. Qualquer outra concessão, inclusive a `PUBLIC`, com repasse ou vinda de `ALTER DEFAULT PRIVILEGES`, falha com SQLSTATE `42501` (`database_permission_error` na CLI) e desfaz a transação inteira. Quando a recusa vem desta conferência, a mensagem completa, `V015: ACL incompatível: ...`, sai no log do PostgreSQL. Na reaplicação, outra guarda pode recusar antes: o `SELECT` de `refresh_enabled` concedido a `PUBLIC` pode parar na fronteira da V006, pelo acesso direto que dá ao `idp_mailer`, também com `42501`; o log traz então `emissor com acesso direto: idp_mailer em client_scope_sets`. A migração não revoga o que não concedeu:

```sql
-- conforme o que a mensagem apontar
ALTER DEFAULT PRIVILEGES FOR ROLE idp_migrator IN SCHEMA public REVOKE INSERT ON TABLES FROM idp_runtime;
REVOKE UPDATE (scope) ON public.client_scope_set_items FROM idp_operator;
```

Uma role de leitura para monitoramento ou backup não pode receber `GRANT` direto nestas tabelas; use vínculo a `pg_read_all_data`.

Fica a cargo do DBA, fora desta conferência: quem é membro de `idp_operator` e de papéis predefinidos como `pg_write_all_data`, superusuários, a posse do schema e do banco, e alterações feitas entre uma migração e outra.

### Reaplicação e deriva dos gatilhos

Cada `migrate` reaplica todas as migrações numa transação. Quando `refresh_enabled` já existe, a V021 confere antes os gatilhos `client_scope_sets_version_order` e `client_scope_set_items_refresh_closed`. Gatilho ausente, desligado, com outra função, fora de `BEFORE INSERT` por linha ou com condição `WHEN` falha com SQLSTATE `55000` (`database_error` na CLI; o nome sai no log do PostgreSQL) e desfaz a transação inteira.

**Audite o histórico antes de restabelecer o gatilho:** sem ele pode ter entrado versão fora de ordem ou item em versão ligada. Em cada vínculo, compare a ordem de `id` com a dos horários e os escopos de cada versão ligada com os da anterior. O horário (`occurred_at`) é o início da transação, não o commit: uma ordem diferente da de `id` não prova anomalia, e o horário não prova a ordem dos commits. Um achado pede exame, e não achar nada não prova integridade. Só então restabeleça o gatilho como a V021 o define, ativo, e rode `migrate` de novo.

A conferência vê a deriva presente na hora: não a desfeita entre duas migrações, nem o corpo de função trocado.

## Limites

- No cadastro, no catálogo e nos conjuntos, só a CLI confere se o realm está ativo e calcula `changed`. Quem tem `idp_operator` e usa SQL direto pode cadastrar ou conceder em realm desativado e registrar `changed` falso. O banco garante escopo, ligações, auditoria, fechamento da versão, os pisos de formato, a ordem das versões e, em `set_client_refresh`, as condições para ligar.
- A ordem por `id` no vínculo vale para SQL direto enquanto o gatilho da V021 estiver como ela o define; dono da tabela ou superusuário podem alterá-lo. A instalação da V021 não confere o histórico anterior.
- O fechamento da versão depende de o par xid e instante não se repetir. Numa restauração lógica a contagem de xid recomeça, e o instante é o que separa; um relógio do servidor atrasado até o microssegundo exato, junto com o mesmo xid, não é coberto.
- O piso da audiência no banco não repete a validação de sintaxe completa da URI, feita pela CLI.
- Não há listagem de instâncias nem consulta da auditoria.

## Leitura para o pedido de autorização (V016)

A V016 cria `idp_api.read_oauth_client(p_realm uuid, p_client uuid, p_audience text)`, a leitura que um `/authorize` futuro fará para saber qual cliente pediu, para onde pode devolvê-lo e o que ele pode pedir na API indicada (OAuth-02, RES-05). Ela só lê: não há rota, código, token nem acesso concedido.

| Situação | Linhas | `resource_id`, `resource_key`, `environment`, `audience_uri` | `scopes` |
| --- | --- | --- | --- |
| cliente ausente, de outro realm, ou realm desativado | 0 | | |
| `p_audience` nula ou que não é a de uma instância do realm | 1 | nulos | `{}` |
| instância sem conjunto para o cliente, ou com o último vazio | 1 | preenchidos | `{}` |
| instância com escopos na última versão | 1 | preenchidos | em ordem |

A linha traz sempre `application_id` e `redirect_uri` do cadastro, também quando a API é desconhecida, para o chamador validar o retorno antes de devolver o erro. A audiência é comparada como texto, sem normalizar. Vale a última linha de `client_scope_sets`; versões anteriores nunca voltam a valer. `scopes` vazio nega.

Em Clojure, `poc-idp.oauth.client/read-client` recebe a conexão ou transação do chamador, o realm e o `client_id` como `UUID` e a audiência ou `nil`:

```clojure
(jdbc/with-transaction [tx runtime-ds]
  (oauth-client/read-client tx realm-id client-id audience))
;; nil, ou
;; {:client   {:id :realm_id :application_id :redirect_uri}
;;  :resource nil ou {:id :realm_id :audience_uri :resource_key :environment}
;;  :scopes   #{}}
```

`:client` e `:resource` têm as chaves que a [borda do pedido](oauth-pedido.md) (`poc-idp.oauth.request`) espera para o cliente e a API. Um texto que não poderia ser uma audiência cadastrada, como um com NUL ou espaço, não é enviado ao banco e vale como desconhecido.

A função exige `READ COMMITTED` (SQLSTATE `25000`) e lê tudo em um único comando. Ela não toma a trava do realm: quem precisar ver o resultado de uma escrita em andamento, ou gravar com base na leitura, chama `auth/lock-realm!` antes, em comando separado e na mesma transação.

### Privilégios

A função é `SECURITY DEFINER`, do `idp_api_owner`, com `search_path` fixo. Para ela, o dono recebe `SELECT`, sem repasse, só nas colunas que a função usa de `application_clients`, `api_resources`, `client_scope_sets` e `client_scope_set_items`; auditoria, horários e xid ficam fora. `PUBLIC` não executa. O `EXECUTE` é somente do login do runtime configurado, e a migração não o concede: `test/fixtures/grants.sql` o dá ao `idp_runtime`. Com outro login, o DBA concede `GRANT EXECUTE ON FUNCTION idp_api.read_oauth_client(uuid, uuid, text) TO <login>`, e `migrate` e bootstrap recebem `idp.runtime_login` ([convite](convite.md)).

`migrate`, o bootstrap e `grants.sql` recusam (`42501`):

- qualquer login que não seja o runtime configurado e que alcance o `EXECUTE`, por concessão, herança ou `SET ROLE` sem herança, mesmo com log de parâmetros zerado;
- alcance da função somado à autoridade de operador, provisionador ou emissor;
- qualquer acesso do runtime a `application_clients`: direto, por coluna, por `PUBLIC`, por herança ou por papel que ele possa assumir. O `idp_operator` conserva o da V008;
- no PostgreSQL 17 ou mais novo, `MAINTAIN` em `application_clients` para o runtime ou o `idp_api_owner`, inclusive por `pg_maintain`. No 16 o privilégio não existe e o nome não é consultado.

`migrate` e o bootstrap recusam ainda concessão nominal da função a outro papel e coluna a mais, ou com repasse, para o dono. Superusuários e o `idp_migrator` são a manutenção confiável e ficam fora; qualquer outro login membro do runtime ou do migrador, inclusive só com `ADMIN`, é recusado. `grants.sql` lê o login configurado de `idp.runtime_login`, como o bootstrap; com outro login, adapte também os destinatários das concessões.

### Implantação

Em banco já instalado, o bootstrap do DBA não precisa ser repetido: aplique `migrate` como `idp_migrator`, depois `grants.sql` (ou o `GRANT` acima) e só então o código que chamar a função. Sem a V016 a chamada falha com função inexistente; sem o `EXECUTE`, com `42501`. Se o bootstrap for reaplicado, use o da mesma versão: o anterior não conhece a função e recusa.

### Reversão

**Com a V021 aplicada, não faça esta reversão.** Não execute o `migrate` da V020 nem de versão anterior sobre ela, não revogue as concessões abaixo e não recue o esquema da V020: a política depende deles. Não há reversão de esquema escrita para a V021.

Esta receita SQL retira a V016 e só se aplica ao esquema V016, antes da V017. Não a execute em um esquema V024 ou V025 nem rode nele migrador, bootstrap ou matriz de revisão anterior. Na V024 e na V025, preserve dados, ACLs, guardas e migrador. O recuo documentado é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco; na V025, vale também o [recuo do guia UserInfo](oauth-userinfo.md#recuo-na-v025).

Voltar o código basta para a aplicação, que na versão anterior não chama a função. O `migrate` da versão anterior, porém, recusa um banco com a função e as concessões da V016. Antes dele, como `idp_migrator`, em uma transação:

```sql
BEGIN;
SET LOCAL ROLE idp_api_owner;
DROP FUNCTION idp_api.read_oauth_client(uuid, uuid, text);
RESET ROLE;
REVOKE SELECT (id, realm_id, application_id, redirect_uri) ON public.application_clients FROM idp_api_owner;
REVOKE SELECT (id, realm_id, resource_key, environment, audience_uri) ON public.api_resources FROM idp_api_owner;
REVOKE SELECT (id, realm_id, application_id, client_id, resource_id) ON public.client_scope_sets FROM idp_api_owner;
REVOKE SELECT (set_id, realm_id, resource_id, scope) ON public.client_scope_set_items FROM idp_api_owner;
COMMIT;
```

Nenhum dado é criado, alterado ou apagado pela V016 nem pela reversão.

### Limites da leitura

- É um retrato do momento. Não confere sessão, conta, [acesso à aplicação](acesso-direto.md), PKCE ou `state`; nada disso é autorização.
- Cliente ausente e realm desativado dão o mesmo resultado.
- Quem tiver a credencial do runtime lê URI e escopos de um cliente cujos identificadores de realm e cliente conheça. Não há listagem.

## Implantação e reversão da política de renovação

`get-refresh` e `set-refresh` precisam da V021, que cria `client_scope_sets.refresh_enabled` e `idp_api.set_client_refresh`; sem ela respondem `database_schema_error`. Os demais comandos não dependem dela. Aplique `migrate` como `idp_migrator`, depois `grants.sql`, e só então use os comandos novos: o `EXECUTE` do operador vem da migração, e o do runtime nas funções novas, da matriz. Reaplicar o `migrate` não altera versões nem a política já gravada.

Voltar o código não desliga o que já foi ligado: a CLI anterior não conhece o indicador, e só um `set-scopes` dela grava uma versão desligada.

### Recuo de binário com o banco na V021

**Com a V022 aplicada, siga o [recuo do guia de renovação](oauth-renovacao.md#recuo-do-binário-para-a-v021). Com a V023, V024 ou V025 aplicada, não use este roteiro histórico nem `migrate`, bootstrap ou matriz anteriores.** O texto abaixo trata somente do banco na V021 e da volta ao binário anterior a ela. Na V024 e na V025, preserve dados, ACLs, guardas e migrador. O recuo documentado é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação); na V025, vale também o [recuo do guia UserInfo](oauth-userinfo.md#recuo-na-v025).

Só os binários voltam. Ficam o esquema, a matriz (`grants.sql`) e o migrador da V021: não rode o `migrate` anterior, inclusive por tarefa automática de implantação, não aplique a matriz antiga e não reverta o esquema. Antes de trocar os binários:

1. bloqueie novas habilitações e outras escritas de escopos, de pessoas, automações e SQL direto, deixando um só operador controlado;
2. drene: espere terminar os comandos e transações em andamento;
3. com a CLI da V021, esse operador desliga com `set-refresh ... off` cada vínculo que a consulta abaixo devolver, também em realm inativo ou com cliente suspenso;
4. repita a consulta. Só troque se não vier nenhuma linha, e mantenha o bloqueio até terminar a troca.

A consulta olha a última versão de cada vínculo e devolve só identificadores e a marca. Não há comando para isso; rode-a com o login do operador:

```sql
SELECT realm_id, application_id, client_id, resource_id, id AS scope_mark
  FROM (SELECT DISTINCT ON (realm_id, application_id, client_id, resource_id)
               realm_id, application_id, client_id, resource_id, id, refresh_enabled
          FROM public.client_scope_sets
         ORDER BY realm_id, application_id, client_id, resource_id, id DESC) AS latest
 WHERE refresh_enabled;
```

Não ligue a política enquanto houver binários das duas versões em serviço.

Este roteiro foi ensaiado só em ambiente local: PostgreSQL 17.6 descartável, nascido na V020 e atualizado para a V021; um único operador, o da fixture, desligando os vínculos com a CLI da V021; e o handler da V020 servido por um Jetty local, com chave temporária. O `migrate` anterior não foi rodado depois da atualização. O ensaio não demonstra a operação em ambiente real, o `start!` do servidor, TLS nem bloqueio distribuído dos outros escritores.

## Implantação e reversão da V015

Aplique a V015 antes de usar os comandos; sem ela eles respondem `database_schema_error`. Ela é aditiva. Para reverter, volte o código: as cinco tabelas ficam sem uso e não afetam a versão anterior.
