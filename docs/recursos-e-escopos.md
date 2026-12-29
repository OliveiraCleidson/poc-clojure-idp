# APIs, audiências e escopos por cliente (RES-01 a RES-04, recorte TEN-06)

O operador cadastra uma API do realm em um ambiente, define os escopos dela e escolhe quais um cliente pode pedir. Usa as mesmas variáveis e a mesma role `idp_operator` dos comandos [`app`](app01-aplicacoes.md). Só existe a CLI: nada autentica, pede consentimento, emite token nem acessa a audiência.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V015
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

Com o realm desativado, só `client set-scopes` sem escopos é aceito, como o `revoke` de acesso. Cadastrar, definir escopo, conceder, reduzir parcialmente e consultar são recusados. Os conjuntos continuam gravados e voltam a ser consultados na reativação.

## Banco

A V015 cria cinco tabelas. O `idp_operator` só lê e insere; não há `UPDATE`, `DELETE` nem `TRUNCATE`. Runtime, emissores e `PUBLIC` não recebem nada nas tabelas; o runtime lê somente pela [função da V016](#leitura-para-o-pedido-de-autorização-v016).

| Tabela | Papel | Ligações |
| --- | --- | --- |
| `api_resources` | instância | única por chave e ambiente e por audiência no realm |
| `api_resource_registrations` | auditoria do cadastro | FK adiada recusa instância sem auditoria |
| `api_resource_scopes` | catálogo; a linha é a auditoria | instância do mesmo realm |
| `client_scope_sets` | uma linha por substituição; é a auditoria | trio realm, aplicação e cliente; instância do mesmo realm |
| `client_scope_set_items` | escopos daquela versão | versão e catálogo pela mesma instância |

Vale a última linha de `client_scope_sets` do cliente na instância, pela ordem de `id`. As anteriores ficam como histórico. Um item só entra na transação que criou a versão: a FK inclui o xid e o instante da transação, que o banco preenche e o operador não informa. Depois do commit a versão fica fechada, também para SQL direto.

A auditoria guarda ator SQL, papel de conexão, correlação e horário. Não tem comando de consulta. Em `client_scope_sets` o horário é o do início da transação.

### Conferência de privilégios

Ao fim da V015, o `migrate` confere o dono e as ACLs das cinco tabelas e da sequência de `client_scope_sets`, por tabela e coluna. Qualquer concessão além da acima e da leitura de colunas do `idp_api_owner` (V016), inclusive a `PUBLIC`, com repasse ou vinda de `ALTER DEFAULT PRIVILEGES`, falha com SQLSTATE `42501` (`database_permission_error` na CLI) e desfaz a transação inteira. A mensagem completa, `V015: ACL incompatível: ...`, sai no log do PostgreSQL. A migração não revoga o que não concedeu:

```sql
-- conforme o que a mensagem apontar
ALTER DEFAULT PRIVILEGES FOR ROLE idp_migrator IN SCHEMA public REVOKE INSERT ON TABLES FROM idp_runtime;
REVOKE UPDATE (scope) ON public.client_scope_set_items FROM idp_operator;
```

Uma role de leitura para monitoramento ou backup não pode receber `GRANT` direto nestas tabelas; use vínculo a `pg_read_all_data`.

Fica a cargo do DBA, fora desta conferência: quem é membro de `idp_operator` e de papéis predefinidos como `pg_write_all_data`, superusuários, a posse do schema e do banco, e alterações feitas entre uma migração e outra.

## Limites

- Só a CLI confere, sob a trava do realm, se o realm está ativo, calcula `changed` e serializa as escritas. Quem tem `idp_operator` e usa SQL direto pode cadastrar ou conceder em realm desativado e registrar `changed` falso. O banco garante escopo, ligações, auditoria, fechamento da versão e os pisos de formato.
- SQL direto concorrente, sem a trava, pode confirmar versões fora da ordem de `id`.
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

A função é `SECURITY DEFINER`, do `idp_api_owner`, com `search_path` fixo. O dono recebe `SELECT`, sem repasse, só nas colunas que ela usa de `application_clients`, `api_resources`, `client_scope_sets` e `client_scope_set_items`; auditoria, horários e xid ficam fora. `PUBLIC` não executa. O `EXECUTE` é somente do login do runtime configurado, e a migração não o concede: `test/fixtures/grants.sql` o dá ao `idp_runtime`. Com outro login, o DBA concede `GRANT EXECUTE ON FUNCTION idp_api.read_oauth_client(uuid, uuid, text) TO <login>`, e `migrate` e bootstrap recebem `idp.runtime_login` ([convite](convite.md)).

`migrate`, o bootstrap e `grants.sql` recusam (`42501`):

- qualquer login que não seja o runtime configurado e que alcance o `EXECUTE`, por concessão, herança ou `SET ROLE` sem herança, mesmo com log de parâmetros zerado;
- alcance da função somado à autoridade de operador, provisionador ou emissor;
- qualquer acesso do runtime a `application_clients`: direto, por coluna, por `PUBLIC`, por herança ou por papel que ele possa assumir. O `idp_operator` conserva o da V008;
- no PostgreSQL 17 ou mais novo, `MAINTAIN` em `application_clients` para o runtime ou o `idp_api_owner`, inclusive por `pg_maintain`. No 16 o privilégio não existe e o nome não é consultado.

`migrate` e o bootstrap recusam ainda concessão nominal da função a outro papel e coluna a mais, ou com repasse, para o dono. Superusuários e o `idp_migrator` são a manutenção confiável e ficam fora; qualquer outro login membro do runtime ou do migrador, inclusive só com `ADMIN`, é recusado. `grants.sql` lê o login configurado de `idp.runtime_login`, como o bootstrap; com outro login, adapte também os destinatários das concessões.

### Implantação

Em banco já instalado, o bootstrap do DBA não precisa ser repetido: aplique `migrate` como `idp_migrator`, depois `grants.sql` (ou o `GRANT` acima) e só então o código que chamar a função. Sem a V016 a chamada falha com função inexistente; sem o `EXECUTE`, com `42501`. Se o bootstrap for reaplicado, use o da mesma versão: o anterior não conhece a função e recusa.

### Reversão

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

## Implantação e reversão da V015

Aplique a V015 antes de usar os comandos; sem ela eles respondem `database_schema_error`. Ela é aditiva. Para reverter, volte o código: as cinco tabelas ficam sem uso e não afetam a versão anterior.
