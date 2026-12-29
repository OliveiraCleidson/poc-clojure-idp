# Concessões OAuth do titular (RES-08, RES-09 e parte de OAuth-12)

A V019 e o adaptador `poc-idp.oauth.grants` listam e revogam as concessões de quem tem a sessão. A concessão começa no [resgate](oauth-resgate.md) do código, uma por realm e `intent_id`; código aprovado e não trocado ainda não é concessão. A [tela](#tela) usa o adaptador. A API confere online um access token pela [rota de introspecção](oauth-introspeccao.md#rota-http). O [refresh token](oauth-renovacao.md), quando emitido, pertence à concessão. O runtime não ganha acesso a tabela: só `EXECUTE` em `idp_api.list_oauth_grants` e `idp_api.revoke_oauth_grant`.

## Contrato

`ds` é o `DataSource` do runtime, ou uma `Connection` em autocommit. `realm-id`, `grant-id` e `correlation` são `UUID`, convertidos por quem chama. `session` é o token de sessão, não o digest.

`(list-grants ds realm-id session)`:

| Retorno | Quando |
| --- | --- |
| `{:status :ok :grants [{…} …]}` | concessões vigentes, da mais nova para a mais antiga |
| `{:status :ok :grants []}` | nenhuma |
| `{:status :session-invalid}` | sessão que não vale neste realm |

Cada item traz `:grant-id` (o `intent_id`), `:client-id`, `:application-id`, `:application-name`, `:resource-key`, `:environment`, `:audience`, `:scopes` (conjunto de textos), `:openid?` e `:granted-at` (`Instant` do resgate). Não traz digest nem identificador de sessão. O cliente não tem nome no cadastro: só o id.

`(revoke! ds realm-id session grant-id correlation)`:

| Retorno | Quando | Efeito |
| --- | --- | --- |
| `{:status :ok}` | concessão própria, vigente ou não | marca `revoked_at`, se ainda nula, e audita o primeiro pedido |
| `{:status :ok}` | já revogada | a marca e a auditoria anteriores ficam |
| `{:status :not-found}` | de outro titular, de outro realm, inexistente ou código não trocado | nenhum; as respostas são iguais |
| `{:status :session-invalid}` | sessão que não vale, decidida antes de olhar a concessão | nenhum |

Token ausente ou fora da forma responde `:session-invalid` sem ir ao banco. Lançam `ex-info`: `:transaction-open` (`Connection` já em transação), `:unsupported-connectable` (qualquer outro conectável, inclusive os embrulhos de `next.jdbc`) e `:unsafe-database-logging`. Falha do banco lança `SQLException`.

## Tela

A tela de sessão leva a **Concessões a aplicações**. A lista mostra, por concessão vigente do titular, o identificador da concessão, a aplicação, o identificador de cliente, o recurso, o ambiente, a audiência, os escopos, se há identificação da conta (openid) e o instante da concessão em UTC.

Duas concessões podem ser iguais em tudo, até no instante: o identificador, mostrado na seção de cada uma e associado ao botão **Revogar** por `aria-describedby`, é o que as separa. Ele é o mesmo do caminho da revogação e, sozinho, não dá acesso a nada: revogar exige a sessão do titular.

O `GET` não grava no banco e não renova o prazo ocioso da sessão. Sem cookie de CSRF, devolve `Set-Cookie` com `Path=/realms/<uuid>/`, `SameSite=Lax`, e `Secure` quando a origem é HTTPS, com o mesmo valor do campo do formulário.

| Método e caminho | Entrada | Resposta |
| --- | --- | --- |
| `GET /realms/<uuid>/grants` | cookie de sessão; sem query | a lista, também vazia; sem sessão válida, `303` ao login, sem dados |
| `POST /realms/<uuid>/grants/<grant-id>/revoke` | cookies de sessão e de CSRF; campo `csrf` | `303` de volta à lista só depois de `:ok` |

- O `POST` exige `Origin` da mesma origem configurada (esquema, host e porta), `application/x-www-form-urlencoded` sem charset ou em UTF-8, nenhuma query e só o campo `csrf`, comparado em tempo constante com o cookie `idp_csrf_<realm>`.
- Cookie de sessão ou de CSRF repetido ou sem `=`, ou qualquer vírgula no cabeçalho `Cookie`, recusa com `403`, na lista e na revogação.
- Recusa do formulário é `403`; sessão que não vale é `401`; concessão alheia e inexistente respondem o mesmo `404`. Falha do banco é `503`.
- A correlação da auditoria é a do servidor, a mesma de `X-Correlation-Id`.
- A tela não carrega script e usa a `Referrer-Policy` `same-origin`, com a qual o navegador envia a `Origin` no `POST`.

Revogar encerra só a concessão escolhida: o login e as outras ficam, e um token de acesso já emitido pode valer até expirar para quem só confere a assinatura. A família de refresh dela deixa de girar.

Limites da tela: sem paginação, confirmação em duas etapas, nome de cliente (o cadastro só tem o id) ou histórico de revogadas. Concessão aprovada numa sessão já encerrada não aparece, ainda que um token dela continue aceito até expirar por quem só confere a assinatura. O campo `csrf_match` do log fica nulo nestas rotas, como nas telas do pedido.

## Vigência

Vigente é o resgate sem `revoked_at` cuja decisão ainda vale por `idp_api.oauth_grant_eligible`, a mesma conferência do primeiro uso do código, sem o prazo dele: a sessão que aprovou segue viva, o titular e o realm ativos, cliente, destino, API e escopos consentidos, o acesso concedido sem revogação posterior à marca e nenhuma versão de escopos posterior sem algum escopo consentido.

A lista é do titular, lida de qualquer sessão válida dele no realm. Mas cada concessão depende da sessão **que a aprovou**: sair dela tira a concessão da lista, mesmo com outras sessões abertas. Acesso ou escopo retirado e reposto não a traz de volta. Uma concessão fora da lista ainda pode ser revogada por quem já tem o id.

## Revogação e auditoria

`oauth_redemptions.revoked_at` é a única autoridade, escrita pela revogação do titular, pela repetição do código ou pelo [reuso de um refresh token](oauth-renovacao.md#reuso-e-revogação). A primeira marca fica. `oauth_grant_revocations` audita **o pedido do titular**, uma linha por concessão: motivo `owner_request`, correlação, login do banco e instante do primeiro pedido. `changed` é `false` quando a concessão já estava revogada: a linha não atribui ao titular a revogação anterior. A repetição do código e o reuso do refresh não gravam linha. Nenhum serviço lê a auditoria.

A revogação não toca sessões, acesso (V009), consentimentos nem outras concessões. Um token já assinado continua aceito por quem só confere a assinatura, até expirar. Uma [consulta de introspecção](oauth-introspeccao.md#rota-http) feita depois do commit não o dá por ativo. Este recorte de OAuth-12 não encerra tokens emitidos.

## Implantação

Aplicar `migrate` e depois reaplicar a matriz. Reaplicar é seguro e preserva os dados.

## Recuo à revisão anterior

**Esta receita retira a V019 e só vale para o esquema V019, antes da V020. Com a V022, V023 ou V024 aplicada, não execute este recuo nem o [recuo além da V018](#recuo-além-da-v018).** O giro e a introspecção dependem desses objetos. O [recuo](oauth-renovacao.md#recuo-do-binário-para-a-v021) é só de binário. Na V024, preserve dados, ACLs, guardas e migrador. Use só o [recuo da aplicação](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco.

A V019 muda também a V018: `redeem_oauth_code` passa a depender de `oauth_grant_eligible`. **Revisão anterior** é a árvore inteira dela: o bootstrap, o `migrate`, a matriz `grants.sql` e o inventário do `ops-check.sh`. A matriz e o inventário atuais não servem, e o migrador anterior recusa os objetos que não conhece. O recuo remove a auditoria do banco, porque o inventário anterior não tem a tabela.

**Nenhuma remoção sem exportação íntegra, com acesso restrito e recuperação verificada.** A auditoria liga titular, concessão e correlação: tratar como dado pessoal, fora do Git, de logs, de anexos e de conversas.

**Antes de qualquer `COPY` com dados reais** (exportar, remover e restaurar), os dois itens abaixo; sem um deles, não rodar:

- **Conexão verificada ao servidor certo:** `PGSSLMODE=verify-full`, `PGSSLROOTCERT` com a CA do servidor e `PGHOST` com o nome do certificado. Conferir `\conninfo`, `current_database()` e `current_user` contra o alvo do recuo.
- **Log do banco já protegido:** quem lê o log do servidor, e por quanto tempo ele fica, segue as regras da auditoria antes do primeiro `COPY`, porque uma falha pode registrar a linha. Não reduzir logs globais para isso.

### 1. Parar o runtime

Parar todas as instâncias e confirmar que não resta conexão do login dele:

<!-- recuo:parado -->
```sql
SELECT count(*) FROM pg_stat_activity WHERE usename = 'idp_runtime' AND datname = current_database();
```

O resultado precisa ser `0`. Trocar `idp_runtime` pelo login configurado.

### 2. Exportar a auditoria

Como `idp_migrator`, de um diretório novo criado com `umask 077` (diretório `700` e arquivos `600`, só do dono), numa máquina que não seja o servidor do banco, rodar este roteiro com `psql -X -f exportar.sql 2> erro.log`:

<!-- recuo:exportar -->
```sql
\set ON_ERROR_STOP on
\set VERBOSITY terse
\copy (SELECT intent_id, realm_id, user_id, reason, changed, correlation, connection_role, occurred_at FROM public.oauth_grant_revocations ORDER BY intent_id) TO 'oauth_grant_revocations.csv' WITH (FORMAT csv, HEADER)
```

Somar o arquivo, no mesmo diretório:

<!-- recuo:somar -->
```sh
sha256sum oauth_grant_revocations.csv > oauth_grant_revocations.csv.sha256
```

Guardar o arquivo, o `.sha256` e a contagem de linhas em armazenamento cifrado, fora do banco, com acesso restrito a quem opera o recuo.

### 3. Recuperar a cópia e remover

Trazer o arquivo e o `.sha256` **do armazenamento** para outro diretório restrito e conferir. **Se a conferência falhar, parar:** o roteiro não roda.

<!-- recuo:conferir -->
```sh
sha256sum -c oauth_grant_revocations.csv.sha256
```

Dali, como `idp_migrator`, encadear a conferência e o roteiro: `sha256sum -c oauth_grant_revocations.csv.sha256 && psql -X -f remover.sql 2> erro.log`. O roteiro recusa se houver conexão do login do runtime no banco, ao começar e outra vez antes do commit; login diferente de `idp_runtime` vai em `PGOPTIONS='-c idp.runtime_login=<login>'`, como na matriz. A guarda é um retrato do instante e não substitui parar as instâncias. Ele restaura a cópia numa tabela temporária, descartada no fim, e a compara com a auditoria nos dois sentidos, sob a mesma trava e na mesma transação da remoção. Cópia incompleta, alterada ou ilegível aborta tudo: o `psql` sai com código diferente de zero e nada é removido.

<!-- recuo:remover -->
```sql
\set ON_ERROR_STOP on
\set VERBOSITY terse
BEGIN;
DO $$
DECLARE
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
BEGIN
    PERFORM pg_stat_clear_snapshot();
    IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND usename = v_runtime) THEN
        RAISE EXCEPTION 'runtime conectado: nada foi removido';
    END IF;
END $$;
LOCK TABLE public.oauth_grant_revocations IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE copia (LIKE public.oauth_grant_revocations) ON COMMIT DROP;
\copy copia FROM 'oauth_grant_revocations.csv' WITH (FORMAT csv, HEADER match)
DO $$
BEGIN
    IF EXISTS (TABLE public.oauth_grant_revocations EXCEPT ALL TABLE copia)
       OR EXISTS (TABLE copia EXCEPT ALL TABLE public.oauth_grant_revocations) THEN
        RAISE EXCEPTION 'a copia diverge da auditoria: nada foi removido';
    END IF;
END $$;
SET LOCAL ROLE idp_api_owner;
DROP FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text);
DROP FUNCTION idp_api.list_oauth_grants(uuid, bytea);
DROP FUNCTION idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid);
DROP FUNCTION idp_api.oauth_grant_eligible(uuid, uuid, timestamptz);
RESET ROLE;
DROP TABLE public.oauth_grant_revocations;
REVOKE SELECT (redeemed_at) ON public.oauth_redemptions FROM idp_api_owner;
DROP INDEX public.oauth_consents_owner_idx;
DO $$
DECLARE
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
BEGIN
    PERFORM pg_stat_clear_snapshot();
    IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND usename = v_runtime) THEN
        RAISE EXCEPTION 'runtime conectado: nada foi removido';
    END IF;
END $$;
COMMIT;
```

A tabela sai com as três chaves estrangeiras dela. `oauth_redemptions`, com `revoked_at`, não é tocada. O resgate sai na mesma transação da função de que depende: não há intervalo com um sem a outra.

### 4. Aplicar a revisão anterior

1. Com os arquivos dela: bootstrap, `migrate` e `grants.sql`.
2. Rodar a consulta `tables` do `ops-check.sh` anterior e exigir o `TABLES` dele, igual, sem exceção.
3. Só então subir o runtime anterior. Se qualquer passo falhar, o runtime fica parado.

### Falhas, logs e guarda da cópia

- Saída de erro sempre em arquivo no diretório restrito (`2> erro.log`). Ler ali; não colar em conversa, chamado ou CI.
- `VERBOSITY terse` tira `DETAIL` e `CONTEXT` do que o `psql` mostra, mas a mensagem principal ainda pode citar um valor recusado.
- No servidor, uma falha de `COPY` ou de restrição pode registrar a linha ou as chaves no log do banco, que por isso é protegido antes, como acima. Depois de uma falha, conferir o que foi registrado. Não desligar nem reduzir logs globais por isso. Conferir o SHA-256 antes evita enviar ao banco um arquivo corrompido.
- A cópia guardada, com o `.sha256` e a contagem, tem dono definido e fica pelo prazo de retenção da auditoria. Entre o recuo e a restauração ela é o único registro.
- Descartar só as cópias de trabalho (exportação e recuperação, com os `erro.log`), nunca a guardada. Apagar não garante remoção física: trabalhar em volume cifrado.

## Avançar de novo

1. Parar o runtime, como no recuo.
2. Aplicar o bootstrap e o `migrate` atuais. A V019 recria a auditoria vazia.
3. Recuperar a cópia, conferir outra vez e só então restaurar, **antes da matriz**: `sha256sum -c oauth_grant_revocations.csv.sha256 && psql -X -f restaurar.sql 2> erro.log`. Sem a matriz o runtime não executa a lista nem a revogação, e nenhum pedido novo passa na frente do antigo.

<!-- recuo:restaurar -->
```sql
\set ON_ERROR_STOP on
\set VERBOSITY terse
BEGIN;
LOCK TABLE public.oauth_grant_revocations IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE copia (LIKE public.oauth_grant_revocations) ON COMMIT DROP;
\copy copia FROM 'oauth_grant_revocations.csv' WITH (FORMAT csv, HEADER match)
INSERT INTO public.oauth_grant_revocations SELECT * FROM copia ON CONFLICT (intent_id) DO NOTHING;
DO $$
BEGIN
    IF EXISTS (TABLE copia EXCEPT ALL TABLE public.oauth_grant_revocations) THEN
        RAISE EXCEPTION 'linha gravada diverge da copia: nada foi restaurado';
    END IF;
END $$;
COMMIT;
```

Repetir o roteiro não duplica nem troca linha. Se já houver linha diferente para uma concessão da cópia, nada é restaurado: reconciliar antes.

4. Reaplicar a matriz atual, conferir o inventário atual e subir o runtime.

## Recuo além da V018

Este trecho só vale para um banco na V018, depois de a V019 ter sido retirada. Não o execute em V019 ou posterior, em especial na V024. Na V024, preserve dados, ACLs, guardas e migrador e use só o [recuo da aplicação](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco.

Só depois do recuo acima, e antes de [reverter a V018](oauth-resgate.md#implantação-e-reversão):

- **Esperar 60 s com o runtime parado.** Sem `oauth_redemptions`, um código já trocado e ainda no prazo poderia ser trocado de novo quando a V018 voltasse.
- **Tokens já emitidos continuam valendo.** O JWT de acesso vale até `exp`, 300 s depois do resgate, para quem só confere a assinatura; apagar o resgate apaga o registro da emissão (`jti`) e de `revoked_at`, não o token. Esperar os 300 s e a folga de relógio dos verificadores antes de considerá-los mortos.
- `oauth_redemptions` só é apagada depois de exportada e recuperada com as mesmas exigências da auditoria.
- A auditoria referencia o resgate: sem as linhas dele, o roteiro de restauração não se aplica. Manter a cópia guardada.

O recuo à revisão anterior é provado fora do produto, contra os arquivos originais dela, num banco descartável com dados sintéticos. Nela o armazenamento externo é simulado por diretórios do próprio contêiner, e o `psql` roda nele: não prova guarda, cifra, controle de acesso nem transporte reais. A conexão dela é local, sem TLS: a conexão verificada e a proteção do log também ficam por conta de quem opera. A segunda checagem de runtime, a de antes do commit, é exercitada com uma conexão aberta enquanto o roteiro espera a trava da auditoria, depois da primeira; uma conexão aberta depois da segunda e antes do commit não é vista.

## Limites

- Sem paginação. A lista confere cada concessão do titular sob a trava do realm, a mesma do login e do resgate.
- Só o pedido do titular é auditado; não há leitura da auditoria pelo operador nem retirada de concessão por ele.
- Sem limite de taxa.
