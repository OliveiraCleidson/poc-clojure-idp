# Cliente confidencial OAuth (V020)

A V020 dá a `application_clients` um tipo e guarda, para o confidencial, o verificador das credenciais dele. Este guia cobre o banco; o cadastro e as credenciais pelo operador estão nos [comandos da CLI](oauth-credenciais-cli.md). Não há client credentials (M2M). Na [rota de introspecção](oauth-introspeccao.md#rota-http) quem se autentica é a API, com a [credencial própria](oauth-introspeccao-credenciais.md), e não o cliente. No [`POST /token`](oauth-token.md) o cliente confidencial se autentica por `client_secret_basic`. O código dele é resgatado por `redeem_oauth_code_v4` (V030), que aplica `redeem_oauth_code_v3` e, por ela, `redeem_oauth_code_v2`, e o [refresh token](oauth-renovacao.md) dele gira por `rotate_oauth_refresh`. A assinatura antiga, `redeem_oauth_code`, continua no banco como contrato do servidor anterior, que não autentica cliente: por ela o confidencial recebe `invalid_grant`. Desde o [corte da V030](oauth-resgate.md#corte-das-entradas-antigas-v030) o runtime não a executa, nem a `_v2` e a `_v3`.

## Tipo do cliente

`client_type` é `public` ou `confidential`. O padrão é `public`: todo cliente anterior à V020 e todo cadastro que omite a coluna. O tipo é escolhido no cadastro, na mesma transação da auditoria de `application_client_registrations`, e não muda depois, nem por SQL de manutenção: para mudar, cadastra-se outro `client_id`.

## Credenciais

O segredo são 32 bytes aleatórios, entregues como texto base64url de 43 caracteres. O banco recebe só o **verificador**, o SHA-256 dos caracteres ASCII desse texto, em `oauth_client_credentials.secret_hash`. O segredo é gerado e calculado por quem chama; o banco não tem como conferir que recebeu um digest, e não o segredo com 32 bytes.

Cada cliente tem no máximo duas credenciais vigentes, para trocar sem parar o cliente: acrescentar a nova, mudar o cliente e retirar a antiga. A retirada é individual e definitiva.

| Função (só o operador) | Retorno |
| --- | --- |
| `idp_api.add_oauth_client_credential(p_realm, p_client, p_credential, p_secret_hash, p_correlation)` | `ok`; `limit` com duas vigentes; `not_found` para cliente ausente, público, de outro realm ou de realm inativo |
| `idp_api.retire_oauth_client_credential(p_realm, p_client, p_credential, p_correlation)` | `ok`; `unchanged` se já retirada, sem reescrever a primeira retirada; `not_found` se ausente, de outro cliente ou de outro realm |

As duas tomam a trava do realm e exigem `READ COMMITTED`. Ator (papel assumido ou login), login e correlação ficam na linha, na criação e na retirada. `p_credential` é um UUID de quem chama; repeti-lo falha com erro de integridade, sem `DETAIL`.

O operador lê `id`, `realm_id`, `application_id`, `client_id`, `slot`, `actor_role`, `connection_role`, `correlation`, `created_at`, `retired_at`, `retired_actor_role`, `retired_connection_role` e `retire_correlation`. Não lê `secret_hash`, e `SELECT *` falha com `42501`. O runtime, os emissores e `PUBLIC` não acessam a tabela.

## Resgate

| Função (até a V030, do runtime; depois, só do dono) | Cliente público | Cliente confidencial |
| --- | --- | --- |
| `redeem_oauth_code(p_realm, p_client, p_redirect_uri, p_code_hash, p_code_challenge, p_resource)` | regras da [V018](oauth-resgate.md) | `invalid_grant`, sem efeito |
| `redeem_oauth_code_v2(p_realm, p_client, p_secret_hash, p_redirect_uri, p_code_hash, p_code_challenge, p_resource)` com `p_secret_hash` nulo | regras da V018 | `invalid_client` |
| a mesma, com `p_secret_hash` de 32 bytes | `invalid_client` | com credencial vigente dele e realm ativo, regras da V018; senão `invalid_client` |

A assinatura antiga segue igual para o servidor anterior, que não conhece outro status. `invalid_client` é decidido antes de o código ser consultado: não consome, não revoga e não distingue cliente ausente, segredo errado, retirado ou de outro cliente. Autenticado, o replay de um código já trocado revoga o resgate como na V018. Verificador com tamanho diferente de 32 bytes é `22023`.

`NULL` significa que o pedido não trouxe autenticação. Um cabeçalho `Basic` malformado não pode chegar como `NULL`: quem chama recusa antes.

As duas entradas usam `redeem_oauth_code_core`, que nenhum serviço executa. O giro exige uma credencial vigente do mesmo cliente, que pode substituir a usada na emissão, e realm ativo. Sem isso responde `invalid_client` antes de consultar o token.

## Implantação

Aplicar o bootstrap, o `migrate` e reaplicar a matriz. Reaplicar é seguro. O bootstrap e o `migrate` da revisão anterior recusam um banco com a V020, sem aplicar nada; não reaplicar a matriz antiga sobre ele.

## Antes de recuar: versão do banco

**Com a V022 aplicada, o recuo de binário segue o [guia da renovação](oauth-renovacao.md#recuo-do-binário-para-a-v021).** **Os procedimentos abaixo, de [Congelar o cadastro](#congelar-o-cadastro) ao [Recuo do esquema à V019](#recuo-do-esquema-à-v019), são apenas para banco na V020.** Com a V021, V022, V023 ou V024 aplicada, não os execute nem rode migrador, bootstrap ou matriz anteriores. O recuo de binário desta etapa preserva esquema, matriz e migrador da V021 e segue o [roteiro do guia de recursos](recursos-e-escopos.md#recuo-de-binário-com-o-banco-na-v021). Na V024, preserve dados, ACLs, guardas e migrador. Use só o [recuo da aplicação](oauth-introspeccao.md#recuo-só-da-aplicação), sem downgrade do banco. Voltar a binário anterior à V020 sobre banco V021 não tem roteiro.

## Congelar o cadastro

Antes de qualquer recuo, do servidor ou do esquema, congelar os cadastros novos, como `idp_migrator`, numa transação única (`psql -X -1 -v ON_ERROR_STOP=1 -f congelar.sql`):

<!-- v020:congelar -->
```sql
LOCK TABLE public.application_clients IN SHARE MODE;
REVOKE INSERT (id, realm_id, application_id, redirect_uri, client_type)
    ON public.application_clients FROM idp_operator;
```

A trava espera o cadastro em andamento terminar. Depois do commit, cadastro novo de qualquer tipo falha com `42501`.

**O `migrate` da V020 fica excluído durante todo o recuo**, do congelamento até a V019 instalada por inteiro ou a V020 retomada, porque ele devolve o `INSERT` ao operador (V008 e V020). A exclusão vale também para implantação ou tarefa automática que o rode. Se rodou, interromper o recuo, congelar de novo, conferir e suspender de novo.

### Conferir o congelamento

Antes de suspender, com o login que o operador usa de fato, rodar a sonda abaixo, que não insere linha. O esperado é a recusa `42501` (`permission denied`). Se ela passar, interromper.

<!-- v020:sonda -->
```sql
INSERT INTO public.application_clients (id, realm_id, application_id, redirect_uri)
SELECT NULL::uuid, NULL::uuid, NULL::uuid, NULL::text WHERE false;
```

Como `idp_migrator`, conferir que não sobrou outro caminho de escrita. O esperado é nenhuma linha. Qualquer papel listado interrompe o recuo.

<!-- v020:escritores -->
```sql
SELECT DISTINCT r.rolname
  FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
 WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator' AND r.rolname !~ '^pg_'
   AND has_any_column_privilege(h.oid, 'public.application_clients', 'INSERT')
 ORDER BY 1;
```

Superusuário e `idp_migrator` continuam podendo escrever: durante o recuo, não usá-los para cadastrar.

### Reabrir o operador

O operador só volta a cadastrar depois de uma destas conferências:

- **Recuo do esquema:** V019 instalada por inteiro (bootstrap, `migrate`, `grants.sql` e inventário do `ops-check.sh` dela). O `migrate` da V019 devolve o `INSERT` antes de a instalação terminar, então o privilégio não é o sinal para reabrir.
- **Retomada da V020:** suspensão retirada, servidor atual de volta e conferido, e só então o bloco de descongelar.


Para descongelar, com o servidor atual de volta ou com o recuo do esquema abandonado:

<!-- v020:descongelar -->
```sql
GRANT INSERT (id, realm_id, application_id, redirect_uri, client_type)
    ON public.application_clients TO idp_operator;
```

## Recuo do servidor, mantendo a V020

**Receita exclusiva da V020.** Não use os blocos desta seção em banco com a V021 ou migração posterior, em especial a V024.

O servidor anterior não autentica cliente. Antes de subi-lo, [congelar o cadastro](#congelar-o-cadastro) e só então suspender os confidenciais, como `idp_migrator`, numa transação única (`psql -X -1 -v ON_ERROR_STOP=1 -f suspender.sql`):

<!-- v020:suspender -->
```sql
SELECT pg_advisory_xact_lock(hashtextextended(realm_id::text, 0))
  FROM (SELECT DISTINCT realm_id FROM public.application_clients
         WHERE client_type = 'confidential' ORDER BY realm_id) AS realms;
UPDATE public.application_clients SET suspended_at = clock_timestamp()
 WHERE client_type = 'confidential' AND suspended_at IS NULL;
```

A trava de realm faz o que estava em andamento terminar antes. Depois do commit, para o confidencial: pedido novo, consentimento, prova de login e decisão pendentes respondem como indisponíveis, o primeiro uso de um código é recusado e as concessões dele saem da lista do titular, ainda que o conjunto de escopos seja reposto. O giro de uma geração viva responde `invalid_grant` sem consumi-la. O replay autenticado do código e o reuso de um refresh token continuam revogando. O público não muda.

Com o cadastro congelado, não nasce confidencial sem suspensão. Se o cadastro foi aberto durante o recuo, congelar e suspender de novo.

Para retomar, com o servidor atual de volta, rodar o bloco abaixo, conferir o servidor e só então [descongelar](#congelar-o-cadastro):

<!-- v020:retomar -->
```sql
SELECT pg_advisory_xact_lock(hashtextextended(realm_id::text, 0))
  FROM (SELECT DISTINCT realm_id FROM public.application_clients
         WHERE suspended_at IS NOT NULL ORDER BY realm_id) AS realms;
UPDATE public.application_clients SET suspended_at = NULL WHERE suspended_at IS NOT NULL;
```

A retomada só retira a suspensão. Tipo e credencial retirada não mudam. Pedido ou código ainda no prazo voltam a valer, as concessões reaparecem na lista e as famílias de refresh ainda elegíveis voltam a girar.

## Recuo do esquema à V019

**Esta receita é exclusiva da base V020 sem migrações posteriores. Não a aplique a um banco com a V023** nem com qualquer outra migração depois da V020. O gatilho que torna definitiva a retirada da credencial de introspecção também usa `public.refuse_final_change()`, que esta receita remove. Não adapte os comandos para forçar a remoção.

Só existe enquanto **nenhum** cliente é confidencial, inclusive suspenso, de realm inativo ou sem credencial vigente. Como o tipo não muda e o serviço não apaga cliente, depois do primeiro confidencial o caminho é o recuo do servidor acima.

1. [Congelar o cadastro](#congelar-o-cadastro), parar o runtime e o operador que cadastra, e confirmar que não há conexão do runtime, como no [recuo da V019](oauth-concessoes.md#1-parar-o-runtime). Manter o operador parado até o passo 3 terminar: o `migrate` da V019 devolve o `INSERT` antes do fim da instalação. O `migrate` da V020 [fica excluído](#congelar-o-cadastro) até lá.
2. Como `idp_migrator`, em transação única (`psql -X -1 -v ON_ERROR_STOP=1 -f recuo.sql`):

<!-- v020:recuo -->
```sql
LOCK TABLE public.application_clients IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.application_clients WHERE client_type <> 'public') THEN
        RAISE EXCEPTION 'recuo da V020 recusado: há cliente confidencial; nada foi removido';
    END IF;
END $$;
SET LOCAL ROLE idp_api_owner;
DROP FUNCTION idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text);
DROP FUNCTION idp_api.redeem_oauth_code_core(uuid, uuid, text, bytea, text, text);
DROP FUNCTION idp_api.add_oauth_client_credential(uuid, uuid, uuid, bytea, uuid);
DROP FUNCTION idp_api.retire_oauth_client_credential(uuid, uuid, uuid, uuid);
RESET ROLE;
DROP TABLE public.oauth_client_credentials;
DROP TRIGGER application_clients_type_is_final ON public.application_clients;
DROP FUNCTION public.refuse_final_change();
ALTER TABLE public.application_clients DROP CONSTRAINT application_clients_suspension_check;
ALTER TABLE public.application_clients DROP COLUMN suspended_at, DROP COLUMN client_type;
```

A trava da tabela vem antes da conferência e vale até o commit: um cadastro em andamento termina antes e é visto, e um novo espera o recuo.

3. Aplicar a árvore inteira da V019: bootstrap, `migrate`, `grants.sql` e o inventário do `ops-check.sh` dela. Até o `migrate` terminar, `redeem_oauth_code` e `oauth_scope_mark` ficam quebradas: o runtime só sobe depois. O operador só reabre depois do inventário conferido.

Avançar de novo é implantar a V020 como acima. Todos os clientes voltam como públicos.

## Limites

- Confidencial que omite o segredo na assinatura antiga recebe `invalid_grant`, não `invalid_client`.
- Não há função nem comando para suspender: é SQL de manutenção. A receita de suspensão deste guia é exclusiva da V020.
- A [CLI](oauth-credenciais-cli.md) cadastra o confidencial e gere as credenciais. Quem chama as funções direto dispensa as conferências dela.
- Sem limite de taxa para credencial inválida.
- O verificador chega como parâmetro. O login do runtime não registra parâmetros (bootstrap). O do operador não é configurado pelo bootstrap: a CLI confere a conexão antes de enviar e recusa; quem chamar `add_oauth_client_credential` por fora precisa conferir o mesmo.
- O banco não apaga credencial retirada nem expira credencial vigente.
