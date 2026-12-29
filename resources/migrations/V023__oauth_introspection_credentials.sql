-- V023: credencial de introspecção de uma instância de API (OAUTH-15). Só a guarda da credencial: nenhuma rota,
-- descoberta ou verificação de token a usa. Exige o bootstrap da API. Reexecutada junto com as anteriores. Só o
-- operador a gere e o runtime não recebe nada. O segredo não chega ao banco: só o SHA-256 dele.

-- Primeira instalação é a ausência da tabela e do índice parcial. Havendo um dos dois, a reaplicação confere a
-- estrutura antes de substituir qualquer coisa, sob trava da tabela que fica até o commit, e recusa a parcial ou
-- divergente sem recriar nada. Não compara corpo de função, não confere o gatilho, refeito abaixo, nem recusa objeto
-- a mais.
DO $$
DECLARE
    v_table oid := to_regclass('public.oauth_introspection_credentials');
    v_index oid := to_regclass('public.oauth_introspection_credentials_active_unique');
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.api_resources'::regclass);
    v_found text;
BEGIN
    -- Cada comando lê o catálogo de novo, inclusive o confirmado durante a espera da trava.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'V023: a instalação e a reaplicação exigem READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF v_table IS NULL AND v_index IS NULL THEN
        RETURN;
    END IF;
    IF v_table IS NULL THEN
        RAISE EXCEPTION 'V023: estrutura divergente: nome do índice ocupado sem a tabela' USING ERRCODE = '55000';
    END IF;
    -- Antes da trava: sobre outro tipo de relação ou outro dono ela falharia com outro erro.
    IF NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = v_table AND c.relkind = 'r' AND c.relowner = v_owner) THEN
        RAISE EXCEPTION 'V023: estrutura divergente: relação não é tabela do dono esperado' USING ERRCODE = '55000';
    END IF;
    -- Barra DDL e escrita na tabela até o commit; leitura segue.
    LOCK TABLE public.oauth_introspection_credentials IN SHARE ROW EXCLUSIVE MODE;
    v_table := to_regclass('public.oauth_introspection_credentials');
    v_index := to_regclass('public.oauth_introspection_credentials_active_unique');

    WITH expected_columns(name, type, required) AS (
        VALUES ('id', 'uuid'::regtype, true), ('realm_id', 'uuid', true), ('resource_id', 'uuid', true),
               ('slot', 'smallint', true), ('secret_hash', 'bytea', true), ('actor_role', 'text', true),
               ('connection_role', 'text', true), ('correlation', 'uuid', true), ('created_at', 'timestamptz', true),
               ('retired_at', 'timestamptz', false), ('retired_actor_role', 'text', false),
               ('retired_connection_role', 'text', false), ('retire_correlation', 'uuid', false)
    ),
    expected_keys(name, type, columns) AS (
        VALUES ('oauth_introspection_credentials_pkey', 'p', ARRAY['id']),
               ('oauth_introspection_credentials_secret_unique', 'u', ARRAY['secret_hash'])
    ),
    expected_checks(name, expression) AS (
        VALUES ('oauth_introspection_credentials_slot_check', '(slot = ANY (ARRAY[1, 2]))'),
               ('oauth_introspection_credentials_hash_check', '(octet_length(secret_hash) = 32)'),
               ('oauth_introspection_credentials_retirement_check',
                '(((retired_at IS NULL) = (retired_actor_role IS NULL)) AND '
                '((retired_at IS NULL) = (retired_connection_role IS NULL)) AND '
                '((retired_at IS NULL) = (retire_correlation IS NULL)))')
    ),
    problems(item) AS (
        SELECT 'relação não é tabela comum permanente, sem herança'
         WHERE NOT EXISTS (SELECT 1 FROM pg_class c
                            WHERE c.oid = v_table AND c.relkind = 'r' AND c.relpersistence = 'p'
                              AND c.relowner = v_owner
                              AND NOT EXISTS (SELECT 1 FROM pg_inherits h
                                               WHERE h.inhrelid = c.oid OR h.inhparent = c.oid))
        UNION ALL
        -- Sem política, a segurança por linha negaria tudo ao dono da API. A migração recusa e não a desliga.
        SELECT 'segurança por linha habilitada ou forçada'
         WHERE EXISTS (SELECT 1 FROM pg_class c
                        WHERE c.oid = v_table AND (c.relrowsecurity OR c.relforcerowsecurity))
        UNION ALL
        SELECT format('coluna %s divergente', e.name) FROM expected_columns e
         WHERE NOT EXISTS (SELECT 1 FROM pg_attribute a
                            WHERE a.attrelid = v_table AND a.attname = e.name AND NOT a.attisdropped
                              AND a.atttypid = e.type AND a.atttypmod = -1 AND a.attnotnull = e.required
                              AND NOT a.atthasdef AND a.attidentity = '' AND a.attgenerated = '')
        UNION ALL
        SELECT format('restrição %s ausente ou divergente', e.name) FROM expected_keys e
         WHERE NOT EXISTS (SELECT 1 FROM pg_constraint c
                             JOIN pg_index i ON i.indexrelid = c.conindid
                            WHERE c.conrelid = v_table AND c.conname = e.name AND c.contype::text = e.type
                              AND c.convalidated AND NOT c.condeferrable
                              AND c.conkey = ARRAY(SELECT a.attnum
                                                     FROM unnest(e.columns) WITH ORDINALITY AS n(name, position)
                                                     JOIN pg_attribute a ON a.attrelid = v_table AND a.attname = n.name
                                                                        AND NOT a.attisdropped
                                                    ORDER BY n.position)
                              AND i.indrelid = v_table AND i.indisunique AND i.indimmediate AND i.indisvalid
                              AND i.indisready AND i.indislive AND NOT i.indnullsnotdistinct AND i.indpred IS NULL
                              AND i.indexprs IS NULL)
        UNION ALL
        SELECT 'restrição oauth_introspection_credentials_resource_fk ausente ou divergente'
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_constraint c
              WHERE c.conrelid = v_table AND c.conname = 'oauth_introspection_credentials_resource_fk'
                AND c.contype = 'f' AND c.convalidated AND NOT c.condeferrable AND c.confmatchtype = 's'
                AND c.confupdtype = 'a' AND c.confdeltype = 'a' AND c.confrelid = 'public.api_resources'::regclass
                AND c.conkey = ARRAY(SELECT a.attnum
                                       FROM unnest(ARRAY['realm_id', 'resource_id'])
                                            WITH ORDINALITY AS n(name, position)
                                       JOIN pg_attribute a ON a.attrelid = v_table AND a.attname = n.name
                                                          AND NOT a.attisdropped
                                      ORDER BY n.position)
                AND c.confkey = ARRAY(SELECT a.attnum
                                        FROM unnest(ARRAY['realm_id', 'id']) WITH ORDINALITY AS n(name, position)
                                        JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attname = n.name
                                                           AND NOT a.attisdropped
                                       ORDER BY n.position)
                -- Os gatilhos internos aplicam a chave: desligados, ela não vale.
                AND NOT EXISTS (SELECT 1 FROM pg_trigger t
                                 WHERE t.tgconstraint = c.oid AND t.tgenabled NOT IN ('O', 'A')))
        UNION ALL
        SELECT format('restrição %s ausente ou divergente', e.name) FROM expected_checks e
         WHERE NOT EXISTS (SELECT 1 FROM pg_constraint c
                            WHERE c.conrelid = v_table AND c.conname = e.name AND c.contype = 'c' AND c.convalidated
                              AND pg_get_expr(c.conbin, c.conrelid) = e.expression)
        UNION ALL
        SELECT 'índice oauth_introspection_credentials_active_unique ausente ou divergente'
         WHERE NOT EXISTS (SELECT 1 FROM pg_index i
                            WHERE i.indexrelid = v_index AND i.indrelid = v_table AND i.indisunique AND i.indimmediate
                              AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts = 2
                              AND i.indnatts = 2 AND i.indexprs IS NULL
                              AND i.indkey[0] = (SELECT a.attnum FROM pg_attribute a
                                                  WHERE a.attrelid = v_table AND a.attname = 'resource_id'
                                                    AND NOT a.attisdropped)
                              AND i.indkey[1] = (SELECT a.attnum FROM pg_attribute a
                                                  WHERE a.attrelid = v_table AND a.attname = 'slot'
                                                    AND NOT a.attisdropped)
                              AND pg_get_expr(i.indpred, i.indrelid) = '(retired_at IS NULL)')
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V023: estrutura divergente: %', v_found USING ERRCODE = '55000';
    END IF;
END $$;

-- Uma linha por credencial, nunca apagada pelo serviço. Ator, login e correlação da criação e da retirada.
CREATE TABLE IF NOT EXISTS public.oauth_introspection_credentials (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    slot SMALLINT NOT NULL,
    secret_hash BYTEA NOT NULL,
    actor_role TEXT NOT NULL,
    connection_role TEXT NOT NULL,
    correlation UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    retired_actor_role TEXT,
    retired_connection_role TEXT,
    retire_correlation UUID,
    CONSTRAINT oauth_introspection_credentials_resource_fk
        FOREIGN KEY (realm_id, resource_id) REFERENCES public.api_resources (realm_id, id),
    -- Total, sem predicado: o verificador não volta a ser registrado aqui, nem noutra instância, nem após a retirada.
    CONSTRAINT oauth_introspection_credentials_secret_unique UNIQUE (secret_hash),
    CONSTRAINT oauth_introspection_credentials_slot_check CHECK (slot IN (1, 2)),
    CONSTRAINT oauth_introspection_credentials_hash_check CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT oauth_introspection_credentials_retirement_check CHECK (
        (retired_at IS NULL) = (retired_actor_role IS NULL)
        AND (retired_at IS NULL) = (retired_connection_role IS NULL)
        AND (retired_at IS NULL) = (retire_correlation IS NULL))
);

-- No máximo duas vigentes por instância, também para escrita fora das funções.
CREATE UNIQUE INDEX IF NOT EXISTS oauth_introspection_credentials_active_unique
    ON public.oauth_introspection_credentials (resource_id, slot) WHERE retired_at IS NULL;

-- A retirada é definitiva, inclusive para SQL de manutenção. A função é a da V020.
CREATE OR REPLACE TRIGGER oauth_introspection_credentials_retirement_is_final
    BEFORE UPDATE ON public.oauth_introspection_credentials
    FOR EACH ROW WHEN (OLD.retired_at IS NOT NULL)
    EXECUTE FUNCTION public.refuse_final_change('a retirada da credencial');

-- O dono da API não lê o verificador: nada o confere ainda.
GRANT SELECT (id, realm_id, resource_id, slot, retired_at),
      INSERT (id, realm_id, resource_id, slot, secret_hash, actor_role, connection_role, correlation, created_at),
      UPDATE (retired_at, retired_actor_role, retired_connection_role, retire_correlation)
    ON public.oauth_introspection_credentials TO idp_api_owner;
-- O operador lê o cadastro da credencial, nunca o verificador, e só escreve pelas funções.
GRANT SELECT (id, realm_id, resource_id, slot, actor_role, connection_role, correlation, created_at, retired_at,
              retired_actor_role, retired_connection_role, retire_correlation)
    ON public.oauth_introspection_credentials TO idp_operator;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Acrescenta uma credencial a uma instância de realm ativo: 'ok', 'limit' (já há duas vigentes) ou 'not_found'
-- (instância ausente ou de outro realm; realm inativo).
CREATE OR REPLACE FUNCTION idp_api.add_oauth_introspection_credential(
    p_realm uuid, p_resource uuid, p_credential uuid, p_secret_hash bytea, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_slot smallint;
    v_invoker text;
    v_constraint text;
    v_rows bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'add_oauth_introspection_credential exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_resource IS NULL OR p_credential IS NULL OR p_correlation IS NULL
       OR octet_length(p_secret_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em add_oauth_introspection_credential' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT EXISTS (SELECT 1 FROM public.api_resources a
                     JOIN public.realms r ON r.id = a.realm_id
                    WHERE a.realm_id = p_realm AND a.id = p_resource AND r.active) THEN
        RETURN 'not_found';
    END IF;
    SELECT free.slot INTO v_slot
      FROM (VALUES (1::smallint), (2::smallint)) AS free(slot)
     WHERE NOT EXISTS (SELECT 1 FROM public.oauth_introspection_credentials k
                        WHERE k.resource_id = p_resource AND k.slot = free.slot AND k.retired_at IS NULL)
     ORDER BY free.slot LIMIT 1;
    IF NOT FOUND THEN
        RETURN 'limit';
    END IF;

    -- current_user é o dono da função; o ator SQL é o papel assumido pelo chamador ou o login.
    v_invoker := CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
    BEGIN
        INSERT INTO public.oauth_introspection_credentials
            (id, realm_id, resource_id, slot, secret_hash, actor_role, connection_role, correlation, created_at)
        VALUES
            (p_credential, p_realm, p_resource, v_slot, p_secret_hash, v_invoker, session_user, p_correlation,
             clock_timestamp());
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows <> 1 THEN
            RAISE EXCEPTION 'add_oauth_introspection_credential: escrita obrigatória sem efeito: credencial'
                USING ERRCODE = '55000';
        END IF;
    -- O DETAIL da violação citaria o verificador.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'add_oauth_introspection_credential: escrita recusada por %', v_constraint
            USING ERRCODE = SQLSTATE;
    END;
    RETURN 'ok';
END
$function$;

-- Retira uma credencial, inclusive em realm inativo: 'ok', 'unchanged' (já retirada; a primeira retirada fica) ou
-- 'not_found' (ausente, de outra instância ou de outro realm). Não há caminho para reativar.
CREATE OR REPLACE FUNCTION idp_api.retire_oauth_introspection_credential(
    p_realm uuid, p_resource uuid, p_credential uuid, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker text;
    v_retired_at timestamptz;
    v_rows bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'retire_oauth_introspection_credential exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_resource IS NULL OR p_credential IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em retire_oauth_introspection_credential' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    SELECT k.retired_at INTO v_retired_at
      FROM public.oauth_introspection_credentials k
     WHERE k.realm_id = p_realm AND k.resource_id = p_resource AND k.id = p_credential;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    IF v_retired_at IS NOT NULL THEN
        RETURN 'unchanged';
    END IF;

    v_invoker := CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
    UPDATE public.oauth_introspection_credentials k
       SET retired_at = clock_timestamp(), retired_actor_role = v_invoker, retired_connection_role = session_user,
           retire_correlation = p_correlation
     WHERE k.realm_id = p_realm AND k.resource_id = p_resource AND k.id = p_credential AND k.retired_at IS NULL;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'retire_oauth_introspection_credential: escrita obrigatória sem efeito: retirada'
            USING ERRCODE = '55000';
    END IF;
    RETURN 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.add_oauth_introspection_credential(uuid, uuid, uuid, bytea, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.retire_oauth_introspection_credential(uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.add_oauth_introspection_credential(uuid, uuid, uuid, bytea, uuid) TO idp_operator;
GRANT EXECUTE ON FUNCTION idp_api.retire_oauth_introspection_credential(uuid, uuid, uuid, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL da credencial, por tabela e coluna: além do dono, só o dono da API e o operador, no que está acima e, ao
-- dono da API, a leitura de secret_hash que a V024 concede, sem repasse. Pega privilégio por default do migrador. Não
-- revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.api_resources'::regclass);
    v_table oid := 'public.oauth_introspection_credentials'::regclass;
    v_found text;
BEGIN
    WITH granted(column_name, grantee, privilege, grantable) AS (
        SELECT NULL::name, a.grantee, a.privilege_type, a.is_grantable
          FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid = v_table
        UNION ALL
        SELECT t.attname, a.grantee, a.privilege_type, a.is_grantable
          FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE t.attrelid = v_table
    ),
    problems(item) AS (
        SELECT 'oauth_introspection_credentials com outro dono' FROM pg_class c
         WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_introspection_credentials%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(NOT g.grantable AND CASE
                   WHEN r.rolname = 'idp_operator' THEN g.privilege = 'SELECT' AND g.column_name::text = ANY (ARRAY[
                       'id', 'realm_id', 'resource_id', 'slot', 'actor_role', 'connection_role', 'correlation',
                       'created_at', 'retired_at', 'retired_actor_role', 'retired_connection_role',
                       'retire_correlation'])
                   -- PUBLIC não tem nome.
                   WHEN r.rolname IS DISTINCT FROM 'idp_api_owner' THEN false
                   WHEN g.privilege = 'SELECT' THEN g.column_name::text = ANY (ARRAY['id', 'realm_id',
                       'resource_id', 'slot', 'retired_at', 'secret_hash'])
                   WHEN g.privilege = 'INSERT' THEN g.column_name::text = ANY (ARRAY['id', 'realm_id',
                       'resource_id', 'slot', 'secret_hash', 'actor_role', 'connection_role', 'correlation',
                       'created_at'])
                   WHEN g.privilege = 'UPDATE' THEN g.column_name::text = ANY (ARRAY['retired_at',
                       'retired_actor_role', 'retired_connection_role', 'retire_correlation'])
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V023: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
