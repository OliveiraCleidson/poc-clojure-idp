-- V006: administrador fixo do realm (TEN-04, ID-09).
-- Exige o bootstrap do DBA neste banco: papel idp_api_owner e schema idp_api (test/fixtures/api-bootstrap.sql).
-- Reexecutada junto com V001..V005 na mesma transação; o REVOKE abaixo desfaz o regrant da V005 antes do commit.

-- >>> fronteira idp_api (bloco idêntico em api-bootstrap.sql e V006; o teste de integração compara)
-- Não presume que papel, schema ou função preexistentes sejam seguros. Só lê o catálogo; recusa antes de alterar.
DO $boundary$
DECLARE
    v_owner oid := (SELECT oid FROM pg_roles WHERE rolname = 'idp_api_owner');
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
    v_schema oid := to_regnamespace('idp_api');
    v_database oid := (SELECT oid FROM pg_database WHERE datname = current_database());
    v_grantees name[];
    v_found text;
BEGIN
    -- Podem usar a API: o operador, o login efetivo e os logins que o DBA já deixou sem log de parâmetros aqui.
    SELECT ARRAY['idp_operator', v_runtime]::name[] || COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_grantees
      FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole
     WHERE s.setdatabase = v_database
       AND s.setconfig @> ARRAY['log_parameter_max_length=0', 'log_parameter_max_length_on_error=0'];

    -- Funções legítimas são as de assinatura exata; a lista pode ser vazia e nunca contém NULL.
    -- No aceite de convite só o runtime configurado executa; parâmetro de log não autoriza.
    WITH legit(fn, name, grantees) AS (
        SELECT p.oid, p.proname::text,
               CASE p.proname WHEN 'account_write' THEN v_grantees
                    ELSE ARRAY(SELECT r.rolname FROM pg_roles r
                               WHERE r.rolname::text = v_runtime AND r.rolcanlogin AND r.rolname <> 'idp_operator') END
          FROM pg_proc p
         WHERE p.pronamespace = v_schema
           AND (p.proname::text, oidvectortypes(p.proargtypes)) IN
               (('account_write', 'uuid, uuid, text, text, uuid'), ('accept_invite', 'uuid, uuid, text, uuid'))
    ),
    allowed(item) AS (
        SELECT format('%s.%s:%s', t, c, 'SELECT') FROM (VALUES
            ('realms', ARRAY['id', 'active']),
            ('realm_users', ARRAY['id', 'realm_id', 'active', 'auth_epoch', 'suspension_protection']),
            ('realm_sessions', ARRAY['token_hash', 'realm_id', 'user_id', 'idle_expires_at', 'absolute_expires_at']),
            ('realm_administrators', ARRAY['realm_id', 'user_id']),
            ('application_invitations', ARRAY['id', 'realm_id', 'application_id', 'user_id', 'access_mark', 'expires_at']),
            ('application_access_events', ARRAY['id', 'realm_id', 'application_id', 'user_id', 'action', 'invitation_id']))
            AS s(t, cs), unnest(cs) AS c
        UNION ALL SELECT 'application_access_events.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'application_id', 'user_id', 'action', 'changed', 'actor_role',
                            'connection_role', 'correlation', 'invitation_id']) AS c
        UNION ALL SELECT 'realm_users.' || c || ':UPDATE' FROM unnest(ARRAY['active', 'auth_epoch', 'suspension_protection']) AS c
        UNION ALL SELECT unnest(ARRAY['realm_sessions:DELETE', 'realm_administrators:INSERT',
                                      'realm_administrators:DELETE', 'user_admin_events:INSERT'])
    ),
    idp_tables AS (
        SELECT c.oid, c.relname FROM pg_class c
         WHERE c.relnamespace = to_regnamespace('public')
           AND c.relname IN ('realms', 'realm_users', 'realm_sessions', 'login_attempts',
                             'realm_administrators', 'user_admin_events',
                             'application_invitations', 'application_access_events')
    ),
    problems(item) AS (
        -- atributos, vínculos herdados e quem consegue assumir o dono
        SELECT 'dono com atributo administrativo ou login' FROM pg_roles
         WHERE oid = v_owner AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        UNION ALL SELECT 'dono herda ' || roleid::regrole::text FROM pg_auth_members WHERE member = v_owner
        -- Manutenção confiável: superusuários e idp_migrator, este só com SET. ADMIN é recusado em qualquer
        -- vínculo, mesmo sem INHERIT e SET, porque permite conceder os dois.
        UNION ALL SELECT 'membro indevido do dono: ' || r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
         WHERE m.roleid = v_owner
           AND (m.admin_option OR m.inherit_option
                OR (m.set_option AND r.rolname <> 'idp_migrator' AND NOT r.rolsuper))
        -- Papéis do serviço não chegam ao dono nem por cadeia de vínculos.
        UNION ALL SELECT 'papel do serviço alcança o dono: ' || r.rolname FROM pg_roles r
         WHERE v_owner IS NOT NULL
           AND (r.rolname = ANY (v_grantees)
                OR (NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_operator'), 'MEMBER')))
           AND pg_has_role(r.oid, v_owner, 'MEMBER')
        -- posse: somente o schema e as funções, neste banco ou em objetos compartilhados
        UNION ALL SELECT 'posse inesperada: ' || pg_describe_object(d.classid, d.objid, d.objsubid) FROM pg_shdepend d
         WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = v_owner AND d.deptype = 'o'
           AND d.dbid IN (0, v_database)
           AND NOT (d.classid = 'pg_namespace'::regclass AND d.objid IS NOT DISTINCT FROM v_schema)
           AND NOT (d.classid = 'pg_proc'::regclass AND d.objid IN (SELECT fn FROM legit))
        -- concessões nominais ao dono fora das tabelas do IdP e do schema public
        UNION ALL SELECT 'concessão inesperada ao dono: ' || pg_describe_object(d.classid, d.objid, d.objsubid) FROM pg_shdepend d
         WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = v_owner AND d.deptype = 'a'
           AND d.dbid IN (0, v_database)
           AND NOT (d.classid = 'pg_class'::regclass AND d.objid IN (SELECT oid FROM idp_tables))
           AND NOT (d.classid = 'pg_namespace'::regclass AND d.objid IN (to_regnamespace('public'), COALESCE(v_schema, 0)))
           AND NOT (d.classid = 'pg_proc'::regclass AND d.objid IN (SELECT fn FROM legit))
        -- privilégios efetivos (inclusive via PUBLIC), por coluna e tabela; repasse nunca é esperado
        UNION ALL SELECT format('privilégio excessivo: %s.%s:%s', t.relname, a.attname, p)
          FROM idp_tables t
          JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
          CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
         WHERE v_owner IS NOT NULL AND has_column_privilege(v_owner, t.oid, a.attnum, p)
           AND (has_column_privilege(v_owner, t.oid, a.attnum, p || ' WITH GRANT OPTION')
                OR (format('%s.%s:%s', t.relname, a.attname, p) NOT IN (SELECT item FROM allowed)
                    AND format('%s:%s', t.relname, p) NOT IN (SELECT item FROM allowed)))
        UNION ALL SELECT format('privilégio excessivo: %s:%s', t.relname, p)
          FROM idp_tables t CROSS JOIN unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER']) AS p
         WHERE v_owner IS NOT NULL AND has_table_privilege(v_owner, t.oid, p)
           AND (has_table_privilege(v_owner, t.oid, p || ' WITH GRANT OPTION')
                OR format('%s:%s', t.relname, p) NOT IN (SELECT item FROM allowed))
        -- CREATE nominal em public (o de PUBLIC é da matriz do ambiente) ou efetivo no banco
        UNION ALL SELECT 'dono cria no schema public' FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) x
         WHERE n.nspname = 'public' AND x.grantee = v_owner AND x.privilege_type = 'CREATE'
        UNION ALL SELECT 'dono cria no banco'
         WHERE v_owner IS NOT NULL AND has_database_privilege(v_owner, v_database, 'CREATE')
        -- schema e funções preexistentes: dono esperado, sem outros objetos, ACL nominal restrita
        UNION ALL SELECT 'schema idp_api com outro dono' FROM pg_namespace
         WHERE oid = v_schema AND nspowner IS DISTINCT FROM v_owner
        UNION ALL SELECT 'ACL inesperada no schema idp_api: ' || COALESCE(r.rolname, 'PUBLIC') || ':' || x.privilege_type
          FROM pg_namespace n
          CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE n.oid = v_schema AND x.grantee IS DISTINCT FROM n.nspowner
           AND NOT (x.privilege_type = 'USAGE' AND NOT x.is_grantable
                    AND COALESCE(r.rolname = ANY (v_grantees), false))
        UNION ALL SELECT 'objeto inesperado em idp_api: ' || pg_describe_object('pg_proc'::regclass, p.oid, 0) FROM pg_proc p
         WHERE p.pronamespace = v_schema AND p.oid NOT IN (SELECT fn FROM legit)
        UNION ALL SELECT 'objeto inesperado em idp_api: ' || c.relname FROM pg_class c WHERE c.relnamespace = v_schema
        UNION ALL SELECT format('função %s com outro dono', l.name) FROM legit l JOIN pg_proc p ON p.oid = l.fn
         WHERE p.proowner IS DISTINCT FROM v_owner
        -- CREATE OR REPLACE preserva a ACL anterior
        UNION ALL SELECT format('ACL inesperada em %s: %s', l.name, COALESCE(r.rolname, 'PUBLIC'))
          FROM legit l JOIN pg_proc p ON p.oid = l.fn
          CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE x.grantee IS DISTINCT FROM p.proowner
           AND NOT (NOT x.is_grantable AND COALESCE(r.rolname = ANY (l.grantees), false))
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'idp_api: fronteira incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END
$boundary$;
-- <<< fronteira idp_api

CREATE TABLE IF NOT EXISTS public.realm_administrators (
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, user_id),
    CONSTRAINT realm_administrators_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

ALTER TABLE public.realm_users ADD COLUMN IF NOT EXISTS suspension_protection TEXT;
-- Suspensão sem classificação (V005) fica reservada ao operador. Não toca estado, geração, sessões ou histórico.
UPDATE public.realm_users SET suspension_protection = 'operator_required'
 WHERE NOT active AND suspension_protection IS NULL;

ALTER TABLE public.user_admin_events ADD COLUMN IF NOT EXISTS actor_user_id UUID;
ALTER TABLE public.user_admin_events ADD COLUMN IF NOT EXISTS outcome TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.realm_users'::regclass
                   AND conname = 'realm_users_suspension_protection_check') THEN
        ALTER TABLE public.realm_users ADD CONSTRAINT realm_users_suspension_protection_check CHECK (
            (active AND suspension_protection IS NULL)
            OR (NOT active AND suspension_protection IS NOT NULL
                AND suspension_protection IN ('delegated', 'operator_required')));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_outcome_check') THEN
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_outcome_check
            CHECK (outcome IN ('state_changed', 'suspension_confirmed', 'no_change'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_actor_fk') THEN
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_actor_fk
            FOREIGN KEY (realm_id, actor_user_id) REFERENCES public.realm_users (realm_id, id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin'));
    END IF;
END $$;

-- A conta e a auditoria passam a ser escritas somente pela função. REVOKE de tabela alcança as colunas.
REVOKE INSERT, UPDATE ON public.realm_users FROM idp_operator;
REVOKE INSERT, UPDATE ON public.user_admin_events FROM idp_operator;

GRANT SELECT (id, active) ON public.realms TO idp_api_owner;
GRANT SELECT (id, realm_id, active, auth_epoch, suspension_protection) ON public.realm_users TO idp_api_owner;
GRANT UPDATE (active, auth_epoch, suspension_protection) ON public.realm_users TO idp_api_owner;
GRANT SELECT (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) ON public.realm_sessions TO idp_api_owner;
GRANT DELETE ON public.realm_sessions TO idp_api_owner;
GRANT SELECT (realm_id, user_id), INSERT, DELETE ON public.realm_administrators TO idp_api_owner;
GRANT INSERT ON public.user_admin_events TO idp_api_owner;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.account_write(
    p_realm uuid, p_target uuid, p_action text, p_session_token text, p_correlation uuid,
    OUT write_status text, OUT write_outcome text, OUT write_changed boolean,
    OUT write_sessions_revoked integer, OUT write_event_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    -- current_user é o dono da função; o ator SQL é o papel assumido pelo chamador ou o login.
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_actor uuid;
    v_realm_active boolean;
    v_active boolean;
    v_protection text;
    v_target_is_administrator boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'account_write exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_correlation IS NULL OR p_action IS NULL
       OR p_action NOT IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin') THEN
        RAISE EXCEPTION 'argumento invalido em account_write' USING ERRCODE = '22023';
    END IF;

    write_changed := false;
    write_sessions_revoked := 0;

    -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    IF p_session_token IS NULL THEN
        IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
                AND pg_has_role(v_invoker, 'idp_operator', 'USAGE')) THEN
            write_status := 'operator_required';
            RETURN;
        END IF;
    ELSE
        SELECT s.user_id INTO v_actor
          FROM public.realm_sessions s
          JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
          JOIN public.realms r ON r.id = s.realm_id
         WHERE s.realm_id = p_realm
           AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
           AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
           AND u.active AND r.active;
        IF v_actor IS NULL THEN
            write_status := 'session_invalid';
            RETURN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.realm_administrators a
                        WHERE a.realm_id = p_realm AND a.user_id = v_actor) THEN
            write_status := 'not_administrator';
            RETURN;
        END IF;
        IF p_action IN ('grant_admin', 'revoke_admin') THEN
            write_status := 'operator_required';
            RETURN;
        END IF;
    END IF;

    SELECT r.active INTO v_realm_active FROM public.realms r WHERE r.id = p_realm;
    IF v_realm_active IS NULL OR (NOT v_realm_active AND p_action <> 'revoke_admin') THEN
        write_status := 'realm_unavailable';
        RETURN;
    END IF;

    SELECT u.active, u.suspension_protection INTO v_active, v_protection
      FROM public.realm_users u WHERE u.realm_id = p_realm AND u.id = p_target;
    IF NOT FOUND THEN
        write_status := 'not_found';
        RETURN;
    END IF;
    v_target_is_administrator := EXISTS (SELECT 1 FROM public.realm_administrators a
                                          WHERE a.realm_id = p_realm AND a.user_id = p_target);
    -- Para o delegado, conta administrativa responde como ausente.
    IF v_actor IS NOT NULL AND v_target_is_administrator THEN
        write_status := 'not_found';
        RETURN;
    END IF;

    write_outcome := 'no_change';
    IF p_action = 'suspend' THEN
        IF v_active THEN
            UPDATE public.realm_users
               SET active = false, auth_epoch = auth_epoch + 1,
                   suspension_protection = CASE WHEN v_actor IS NULL THEN 'operator_required' ELSE 'delegated' END
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        ELSIF v_actor IS NULL AND v_protection = 'delegated' THEN
            UPDATE public.realm_users SET suspension_protection = 'operator_required'
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'suspension_confirmed';
        END IF;
    ELSIF p_action = 'reactivate' THEN
        IF NOT v_active THEN
            IF v_actor IS NOT NULL AND v_protection IS DISTINCT FROM 'delegated' THEN
                write_outcome := NULL;
                write_status := 'protected';
                RETURN;
            END IF;
            UPDATE public.realm_users
               SET active = true, auth_epoch = auth_epoch + 1, suspension_protection = NULL
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    ELSIF p_action = 'grant_admin' THEN
        IF NOT v_active THEN
            write_outcome := NULL;
            write_status := 'account_unavailable';
            RETURN;
        END IF;
        IF NOT v_target_is_administrator THEN
            INSERT INTO public.realm_administrators (realm_id, user_id) VALUES (p_realm, p_target);
            UPDATE public.realm_users SET auth_epoch = auth_epoch + 1 WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    ELSE
        IF v_target_is_administrator THEN
            DELETE FROM public.realm_administrators WHERE realm_id = p_realm AND user_id = p_target;
            UPDATE public.realm_users SET auth_epoch = auth_epoch + 1 WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    END IF;

    write_changed := write_outcome = 'state_changed';
    -- Reativar não revoga: a conta suspensa não tem sessão válida.
    IF write_changed AND p_action <> 'reactivate' THEN
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = p_target;
        GET DIAGNOSTICS write_sessions_revoked = ROW_COUNT;
    END IF;

    write_event_id := gen_random_uuid();
    INSERT INTO public.user_admin_events
        (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
         outcome, sessions_revoked, correlation, occurred_at)
    VALUES
        (write_event_id, p_realm, p_target, v_actor, v_invoker, session_user, p_action,
         CASE WHEN write_changed THEN 'changed' ELSE 'unchanged' END, write_changed,
         write_outcome, write_sessions_revoked, p_correlation, clock_timestamp());
    write_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
