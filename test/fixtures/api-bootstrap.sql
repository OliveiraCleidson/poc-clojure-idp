-- Bootstrap do DBA para a V006, uma vez por banco e ANTES de `migrate`. Reaplicável.
-- Exige os papéis idp_migrator, idp_operator e o login do runtime. Requer PostgreSQL 16+ e superusuário.
-- Login do runtime: idp_runtime, ou o informado em idp.runtime_login (PGOPTIONS='-c idp.runtime_login=outro').
-- Com outro login, o migrate também precisa recebê-lo a partir da V010 (docs/convite.md).
-- Transação única: recusa ou erro não deixa papel, concessão nem configuração pela metade.
BEGIN;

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

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'idp_api_owner') THEN
        CREATE ROLE idp_api_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
END $$;
GRANT idp_api_owner TO idp_migrator WITH INHERIT FALSE, SET TRUE;
CREATE SCHEMA IF NOT EXISTS idp_api AUTHORIZATION idp_api_owner;
REVOKE ALL ON SCHEMA idp_api FROM PUBLIC;
GRANT USAGE ON SCHEMA idp_api TO idp_operator;
GRANT USAGE ON SCHEMA public TO idp_api_owner;

-- O token de sessão chega à função como parâmetro. Os dois limites em zero tiram o valor do log de comando,
-- de duração e de erro; valem para conexões novas. O aplicativo os confere antes de enviar o token.
DO $$
DECLARE
    v_runtime name := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_runtime AND rolcanlogin) THEN
        RAISE EXCEPTION 'idp_api: login do runtime % ausente', v_runtime USING ERRCODE = '42704';
    END IF;
    EXECUTE format('ALTER ROLE %I IN DATABASE %I SET log_parameter_max_length = 0', v_runtime, current_database());
    EXECUTE format('ALTER ROLE %I IN DATABASE %I SET log_parameter_max_length_on_error = 0', v_runtime, current_database());
END $$;

COMMIT;
