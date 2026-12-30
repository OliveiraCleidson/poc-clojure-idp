-- V028: mandato da instalação, separado dos administradores de realm.
-- O DBA cria idp_installation no bootstrap. O migrador não recebe CREATE no banco.
DO $preflight$
DECLARE
    v_schema oid := to_regnamespace('idp_installation');
    v_migrator oid := to_regrole('idp_migrator');
    v_operator oid := to_regrole('idp_operator');
    v_runtime_name name := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
    v_runtime oid;
    v_api_owner oid := to_regrole('idp_api_owner');
    -- Opcional: nulo quando o papel não existe.
    v_admin oid := to_regrole('idp_admin');
BEGIN
    v_runtime := to_regrole(v_runtime_name);
    IF v_schema IS NULL OR v_migrator IS NULL OR v_operator IS NULL OR v_runtime IS NULL OR v_api_owner IS NULL THEN
        RAISE EXCEPTION 'bootstrap do namespace de instalação ausente' USING ERRCODE = '55000';
    END IF;
    IF (SELECT nspowner FROM pg_namespace WHERE oid = v_schema) <> v_migrator THEN
        RAISE EXCEPTION 'dono inesperado do namespace de instalação' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
        WHERE n.oid = v_schema
          AND (a.grantee = 0 OR
               (a.grantee <> v_migrator AND
                (a.grantee NOT IN (v_operator, v_runtime, v_api_owner)
                 OR a.privilege_type <> 'USAGE' OR a.is_grantable)))
    ) THEN
        RAISE EXCEPTION 'ACL inesperada no namespace de instalação' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace = v_schema AND c.relowner <> v_migrator)
       OR EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = v_schema AND p.proowner <> v_migrator) THEN
        RAISE EXCEPTION 'objeto de instalação com dono inesperado' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_class c
        CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
        WHERE c.relnamespace = v_schema AND a.grantee <> v_migrator
          AND (a.grantee = 0 OR a.is_grantable OR a.grantee <> v_operator
               OR c.relname NOT IN ('events', 'realm_rename_events') OR a.privilege_type <> 'SELECT')
    ) THEN
        RAISE EXCEPTION 'ACL inesperada em tabela de instalação' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute c
        JOIN pg_class r ON r.oid = c.attrelid
        CROSS JOIN LATERAL aclexplode(c.attacl) a
        WHERE r.relnamespace = v_schema AND c.attnum > 0 AND NOT c.attisdropped
          AND (a.grantee = 0 OR a.is_grantable OR NOT (
               (a.grantee = v_operator AND a.privilege_type = 'SELECT'
                AND ((r.relname = 'master' AND c.attname IN ('id', 'realm_id', 'administrator_user_id'))
                     OR (r.relname = 'login_policy_events'
                         AND c.attname IN ('event_id', 'scope', 'target_id', 'actor_role', 'connection_role', 'result',
                                           'required', 'changed', 'sessions_removed', 'correlation', 'occurred_at'))))
               -- V034: o dono da API lê o mandato e registra a trilha de nomes, coluna a coluna.
               OR (a.grantee = v_api_owner AND a.privilege_type = 'SELECT' AND r.relname = 'master'
                   AND c.attname IN ('realm_id', 'console_application_id', 'console_client_id', 'console_redirect_uri',
                                     'administrator_user_id'))
               OR (a.grantee = v_api_owner AND a.privilege_type = 'INSERT' AND r.relname = 'realm_rename_events'
                   AND c.attname IN ('actor_realm_id', 'actor_user_id', 'actor_role', 'target_realm_id', 'result',
                                     'changed', 'correlation'))
               -- V035: o dono da API lê a decisão da política de login, coluna a coluna.
               OR (a.grantee = v_api_owner AND a.privilege_type = 'SELECT' AND r.relname = 'login_policy_events'
                   AND c.attname IN ('event_id', 'scope', 'target_id', 'result', 'required', 'changed'))))
    ) THEN
        RAISE EXCEPTION 'ACL inesperada em coluna de instalação' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
        WHERE p.pronamespace = v_schema AND a.grantee <> v_migrator
          AND (a.grantee = 0 OR a.is_grantable OR NOT (
               (p.proname = 'change_mandate' AND a.grantee = v_operator AND a.privilege_type = 'EXECUTE')
               OR (p.oid IS NOT DISTINCT FROM to_regprocedure('idp_installation.set_mfa_login_policy(text, uuid, boolean, uuid)')
                   AND a.grantee = v_operator AND a.privilege_type = 'EXECUTE')
               -- IS NOT DISTINCT FROM: com rotina ou papel ausente a comparação dá falso, nunca nulo.
               OR (p.oid IS NOT DISTINCT FROM to_regprocedure('idp_installation.rename_realm(uuid, text, uuid)')
                   AND a.grantee IS NOT DISTINCT FROM v_admin AND a.privilege_type = 'EXECUTE')
               OR (p.proname = 'is_installation_admin' AND a.grantee IN (v_runtime, v_api_owner)
                   AND a.privilege_type = 'EXECUTE')))
    ) THEN
        RAISE EXCEPTION 'ACL inesperada em função de instalação' USING ERRCODE = '42501';
    END IF;
END
$preflight$;

CREATE TABLE IF NOT EXISTS idp_installation.master (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL UNIQUE REFERENCES public.realms(id),
    console_application_id UUID NOT NULL,
    console_client_id UUID NOT NULL,
    console_redirect_uri TEXT NOT NULL,
    administrator_user_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT installation_master_console_fk FOREIGN KEY (realm_id, console_application_id, console_client_id)
        REFERENCES public.application_clients (realm_id, application_id, id),
    CONSTRAINT installation_master_admin_fk FOREIGN KEY (realm_id, administrator_user_id)
        REFERENCES public.realm_users (realm_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS installation_master_singleton ON idp_installation.master ((true));

CREATE TABLE IF NOT EXISTS idp_installation.events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    master_id UUID,
    action TEXT NOT NULL CHECK (action IN ('initialize', 'revoke', 'recover')),
    actor_role TEXT NOT NULL,
    connection_role TEXT NOT NULL DEFAULT session_user,
    target_user_id UUID,
    result TEXT NOT NULL CHECK (result IN ('applied', 'rejected')),
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp()
);

CREATE OR REPLACE FUNCTION idp_installation.is_installation_admin(p_realm uuid, p_user uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $predicate$
    SELECT EXISTS (SELECT 1 FROM idp_installation.master m
                    WHERE m.realm_id = p_realm AND m.administrator_user_id = p_user)
$predicate$;

CREATE OR REPLACE FUNCTION idp_installation.change_mandate(
    p_action text, p_master uuid, p_realm uuid, p_application uuid, p_client uuid,
    p_redirect text, p_target uuid, p_correlation uuid
) RETURNS TABLE (change_status text, result_master_id uuid, result_administrator_user_id uuid, mandate_changed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $change$
DECLARE
    v_master idp_installation.master%ROWTYPE;
    v_actor text := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user::text);
    v_realm uuid;
    v_target_email text;
    v_changed boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'change_mandate exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
            AND pg_has_role(v_actor, 'idp_operator', 'USAGE')) THEN
        RAISE EXCEPTION 'change_mandate exige operador SQL' USING ERRCODE = '42501';
    END IF;
    IF p_action NOT IN ('initialize', 'revoke', 'recover') OR p_action IS NULL
       OR p_correlation IS NULL OR (p_action = 'initialize' AND
          (p_master IS NULL OR p_realm IS NULL OR p_application IS NULL OR p_client IS NULL
           OR p_redirect IS NULL OR p_target IS NULL))
       OR (p_action IN ('revoke', 'recover') AND p_master IS NULL)
       OR (p_action = 'recover' AND p_target IS NULL) THEN
        RAISE EXCEPTION 'argumento inválido em change_mandate' USING ERRCODE = '22023';
    END IF;

    -- A trava de instalação precede sempre a trava do realm master.
    PERFORM pg_advisory_xact_lock(hashtextextended('poc-idp-installation-master', 0));
    IF p_action = 'initialize' THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
        SELECT r.id INTO v_realm FROM public.realms r WHERE r.id = p_realm AND r.active FOR UPDATE;
        SELECT u.email INTO v_target_email FROM public.realm_users u
         WHERE u.realm_id = p_realm AND u.id = p_target AND u.active;
        IF v_realm IS NULL OR v_target_email IS NULL OR EXISTS (SELECT 1 FROM idp_installation.master)
           OR EXISTS (SELECT 1 FROM public.realm_administrators a WHERE a.realm_id = p_realm AND a.user_id = p_target)
           OR NOT EXISTS (SELECT 1 FROM public.application_clients c
                           WHERE c.realm_id = p_realm AND c.application_id = p_application AND c.id = p_client
                             AND c.redirect_uri = p_redirect AND c.suspended_at IS NULL)
           OR NOT EXISTS (SELECT 1 FROM public.application_access_events e
                           WHERE e.realm_id = p_realm AND e.application_id = p_application AND e.user_id = p_target
                             AND e.action = 'grant'
                             AND NOT EXISTS (SELECT 1 FROM public.application_access_events newer
                                              WHERE newer.realm_id = e.realm_id AND newer.application_id = e.application_id
                                                AND newer.user_id = e.user_id AND newer.id > e.id)) THEN
            INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
            VALUES (p_master, p_action, v_actor, p_target, 'rejected', p_correlation);
            RETURN QUERY SELECT 'rejected', NULL::uuid, NULL::uuid, false; RETURN;
        END IF;
        INSERT INTO idp_installation.master(id, realm_id, console_application_id, console_client_id,
                                            console_redirect_uri, administrator_user_id)
        VALUES (p_master, p_realm, p_application, p_client, p_redirect, p_target);
        UPDATE public.realm_users SET auth_epoch = auth_epoch + 1
         WHERE realm_id = p_realm AND id = p_target;
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = p_target;
        INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
        VALUES (p_master, p_action, v_actor, p_target, 'applied', p_correlation);
        RETURN QUERY SELECT 'applied', p_master, p_target, true; RETURN;
    END IF;

    SELECT m.* INTO v_master FROM idp_installation.master m WHERE m.id = p_master FOR UPDATE;
    IF v_master.id IS NULL THEN
        INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
        VALUES (p_master, p_action, v_actor, p_target, 'rejected', p_correlation);
        RETURN QUERY SELECT 'rejected', p_master, NULL::uuid, false; RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(v_master.realm_id::text, 0));
    -- Releitura sob ambas as travas. READ COMMITTED também vê grant/revoke que venceu a espera pelo realm.
    SELECT m.* INTO v_master FROM idp_installation.master m WHERE m.id = p_master FOR UPDATE;
    IF v_master.id IS NULL THEN
        INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
        VALUES (p_master, p_action, v_actor, p_target, 'rejected', p_correlation);
        RETURN QUERY SELECT 'rejected', p_master, NULL::uuid, false; RETURN;
    END IF;

    IF p_action = 'recover' THEN
        SELECT u.email INTO v_target_email FROM public.realm_users u
         JOIN public.realms r ON r.id = u.realm_id
         WHERE u.realm_id = v_master.realm_id AND u.id = p_target AND u.active AND r.active;
        IF v_target_email IS NULL
           OR EXISTS (SELECT 1 FROM public.realm_administrators a WHERE a.realm_id = v_master.realm_id AND a.user_id = p_target)
           OR NOT EXISTS (SELECT 1 FROM public.application_clients c
                           WHERE c.realm_id = v_master.realm_id AND c.application_id = v_master.console_application_id
                             AND c.id = v_master.console_client_id AND c.redirect_uri = v_master.console_redirect_uri
                             AND c.suspended_at IS NULL)
           OR NOT EXISTS (SELECT 1 FROM public.application_access_events e
                           WHERE e.realm_id = v_master.realm_id AND e.application_id = v_master.console_application_id
                             AND e.user_id = p_target AND e.action = 'grant'
                             AND NOT EXISTS (SELECT 1 FROM public.application_access_events newer
                                              WHERE newer.realm_id = e.realm_id AND newer.application_id = e.application_id
                                                AND newer.user_id = e.user_id AND newer.id > e.id)) THEN
            INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
            VALUES (p_master, p_action, v_actor, p_target, 'rejected', p_correlation);
            RETURN QUERY SELECT 'rejected', p_master, v_master.administrator_user_id, false; RETURN;
        END IF;
    END IF;

    IF p_action = 'revoke' THEN
        v_changed := v_master.administrator_user_id IS NOT NULL;
        UPDATE idp_installation.master m SET administrator_user_id = NULL WHERE m.id = p_master;
        IF v_changed THEN
            UPDATE public.realm_users u SET auth_epoch = u.auth_epoch + 1
             WHERE u.realm_id = v_master.realm_id AND u.id = v_master.administrator_user_id;
            DELETE FROM public.realm_sessions s WHERE s.realm_id = v_master.realm_id AND s.user_id = v_master.administrator_user_id;
        END IF;
        INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
        VALUES (p_master, p_action, v_actor, v_master.administrator_user_id, 'applied', p_correlation);
        RETURN QUERY SELECT 'applied', p_master, NULL::uuid, v_changed; RETURN;
    ELSIF p_action = 'recover'
       AND (v_master.administrator_user_id IS NULL OR p_target <> v_master.administrator_user_id) THEN
        UPDATE public.realm_users u SET auth_epoch = u.auth_epoch + 1
         WHERE u.realm_id = v_master.realm_id AND u.id IN (v_master.administrator_user_id, p_target);
        DELETE FROM public.realm_sessions s WHERE s.realm_id = v_master.realm_id
          AND s.user_id IN (v_master.administrator_user_id, p_target);
        UPDATE idp_installation.master m SET administrator_user_id = p_target WHERE m.id = p_master;
        INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
        VALUES (p_master, p_action, v_actor, p_target, 'applied', p_correlation);
        RETURN QUERY SELECT 'applied', p_master, p_target, true; RETURN;
    END IF;

    INSERT INTO idp_installation.events(master_id, action, actor_role, target_user_id, result, correlation)
    VALUES (p_master, p_action, v_actor, p_target, 'rejected', p_correlation);
    RETURN QUERY SELECT 'rejected', p_master, v_master.administrator_user_id, false;
END
$change$;

CREATE OR REPLACE FUNCTION idp_installation.protect_local_mandate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $trigger$
BEGIN
    IF TG_OP <> 'INSERT' AND EXISTS (SELECT 1 FROM idp_installation.master m
                                     WHERE m.realm_id = OLD.realm_id AND m.administrator_user_id = OLD.user_id) THEN
        RAISE EXCEPTION 'mandato de instalação não pode ser alterado como administrador de realm' USING ERRCODE = '42501';
    END IF;
    IF TG_OP <> 'DELETE' AND EXISTS (SELECT 1 FROM idp_installation.master m
                                     WHERE m.realm_id = NEW.realm_id AND m.administrator_user_id = NEW.user_id) THEN
        RAISE EXCEPTION 'mandato de instalação não pode ser alterado como administrador de realm' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$trigger$;
DROP TRIGGER IF EXISTS installation_admin_not_realm_admin ON public.realm_administrators;
CREATE TRIGGER installation_admin_not_realm_admin BEFORE INSERT OR UPDATE OR DELETE ON public.realm_administrators
FOR EACH ROW EXECUTE FUNCTION idp_installation.protect_local_mandate();

ALTER FUNCTION idp_installation.is_installation_admin(uuid, uuid) OWNER TO idp_migrator;
ALTER FUNCTION idp_installation.change_mandate(text, uuid, uuid, uuid, uuid, text, uuid, uuid) OWNER TO idp_migrator;
ALTER FUNCTION idp_installation.protect_local_mandate() OWNER TO idp_migrator;
REVOKE ALL ON ALL TABLES IN SCHEMA idp_installation FROM PUBLIC, idp_operator, idp_api_owner;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA idp_installation FROM PUBLIC, idp_operator, idp_api_owner;
REVOKE ALL ON SCHEMA idp_installation FROM PUBLIC;
GRANT USAGE ON SCHEMA idp_installation TO idp_operator, idp_api_owner;
GRANT SELECT (id, realm_id, administrator_user_id) ON idp_installation.master TO idp_operator;
GRANT SELECT ON idp_installation.events TO idp_operator;
GRANT EXECUTE ON FUNCTION idp_installation.is_installation_admin(uuid, uuid) TO idp_api_owner;
GRANT EXECUTE ON FUNCTION idp_installation.change_mandate(text, uuid, uuid, uuid, uuid, text, uuid, uuid) TO idp_operator;
DO $runtime_grants$
DECLARE
    v_runtime_name text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
BEGIN
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA idp_installation FROM %I', v_runtime_name);
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA idp_installation FROM %I', v_runtime_name);
    EXECUTE format('GRANT USAGE ON SCHEMA idp_installation TO %I', v_runtime_name);
    EXECUTE format('GRANT EXECUTE ON FUNCTION idp_installation.is_installation_admin(uuid, uuid) TO %I', v_runtime_name);
END
$runtime_grants$;
