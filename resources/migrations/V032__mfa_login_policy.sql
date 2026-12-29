-- V032: políticas aditivas de login forte por realm e master inicializada.
CREATE TABLE IF NOT EXISTS idp_installation.login_policy_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope text NOT NULL CHECK (scope IN ('realm', 'master')),
    target_id uuid NOT NULL,
    actor_role text NOT NULL,
    connection_role text NOT NULL DEFAULT session_user,
    result text NOT NULL CHECK (result IN ('applied', 'rejected')),
    required boolean NOT NULL,
    changed boolean NOT NULL,
    sessions_removed bigint NOT NULL DEFAULT 0 CHECK (sessions_removed >= 0),
    correlation uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX IF NOT EXISTS login_policy_events_current
    ON idp_installation.login_policy_events (scope, target_id, event_id DESC)
    WHERE result = 'applied' AND changed;
REVOKE ALL ON idp_installation.login_policy_events FROM PUBLIC;
GRANT SELECT (event_id, scope, target_id, actor_role, connection_role, result, required, changed,
              sessions_removed, correlation, occurred_at)
    ON idp_installation.login_policy_events TO idp_operator;

CREATE OR REPLACE FUNCTION idp_installation.set_mfa_login_policy(
    p_scope text, p_target uuid, p_required boolean, p_correlation uuid
) RETURNS TABLE(policy_status text, policy_changed boolean, sessions_removed bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $policy$
DECLARE
    v_actor text := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user::text);
    v_realm uuid;
    v_realm_active boolean := false;
    v_current boolean := false;
    v_changed boolean := false;
    v_removed bigint := 0;
    v_eligible boolean := false;
    v_master_user uuid;
    v_is_master boolean := false;
    v_old_lock_timeout text := current_setting('lock_timeout');
    v_old_lock_timeout_ms integer;
    v_lock_timeout_ms integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'set_mfa_login_policy exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_scope IS NULL OR p_scope NOT IN ('realm', 'master') OR p_target IS NULL
       OR p_required IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento inválido em set_mfa_login_policy' USING ERRCODE = '22023';
    END IF;
    IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
            AND pg_has_role(v_actor, 'idp_operator', 'USAGE')) THEN
        RAISE EXCEPTION 'set_mfa_login_policy exige operador SQL' USING ERRCODE = '42501';
    END IF;
    SELECT setting::integer INTO v_old_lock_timeout_ms
      FROM pg_catalog.pg_settings WHERE name = 'lock_timeout';
    v_lock_timeout_ms := CASE WHEN v_old_lock_timeout_ms <= 0 OR v_old_lock_timeout_ms > 5000
                              THEN 5000 ELSE v_old_lock_timeout_ms END;
    PERFORM set_config('lock_timeout', v_lock_timeout_ms::text || 'ms', true);
    BEGIN
        PERFORM pg_advisory_xact_lock(hashtextextended('poc-idp-installation-master', 0));
        IF p_scope = 'master' THEN
            SELECT m.realm_id INTO v_realm FROM idp_installation.master m WHERE m.id = p_target;
            IF v_realm IS NULL THEN
                INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
                VALUES (p_scope, p_target, v_actor, 'rejected', p_required, false, p_correlation);
                PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
                RETURN QUERY SELECT 'rejected', false, 0::bigint; RETURN;
            END IF;
        ELSE
            v_realm := p_target;
        END IF;
        PERFORM pg_advisory_xact_lock(hashtextextended(v_realm::text, 0));
        IF p_scope = 'master' THEN
            SELECT m.realm_id INTO v_realm FROM idp_installation.master m WHERE m.id = p_target FOR UPDATE;
        END IF;
    IF p_scope = 'master' THEN
        IF v_realm IS NULL THEN
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
            VALUES (p_scope, p_target, v_actor, 'rejected', p_required, false, p_correlation);
            PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
            RETURN QUERY SELECT 'rejected', false, 0::bigint; RETURN;
        END IF;
    END IF;
    SELECT r.active INTO v_realm_active FROM public.realms r WHERE r.id = v_realm FOR UPDATE;
    IF v_realm_active IS NULL THEN
        INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
        VALUES (p_scope, p_target, v_actor, 'rejected', p_required, false, p_correlation);
        PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
        RETURN QUERY SELECT 'rejected', false, 0::bigint; RETURN;
    END IF;
    SELECT EXISTS (SELECT 1 FROM idp_installation.master m WHERE m.realm_id = v_realm)
      INTO v_is_master;
    SELECT e.required INTO v_current
      FROM idp_installation.login_policy_events e
     WHERE e.scope = p_scope AND e.target_id = p_target AND e.result = 'applied' AND e.changed
     ORDER BY e.event_id DESC LIMIT 1;
    v_current := COALESCE(v_current, false);
    v_changed := (v_current IS DISTINCT FROM p_required);
    IF v_changed AND p_required THEN
        IF NOT v_realm_active THEN
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
            VALUES (p_scope, p_target, v_actor, 'rejected', p_required, false, p_correlation);
            PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
            RETURN QUERY SELECT 'rejected', false, 0::bigint; RETURN;
        END IF;
        SELECT EXISTS (SELECT 1 FROM public.realm_users u JOIN public.mfa_factors f
                        ON f.realm_id = u.realm_id AND f.user_id = u.id
                        WHERE u.realm_id = v_realm AND u.active)
          INTO v_eligible;
        IF v_is_master THEN
            SELECT m.administrator_user_id INTO v_master_user FROM idp_installation.master m WHERE m.realm_id = v_realm;
            v_eligible := v_eligible AND v_master_user IS NOT NULL AND EXISTS (
                SELECT 1 FROM idp_installation.master m
                JOIN public.realm_users u ON u.realm_id = m.realm_id AND u.id = m.administrator_user_id AND u.active
                JOIN public.mfa_factors f ON f.realm_id = u.realm_id AND f.user_id = u.id
                WHERE m.realm_id = v_realm);
        END IF;
        IF NOT v_eligible THEN
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
            VALUES (p_scope, p_target, v_actor, 'rejected', p_required, false, p_correlation);
            PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
            RETURN QUERY SELECT 'rejected', false, 0::bigint; RETURN;
        END IF;
    END IF;
    IF v_changed THEN
        IF p_required THEN
            DELETE FROM public.realm_sessions s WHERE s.realm_id = v_realm AND s.mfa_credential_id IS NULL;
            GET DIAGNOSTICS v_removed = ROW_COUNT;
        END IF;
        INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed,
                                                         sessions_removed, correlation)
        VALUES (p_scope, p_target, v_actor, 'applied', p_required, true, v_removed, p_correlation);
    ELSE
        INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed, correlation)
        VALUES (p_scope, p_target, v_actor, 'applied', p_required, false, p_correlation);
    END IF;
    PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
    RETURN QUERY SELECT 'applied', v_changed, v_removed;
    EXCEPTION WHEN lock_not_available THEN
        PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
        RAISE;
    END;
END
$policy$;
ALTER FUNCTION idp_installation.set_mfa_login_policy(text, uuid, boolean, uuid) OWNER TO idp_migrator;
REVOKE ALL ON FUNCTION idp_installation.set_mfa_login_policy(text, uuid, boolean, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_installation.set_mfa_login_policy(text, uuid, boolean, uuid) TO idp_operator;

CREATE OR REPLACE FUNCTION public.mfa_session_required(p_realm uuid, p_user uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT EXISTS (SELECT 1 FROM public.mfa_factors f WHERE f.realm_id = p_realm AND f.user_id = p_user)
        OR EXISTS (SELECT 1 FROM idp_installation.master m WHERE m.realm_id = p_realm AND m.administrator_user_id = p_user)
        OR COALESCE((SELECT e.required FROM idp_installation.login_policy_events e
                     WHERE e.scope = 'realm' AND e.target_id = p_realm AND e.result = 'applied' AND e.changed
                     ORDER BY e.event_id DESC LIMIT 1), false)
        OR COALESCE((SELECT e.required FROM idp_installation.master m
                     JOIN idp_installation.login_policy_events e ON e.scope = 'master' AND e.target_id = m.id
                     WHERE m.realm_id = p_realm AND e.result = 'applied' AND e.changed
                     ORDER BY e.event_id DESC LIMIT 1), false)
$function$;
ALTER FUNCTION public.mfa_session_required(uuid, uuid) OWNER TO idp_migrator;
REVOKE ALL ON FUNCTION public.mfa_session_required(uuid, uuid) FROM PUBLIC;

-- Limpa somente sessões fracas legadas já vedadas pela definição efetiva. A migração não toma trava consultiva de realm.
DELETE FROM public.realm_sessions s WHERE s.mfa_credential_id IS NULL
  AND public.mfa_session_required(s.realm_id, s.user_id);
