-- V012: encerramento das sessões da própria conta (SES-03). Exige o bootstrap da API.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check'
                   AND pg_get_constraintdef(oid) LIKE '%logout_all%') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_v006_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password', 'logout_all'));
    END IF;
END $$;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.logout_all(
    p_realm uuid, p_session_token text, p_correlation uuid,
    OUT logout_status text, OUT logout_sessions_revoked integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_user uuid;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'logout_all exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em logout_all' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT s.user_id INTO v_user
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm
       AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
       AND u.active AND r.active;
    IF NOT FOUND THEN
        logout_status := 'session_invalid';
        RETURN;
    END IF;

    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    BEGIN
        UPDATE public.realm_users SET auth_epoch = auth_epoch + 1
         WHERE realm_id = p_realm AND id = v_user;
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = v_user;
        GET DIAGNOSTICS logout_sessions_revoked = ROW_COUNT;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, v_user, v_user, v_invoker, session_user, 'logout_all', 'changed', true,
             'state_changed', logout_sessions_revoked, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'logout_all: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    logout_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.logout_all(uuid, text, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
