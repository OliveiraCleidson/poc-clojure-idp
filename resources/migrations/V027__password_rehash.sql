-- V027: rehash transparente após validação de senha pelo runtime confiável.
-- O banco não comprova equivalência da senha; a aplicação compara o PHC verificado sob a trava do realm.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check'
                   AND pg_get_constraintdef(oid) LIKE '%rehash_password%') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_v006_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password', 'logout_all',
                              'recover_password', 'rehash_password'));
    END IF;
END $$;

GRANT UPDATE (password_hash) ON public.realm_users TO idp_api_owner;
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.rehash_password_for_login(
    p_realm uuid, p_session_token text, p_user uuid, p_auth_epoch bigint, p_new_hash text, p_correlation uuid,
    OUT rehash_status text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rehash_password_for_login exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_auth_epoch IS NULL OR p_correlation IS NULL
       OR p_new_hash IS NULL OR NOT starts_with(p_new_hash, '$argon2id$') THEN
        RAISE EXCEPTION 'argumento invalido em rehash_password_for_login' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();
    PERFORM 1
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm
       AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
       AND u.id = p_user AND u.auth_epoch = p_auth_epoch AND u.active AND r.active;
    IF NOT FOUND THEN
        rehash_status := 'session_invalid';
        RETURN;
    END IF;

    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;
    BEGIN
        UPDATE public.realm_users SET password_hash = p_new_hash
         WHERE realm_id = p_realm AND id = p_user AND active AND auth_epoch = p_auth_epoch;
        IF NOT FOUND THEN
            rehash_status := 'session_invalid';
            RETURN;
        END IF;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, p_user, p_user, v_invoker, session_user, 'rehash_password', 'changed', true,
             'state_changed', 0, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'rehash_password_for_login: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    rehash_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid) FROM PUBLIC;
SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
