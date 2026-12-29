-- V011: troca da própria senha (AUTH-05). Exige o bootstrap da API (V006).
-- Reexecutada junto com as anteriores. Ao runtime só se concede EXECUTE, pela matriz do ambiente.

-- O nome continua o da V006: ela recria a lista antiga quando não acha esta restrição, e a reaplicação quebraria.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check'
                   AND pg_get_constraintdef(oid) LIKE '%change_password%') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_v006_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password'));
    END IF;
END $$;

-- Só a coluna do hash. Sem SELECT dela: o dono escreve e não lê.
GRANT UPDATE (password_hash) ON public.realm_users TO idp_api_owner;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- O banco não confere Argon2id: o runtime é o papel confiável que verificou a senha atual. A conta sai da sessão;
-- p_user e p_auth_epoch são o que o runtime leu antes de verificar e precisam continuar valendo depois da trava.
CREATE OR REPLACE FUNCTION idp_api.change_password(
    p_realm uuid, p_session_token text, p_user uuid, p_auth_epoch bigint, p_new_hash text, p_correlation uuid,
    OUT change_status text, OUT change_sessions_revoked integer)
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
        RAISE EXCEPTION 'change_password exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_auth_epoch IS NULL OR p_correlation IS NULL
       OR p_new_hash IS NULL OR NOT starts_with(p_new_hash, '$argon2id$') THEN
        RAISE EXCEPTION 'argumento invalido em change_password' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    -- Token nulo não casa com nenhuma sessão: não existe caminho de operador.
    PERFORM 1
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm
       AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
       AND u.id = p_user AND u.auth_epoch = p_auth_epoch AND u.active AND r.active;
    IF NOT FOUND THEN
        change_status := 'session_invalid';
        RETURN;
    END IF;

    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    BEGIN
        UPDATE public.realm_users SET password_hash = p_new_hash, auth_epoch = auth_epoch + 1
         WHERE realm_id = p_realm AND id = p_user;
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = p_user;
        GET DIAGNOSTICS change_sessions_revoked = ROW_COUNT;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, p_user, p_user, v_invoker, session_user, 'change_password', 'changed', true,
             'state_changed', change_sessions_revoked, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        -- O DETAIL original levaria a linha, com o hash novo, ao log do banco.
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'change_password: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    change_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.change_password(uuid, text, uuid, bigint, text, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
