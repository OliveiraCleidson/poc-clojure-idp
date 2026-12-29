-- V010: convite do operador para uma conta aceitar o acesso a uma aplicação (ACC-04). O UUID não é credencial:
-- só a sessão do destinatário o aceita, pela função. Exige o bootstrap da API (V006).
-- Reexecutada junto com as anteriores. Ao runtime só se concede EXECUTE, pela matriz do ambiente.

-- access_mark é o último evento de acesso do trio na emissão, ou 0: um revoke posterior anula o convite.
-- Emissor, horário e prazo vêm do banco. Consumo é o evento que aponta para o convite; aqui nada é alterado.
CREATE TABLE IF NOT EXISTS public.application_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    access_mark BIGINT NOT NULL CHECK (access_mark >= 0),
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp() + interval '72 hours',
    CONSTRAINT application_invitations_ttl_check CHECK (expires_at = created_at + interval '72 hours'),
    CONSTRAINT application_invitations_scope_unique UNIQUE (realm_id, application_id, user_id, id),
    CONSTRAINT application_invitations_application_fk
        FOREIGN KEY (realm_id, application_id) REFERENCES public.applications (realm_id, id),
    CONSTRAINT application_invitations_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

-- A V026 permite cancelar o convite sem remover a concessão do usuário.
ALTER TABLE public.application_invitations ADD COLUMN IF NOT EXISTS cancelled_at timestamptz;
ALTER TABLE public.application_access_events ADD COLUMN IF NOT EXISTS invitation_id UUID;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_access_events'::regclass
                   AND conname = 'application_access_events_invitation_unique') THEN
        ALTER TABLE public.application_access_events
            ADD CONSTRAINT application_access_events_invitation_unique UNIQUE (invitation_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_access_events'::regclass
                   AND conname = 'application_access_events_invitation_fk') THEN
        ALTER TABLE public.application_access_events
            ADD CONSTRAINT application_access_events_invitation_fk
            FOREIGN KEY (realm_id, application_id, user_id, invitation_id)
            REFERENCES public.application_invitations (realm_id, application_id, user_id, id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_access_events'::regclass
                   AND conname = 'application_access_events_invitation_check') THEN
        ALTER TABLE public.application_access_events
            ADD CONSTRAINT application_access_events_invitation_check
            CHECK (invitation_id IS NULL OR action = 'grant');
    END IF;
END $$;

-- O INSERT do operador continua o da V009: sem invitation_id.
GRANT SELECT ON public.application_invitations TO idp_operator;
GRANT INSERT (realm_id, application_id, user_id, access_mark, correlation)
    ON public.application_invitations TO idp_operator;

GRANT SELECT (id, realm_id, application_id, user_id, access_mark, expires_at, cancelled_at)
    ON public.application_invitations TO idp_api_owner;
GRANT SELECT (id, realm_id, application_id, user_id, action, invitation_id),
      INSERT (realm_id, application_id, user_id, action, changed, actor_role, connection_role, correlation, invitation_id)
    ON public.application_access_events TO idp_api_owner;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.accept_invite(
    p_realm uuid, p_invitation uuid, p_session_token text, p_correlation uuid,
    OUT accept_status text, OUT accept_application uuid, OUT accept_user uuid, OUT accept_changed boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_user uuid;
    v_application uuid;
    v_mark bigint;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'accept_invite exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em accept_invite' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    -- A conta é a da sessão. Token nulo não casa com nenhuma: não existe caminho de operador.
    SELECT s.user_id INTO v_user
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm
       AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
       AND u.active AND r.active;
    IF v_user IS NULL THEN
        accept_status := 'session_invalid';
        RETURN;
    END IF;

    -- Ausente, de outra conta ou realm, vencido, revogado ou usado saem pela mesma resposta.
    SELECT i.application_id, i.access_mark INTO v_application, v_mark
      FROM public.application_invitations i
     WHERE i.id = p_invitation AND i.realm_id = p_realm AND i.user_id = v_user AND i.expires_at > v_now AND i.cancelled_at IS NULL;
    IF v_application IS NULL
       OR EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.invitation_id = p_invitation)
       OR EXISTS (SELECT 1 FROM public.application_access_events e
                   WHERE e.realm_id = p_realm AND e.application_id = v_application AND e.user_id = v_user
                     AND e.action = 'revoke' AND e.id > v_mark) THEN
        accept_status := 'invalid_invitation';
        RETURN;
    END IF;

    accept_application := v_application;
    accept_user := v_user;
    -- Mesma regra do acesso direto: muda só se o último registro do trio não for uma concessão.
    accept_changed := COALESCE((SELECT e.action <> 'grant' FROM public.application_access_events e
                                 WHERE e.realm_id = p_realm AND e.application_id = v_application AND e.user_id = v_user
                                 ORDER BY e.id DESC LIMIT 1), true);
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    -- O próprio registro é o consumo, a concessão e a auditoria.
    BEGIN
        INSERT INTO public.application_access_events
            (realm_id, application_id, user_id, action, changed, actor_role, connection_role, correlation, invitation_id)
        VALUES (p_realm, v_application, v_user, 'grant', accept_changed, v_invoker, session_user, p_correlation, p_invitation);
    EXCEPTION WHEN integrity_constraint_violation THEN
        -- O DETAIL original levaria o UUID do convite ao log do banco.
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'accept_invite: registro recusado por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    accept_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.accept_invite(uuid, uuid, text, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
