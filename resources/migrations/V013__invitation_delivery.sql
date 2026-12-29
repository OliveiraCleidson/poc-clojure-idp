-- V013: entrega do convite por e-mail (ACC-03). Exige o bootstrap da API (V006) e, para o emissor, o papel
-- idp_mailer. Reexecutada junto com as anteriores. Não altera a autoridade nem o aceite da V010.

-- Uma intenção por convite. delivery_id é a identidade estável da mensagem (Message-ID) em todas as tentativas.
-- attempt_id e lease_expires_at identificam a reserva vigente; só ela conclui, e só antes de vencer.
CREATE TABLE IF NOT EXISTS public.invitation_deliveries (
    delivery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    invitation_id UUID NOT NULL,
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    attempt_id UUID,
    lease_expires_at TIMESTAMPTZ,
    last_attempt_at TIMESTAMPTZ,
    last_outcome TEXT,
    last_stage TEXT,
    last_code INTEGER,
    reprocessed_at TIMESTAMPTZ,
    reprocessed_by TEXT,
    reprocess_correlation UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT invitation_deliveries_invitation_unique UNIQUE (invitation_id),
    CONSTRAINT invitation_deliveries_invitation_fk
        FOREIGN KEY (realm_id, application_id, user_id, invitation_id)
        REFERENCES public.application_invitations (realm_id, application_id, user_id, id),
    CONSTRAINT invitation_deliveries_status_check
        CHECK (status IN ('pending', 'sending', 'delivered', 'failed', 'cancelled')),
    CONSTRAINT invitation_deliveries_attempts_check
        CHECK (max_attempts BETWEEN 1 AND 5 AND attempts BETWEEN 0 AND max_attempts),
    CONSTRAINT invitation_deliveries_lease_check
        CHECK ((status = 'sending') = (attempt_id IS NOT NULL)
               AND (attempt_id IS NULL) = (lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS invitation_deliveries_due
    ON public.invitation_deliveries (next_attempt_at, created_at) WHERE status IN ('pending', 'sending');
CREATE INDEX IF NOT EXISTS invitation_deliveries_recipient
    ON public.invitation_deliveries (realm_id, user_id, last_attempt_at);

-- A intenção nasce no mesmo commit de todo convite novo, inclusive por SQL fora da CLI, sem dar ao operador
-- INSERT na fila. Convites anteriores à V013 não geram intenção.
CREATE OR REPLACE FUNCTION public.enqueue_invitation_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    -- Só o convite novo alimenta a fila: a função escreve com a autoridade do dono.
    IF TG_RELID IS DISTINCT FROM to_regclass('public.application_invitations')
       OR TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION 'enqueue_invitation_delivery: origem recusada' USING ERRCODE = '42501';
    END IF;
    INSERT INTO public.invitation_deliveries (invitation_id, realm_id, application_id, user_id)
    VALUES (NEW.id, NEW.realm_id, NEW.application_id, NEW.user_id);
    RETURN NULL;
END
$function$;

REVOKE ALL ON FUNCTION public.enqueue_invitation_delivery() FROM PUBLIC;

CREATE OR REPLACE TRIGGER application_invitations_delivery
    AFTER INSERT ON public.application_invitations
    FOR EACH ROW EXECUTE FUNCTION public.enqueue_invitation_delivery();

GRANT SELECT (delivery_id, invitation_id, realm_id, application_id, user_id, status, attempts, max_attempts,
              next_attempt_at, attempt_id, lease_expires_at, last_attempt_at),
      UPDATE (status, attempts, next_attempt_at, attempt_id, lease_expires_at, last_attempt_at, last_outcome,
              last_stage, last_code, reprocessed_at, reprocessed_by, reprocess_correlation)
    ON public.invitation_deliveries TO idp_api_owner;
GRANT SELECT (display_name) ON public.realms TO idp_api_owner;
GRANT SELECT (email) ON public.realm_users TO idp_api_owner;
GRANT SELECT (id, realm_id, name) ON public.applications TO idp_api_owner;

-- Diagnóstico do operador: sem convite, reserva ou destinatário.
GRANT SELECT (delivery_id, realm_id, application_id, user_id, status, attempts, max_attempts, next_attempt_at,
              last_attempt_at, last_outcome, last_stage, last_code, reprocessed_at, reprocessed_by,
              reprocess_correlation, created_at)
    ON public.invitation_deliveries TO idp_operator;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Trata no máximo uma intenção elegível agora. claim_status:
--   idle      nada elegível agora;
--   busy      nada reservado, mas há candidato cuja chave ou realm está ocupado; o chamador pode repetir;
--   claimed   reserva de 40 s criada; o chamador confirma a transação antes de transmitir;
--   discarded encerrada sem envio (claim_reason).
-- Entre reservas concedidas ao mesmo (realm, e-mail normalizado) há no mínimo 30 s, somadas todas as aplicações e
-- tentativas. Quem está no intervalo, ou com a chave ou o realm ocupados, é pulado sem gastar tentativa nem mudar
-- de estado. A função não espera por trava: avança para o próximo candidato.
CREATE OR REPLACE FUNCTION idp_api.claim_invitation_delivery(
    OUT claim_status text, OUT claim_reason text, OUT claim_delivery uuid, OUT claim_attempt uuid,
    OUT claim_attempt_number integer, OUT claim_invitation uuid, OUT claim_realm uuid,
    OUT claim_realm_name text, OUT claim_application_name text, OUT claim_recipient text,
    OUT claim_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_skipped uuid[] := ARRAY[]::uuid[];
    v_id uuid;
    v_invitation uuid;
    v_realm uuid;
    v_application uuid;
    v_user uuid;
    v_status text;
    v_attempts integer;
    v_max integer;
    v_recipient text;
    v_mark bigint;
    v_expires timestamptz;
    v_available boolean;
    v_email text;
    v_realm_name text;
    v_application_name text;
    v_busy boolean := false;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'claim_invitation_delivery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;

    LOOP
        v_now := clock_timestamp();
        SELECT d.delivery_id, d.invitation_id, d.realm_id, d.application_id, d.user_id, d.status, d.attempts,
               d.max_attempts, lower(btrim(u.email))
          INTO v_id, v_invitation, v_realm, v_application, v_user, v_status, v_attempts, v_max, v_recipient
          FROM public.invitation_deliveries d
          JOIN public.realm_users u ON u.realm_id = d.realm_id AND u.id = d.user_id
         WHERE ((d.status = 'pending' AND d.next_attempt_at <= v_now)
                OR (d.status = 'sending' AND d.lease_expires_at <= v_now))
           AND d.delivery_id <> ALL (v_skipped)
         ORDER BY d.next_attempt_at, d.delivery_id
         LIMIT 1
           FOR UPDATE OF d SKIP LOCKED;
        IF NOT FOUND THEN
            claim_status := CASE WHEN v_busy THEN 'busy' ELSE 'idle' END;
            RETURN;
        END IF;
        v_skipped := v_skipped || v_id;

        -- Teto atingido encerra sem conceder reserva: não passa pelo limite de frequência.
        IF v_attempts < v_max THEN
            -- Chave comum do destinatário: só quem a detém concede reserva ao par, e a leitura seguinte é posterior
            -- ao commit de quem a deteve antes.
            IF NOT pg_try_advisory_xact_lock(hashtext('poc-idp:delivery'),
                                             hashtext(v_realm::text || ':' || v_recipient)) THEN
                v_busy := true;
                CONTINUE;
            END IF;
            CONTINUE WHEN EXISTS (
                SELECT 1 FROM public.invitation_deliveries d
                  JOIN public.realm_users u ON u.realm_id = d.realm_id AND u.id = d.user_id
                 WHERE d.realm_id = v_realm AND lower(btrim(u.email)) = v_recipient
                   AND d.last_attempt_at > clock_timestamp() - interval '30 seconds');
        END IF;
        -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido com ela.
        EXIT WHEN pg_try_advisory_xact_lock(hashtextextended(v_realm::text, 0));
        v_busy := true;
    END LOOP;
    claim_delivery := v_id;
    v_now := clock_timestamp();

    -- A mesma regra do aceite: convite vigente, não consumido e sem revogação posterior, mesmo sem mudança.
    SELECT i.access_mark, i.expires_at INTO v_mark, v_expires
      FROM public.application_invitations i WHERE i.id = v_invitation;
    SELECT u.active AND r.active, u.email, r.display_name, a.name
      INTO v_available, v_email, v_realm_name, v_application_name
      FROM public.realm_users u
      JOIN public.realms r ON r.id = u.realm_id
      JOIN public.applications a ON a.realm_id = u.realm_id AND a.id = v_application
     WHERE u.realm_id = v_realm AND u.id = v_user;

    -- Obsoleto é cancelado em definitivo. Teto, conta ou realm inativos são falha que o operador pode avaliar.
    claim_reason := CASE
        WHEN EXISTS (SELECT 1 FROM public.application_invitations i WHERE i.id=v_invitation AND i.cancelled_at IS NOT NULL)
            THEN 'revoked'
        WHEN v_expires <= v_now THEN 'expired'
        WHEN EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.invitation_id = v_invitation)
            THEN 'consumed'
        WHEN EXISTS (SELECT 1 FROM public.application_access_events e
                      WHERE e.realm_id = v_realm AND e.application_id = v_application AND e.user_id = v_user
                        AND e.action = 'revoke' AND e.id > v_mark) THEN 'revoked'
        WHEN v_attempts >= v_max THEN 'lease_expired'
        WHEN NOT COALESCE(v_available, false) THEN 'unavailable'
    END;
    IF claim_reason IS NOT NULL THEN
        UPDATE public.invitation_deliveries
           SET status = CASE WHEN claim_reason IN ('expired', 'consumed', 'revoked') THEN 'cancelled'
                             ELSE 'failed' END,
               attempt_id = NULL, lease_expires_at = NULL, last_outcome = claim_reason,
               last_stage = NULL, last_code = NULL
         WHERE delivery_id = v_id;
        claim_status := 'discarded';
        RETURN;
    END IF;

    claim_attempt := gen_random_uuid();
    claim_attempt_number := v_attempts + 1;
    UPDATE public.invitation_deliveries
       SET status = 'sending', attempts = claim_attempt_number, attempt_id = claim_attempt,
           lease_expires_at = v_now + interval '40 seconds', last_attempt_at = v_now,
           last_outcome = CASE WHEN v_status = 'sending' THEN 'lease_expired' END,
           last_stage = NULL, last_code = NULL
     WHERE delivery_id = v_id;
    claim_invitation := v_invitation;
    claim_realm := v_realm;
    claim_realm_name := v_realm_name;
    claim_application_name := v_application_name;
    claim_recipient := v_email;
    claim_expires_at := v_expires;
    claim_status := 'claimed';
END
$function$;

-- Conclui só a tentativa vigente e não vencida. Devolve 'recorded' ou 'stale', sem alterar nada no segundo caso.
CREATE OR REPLACE FUNCTION idp_api.finish_invitation_delivery(
    p_delivery uuid, p_attempt uuid, p_outcome text, p_stage text, p_code integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_lease timestamptz;
    v_attempts integer;
    v_max integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'finish_invitation_delivery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_delivery IS NULL OR p_attempt IS NULL OR p_outcome IS NULL
       OR p_outcome NOT IN ('accepted', 'temporary', 'permanent', 'uncertain')
       OR p_stage NOT IN ('validation', 'prepare', 'connect', 'envelope', 'data')
       OR p_code NOT BETWEEN 400 AND 599 THEN
        RAISE EXCEPTION 'argumento invalido em finish_invitation_delivery' USING ERRCODE = '22023';
    END IF;

    -- A trava da linha vem antes da avaliação do prazo: uma espera sem nova versão da linha não reavaliaria o
    -- relógio dentro do próprio UPDATE.
    SELECT d.lease_expires_at, d.attempts, d.max_attempts INTO v_lease, v_attempts, v_max
      FROM public.invitation_deliveries d
     WHERE d.delivery_id = p_delivery AND d.attempt_id = p_attempt AND d.status = 'sending'
       FOR UPDATE;
    IF NOT FOUND OR v_lease <= clock_timestamp() THEN
        RETURN 'stale';
    END IF;

    UPDATE public.invitation_deliveries
       SET status = CASE WHEN p_outcome = 'accepted' THEN 'delivered'
                         WHEN p_outcome = 'permanent' OR v_attempts >= v_max THEN 'failed'
                         ELSE 'pending' END,
           next_attempt_at = CASE WHEN p_outcome IN ('temporary', 'uncertain') AND v_attempts < v_max
                                  THEN clock_timestamp() + CASE v_attempts WHEN 1 THEN interval '1 minute'
                                                                           WHEN 2 THEN interval '5 minutes'
                                                                           WHEN 3 THEN interval '15 minutes'
                                                                           ELSE interval '1 hour' END
                                  ELSE next_attempt_at END,
           attempt_id = NULL, lease_expires_at = NULL,
           last_outcome = p_outcome, last_stage = p_stage, last_code = p_code
     WHERE delivery_id = p_delivery;
    RETURN 'recorded';
END
$function$;

-- Devolve à fila uma falha ainda válida. Não zera tentativas nem dispensa o intervalo por destinatário.
CREATE OR REPLACE FUNCTION idp_api.retry_invitation_delivery(p_realm uuid, p_delivery uuid, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_invitation uuid;
    v_application uuid;
    v_user uuid;
    v_status text;
    v_attempts integer;
    v_max integer;
    v_mark bigint;
    v_expires timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'retry_invitation_delivery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_delivery IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em retry_invitation_delivery' USING ERRCODE = '22023';
    END IF;
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;
    IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
            AND pg_has_role(v_invoker, 'idp_operator', 'USAGE')) THEN
        RETURN 'operator_required';
    END IF;

    -- Linha antes da trava do realm, na mesma ordem da reserva.
    SELECT d.invitation_id, d.application_id, d.user_id, d.status, d.attempts, d.max_attempts
      INTO v_invitation, v_application, v_user, v_status, v_attempts, v_max
      FROM public.invitation_deliveries d
     WHERE d.delivery_id = p_delivery AND d.realm_id = p_realm
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    IF v_status <> 'failed' THEN
        RETURN 'not_failed';
    END IF;
    IF v_attempts >= v_max THEN
        RETURN 'exhausted';
    END IF;
    SELECT i.access_mark, i.expires_at INTO v_mark, v_expires
      FROM public.application_invitations i WHERE i.id = v_invitation;
    IF v_expires <= v_now
       OR EXISTS (SELECT 1 FROM public.application_invitations i
                   WHERE i.id = v_invitation AND i.cancelled_at IS NOT NULL)
       OR EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.invitation_id = v_invitation)
       OR EXISTS (SELECT 1 FROM public.application_access_events e
                   WHERE e.realm_id = p_realm AND e.application_id = v_application AND e.user_id = v_user
                     AND e.action = 'revoke' AND e.id > v_mark) THEN
        RETURN 'obsolete';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.realm_users u JOIN public.realms r ON r.id = u.realm_id
                    WHERE u.realm_id = p_realm AND u.id = v_user AND u.active AND r.active) THEN
        RETURN 'unavailable';
    END IF;

    UPDATE public.invitation_deliveries
       SET status = 'pending', next_attempt_at = v_now, reprocessed_at = v_now, reprocessed_by = session_user,
           reprocess_correlation = p_correlation
     WHERE delivery_id = p_delivery;
    RETURN 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.claim_invitation_delivery() FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.finish_invitation_delivery(uuid, uuid, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.retry_invitation_delivery(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.retry_invitation_delivery(uuid, uuid, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
