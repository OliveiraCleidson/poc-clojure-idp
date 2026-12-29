-- V014: recuperação de senha (AUTH-03/04). Exige o bootstrap da API (V006), que cria idp_api_owner e
-- idp_recovery_issuer, o papel do emissor da recuperação. Reexecutada junto com as anteriores. Não altera a V013.

-- O nome continua o da V006, pelo mesmo motivo da V011.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check'
                   AND pg_get_constraintdef(oid) LIKE '%recover_password%') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_v006_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password', 'logout_all',
                              'recover_password'));
    END IF;
END $$;

-- Uma linha por pedido admitido, com ou sem conta: é a emissão, a intenção de envio e a contagem do limite.
-- recovery_id é o localizador do código e a identidade estável da mensagem. Nenhum endereço é guardado:
-- address_key = SHA-256(realm ':' e-mail normalizado). Sem conta elegível a linha nasce 'ignored' e sem titular.
-- digest é o SHA-256 do código, gravado uma vez sob a reserva vigente. verified_at é a primeira verificação que
-- aceitou o código dentro do limite; sem ela não há consumo.
-- user_id, auth_epoch e session_epoch são o retrato da emissão, sem FK para a conta: a conferência da FK esperaria
-- uma trava na linha do titular e só o pedido de conta ativa demoraria. Toda leitura posterior revalida o par
-- (realm, conta) e as gerações; retrato que não confere não é entregue nem consumido.
CREATE TABLE IF NOT EXISTS public.password_recoveries (
    recovery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL REFERENCES public.realms (id),
    address_key BYTEA NOT NULL,
    user_id UUID,
    auth_epoch BIGINT,
    session_epoch BIGINT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    digest BYTEA,
    verifications INTEGER NOT NULL DEFAULT 0,
    verified_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    attempt_id UUID,
    lease_expires_at TIMESTAMPTZ,
    last_outcome TEXT,
    last_stage TEXT,
    last_code INTEGER,
    CONSTRAINT password_recoveries_holder_check
        CHECK ((user_id IS NULL) = (auth_epoch IS NULL) AND (user_id IS NULL) = (session_epoch IS NULL)
               AND (user_id IS NULL) = (status = 'ignored')),
    CONSTRAINT password_recoveries_status_check
        CHECK (status IN ('ignored', 'pending', 'sending', 'delivered', 'failed', 'cancelled')),
    CONSTRAINT password_recoveries_hash_check
        CHECK (octet_length(address_key) = 32 AND (digest IS NULL OR octet_length(digest) = 32)),
    CONSTRAINT password_recoveries_limits_check
        CHECK (attempts BETWEEN 0 AND 3 AND verifications BETWEEN 0 AND 5),
    CONSTRAINT password_recoveries_lease_check
        CHECK ((status = 'sending') = (attempt_id IS NOT NULL)
               AND (attempt_id IS NULL) = (lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS password_recoveries_window
    ON public.password_recoveries (realm_id, address_key, created_at);
CREATE INDEX IF NOT EXISTS password_recoveries_due
    ON public.password_recoveries (next_attempt_at, recovery_id) WHERE status IN ('pending', 'sending');

-- Só a função escreve e lê a tabela. Web, emissor, operador e provisionador não recebem nada.
GRANT SELECT (recovery_id, realm_id, address_key, user_id, auth_epoch, session_epoch, created_at, expires_at, digest,
              verifications, verified_at, consumed_at, status, attempts, next_attempt_at, attempt_id,
              lease_expires_at),
      INSERT (realm_id, address_key, user_id, auth_epoch, session_epoch, created_at, expires_at, status),
      UPDATE (expires_at, digest, verifications, verified_at, consumed_at, status, attempts, next_attempt_at,
              attempt_id, lease_expires_at, last_outcome, last_stage, last_code)
    ON public.password_recoveries TO idp_api_owner;
GRANT SELECT (session_epoch) ON public.realms TO idp_api_owner;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Pedido anônimo. Não toma a trava do realm e não devolve nada que dependa da conta: ativa, ausente e suspensa
-- gravam uma linha do mesmo jeito; acima de 3 em 15 minutos para o par (realm, endereço) não grava.
-- A conferência da FK do realm esperaria quem segura a linha do realm com FOR UPDATE, e só quem está abaixo da cota
-- demoraria. O INSERT espera 1 ms por uma trava; vencido o prazo, o pedido não é admitido: sem linha e sem cota.
CREATE OR REPLACE FUNCTION idp_api.request_password_recovery(p_realm uuid, p_email text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_email text;
    v_key bytea;
    v_now timestamptz;
    v_user uuid;
    v_auth_epoch bigint;
    v_session_epoch bigint;
    v_lock_timeout text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'request_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    v_email := lower(btrim(p_email));
    IF p_realm IS NULL OR v_email IS NULL OR v_email = '' OR length(v_email) > 254 THEN
        RAISE EXCEPTION 'argumento invalido em request_password_recovery' USING ERRCODE = '22023';
    END IF;
    v_key := sha256(convert_to(p_realm::text || ':' || v_email, 'UTF8'));

    -- Serializa só os pedidos do mesmo endereço no mesmo realm; a contagem abaixo é posterior à espera.
    PERFORM pg_advisory_xact_lock(hashtext('poc-idp:recovery'), hashtext(encode(v_key, 'hex')));
    v_now := clock_timestamp();
    IF (SELECT count(*) FROM public.password_recoveries p
         WHERE p.realm_id = p_realm AND p.address_key = v_key
           AND p.created_at > v_now - interval '15 minutes') >= 3 THEN
        RETURN;
    END IF;

    SELECT u.id, u.auth_epoch, r.session_epoch INTO v_user, v_auth_epoch, v_session_epoch
      FROM public.realm_users u
      JOIN public.realms r ON r.id = u.realm_id
     WHERE u.realm_id = p_realm AND u.email = v_email AND u.active AND r.active;

    -- O prazo curto vale só para este INSERT; a espera pela serialização da cota, acima, fica como estava.
    v_lock_timeout := current_setting('lock_timeout');
    BEGIN
        PERFORM set_config('lock_timeout', '1ms', true);
        INSERT INTO public.password_recoveries
            (realm_id, address_key, user_id, auth_epoch, session_epoch, created_at, expires_at, status)
        SELECT r.id, v_key, v_user, v_auth_epoch, v_session_epoch, v_now, v_now + interval '30 minutes',
               CASE WHEN v_user IS NULL THEN 'ignored' ELSE 'pending' END
          FROM public.realms r WHERE r.id = p_realm;
    EXCEPTION WHEN lock_not_available THEN
        NULL;
    END;
    -- A subtransação desfeita já restaura o prazo; a confirmada o manteria até o fim da transação.
    PERFORM set_config('lock_timeout', v_lock_timeout, true);
END
$function$;

-- Chamada antes do Argon2id. Conta a verificação na emissão apontada pelo código, até 5, e responde se ele serve
-- agora, marcando verified_at quando serve. Verificações simultâneas disputam a linha, e a condição do limite é
-- reavaliada depois da espera. Não toma a trava do realm: a decisão que vale é a do consumo.
CREATE OR REPLACE FUNCTION idp_api.check_password_recovery(p_realm uuid, p_code text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_id uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'check_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_code IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em check_password_recovery' USING ERRCODE = '22023';
    END IF;
    IF p_code !~ '^v1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$' THEN
        RETURN false;
    END IF;
    v_id := substr(p_code, 4, 32)::uuid;

    UPDATE public.password_recoveries p SET verifications = p.verifications + 1
     WHERE p.recovery_id = v_id AND p.realm_id = p_realm AND p.digest IS NOT NULL AND p.verifications < 5;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    UPDATE public.password_recoveries p SET verified_at = COALESCE(p.verified_at, clock_timestamp())
      FROM public.realm_users u
      JOIN public.realms r ON r.id = u.realm_id
     WHERE p.recovery_id = v_id AND u.realm_id = p.realm_id AND u.id = p.user_id
       AND p.digest = sha256(convert_to(p_code, 'UTF8'))
       AND p.consumed_at IS NULL AND p.expires_at > clock_timestamp()
       AND u.active AND r.active AND u.auth_epoch = p.auth_epoch AND r.session_epoch = p.session_epoch
       AND p.address_key = sha256(convert_to(u.realm_id::text || ':' || lower(btrim(u.email)), 'UTF8'));
    RETURN FOUND;
END
$function$;

-- O banco não confere Argon2id: o runtime é o papel confiável que gerou o hash. O titular sai da emissão, nunca do
-- chamador. O limite de verificações vale aqui por verified_at: chamada direta, sem verificação aceita, é recusada, e
-- o digest imutável obriga o código consumido a ser o verificado. consume_status: 'ok' ou 'refused', sem o motivo.
CREATE OR REPLACE FUNCTION idp_api.consume_password_recovery(
    p_realm uuid, p_code text, p_new_hash text, p_correlation uuid,
    OUT consume_status text, OUT consume_sessions_revoked integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_id uuid;
    v_user uuid;
    v_auth_epoch bigint;
    v_session_epoch bigint;
    v_key bytea;
    v_expires timestamptz;
    v_consumed timestamptz;
    v_digest bytea;
    v_verified timestamptz;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'consume_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_code IS NULL OR p_correlation IS NULL
       OR p_new_hash IS NULL OR NOT starts_with(p_new_hash, '$argon2id$') THEN
        RAISE EXCEPTION 'argumento invalido em consume_password_recovery' USING ERRCODE = '22023';
    END IF;
    consume_status := 'refused';
    IF p_code !~ '^v1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$' THEN
        RETURN;
    END IF;
    v_id := substr(p_code, 4, 32)::uuid;

    -- Mesma trava de auth/lock-realm!, e depois a linha. O relógio e todo o resto são lidos depois das duas esperas.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    SELECT p.user_id, p.auth_epoch, p.session_epoch, p.address_key, p.expires_at, p.consumed_at, p.digest,
           p.verified_at
      INTO v_user, v_auth_epoch, v_session_epoch, v_key, v_expires, v_consumed, v_digest, v_verified
      FROM public.password_recoveries p
     WHERE p.recovery_id = v_id AND p.realm_id = p_realm
       FOR UPDATE;
    v_now := clock_timestamp();
    IF v_digest IS DISTINCT FROM sha256(convert_to(p_code, 'UTF8')) OR v_verified IS NULL
       OR v_consumed IS NOT NULL OR v_expires <= v_now THEN
        RETURN;
    END IF;
    PERFORM 1
      FROM public.realm_users u
      JOIN public.realms r ON r.id = u.realm_id
     WHERE u.realm_id = p_realm AND u.id = v_user AND u.active AND r.active
       AND u.auth_epoch = v_auth_epoch AND r.session_epoch = v_session_epoch
       AND v_key = sha256(convert_to(u.realm_id::text || ':' || lower(btrim(u.email)), 'UTF8'));
    IF NOT FOUND THEN
        RETURN;
    END IF;

    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    BEGIN
        -- A geração nova invalida também as demais emissões pendentes da conta.
        UPDATE public.realm_users SET password_hash = p_new_hash, auth_epoch = auth_epoch + 1
         WHERE realm_id = p_realm AND id = v_user;
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = v_user;
        GET DIAGNOSTICS consume_sessions_revoked = ROW_COUNT;
        UPDATE public.password_recoveries SET consumed_at = v_now WHERE recovery_id = v_id;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, v_user, v_user, v_invoker, session_user, 'recover_password', 'changed', true,
             'state_changed', consume_sessions_revoked, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        -- O DETAIL original levaria a linha, com o hash novo, ao log do banco.
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'consume_password_recovery: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    consume_status := 'ok';
END
$function$;

-- Só reserva: o código depende da emissão, e o destinatário só sai no preparo. claim_status:
--   idle      nada elegível agora;
--   claimed   reserva de 40 s criada; o chamador confirma a transação antes de preparar;
--   discarded encerrada sem envio (claim_reason).
CREATE OR REPLACE FUNCTION idp_api.claim_password_recovery(
    OUT claim_status text, OUT claim_reason text, OUT claim_recovery uuid, OUT claim_attempt uuid,
    OUT claim_attempt_number integer, OUT claim_realm uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_row record;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'claim_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    v_now := clock_timestamp();
    SELECT p.recovery_id, p.realm_id, p.user_id, p.auth_epoch, p.session_epoch, p.address_key, p.expires_at,
           p.consumed_at, p.status, p.attempts, p.verifications
      INTO v_row
      FROM public.password_recoveries p
     WHERE (p.status = 'pending' AND p.next_attempt_at <= v_now)
        OR (p.status = 'sending' AND p.lease_expires_at <= v_now)
     ORDER BY p.next_attempt_at, p.recovery_id
     LIMIT 1
       FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        claim_status := 'idle';
        RETURN;
    END IF;
    claim_recovery := v_row.recovery_id;
    claim_realm := v_row.realm_id;

    claim_reason := CASE
        WHEN v_row.expires_at <= v_now THEN 'expired'
        WHEN v_row.consumed_at IS NOT NULL THEN 'consumed'
        WHEN NOT EXISTS (
            SELECT 1 FROM public.realm_users u
              JOIN public.realms r ON r.id = u.realm_id
             WHERE u.realm_id = v_row.realm_id AND u.id = v_row.user_id AND u.active AND r.active
               AND u.auth_epoch = v_row.auth_epoch AND r.session_epoch = v_row.session_epoch
               AND v_row.address_key = sha256(convert_to(u.realm_id::text || ':' || lower(btrim(u.email)), 'UTF8')))
            THEN 'superseded'
        -- Sem verificação sobrando não há por que reenviar. A emissão não vence: a quinta em curso ainda consome.
        WHEN v_row.verifications >= 5 THEN 'verification_limit'
        WHEN v_row.attempts >= 3 THEN 'lease_expired'
    END;
    IF claim_reason IS NOT NULL THEN
        UPDATE public.password_recoveries
           SET status = CASE WHEN claim_reason = 'lease_expired' THEN 'failed' ELSE 'cancelled' END,
               attempt_id = NULL, lease_expires_at = NULL, last_outcome = claim_reason,
               last_stage = NULL, last_code = NULL
         WHERE recovery_id = v_row.recovery_id;
        claim_status := 'discarded';
        RETURN;
    END IF;

    claim_attempt := gen_random_uuid();
    claim_attempt_number := v_row.attempts + 1;
    UPDATE public.password_recoveries
       SET status = 'sending', attempts = claim_attempt_number, attempt_id = claim_attempt,
           lease_expires_at = v_now + interval '40 seconds',
           last_outcome = CASE WHEN v_row.status = 'sending' THEN 'lease_expired' END,
           last_stage = NULL, last_code = NULL
     WHERE recovery_id = v_row.recovery_id;
    claim_status := 'claimed';
END
$function$;

-- Exige a reserva vigente e revalida a emissão. O digest é gravado uma vez; só então saem destinatário e contexto.
-- Digest diferente do gravado (chave trocada) encerra a emissão e a invalida, sem envio. prepare_status:
--   ready     pode transmitir;
--   stale     a reserva não vale mais; nada muda;
--   discarded encerrada sem envio (prepare_reason).
CREATE OR REPLACE FUNCTION idp_api.prepare_password_recovery(
    p_recovery uuid, p_attempt uuid, p_digest bytea,
    OUT prepare_status text, OUT prepare_reason text, OUT prepare_recipient text, OUT prepare_realm_name text,
    OUT prepare_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_row record;
    v_email text;
    v_realm_name text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'prepare_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_recovery IS NULL OR p_attempt IS NULL OR p_digest IS NULL OR octet_length(p_digest) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em prepare_password_recovery' USING ERRCODE = '22023';
    END IF;

    -- A trava da linha vem antes da avaliação do prazo, como na conclusão da entrega.
    SELECT p.realm_id, p.user_id, p.auth_epoch, p.session_epoch, p.address_key, p.expires_at, p.consumed_at,
           p.digest, p.lease_expires_at, p.verifications
      INTO v_row
      FROM public.password_recoveries p
     WHERE p.recovery_id = p_recovery AND p.attempt_id = p_attempt AND p.status = 'sending'
       FOR UPDATE;
    v_now := clock_timestamp();
    IF v_row.lease_expires_at IS NULL OR v_row.lease_expires_at <= v_now THEN
        prepare_status := 'stale';
        RETURN;
    END IF;

    SELECT u.email, r.display_name INTO v_email, v_realm_name
      FROM public.realm_users u
      JOIN public.realms r ON r.id = u.realm_id
     WHERE u.realm_id = v_row.realm_id AND u.id = v_row.user_id AND u.active AND r.active
       AND u.auth_epoch = v_row.auth_epoch AND r.session_epoch = v_row.session_epoch
       AND v_row.address_key = sha256(convert_to(u.realm_id::text || ':' || lower(btrim(u.email)), 'UTF8'));

    prepare_reason := CASE
        WHEN v_row.expires_at <= v_now THEN 'expired'
        WHEN v_row.consumed_at IS NOT NULL THEN 'consumed'
        WHEN v_email IS NULL THEN 'superseded'
        WHEN v_row.digest <> p_digest THEN 'digest_mismatch'
        WHEN v_row.verifications >= 5 THEN 'verification_limit'
    END;
    IF prepare_reason IS NOT NULL THEN
        UPDATE public.password_recoveries
           SET status = 'cancelled', attempt_id = NULL, lease_expires_at = NULL, last_outcome = prepare_reason,
               last_stage = NULL, last_code = NULL,
               expires_at = CASE WHEN prepare_reason = 'digest_mismatch' THEN v_now ELSE expires_at END
         WHERE recovery_id = p_recovery;
        prepare_status := 'discarded';
        RETURN;
    END IF;

    IF v_row.digest IS NULL THEN
        UPDATE public.password_recoveries SET digest = p_digest WHERE recovery_id = p_recovery;
    END IF;
    prepare_recipient := v_email;
    prepare_realm_name := v_realm_name;
    prepare_expires_at := v_row.expires_at;
    prepare_status := 'ready';
END
$function$;

-- Conclui só a tentativa vigente e não vencida. Devolve 'recorded' ou 'stale', sem alterar nada no segundo caso.
-- O consumo fica em campo próprio: concluir depois dele não reabre a emissão.
CREATE OR REPLACE FUNCTION idp_api.finish_password_recovery(
    p_recovery uuid, p_attempt uuid, p_outcome text, p_stage text, p_code integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_lease timestamptz;
    v_attempts integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'finish_password_recovery exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_recovery IS NULL OR p_attempt IS NULL OR p_outcome IS NULL
       OR p_outcome NOT IN ('accepted', 'temporary', 'permanent', 'uncertain')
       OR p_stage NOT IN ('validation', 'prepare', 'connect', 'envelope', 'data')
       OR p_code NOT BETWEEN 400 AND 599 THEN
        RAISE EXCEPTION 'argumento invalido em finish_password_recovery' USING ERRCODE = '22023';
    END IF;

    SELECT p.lease_expires_at, p.attempts INTO v_lease, v_attempts
      FROM public.password_recoveries p
     WHERE p.recovery_id = p_recovery AND p.attempt_id = p_attempt AND p.status = 'sending'
       FOR UPDATE;
    IF NOT FOUND OR v_lease <= clock_timestamp() THEN
        RETURN 'stale';
    END IF;

    UPDATE public.password_recoveries
       SET status = CASE WHEN p_outcome = 'accepted' THEN 'delivered'
                         WHEN p_outcome = 'permanent' OR v_attempts >= 3 THEN 'failed'
                         ELSE 'pending' END,
           next_attempt_at = CASE WHEN p_outcome IN ('temporary', 'uncertain') AND v_attempts < 3
                                  THEN clock_timestamp() + CASE v_attempts WHEN 1 THEN interval '1 minute'
                                                                           ELSE interval '5 minutes' END
                                  ELSE next_attempt_at END,
           attempt_id = NULL, lease_expires_at = NULL,
           last_outcome = p_outcome, last_stage = p_stage, last_code = p_code
     WHERE recovery_id = p_recovery;
    RETURN 'recorded';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.request_password_recovery(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.check_password_recovery(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.claim_password_recovery() FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.prepare_password_recovery(uuid, uuid, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.finish_password_recovery(uuid, uuid, text, text, integer) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
