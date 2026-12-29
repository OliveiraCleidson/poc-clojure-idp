-- V029: proteção da sessão, fator vigente e emissão da sessão forte (2.1.5; AUTH-10, AUTH-11, AUTH-13, APP-10, SES-05).
-- Exige o bootstrap da API. Reexecutável pelo migrate. EXECUTE do verificador e do operador vem da matriz (test/fixtures/grants.sql).
-- O fator só nasce pela inscrição confirmada pelo verificador; não há função que semeie credencial.

-- Fator vigente: uma linha por conta, só de fator confirmado. A versão é o credential_id; trocar o fator é apagar e
-- inserir. A cifra é a de poc-idp.totp (versão 1, AES-GCM com AAD de realm, conta e credencial).
CREATE TABLE IF NOT EXISTS public.mfa_factors (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    cipher_version smallint NOT NULL CHECK (cipher_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 48),
    last_step bigint CHECK (last_step >= 0),
    -- Cota própria do TOTP, separada da cota de senha (login_attempts).
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    window_started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id, user_id),
    CONSTRAINT mfa_factors_version_unique UNIQUE (realm_id, user_id, credential_id),
    CONSTRAINT mfa_factors_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);
REVOKE ALL ON public.mfa_factors FROM PUBLIC;
-- Cota dos códigos de recuperação, separada da cota do TOTP. Vive no fator: só a troca confirmada a recomeça.
ALTER TABLE public.mfa_factors
    ADD COLUMN IF NOT EXISTS recovery_attempts integer NOT NULL DEFAULT 0 CHECK (recovery_attempts >= 0),
    ADD COLUMN IF NOT EXISTS recovery_window_started_at timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE OR REPLACE FUNCTION public.keep_mfa_factor_version() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF to_jsonb(NEW) - ARRAY['last_step', 'attempts', 'window_started_at', 'recovery_attempts',
                             'recovery_window_started_at']
       IS DISTINCT FROM to_jsonb(OLD) - ARRAY['last_step', 'attempts', 'window_started_at', 'recovery_attempts',
                                              'recovery_window_started_at'] THEN
        RAISE EXCEPTION 'mfa_factors: a versão do fator é imutável' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION public.keep_mfa_factor_version() FROM PUBLIC;
CREATE OR REPLACE TRIGGER mfa_factors_version
    BEFORE UPDATE ON public.mfa_factors
    FOR EACH ROW EXECUTE FUNCTION public.keep_mfa_factor_version();

-- Versão do fator de uma sessão forte. Nulo é sessão de senha. Retirar a versão encerra as sessões dela.
ALTER TABLE public.realm_sessions ADD COLUMN IF NOT EXISTS mfa_credential_id uuid;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.realm_sessions'::regclass
                   AND conname = 'realm_sessions_mfa_factor_fk') THEN
        ALTER TABLE public.realm_sessions ADD CONSTRAINT realm_sessions_mfa_factor_fk
            FOREIGN KEY (realm_id, user_id, mfa_credential_id)
            REFERENCES public.mfa_factors (realm_id, user_id, credential_id) ON DELETE CASCADE;
    END IF;
END $$;

-- Inscrição do TOTP. Fica fora de realm_sessions: não vale como sessão nem altera o fator vigente. Autorização do
-- operador: no máximo uma viva por conta, de uso único (a confirmação a apaga), guardada só pelo digest.
CREATE TABLE IF NOT EXISTS public.mfa_enrollment_authorizations (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    purpose text NOT NULL CHECK (purpose IN ('enrollment', 'replacement')),
    auth_epoch bigint NOT NULL,
    session_epoch bigint NOT NULL,
    previous_credential uuid,
    -- Tentativas de confirmação desta autorização: reiniciar a inscrição não as devolve.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id, user_id),
    CONSTRAINT mfa_enrollment_authorizations_version_check
        CHECK ((purpose = 'enrollment') = (previous_credential IS NULL)),
    CONSTRAINT mfa_enrollment_authorizations_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

-- Uma pendência por conta. Iniciar de novo troca o segredo e a prova, mas conserva a cota.
CREATE TABLE IF NOT EXISTS public.mfa_enrollments (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    proof_digest bytea NOT NULL CHECK (octet_length(proof_digest) = 32),
    -- Nulo é inscrição só com a prova de senha.
    authorization_digest bytea CHECK (octet_length(authorization_digest) = 32),
    purpose text NOT NULL CHECK (purpose IN ('enrollment', 'replacement')),
    auth_epoch bigint NOT NULL,
    session_epoch bigint NOT NULL,
    previous_credential uuid,
    credential_id uuid NOT NULL,
    cipher_version smallint NOT NULL CHECK (cipher_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 48),
    expires_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    window_started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id, user_id),
    CONSTRAINT mfa_enrollments_version_check CHECK ((purpose = 'enrollment') = (previous_credential IS NULL)),
    CONSTRAINT mfa_enrollments_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

-- Digests dos códigos de recuperação da versão. Usar um o apaga; trocar o fator apaga todos.
CREATE TABLE IF NOT EXISTS public.mfa_recovery_codes (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (realm_id, user_id, digest),
    CONSTRAINT mfa_recovery_codes_factor_fk
        FOREIGN KEY (realm_id, user_id, credential_id)
        REFERENCES public.mfa_factors (realm_id, user_id, credential_id) ON DELETE CASCADE
);
REVOKE ALL ON public.mfa_enrollment_authorizations, public.mfa_enrollments, public.mfa_recovery_codes FROM PUBLIC;

-- Eventos de segurança da inscrição. O nome continua o da V006, pelo mesmo motivo da V011. A lista é a união com as
-- ações da V027 (rehash_password): a condição dela já fica satisfeita e não recria a restrição sem as do fator. Só se
-- recria quando falta alguma ação do conjunto inteiro.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint c
         WHERE c.conrelid = 'public.user_admin_events'::regclass AND c.conname = 'user_admin_events_action_v006_check'
           AND (SELECT bool_and(strpos(pg_get_constraintdef(c.oid), quote_literal(a)) > 0)
                  FROM unnest(ARRAY['suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password',
                                    'logout_all', 'recover_password', 'rehash_password', 'mfa_authorize', 'mfa_enroll',
                                    'mfa_replace', 'mfa_recover']) AS a)) THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_v006_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin', 'change_password', 'logout_all',
                              'recover_password', 'rehash_password', 'mfa_authorize', 'mfa_enroll', 'mfa_replace',
                              'mfa_recover'));
    END IF;
END $$;

-- Ponto único da exigência de segundo fator. Hoje só o fator confirmado da conta; a política hierárquica da composição
-- entra aqui. Sem EXECUTE para a web: a existência do fator não é consultável.
CREATE OR REPLACE FUNCTION public.mfa_session_required(p_realm uuid, p_user uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT EXISTS (SELECT 1 FROM public.mfa_factors f WHERE f.realm_id = p_realm AND f.user_id = p_user)
$function$;
REVOKE ALL ON FUNCTION public.mfa_session_required(uuid, uuid) FROM PUBLIC;

-- Vale por cima de qualquer concessão, inclusive a antiga de tabela reaplicada, e não consulta configuração nem valor
-- que a conexão informe. SECURITY INVOKER de propósito: current_user é quem escreve.
CREATE OR REPLACE FUNCTION public.guard_realm_session() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
BEGIN
    -- Manutenção confiável: o papel efetivo e o da conexão são o dono da tabela ou superusuário. Só current_user não
    -- basta: numa função SECURITY DEFINER do dono ele seria o dono mesmo quando a web a chama.
    IF (SELECT bool_and(r.rolsuper OR r.oid = c.relowner)
          FROM pg_catalog.pg_class c, pg_catalog.pg_roles r
         WHERE c.oid = TG_RELID AND r.rolname IN (current_user, session_user)) THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' THEN
        -- Só a publicadora atribui fator: executa como idp_api_owner, chamada pela conexão do verificador.
        IF NEW.mfa_credential_id IS NOT NULL
           AND NOT (current_user = 'idp_api_owner'
                    AND COALESCE(pg_has_role(session_user, to_regrole('idp_mfa_verifier'), 'MEMBER'), false)) THEN
            RAISE EXCEPTION 'realm_sessions: esta conta não atribui fator' USING ERRCODE = '42501';
        END IF;
        IF NEW.idle_expires_at > statement_timestamp() + interval '30 minutes'
           OR NEW.absolute_expires_at > statement_timestamp() + interval '8 hours'
           OR NEW.idle_expires_at > NEW.absolute_expires_at THEN
            RAISE EXCEPTION 'realm_sessions: prazo acima do limite' USING ERRCODE = '42501';
        END IF;
        -- Uma só leitura do relógio, já depois da trava e das validações: é o instante da autenticação, e a transação
        -- pode ter começado antes da espera. Os prazos continuam limitados pelo início do comando.
        v_now := clock_timestamp();
        NEW.created_at := v_now;
        NEW.last_seen_at := v_now;
        RETURN NEW;
    END IF;

    -- UPDATE é só o toque: fora das duas colunas de atividade nada muda, inclusive em coluna futura.
    IF to_jsonb(NEW) - ARRAY['last_seen_at', 'idle_expires_at']
       IS DISTINCT FROM to_jsonb(OLD) - ARRAY['last_seen_at', 'idle_expires_at']
       OR NEW.last_seen_at IS DISTINCT FROM statement_timestamp()
       OR NEW.idle_expires_at IS DISTINCT FROM
          LEAST(statement_timestamp() + interval '30 minutes', OLD.absolute_expires_at) THEN
        RAISE EXCEPTION 'realm_sessions: só o toque normal altera a sessão' USING ERRCODE = '42501';
    END IF;
    -- O WHERE de quem toca usa statement_timestamp(), anterior à espera por trava da linha. Aqui a linha já está
    -- travada e o relógio decide: sessão vencida fica como está, sem erro e sem linha devolvida.
    IF OLD.idle_expires_at <= clock_timestamp() OR OLD.absolute_expires_at <= clock_timestamp() THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$function$;

REVOKE ALL ON FUNCTION public.guard_realm_session() FROM PUBLIC;

CREATE OR REPLACE TRIGGER realm_sessions_guard
    BEFORE INSERT OR UPDATE ON public.realm_sessions
    FOR EACH ROW EXECUTE FUNCTION public.guard_realm_session();
-- ALWAYS: vale também com session_replication_role = replica, que pode ser concedido a quem não é superusuário.
ALTER TABLE public.realm_sessions ENABLE ALWAYS TRIGGER realm_sessions_guard;

-- Sessão de senha para conta que exige segundo fator não é criada, qualquer que seja o binário. SECURITY DEFINER do dono
-- da tabela para ler o fator sem concedê-lo à web. Zero linhas, sem erro: o login responde como conta indisponível.
CREATE OR REPLACE FUNCTION public.refuse_password_session() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF NEW.mfa_credential_id IS NOT NULL THEN
        RETURN NEW;
    END IF;
    -- Aqui current_user é o definidor: a manutenção se reconhece pela conexão e pelo papel assumido.
    IF (SELECT bool_and(r.rolsuper OR r.oid = c.relowner)
          FROM pg_catalog.pg_class c, pg_catalog.pg_roles r
         WHERE c.oid = TG_RELID
           AND r.rolname::text IN (session_user::text,
                                   COALESCE(NULLIF(current_setting('role'), 'none'), session_user::text))) THEN
        RETURN NEW;
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'realm_sessions: a sessão exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    -- Mesma trava de auth/lock-realm!, antes de ler o fator: quem confirma o fator a segura.
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.realm_id::text, 0));
    IF public.mfa_session_required(NEW.realm_id, NEW.user_id) THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION public.refuse_password_session() FROM PUBLIC;

-- Antes de realm_sessions_guard na ordem alfabética dos gatilhos: o instante de criação é lido depois desta espera.
CREATE OR REPLACE TRIGGER realm_sessions_factor_guard
    BEFORE INSERT ON public.realm_sessions
    FOR EACH ROW EXECUTE FUNCTION public.refuse_password_session();
ALTER TABLE public.realm_sessions ENABLE ALWAYS TRIGGER realm_sessions_factor_guard;

GRANT SELECT (realm_id, user_id, credential_id, cipher_version, nonce, ciphertext, last_step, attempts,
              window_started_at, recovery_attempts, recovery_window_started_at),
      UPDATE (last_step, attempts, window_started_at, recovery_attempts, recovery_window_started_at)
    ON public.mfa_factors TO idp_api_owner;
GRANT INSERT (token_hash, realm_id, user_id, mfa_credential_id, idle_expires_at, absolute_expires_at)
    ON public.realm_sessions TO idp_api_owner;

GRANT SELECT (realm_id, user_id, digest, purpose, auth_epoch, session_epoch, previous_credential, attempts,
              expires_at),
      INSERT (realm_id, user_id, digest, purpose, auth_epoch, session_epoch, previous_credential, expires_at),
      UPDATE (attempts), DELETE
    ON public.mfa_enrollment_authorizations TO idp_api_owner;
GRANT SELECT (realm_id, user_id, attempt_id, proof_digest, authorization_digest, purpose, auth_epoch, session_epoch,
              previous_credential, credential_id, cipher_version, nonce, ciphertext, expires_at, attempts,
              window_started_at),
      INSERT (realm_id, user_id, attempt_id, proof_digest, authorization_digest, purpose, auth_epoch, session_epoch,
              previous_credential, credential_id, cipher_version, nonce, ciphertext, expires_at),
      UPDATE (attempt_id, proof_digest, authorization_digest, purpose, auth_epoch, session_epoch, previous_credential,
              credential_id, cipher_version, nonce, ciphertext, expires_at, attempts, window_started_at), DELETE
    ON public.mfa_enrollments TO idp_api_owner;
GRANT INSERT (realm_id, user_id, credential_id, cipher_version, nonce, ciphertext, last_step), DELETE
    ON public.mfa_factors TO idp_api_owner;
GRANT SELECT (realm_id, user_id, credential_id, digest), INSERT (realm_id, user_id, credential_id, digest), DELETE
    ON public.mfa_recovery_codes TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Entrega a versão e a cifra ao verificador e gasta uma tentativa: 5 por janela de 15 minutos. Sem fator, com prova de
-- senha obsoleta ou sem cota, devolve nulos e não grava. A cobrança só vale se a chamada for confirmada.
CREATE OR REPLACE FUNCTION idp_api.mfa_challenge(
    p_realm uuid, p_user uuid, p_auth_epoch bigint, p_session_epoch bigint,
    OUT challenge_credential uuid, OUT challenge_version smallint, OUT challenge_nonce bytea,
    OUT challenge_ciphertext bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'mfa_challenge exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_auth_epoch IS NULL OR p_session_epoch IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em mfa_challenge' USING ERRCODE = '22023';
    END IF;

    -- Trava do realm primeiro, como em toda escrita de conta; só depois a linha do fator.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    UPDATE public.mfa_factors f
       SET attempts = CASE WHEN f.window_started_at < v_now - interval '15 minutes' THEN 1 ELSE f.attempts + 1 END,
           window_started_at = CASE WHEN f.window_started_at < v_now - interval '15 minutes' THEN v_now
                                    ELSE f.window_started_at END
      FROM public.realm_users u, public.realms r
     WHERE f.realm_id = p_realm AND f.user_id = p_user
       AND u.realm_id = f.realm_id AND u.id = f.user_id AND u.active AND u.auth_epoch = p_auth_epoch
       AND r.id = f.realm_id AND r.active AND r.session_epoch = p_session_epoch
       AND (f.window_started_at < v_now - interval '15 minutes' OR f.attempts < 5)
    RETURNING f.credential_id, f.cipher_version, f.nonce, f.ciphertext
      INTO challenge_credential, challenge_version, challenge_nonce, challenge_ciphertext;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.mfa_challenge(uuid, uuid, bigint, bigint) FROM PUBLIC;

-- Janela TOTP centralizada. A chamada ocorre depois da trava do realm e lê o relógio uma única vez.
CREATE OR REPLACE FUNCTION idp_api.mfa_step_valid(p_step bigint) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $step$
DECLARE v_current bigint;
BEGIN
    IF p_step IS NULL THEN RETURN false; END IF;
    v_current := floor(extract(epoch FROM clock_timestamp()) / 30);
    RETURN p_step IN (v_current, v_current - 1);
END
$step$;
ALTER FUNCTION idp_api.mfa_step_valid(bigint) OWNER TO idp_api_owner;
REVOKE ALL ON FUNCTION idp_api.mfa_step_valid(bigint) FROM PUBLIC;

-- Recebe a atestação do verificador, consome o passo uma vez por versão e publica uma sessão NOVA na mesma transação.
-- Passo aceito: o atual ou o anterior pela hora do banco (30 s), sempre maior que o último consumido.
CREATE OR REPLACE FUNCTION idp_api.publish_mfa_session(
    p_realm uuid, p_user uuid, p_credential uuid, p_step bigint, p_auth_epoch bigint, p_session_epoch bigint,
    p_token_hash bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'publish_mfa_session exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_credential IS NULL OR p_step IS NULL OR p_auth_epoch IS NULL
       OR p_session_epoch IS NULL OR p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em publish_mfa_session' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT idp_api.mfa_step_valid(p_step) THEN
        RETURN false;
    END IF;

    BEGIN
        UPDATE public.mfa_factors f SET last_step = p_step
          FROM public.realm_users u, public.realms r
         WHERE f.realm_id = p_realm AND f.user_id = p_user AND f.credential_id = p_credential
           AND (f.last_step IS NULL OR f.last_step < p_step)
           AND u.realm_id = f.realm_id AND u.id = f.user_id AND u.active AND u.auth_epoch = p_auth_epoch
           AND r.id = f.realm_id AND r.active AND r.session_epoch = p_session_epoch;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        INSERT INTO public.realm_sessions
            (token_hash, realm_id, user_id, mfa_credential_id, idle_expires_at, absolute_expires_at)
        VALUES
            (p_token_hash, p_realm, p_user, p_credential, statement_timestamp() + interval '30 minutes',
             statement_timestamp() + interval '8 hours');
    EXCEPTION WHEN integrity_constraint_violation THEN
        -- Sem o DETAIL, que levaria o hash do token ao log.
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'publish_mfa_session: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    RETURN true;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.publish_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea) FROM PUBLIC;

-- Ponto único da política de inscrição, separada da existência do fator: quando a primeira inscrição exige autorização
-- (realm master ou exigência vigente). Sem a hierarquia, exige sempre. Não lê nada que a conexão informe.
CREATE OR REPLACE FUNCTION idp_api.mfa_enrollment_authorization_required(p_realm uuid, p_user uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT true
$function$;
REVOKE ALL ON FUNCTION idp_api.mfa_enrollment_authorization_required(uuid, uuid) FROM PUBLIC;

-- O operador autoriza uma inscrição ou substituição, inclusive a recuperação administrativa. Ele gera o segredo e
-- entrega só o digest; a finalidade declarada precisa bater com o estado da conta. Vale uma por conta. Exceção à cota:
-- a autorização nova, auditada, descarta a pendência e com ela a contagem da conta na inscrição.
CREATE OR REPLACE FUNCTION idp_api.authorize_mfa_enrollment(
    p_realm uuid, p_user uuid, p_purpose text, p_authorization_digest bytea, p_correlation uuid,
    OUT authorize_status text, OUT authorize_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_auth_epoch bigint;
    v_session_epoch bigint;
    v_previous uuid;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'authorize_mfa_enrollment exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_correlation IS NULL OR p_purpose IS NULL
       OR p_purpose NOT IN ('enrollment', 'replacement')
       OR p_authorization_digest IS NULL OR octet_length(p_authorization_digest) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em authorize_mfa_enrollment' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;
    IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
            AND pg_has_role(v_invoker, 'idp_operator', 'USAGE')) THEN
        authorize_status := 'operator_required';
        RETURN;
    END IF;

    SELECT u.auth_epoch, r.session_epoch INTO v_auth_epoch, v_session_epoch
      FROM public.realm_users u JOIN public.realms r ON r.id = u.realm_id
     WHERE u.realm_id = p_realm AND u.id = p_user AND u.active AND r.active;
    IF NOT FOUND THEN
        authorize_status := 'account_unavailable';
        RETURN;
    END IF;
    SELECT f.credential_id INTO v_previous FROM public.mfa_factors f
     WHERE f.realm_id = p_realm AND f.user_id = p_user;
    IF (p_purpose = 'enrollment') <> (v_previous IS NULL) THEN
        authorize_status := 'purpose_mismatch';
        RETURN;
    END IF;

    BEGIN
        -- A autorização nova descarta a pendência e a anterior. O fator vigente e as sessões não mudam.
        DELETE FROM public.mfa_enrollments WHERE realm_id = p_realm AND user_id = p_user;
        DELETE FROM public.mfa_enrollment_authorizations WHERE realm_id = p_realm AND user_id = p_user;
        INSERT INTO public.mfa_enrollment_authorizations
            (realm_id, user_id, digest, purpose, auth_epoch, session_epoch, previous_credential, expires_at)
        VALUES
            (p_realm, p_user, p_authorization_digest, p_purpose, v_auth_epoch, v_session_epoch, v_previous,
             clock_timestamp() + interval '15 minutes')
        RETURNING expires_at INTO authorize_expires_at;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_role, connection_role, action, result, changed, outcome, sessions_revoked,
             correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, p_user, v_invoker, session_user, 'mfa_authorize', 'changed', true,
             'state_changed', 0, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'authorize_mfa_enrollment: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    authorize_status := 'ok';
END
$function$;
REVOKE ALL ON FUNCTION idp_api.authorize_mfa_enrollment(uuid, uuid, text, bytea, uuid) FROM PUBLIC;

-- Guarda a pendência com o segredo já cifrado pelo verificador, que comprovou a senha e informa as gerações. Não toca
-- no fator nem em sessões. Recusa devolve nulos e não grava. A substituição exige sempre autorização.
CREATE OR REPLACE FUNCTION idp_api.begin_mfa_enrollment(
    p_realm uuid, p_user uuid, p_auth_epoch bigint, p_session_epoch bigint, p_credential uuid,
    p_cipher_version smallint, p_nonce bytea, p_ciphertext bytea, p_proof_digest bytea, p_authorization_digest bytea,
    OUT enrollment_attempt uuid, OUT enrollment_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_previous uuid;
    v_purpose text;
    v_authorized_until timestamptz;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'begin_mfa_enrollment exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_auth_epoch IS NULL OR p_session_epoch IS NULL OR p_credential IS NULL
       OR p_cipher_version IS DISTINCT FROM 1 OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL OR octet_length(p_ciphertext) <> 48
       OR p_proof_digest IS NULL OR octet_length(p_proof_digest) <> 32
       OR octet_length(p_authorization_digest) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em begin_mfa_enrollment' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    PERFORM 1 FROM public.realm_users u JOIN public.realms r ON r.id = u.realm_id
     WHERE u.realm_id = p_realm AND u.id = p_user AND u.active AND u.auth_epoch = p_auth_epoch
       AND r.active AND r.session_epoch = p_session_epoch;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT f.credential_id INTO v_previous FROM public.mfa_factors f
     WHERE f.realm_id = p_realm AND f.user_id = p_user;
    IF p_credential = v_previous THEN
        RAISE EXCEPTION 'argumento invalido em begin_mfa_enrollment' USING ERRCODE = '22023';
    END IF;

    IF p_authorization_digest IS NULL THEN
        IF v_previous IS NOT NULL OR idp_api.mfa_enrollment_authorization_required(p_realm, p_user) THEN
            RETURN;
        END IF;
    ELSE
        SELECT a.expires_at INTO v_authorized_until FROM public.mfa_enrollment_authorizations a
         WHERE a.realm_id = p_realm AND a.user_id = p_user AND a.digest = p_authorization_digest
           AND a.auth_epoch = p_auth_epoch AND a.session_epoch = p_session_epoch
           AND a.previous_credential IS NOT DISTINCT FROM v_previous AND a.expires_at > v_now AND a.attempts < 5;
        IF NOT FOUND THEN
            RETURN;
        END IF;
    END IF;

    v_purpose := CASE WHEN v_previous IS NULL THEN 'enrollment' ELSE 'replacement' END;
    enrollment_attempt := gen_random_uuid();
    -- LEAST ignora o nulo: sem autorização vale o prazo da pendência.
    enrollment_expires_at := LEAST(v_now + interval '10 minutes', v_authorized_until);

    BEGIN
        UPDATE public.mfa_enrollments e
           SET attempt_id = enrollment_attempt, proof_digest = p_proof_digest,
               authorization_digest = p_authorization_digest, purpose = v_purpose, auth_epoch = p_auth_epoch,
               session_epoch = p_session_epoch, previous_credential = v_previous, credential_id = p_credential,
               cipher_version = p_cipher_version, nonce = p_nonce, ciphertext = p_ciphertext,
               expires_at = enrollment_expires_at
         WHERE e.realm_id = p_realm AND e.user_id = p_user;
        IF NOT FOUND THEN
            INSERT INTO public.mfa_enrollments
                (realm_id, user_id, attempt_id, proof_digest, authorization_digest, purpose, auth_epoch, session_epoch,
                 previous_credential, credential_id, cipher_version, nonce, ciphertext, expires_at)
            VALUES
                (p_realm, p_user, enrollment_attempt, p_proof_digest, p_authorization_digest, v_purpose, p_auth_epoch,
                 p_session_epoch, v_previous, p_credential, p_cipher_version, p_nonce, p_ciphertext,
                 enrollment_expires_at);
        END IF;
    EXCEPTION WHEN integrity_constraint_violation THEN
        -- Sem o DETAIL, que levaria cifra e digests ao log.
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'begin_mfa_enrollment: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.begin_mfa_enrollment(uuid, uuid, bigint, bigint, uuid, smallint, bytea, bytea, bytea,
                                                    bytea) FROM PUBLIC;

-- A pendência ainda vale: titular, atividade, gerações, versão anterior, prazo e situação da política, relidos agora.
-- Interna: quem chama já segura a trava do realm.
CREATE OR REPLACE FUNCTION idp_api.mfa_enrollment_pending(
    p_realm uuid, p_user uuid, p_attempt uuid, p_proof_digest bytea)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT EXISTS (
        SELECT 1
          FROM public.mfa_enrollments e
          JOIN public.realm_users u ON u.realm_id = e.realm_id AND u.id = e.user_id AND u.active
                                   AND u.auth_epoch = e.auth_epoch
          JOIN public.realms r ON r.id = e.realm_id AND r.active AND r.session_epoch = e.session_epoch
          LEFT JOIN public.mfa_factors f ON f.realm_id = e.realm_id AND f.user_id = e.user_id
         WHERE e.realm_id = p_realm AND e.user_id = p_user AND e.attempt_id = p_attempt
           AND e.proof_digest = p_proof_digest AND e.expires_at > clock_timestamp()
           AND f.credential_id IS NOT DISTINCT FROM e.previous_credential
           AND CASE WHEN e.authorization_digest IS NULL
                    THEN e.previous_credential IS NULL
                         AND NOT idp_api.mfa_enrollment_authorization_required(p_realm, p_user)
                    ELSE EXISTS (SELECT 1 FROM public.mfa_enrollment_authorizations a
                                  WHERE a.realm_id = e.realm_id AND a.user_id = e.user_id
                                    AND a.digest = e.authorization_digest AND a.purpose = e.purpose
                                    AND a.auth_epoch = e.auth_epoch AND a.session_epoch = e.session_epoch
                                    AND a.previous_credential IS NOT DISTINCT FROM e.previous_credential
                                    AND a.expires_at > clock_timestamp())
               END)
$function$;
REVOKE ALL ON FUNCTION idp_api.mfa_enrollment_pending(uuid, uuid, uuid, bytea) FROM PUBLIC;

-- Entrega a cifra pendente e gasta uma tentativa: 5 por autorização e 5 por janela de 15 minutos na conta. A cobrança
-- só vale se a chamada for confirmada.
CREATE OR REPLACE FUNCTION idp_api.mfa_enrollment_challenge(
    p_realm uuid, p_user uuid, p_attempt uuid, p_proof_digest bytea,
    OUT challenge_credential uuid, OUT challenge_version smallint, OUT challenge_nonce bytea,
    OUT challenge_ciphertext bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_authorization bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'mfa_enrollment_challenge exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_attempt IS NULL OR p_proof_digest IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em mfa_enrollment_challenge' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();
    IF NOT idp_api.mfa_enrollment_pending(p_realm, p_user, p_attempt, p_proof_digest) THEN
        RETURN;
    END IF;

    SELECT e.authorization_digest INTO v_authorization FROM public.mfa_enrollments e
     WHERE e.realm_id = p_realm AND e.user_id = p_user
       AND (e.window_started_at < v_now - interval '15 minutes' OR e.attempts < 5);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF v_authorization IS NOT NULL THEN
        UPDATE public.mfa_enrollment_authorizations a SET attempts = a.attempts + 1
         WHERE a.realm_id = p_realm AND a.user_id = p_user AND a.attempts < 5;
        IF NOT FOUND THEN
            RETURN;
        END IF;
    END IF;

    UPDATE public.mfa_enrollments e
       SET attempts = CASE WHEN e.window_started_at < v_now - interval '15 minutes' THEN 1 ELSE e.attempts + 1 END,
           window_started_at = CASE WHEN e.window_started_at < v_now - interval '15 minutes' THEN v_now
                                    ELSE e.window_started_at END
     WHERE e.realm_id = p_realm AND e.user_id = p_user
    RETURNING e.credential_id, e.cipher_version, e.nonce, e.ciphertext
      INTO challenge_credential, challenge_version, challenge_nonce, challenge_ciphertext;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.mfa_enrollment_challenge(uuid, uuid, uuid, bytea) FROM PUBLIC;

-- Recebe a atestação do código do fator novo. Na mesma transação: encerra todas as sessões da conta, troca o fator já
-- com o passo consumido, grava os oito digests de recuperação, gasta a autorização e registra o evento. Não cria sessão.
CREATE OR REPLACE FUNCTION idp_api.confirm_mfa_enrollment(
    p_realm uuid, p_user uuid, p_attempt uuid, p_proof_digest bytea, p_step bigint, p_recovery_digests bytea[],
    p_correlation uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_purpose text;
    v_credential uuid;
    v_version smallint;
    v_nonce bytea;
    v_ciphertext bytea;
    v_revoked integer;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'confirm_mfa_enrollment exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_attempt IS NULL OR p_proof_digest IS NULL OR p_step IS NULL
       OR p_correlation IS NULL OR array_ndims(p_recovery_digests) IS DISTINCT FROM 1
       OR cardinality(p_recovery_digests) <> 8
       OR (SELECT count(DISTINCT d) FILTER (WHERE octet_length(d) = 32) FROM unnest(p_recovery_digests) AS d) <> 8 THEN
        RAISE EXCEPTION 'argumento invalido em confirm_mfa_enrollment' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT idp_api.mfa_step_valid(p_step)
       OR NOT idp_api.mfa_enrollment_pending(p_realm, p_user, p_attempt, p_proof_digest) THEN
        RETURN false;
    END IF;
    SELECT e.purpose, e.credential_id, e.cipher_version, e.nonce, e.ciphertext
      INTO v_purpose, v_credential, v_version, v_nonce, v_ciphertext
      FROM public.mfa_enrollments e WHERE e.realm_id = p_realm AND e.user_id = p_user;
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    BEGIN
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = p_user;
        GET DIAGNOSTICS v_revoked = ROW_COUNT;
        -- Retirar a versão anterior leva junto os códigos de recuperação dela.
        DELETE FROM public.mfa_factors WHERE realm_id = p_realm AND user_id = p_user;
        INSERT INTO public.mfa_factors
            (realm_id, user_id, credential_id, cipher_version, nonce, ciphertext, last_step)
        VALUES
            (p_realm, p_user, v_credential, v_version, v_nonce, v_ciphertext, p_step);
        INSERT INTO public.mfa_recovery_codes (realm_id, user_id, credential_id, digest)
        SELECT p_realm, p_user, v_credential, d FROM unnest(p_recovery_digests) AS d;
        DELETE FROM public.mfa_enrollment_authorizations WHERE realm_id = p_realm AND user_id = p_user;
        DELETE FROM public.mfa_enrollments WHERE realm_id = p_realm AND user_id = p_user;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, p_user, p_user, v_invoker, session_user,
             CASE v_purpose WHEN 'enrollment' THEN 'mfa_enroll' ELSE 'mfa_replace' END, 'changed', true,
             'state_changed', v_revoked, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'confirm_mfa_enrollment: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    RETURN true;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.confirm_mfa_enrollment(uuid, uuid, uuid, bytea, bigint, bytea[], uuid) FROM PUBLIC;

-- Senha comprovada pelo verificador e código de recuperação de uso único habilitam só a substituição, nunca sessão:
-- emite a mesma autorização curta de replacement, para a mesma confirmação. Não toca em fator, sessões nem nos demais
-- códigos. Toda recusa normal devolve nulo. A cota é do fator vigente, 5 por janela de 15 minutos: nem reinício nem
-- autorização do operador a devolvem.
CREATE OR REPLACE FUNCTION idp_api.redeem_mfa_recovery_code(
    p_realm uuid, p_user uuid, p_auth_epoch bigint, p_session_epoch bigint, p_code_digest bytea,
    p_authorization_digest bytea, p_correlation uuid, OUT recovery_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_credential uuid;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'redeem_mfa_recovery_code exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_user IS NULL OR p_auth_epoch IS NULL OR p_session_epoch IS NULL OR p_correlation IS NULL
       OR p_code_digest IS NULL OR octet_length(p_code_digest) <> 32
       OR p_authorization_digest IS NULL OR octet_length(p_authorization_digest) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em redeem_mfa_recovery_code' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    -- Cobra antes de olhar o código, só com titular, atividade, gerações e fator válidos.
    UPDATE public.mfa_factors f
       SET recovery_attempts = CASE WHEN f.recovery_window_started_at < v_now - interval '15 minutes' THEN 1
                                    ELSE f.recovery_attempts + 1 END,
           recovery_window_started_at = CASE WHEN f.recovery_window_started_at < v_now - interval '15 minutes'
                                             THEN v_now ELSE f.recovery_window_started_at END
      FROM public.realm_users u, public.realms r
     WHERE f.realm_id = p_realm AND f.user_id = p_user
       AND u.realm_id = f.realm_id AND u.id = f.user_id AND u.active AND u.auth_epoch = p_auth_epoch
       AND r.id = f.realm_id AND r.active AND r.session_epoch = p_session_epoch
       AND (f.recovery_window_started_at < v_now - interval '15 minutes' OR f.recovery_attempts < 5)
    RETURNING f.credential_id INTO v_credential;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- Substituição vigente não é trocada até expirar, venha do operador ou de um código, com ou sem desafios restantes:
    -- o último já cobrado pode estar sendo confirmado. Fica a cobrança e o código não é gasto. Antes disso só o operador
    -- reemite; se a resposta se perder, a espera é de até 15 minutos.
    IF EXISTS (SELECT 1 FROM public.mfa_enrollment_authorizations a
                WHERE a.realm_id = p_realm AND a.user_id = p_user AND a.purpose = 'replacement'
                  AND a.auth_epoch = p_auth_epoch AND a.session_epoch = p_session_epoch
                  AND a.previous_credential = v_credential AND a.expires_at > v_now) THEN
        RETURN;
    END IF;
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    BEGIN
        DELETE FROM public.mfa_recovery_codes c
         WHERE c.realm_id = p_realm AND c.user_id = p_user AND c.credential_id = v_credential
           AND c.digest = p_code_digest;
        -- Código errado ou já usado: fica a cobrança e nada mais muda.
        IF NOT FOUND THEN
            RETURN;
        END IF;
        -- Aqui só resta autorização vencida ou de geração ou versão anterior. A pendência antiga conserva a cota.
        DELETE FROM public.mfa_enrollment_authorizations WHERE realm_id = p_realm AND user_id = p_user;
        INSERT INTO public.mfa_enrollment_authorizations
            (realm_id, user_id, digest, purpose, auth_epoch, session_epoch, previous_credential, expires_at)
        VALUES
            (p_realm, p_user, p_authorization_digest, 'replacement', p_auth_epoch, p_session_epoch, v_credential,
             v_now + interval '15 minutes')
        RETURNING expires_at INTO recovery_expires_at;
        INSERT INTO public.user_admin_events
            (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
             outcome, sessions_revoked, correlation, occurred_at)
        VALUES
            (gen_random_uuid(), p_realm, p_user, p_user, v_invoker, session_user, 'mfa_recover', 'changed', true,
             'state_changed', 0, p_correlation, clock_timestamp());
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'redeem_mfa_recovery_code: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
END
$function$;
REVOKE ALL ON FUNCTION idp_api.redeem_mfa_recovery_code(uuid, uuid, bigint, bigint, bytea, bytea, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
