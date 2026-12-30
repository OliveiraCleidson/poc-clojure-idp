-- V033: serializa a instalação do realm master com criações concorrentes de realms.
-- A trigger toma apenas a trava compartilhada usada como barreira pela inicialização da master em V028.
SELECT pg_catalog.set_config('poc_idp.invoker_role',pg_catalog.current_setting('role'),true);
SET LOCAL ROLE idp_api_owner;
CREATE OR REPLACE FUNCTION idp_api.lock_realm_creation()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $lock$
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(
        pg_catalog.hashtextextended('poc-idp-installation-master', 0));
    RETURN NULL;
END
$lock$;
REVOKE ALL ON FUNCTION idp_api.lock_realm_creation() FROM PUBLIC;
GRANT USAGE ON SCHEMA idp_api TO idp_migrator;
GRANT EXECUTE ON FUNCTION idp_api.lock_realm_creation() TO idp_migrator;
SELECT pg_catalog.set_config('role',pg_catalog.current_setting('poc_idp.invoker_role'),true);

DROP TRIGGER IF EXISTS realms_installation_creation_lock ON public.realms;
CREATE TRIGGER realms_installation_creation_lock
    BEFORE INSERT ON public.realms
    FOR EACH STATEMENT
    EXECUTE FUNCTION idp_api.lock_realm_creation();
ALTER TABLE public.realms ENABLE ALWAYS TRIGGER realms_installation_creation_lock;

-- O migrador precisa da resolução da função somente ao criar a trigger. A V006 final confirma a retirada.
SET LOCAL ROLE idp_api_owner;
REVOKE ALL ON FUNCTION idp_api.lock_realm_creation() FROM idp_migrator;
REVOKE USAGE ON SCHEMA idp_api FROM idp_migrator;
SELECT pg_catalog.set_config('role',pg_catalog.current_setting('poc_idp.invoker_role'),true);

-- Política de login no escopo installation, identificada pelo UUID da master inicializada. Depende da V032 e é
-- reaplicável. A enumeração completa dos realms depende do gatilho de criação de realm deste mesmo arquivo.
-- A migração não apaga sessões, não toma trava consultiva e não cria tabela nem privilégio.

-- Amplia o escopo dos eventos sem tocar no histórico. O nome é o que o PostgreSQL deu à restrição da V032.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'idp_installation.login_policy_events'::regclass
                   AND conname = 'login_policy_events_scope_check'
                   AND pg_get_constraintdef(oid) LIKE '%installation%') THEN
        ALTER TABLE idp_installation.login_policy_events DROP CONSTRAINT IF EXISTS login_policy_events_scope_check;
        ALTER TABLE idp_installation.login_policy_events ADD CONSTRAINT login_policy_events_scope_check
            CHECK (scope IN ('realm', 'master', 'installation'));
    END IF;
END $$;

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
    v_deadline timestamptz;
    v_remaining_ms integer;
    v_status text := 'applied';
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'set_mfa_login_policy exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_scope IS NULL OR p_scope NOT IN ('realm', 'master', 'installation') OR p_target IS NULL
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
        -- installation: a trava da instalação vem primeiro, e todo escritor de política a segura. Por isso a regra
        -- vigente é lida antes de qualquer trava de realm. Só o endurecimento (v_changed e p_required) trava todos os
        -- realms, ativos ou não, em ordem de UUID, antes de ler a aptidão e de qualquer trava de linha. Relax e pedido
        -- sem mudança não travam realm nem conferem aptidão. Nunca chamar a partir de transação que já segure a trava
        -- de um realm. Os 5 s somam as esperas por essas travas; um limite positivo menor da conexão vale por
        -- aquisição. Sem FOR UPDATE nos realms: os pedidos da V014 esperam 1 ms e seriam descartados.
        IF p_scope = 'installation' THEN
            v_deadline := clock_timestamp() + interval '5 seconds';
            v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
            IF v_remaining_ms < 1 THEN
                RAISE EXCEPTION 'prazo das travas da política esgotado' USING ERRCODE = '55P03';
            END IF;
            PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_lock_timeout_ms)::text || 'ms', true);
            PERFORM pg_advisory_xact_lock(hashtextextended('poc-idp-installation-master', 0));
            IF NOT EXISTS (SELECT 1 FROM idp_installation.master m WHERE m.id = p_target) THEN
                v_status := 'rejected';
            ELSE
                SELECT e.required INTO v_current FROM idp_installation.login_policy_events e
                 WHERE e.scope = p_scope AND e.target_id = p_target AND e.result = 'applied' AND e.changed
                 ORDER BY e.event_id DESC LIMIT 1;
                v_current := COALESCE(v_current, false);
                v_changed := (v_current IS DISTINCT FROM p_required);
                IF v_changed AND p_required THEN
                    FOR v_realm IN SELECT r.id FROM public.realms r ORDER BY r.id LOOP
                        v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
                        IF v_remaining_ms < 1 THEN
                            RAISE EXCEPTION 'prazo das travas da política esgotado' USING ERRCODE = '55P03';
                        END IF;
                        PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_lock_timeout_ms)::text || 'ms', true);
                        PERFORM pg_advisory_xact_lock(hashtextextended(v_realm::text, 0));
                    END LOOP;
                    -- Só o endurecimento exige aptidão: titular apto no master ativo e uma conta apta em cada realm
                    -- ativo que tenha conta ativa. A recusa não diz qual realm faltou.
                    SELECT EXISTS (SELECT 1 FROM idp_installation.master m
                                     JOIN public.realms r ON r.id = m.realm_id AND r.active
                                     JOIN public.realm_users u ON u.realm_id = m.realm_id
                                                              AND u.id = m.administrator_user_id AND u.active
                                     JOIN public.mfa_factors f ON f.realm_id = u.realm_id AND f.user_id = u.id
                                    WHERE m.id = p_target)
                           AND NOT EXISTS (
                               SELECT 1 FROM public.realms r
                                WHERE r.active
                                  AND EXISTS (SELECT 1 FROM public.realm_users u
                                               WHERE u.realm_id = r.id AND u.active)
                                  AND NOT EXISTS (SELECT 1 FROM public.realm_users u
                                                    JOIN public.mfa_factors f
                                                      ON f.realm_id = u.realm_id AND f.user_id = u.id
                                                   WHERE u.realm_id = r.id AND u.active))
                      INTO v_eligible;
                    IF v_eligible THEN
                        v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
                        IF v_remaining_ms < 1 THEN
                            RAISE EXCEPTION 'prazo das travas da política esgotado' USING ERRCODE = '55P03';
                        END IF;
                        PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_lock_timeout_ms)::text || 'ms', true);
                        DELETE FROM public.realm_sessions s WHERE s.mfa_credential_id IS NULL;
                        GET DIAGNOSTICS v_removed = ROW_COUNT;
                    ELSE
                        v_status := 'rejected';
                        v_changed := false;
                    END IF;
                END IF;
            END IF;
            v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
            IF v_remaining_ms < 1 THEN
                RAISE EXCEPTION 'prazo das travas da política esgotado' USING ERRCODE = '55P03';
            END IF;
            PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_lock_timeout_ms)::text || 'ms', true);
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed,
                                                             sessions_removed, correlation)
            VALUES (p_scope, p_target, v_actor, v_status, p_required, v_changed, v_removed, p_correlation);
            PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
            RETURN QUERY SELECT v_status, v_changed, v_removed;
            RETURN;
        END IF;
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
        OR COALESCE((SELECT e.required FROM idp_installation.master m
                     JOIN idp_installation.login_policy_events e ON e.scope = 'installation' AND e.target_id = m.id
                     WHERE e.result = 'applied' AND e.changed
                     ORDER BY e.event_id DESC LIMIT 1), false)
$function$;
ALTER FUNCTION public.mfa_session_required(uuid, uuid) OWNER TO idp_migrator;
REVOKE ALL ON FUNCTION public.mfa_session_required(uuid, uuid) FROM PUBLIC;
