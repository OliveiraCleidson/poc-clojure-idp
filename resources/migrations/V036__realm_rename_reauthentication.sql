-- V036: recência do segundo fator na renomeação de realm pela web (AUTH-10, ADM-11, SES-05). Exige a V029, a V030, a
-- V034 e a V035. Reexecutada pelo migrate depois delas: amplia o escopo da política e repõe
-- set_mfa_login_policy, da V035, e idp_api.rename_realm, da V034. Não cria regra nem evento.

-- Amplia o escopo dos eventos sem tocar no histórico. A V033 e a V035 não estreitam a restrição que já cita os
-- escopos delas.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'idp_installation.login_policy_events'::regclass
                   AND conname = 'login_policy_events_scope_check'
                   AND pg_get_constraintdef(oid) LIKE '%''rename_realm''%') THEN
        ALTER TABLE idp_installation.login_policy_events DROP CONSTRAINT IF EXISTS login_policy_events_scope_check;
        ALTER TABLE idp_installation.login_policy_events ADD CONSTRAINT login_policy_events_scope_check
            CHECK (scope IN ('realm', 'master', 'installation', 'application', 'client', 'rename_realm'));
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
    v_application uuid;
    v_event bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'set_mfa_login_policy exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_scope IS NULL
       OR p_scope NOT IN ('realm', 'master', 'installation', 'application', 'client', 'rename_realm')
       OR p_target IS NULL OR p_required IS NULL OR p_correlation IS NULL THEN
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
        -- de um realm. Antes de cada trava consultiva deste ramo, a da instalação e as dos realms, o que resta do
        -- prazo de 5 s é recalculado; um lock_timeout positivo menor da conexão prevalece por aquisição. Nada disso
        -- promete teto para a operação. Sem FOR UPDATE nos realms: os pedidos da V014 esperam 1 ms e seriam
        -- descartados.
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
        -- application e client: regra do próprio alvo, que se soma às demais. A trava da instalação vem antes da do
        -- realm, sem FOR UPDATE em realms. Só o endurecimento desta regra confere aptidão e atinge o que sessão fraca
        -- deixou pendente ou aprovado no alvo. Não apaga sessão nem muda época, prazo, serviço ou vínculo de acesso.
        IF p_scope IN ('application', 'client') THEN
            PERFORM pg_advisory_xact_lock(hashtextextended('poc-idp-installation-master', 0));
            IF p_scope = 'application' THEN
                SELECT a.realm_id, a.id INTO v_realm, v_application
                  FROM public.applications a WHERE a.id = p_target;
            ELSE
                SELECT c.realm_id, c.application_id INTO v_realm, v_application
                  FROM public.application_clients c WHERE c.id = p_target;
            END IF;
            IF v_realm IS NOT NULL THEN
                PERFORM pg_advisory_xact_lock(hashtextextended(v_realm::text, 0));
                -- Comando novo, depois da espera: a tupla exata ainda precisa existir.
                IF p_scope = 'application' THEN
                    IF NOT EXISTS (SELECT 1 FROM public.applications a
                                    WHERE a.realm_id = v_realm AND a.id = v_application) THEN
                        v_realm := NULL;
                    END IF;
                ELSIF NOT EXISTS (SELECT 1 FROM public.application_clients c
                                   WHERE c.realm_id = v_realm AND c.application_id = v_application
                                     AND c.id = p_target) THEN
                    v_realm := NULL;
                END IF;
            END IF;
            IF v_realm IS NULL THEN
                v_status := 'rejected';
            ELSE
                SELECT e.required INTO v_current
                  FROM idp_installation.login_policy_events e
                 WHERE e.scope = p_scope AND e.target_id = p_target AND e.result = 'applied' AND e.changed
                 ORDER BY e.event_id DESC LIMIT 1;
                v_current := COALESCE(v_current, false);
                v_changed := (v_current IS DISTINCT FROM p_required);
                IF v_changed AND p_required THEN
                    -- A aptidão de realm, sem exigir concessão prévia de acesso à aplicação.
                    SELECT r.active INTO v_realm_active FROM public.realms r WHERE r.id = v_realm;
                    SELECT EXISTS (SELECT 1 FROM public.realm_users u JOIN public.mfa_factors f
                                    ON f.realm_id = u.realm_id AND f.user_id = u.id
                                    WHERE u.realm_id = v_realm AND u.active)
                      INTO v_eligible;
                    IF EXISTS (SELECT 1 FROM idp_installation.master m WHERE m.realm_id = v_realm) THEN
                        v_eligible := v_eligible AND EXISTS (
                            SELECT 1 FROM idp_installation.master m
                            JOIN public.realm_users u ON u.realm_id = m.realm_id AND u.id = m.administrator_user_id
                                                     AND u.active
                            JOIN public.mfa_factors f ON f.realm_id = u.realm_id AND f.user_id = u.id
                            WHERE m.realm_id = v_realm);
                    END IF;
                    IF NOT (COALESCE(v_realm_active, false) AND v_eligible) THEN
                        v_status := 'rejected';
                        v_changed := false;
                    END IF;
                END IF;
            END IF;
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed,
                                                             correlation)
            VALUES (p_scope, p_target, v_actor, v_status, p_required, v_changed, p_correlation)
            RETURNING event_id INTO v_event;
            IF v_changed AND p_required THEN
                -- Consentimento pendente de sessão fraca: os cinco campos que a V021 zera. A etapa de login fica.
                UPDATE public.oauth_intents o
                   SET step = NULL, proof_hash = NULL, session_hash = NULL, user_id = NULL, presented_scope_mark = NULL
                 WHERE o.realm_id = v_realm AND o.application_id = v_application
                   AND (p_scope = 'application' OR o.client_id = p_target) AND o.step = 'consent'
                   AND EXISTS (SELECT 1 FROM public.realm_sessions s
                                WHERE s.realm_id = o.realm_id AND s.token_hash = o.session_hash
                                  AND s.user_id = o.user_id AND s.mfa_credential_id IS NULL);
                -- Aprovação de sessão fraca, resgatada ou não. A marca já gravada fica, e relax não a retira.
                UPDATE public.oauth_intents o
                   SET mfa_invalidation_event_id = v_event
                 WHERE o.realm_id = v_realm AND o.application_id = v_application
                   AND (p_scope = 'application' OR o.client_id = p_target) AND o.decision = 'approved'
                   AND o.mfa_invalidation_event_id IS NULL
                   AND EXISTS (SELECT 1 FROM public.oauth_consents k
                                 JOIN public.realm_sessions s ON s.realm_id = k.realm_id AND s.user_id = k.user_id
                                                             AND s.token_hash = k.session_hash
                                WHERE k.realm_id = o.realm_id AND k.intent_id = o.id AND s.mfa_credential_id IS NULL);
            END IF;
            PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
            RETURN QUERY SELECT v_status, v_changed, v_removed;
            RETURN;
        END IF;
        -- rename_realm (V036): recência na renomeação web. O alvo é o realm de origem da master vigente, não o id da
        -- master. Trava da instalação exclusiva, depois a do realm, e a master é relida em comando novo. Só o
        -- endurecimento confere aptidão. Não apaga sessão, não marca concessão nem muda a exigência de segundo fator.
        IF p_scope = 'rename_realm' THEN
            PERFORM pg_advisory_xact_lock(hashtextextended('poc-idp-installation-master', 0));
            IF EXISTS (SELECT 1 FROM idp_installation.master m WHERE m.realm_id = p_target) THEN
                PERFORM pg_advisory_xact_lock(hashtextextended(p_target::text, 0));
            END IF;
            SELECT m.realm_id, m.administrator_user_id INTO v_realm, v_master_user
              FROM idp_installation.master m WHERE m.realm_id = p_target;
            IF v_realm IS NULL THEN
                v_status := 'rejected';
            ELSE
                SELECT e.required INTO v_current
                  FROM idp_installation.login_policy_events e
                 WHERE e.scope = p_scope AND e.target_id = p_target AND e.result = 'applied' AND e.changed
                 ORDER BY e.event_id DESC LIMIT 1;
                v_current := COALESCE(v_current, false);
                v_changed := (v_current IS DISTINCT FROM p_required);
                IF v_changed AND p_required
                   AND NOT EXISTS (SELECT 1 FROM public.realms r
                                     JOIN public.realm_users u ON u.realm_id = r.id AND u.id = v_master_user
                                                              AND u.active
                                     JOIN public.mfa_factors f ON f.realm_id = u.realm_id AND f.user_id = u.id
                                    WHERE r.id = v_realm AND r.active) THEN
                    v_status := 'rejected';
                    v_changed := false;
                END IF;
            END IF;
            INSERT INTO idp_installation.login_policy_events(scope, target_id, actor_role, result, required, changed,
                                                             correlation)
            VALUES (p_scope, p_target, v_actor, v_status, p_required, v_changed, p_correlation);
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

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Interna, sem EXECUTE para o serviço. Vale o último evento aplicado que mudou a regra do realm de origem. As colunas
-- lidas são as que a V035 já concede ao dono.
CREATE OR REPLACE FUNCTION idp_api.realm_rename_reauthentication_required(p_realm uuid)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT COALESCE((SELECT e.required FROM idp_installation.login_policy_events e
                      WHERE e.scope = 'rename_realm' AND e.target_id = p_realm
                        AND e.result = 'applied' AND e.changed
                      ORDER BY e.event_id DESC LIMIT 1), false)
$function$;
REVOKE ALL ON FUNCTION idp_api.realm_rename_reauthentication_required(uuid) FROM PUBLIC;

-- A da V034, mais a recência quando a regra da origem está ativa. CREATE OR REPLACE mantém dono e concessões.
CREATE OR REPLACE FUNCTION idp_api.rename_realm(
    p_origin uuid, p_target uuid, p_name text, p_session_token text, p_correlation uuid
) RETURNS TABLE (rename_status text, name_changed boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $rename$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_digest bytea;
    v_now timestamptz;
    v_user uuid;
    v_opened timestamptz;
    v_authorized boolean;
    v_found boolean := false;
    v_status text;
    v_changed boolean := false;
    v_old_lock_timeout text := current_setting('lock_timeout');
    v_limit_ms integer;
    v_remaining_ms integer;
    v_deadline timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rename_realm exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    -- Nome: 1 a 120 caracteres, sem controles (o regex usa faixas por código, não por locale) e não só de espaços
    -- Unicode. Não normaliza.
    IF p_origin IS NULL OR p_target IS NULL OR p_origin = p_target OR p_correlation IS NULL OR p_name IS NULL
       OR char_length(p_name) > 120
       OR p_name ~ E'[\u0001-\u001F\u007F-\u009F]'
       OR translate(p_name, E'\u0020\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007'
                            || E'\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000', '') = '' THEN
        RETURN QUERY SELECT 'invalid_request'::text, false;
        RETURN;
    END IF;
    v_digest := sha256(convert_to(p_session_token, 'UTF8'));

    -- A mesma conferência em três voltas, cada uma em comando novo e com o relógio atual: antes de qualquer trava;
    -- depois da instalação e dos dois realms, antes de buscar a linha do alvo; e depois da espera por essa linha,
    -- antes de decidir ou auditar. A primeira não olha o alvo.
    FOR v_pass IN 1..3 LOOP
        v_now := clock_timestamp();
        -- Sessão sem fator tem mfa_credential_id nulo e não casa com mfa_factors. O console é conferido como na V028:
        -- cliente e callback exatos, ativo, e o último evento da conta na aplicação é grant.
        SELECT s.user_id, s.created_at,
               EXISTS (SELECT 1 FROM public.mfa_factors f
                        WHERE f.realm_id = s.realm_id AND f.user_id = s.user_id
                          AND f.credential_id = s.mfa_credential_id)
               AND EXISTS (
                   SELECT 1 FROM idp_installation.master m
                    WHERE m.realm_id = s.realm_id AND m.administrator_user_id = s.user_id
                      AND EXISTS (SELECT 1 FROM public.application_clients c
                                   WHERE c.realm_id = m.realm_id AND c.application_id = m.console_application_id
                                     AND c.id = m.console_client_id AND c.redirect_uri = m.console_redirect_uri
                                     AND c.suspended_at IS NULL)
                      AND EXISTS (SELECT 1 FROM public.application_access_events e
                                   WHERE e.realm_id = m.realm_id AND e.application_id = m.console_application_id
                                     AND e.user_id = s.user_id AND e.action = 'grant'
                                     AND NOT EXISTS (SELECT 1 FROM public.application_access_events newer
                                                      WHERE newer.realm_id = e.realm_id
                                                        AND newer.application_id = e.application_id
                                                        AND newer.user_id = e.user_id AND newer.id > e.id)))
          INTO v_user, v_opened, v_authorized
          FROM public.realm_sessions s
          JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id AND u.active
          JOIN public.realms r ON r.id = s.realm_id AND r.active
         WHERE s.realm_id = p_origin AND s.token_hash = v_digest
           AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now;
        IF NOT FOUND THEN
            v_status := 'session_invalid';
            EXIT;
        END IF;
        IF NOT v_authorized THEN
            v_status := 'forbidden';
            EXIT;
        END IF;
        -- Só depois da autoridade inteira: com a regra ativa para a origem, a sessão forte precisa ter sido aberta há
        -- menos de 5 minutos. Vale para sessão anterior à regra, e o uso não consome a janela. A recusa não depende do
        -- alvo e não entra na trilha de nomes.
        IF idp_api.realm_rename_reauthentication_required(p_origin)
           AND NOT (v_opened <= v_now AND v_now < v_opened + interval '5 minutes') THEN
            v_status := 'reauthentication_required';
            EXIT;
        END IF;

        IF v_pass = 1 THEN
            -- Instalação compartilhada, os dois realms em ordem de UUID e só então a linha do alvo. FOR NO KEY UPDATE
            -- não bloqueia o FOR KEY SHARE dos pedidos da V014, que esperam 1 ms. O orçamento de 5 s é conferido entre
            -- os passos e lock_timeout vale por aquisição, sem promessa de teto acumulado de espera; um limite positivo
            -- menor da conexão vale como está.
            SELECT CASE WHEN g.setting::integer <= 0 OR g.setting::integer > 5000 THEN 5000
                        ELSE g.setting::integer END
              INTO v_limit_ms FROM pg_catalog.pg_settings g WHERE g.name = 'lock_timeout';
            v_deadline := clock_timestamp() + interval '5 seconds';
        END IF;
        -- A primeira volta toma a instalação e os realms; a segunda, a linha do alvo. O prazo é um só.
        IF v_pass < 3 THEN
            FOR v_step IN (CASE v_pass WHEN 1 THEN 1 ELSE 4 END) .. (CASE v_pass WHEN 1 THEN 3 ELSE 4 END) LOOP
                v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
                IF v_remaining_ms < 1 THEN
                    RAISE EXCEPTION 'prazo das travas de rename_realm esgotado' USING ERRCODE = '55P03';
                END IF;
                PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_limit_ms)::text || 'ms', true);
                CASE v_step
                    WHEN 1 THEN
                        PERFORM pg_advisory_xact_lock_shared(
                            hashtextextended('poc-idp-installation-master', 0));
                    WHEN 2 THEN
                        PERFORM pg_advisory_xact_lock(hashtextextended(LEAST(p_origin, p_target)::text, 0));
                    WHEN 3 THEN
                        PERFORM pg_advisory_xact_lock(hashtextextended(GREATEST(p_origin, p_target)::text, 0));
                    ELSE
                        PERFORM 1 FROM public.realms r WHERE r.id = p_target FOR NO KEY UPDATE;
                        v_found := FOUND;
                END CASE;
            END LOOP;
        END IF;
    END LOOP;

    -- A autoridade já foi relida. Alvo ausente na trava da linha não é procurado de novo.
    IF v_status IS NULL THEN
        IF v_found THEN
            UPDATE public.realms r SET display_name = p_name
             WHERE r.id = p_target AND r.display_name IS DISTINCT FROM p_name;
            v_changed := FOUND;
        END IF;
        v_status := CASE WHEN v_found THEN 'ok' ELSE 'not_found' END;
        INSERT INTO idp_installation.realm_rename_events
            (actor_realm_id, actor_user_id, actor_role, target_realm_id, result, changed, correlation)
        VALUES
            (p_origin, v_user,
             CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END,
             p_target, v_status, v_changed, p_correlation);
    END IF;
    PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
    RETURN QUERY SELECT v_status, v_changed;
END
$rename$;
REVOKE ALL ON FUNCTION idp_api.rename_realm(uuid, uuid, text, text, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
