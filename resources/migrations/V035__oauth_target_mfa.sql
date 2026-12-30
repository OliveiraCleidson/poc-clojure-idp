-- V035: política de login forte por aplicação e por client. Exige a V017, a V021, a V029 e a V033. Reexecutada junto
-- com as anteriores.

-- Amplia o escopo dos eventos sem tocar no histórico. A V033 só troca esta restrição quando ela não cita
-- installation, e installation continua aqui: reaplicar as duas não estreita o escopo.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'idp_installation.login_policy_events'::regclass
                   AND conname = 'login_policy_events_scope_check'
                   AND pg_get_constraintdef(oid) LIKE '%''application''%'
                   AND pg_get_constraintdef(oid) LIKE '%''client''%') THEN
        ALTER TABLE idp_installation.login_policy_events DROP CONSTRAINT IF EXISTS login_policy_events_scope_check;
        ALTER TABLE idp_installation.login_policy_events ADD CONSTRAINT login_policy_events_scope_check
            CHECK (scope IN ('realm', 'master', 'installation', 'application', 'client'));
    END IF;
END $$;

-- event_id que invalidou a aprovação. Nenhum serviço recebe escrita aqui. Sem FK para o evento: recuo e limpeza não
-- dependem da ordem entre as duas tabelas.
ALTER TABLE public.oauth_intents ADD COLUMN IF NOT EXISTS mfa_invalidation_event_id bigint;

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
    IF p_scope IS NULL OR p_scope NOT IN ('realm', 'master', 'installation', 'application', 'client')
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

-- V035, parte OAuth: a exigência de segundo fator da aplicação ou do cliente nas etapas do fluxo de código. Segue a
-- parte do operador no mesmo arquivo, que cria oauth_intents.mfa_invalidation_event_id, e exige a V017, a V018, a
-- V030 (inclusive realm_sessions.mfa_credential_id lido pelo dono) e a V032. Reexecutada junto com as anteriores:
-- repõe as funções que a V018 e a V030 recriam. O EXECUTE do runtime é da matriz (test/fixtures/grants.sql).

-- As únicas leituras novas do dono da API. A marca de invalidação é escrita só pelo migrador.
GRANT SELECT (mfa_invalidation_event_id) ON public.oauth_intents TO idp_api_owner;
GRANT SELECT (event_id, scope, target_id, result, required, changed)
    ON idp_installation.login_policy_events TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Interna, sem EXECUTE para o serviço. Vale a regra da aplicação ou a do cliente, cada uma pelo último evento aplicado
-- que mudou o escopo dela. Trio que não é um cliente daquela aplicação naquele realm exige: alvo incoerente não
-- enfraquece a decisão. Não olha nome, relógio nem estado de cadastro ou conta. Sempre devolve verdadeiro ou falso.
CREATE OR REPLACE FUNCTION idp_api.oauth_target_mfa_required(p_realm uuid, p_application uuid, p_client uuid)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT NOT EXISTS (SELECT 1 FROM public.application_clients c
                        WHERE c.realm_id = p_realm AND c.application_id = p_application AND c.id = p_client)
        OR COALESCE((SELECT e.required FROM idp_installation.login_policy_events e
                      WHERE e.scope = 'application' AND e.target_id = p_application
                        AND e.result = 'applied' AND e.changed
                      ORDER BY e.event_id DESC LIMIT 1), false)
        OR COALESCE((SELECT e.required FROM idp_installation.login_policy_events e
                      WHERE e.scope = 'client' AND e.target_id = p_client
                        AND e.result = 'applied' AND e.changed
                      ORDER BY e.event_id DESC LIMIT 1), false)
$function$;

-- A da V030, mais a força: com sessão apresentada, o alvo que exige segundo fator só aceita a sessão aberta com ele,
-- haja ou não linha de controles. Sem sessão a regra não se aplica.
CREATE OR REPLACE FUNCTION idp_api.oauth_authentication_current(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_session_hash bytea)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT NOT EXISTS (
        SELECT 1
          FROM public.oauth_intent_controls c
          JOIN public.oauth_intents o ON o.realm_id = c.realm_id AND o.id = c.intent_id
         WHERE c.realm_id = p_realm AND c.intent_id = p_intent AND o.cookie_hash = p_cookie_hash
           AND ((c.fresh_required AND c.session_hash IS DISTINCT FROM p_session_hash)
                OR (c.max_age > 0 AND NOT EXISTS (
                        SELECT 1 FROM public.realm_sessions s
                         WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
                           AND s.created_at >= clock_timestamp() - make_interval(secs => c.max_age)))))
       AND NOT EXISTS (
        SELECT 1
          FROM public.oauth_intents o
         WHERE o.realm_id = p_realm AND o.id = p_intent AND o.cookie_hash = p_cookie_hash
           AND p_session_hash IS NOT NULL
           AND idp_api.oauth_target_mfa_required(o.realm_id, o.application_id, o.client_id)
           AND NOT EXISTS (SELECT 1 FROM public.realm_sessions s
                            WHERE s.realm_id = o.realm_id AND s.token_hash = p_session_hash
                              AND s.mfa_credential_id IS NOT NULL))
$function$;

-- Como a consume_oauth_login_attempt, com duas diferenças: toda prova aceita reserva a tentativa, para que o vínculo
-- revalide a sessão de qualquer pedido, e a resposta diz se o alvo exige segundo fator. Sem a prova não revela nada.
-- A linha criada aqui é neutra: sem prompt nem max_age, não exige autenticação própria.
CREATE OR REPLACE FUNCTION idp_api.consume_oauth_login_attempt_v2(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea,
    OUT login_consumed boolean, OUT login_attempt uuid, OUT target_mfa_required boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    -- Confere isolamento e argumentos e toma a trava do realm.
    login_consumed := idp_api.consume_oauth_login_proof(p_realm, p_intent, p_cookie_hash, p_proof_hash);
    IF login_consumed THEN
        INSERT INTO public.oauth_intent_controls (intent_id, realm_id) VALUES (p_intent, p_realm)
            ON CONFLICT (intent_id) DO NOTHING;
        UPDATE public.oauth_intent_controls c SET attempt_id = gen_random_uuid()
         WHERE c.realm_id = p_realm AND c.intent_id = p_intent
        RETURNING c.attempt_id INTO login_attempt;
        SELECT idp_api.oauth_target_mfa_required(o.realm_id, o.application_id, o.client_id)
          INTO target_mfa_required
          FROM public.oauth_intents o
         WHERE o.realm_id = p_realm AND o.id = p_intent;
    END IF;
END
$function$;

-- A da V030, mais a sessão: ela precisa existir no realm com esse digest e bastar para o alvo, conferidos já sob a
-- trava. Falso manda o chamador desfazer a sessão.
CREATE OR REPLACE FUNCTION idp_api.bind_oauth_login_session(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_attempt uuid, p_session_hash bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'bind_oauth_login_session exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR p_attempt IS NULL OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_session_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em bind_oauth_login_session' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));

    UPDATE public.oauth_intent_controls c SET session_hash = p_session_hash, attempt_id = NULL
     WHERE c.realm_id = p_realm AND c.intent_id = p_intent AND c.attempt_id = p_attempt
       AND EXISTS (SELECT 1 FROM public.oauth_intents o
                    WHERE o.realm_id = c.realm_id AND o.id = c.intent_id AND o.cookie_hash = p_cookie_hash
                      AND o.decision IS NULL AND o.expires_at > clock_timestamp()
                      AND idp_api.oauth_scope_mark(o.realm_id, o.application_id, o.client_id, o.resource_id,
                                                   o.redirect_uri, o.scopes) IS NOT NULL
                      AND EXISTS (SELECT 1 FROM public.realm_sessions s
                                   WHERE s.realm_id = o.realm_id AND s.token_hash = p_session_hash
                                     AND (s.mfa_credential_id IS NOT NULL
                                          OR NOT idp_api.oauth_target_mfa_required(
                                                 o.realm_id, o.application_id, o.client_id))));
    RETURN FOUND;
END
$function$;

-- A da V030, mais a força: alvo que exige segundo fator e sessão sem ele pedem login, antes de consultar o vínculo de
-- acesso.
CREATE OR REPLACE FUNCTION idp_api.check_oauth_silent(
    p_realm uuid, p_application uuid, p_client uuid, p_resource uuid, p_redirect_uri text, p_scopes text[],
    p_session_hash bytea, p_max_age integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_session record;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'check_oauth_silent exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_application IS NULL OR p_client IS NULL OR p_resource IS NULL OR p_redirect_uri IS NULL
       OR COALESCE(cardinality(p_scopes), 0) = 0 OR octet_length(p_session_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em check_oauth_silent' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    IF idp_api.oauth_scope_mark(p_realm, p_application, p_client, p_resource, p_redirect_uri, p_scopes) IS NULL THEN
        RETURN 'unavailable';
    END IF;
    SELECT s.user_id, s.created_at, s.mfa_credential_id IS NOT NULL AS strong INTO v_session
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
     WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active;
    -- Sessão antes do acesso: sem autenticação suficiente nada se diz sobre a conta.
    IF NOT FOUND OR p_max_age = 0 OR v_session.created_at < v_now - make_interval(secs => p_max_age)
       OR (NOT v_session.strong AND idp_api.oauth_target_mfa_required(p_realm, p_application, p_client)) THEN
        RETURN 'login_required';
    END IF;
    IF (SELECT e.action FROM public.application_access_events e
         WHERE e.realm_id = p_realm AND e.application_id = p_application AND e.user_id = v_session.user_id
         ORDER BY e.id DESC LIMIT 1) IS DISTINCT FROM 'grant' THEN
        RETURN 'access_denied';
    END IF;
    RETURN 'consent_required';
END
$function$;

-- A da V018, mais a marca de invalidação ausente e a exigência atual do alvo atendida pela sessão do consentimento.
-- Retirar a exigência não apaga a marca.
CREATE OR REPLACE FUNCTION idp_api.oauth_grant_eligible(p_realm uuid, p_intent uuid, p_now timestamptz)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT EXISTS (
        SELECT 1
          FROM public.oauth_consents k
          JOIN public.oauth_intents o ON o.realm_id = k.realm_id AND o.id = k.intent_id
         WHERE k.realm_id = p_realm AND k.intent_id = p_intent
           AND o.mfa_invalidation_event_id IS NULL
           -- A sessão da decisão, ainda vigente, do mesmo titular ativo.
           AND EXISTS (SELECT 1 FROM public.realm_sessions s
                         JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
                        WHERE s.realm_id = p_realm AND s.token_hash = k.session_hash
                          AND s.user_id = k.user_id AND s.idle_expires_at > p_now
                          AND s.absolute_expires_at > p_now AND u.active
                          AND (s.mfa_credential_id IS NOT NULL
                               OR NOT idp_api.oauth_target_mfa_required(p_realm, o.application_id, o.client_id)))
           -- O cadastro sustenta o que sustentou a decisão: realm ativo, cliente, destino, API e escopos na última
           -- versão.
           AND idp_api.oauth_scope_mark(p_realm, o.application_id, o.client_id, o.resource_id, o.redirect_uri,
                                        o.scopes) IS NOT NULL
           -- Nos históricos, id > marca só segue a ordem dos commits porque a CLI toma a trava do realm antes de
           -- inserir. V009: o acesso está concedido agora e não foi revogado depois da marca; conceder de novo não
           -- apaga.
           AND (SELECT e.action FROM public.application_access_events e
                 WHERE e.realm_id = p_realm AND e.application_id = o.application_id AND e.user_id = k.user_id
                 ORDER BY e.id DESC LIMIT 1) IS NOT DISTINCT FROM 'grant'
           AND NOT EXISTS (SELECT 1 FROM public.application_access_events e
                            WHERE e.realm_id = p_realm AND e.application_id = o.application_id
                              AND e.user_id = k.user_id AND e.id > k.access_mark AND e.action = 'revoke')
           -- V015: nenhuma versão posterior à marca sem algum escopo consentido, inclusive vazia e já substituída.
           AND NOT EXISTS (SELECT 1 FROM public.client_scope_sets v
                            WHERE v.realm_id = p_realm AND v.application_id = o.application_id
                              AND v.client_id = o.client_id AND v.resource_id = o.resource_id AND v.id > k.scope_mark
                              AND NOT o.scopes <@ ARRAY(SELECT i.scope FROM public.client_scope_set_items i
                                                         WHERE i.set_id = v.id AND i.realm_id = p_realm
                                                           AND i.resource_id = o.resource_id)))
$function$;

REVOKE ALL ON FUNCTION idp_api.oauth_target_mfa_required(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.oauth_authentication_current(uuid, uuid, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.oauth_grant_eligible(uuid, uuid, timestamptz) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
