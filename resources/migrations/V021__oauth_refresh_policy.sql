-- V021: política de refresh por vínculo cliente-API e o consentimento que a apresenta (OAuth-09 e OAuth-10, parciais).
-- Exige o bootstrap da API. Nenhum refresh token, rotação, emissão ou descoberta. Reexecutada junto com as anteriores.
-- O EXECUTE do runtime é da matriz (test/fixtures/grants.sql); o do operador, daqui.

-- Na reaplicação (a coluna já existe), os dois gatilhos têm de estar como esta migração os deixou, antes de qualquer
-- substituição: um ausente, desligado ou alterado pode ter deixado passar versão fora de ordem ou item em versão
-- ligada. Recusa, para o DBA auditar o histórico antes de religar, em vez de religar em silêncio. Só vê a deriva
-- presente agora: não a desfeita entre migrações, nem corpo de função trocado.
DO $$
DECLARE
    v_found text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'public.client_scope_sets'::regclass
                   AND attname = 'refresh_enabled' AND NOT attisdropped) THEN
        RETURN;
    END IF;
    SELECT string_agg(e.name, ', ' ORDER BY e.name) INTO v_found
      FROM (VALUES ('client_scope_sets_version_order', 'public.client_scope_sets'::regclass,
                    'public.order_client_scope_set()'),
                   ('client_scope_set_items_refresh_closed', 'public.client_scope_set_items'::regclass,
                    'public.refuse_refresh_scope_item()')) AS e(name, relation, routine)
     WHERE NOT EXISTS (SELECT 1 FROM pg_trigger t
                        -- tgtype 7: por linha, BEFORE, INSERT. Função ausente dá NULL e também recusa.
                        WHERE t.tgrelid = e.relation AND t.tgname = e.name AND t.tgfoid = to_regprocedure(e.routine)
                          AND t.tgtype = 7 AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL);
    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V021: gatilho ausente, desligado ou alterado; audite o histórico: %', v_found
            USING ERRCODE = '55000';
    END IF;
END $$;

-- A política é da versão dos escopos. Cadastro que omite a coluna, como todo set-scopes, fica desligado.
ALTER TABLE public.client_scope_sets ADD COLUMN IF NOT EXISTS refresh_enabled BOOLEAN NOT NULL DEFAULT false;
-- A versão apresentada junto à prova de consentimento preparada pela v2.
ALTER TABLE public.oauth_intents ADD COLUMN IF NOT EXISTS presented_scope_mark BIGINT;
-- Gravada só na aprovação.
ALTER TABLE public.oauth_consents ADD COLUMN IF NOT EXISTS refresh_authorized BOOLEAN NOT NULL DEFAULT false;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.oauth_intents'::regclass
                   AND conname = 'oauth_intents_presented_check') THEN
        ALTER TABLE public.oauth_intents ADD CONSTRAINT oauth_intents_presented_check
            CHECK (presented_scope_mark IS NULL OR step IS NOT DISTINCT FROM 'consent');
    END IF;
END $$;

-- id > anterior só segue a ordem dos commits se o número for alocado sob a trava do realm. O default da identidade é
-- calculado antes do gatilho: quem alocou antes de esperar é recusado e repete. Vale para todo INSERT de cabeçalho.
CREATE OR REPLACE FUNCTION public.order_client_scope_set() RETURNS trigger
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'client_scope_sets exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.realm_id::text, 0));
    -- Comando próprio, depois da espera: a fotografia inclui o que foi confirmado nela.
    IF EXISTS (SELECT 1 FROM public.client_scope_sets s
                WHERE s.realm_id = NEW.realm_id AND s.application_id = NEW.application_id
                  AND s.client_id = NEW.client_id AND s.resource_id = NEW.resource_id AND s.id >= NEW.id) THEN
        RAISE EXCEPTION 'versão de escopos obsoleta: repita a operação' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION public.order_client_scope_set() FROM PUBLIC;

-- Os itens de uma versão com refresh só entram pela cópia que o dono da API faz, nem na própria transação dela.
CREATE OR REPLACE FUNCTION public.refuse_refresh_scope_item() RETURNS trigger
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_user <> 'idp_api_owner'
       AND EXISTS (SELECT 1 FROM public.client_scope_sets s WHERE s.id = NEW.set_id AND s.refresh_enabled) THEN
        RAISE EXCEPTION 'itens de versão com refresh só entram pela política' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION public.refuse_refresh_scope_item() FROM PUBLIC;

CREATE OR REPLACE TRIGGER client_scope_sets_version_order
    BEFORE INSERT ON public.client_scope_sets
    FOR EACH ROW EXECUTE FUNCTION public.order_client_scope_set();
CREATE OR REPLACE TRIGGER client_scope_set_items_refresh_closed
    BEFORE INSERT ON public.client_scope_set_items
    FOR EACH ROW EXECUTE FUNCTION public.refuse_refresh_scope_item();

GRANT SELECT (refresh_enabled),
      INSERT (realm_id, application_id, client_id, resource_id, changed, refresh_enabled, actor_role, connection_role,
              correlation)
    ON public.client_scope_sets TO idp_api_owner;
GRANT INSERT (set_id, realm_id, resource_id, scope) ON public.client_scope_set_items TO idp_api_owner;
GRANT SELECT (presented_scope_mark), UPDATE (presented_scope_mark) ON public.oauth_intents TO idp_api_owner;
GRANT INSERT (refresh_authorized) ON public.oauth_consents TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Liga ou desliga o refresh de um cliente confidencial em uma API, numa versão nova com os mesmos escopos e
-- changed=false; o histórico não muda. Uma linha: 'ok' (inseriu), 'unchanged' (já era o valor, sem inserir), 'stale'
-- (a marca esperada não é a última do vínculo) ou 'unavailable' (vínculo ausente, público ou não habilitável). Ligar
-- exige a marca vista por quem decidiu, realm ativo, cliente não suspenso e versão com algum escopo. Desligar não
-- leva marca, vale sobre o estado mais recente e também com o realm inativo ou o cliente suspenso.
CREATE OR REPLACE FUNCTION idp_api.set_client_refresh(
    p_realm uuid, p_application uuid, p_client uuid, p_resource uuid, p_enabled boolean, p_expected_mark bigint,
    p_correlation uuid)
RETURNS TABLE (policy_status text, scope_mark bigint, refresh_enabled boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_active boolean;
    v_suspended timestamptz;
    v_mark bigint;
    v_enabled boolean;
    v_new bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'set_client_refresh exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_application IS NULL OR p_client IS NULL OR p_resource IS NULL OR p_enabled IS NULL
       OR p_correlation IS NULL
       OR (p_enabled AND (p_expected_mark IS NULL OR p_expected_mark <= 0))
       OR (NOT p_enabled AND p_expected_mark IS NOT NULL) THEN
        RAISE EXCEPTION 'argumento invalido em set_client_refresh' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de set-scopes, do resgate e do gatilho da versão: antes de ler e de alocar o número.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));

    SELECT r.active, c.suspended_at INTO v_active, v_suspended
      FROM public.application_clients c
      JOIN public.realms r ON r.id = c.realm_id
      JOIN public.api_resources a ON a.realm_id = c.realm_id
     WHERE c.realm_id = p_realm AND c.application_id = p_application AND c.id = p_client
       AND c.client_type = 'confidential' AND a.id = p_resource;
    IF NOT FOUND THEN
        policy_status := 'unavailable';
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT s.id, s.refresh_enabled INTO v_mark, v_enabled
      FROM public.client_scope_sets s
     WHERE s.realm_id = p_realm AND s.application_id = p_application AND s.client_id = p_client
       AND s.resource_id = p_resource
     ORDER BY s.id DESC LIMIT 1;

    IF p_enabled THEN
        IF NOT v_active OR v_suspended IS NOT NULL OR v_mark IS NULL THEN
            policy_status := 'unavailable';
            RETURN NEXT;
            RETURN;
        END IF;
        IF v_mark <> p_expected_mark THEN
            policy_status := 'stale';
            RETURN NEXT;
            RETURN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.client_scope_set_items i
                        WHERE i.set_id = v_mark AND i.realm_id = p_realm AND i.resource_id = p_resource) THEN
            policy_status := 'unavailable';
            RETURN NEXT;
            RETURN;
        END IF;
    END IF;

    -- Sem versão só se chega aqui desligando.
    IF v_mark IS NULL OR v_enabled = p_enabled THEN
        policy_status := 'unchanged';
        scope_mark := v_mark;
        refresh_enabled := COALESCE(v_enabled, false);
        RETURN NEXT;
        RETURN;
    END IF;

    -- current_user é o dono da função; o ator SQL é o papel assumido pelo chamador ou o login.
    INSERT INTO public.client_scope_sets
        (realm_id, application_id, client_id, resource_id, changed, refresh_enabled, actor_role, connection_role,
         correlation)
    VALUES
        (p_realm, p_application, p_client, p_resource, false, p_enabled,
         CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END,
         session_user, p_correlation)
    RETURNING id INTO v_new;
    INSERT INTO public.client_scope_set_items (set_id, realm_id, resource_id, scope)
    SELECT v_new, i.realm_id, i.resource_id, i.scope
      FROM public.client_scope_set_items i
     WHERE i.set_id = v_mark AND i.realm_id = p_realm AND i.resource_id = p_resource;

    policy_status := 'ok';
    scope_mark := v_new;
    refresh_enabled := p_enabled;
    RETURN NEXT;
END
$function$;

-- Núcleo da preparação, comum às duas entradas e sem EXECUTE para o serviço. As regras são as da V017; com p_present
-- e sessão, a versão apresentada fica junto à prova. Toda preparação feita sem isso limpa a marca. Quem chama já
-- conferiu o isolamento e os argumentos.
CREATE OR REPLACE FUNCTION idp_api.prepare_oauth_consent_core(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea, p_present boolean,
    OUT intent_status text, OUT intent_realm_name text, OUT intent_subject_name text,
    OUT intent_application_name text, OUT intent_client uuid, OUT intent_api_name text,
    OUT intent_environment text, OUT intent_audience text, OUT intent_scopes text[], OUT intent_openid boolean,
    OUT intent_redirect_uri text, OUT intent_expires_at timestamptz, OUT intent_refresh_enabled boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_intent record;
    v_user uuid;
    v_subject text;
    v_mark bigint;
    v_presented bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT o.id, o.application_id, o.client_id, o.resource_id, o.redirect_uri, o.openid, o.scopes, o.expires_at
      INTO v_intent
      FROM public.oauth_intents o
     WHERE o.realm_id = p_realm AND o.id = p_intent AND o.cookie_hash = p_cookie_hash AND o.decision IS NULL
       AND o.expires_at > v_now;
    IF NOT FOUND THEN
        intent_status := 'unavailable';
        RETURN;
    END IF;
    v_mark := idp_api.oauth_scope_mark(p_realm, v_intent.application_id, v_intent.client_id, v_intent.resource_id,
                                       v_intent.redirect_uri, v_intent.scopes);
    IF v_mark IS NULL THEN
        intent_status := 'unavailable';
        RETURN;
    END IF;

    IF p_session_hash IS NOT NULL THEN
        SELECT s.user_id, u.email INTO v_user, v_subject
          FROM public.realm_sessions s
          JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
         WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
           AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active;
        IF NOT FOUND THEN
            intent_status := 'session_invalid';
            RETURN;
        END IF;
        IF (SELECT e.action FROM public.application_access_events e
             WHERE e.realm_id = p_realm AND e.application_id = v_intent.application_id AND e.user_id = v_user
             ORDER BY e.id DESC LIMIT 1) IS DISTINCT FROM 'grant' THEN
            intent_status := 'access_denied';
            RETURN;
        END IF;
        IF p_present THEN
            v_presented := v_mark;
            SELECT s.refresh_enabled INTO intent_refresh_enabled
              FROM public.client_scope_sets s WHERE s.id = v_mark;
        END IF;
    END IF;

    UPDATE public.oauth_intents o
       SET step = CASE WHEN p_session_hash IS NULL THEN 'login' ELSE 'consent' END,
           proof_hash = p_proof_hash, session_hash = p_session_hash, user_id = v_user,
           presented_scope_mark = v_presented
     WHERE o.id = v_intent.id;

    SELECT r.display_name, app.name, a.resource_key, a.environment, a.audience_uri
      INTO intent_realm_name, intent_application_name, intent_api_name, intent_environment, intent_audience
      FROM public.realms r
      JOIN public.applications app ON app.realm_id = r.id
      JOIN public.api_resources a ON a.realm_id = r.id
     WHERE r.id = p_realm AND app.id = v_intent.application_id AND a.id = v_intent.resource_id;
    intent_status := 'ok';
    intent_subject_name := v_subject;
    intent_client := v_intent.client_id;
    intent_scopes := v_intent.scopes;
    intent_openid := v_intent.openid;
    intent_redirect_uri := v_intent.redirect_uri;
    intent_expires_at := v_intent.expires_at;
END
$function$;

-- A assinatura da V017: a tela dela não apresenta a política, e a prova não leva versão.
CREATE OR REPLACE FUNCTION idp_api.prepare_oauth_intent(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    OUT intent_status text, OUT intent_realm_name text, OUT intent_subject_name text,
    OUT intent_application_name text, OUT intent_client uuid, OUT intent_api_name text,
    OUT intent_environment text, OUT intent_audience text, OUT intent_scopes text[], OUT intent_openid boolean,
    OUT intent_redirect_uri text, OUT intent_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'prepare_oauth_intent exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 OR octet_length(p_session_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em prepare_oauth_intent' USING ERRCODE = '22023';
    END IF;

    SELECT c.intent_status, c.intent_realm_name, c.intent_subject_name, c.intent_application_name, c.intent_client,
           c.intent_api_name, c.intent_environment, c.intent_audience, c.intent_scopes, c.intent_openid,
           c.intent_redirect_uri, c.intent_expires_at
      INTO intent_status, intent_realm_name, intent_subject_name, intent_application_name, intent_client,
           intent_api_name, intent_environment, intent_audience, intent_scopes, intent_openid, intent_redirect_uri,
           intent_expires_at
      FROM idp_api.prepare_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                              false) AS c;
END
$function$;

-- Como prepare_oauth_intent. Na etapa de consentimento, intent_refresh_enabled diz se a versão apresentada tem
-- refresh; no login e nas recusas é NULL.
CREATE OR REPLACE FUNCTION idp_api.prepare_oauth_consent_v2(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    OUT intent_status text, OUT intent_realm_name text, OUT intent_subject_name text,
    OUT intent_application_name text, OUT intent_client uuid, OUT intent_api_name text,
    OUT intent_environment text, OUT intent_audience text, OUT intent_scopes text[], OUT intent_openid boolean,
    OUT intent_redirect_uri text, OUT intent_expires_at timestamptz, OUT intent_refresh_enabled boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'prepare_oauth_consent_v2 exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 OR octet_length(p_session_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em prepare_oauth_consent_v2' USING ERRCODE = '22023';
    END IF;

    SELECT c.intent_status, c.intent_realm_name, c.intent_subject_name, c.intent_application_name, c.intent_client,
           c.intent_api_name, c.intent_environment, c.intent_audience, c.intent_scopes, c.intent_openid,
           c.intent_redirect_uri, c.intent_expires_at, c.intent_refresh_enabled
      INTO intent_status, intent_realm_name, intent_subject_name, intent_application_name, intent_client,
           intent_api_name, intent_environment, intent_audience, intent_scopes, intent_openid, intent_redirect_uri,
           intent_expires_at, intent_refresh_enabled
      FROM idp_api.prepare_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                              true) AS c;
END
$function$;

-- Núcleo da decisão, comum às duas entradas e sem EXECUTE para o serviço. As regras são as da V017. Com p_present, a
-- aprovação exige que a versão a gravar seja a apresentada: ausente ou outra, mesmo equivalente, gasta a prova sem
-- decidir e responde 'consent_changed'. A recusa não compara. Nada aqui confirma: o rollback do chamador, também por
-- destino divergente, devolve a prova. Quem chama já conferiu o isolamento e os argumentos.
CREATE OR REPLACE FUNCTION idp_api.decide_oauth_consent_core(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    p_approve boolean, p_code_hash bytea, p_present boolean,
    OUT decision_status text, OUT decision_client uuid, OUT decision_redirect_uri text, OUT decision_state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_intent record;
    v_scope_mark bigint;
    v_access_mark bigint;
    v_refresh boolean;
    v_constraint text;
BEGIN
    -- Trava retida até o fim da transação do chamador. Prazo, sessão, cadastro e acesso são lidos depois dela.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT o.id, o.application_id, o.client_id, o.resource_id, o.redirect_uri, o.state, o.scopes, o.session_hash,
           o.user_id, o.presented_scope_mark
      INTO v_intent
      FROM public.oauth_intents o
     WHERE o.realm_id = p_realm AND o.id = p_intent AND o.cookie_hash = p_cookie_hash AND o.decision IS NULL
       AND o.expires_at > v_now AND o.step = 'consent' AND o.proof_hash = p_proof_hash;
    IF NOT FOUND THEN
        decision_status := 'unavailable';
        RETURN;
    END IF;
    IF v_intent.session_hash <> p_session_hash THEN
        decision_status := 'session_changed';
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.realm_sessions s
                     JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
                    WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash AND s.user_id = v_intent.user_id
                      AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active) THEN
        decision_status := 'session_invalid';
        RETURN;
    END IF;
    v_scope_mark := idp_api.oauth_scope_mark(p_realm, v_intent.application_id, v_intent.client_id,
                                             v_intent.resource_id, v_intent.redirect_uri, v_intent.scopes);
    IF v_scope_mark IS NULL THEN
        decision_status := 'unavailable';
        RETURN;
    END IF;
    SELECT latest.id INTO v_access_mark
      FROM (SELECT e.id, e.action FROM public.application_access_events e
             WHERE e.realm_id = p_realm AND e.application_id = v_intent.application_id
               AND e.user_id = v_intent.user_id
             ORDER BY e.id DESC LIMIT 1) AS latest
     WHERE latest.action = 'grant';
    IF v_access_mark IS NULL THEN
        decision_status := 'access_denied';
        RETURN;
    END IF;

    IF p_present AND p_approve AND v_intent.presented_scope_mark IS DISTINCT FROM v_scope_mark THEN
        UPDATE public.oauth_intents o
           SET step = NULL, proof_hash = NULL, session_hash = NULL, user_id = NULL, presented_scope_mark = NULL
         WHERE o.id = v_intent.id;
        decision_status := 'consent_changed';
        RETURN;
    END IF;
    -- A versão a gravar é a apresentada; a aprovação da V017 nunca habilita.
    v_refresh := p_present AND p_approve
                 AND EXISTS (SELECT 1 FROM public.client_scope_sets s WHERE s.id = v_scope_mark AND s.refresh_enabled);

    decision_status := CASE WHEN p_approve THEN 'approved' ELSE 'denied' END;
    BEGIN
        UPDATE public.oauth_intents o
           SET decision = decision_status, decided_at = v_now,
               step = NULL, proof_hash = NULL, session_hash = NULL, user_id = NULL, presented_scope_mark = NULL
         WHERE o.id = v_intent.id;
        IF p_approve THEN
            INSERT INTO public.oauth_consents
                (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at,
                 approved_at, refresh_authorized)
            VALUES
                (v_intent.id, p_realm, v_intent.user_id, p_session_hash, v_access_mark, v_scope_mark, p_code_hash,
                 v_now + interval '60 seconds', v_now, v_refresh);
        END IF;
    -- O DETAIL da violação citaria os valores da linha.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'decide_oauth_intent: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    decision_client := v_intent.client_id;
    decision_redirect_uri := v_intent.redirect_uri;
    decision_state := v_intent.state;
END
$function$;

-- A assinatura da V017. decision_status: 'approved', 'denied', 'session_changed', 'session_invalid', 'access_denied'
-- ou 'unavailable'.
CREATE OR REPLACE FUNCTION idp_api.decide_oauth_intent(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    p_approve boolean, p_code_hash bytea,
    OUT decision_status text, OUT decision_client uuid, OUT decision_redirect_uri text, OUT decision_state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'decide_oauth_intent exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR p_approve IS NULL
       OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 OR octet_length(p_session_hash) IS DISTINCT FROM 32
       OR p_approve <> (p_code_hash IS NOT NULL) OR octet_length(p_code_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em decide_oauth_intent' USING ERRCODE = '22023';
    END IF;

    SELECT c.decision_status, c.decision_client, c.decision_redirect_uri, c.decision_state
      INTO decision_status, decision_client, decision_redirect_uri, decision_state
      FROM idp_api.decide_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                             p_approve, p_code_hash, false) AS c;
END
$function$;

-- Como decide_oauth_intent, para a prova de prepare_oauth_consent_v2, com mais um status: 'consent_changed'.
CREATE OR REPLACE FUNCTION idp_api.decide_oauth_consent_v2(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    p_approve boolean, p_code_hash bytea,
    OUT decision_status text, OUT decision_client uuid, OUT decision_redirect_uri text, OUT decision_state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'decide_oauth_consent_v2 exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR p_approve IS NULL
       OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 OR octet_length(p_session_hash) IS DISTINCT FROM 32
       OR p_approve <> (p_code_hash IS NOT NULL) OR octet_length(p_code_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em decide_oauth_consent_v2' USING ERRCODE = '22023';
    END IF;

    SELECT c.decision_status, c.decision_client, c.decision_redirect_uri, c.decision_state
      INTO decision_status, decision_client, decision_redirect_uri, decision_state
      FROM idp_api.decide_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                             p_approve, p_code_hash, true) AS c;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.set_client_refresh(uuid, uuid, uuid, uuid, boolean, bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.prepare_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.decide_oauth_consent_core(uuid, uuid, bytea, bytea, bytea, boolean, bytea, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.prepare_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.set_client_refresh(uuid, uuid, uuid, uuid, boolean, bigint, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
