-- V030: controles de autenticação do pedido OIDC (OAuth-02 a OAuth-06, RES-05 a RES-07): prompt, max_age e acr_values
-- da intenção e o vínculo da autenticação nova a ela. Exige a V021 e o bootstrap da
-- API. Reexecutada junto com as anteriores: repõe as quatro entradas de preparação e decisão que V017 e V021 recriam.
-- O EXECUTE do runtime é da matriz (test/fixtures/grants.sql). Cookie, prova e sessão chegam só como digest.

-- Uma linha só para o pedido que trouxe algum controle. Sem UPDATE no que veio do pedido; só a tentativa de login e o
-- vínculo mudam. acr_values é a preferência do cliente, na ordem recebida: nada aqui a comprova.
CREATE TABLE IF NOT EXISTS public.oauth_intent_controls (
    intent_id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    prompt TEXT[],
    max_age INTEGER,
    acr_values TEXT[],
    -- Com prompt=login, select_account ou max_age=0, só a sessão criada para este pedido o atende.
    fresh_required BOOLEAN GENERATED ALWAYS AS (
        COALESCE(max_age = 0, false) OR COALESCE(prompt && ARRAY['login', 'select_account']::text[], false)) STORED,
    -- A tentativa de login vigente e, depois do último fator, o digest da sessão que ela criou.
    attempt_id UUID,
    session_hash BYTEA,
    -- O pedido vencido é apagado por open_oauth_intent; os controles saem junto.
    CONSTRAINT oauth_intent_controls_intent_fk
        FOREIGN KEY (realm_id, intent_id) REFERENCES public.oauth_intents (realm_id, id) ON DELETE CASCADE,
    -- Piso para SQL fora da borda. prompt=none não abre intenção.
    CONSTRAINT oauth_intent_controls_check CHECK (
        (prompt IS NULL OR (cardinality(prompt) >= 1 AND prompt <@ ARRAY['login', 'consent', 'select_account']::text[]))
        AND (max_age IS NULL OR max_age >= 0)
        AND (session_hash IS NULL OR octet_length(session_hash) = 32))
);

GRANT SELECT (intent_id, realm_id, fresh_required, max_age, attempt_id, session_hash),
      INSERT (intent_id, realm_id, prompt, max_age, acr_values),
      UPDATE (attempt_id, session_hash)
    ON public.oauth_intent_controls TO idp_api_owner;
-- max_age conta do login: a linha da sessão nasce nele e created_at não muda com o uso.
GRANT SELECT (created_at) ON public.realm_sessions TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Interna, sem EXECUTE para o serviço. Falso quando o pedido exige uma autenticação que a sessão apresentada não é:
-- outra que não a vinculada a ele, ou mais antiga que um max_age positivo. Pedido sem controles, ou que não casa com
-- realm e cookie, passa: quem decide são as regras de sempre. Quem chama já tomou a trava do realm, e o relógio é
-- lido depois dela.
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
$function$;

-- open_oauth_intent, da V017, e na mesma transação os controles do pedido aceito.
CREATE OR REPLACE FUNCTION idp_api.open_oauth_intent_v2(
    p_realm uuid, p_application uuid, p_client uuid, p_resource uuid, p_redirect_uri text, p_state text,
    p_openid boolean, p_nonce text, p_code_challenge text, p_scopes text[], p_cookie_hash bytea, p_prompt text[],
    p_max_age integer, p_acr_values text[],
    OUT intent_status text, OUT intent_id uuid, OUT intent_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_constraint text;
BEGIN
    SELECT o.intent_status, o.intent_id, o.intent_expires_at
      INTO intent_status, intent_id, intent_expires_at
      FROM idp_api.open_oauth_intent(p_realm, p_application, p_client, p_resource, p_redirect_uri, p_state, p_openid,
                                     p_nonce, p_code_challenge, p_scopes, p_cookie_hash) AS o;
    IF intent_status <> 'ok' THEN
        RETURN;
    END IF;
    BEGIN
        INSERT INTO public.oauth_intent_controls (intent_id, realm_id, prompt, max_age, acr_values)
        VALUES (intent_id, p_realm, p_prompt, p_max_age, p_acr_values);
    -- O DETAIL da violação citaria os valores da linha.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'open_oauth_intent_v2: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
END
$function$;

-- consume_oauth_login_proof, da V017, e na mesma transição a reserva da tentativa deste login, que supera qualquer
-- anterior do pedido. login_attempt é NULL quando o pedido não exige autenticação própria.
CREATE OR REPLACE FUNCTION idp_api.consume_oauth_login_attempt(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea,
    OUT login_consumed boolean, OUT login_attempt uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    -- Confere isolamento e argumentos e toma a trava do realm.
    login_consumed := idp_api.consume_oauth_login_proof(p_realm, p_intent, p_cookie_hash, p_proof_hash);
    IF login_consumed THEN
        UPDATE public.oauth_intent_controls c SET attempt_id = gen_random_uuid()
         WHERE c.realm_id = p_realm AND c.intent_id = p_intent AND c.fresh_required
        RETURNING c.attempt_id INTO login_attempt;
    END IF;
END
$function$;

-- Depois do último fator, na transação que cria a sessão: vincula o digest dela ao pedido só se a tentativa ainda é a
-- vigente, o pedido e o cookie valem, o prazo não venceu e o cadastro o sustenta. A tentativa vale uma vez. Falso
-- manda o chamador desfazer a sessão.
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
                                                   o.redirect_uri, o.scopes) IS NOT NULL);
    RETURN FOUND;
END
$function$;

-- Entrada do verificador para o login com segundo fator de um pedido que exige autenticação própria: publica a sessão
-- forte (V029) e a vincula ao pedido, com o mesmo realm e o mesmo digest. Falso quando a publicação recusa ou o
-- vínculo falha; nesse caso o sinal IDP01 desfaz a subtransação, e com ela a sessão e o passo. Só esse sinal é
-- tratado: qualquer outro erro sobe. Isolamento e argumentos são conferidos pelas duas funções chamadas.
CREATE OR REPLACE FUNCTION idp_api.publish_bound_mfa_session(
    p_realm uuid, p_user uuid, p_credential uuid, p_step bigint, p_auth_epoch bigint, p_session_epoch bigint,
    p_token_hash bytea, p_intent uuid, p_cookie_hash bytea, p_attempt uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF NOT idp_api.publish_mfa_session(p_realm, p_user, p_credential, p_step, p_auth_epoch, p_session_epoch,
                                       p_token_hash) THEN
        RETURN false;
    END IF;
    IF NOT idp_api.bind_oauth_login_session(p_realm, p_intent, p_cookie_hash, p_attempt, p_token_hash) THEN
        RAISE EXCEPTION USING ERRCODE = 'IDP01';
    END IF;
    RETURN true;
EXCEPTION WHEN SQLSTATE 'IDP01' THEN
    RETURN false;
END
$function$;

-- prompt=none, com pedido e destino já conferidos pela borda: não abre intenção, não gasta prova e não toca a sessão.
-- 'unavailable', 'login_required', 'access_denied' ou 'consent_required': nenhuma aprovação anterior é reaproveitada.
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
    SELECT s.user_id, s.created_at INTO v_session
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
     WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active;
    -- Sessão antes do acesso: sem autenticação suficiente nada se diz sobre a conta.
    IF NOT FOUND OR p_max_age = 0 OR v_session.created_at < v_now - make_interval(secs => p_max_age) THEN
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

-- As quatro entradas da V017 e da V021, com a mesma assinatura e os mesmos núcleos. A única diferença: antes deles,
-- já sob a trava do realm, a sessão apresentada precisa atender os controles do pedido. Na preparação a recusa é
-- 'session_invalid', que leva ao login, e o que o GET grava na intenção não muda o vínculo.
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

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF p_session_hash IS NOT NULL
       AND NOT idp_api.oauth_authentication_current(p_realm, p_intent, p_cookie_hash, p_session_hash) THEN
        intent_status := 'session_invalid';
        RETURN;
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

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF p_session_hash IS NOT NULL
       AND NOT idp_api.oauth_authentication_current(p_realm, p_intent, p_cookie_hash, p_session_hash) THEN
        intent_status := 'session_invalid';
        RETURN;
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

    -- Trava retida até o fim da transação do chamador: a idade é comparada depois dela.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT idp_api.oauth_authentication_current(p_realm, p_intent, p_cookie_hash, p_session_hash) THEN
        decision_status := 'session_invalid';
        RETURN;
    END IF;

    SELECT c.decision_status, c.decision_client, c.decision_redirect_uri, c.decision_state
      INTO decision_status, decision_client, decision_redirect_uri, decision_state
      FROM idp_api.decide_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                             p_approve, p_code_hash, false) AS c;
END
$function$;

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

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT idp_api.oauth_authentication_current(p_realm, p_intent, p_cookie_hash, p_session_hash) THEN
        decision_status := 'session_invalid';
        RETURN;
    END IF;

    SELECT c.decision_status, c.decision_client, c.decision_redirect_uri, c.decision_state
      INTO decision_status, decision_client, decision_redirect_uri, decision_state
      FROM idp_api.decide_oauth_consent_core(p_realm, p_intent, p_cookie_hash, p_proof_hash, p_session_hash,
                                             p_approve, p_code_hash, true) AS c;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.oauth_authentication_current(uuid, uuid, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.open_oauth_intent_v2(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea, text[],
                                 integer, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.consume_oauth_login_attempt(uuid, uuid, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.publish_bound_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL da tabela nova, por tabela e coluna: além do dono, só o dono da API e só o que está acima, sem repasse.
-- Nenhum serviço a acessa. Pega privilégio por default do migrador. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_table oid := 'public.oauth_intent_controls'::regclass;
    v_found text;
BEGIN
    WITH granted(column_name, grantee, privilege, grantable) AS (
        SELECT NULL::name, a.grantee, a.privilege_type, a.is_grantable
          FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid = v_table
        UNION ALL
        SELECT t.attname, a.grantee, a.privilege_type, a.is_grantable
          FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE t.attrelid = v_table
    ),
    problems(item) AS (
        SELECT 'oauth_intent_controls com outro dono' FROM pg_class c WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_intent_controls%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(r.rolname = 'idp_api_owner' AND NOT g.grantable AND CASE g.privilege
                   WHEN 'SELECT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'realm_id', 'fresh_required',
                                                                       'max_age', 'attempt_id', 'session_hash'])
                   WHEN 'INSERT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'realm_id', 'prompt', 'max_age',
                                                                       'acr_values'])
                   WHEN 'UPDATE' THEN g.column_name::text = ANY (ARRAY['attempt_id', 'session_hash'])
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V030: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;

-- Resgate do código com a evidência de autenticação para o ID token (2.1.6; OAuth-06, OAuth-07, SES-05, RES-11).
-- Trecho a incorporar no fim da V030. Exige a V022 e a V029 (realm_sessions.mfa_credential_id). Reexecutável pelo
-- migrate. O EXECUTE do runtime é da matriz (test/fixtures/grants.sql). É o corte do resgate legado: daqui em diante
-- a V4 é a única entrada de resgate do runtime, e V1, V2 e V3 ficam só com o dono.

GRANT SELECT (created_at, mfa_credential_id) ON public.realm_sessions TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Compõe o resgate sem repetir as validações dele: a V2 ou, com p_refresh_hash, a V3. Só com 'ok' e openid devolve, na
-- mesma chamada, os fatos da sessão do consentimento, buscados pelos identificadores que a chamada interna acabou de
-- devolver: não há leitura avulsa da evidência. Sem o vínculo exato o comando lança, e o resgate e a geração zero são
-- desfeitos com ele: o código não é consumido e nada volta. created_at é o instante gravado na sessão quando ela foi
-- aberta, que o toque não altera; o fator e a sessão não saem daqui.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code_v4(
    p_realm uuid, p_client uuid, p_secret_hash bytea, p_redirect_uri text, p_code_hash bytea, p_code_challenge text,
    p_resource text, p_refresh_hash bytea,
    OUT redemption_status text, OUT redemption_intent uuid, OUT redemption_issuance uuid,
    OUT redemption_issued_at timestamptz, OUT redemption_subject uuid, OUT redemption_client uuid,
    OUT redemption_audience text, OUT redemption_scopes text[], OUT redemption_openid boolean,
    OUT redemption_nonce text, OUT refresh_created boolean,
    OUT redemption_auth_time timestamptz, OUT redemption_second_factor boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF p_refresh_hash IS NULL THEN
        refresh_created := false;
        SELECT r.redemption_status, r.redemption_intent, r.redemption_issuance, r.redemption_issued_at,
               r.redemption_subject, r.redemption_client, r.redemption_audience, r.redemption_scopes,
               r.redemption_openid, r.redemption_nonce
          INTO redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, redemption_subject,
               redemption_client, redemption_audience, redemption_scopes, redemption_openid, redemption_nonce
          FROM idp_api.redeem_oauth_code_v2(p_realm, p_client, p_secret_hash, p_redirect_uri, p_code_hash,
                                            p_code_challenge, p_resource) AS r;
    ELSE
        SELECT r.redemption_status, r.redemption_intent, r.redemption_issuance, r.redemption_issued_at,
               r.redemption_subject, r.redemption_client, r.redemption_audience, r.redemption_scopes,
               r.redemption_openid, r.redemption_nonce, r.refresh_created
          INTO redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, redemption_subject,
               redemption_client, redemption_audience, redemption_scopes, redemption_openid, redemption_nonce,
               refresh_created
          FROM idp_api.redeem_oauth_code_v3(p_realm, p_client, p_secret_hash, p_redirect_uri, p_code_hash,
                                            p_code_challenge, p_resource, p_refresh_hash) AS r;
    END IF;

    IF redemption_status = 'ok' AND redemption_openid THEN
        SELECT s.created_at, s.mfa_credential_id IS NOT NULL
          INTO redemption_auth_time, redemption_second_factor
          FROM public.oauth_redemptions g
          JOIN public.oauth_consents k ON k.intent_id = g.intent_id
          JOIN public.realm_sessions s
            ON s.realm_id = k.realm_id AND s.user_id = k.user_id AND s.token_hash = k.session_hash
         WHERE g.intent_id = redemption_intent AND g.issuance_id = redemption_issuance AND g.revoked_at IS NULL
           AND k.realm_id = p_realm AND k.user_id = redemption_subject
           -- Coerência, não identidade: a autenticação não pode ser posterior à emissão.
           AND s.created_at <= redemption_issued_at;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'redeem_oauth_code_v4: evidência de autenticação indisponível' USING ERRCODE = '55000';
        END IF;
    END IF;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea) FROM PUBLIC;

-- Retira, na mesma transação que instala a V4, o EXECUTE que a matriz anterior deu ao login configurado. Como dono
-- das funções: o migrador não ganha privilégio. Login ausente, inclusive o padrão, não é erro. Concessão que sobrar, a
-- outro papel ou a PUBLIC, é recusada pela conferência final da fronteira e desfaz o migrate inteiro.
DO $cut$
DECLARE
    v_runtime text := COALESCE(NULLIF(pg_catalog.current_setting('idp.runtime_login', true), ''), 'idp_runtime');
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_runtime) THEN
        EXECUTE pg_catalog.format(
            'REVOKE EXECUTE ON FUNCTION '
            'idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text), '
            'idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text), '
            'idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea) '
            'FROM %I', v_runtime);
    END IF;
END
$cut$;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
