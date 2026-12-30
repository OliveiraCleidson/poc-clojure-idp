-- V017: intenção de autorização, consentimento e digest do código (RES-05 a RES-07, OAuth-04 a OAuth-06). Exige o
-- bootstrap da API. Sem rota, login, geração de código, token ou troca. Reexecutada junto com as anteriores.
-- O EXECUTE do runtime é da matriz (test/fixtures/grants.sql). Cookie, prova, sessão e código chegam só como digest.

-- Os parâmetros do pedido não mudam: o dono da API não tem UPDATE neles. Etapa, prova e decisão mudam. Sem FK para
-- a sessão: logout apaga a linha dela sem esperar nem falhar.
CREATE TABLE IF NOT EXISTS public.oauth_intents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    client_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    redirect_uri TEXT NOT NULL,
    state TEXT NOT NULL,
    openid BOOLEAN NOT NULL,
    nonce TEXT,
    code_challenge TEXT NOT NULL,
    scopes TEXT[] NOT NULL,
    cookie_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    step TEXT,
    proof_hash BYTEA,
    session_hash BYTEA,
    user_id UUID,
    decision TEXT,
    decided_at TIMESTAMPTZ,
    CONSTRAINT oauth_intents_client_fk
        FOREIGN KEY (realm_id, application_id, client_id)
        REFERENCES public.application_clients (realm_id, application_id, id),
    CONSTRAINT oauth_intents_resource_fk
        FOREIGN KEY (realm_id, resource_id) REFERENCES public.api_resources (realm_id, id),
    CONSTRAINT oauth_intents_user_fk FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id),
    CONSTRAINT oauth_intents_realm_id_id_unique UNIQUE (realm_id, id),
    CONSTRAINT oauth_intents_cookie_unique UNIQUE (cookie_hash),
    -- Piso para SQL fora da borda, nos mesmos limites dela. A regex do PostgreSQL não repete além de 255.
    CONSTRAINT oauth_intents_request_check CHECK (
        octet_length(redirect_uri) BETWEEN 1 AND 2048
        -- state e nonce: ASCII visível ou espaço, não só espaços; os das pontas ficam.
        AND state !~ '[^ -~]' AND state ~ '[^ ]' AND length(state) <= 1024
        -- Uma só intenção para OIDC e OAuth simples: nonce obrigatório no primeiro e ausente no segundo.
        AND openid = (nonce IS NOT NULL)
        AND (nonce IS NULL OR (nonce !~ '[^ -~]' AND nonce ~ '[^ ]' AND length(nonce) <= 512))
        -- S256: 32 bytes em base64url canônico, o último caractere com os dois bits baixos em zero.
        AND code_challenge ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
        AND cardinality(scopes) >= 1 AND array_position(scopes, NULL) IS NULL),
    CONSTRAINT oauth_intents_hash_check CHECK (
        octet_length(cookie_hash) = 32
        AND (proof_hash IS NULL OR octet_length(proof_hash) = 32)
        AND (session_hash IS NULL OR octet_length(session_hash) = 32)),
    CONSTRAINT oauth_intents_deadline_check CHECK (
        expires_at > created_at AND expires_at <= created_at + interval '5 minutes'),
    -- IS NOT DISTINCT FROM: com a etapa nula a comparação comum daria NULL e o CHECK passaria.
    CONSTRAINT oauth_intents_step_check CHECK (
        (step IS NULL OR step IN ('login', 'consent'))
        AND (step IS NULL) = (proof_hash IS NULL)
        AND (step IS NOT DISTINCT FROM 'consent') = (session_hash IS NOT NULL)
        AND (session_hash IS NULL) = (user_id IS NULL)),
    CONSTRAINT oauth_intents_decision_check CHECK (
        (decision IS NULL) = (decided_at IS NULL)
        AND (decision IS NULL OR (decision IN ('approved', 'denied') AND step IS NULL)))
);

-- Pedidos abertos e vencidos de um realm; os decididos saem do índice.
CREATE INDEX IF NOT EXISTS oauth_intents_open_idx
    ON public.oauth_intents (realm_id, expires_at) WHERE decision IS NULL;

-- Só recebe INSERT: a aprovação, o que a sustentava e o digest do código. Cliente, API e escopos são os da
-- intenção, que não mudam. As marcas são o evento de acesso (V009) e a versão dos escopos (V015) vigentes na
-- decisão; o digest da sessão fica para a troca exigir que ela ainda valha.
CREATE TABLE IF NOT EXISTS public.oauth_consents (
    intent_id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    session_hash BYTEA NOT NULL,
    access_mark BIGINT NOT NULL,
    scope_mark BIGINT NOT NULL,
    code_hash BYTEA NOT NULL,
    code_expires_at TIMESTAMPTZ NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT oauth_consents_intent_fk
        FOREIGN KEY (realm_id, intent_id) REFERENCES public.oauth_intents (realm_id, id),
    CONSTRAINT oauth_consents_user_fk FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id),
    CONSTRAINT oauth_consents_code_unique UNIQUE (code_hash),
    CONSTRAINT oauth_consents_hash_check CHECK (
        octet_length(session_hash) = 32 AND octet_length(code_hash) = 32),
    CONSTRAINT oauth_consents_deadline_check CHECK (
        code_expires_at > approved_at AND code_expires_at <= approved_at + interval '60 seconds')
);

GRANT SELECT (id, realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, scopes, cookie_hash,
              expires_at, step, proof_hash, session_hash, user_id, decision),
      INSERT (realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, nonce, code_challenge,
              scopes, cookie_hash, created_at, expires_at),
      UPDATE (step, proof_hash, session_hash, user_id, decision, decided_at),
      DELETE
    ON public.oauth_intents TO idp_api_owner;
GRANT INSERT (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at,
              approved_at)
    ON public.oauth_consents TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Interna, sem EXECUTE para o serviço. A versão vigente dos escopos do cliente na API, se o cadastro ainda sustenta
-- o pedido: realm ativo, cliente da aplicação com a mesma redirect_uri texto a texto, API do realm e todos os
-- escopos pedidos na última versão. NULL recusa. Quem chama já tomou a trava do realm.
CREATE OR REPLACE FUNCTION idp_api.oauth_scope_mark(
    p_realm uuid, p_application uuid, p_client uuid, p_resource uuid, p_redirect_uri text, p_scopes text[])
RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT latest.id
      FROM (SELECT s.id
              FROM public.realms r
              JOIN public.application_clients c ON c.realm_id = r.id
              JOIN public.api_resources a ON a.realm_id = r.id
              JOIN public.client_scope_sets s ON s.realm_id = r.id AND s.application_id = c.application_id
                                             AND s.client_id = c.id AND s.resource_id = a.id
             WHERE r.id = p_realm AND r.active AND c.id = p_client AND c.application_id = p_application
               AND c.redirect_uri = p_redirect_uri AND a.id = p_resource
             ORDER BY s.id DESC LIMIT 1) AS latest
     WHERE p_scopes <@ ARRAY(SELECT i.scope FROM public.client_scope_set_items i
                              WHERE i.set_id = latest.id AND i.realm_id = p_realm AND i.resource_id = p_resource)
$function$;

-- Abre a intenção de um pedido já validado pela borda. intent_status: 'ok', 'unavailable' (o cadastro não sustenta
-- o pedido) ou 'limit' (1000 pedidos abertos no realm). Apaga até 100 vencidos sem decisão do realm.
CREATE OR REPLACE FUNCTION idp_api.open_oauth_intent(
    p_realm uuid, p_application uuid, p_client uuid, p_resource uuid, p_redirect_uri text, p_state text,
    p_openid boolean, p_nonce text, p_code_challenge text, p_scopes text[], p_cookie_hash bytea,
    OUT intent_status text, OUT intent_id uuid, OUT intent_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'open_oauth_intent exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_application IS NULL OR p_client IS NULL OR p_resource IS NULL OR p_redirect_uri IS NULL
       OR p_state IS NULL OR p_openid IS NULL OR p_code_challenge IS NULL OR COALESCE(cardinality(p_scopes), 0) = 0
       OR octet_length(p_cookie_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em open_oauth_intent' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de auth/lock-realm!. Cadastro e limite são lidos depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    IF idp_api.oauth_scope_mark(p_realm, p_application, p_client, p_resource, p_redirect_uri, p_scopes) IS NULL THEN
        intent_status := 'unavailable';
        RETURN;
    END IF;

    DELETE FROM public.oauth_intents o
     WHERE o.id IN (SELECT e.id FROM public.oauth_intents e
                     WHERE e.realm_id = p_realm AND e.decision IS NULL AND e.expires_at <= v_now
                     ORDER BY e.expires_at LIMIT 100);
    IF (SELECT count(*) FROM public.oauth_intents o
         WHERE o.realm_id = p_realm AND o.decision IS NULL AND o.expires_at > v_now) >= 1000 THEN
        intent_status := 'limit';
        RETURN;
    END IF;

    intent_expires_at := v_now + interval '5 minutes';
    BEGIN
        INSERT INTO public.oauth_intents
            (realm_id, application_id, client_id, resource_id, redirect_uri, state, openid, nonce, code_challenge,
             scopes, cookie_hash, created_at, expires_at)
        VALUES
            (p_realm, p_application, p_client, p_resource, p_redirect_uri, p_state, p_openid, p_nonce,
             p_code_challenge, p_scopes, p_cookie_hash, v_now, intent_expires_at)
        RETURNING id INTO intent_id;
    -- O DETAIL da violação citaria os valores da linha.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'open_oauth_intent: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    intent_status := 'ok';
END
$function$;

-- Troca a prova da intenção, só dela, e a vincula à etapa: login, sem sessão, ou consentimento, à sessão vigente e
-- ao titular dela. Pedido e cookie precisam ser do mesmo registro: divergindo, nada é lido nem muda.
-- intent_status: 'ok', 'unavailable', 'session_invalid' ou 'access_denied'. Só 'ok' traz os dados de tela.
CREATE OR REPLACE FUNCTION idp_api.prepare_oauth_intent(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    OUT intent_status text, OUT intent_realm_name text, OUT intent_subject_name text,
    OUT intent_application_name text, OUT intent_client uuid, OUT intent_api_name text,
    OUT intent_environment text, OUT intent_audience text, OUT intent_scopes text[], OUT intent_openid boolean,
    OUT intent_redirect_uri text, OUT intent_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_intent record;
    v_user uuid;
    v_subject text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'prepare_oauth_intent exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 OR octet_length(p_session_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em prepare_oauth_intent' USING ERRCODE = '22023';
    END IF;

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
    IF idp_api.oauth_scope_mark(p_realm, v_intent.application_id, v_intent.client_id, v_intent.resource_id,
                                v_intent.redirect_uri, v_intent.scopes) IS NULL THEN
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
    END IF;

    UPDATE public.oauth_intents o
       SET step = CASE WHEN p_session_hash IS NULL THEN 'login' ELSE 'consent' END,
           proof_hash = p_proof_hash, session_hash = p_session_hash, user_id = v_user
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

-- Gasta a prova de login antes da autenticação. Não cria sessão e não estende o prazo: a volta por GET prepara
-- outra prova.
CREATE OR REPLACE FUNCTION idp_api.consume_oauth_login_proof(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'consume_oauth_login_proof exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_intent IS NULL OR octet_length(p_cookie_hash) IS DISTINCT FROM 32
       OR octet_length(p_proof_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em consume_oauth_login_proof' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));

    UPDATE public.oauth_intents o SET step = NULL, proof_hash = NULL
     WHERE o.realm_id = p_realm AND o.id = p_intent AND o.cookie_hash = p_cookie_hash AND o.decision IS NULL
       AND o.expires_at > clock_timestamp() AND o.step = 'login' AND o.proof_hash = p_proof_hash
       AND idp_api.oauth_scope_mark(o.realm_id, o.application_id, o.client_id, o.resource_id, o.redirect_uri,
                                    o.scopes) IS NOT NULL;
    RETURN FOUND;
END
$function$;

-- Decide uma vez. Exige a prova de consentimento, o cookie e a mesma sessão da preparação, ainda vigente; o titular
-- é o gravado nela. A aprovação insere o consentimento com o digest do código na mesma subtransação da decisão.
-- decision_status: 'approved', 'denied', 'session_changed', 'session_invalid', 'access_denied' ou 'unavailable'.
-- Só decisão tomada traz o destino, para o chamador o conferir antes de confirmar a transação.
CREATE OR REPLACE FUNCTION idp_api.decide_oauth_intent(
    p_realm uuid, p_intent uuid, p_cookie_hash bytea, p_proof_hash bytea, p_session_hash bytea,
    p_approve boolean, p_code_hash bytea,
    OUT decision_status text, OUT decision_client uuid, OUT decision_redirect_uri text, OUT decision_state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_intent record;
    v_scope_mark bigint;
    v_access_mark bigint;
    v_constraint text;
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

    -- Trava retida até o fim da transação do chamador. Prazo, sessão, cadastro e acesso são lidos depois dela.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT o.id, o.application_id, o.client_id, o.resource_id, o.redirect_uri, o.state, o.scopes, o.session_hash,
           o.user_id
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

    decision_status := CASE WHEN p_approve THEN 'approved' ELSE 'denied' END;
    BEGIN
        UPDATE public.oauth_intents o
           SET decision = decision_status, decided_at = v_now,
               step = NULL, proof_hash = NULL, session_hash = NULL, user_id = NULL
         WHERE o.id = v_intent.id;
        IF p_approve THEN
            INSERT INTO public.oauth_consents
                (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at,
                 approved_at)
            VALUES
                (v_intent.id, p_realm, v_intent.user_id, p_session_hash, v_access_mark, v_scope_mark, p_code_hash,
                 v_now + interval '60 seconds', v_now);
        END IF;
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'decide_oauth_intent: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    decision_client := v_intent.client_id;
    decision_redirect_uri := v_intent.redirect_uri;
    decision_state := v_intent.state;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.oauth_scope_mark(uuid, uuid, uuid, uuid, text, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACLs das duas tabelas, por tabela e coluna: além do dono, só o dono da API e só o que está acima, sem
-- repasse. Nenhum serviço as acessa. Pega privilégio por default do migrador. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_found text;
BEGIN
    WITH objects(relation, deletable, selectable, insertable, updatable) AS (
        VALUES
            ('public.oauth_intents'::regclass, true,
             ARRAY['id', 'realm_id', 'application_id', 'client_id', 'resource_id', 'redirect_uri', 'state', 'openid',
                   'scopes', 'cookie_hash', 'expires_at', 'step', 'proof_hash', 'session_hash', 'user_id', 'decision',
                   -- V018: o resgate as lê.
                   'nonce', 'code_challenge',
                   -- V021: a aprovação a compara.
                   'presented_scope_mark',
                   -- V035: o dono da API a lê.
                   'mfa_invalidation_event_id'],
             ARRAY['realm_id', 'application_id', 'client_id', 'resource_id', 'redirect_uri', 'state', 'openid',
                   'nonce', 'code_challenge', 'scopes', 'cookie_hash', 'created_at', 'expires_at'],
             ARRAY['step', 'proof_hash', 'session_hash', 'user_id', 'decision', 'decided_at', 'presented_scope_mark']),
            ('public.oauth_consents'::regclass, false,
             ARRAY['intent_id', 'realm_id', 'user_id', 'session_hash', 'access_mark', 'scope_mark', 'code_hash',
                   'code_expires_at',
                   -- V022: a política do refresh a lê.
                   'refresh_authorized'],
             ARRAY['intent_id', 'realm_id', 'user_id', 'session_hash', 'access_mark', 'scope_mark', 'code_hash',
                   'code_expires_at', 'approved_at', 'refresh_authorized'],
             ARRAY[]::text[])
    ),
    granted(relation, column_name, grantee, privilege, grantable) AS (
        SELECT o.relation, NULL::name, a.grantee, a.privilege_type, a.is_grantable
          FROM objects o JOIN pg_class c ON c.oid = o.relation CROSS JOIN LATERAL aclexplode(c.relacl) a
        UNION ALL
        SELECT o.relation, t.attname, a.grantee, a.privilege_type, a.is_grantable
          FROM objects o JOIN pg_attribute t ON t.attrelid = o.relation CROSS JOIN LATERAL aclexplode(t.attacl) a
    ),
    problems(item) AS (
        SELECT format('%s com outro dono', o.relation) FROM objects o JOIN pg_class c ON c.oid = o.relation
         WHERE c.relowner <> v_owner
        UNION ALL
        SELECT format('%s%s %s para %s', g.relation, '.' || g.column_name, g.privilege, COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g JOIN objects o ON o.relation = g.relation LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(r.rolname = 'idp_api_owner' AND NOT g.grantable AND CASE
                   WHEN g.column_name IS NULL THEN g.privilege = 'DELETE' AND o.deletable
                   WHEN g.privilege = 'SELECT' THEN g.column_name::text = ANY (o.selectable)
                   WHEN g.privilege = 'INSERT' THEN g.column_name::text = ANY (o.insertable)
                   WHEN g.privilege = 'UPDATE' THEN g.column_name::text = ANY (o.updatable)
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V017: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
