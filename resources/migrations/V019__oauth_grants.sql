-- V019: concessões OAuth do titular, listar e revogar (RES-08, RES-09 e parte de OAuth-12). Exige o bootstrap da
-- API. A concessão é o resgate (V018), uma por realm e intent_id, e só oauth_redemptions.revoked_at diz se foi
-- revogada. Sem refresh ou introspecção. Reexecutada junto com as anteriores. O EXECUTE do runtime é da matriz
-- (test/fixtures/grants.sql). A sessão chega só como digest.

-- Auditoria do pedido de revogação do titular: uma linha por concessão, no primeiro pedido dele. changed=false quando
-- ela já estava revogada por repetição do código, e a marca anterior fica. Não decide nada.
CREATE TABLE IF NOT EXISTS public.oauth_grant_revocations (
    intent_id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    reason TEXT NOT NULL,
    changed BOOLEAN NOT NULL,
    correlation UUID NOT NULL,
    connection_role TEXT NOT NULL DEFAULT session_user,
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT oauth_grant_revocations_redemption_fk
        FOREIGN KEY (intent_id) REFERENCES public.oauth_redemptions (intent_id),
    CONSTRAINT oauth_grant_revocations_intent_fk
        FOREIGN KEY (realm_id, intent_id) REFERENCES public.oauth_intents (realm_id, id),
    CONSTRAINT oauth_grant_revocations_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id),
    CONSTRAINT oauth_grant_revocations_reason_check CHECK (reason = 'owner_request')
);

-- A listagem parte dos consentimentos do titular.
CREATE INDEX IF NOT EXISTS oauth_consents_owner_idx ON public.oauth_consents (realm_id, user_id);

GRANT SELECT (redeemed_at) ON public.oauth_redemptions TO idp_api_owner;
GRANT INSERT (intent_id, realm_id, user_id, reason, changed, correlation, occurred_at)
    ON public.oauth_grant_revocations TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Concessões vigentes do titular da sessão, de qualquer sessão dele: resgate sem revogação cuja decisão ainda vale
-- (oauth_grant_eligible). Sessão que não vale devolve uma linha só, 'session_invalid', sem dados; senão, uma linha
-- 'ok' por concessão, e nenhuma quando não há.
CREATE OR REPLACE FUNCTION idp_api.list_oauth_grants(p_realm uuid, p_session_hash bytea)
RETURNS TABLE (list_status text, grant_id uuid, client_id uuid, application_id uuid, application_name text,
               resource_key text, environment text, audience_uri text, scopes text[], openid boolean,
               granted_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_user uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'list_oauth_grants exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR octet_length(p_session_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em list_oauth_grants' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de auth/lock-realm!. Sessão e concessões são lidas depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT s.user_id INTO v_user
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active AND r.active;
    IF NOT FOUND THEN
        list_status := 'session_invalid';
        RETURN NEXT;
        RETURN;
    END IF;

    RETURN QUERY
    SELECT 'ok'::text, o.id, o.client_id, o.application_id, app.name, a.resource_key, a.environment,
           a.audience_uri, o.scopes, o.openid, g.redeemed_at
      FROM public.oauth_consents k
      JOIN public.oauth_redemptions g ON g.intent_id = k.intent_id
      JOIN public.oauth_intents o ON o.realm_id = k.realm_id AND o.id = k.intent_id
      JOIN public.applications app ON app.realm_id = o.realm_id AND app.id = o.application_id
      JOIN public.api_resources a ON a.realm_id = o.realm_id AND a.id = o.resource_id
     WHERE k.realm_id = p_realm AND k.user_id = v_user AND g.revoked_at IS NULL
       AND idp_api.oauth_grant_eligible(p_realm, k.intent_id, v_now)
     ORDER BY g.redeemed_at DESC, o.id;
END
$function$;

-- Revoga uma concessão do titular da sessão, vigente ou não. 'ok' também quando já revogada, e a marca anterior fica;
-- 'not_found' para a de outro titular, de outro realm ou inexistente, sem distinguir; 'session_invalid' quando a
-- sessão não vale depois da espera. Só marca o resgate: login, sessões, acesso (V009) e outras concessões ficam.
CREATE OR REPLACE FUNCTION idp_api.revoke_oauth_grant(
    p_realm uuid, p_session_hash bytea, p_grant uuid, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_user uuid;
    v_changed boolean;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'revoke_oauth_grant exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_grant IS NULL OR p_correlation IS NULL
       OR octet_length(p_session_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em revoke_oauth_grant' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava do resgate: a revogação e a repetição do código não se cruzam.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    SELECT s.user_id INTO v_user
      FROM public.realm_sessions s
      JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
      JOIN public.realms r ON r.id = s.realm_id
     WHERE s.realm_id = p_realm AND s.token_hash = p_session_hash
       AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now AND u.active AND r.active;
    IF NOT FOUND THEN
        RETURN 'session_invalid';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.oauth_consents k
                     JOIN public.oauth_redemptions g ON g.intent_id = k.intent_id
                    WHERE k.realm_id = p_realm AND k.user_id = v_user AND k.intent_id = p_grant) THEN
        RETURN 'not_found';
    END IF;

    BEGIN
        UPDATE public.oauth_redemptions g SET revoked_at = v_now WHERE g.intent_id = p_grant AND g.revoked_at IS NULL;
        v_changed := FOUND;
        -- Sem alvo no ON CONFLICT: o dono não tem SELECT na auditoria.
        INSERT INTO public.oauth_grant_revocations
            (intent_id, realm_id, user_id, reason, changed, correlation, occurred_at)
        VALUES (p_grant, p_realm, v_user, 'owner_request', v_changed, p_correlation, v_now)
        ON CONFLICT DO NOTHING;
    -- O DETAIL da violação citaria os valores da linha.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'revoke_oauth_grant: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    RETURN 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.list_oauth_grants(uuid, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL da auditoria, por tabela e coluna: além do dono, só o dono da API e só a inserção acima, sem repasse.
-- Nenhum serviço a acessa. Pega privilégio por default do migrador. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_table oid := 'public.oauth_grant_revocations'::regclass;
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
        SELECT 'oauth_grant_revocations com outro dono' FROM pg_class c WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_grant_revocations%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(r.rolname = 'idp_api_owner' AND NOT g.grantable AND g.privilege = 'INSERT'
                            AND g.column_name::text = ANY (ARRAY['intent_id', 'realm_id', 'user_id', 'reason',
                                                                 'changed', 'correlation', 'occurred_at']), false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V019: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
