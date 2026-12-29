-- V024: leitura de decisões para introspecção local, sem endpoint ou consulta de token nesta migração.
-- A chamada pública exige REPEATABLE READ READ ONLY; o adaptador valida a exposição de parâmetros.

GRANT SELECT (secret_hash) ON public.oauth_introspection_credentials TO idp_api_owner;
GRANT SELECT (issuance_id, issued_at) ON public.oauth_refresh_generations TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.authenticate_oauth_resource(p_realm uuid, p_resource uuid, p_secret_hash bytea)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_audience text;
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'authenticate_oauth_resource exige primário' USING ERRCODE = '55000';
    END IF;
    SELECT a.audience_uri INTO v_audience
      FROM public.realms r
      JOIN public.api_resources a ON a.realm_id = r.id AND a.id = p_resource
      JOIN public.oauth_introspection_credentials c
        ON c.realm_id = a.realm_id AND c.resource_id = a.id AND c.secret_hash = p_secret_hash
     WHERE r.id = p_realm AND r.active AND c.retired_at IS NULL
       AND octet_length(p_secret_hash) = 32
     LIMIT 1;
    RETURN v_audience;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.authenticate_oauth_resource(uuid, uuid, bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION idp_api.introspect_oauth_access(
    p_realm uuid, p_resource uuid, p_secret_hash bytea, p_kind text, p_issuance uuid)
RETURNS TABLE (decision_status text, decision_subject uuid, decision_client uuid, decision_audience text,
               decision_scopes text[], decision_issued_at timestamptz, decided_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_audience text;
    v_now timestamptz;
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'introspect_oauth_access exige primário' USING ERRCODE = '55000';
    END IF;
    IF current_setting('transaction_isolation') <> 'repeatable read'
       OR current_setting('transaction_read_only') <> 'on' THEN
        RAISE EXCEPTION 'introspect_oauth_access exige REPEATABLE READ READ ONLY' USING ERRCODE = '25000';
    END IF;
    v_now := clock_timestamp();
    v_audience := idp_api.authenticate_oauth_resource(p_realm, p_resource, p_secret_hash);
    IF v_audience IS NULL THEN
        decision_status := 'invalid_client';
        decided_at := v_now;
        RETURN NEXT;
        RETURN;
    END IF;

    decision_status := 'inactive';
    decided_at := v_now;
    IF p_kind = 'code' AND p_issuance IS NOT NULL THEN
        RETURN QUERY
        SELECT 'candidate'::text, k.user_id, o.client_id, v_audience, o.scopes, g.redeemed_at, v_now
          FROM public.oauth_redemptions g
          JOIN public.oauth_consents k ON k.intent_id = g.intent_id
          JOIN public.oauth_intents o ON o.id = g.intent_id
         WHERE k.realm_id = p_realm AND o.realm_id = p_realm
           AND g.issuance_id = p_issuance AND g.revoked_at IS NULL
           AND o.resource_id = p_resource AND idp_api.oauth_grant_eligible(p_realm, o.id, v_now);
        IF FOUND THEN RETURN; END IF;
    ELSIF p_kind = 'refresh' AND p_issuance IS NOT NULL THEN
        RETURN QUERY
        SELECT 'candidate'::text, k.user_id, o.client_id, v_audience, o.scopes, g.issued_at, v_now
          FROM public.oauth_refresh_generations g
          JOIN public.oauth_redemptions d ON d.intent_id = g.intent_id AND d.revoked_at IS NULL
          JOIN public.oauth_consents k ON k.intent_id = d.intent_id
          JOIN public.oauth_intents o ON o.id = d.intent_id
         WHERE k.realm_id = p_realm AND o.realm_id = p_realm
           AND g.issuance_id = p_issuance AND g.generation > 0
           AND o.resource_id = p_resource AND idp_api.oauth_grant_eligible(p_realm, o.id, v_now);
        IF FOUND THEN RETURN; END IF;
    END IF;
    RETURN NEXT;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.introspect_oauth_access(uuid, uuid, bytea, text, uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
