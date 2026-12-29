-- V018: resgate do código de autorização (OAuth-06 e OAuth-07 parciais, RES-11 parcial). Exige o bootstrap da API.
-- Sem rota, assinador, token ou refresh. Reexecutada junto com as anteriores. O EXECUTE do runtime é da matriz
-- (test/fixtures/grants.sql). Código e verifier não chegam ao banco: só o SHA-256 do código e o S256 derivado no
-- processo.

-- Um resgate por consentimento. issuance_id identifica a emissão (jti). revoked_at registra a repetição válida do
-- código; nenhum token é guardado.
CREATE TABLE IF NOT EXISTS public.oauth_redemptions (
    intent_id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    issuance_id UUID NOT NULL DEFAULT gen_random_uuid(),
    redeemed_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT oauth_redemptions_consent_fk FOREIGN KEY (intent_id) REFERENCES public.oauth_consents (intent_id),
    CONSTRAINT oauth_redemptions_intent_fk
        FOREIGN KEY (realm_id, intent_id) REFERENCES public.oauth_intents (realm_id, id),
    CONSTRAINT oauth_redemptions_issuance_unique UNIQUE (issuance_id)
);

-- O que o resgate lê a mais do que a V017 já concedia, e o necessário na tabela nova.
GRANT SELECT (nonce, code_challenge) ON public.oauth_intents TO idp_api_owner;
GRANT SELECT (intent_id, realm_id, user_id, session_hash, access_mark, scope_mark, code_hash, code_expires_at)
    ON public.oauth_consents TO idp_api_owner;
GRANT SELECT (intent_id, issuance_id, revoked_at), INSERT (intent_id, realm_id, redeemed_at), UPDATE (revoked_at)
    ON public.oauth_redemptions TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Interna, sem EXECUTE para o serviço, comum ao resgate e à listagem de concessões (V019): o que sustentou a decisão
-- ainda sustenta o consentimento. Sessão dela, titular, realm, cadastro, acesso e escopos; não olha o prazo do código
-- nem o resgate. Quem chama já tomou a trava do realm, salvo a introspecção (V024): ela a lê sem essa trava, num
-- retrato REPEATABLE READ READ ONLY aberto depois da verificação do token pelo Nimbus, decide sobre o que estava
-- confirmado nesse retrato e não escreve.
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
           -- A sessão da decisão, ainda vigente, do mesmo titular ativo.
           AND EXISTS (SELECT 1 FROM public.realm_sessions s
                         JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
                        WHERE s.realm_id = p_realm AND s.token_hash = k.session_hash
                          AND s.user_id = k.user_id AND s.idle_expires_at > p_now
                          AND s.absolute_expires_at > p_now AND u.active)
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

-- Troca o código uma única vez. redemption_status: 'ok', 'invalid_grant' ou 'invalid_target'; só 'ok' traz os dados
-- de assinatura. A prova de uso é realm, código, cliente, redirect_uri e PKCE: divergência é invalid_grant, sem
-- efeito. Com a prova correta, código já trocado grava a revogação daquele resgate, mesmo vencido e com qualquer
-- resource, e devolve 'invalid_grant' sem lançar: o chamador confirma a transação. resource só restringe o destino:
-- diferente da audiência autorizada é invalid_target apenas no primeiro uso elegível, sem consumir. A trava do realm
-- fica com a transação; o resgate só vale depois do commit.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code(
    p_realm uuid, p_client uuid, p_redirect_uri text, p_code_hash bytea, p_code_challenge text, p_resource text,
    OUT redemption_status text, OUT redemption_intent uuid, OUT redemption_issuance uuid,
    OUT redemption_issued_at timestamptz, OUT redemption_subject uuid, OUT redemption_client uuid,
    OUT redemption_audience text, OUT redemption_scopes text[], OUT redemption_openid boolean,
    OUT redemption_nonce text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
    v_grant record;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'redeem_oauth_code exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_client IS NULL OR p_redirect_uri IS NULL OR p_code_challenge IS NULL
       OR octet_length(p_code_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em redeem_oauth_code' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();
    redemption_status := 'invalid_grant';

    SELECT o.id, o.openid, o.nonce, o.scopes, a.audience_uri, k.user_id, k.code_expires_at
      INTO v_grant
      FROM public.oauth_consents k
      JOIN public.oauth_intents o ON o.realm_id = k.realm_id AND o.id = k.intent_id
      JOIN public.api_resources a ON a.realm_id = o.realm_id AND a.id = o.resource_id
     WHERE k.realm_id = p_realm AND k.code_hash = p_code_hash AND o.client_id = p_client
       AND o.redirect_uri = p_redirect_uri AND o.code_challenge = p_code_challenge;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- Repetição: recusa sempre; só a primeira escreve a revogação.
    IF EXISTS (SELECT 1 FROM public.oauth_redemptions r WHERE r.intent_id = v_grant.id) THEN
        UPDATE public.oauth_redemptions r SET revoked_at = v_now
         WHERE r.intent_id = v_grant.id AND r.revoked_at IS NULL;
        RETURN;
    END IF;

    IF v_grant.code_expires_at <= v_now
       OR NOT idp_api.oauth_grant_eligible(p_realm, v_grant.id, v_now) THEN
        RETURN;
    END IF;

    -- Só um primeiro uso elegível chega aqui: o alvo errado não consome.
    IF p_resource <> v_grant.audience_uri THEN
        redemption_status := 'invalid_target';
        RETURN;
    END IF;

    INSERT INTO public.oauth_redemptions (intent_id, realm_id, redeemed_at)
    VALUES (v_grant.id, p_realm, v_now)
    RETURNING issuance_id INTO redemption_issuance;

    redemption_status := 'ok';
    redemption_intent := v_grant.id;
    redemption_issued_at := v_now;
    redemption_subject := v_grant.user_id;
    redemption_client := p_client;
    redemption_audience := v_grant.audience_uri;
    redemption_scopes := v_grant.scopes;
    redemption_openid := v_grant.openid;
    redemption_nonce := v_grant.nonce;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.oauth_grant_eligible(uuid, uuid, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL da tabela nova, por tabela e coluna: além do dono, só o dono da API e só o que está acima, sem repasse.
-- Nenhum serviço a acessa. Pega privilégio por default do migrador. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_table oid := 'public.oauth_redemptions'::regclass;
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
        SELECT 'oauth_redemptions com outro dono' FROM pg_class c WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_redemptions%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(r.rolname = 'idp_api_owner' AND NOT g.grantable AND CASE g.privilege
                   WHEN 'SELECT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'issuance_id', 'revoked_at',
                                                                       -- V019: a listagem a lê.
                                                                       'redeemed_at'])
                   WHEN 'INSERT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'realm_id', 'redeemed_at'])
                   WHEN 'UPDATE' THEN g.column_name::text = 'revoked_at'
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V018: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
