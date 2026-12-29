-- V020: cliente confidencial e as suas credenciais; sem refresh, introspecção ou client credentials (M2M). Exige o
-- bootstrap da API. Reexecutada junto com as anteriores. O EXECUTE do runtime é da matriz (test/fixtures/grants.sql);
-- o do operador, daqui. O segredo não chega ao banco: só o SHA-256 dele.

-- Todo cliente já gravado é público, e o cadastro que omite a coluna também.
ALTER TABLE public.application_clients ADD COLUMN IF NOT EXISTS client_type TEXT NOT NULL DEFAULT 'public';
-- Gravada só pela manutenção, no recuo do servidor (docs/oauth-confidencial.md).
ALTER TABLE public.application_clients ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_clients'::regclass
                   AND conname = 'application_clients_type_check') THEN
        ALTER TABLE public.application_clients ADD CONSTRAINT application_clients_type_check
            CHECK (client_type IN ('public', 'confidential'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_clients'::regclass
                   AND conname = 'application_clients_suspension_check') THEN
        ALTER TABLE public.application_clients ADD CONSTRAINT application_clients_suspension_check
            CHECK (suspended_at IS NULL OR client_type = 'confidential');
    END IF;
END $$;

-- Uma linha por credencial, nunca apagada pelo serviço. Ator, login e correlação da criação e da retirada.
CREATE TABLE IF NOT EXISTS public.oauth_client_credentials (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    client_id UUID NOT NULL,
    slot SMALLINT NOT NULL,
    secret_hash BYTEA NOT NULL,
    actor_role TEXT NOT NULL,
    connection_role TEXT NOT NULL,
    correlation UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    retired_actor_role TEXT,
    retired_connection_role TEXT,
    retire_correlation UUID,
    CONSTRAINT oauth_client_credentials_client_fk
        FOREIGN KEY (realm_id, application_id, client_id)
        REFERENCES public.application_clients (realm_id, application_id, id),
    CONSTRAINT oauth_client_credentials_slot_check CHECK (slot IN (1, 2)),
    CONSTRAINT oauth_client_credentials_hash_check CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT oauth_client_credentials_retirement_check CHECK (
        (retired_at IS NULL) = (retired_actor_role IS NULL)
        AND (retired_at IS NULL) = (retired_connection_role IS NULL)
        AND (retired_at IS NULL) = (retire_correlation IS NULL))
);

-- No máximo duas vigentes por cliente, também para escrita fora das funções.
CREATE UNIQUE INDEX IF NOT EXISTS oauth_client_credentials_active_unique
    ON public.oauth_client_credentials (client_id, slot) WHERE retired_at IS NULL;

-- Tipo do cliente e retirada são definitivos, inclusive para SQL de manutenção.
CREATE OR REPLACE FUNCTION public.refuse_final_change() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION 'alteração recusada: % é definitivo', TG_ARGV[0] USING ERRCODE = '55000';
END
$function$;
REVOKE ALL ON FUNCTION public.refuse_final_change() FROM PUBLIC;

CREATE OR REPLACE TRIGGER application_clients_type_is_final
    BEFORE UPDATE ON public.application_clients
    FOR EACH ROW WHEN (OLD.client_type IS DISTINCT FROM NEW.client_type)
    EXECUTE FUNCTION public.refuse_final_change('o tipo do cliente');
CREATE OR REPLACE TRIGGER oauth_client_credentials_retirement_is_final
    BEFORE UPDATE ON public.oauth_client_credentials
    FOR EACH ROW WHEN (OLD.retired_at IS NOT NULL)
    EXECUTE FUNCTION public.refuse_final_change('a retirada da credencial');

GRANT INSERT (client_type) ON public.application_clients TO idp_operator;
GRANT SELECT (client_type, suspended_at) ON public.application_clients TO idp_api_owner;
GRANT SELECT (id, realm_id, application_id, client_id, slot, secret_hash, retired_at),
      INSERT (id, realm_id, application_id, client_id, slot, secret_hash, actor_role, connection_role, correlation,
              created_at),
      UPDATE (retired_at, retired_actor_role, retired_connection_role, retire_correlation)
    ON public.oauth_client_credentials TO idp_api_owner;
-- O operador lê o cadastro da credencial, nunca o verificador, e só escreve pelas funções.
GRANT SELECT (id, realm_id, application_id, client_id, slot, actor_role, connection_role, correlation, created_at,
              retired_at, retired_actor_role, retired_connection_role, retire_correlation)
    ON public.oauth_client_credentials TO idp_operator;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- A da V017, mais a suspensão: cliente suspenso não sustenta pedido, decisão, primeiro uso de código nem listagem,
-- qualquer que seja o escopo. Público não pode ser suspenso (application_clients_suspension_check).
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
               AND c.redirect_uri = p_redirect_uri AND a.id = p_resource AND c.suspended_at IS NULL
             ORDER BY s.id DESC LIMIT 1) AS latest
     WHERE p_scopes <@ ARRAY(SELECT i.scope FROM public.client_scope_set_items i
                              WHERE i.set_id = latest.id AND i.realm_id = p_realm AND i.resource_id = p_resource)
$function$;

-- Núcleo do resgate, comum às duas entradas e sem EXECUTE para o serviço. Quem chama já conferiu o cliente e tomou a
-- trava do realm. As regras são as da V018.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code_core(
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

-- A assinatura da V018, agora só para cliente comprovadamente público. Confidencial, ausente ou de outro realm
-- responde como código inválido, sem efeito, nem sobre uma repetição.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code(
    p_realm uuid, p_client uuid, p_redirect_uri text, p_code_hash bytea, p_code_challenge text, p_resource text,
    OUT redemption_status text, OUT redemption_intent uuid, OUT redemption_issuance uuid,
    OUT redemption_issued_at timestamptz, OUT redemption_subject uuid, OUT redemption_client uuid,
    OUT redemption_audience text, OUT redemption_scopes text[], OUT redemption_openid boolean,
    OUT redemption_nonce text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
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
    IF NOT EXISTS (SELECT 1 FROM public.application_clients c
                    WHERE c.realm_id = p_realm AND c.id = p_client AND c.client_type = 'public') THEN
        redemption_status := 'invalid_grant';
        RETURN;
    END IF;

    SELECT r.redemption_status, r.redemption_intent, r.redemption_issuance, r.redemption_issued_at,
           r.redemption_subject, r.redemption_client, r.redemption_audience, r.redemption_scopes,
           r.redemption_openid, r.redemption_nonce
      INTO redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, redemption_subject,
           redemption_client, redemption_audience, redemption_scopes, redemption_openid, redemption_nonce
      FROM idp_api.redeem_oauth_code_core(p_realm, p_client, p_redirect_uri, p_code_hash, p_code_challenge,
                                          p_resource) AS r;
END
$function$;

-- A entrada do servidor novo. Verificador nulo é pedido sem autenticação e só serve a cliente comprovadamente público;
-- presente, exige cliente confidencial de realm ativo com aquela credencial vigente. Qualquer outro caso responde
-- 'invalid_client', sem distinguir o motivo, antes de o código ser consultado e sem efeito. Depois, as regras da V018.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code_v2(
    p_realm uuid, p_client uuid, p_secret_hash bytea, p_redirect_uri text, p_code_hash bytea, p_code_challenge text,
    p_resource text,
    OUT redemption_status text, OUT redemption_intent uuid, OUT redemption_issuance uuid,
    OUT redemption_issued_at timestamptz, OUT redemption_subject uuid, OUT redemption_client uuid,
    OUT redemption_audience text, OUT redemption_scopes text[], OUT redemption_openid boolean,
    OUT redemption_nonce text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'redeem_oauth_code_v2 exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    -- O verificador pode ser nulo; presente com outro tamanho é defeito do chamador.
    IF p_realm IS NULL OR p_client IS NULL OR p_redirect_uri IS NULL OR p_code_challenge IS NULL
       OR octet_length(p_code_hash) IS DISTINCT FROM 32 OR octet_length(p_secret_hash) <> 32 THEN
        RAISE EXCEPTION 'argumento invalido em redeem_oauth_code_v2' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava da retirada: credencial retirada antes daqui já não vale.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    IF NOT EXISTS (
        SELECT 1 FROM public.application_clients c
         WHERE c.realm_id = p_realm AND c.id = p_client
           AND CASE c.client_type
                   WHEN 'public' THEN p_secret_hash IS NULL
                   WHEN 'confidential' THEN EXISTS (
                       SELECT 1 FROM public.oauth_client_credentials k
                         JOIN public.realms r ON r.id = k.realm_id
                        WHERE k.realm_id = c.realm_id AND k.client_id = c.id AND r.active
                          AND k.secret_hash = p_secret_hash AND k.retired_at IS NULL)
               END) THEN
        redemption_status := 'invalid_client';
        RETURN;
    END IF;

    SELECT r.redemption_status, r.redemption_intent, r.redemption_issuance, r.redemption_issued_at,
           r.redemption_subject, r.redemption_client, r.redemption_audience, r.redemption_scopes,
           r.redemption_openid, r.redemption_nonce
      INTO redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, redemption_subject,
           redemption_client, redemption_audience, redemption_scopes, redemption_openid, redemption_nonce
      FROM idp_api.redeem_oauth_code_core(p_realm, p_client, p_redirect_uri, p_code_hash, p_code_challenge,
                                          p_resource) AS r;
END
$function$;

-- Acrescenta uma credencial a um cliente confidencial de realm ativo: 'ok', 'limit' (já há duas vigentes) ou
-- 'not_found' (cliente ausente, público ou de outro realm; realm inativo).
CREATE OR REPLACE FUNCTION idp_api.add_oauth_client_credential(
    p_realm uuid, p_client uuid, p_credential uuid, p_secret_hash bytea, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_application uuid;
    v_slot smallint;
    v_invoker text;
    v_constraint text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'add_oauth_client_credential exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_client IS NULL OR p_credential IS NULL OR p_correlation IS NULL
       OR octet_length(p_secret_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em add_oauth_client_credential' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    SELECT c.application_id INTO v_application
      FROM public.application_clients c
      JOIN public.realms r ON r.id = c.realm_id
     WHERE c.realm_id = p_realm AND c.id = p_client AND c.client_type = 'confidential' AND r.active;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    SELECT free.slot INTO v_slot
      FROM (VALUES (1::smallint), (2::smallint)) AS free(slot)
     WHERE NOT EXISTS (SELECT 1 FROM public.oauth_client_credentials k
                        WHERE k.client_id = p_client AND k.slot = free.slot AND k.retired_at IS NULL)
     ORDER BY free.slot LIMIT 1;
    IF NOT FOUND THEN
        RETURN 'limit';
    END IF;

    -- current_user é o dono da função; o ator SQL é o papel assumido pelo chamador ou o login.
    v_invoker := CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
    BEGIN
        INSERT INTO public.oauth_client_credentials
            (id, realm_id, application_id, client_id, slot, secret_hash, actor_role, connection_role, correlation,
             created_at)
        VALUES
            (p_credential, p_realm, v_application, p_client, v_slot, p_secret_hash, v_invoker, session_user,
             p_correlation, clock_timestamp());
    -- O DETAIL da violação citaria o verificador.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'add_oauth_client_credential: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    RETURN 'ok';
END
$function$;

-- Retira uma credencial, inclusive em realm inativo: 'ok', 'unchanged' (já retirada; a primeira retirada fica) ou
-- 'not_found' (ausente, de outro cliente ou de outro realm). Não há caminho para reativar.
CREATE OR REPLACE FUNCTION idp_api.retire_oauth_client_credential(
    p_realm uuid, p_client uuid, p_credential uuid, p_correlation uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_invoker text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'retire_oauth_client_credential exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_client IS NULL OR p_credential IS NULL OR p_correlation IS NULL THEN
        RAISE EXCEPTION 'argumento invalido em retire_oauth_client_credential' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava do resgate: a retirada e a troca não se cruzam.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_invoker := CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
    UPDATE public.oauth_client_credentials k
       SET retired_at = clock_timestamp(), retired_actor_role = v_invoker, retired_connection_role = session_user,
           retire_correlation = p_correlation
     WHERE k.realm_id = p_realm AND k.client_id = p_client AND k.id = p_credential AND k.retired_at IS NULL;
    IF FOUND THEN
        RETURN 'ok';
    END IF;
    IF EXISTS (SELECT 1 FROM public.oauth_client_credentials k
                WHERE k.realm_id = p_realm AND k.client_id = p_client AND k.id = p_credential) THEN
        RETURN 'unchanged';
    END IF;
    RETURN 'not_found';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.redeem_oauth_code_core(uuid, uuid, text, bytea, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.add_oauth_client_credential(uuid, uuid, uuid, bytea, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_api.retire_oauth_client_credential(uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.add_oauth_client_credential(uuid, uuid, uuid, bytea, uuid) TO idp_operator;
GRANT EXECUTE ON FUNCTION idp_api.retire_oauth_client_credential(uuid, uuid, uuid, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL da credencial, por tabela e coluna: além do dono, só o dono da API e o operador, no que está acima, sem
-- repasse. Pega privilégio por default do migrador. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_table oid := 'public.oauth_client_credentials'::regclass;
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
        SELECT 'oauth_client_credentials com outro dono' FROM pg_class c
         WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_client_credentials%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(NOT g.grantable AND CASE
                   WHEN r.rolname = 'idp_operator' THEN g.privilege = 'SELECT' AND g.column_name <> 'secret_hash'
                   -- PUBLIC não tem nome.
                   WHEN r.rolname IS DISTINCT FROM 'idp_api_owner' THEN false
                   WHEN g.privilege = 'SELECT' THEN g.column_name::text = ANY (ARRAY['id', 'realm_id',
                       'application_id', 'client_id', 'slot', 'secret_hash', 'retired_at'])
                   WHEN g.privilege = 'INSERT' THEN g.column_name::text = ANY (ARRAY['id', 'realm_id',
                       'application_id', 'client_id', 'slot', 'secret_hash', 'actor_role', 'connection_role',
                       'correlation', 'created_at'])
                   WHEN g.privilege = 'UPDATE' THEN g.column_name::text = ANY (ARRAY['retired_at',
                       'retired_actor_role', 'retired_connection_role', 'retire_correlation'])
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V020: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
