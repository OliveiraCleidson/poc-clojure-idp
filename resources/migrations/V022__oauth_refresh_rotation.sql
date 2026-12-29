-- V022: emissão e rotação de refresh token (OAuth-09 e OAuth-10, parciais). Exige o bootstrap da API. Reexecutada
-- junto com as anteriores. O EXECUTE do runtime é da matriz (test/fixtures/grants.sql). Segredo do cliente e refresh
-- token não chegam ao banco: só o SHA-256 de cada um.

-- Primeira instalação é a ausência de toda a estrutura própria, e só ela exige o corte: nenhum vínculo com o refresh
-- ligado, também o de realm inativo ou cliente suspenso, para que consentimento anterior a esta migração nunca gere
-- refresh. Havendo qualquer parte, a reaplicação confere a definição antes de substituir qualquer coisa, sob trava da
-- tabela que fica até o commit, e recusa a parcial ou divergente sem recriar nada. Não compara corpo de função nem
-- recusa objeto a mais. Funções por nome e argumentos no catálogo: resolver o nome exigiria USAGE no schema.
DO $$
DECLARE
    v_table oid := to_regclass('public.oauth_refresh_generations');
    v_index oid := to_regclass('public.oauth_refresh_generations_live_unique');
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_functions integer;
    v_found text;
BEGIN
    -- Cada comando lê o catálogo de novo, inclusive o confirmado durante a espera da trava.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'V022: a instalação e a reaplicação exigem READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    SELECT count(*) INTO v_functions
      FROM pg_proc p
     WHERE p.pronamespace = to_regnamespace('idp_api')
       AND (p.proname::text, oidvectortypes(p.proargtypes)) IN
           (('oauth_refresh_policy', 'uuid, uuid'),
            ('redeem_oauth_code_v3', 'uuid, uuid, bytea, text, bytea, text, text, bytea'),
            ('rotate_oauth_refresh', 'uuid, uuid, bytea, bytea, bytea, text, text[], uuid'));

    IF v_table IS NULL AND v_index IS NULL AND v_functions = 0 THEN
        -- Antes da consulta, em comando próprio: espera quem está inserindo versão e barra novas até o commit.
        LOCK TABLE public.client_scope_sets IN SHARE ROW EXCLUSIVE MODE;
        IF EXISTS (SELECT 1
                     FROM (SELECT DISTINCT ON (s.realm_id, s.application_id, s.client_id, s.resource_id)
                                  s.refresh_enabled
                             FROM public.client_scope_sets s
                            ORDER BY s.realm_id, s.application_id, s.client_id, s.resource_id, s.id DESC) AS latest
                    WHERE latest.refresh_enabled) THEN
            RAISE EXCEPTION 'V022: há vínculo com refresh ligado; desligue todos antes da primeira instalação'
                USING ERRCODE = '55000';
        END IF;
        RETURN;
    END IF;

    IF v_table IS NULL THEN
        RAISE EXCEPTION 'V022: instalação parcial: tabela de gerações ausente' USING ERRCODE = '55000';
    END IF;
    IF v_functions <> 3 THEN
        RAISE EXCEPTION 'V022: instalação parcial: % de 3 funções', v_functions USING ERRCODE = '55000';
    END IF;
    -- Antes da trava: sobre outro tipo de relação ou outro dono ela falharia com outro erro.
    IF NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = v_table AND c.relkind = 'r' AND c.relowner = v_owner) THEN
        RAISE EXCEPTION 'V022: estrutura divergente: relação não é tabela do dono esperado' USING ERRCODE = '55000';
    END IF;
    -- Barra DDL e escrita na tabela até o commit; leitura segue.
    LOCK TABLE public.oauth_refresh_generations IN SHARE ROW EXCLUSIVE MODE;
    v_table := to_regclass('public.oauth_refresh_generations');
    v_index := to_regclass('public.oauth_refresh_generations_live_unique');

    WITH expected_columns(name, type, required) AS (
        VALUES ('intent_id', 'uuid'::regtype, true), ('generation', 'bigint', true), ('digest', 'bytea', true),
               ('issuance_id', 'uuid', false), ('issued_at', 'timestamptz', false), ('used_at', 'timestamptz', false),
               ('reused_at', 'timestamptz', false), ('reuse_correlation', 'uuid', false)
    ),
    expected_keys(name, type, columns) AS (
        VALUES ('oauth_refresh_generations_pkey', 'p', ARRAY['intent_id', 'generation']),
               ('oauth_refresh_generations_digest_unique', 'u', ARRAY['digest']),
               ('oauth_refresh_generations_issuance_unique', 'u', ARRAY['issuance_id'])
    ),
    expected_checks(name, expression) AS (
        VALUES ('oauth_refresh_generations_digest_check', '(octet_length(digest) = 32)'),
               ('oauth_refresh_generations_generation_check', '(generation >= 0)'),
               ('oauth_refresh_generations_issuance_check', '((generation = 0) = (issuance_id IS NULL))'),
               ('oauth_refresh_generations_issued_check', '((generation = 0) = (issued_at IS NULL))'),
               ('oauth_refresh_generations_reuse_check', '((reused_at IS NULL) = (reuse_correlation IS NULL))')
    ),
    problems(item) AS (
        SELECT 'relação não é tabela comum permanente, sem herança'
         WHERE NOT EXISTS (SELECT 1 FROM pg_class c
                            WHERE c.oid = v_table AND c.relkind = 'r' AND c.relpersistence = 'p'
                              AND c.relowner = v_owner
                              AND NOT EXISTS (SELECT 1 FROM pg_inherits h
                                               WHERE h.inhrelid = c.oid OR h.inhparent = c.oid))
        UNION ALL
        -- Sem política, a segurança por linha negaria tudo ao dono da API. A migração recusa e não a desliga.
        SELECT 'segurança por linha habilitada ou forçada'
         WHERE EXISTS (SELECT 1 FROM pg_class c
                        WHERE c.oid = v_table AND (c.relrowsecurity OR c.relforcerowsecurity))
        UNION ALL
        SELECT format('coluna %s divergente', e.name) FROM expected_columns e
         WHERE NOT EXISTS (SELECT 1 FROM pg_attribute a
                            WHERE a.attrelid = v_table AND a.attname = e.name AND NOT a.attisdropped
                              AND a.atttypid = e.type AND a.atttypmod = -1 AND a.attnotnull = e.required
                              AND NOT a.atthasdef AND a.attidentity = '' AND a.attgenerated = '')
        UNION ALL
        SELECT format('restrição %s ausente ou divergente', e.name) FROM expected_keys e
         WHERE NOT EXISTS (SELECT 1 FROM pg_constraint c
                             JOIN pg_index i ON i.indexrelid = c.conindid
                            WHERE c.conrelid = v_table AND c.conname = e.name AND c.contype::text = e.type
                              AND c.convalidated AND NOT c.condeferrable
                              AND c.conkey = ARRAY(SELECT a.attnum
                                                     FROM unnest(e.columns) WITH ORDINALITY AS n(name, position)
                                                     JOIN pg_attribute a ON a.attrelid = v_table AND a.attname = n.name
                                                                        AND NOT a.attisdropped
                                                    ORDER BY n.position)
                              AND i.indrelid = v_table AND i.indisunique AND i.indimmediate AND i.indisvalid
                              AND i.indisready AND i.indislive AND NOT i.indnullsnotdistinct AND i.indpred IS NULL
                              AND i.indexprs IS NULL)
        UNION ALL
        SELECT 'restrição oauth_refresh_generations_redemption_fk ausente ou divergente'
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_constraint c
              WHERE c.conrelid = v_table AND c.conname = 'oauth_refresh_generations_redemption_fk' AND c.contype = 'f'
                AND c.convalidated AND NOT c.condeferrable AND c.confmatchtype = 's' AND c.confupdtype = 'a'
                AND c.confdeltype = 'a' AND c.confrelid = 'public.oauth_redemptions'::regclass
                AND c.conkey = ARRAY[(SELECT a.attnum FROM pg_attribute a
                                       WHERE a.attrelid = v_table AND a.attname = 'intent_id' AND NOT a.attisdropped)]
                AND c.confkey = ARRAY[(SELECT a.attnum FROM pg_attribute a
                                        WHERE a.attrelid = c.confrelid AND a.attname = 'intent_id'
                                          AND NOT a.attisdropped)]
                -- Os gatilhos internos aplicam a chave: desligados, ela não vale.
                AND NOT EXISTS (SELECT 1 FROM pg_trigger t
                                 WHERE t.tgconstraint = c.oid AND t.tgenabled NOT IN ('O', 'A')))
        UNION ALL
        SELECT format('restrição %s ausente ou divergente', e.name) FROM expected_checks e
         WHERE NOT EXISTS (SELECT 1 FROM pg_constraint c
                            WHERE c.conrelid = v_table AND c.conname = e.name AND c.contype = 'c' AND c.convalidated
                              AND pg_get_expr(c.conbin, c.conrelid) = e.expression)
        UNION ALL
        SELECT 'índice oauth_refresh_generations_live_unique ausente ou divergente'
         WHERE NOT EXISTS (SELECT 1 FROM pg_index i
                            WHERE i.indexrelid = v_index AND i.indrelid = v_table AND i.indisunique AND i.indimmediate
                              AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts = 1
                              AND i.indexprs IS NULL
                              AND i.indkey[0] = (SELECT a.attnum FROM pg_attribute a
                                                  WHERE a.attrelid = v_table AND a.attname = 'intent_id'
                                                    AND NOT a.attisdropped)
                              AND pg_get_expr(i.indpred, i.indrelid) = '(used_at IS NULL)')
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V022: estrutura divergente: %', v_found USING ERRCODE = '55000';
    END IF;
END $$;

-- Uma linha por geração da família, cuja raiz é o resgate. A geração zero usa a emissão e o instante da raiz; cada
-- sucessora tem os próprios. Só o SHA-256 do token. Nenhuma linha é apagada pelo serviço. reused_at e a correlação
-- marcam, na geração reapresentada, o reuso que revogou a raiz.
CREATE TABLE IF NOT EXISTS public.oauth_refresh_generations (
    intent_id UUID NOT NULL,
    generation BIGINT NOT NULL,
    digest BYTEA NOT NULL,
    issuance_id UUID,
    issued_at TIMESTAMPTZ,
    used_at TIMESTAMPTZ,
    reused_at TIMESTAMPTZ,
    reuse_correlation UUID,
    CONSTRAINT oauth_refresh_generations_pkey PRIMARY KEY (intent_id, generation),
    CONSTRAINT oauth_refresh_generations_redemption_fk
        FOREIGN KEY (intent_id) REFERENCES public.oauth_redemptions (intent_id),
    CONSTRAINT oauth_refresh_generations_digest_unique UNIQUE (digest),
    CONSTRAINT oauth_refresh_generations_issuance_unique UNIQUE (issuance_id),
    CONSTRAINT oauth_refresh_generations_digest_check CHECK (octet_length(digest) = 32),
    CONSTRAINT oauth_refresh_generations_generation_check CHECK (generation >= 0),
    CONSTRAINT oauth_refresh_generations_issuance_check CHECK ((generation = 0) = (issuance_id IS NULL)),
    CONSTRAINT oauth_refresh_generations_issued_check CHECK ((generation = 0) = (issued_at IS NULL)),
    CONSTRAINT oauth_refresh_generations_reuse_check CHECK ((reused_at IS NULL) = (reuse_correlation IS NULL))
);

-- No máximo uma geração não usada por família, também para escrita fora das funções.
CREATE UNIQUE INDEX IF NOT EXISTS oauth_refresh_generations_live_unique
    ON public.oauth_refresh_generations (intent_id) WHERE used_at IS NULL;

GRANT SELECT (refresh_authorized) ON public.oauth_consents TO idp_api_owner;
GRANT SELECT (intent_id, generation, digest, used_at),
      INSERT (intent_id, generation, digest, issuance_id, issued_at),
      UPDATE (used_at, reused_at, reuse_correlation)
    ON public.oauth_refresh_generations TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- A política que autoriza refresh, na emissão e em cada rotação, sem EXECUTE para o serviço: consentimento aprovado
-- com a tela que a apresentou, cliente confidencial e a versão aprovada ainda a última daquele vínculo, e ligada.
-- Quem chama já tomou a trava do realm.
CREATE OR REPLACE FUNCTION idp_api.oauth_refresh_policy(p_realm uuid, p_intent uuid)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT EXISTS (
        SELECT 1
          FROM public.oauth_consents k
          JOIN public.oauth_intents o ON o.realm_id = k.realm_id AND o.id = k.intent_id
          JOIN public.application_clients c ON c.realm_id = o.realm_id AND c.id = o.client_id
         WHERE k.realm_id = p_realm AND k.intent_id = p_intent AND k.refresh_authorized
           AND c.client_type = 'confidential'
           AND EXISTS (SELECT 1
                         FROM (SELECT s.id, s.refresh_enabled FROM public.client_scope_sets s
                                WHERE s.realm_id = p_realm AND s.application_id = o.application_id
                                  AND s.client_id = o.client_id AND s.resource_id = o.resource_id
                                ORDER BY s.id DESC LIMIT 1) AS latest
                        WHERE latest.id = k.scope_mark AND latest.refresh_enabled))
$function$;

-- redeem_oauth_code_v2, uma vez, e na mesma transação a geração zero quando a política autoriza. refresh_created diz
-- se p_refresh_hash passou a valer; fora disso o chamador descarta o token que gerou. Sem a política, o resgate é o
-- simples da V2. Falha ao gravar a geração aborta o comando inteiro, e o código não é consumido.
CREATE OR REPLACE FUNCTION idp_api.redeem_oauth_code_v3(
    p_realm uuid, p_client uuid, p_secret_hash bytea, p_redirect_uri text, p_code_hash bytea, p_code_challenge text,
    p_resource text, p_refresh_hash bytea,
    OUT redemption_status text, OUT redemption_intent uuid, OUT redemption_issuance uuid,
    OUT redemption_issued_at timestamptz, OUT redemption_subject uuid, OUT redemption_client uuid,
    OUT redemption_audience text, OUT redemption_scopes text[], OUT redemption_openid boolean,
    OUT redemption_nonce text, OUT refresh_created boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_constraint text;
    v_rows integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'redeem_oauth_code_v3 exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_client IS NULL OR p_redirect_uri IS NULL OR p_code_challenge IS NULL
       OR octet_length(p_code_hash) IS DISTINCT FROM 32 OR octet_length(p_secret_hash) <> 32
       OR octet_length(p_refresh_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em redeem_oauth_code_v3' USING ERRCODE = '22023';
    END IF;

    refresh_created := false;
    -- A V2 toma a trava do realm, que fica com a transação.
    SELECT r.redemption_status, r.redemption_intent, r.redemption_issuance, r.redemption_issued_at,
           r.redemption_subject, r.redemption_client, r.redemption_audience, r.redemption_scopes,
           r.redemption_openid, r.redemption_nonce
      INTO redemption_status, redemption_intent, redemption_issuance, redemption_issued_at, redemption_subject,
           redemption_client, redemption_audience, redemption_scopes, redemption_openid, redemption_nonce
      FROM idp_api.redeem_oauth_code_v2(p_realm, p_client, p_secret_hash, p_redirect_uri, p_code_hash,
                                        p_code_challenge, p_resource) AS r;
    IF redemption_status <> 'ok' OR NOT idp_api.oauth_refresh_policy(p_realm, redemption_intent) THEN
        RETURN;
    END IF;

    BEGIN
        INSERT INTO public.oauth_refresh_generations (intent_id, generation, digest)
        VALUES (redemption_intent, 0, p_refresh_hash);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
    -- O DETAIL da violação citaria o digest.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'redeem_oauth_code_v3: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;
    -- Uma escrita dispensada em silêncio, por gatilho ou regra, aborta o comando.
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'redeem_oauth_code_v3: escrita obrigatória sem efeito: geração inicial' USING ERRCODE = '55000';
    END IF;
    refresh_created := true;
END
$function$;

-- Troca o refresh apresentado por um sucessor, para cliente confidencial autenticado. redemption_status, na ordem em
-- que é decidido: 'invalid_client' (antes de o digest ser consultado); 'invalid_grant' para digest desconhecido, de
-- outro cliente ou de outro realm, sem efeito; 'invalid_grant' para geração já usada, que revoga a raiz, mesmo com a
-- concessão já inelegível e com qualquer resource e scope; 'invalid_grant' para concessão que não vale; depois
-- 'invalid_target' e 'invalid_scope', sem consumir; 'ok'. Só 'ok' traz os dados de assinatura, sem nonce. Nenhuma
-- recusa lança: o chamador confirma a transação, ou a revogação se perde. p_resource omitido aceita; presente, é a
-- audiência literal. p_scopes omitido aceita; presente, é o conjunto concedido, com openid se concedido. Não toca
-- sessão.
CREATE OR REPLACE FUNCTION idp_api.rotate_oauth_refresh(
    p_realm uuid, p_client uuid, p_secret_hash bytea, p_presented_hash bytea, p_new_hash bytea, p_resource text,
    p_scopes text[], p_correlation uuid,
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
    v_granted text[];
    v_issuance uuid;
    v_constraint text;
    v_rows integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rotate_oauth_refresh exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_client IS NULL OR p_correlation IS NULL OR octet_length(p_secret_hash) <> 32
       OR octet_length(p_presented_hash) IS DISTINCT FROM 32 OR octet_length(p_new_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'argumento invalido em rotate_oauth_refresh' USING ERRCODE = '22023';
    END IF;

    -- Mesma trava do resgate, da retirada de credencial e da política. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();

    IF NOT EXISTS (
        SELECT 1
          FROM public.application_clients c
          JOIN public.realms r ON r.id = c.realm_id
          JOIN public.oauth_client_credentials k ON k.realm_id = c.realm_id AND k.client_id = c.id
         WHERE c.realm_id = p_realm AND c.id = p_client AND c.client_type = 'confidential' AND r.active
           AND k.secret_hash = p_secret_hash AND k.retired_at IS NULL) THEN
        redemption_status := 'invalid_client';
        RETURN;
    END IF;
    redemption_status := 'invalid_grant';

    SELECT g.intent_id, g.generation, g.used_at, o.openid, o.scopes, a.audience_uri, k.user_id
      INTO v_grant
      FROM public.oauth_refresh_generations g
      JOIN public.oauth_intents o ON o.id = g.intent_id
      JOIN public.oauth_consents k ON k.realm_id = o.realm_id AND k.intent_id = o.id
      JOIN public.api_resources a ON a.realm_id = o.realm_id AND a.id = o.resource_id
     WHERE g.digest = p_presented_hash AND o.realm_id = p_realm AND o.client_id = p_client;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    -- Reuso: recusa sempre; só a primeira revogação efetiva fica registrada na geração.
    IF v_grant.used_at IS NOT NULL THEN
        UPDATE public.oauth_redemptions r SET revoked_at = v_now
         WHERE r.intent_id = v_grant.intent_id AND r.revoked_at IS NULL;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows = 1 THEN
            UPDATE public.oauth_refresh_generations g SET reused_at = v_now, reuse_correlation = p_correlation
             WHERE g.intent_id = v_grant.intent_id AND g.generation = v_grant.generation;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            IF v_rows <> 1 THEN
                RAISE EXCEPTION 'rotate_oauth_refresh: escrita obrigatória sem efeito: anotação do reuso'
                    USING ERRCODE = '55000';
            END IF;
        -- Nenhuma linha só é esperado com a raiz já revogada; ainda vigente, a revogação foi dispensada.
        ELSIF NOT EXISTS (SELECT 1 FROM public.oauth_redemptions r
                           WHERE r.intent_id = v_grant.intent_id AND r.revoked_at IS NOT NULL) THEN
            RAISE EXCEPTION 'rotate_oauth_refresh: escrita obrigatória sem efeito: revogação da raiz'
                USING ERRCODE = '55000';
        END IF;
        RETURN;
    END IF;

    IF EXISTS (SELECT 1 FROM public.oauth_redemptions r
                WHERE r.intent_id = v_grant.intent_id AND r.revoked_at IS NOT NULL)
       OR NOT idp_api.oauth_grant_eligible(p_realm, v_grant.intent_id, v_now)
       OR NOT idp_api.oauth_refresh_policy(p_realm, v_grant.intent_id) THEN
        RETURN;
    END IF;

    IF p_resource <> v_grant.audience_uri THEN
        redemption_status := 'invalid_target';
        RETURN;
    END IF;
    v_granted := CASE WHEN v_grant.openid THEN v_grant.scopes || 'openid'::text ELSE v_grant.scopes END;
    IF NOT (p_scopes @> v_granted AND p_scopes <@ v_granted) THEN
        redemption_status := 'invalid_scope';
        RETURN;
    END IF;

    v_issuance := gen_random_uuid();
    BEGIN
        UPDATE public.oauth_refresh_generations g SET used_at = v_now
         WHERE g.intent_id = v_grant.intent_id AND g.generation = v_grant.generation;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows <> 1 THEN
            RAISE EXCEPTION 'rotate_oauth_refresh: escrita obrigatória sem efeito: marca de uso'
                USING ERRCODE = '55000';
        END IF;
        INSERT INTO public.oauth_refresh_generations (intent_id, generation, digest, issuance_id, issued_at)
        VALUES (v_grant.intent_id, v_grant.generation + 1, p_new_hash, v_issuance, v_now);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows <> 1 THEN
            RAISE EXCEPTION 'rotate_oauth_refresh: escrita obrigatória sem efeito: geração sucessora'
                USING ERRCODE = '55000';
        END IF;
    -- O DETAIL da violação citaria o digest.
    EXCEPTION WHEN integrity_constraint_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        RAISE EXCEPTION 'rotate_oauth_refresh: escrita recusada por %', v_constraint USING ERRCODE = SQLSTATE;
    END;

    redemption_status := 'ok';
    redemption_intent := v_grant.intent_id;
    redemption_issuance := v_issuance;
    redemption_issued_at := v_now;
    redemption_subject := v_grant.user_id;
    redemption_client := p_client;
    redemption_audience := v_grant.audience_uri;
    redemption_scopes := v_grant.scopes;
    redemption_openid := v_grant.openid;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.oauth_refresh_policy(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION
    idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- Dono e ACL das gerações, por tabela e coluna: além do dono, só o dono da API e só o que está acima e, da V024, a
-- leitura de issuance_id e issued_at, sem repasse. Nenhum serviço a acessa. Pega privilégio por default do migrador.
-- Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_table oid := 'public.oauth_refresh_generations'::regclass;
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
        SELECT 'oauth_refresh_generations com outro dono' FROM pg_class c
         WHERE c.oid = v_table AND c.relowner <> v_owner
        UNION ALL
        SELECT format('oauth_refresh_generations%s %s para %s', '.' || g.column_name, g.privilege,
                      COALESCE(r.rolname, 'PUBLIC'))
          FROM granted g LEFT JOIN pg_roles r ON r.oid = g.grantee
         WHERE g.grantee <> v_owner
           AND NOT COALESCE(r.rolname = 'idp_api_owner' AND NOT g.grantable AND CASE g.privilege
                   WHEN 'SELECT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'generation', 'digest',
                                                                       'used_at', 'issuance_id', 'issued_at'])
                   WHEN 'INSERT' THEN g.column_name::text = ANY (ARRAY['intent_id', 'generation', 'digest',
                                                                       'issuance_id', 'issued_at'])
                   WHEN 'UPDATE' THEN g.column_name::text = ANY (ARRAY['used_at', 'reused_at', 'reuse_correlation'])
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V022: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
