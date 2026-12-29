-- V025: reserva da instância UserInfo de cada realm, guardas do perfil dela e a leitura da decisão (OAuth-13). Sem
-- rota nem anúncio na descoberta. Exige o bootstrap da API. Reexecutada junto com as anteriores. O EXECUTE do runtime
-- é da matriz (test/fixtures/grants.sql). Não concede nada em tabela.
--
-- Reservados: o par (resource_key, environment) = ('idp-userinfo', 'internal') e a audiência lógica
-- https://userinfo.invalid/realms/<uuid do realm>, um só com o outro. A audiência não é acessada na rede.

-- Primeira instalação é a ausência das três funções e dos cinco gatilhos. Ela recusa registro anterior no espaço
-- reservado, mesmo idêntico ao que se cadastraria. Havendo qualquer um deles, a reaplicação só confere estrutura,
-- corpo, atributos, gatilhos, dados e, no fim, a permissão: não cria, não substitui e não revoga nada, para não
-- mascarar deriva nem sobrescrever alteração alheia. Mudar uma função daqui exige outra migração. As travas barram
-- escrita até o commit; leitura segue.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.api_resources'::regclass);
    v_api_owner oid := to_regrole('idp_api_owner');
    v_reserved text := '^https://userinfo\.invalid/realms/'
        '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
    v_first boolean;
    v_found text;
BEGIN
    -- Cada comando lê de novo, inclusive o confirmado durante a espera das travas.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'V025: a instalação e a reaplicação exigem READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    LOCK TABLE public.api_resources, public.api_resource_scopes, public.client_scope_sets,
        public.oauth_introspection_credentials, public.oauth_intents, public.oauth_consents,
        public.oauth_refresh_generations IN SHARE ROW EXCLUSIVE MODE;

    v_first := NOT EXISTS (
        SELECT 1 FROM pg_proc p
         WHERE (p.pronamespace = 'public'::regnamespace
                AND p.proname IN ('guard_userinfo_resource', 'guard_userinfo_dependency'))
            OR (p.pronamespace = to_regnamespace('idp_api') AND p.proname = 'read_oauth_userinfo'))
        AND NOT EXISTS (
        SELECT 1 FROM pg_trigger t
          JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND t.tgname IN ('api_resources_userinfo_guard', 'api_resource_scopes_userinfo_guard',
                              'client_scope_sets_userinfo_guard', 'oauth_introspection_credentials_userinfo_guard',
                              'oauth_intents_userinfo_guard'));
    PERFORM set_config('poc_idp.v025_first', v_first::text, true);

    IF v_first THEN
        IF EXISTS (SELECT 1 FROM public.api_resources a
                    WHERE (a.resource_key = 'idp-userinfo' AND a.environment = 'internal')
                       OR a.audience_uri ~ v_reserved) THEN
            RAISE EXCEPTION 'V025: cadastro anterior ocupa a reserva do UserInfo' USING ERRCODE = '55000';
        END IF;
        RETURN;
    END IF;

    WITH expected_functions(space, name, args, body, definer, owner, result, set_returning, estimate) AS (
        VALUES ('public', 'guard_userinfo_resource', '', '6780dfed6aec1c4694eedd49f30cfc5c', false, v_owner,
                'trigger'::regtype, false, 0),
               ('public', 'guard_userinfo_dependency', '', '43a81bb0700a7b4824a4279bf7cf1500', false, v_owner,
                'trigger'::regtype, false, 0),
               ('idp_api', 'read_oauth_userinfo', 'uuid, uuid, uuid, uuid', 'b5d44b62411c85132a716ce7d9fc8a00', true,
                v_api_owner, 'record'::regtype, true, 1000)
    ),
    expected_triggers(relation, name, routine, kind) AS (
        VALUES ('public.api_resources'::regclass, 'api_resources_userinfo_guard', 'guard_userinfo_resource', 23),
               ('public.api_resource_scopes', 'api_resource_scopes_userinfo_guard', 'guard_userinfo_dependency', 7),
               ('public.client_scope_sets', 'client_scope_sets_userinfo_guard', 'guard_userinfo_dependency', 7),
               ('public.oauth_introspection_credentials', 'oauth_introspection_credentials_userinfo_guard',
                'guard_userinfo_dependency', 7),
               ('public.oauth_intents', 'oauth_intents_userinfo_guard', 'guard_userinfo_dependency', 7)
    ),
    userinfo(realm_id, resource_id) AS (
        SELECT a.realm_id, a.id FROM public.api_resources a
         WHERE a.resource_key = 'idp-userinfo' AND a.environment = 'internal'
    ),
    problems(item) AS (
        SELECT format('função %s ausente ou divergente', e.name) FROM expected_functions e
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_proc p
               JOIN pg_language l ON l.oid = p.prolang
              WHERE p.pronamespace = to_regnamespace(e.space) AND p.proname = e.name
                AND oidvectortypes(p.proargtypes) = e.args AND p.proowner = e.owner AND l.lanname = 'plpgsql'
                AND p.prosecdef = e.definer AND p.provolatile = 'v' AND NOT p.proisstrict AND NOT p.proleakproof
                AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp'] AND md5(p.prosrc) = e.body
                AND p.prorettype = e.result AND p.proretset = e.set_returning AND p.prokind = 'f'
                AND p.proparallel = 'u' AND p.procost = 100 AND p.prorows = e.estimate AND p.prosupport::oid = 0
                AND p.pronargdefaults = 0 AND p.proargdefaults IS NULL AND p.provariadic = 0
                AND p.probin IS NULL AND p.prosqlbody IS NULL AND p.protrftypes IS NULL)
        UNION ALL
        SELECT format('função %s sobrecarregada', e.name) FROM expected_functions e
         WHERE (SELECT count(*) FROM pg_proc p
                 WHERE p.pronamespace = to_regnamespace(e.space) AND p.proname = e.name) > 1
        UNION ALL
        SELECT 'colunas de read_oauth_userinfo divergentes'
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_proc p
              WHERE p.pronamespace = to_regnamespace('idp_api') AND p.proname = 'read_oauth_userinfo'
                AND p.proargnames = ARRAY['p_realm', 'p_issuance', 'p_subject', 'p_client', 'issued_at', 'decided_at']
                AND p.proargmodes = ARRAY['i', 'i', 'i', 'i', 't', 't']::"char"[]
                AND p.proallargtypes = ARRAY['uuid', 'uuid', 'uuid', 'uuid', 'timestamptz',
                                             'timestamptz']::regtype[]::oid[])
        UNION ALL
        SELECT format('gatilho %s ausente ou divergente', e.name) FROM expected_triggers e
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_trigger t
               JOIN pg_proc p ON p.oid = t.tgfoid
              WHERE t.tgrelid = e.relation AND t.tgname = e.name AND p.pronamespace = 'public'::regnamespace
                AND p.proname = e.routine AND t.tgtype = e.kind AND t.tgenabled = 'O' AND t.tgqual IS NULL
                AND NOT t.tgisinternal AND t.tgattr::text = '' AND t.tgnargs = 0 AND t.tgconstraint = 0)
        UNION ALL
        -- Homônimo noutra tabela de public, ou qualquer gatilho a mais que chame uma das guardas.
        SELECT 'gatilho a mais com nome ou função da V025'
         WHERE EXISTS (
             SELECT 1 FROM pg_trigger t
               JOIN pg_class c ON c.oid = t.tgrelid
               JOIN pg_proc p ON p.oid = t.tgfoid
               LEFT JOIN expected_triggers e ON e.relation = t.tgrelid AND e.name = t.tgname
              WHERE e.name IS NULL
                AND ((p.pronamespace = 'public'::regnamespace
                      AND p.proname IN ('guard_userinfo_resource', 'guard_userinfo_dependency'))
                     OR (c.relnamespace = 'public'::regnamespace
                         AND t.tgname IN (SELECT x.name FROM expected_triggers x))))
        UNION ALL
        SELECT 'cadastro fora da reserva do UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.api_resources a
                        WHERE (a.resource_key = 'idp-userinfo' AND a.environment = 'internal')
                              <> (a.audience_uri = 'https://userinfo.invalid/realms/' || a.realm_id::text)
                           OR (a.audience_uri ~ v_reserved
                               AND a.audience_uri <> 'https://userinfo.invalid/realms/' || a.realm_id::text))
        UNION ALL
        SELECT 'escopo incompatível na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.api_resource_scopes s JOIN userinfo r USING (realm_id, resource_id)
                        WHERE s.scope <> 'userinfo:read')
        UNION ALL
        SELECT 'renovação habilitada na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.client_scope_sets s JOIN userinfo r USING (realm_id, resource_id)
                        WHERE s.refresh_enabled)
        UNION ALL
        SELECT 'credencial de introspecção na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.oauth_introspection_credentials c
                         JOIN userinfo r USING (realm_id, resource_id))
        UNION ALL
        SELECT 'intenção incompatível na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.oauth_intents o JOIN userinfo r USING (realm_id, resource_id)
                        WHERE NOT o.openid OR o.nonce IS NULL
                           OR o.scopes IS DISTINCT FROM ARRAY['userinfo:read']::text[])
        UNION ALL
        SELECT 'consentimento com renovação na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.oauth_consents k
                         JOIN public.oauth_intents o ON o.id = k.intent_id
                         JOIN userinfo r ON r.realm_id = o.realm_id AND r.resource_id = o.resource_id
                        WHERE k.refresh_authorized)
        UNION ALL
        SELECT 'geração de refresh na instância UserInfo'
         WHERE EXISTS (SELECT 1 FROM public.oauth_refresh_generations g
                         JOIN public.oauth_intents o ON o.id = g.intent_id
                         JOIN userinfo r ON r.realm_id = o.realm_id AND r.resource_id = o.resource_id)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V025: estrutura ou dados divergentes: %', v_found USING ERRCODE = '55000';
    END IF;
END $$;

-- Criação só na primeira instalação, sem OR REPLACE: objeto que já exista aborta a migração.
DO $install$
BEGIN
IF current_setting('poc_idp.v025_first')::boolean THEN

-- Os gatilhos rodam com os privilégios de quem escreve: o operador e o dono da API já leem o pai. A mensagem não leva
-- valor, e a violação de CHECK levaria a linha no DETAIL; por isso são gatilhos.
CREATE FUNCTION public.guard_userinfo_resource()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_pair boolean := NEW.resource_key = 'idp-userinfo' AND NEW.environment = 'internal';
    v_own boolean := NEW.audience_uri = 'https://userinfo.invalid/realms/' || NEW.realm_id::text;
BEGIN
    IF v_pair <> v_own
       OR (NOT v_own AND NEW.audience_uri ~ ('^https://userinfo\.invalid/realms/'
                                             '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')) THEN
        RAISE EXCEPTION 'cadastro recusado pela reserva do UserInfo'
            USING ERRCODE = '23514', CONSTRAINT = 'api_resources_userinfo_guard';
    END IF;
    -- Registro anterior não vira reservado nem a reserva muda de identidade.
    IF TG_OP = 'UPDATE' THEN
        IF (v_pair OR (OLD.resource_key = 'idp-userinfo' AND OLD.environment = 'internal'))
           AND (NEW.id, NEW.realm_id, NEW.resource_key, NEW.environment, NEW.audience_uri)
               IS DISTINCT FROM (OLD.id, OLD.realm_id, OLD.resource_key, OLD.environment, OLD.audience_uri) THEN
            RAISE EXCEPTION 'cadastro recusado pela reserva do UserInfo'
                USING ERRCODE = '23514', CONSTRAINT = 'api_resources_userinfo_guard';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;

-- Uma função para os quatro dependentes. O pai é lido por realm e id e só a instância classificada como vizinha passa
-- sem mudança. Pai não visível é recusado, mesmo que outra transação o confirme antes de a chave estrangeira olhar: a
-- recusa usa o SQLSTATE da chave, o nome da própria guarda e mensagem própria. Coluna obrigatória nula segue para o
-- NOT NULL: nenhum gatilho destas tabelas preenche o par depois.
CREATE FUNCTION public.guard_userinfo_dependency()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_userinfo boolean;
    v_refused boolean;
BEGIN
    IF NEW.realm_id IS NULL OR NEW.resource_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT a.resource_key = 'idp-userinfo' AND a.environment = 'internal' INTO v_userinfo
      FROM public.api_resources a
     WHERE a.realm_id = NEW.realm_id AND a.id = NEW.resource_id;
    IF v_userinfo IS FALSE THEN
        RETURN NEW;
    END IF;
    IF v_userinfo IS NULL THEN
        RAISE EXCEPTION 'escrita recusada pela guarda do UserInfo: API do dependente não visível'
            USING ERRCODE = '23503', CONSTRAINT = TG_NAME;
    END IF;
    CASE TG_TABLE_NAME
        WHEN 'api_resource_scopes' THEN
            v_refused := NEW.scope IS DISTINCT FROM 'userinfo:read';
        WHEN 'client_scope_sets' THEN
            v_refused := NEW.refresh_enabled IS DISTINCT FROM false;
        WHEN 'oauth_introspection_credentials' THEN
            v_refused := true;
        WHEN 'oauth_intents' THEN
            v_refused := NEW.openid IS DISTINCT FROM true OR NEW.nonce IS NULL
                         OR NEW.scopes IS DISTINCT FROM ARRAY['userinfo:read']::text[];
    END CASE;
    IF v_refused THEN
        RAISE EXCEPTION 'escrita recusada pelo perfil do UserInfo'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER api_resources_userinfo_guard
    BEFORE INSERT OR UPDATE ON public.api_resources
    FOR EACH ROW EXECUTE FUNCTION public.guard_userinfo_resource();
CREATE TRIGGER api_resource_scopes_userinfo_guard
    BEFORE INSERT ON public.api_resource_scopes
    FOR EACH ROW EXECUTE FUNCTION public.guard_userinfo_dependency();
CREATE TRIGGER client_scope_sets_userinfo_guard
    BEFORE INSERT ON public.client_scope_sets
    FOR EACH ROW EXECUTE FUNCTION public.guard_userinfo_dependency();
CREATE TRIGGER oauth_introspection_credentials_userinfo_guard
    BEFORE INSERT ON public.oauth_introspection_credentials
    FOR EACH ROW EXECUTE FUNCTION public.guard_userinfo_dependency();
CREATE TRIGGER oauth_intents_userinfo_guard
    BEFORE INSERT ON public.oauth_intents
    FOR EACH ROW EXECUTE FUNCTION public.guard_userinfo_dependency();

REVOKE ALL ON FUNCTION public.guard_userinfo_resource() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.guard_userinfo_dependency() FROM PUBLIC;

END IF;
END
$install$;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

DO $install$
BEGIN
IF current_setting('poc_idp.v025_first')::boolean THEN

-- Uma linha quando a emissão por código ainda autoriza o UserInfo; nenhuma para ausência ou negativa. Sem a trava do
-- realm: como a introspecção (V024), lê um retrato REPEATABLE READ READ ONLY do primário e não escreve. Não confere o
-- prazo do token nem devolve perfil: a aplicação compara issued_at com o JWT já validado e usa o sub assinado.
CREATE FUNCTION idp_api.read_oauth_userinfo(
    p_realm uuid, p_issuance uuid, p_subject uuid, p_client uuid)
RETURNS TABLE (issued_at timestamptz, decided_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_now timestamptz;
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'read_oauth_userinfo exige primário' USING ERRCODE = '55000';
    END IF;
    IF current_setting('transaction_isolation') <> 'repeatable read'
       OR current_setting('transaction_read_only') <> 'on' THEN
        RAISE EXCEPTION 'read_oauth_userinfo exige REPEATABLE READ READ ONLY' USING ERRCODE = '25000';
    END IF;
    v_now := clock_timestamp();
    RETURN QUERY
    SELECT g.redeemed_at, v_now
      FROM public.oauth_redemptions g
      JOIN public.oauth_consents k ON k.intent_id = g.intent_id
      JOIN public.oauth_intents o ON o.id = g.intent_id
      JOIN public.api_resources a ON a.realm_id = o.realm_id AND a.id = o.resource_id
      JOIN public.realms r ON r.id = o.realm_id
     WHERE g.issuance_id = p_issuance AND g.revoked_at IS NULL
       AND k.realm_id = p_realm AND k.user_id = p_subject AND k.refresh_authorized IS FALSE
       AND o.realm_id = p_realm AND o.client_id = p_client AND o.openid
       AND o.scopes = ARRAY['userinfo:read']::text[]
       AND a.resource_key = 'idp-userinfo' AND a.environment = 'internal'
       AND a.audience_uri = 'https://userinfo.invalid/realms/' || p_realm::text
       AND r.active
       AND idp_api.oauth_grant_eligible(p_realm, o.id, v_now);
END
$function$;

REVOKE ALL ON FUNCTION idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid) FROM PUBLIC;

END IF;
END
$install$;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);

-- ACL das três funções: além do dono, só o EXECUTE do runtime configurado na leitura, sem repasse. Pega PUBLIC, default
-- do migrador e concessão posterior. Não revoga o que não concedeu: recusa.
DO $$
DECLARE
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
    v_found text;
BEGIN
    SELECT string_agg(format('%s para %s', p.proname, COALESCE(r.rolname, 'PUBLIC')), '; '
                      ORDER BY p.proname, r.rolname) INTO v_found
      FROM pg_proc p
     CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
      LEFT JOIN pg_roles r ON r.oid = a.grantee
     WHERE ((p.pronamespace = 'public'::regnamespace
             AND p.proname IN ('guard_userinfo_resource', 'guard_userinfo_dependency'))
            OR (p.pronamespace = to_regnamespace('idp_api') AND p.proname = 'read_oauth_userinfo'))
       AND a.grantee <> p.proowner
       AND NOT (p.proname = 'read_oauth_userinfo' AND COALESCE(r.rolname = v_runtime, false) AND NOT a.is_grantable);

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V025: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
