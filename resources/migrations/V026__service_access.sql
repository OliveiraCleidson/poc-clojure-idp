-- Identidade de máquina exclusiva de uma aplicação. Não é um cliente de login nem uma conta.
CREATE TABLE IF NOT EXISTS public.service_identities (
    id uuid PRIMARY KEY,
    realm_id uuid NOT NULL,
    application_id uuid NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes) > 0 AND scopes <@ ARRAY[
        'app:read','app:rename','users:read','access:grant','access:revoke',
        'invites:read','invites:create','invites:cancel','invites:resend','events:read']),
    suspended_at timestamptz,
    FOREIGN KEY (realm_id,application_id) REFERENCES public.applications(realm_id,id)
);
CREATE TABLE IF NOT EXISTS public.service_credentials (
    id uuid PRIMARY KEY,
    service_id uuid NOT NULL REFERENCES public.service_identities(id),
    digest bytea UNIQUE NOT NULL CHECK (octet_length(digest)=32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz,
    revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS public.service_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    credential_id uuid NOT NULL REFERENCES public.service_credentials(id),
    audience text NOT NULL,
    scopes text[] NOT NULL,
    epoch bigint NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS service_tokens_expiry ON public.service_tokens(expires_at);
CREATE TABLE IF NOT EXISTS public.service_events (
    correlation uuid PRIMARY KEY,
    service_id uuid NOT NULL REFERENCES public.service_identities(id),
    actor text,
    actor_role text,
    connection_role text,
    action text NOT NULL,
    target uuid,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    request_id uuid,
    args jsonb,
    result jsonb,
    UNIQUE(service_id, request_id)
);
-- Colunas entram sem default: linhas anteriores ficam sem autoria, inclusive na reaplicação.
ALTER TABLE public.service_events ADD COLUMN IF NOT EXISTS actor text;
ALTER TABLE public.service_events ADD COLUMN IF NOT EXISTS actor_role text;
ALTER TABLE public.service_events ADD COLUMN IF NOT EXISTS connection_role text;
-- O operador não insere estas colunas. As funções gravam o ator do serviço e herdam os papéis.
-- Papel efetivo como na V006: dentro de SECURITY DEFINER, current_user seria o dono da função.
ALTER TABLE public.service_events ALTER COLUMN actor SET DEFAULT 'cli:operator';
ALTER TABLE public.service_events ALTER COLUMN actor_role SET DEFAULT
    CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
ALTER TABLE public.service_events ALTER COLUMN connection_role SET DEFAULT session_user;
-- O convite usa a mesma regra sem ampliar o INSERT de ninguém. connection_role segue com o default da V010.
ALTER TABLE public.application_invitations ALTER COLUMN actor_role SET DEFAULT
    CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END;
CREATE INDEX IF NOT EXISTS service_events_history ON public.service_events(service_id,occurred_at);
-- A CLI é de operador. O runtime só recebe EXECUTE, pela matriz.
REVOKE ALL ON public.service_identities, public.service_credentials, public.service_tokens, public.service_events FROM PUBLIC;
GRANT SELECT, INSERT(id,realm_id,application_id,scopes), UPDATE(suspended_at)
    ON public.service_identities TO idp_operator;
GRANT SELECT(id,service_id,created_at,last_used_at,revoked_at), INSERT(id,service_id,digest), UPDATE(revoked_at)
    ON public.service_credentials TO idp_operator;
GRANT SELECT(correlation,service_id,actor,action,target,occurred_at), INSERT(correlation,service_id,action,target)
    ON public.service_events TO idp_operator;
GRANT SELECT ON public.service_identities TO idp_api_owner;
GRANT SELECT, UPDATE(last_used_at) ON public.service_credentials TO idp_api_owner;
GRANT SELECT, INSERT, DELETE ON public.service_tokens TO idp_api_owner;
GRANT SELECT, INSERT ON public.service_events TO idp_api_owner;
GRANT UPDATE(name) ON public.applications TO idp_api_owner;
GRANT INSERT(realm_id,application_id,user_id,access_mark,correlation), UPDATE(cancelled_at)
    ON public.application_invitations TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role',pg_catalog.current_setting('role'),true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.issue_service_access(
    p_realm uuid, p_client uuid, p_secret bytea, p_audience text, p_scopes text, p_token bytea, p_correlation uuid)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    c uuid;
    allowed text[];
    requested text[] := string_to_array(p_scopes,' ');
    epoch bigint;
    ts timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'isolation'; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text,0));
    SELECT k.id,s.scopes,r.session_epoch INTO c,allowed,epoch
      FROM public.service_credentials k JOIN public.service_identities s ON s.id=k.service_id
      JOIN public.realms r ON r.id=s.realm_id
     WHERE s.id=p_client AND s.realm_id=p_realm AND r.active AND s.suspended_at IS NULL
       AND k.digest=p_secret AND k.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN 'invalid_client'; END IF;
    IF p_audience IS NULL THEN RETURN 'invalid_target'; END IF;
    IF coalesce(cardinality(requested),0)=0 OR NOT requested <@ allowed
       OR cardinality(requested) <> (SELECT count(DISTINCT x) FROM unnest(requested) x)
       THEN RETURN 'invalid_scope'; END IF;
    ts := clock_timestamp();
    DELETE FROM public.service_tokens WHERE digest IN
        (SELECT digest FROM public.service_tokens WHERE expires_at <= ts ORDER BY expires_at LIMIT 100);
    INSERT INTO public.service_tokens(digest,credential_id,audience,scopes,epoch,expires_at)
        VALUES(p_token,c,p_audience,requested,epoch,ts+interval '300 seconds');
    UPDATE public.service_credentials SET last_used_at=ts WHERE id=c;
    INSERT INTO public.service_events(correlation,service_id,actor,action,target)
        VALUES(p_correlation,p_client,p_client::text,'issue',c);
    RETURN 'ok';
END $fn$;
REVOKE ALL ON FUNCTION idp_api.issue_service_access(uuid,uuid,bytea,text,text,bytea,uuid) FROM PUBLIC;

-- O mesmo bloqueio de realm serializa o uso, a retirada e as alterações feitas pela CLI.
CREATE OR REPLACE FUNCTION idp_api.manage_application(
    p_realm uuid, p_app uuid, p_token bytea, p_audience text, p_action text, p_target uuid,
    p_name text, p_key uuid, p_limit integer, p_offset integer, p_correlation uuid)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    v_service uuid;
    permissions text[];
    ts timestamptz;
    who uuid;
    invitation uuid;
    changed boolean := true;
    args_in jsonb := jsonb_build_array(p_action,p_target,p_name);
    prior jsonb;
    response jsonb;
    missing constant jsonb := '{"status":404}';
    invalid constant jsonb := '{"status":400}';
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'isolation'; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text,0));
    ts := clock_timestamp();
    SELECT s.id,t.scopes INTO v_service,permissions FROM public.service_tokens t
      JOIN public.service_credentials k ON k.id=t.credential_id
      JOIN public.service_identities s ON s.id=k.service_id
      JOIN public.realms r ON r.id=s.realm_id
     WHERE t.digest=p_token AND t.audience=p_audience AND t.expires_at>ts
       AND s.realm_id=p_realm AND r.active AND t.epoch=r.session_epoch
       AND k.revoked_at IS NULL AND s.suspended_at IS NULL AND t.scopes <@ s.scopes;
    IF NOT FOUND THEN RETURN '{"status":401}'; END IF;
    IF NOT EXISTS (SELECT 1 FROM public.service_identities WHERE id=v_service AND application_id=p_app)
       OR (p_action=ANY(permissions)) IS NOT TRUE THEN RETURN '{"status":403}'; END IF;
    IF p_action='app:read' THEN
        SELECT jsonb_build_object('id',a.id,'name',a.name,'service',v_service,'scopes',permissions)
          INTO response FROM public.applications a WHERE a.realm_id=p_realm AND a.id=p_app;
        RETURN response;
    END IF;
    IF p_action IN ('users:read','invites:read','events:read') THEN
        IF (p_limit BETWEEN 1 AND 100 AND p_offset>=0) IS NOT TRUE THEN RETURN invalid; END IF;
        WITH linked AS (
            SELECT DISTINCT ON (e.user_id) e.user_id,e.action FROM public.application_access_events e
             WHERE p_action='users:read' AND e.realm_id=p_realm AND e.application_id=p_app
             ORDER BY e.user_id,e.id DESC
        ), entries AS (
            SELECT u.id AS key, jsonb_build_object('id',u.id,'email',u.email,'active',u.active) AS val
              FROM linked l JOIN public.realm_users u ON u.realm_id=p_realm AND u.id=l.user_id WHERE l.action='grant'
            UNION ALL
            SELECT i.id,jsonb_build_object('id',i.id,'user',i.user_id,'expires',i.expires_at,'status',
                CASE WHEN i.cancelled_at IS NOT NULL THEN 'cancelled'
                     WHEN EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.invitation_id=i.id) THEN 'accepted'
                     WHEN i.expires_at<=ts THEN 'expired'
                     WHEN EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.realm_id=p_realm
                          AND e.application_id=p_app AND e.user_id=i.user_id AND e.action='revoke' AND e.id>i.access_mark)
                          THEN 'revoked' ELSE 'pending' END)
              FROM public.application_invitations i WHERE p_action='invites:read' AND i.realm_id=p_realm AND i.application_id=p_app
            UNION ALL
            SELECT e.correlation,jsonb_strip_nulls(jsonb_build_object('action',e.action,'actor',
                   CASE WHEN e.actor IN (e.service_id::text,'cli:operator') THEN e.actor
                        ELSE 'legacy:unknown' END,'target',e.target,
                   'occurred',e.occurred_at,'correlation',e.correlation,'service',s.id))
              FROM public.service_events e JOIN public.service_identities s ON s.id=e.service_id
             WHERE p_action='events:read' AND s.realm_id=p_realm AND s.application_id=p_app
        )
        SELECT jsonb_build_object('total',(SELECT count(*) FROM entries),'limit',p_limit,'offset',p_offset,
            'items',coalesce((SELECT jsonb_agg(page.val ORDER BY page.key) FROM
                (SELECT key,val FROM entries ORDER BY key LIMIT p_limit OFFSET p_offset) page),'[]'::jsonb))
        INTO response;
        RETURN response;
    END IF;
    IF p_key IS NULL THEN RETURN invalid; END IF;
    SELECT e.args,e.result INTO prior,response FROM public.service_events e
        WHERE e.service_id=v_service AND e.request_id=p_key;
    IF FOUND THEN
        IF prior IS DISTINCT FROM args_in THEN RETURN '{"status":409}'; END IF;
        RETURN response;
    END IF;
    IF p_action='app:rename' THEN
        IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 120 OR p_name ~ '[[:cntrl:]]' THEN RETURN invalid; END IF;
        UPDATE public.applications SET name=btrim(p_name)
          WHERE realm_id=p_realm AND id=p_app AND name<>btrim(p_name);
        changed := FOUND;
    ELSIF p_action IN ('access:grant','access:revoke','invites:create','invites:resend','invites:cancel') THEN
        who := p_target;
        IF p_action IN ('invites:cancel','invites:resend') THEN
            SELECT i.user_id INTO who FROM public.application_invitations i
             WHERE i.realm_id=p_realm AND i.application_id=p_app AND i.id=p_target
               AND i.cancelled_at IS NULL AND i.expires_at>ts
               AND NOT EXISTS (SELECT 1 FROM public.application_access_events e WHERE e.invitation_id=i.id
                     OR (e.realm_id=p_realm AND e.application_id=p_app AND e.user_id=i.user_id
                         AND e.id>i.access_mark AND e.action='revoke'));
            IF NOT FOUND THEN RETURN missing; END IF;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.realm_users u WHERE u.realm_id=p_realm AND u.id=who
                       AND (u.active OR p_action IN ('access:revoke','invites:cancel'))) THEN RETURN missing; END IF;
        IF p_action IN ('invites:cancel','invites:resend') THEN
            UPDATE public.application_invitations SET cancelled_at=ts WHERE id=p_target;
        END IF;
        IF p_action IN ('invites:create','invites:resend') THEN
            INSERT INTO public.application_invitations(realm_id,application_id,user_id,access_mark,correlation)
                SELECT p_realm,p_app,who,coalesce(max(e.id),0),p_correlation FROM public.application_access_events e
                 WHERE e.realm_id=p_realm AND e.application_id=p_app AND e.user_id=who RETURNING id INTO invitation;
        ELSIF p_action IN ('access:grant','access:revoke') THEN
            SELECT coalesce((SELECT e.action='grant' FROM public.application_access_events e
                    WHERE e.realm_id=p_realm AND e.application_id=p_app AND e.user_id=who ORDER BY e.id DESC LIMIT 1),false)
                   <> (p_action='access:grant') INTO changed;
            -- Papel de quem chamou, não do dono da função. O serviço fica em service_events, pela correlação.
            INSERT INTO public.application_access_events(realm_id,application_id,user_id,action,changed,actor_role,correlation)
                VALUES(p_realm,p_app,who,split_part(p_action,':',2),changed,
                       CASE WHEN current_setting('role') = 'none' THEN session_user::text ELSE current_setting('role') END,
                       p_correlation);
        END IF;
    ELSE RETURN '{"status":403}';
    END IF;
    response := jsonb_strip_nulls(jsonb_build_object('changed',changed,'invitation',invitation));
    INSERT INTO public.service_events(correlation,service_id,actor,action,target,request_id,args,result)
        VALUES(p_correlation,v_service,v_service::text,p_action,
               CASE WHEN p_action='app:rename' THEN p_app ELSE p_target END,p_key,args_in,response);
    RETURN response;
END $fn$;
REVOKE ALL ON FUNCTION idp_api.manage_application(uuid,uuid,bytea,text,text,uuid,text,uuid,integer,integer,uuid) FROM PUBLIC;
SELECT pg_catalog.set_config('role',pg_catalog.current_setting('poc_idp.invoker_role'),true);
