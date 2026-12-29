-- V016: leitura do cliente e da API pedida num pedido de autorização (OAuth-02, RES-05). Exige o bootstrap da API.
-- Só lê: nenhum código, token ou acesso. Reexecutada junto com as anteriores.
-- O EXECUTE do runtime é da matriz (test/fixtures/grants.sql), como nas demais funções da web.

-- Somente o que a função lê, sem repasse. Auditoria, horários e xid ficam fora.
GRANT SELECT (id, realm_id, application_id, redirect_uri) ON public.application_clients TO idp_api_owner;
GRANT SELECT (id, realm_id, resource_key, environment, audience_uri) ON public.api_resources TO idp_api_owner;
GRANT SELECT (id, realm_id, application_id, client_id, resource_id) ON public.client_scope_sets TO idp_api_owner;
GRANT SELECT (set_id, realm_id, resource_id, scope) ON public.client_scope_set_items TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Zero linhas: cliente ausente, de outro realm ou realm desativado. Sem audiência, ou com audiência que não é a de
-- uma instância do realm, a linha traz só o cliente, para o retorno poder ser validado. Instância sem conjunto, ou
-- com o último vazio, vem com scopes vazio: nada é permitido e a versão anterior não volta a valer.
CREATE OR REPLACE FUNCTION idp_api.read_oauth_client(p_realm uuid, p_client uuid, p_audience text)
RETURNS TABLE (application_id uuid, redirect_uri text, resource_id uuid, resource_key text, environment text,
               audience_uri text, scopes text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    -- Quem esperou a trava do realm precisa ver o que foi confirmado durante a espera.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'read_oauth_client exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;

    -- Um comando só: cliente, instância e versão vêm da mesma fotografia, com ou sem a trava.
    RETURN QUERY
    SELECT c.application_id, c.redirect_uri, a.id, a.resource_key, a.environment, a.audience_uri,
           ARRAY(SELECT i.scope
                   FROM public.client_scope_set_items i
                  WHERE i.set_id = (SELECT s.id FROM public.client_scope_sets s
                                     WHERE s.realm_id = c.realm_id AND s.application_id = c.application_id
                                       AND s.client_id = c.id AND s.resource_id = a.id
                                     ORDER BY s.id DESC LIMIT 1)
                    AND i.realm_id = c.realm_id AND i.resource_id = a.id
                  ORDER BY i.scope COLLATE "C")
      FROM public.application_clients c
      JOIN public.realms r ON r.id = c.realm_id
      LEFT JOIN public.api_resources a ON a.realm_id = c.realm_id AND a.audience_uri = p_audience
     WHERE c.realm_id = p_realm AND c.id = p_client AND r.active;
END
$function$;

REVOKE ALL ON FUNCTION idp_api.read_oauth_client(uuid, uuid, text) FROM PUBLIC;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
