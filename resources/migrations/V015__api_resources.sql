-- V015: API do realm por ambiente, URI de audiência, escopos por instância e escopos permitidos a um cliente
-- (RES-01 a RES-04, TEN-06). Nada autentica, consente ou emite. Reexecutada junto com as anteriores.
-- Nada é concedido ao runtime.

-- Uma instância é uma API (chave lógica) em um ambiente. Sem UPDATE: chave, ambiente e audiência não mudam.
CREATE TABLE IF NOT EXISTS public.api_resources (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    resource_key TEXT NOT NULL,
    environment TEXT NOT NULL,
    audience_uri TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT api_resources_realm_fk FOREIGN KEY (realm_id) REFERENCES public.realms (id),
    CONSTRAINT api_resources_realm_id_id_unique UNIQUE (realm_id, id),
    CONSTRAINT api_resources_key_environment_unique UNIQUE (realm_id, resource_key, environment),
    -- Comparação literal: grafias diferentes são audiências diferentes.
    CONSTRAINT api_resources_audience_unique UNIQUE (realm_id, audience_uri),
    CONSTRAINT api_resources_resource_key_check CHECK (resource_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    CONSTRAINT api_resources_environment_check CHECK (environment ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    -- Piso para SQL fora da CLI: HTTPS, ASCII visível, sem credenciais, query, fragmento ou curinga.
    CONSTRAINT api_resources_audience_uri_check CHECK (
        audience_uri ~* '^https://[^/?#@*]+(/[^?#*]*)?$' AND audience_uri !~ '[^!-~]'
        AND octet_length(audience_uri) <= 2048)
);

-- Auditoria do cadastro. Ator e horário vêm dos defaults: o operador não tem INSERT nessas colunas.
CREATE TABLE IF NOT EXISTS public.api_resource_registrations (
    realm_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, resource_id),
    CONSTRAINT api_resource_registrations_resource_fk
        FOREIGN KEY (realm_id, resource_id) REFERENCES public.api_resources (realm_id, id)
);

-- Não existe instância sem auditoria: conferido no commit, inclusive para SQL fora da CLI.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.api_resources'::regclass
                   AND conname = 'api_resources_registration_fk') THEN
        ALTER TABLE public.api_resources ADD CONSTRAINT api_resources_registration_fk
            FOREIGN KEY (realm_id, id) REFERENCES public.api_resource_registrations (realm_id, resource_id)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;

-- Catálogo de escopos de uma instância. Só recebe INSERT: a própria linha é a auditoria.
CREATE TABLE IF NOT EXISTS public.api_resource_scopes (
    realm_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    scope TEXT NOT NULL,
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, resource_id, scope),
    CONSTRAINT api_resource_scopes_resource_fk
        FOREIGN KEY (realm_id, resource_id) REFERENCES public.api_resources (realm_id, id),
    -- scope-token da RFC 6749 §3.3, sem "*": o escopo é um nome exato.
    CONSTRAINT api_resource_scopes_scope_check CHECK (
        scope !~ '[^!-~]' AND scope !~ '["\\*]' AND octet_length(scope) BETWEEN 1 AND 128),
    -- Nomes reservados pelo perfil local para o OIDC. Comparação sensível à caixa.
    CONSTRAINT api_resource_scopes_reserved_check CHECK (
        scope NOT IN ('openid', 'offline_access', 'profile', 'email', 'address', 'phone'))
);

-- Cada linha é uma substituição do conjunto permitido ao cliente em uma instância, e a própria auditoria. Vale a
-- última; sem linha, ou sem itens na última, nada é permitido. Só recebe INSERT.
CREATE TABLE IF NOT EXISTS public.client_scope_sets (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    client_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    changed BOOLEAN NOT NULL,
    recorded_xid XID8 NOT NULL DEFAULT pg_current_xact_id(),
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp(),
    CONSTRAINT client_scope_sets_client_fk
        FOREIGN KEY (realm_id, application_id, client_id)
        REFERENCES public.application_clients (realm_id, application_id, id),
    CONSTRAINT client_scope_sets_resource_fk
        FOREIGN KEY (realm_id, resource_id) REFERENCES public.api_resources (realm_id, id),
    CONSTRAINT client_scope_sets_item_target_unique UNIQUE (id, realm_id, resource_id, recorded_xid, occurred_at)
);

CREATE INDEX IF NOT EXISTS client_scope_sets_current_idx
    ON public.client_scope_sets (realm_id, application_id, client_id, resource_id, id DESC);

-- O conjunto e o catálogo se ligam pela mesma instância. Transação e instante vêm de defaults nos dois lados e o
-- operador não os informa: um item só entra na transação que criou o conjunto, que depois do commit fica fechado.
-- O instante cobre a restauração lógica, em que a contagem de xid recomeça.
CREATE TABLE IF NOT EXISTS public.client_scope_set_items (
    set_id BIGINT NOT NULL,
    realm_id UUID NOT NULL,
    resource_id UUID NOT NULL,
    scope TEXT NOT NULL,
    recorded_xid XID8 NOT NULL DEFAULT pg_current_xact_id(),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (set_id, scope),
    CONSTRAINT client_scope_set_items_set_fk
        FOREIGN KEY (set_id, realm_id, resource_id, recorded_xid, recorded_at)
        REFERENCES public.client_scope_sets (id, realm_id, resource_id, recorded_xid, occurred_at),
    CONSTRAINT client_scope_set_items_scope_fk
        FOREIGN KEY (realm_id, resource_id, scope)
        REFERENCES public.api_resource_scopes (realm_id, resource_id, scope)
);

GRANT SELECT ON public.api_resources, public.api_resource_scopes, public.client_scope_sets,
    public.client_scope_set_items TO idp_operator;
GRANT INSERT (id, realm_id, resource_key, environment, audience_uri) ON public.api_resources TO idp_operator;
GRANT INSERT (realm_id, resource_id, correlation) ON public.api_resource_registrations TO idp_operator;
GRANT INSERT (realm_id, resource_id, scope, correlation) ON public.api_resource_scopes TO idp_operator;
GRANT INSERT (realm_id, application_id, client_id, resource_id, changed, correlation)
    ON public.client_scope_sets TO idp_operator;
GRANT INSERT (set_id, realm_id, resource_id, scope) ON public.client_scope_set_items TO idp_operator;

-- A guarda da V006 só confere nestas tabelas o dono da API. Esta confere dono e ACLs delas e da sequência da
-- versão, por tabela e coluna: além do dono, só o operador, só o que está acima, e o dono da API, só a leitura de
-- colunas da V016 e, na versão dos escopos, o que a V021 lê e insere; nada com repasse. Pega privilégio por default do migrador, que alteraria o limite sem passar
-- pela CLI. Não revoga o que não concedeu: recusa, e a transação inteira volta.
DO $$
DECLARE
    v_owner oid := (SELECT relowner FROM pg_class WHERE oid = 'public.application_clients'::regclass);
    v_found text;
BEGIN
    WITH objects(relation, selectable, insertable, readable, writable) AS (
        VALUES
            ('public.api_resources'::regclass, true,
             ARRAY['id', 'realm_id', 'resource_key', 'environment', 'audience_uri'],
             ARRAY['id', 'realm_id', 'resource_key', 'environment', 'audience_uri'], ARRAY[]::text[]),
            ('public.api_resource_registrations'::regclass, false, ARRAY['realm_id', 'resource_id', 'correlation'],
             ARRAY[]::text[], ARRAY[]::text[]),
            ('public.api_resource_scopes'::regclass, true, ARRAY['realm_id', 'resource_id', 'scope', 'correlation'],
             ARRAY[]::text[], ARRAY[]::text[]),
            ('public.client_scope_sets'::regclass, true,
             ARRAY['realm_id', 'application_id', 'client_id', 'resource_id', 'changed', 'correlation'],
             ARRAY['id', 'realm_id', 'application_id', 'client_id', 'resource_id', 'refresh_enabled'],
             ARRAY['realm_id', 'application_id', 'client_id', 'resource_id', 'changed', 'refresh_enabled',
                   'actor_role', 'connection_role', 'correlation']),
            ('public.client_scope_set_items'::regclass, true, ARRAY['set_id', 'realm_id', 'resource_id', 'scope'],
             ARRAY['set_id', 'realm_id', 'resource_id', 'scope'], ARRAY['set_id', 'realm_id', 'resource_id', 'scope']),
            (pg_get_serial_sequence('public.client_scope_sets', 'id')::regclass, false, ARRAY[]::text[],
             ARRAY[]::text[], ARRAY[]::text[])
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
           AND NOT COALESCE(NOT g.grantable AND CASE r.rolname
                   WHEN 'idp_operator' THEN
                       CASE WHEN g.column_name IS NULL THEN g.privilege = 'SELECT' AND o.selectable
                            ELSE g.privilege = 'INSERT' AND g.column_name::text = ANY (o.insertable) END
                   WHEN 'idp_api_owner' THEN
                       CASE g.privilege WHEN 'SELECT' THEN g.column_name::text = ANY (o.readable)
                                        WHEN 'INSERT' THEN g.column_name::text = ANY (o.writable) END
               END, false)
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'V015: ACL incompatível: %', v_found USING ERRCODE = '42501';
    END IF;
END $$;
