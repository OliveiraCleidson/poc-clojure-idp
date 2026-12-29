-- V008: cliente público de navegador e sua única URI de redirecionamento (APP-03, APP-05, TEN-06). Sem segredo.
-- Reexecutada junto com as anteriores. Nada é concedido ao runtime.

CREATE TABLE IF NOT EXISTS public.application_clients (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    redirect_uri TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT application_clients_scope_unique UNIQUE (realm_id, application_id, id),
    -- Piso para SQL fora da CLI: HTTPS, ASCII visível, sem credenciais, fragmento ou curinga.
    -- A validação da sintaxe completa da URI é a da CLI.
    CONSTRAINT application_clients_redirect_uri_check CHECK (
        redirect_uri ~* '^https://[^/?#@*]+([/?][^#*]*)?$' AND redirect_uri !~ '[^!-~]'),
    CONSTRAINT application_clients_application_fk
        FOREIGN KEY (realm_id, application_id) REFERENCES public.applications (realm_id, id)
);

-- Auditoria do cadastro. Ator e horário vêm dos defaults: o operador não tem INSERT nessas colunas.
CREATE TABLE IF NOT EXISTS public.application_client_registrations (
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    client_id UUID NOT NULL,
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, application_id, client_id),
    CONSTRAINT application_client_registrations_client_fk
        FOREIGN KEY (realm_id, application_id, client_id)
        REFERENCES public.application_clients (realm_id, application_id, id)
);

-- Não existe cliente sem auditoria: conferido no commit, inclusive para SQL fora da CLI.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.application_clients'::regclass
                   AND conname = 'application_clients_registration_fk') THEN
        ALTER TABLE public.application_clients ADD CONSTRAINT application_clients_registration_fk
            FOREIGN KEY (realm_id, application_id, id)
            REFERENCES public.application_client_registrations (realm_id, application_id, client_id)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;

GRANT SELECT ON public.application_clients TO idp_operator;
GRANT INSERT (id, realm_id, application_id, redirect_uri) ON public.application_clients TO idp_operator;
GRANT INSERT (realm_id, application_id, client_id, correlation) ON public.application_client_registrations TO idp_operator;
