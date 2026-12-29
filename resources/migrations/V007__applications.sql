-- V007: aplicação do realm e seu responsável (APP-01, TEN-06). Ser responsável não concede acesso nem papel.
-- Reexecutada junto com as anteriores. Nada é concedido ao runtime.

CREATE TABLE IF NOT EXISTS public.applications (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL,
    name TEXT NOT NULL,
    responsible_user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT applications_name_nonblank CHECK (length(btrim(name)) > 0),
    CONSTRAINT applications_realm_id_id_unique UNIQUE (realm_id, id),
    CONSTRAINT applications_responsible_fk
        FOREIGN KEY (realm_id, responsible_user_id) REFERENCES public.realm_users (realm_id, id)
);

-- Auditoria do cadastro. Ator e horário vêm dos defaults: o operador não tem INSERT nessas colunas.
CREATE TABLE IF NOT EXISTS public.application_registrations (
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, application_id),
    CONSTRAINT application_registrations_application_fk
        FOREIGN KEY (realm_id, application_id) REFERENCES public.applications (realm_id, id)
);

-- Não existe aplicação sem auditoria: conferido no commit, inclusive para SQL fora da CLI.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.applications'::regclass
                   AND conname = 'applications_registration_fk') THEN
        ALTER TABLE public.applications ADD CONSTRAINT applications_registration_fk
            FOREIGN KEY (realm_id, id) REFERENCES public.application_registrations (realm_id, application_id)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;

GRANT SELECT ON public.applications TO idp_operator;
GRANT INSERT (id, realm_id, name, responsible_user_id) ON public.applications TO idp_operator;
GRANT INSERT (realm_id, application_id, correlation) ON public.application_registrations TO idp_operator;
