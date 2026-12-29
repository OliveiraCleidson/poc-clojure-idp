-- V009: acesso direto de uma conta a uma aplicação, independente de cliente. Não dá papel administrativo.
-- Reexecutada junto com as anteriores. Nada é concedido ao runtime.

-- Só recebe INSERT: o vínculo de um trio (realm, aplicação, conta) é o seu último registro. A gravação é a própria
-- auditoria, então não há mudança sem ator, horário e correlação, inclusive para SQL fora da CLI.
CREATE TABLE IF NOT EXISTS public.application_access_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    realm_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('grant', 'revoke')),
    changed BOOLEAN NOT NULL,
    actor_role TEXT NOT NULL DEFAULT current_user,
    connection_role TEXT NOT NULL DEFAULT session_user,
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT application_access_events_application_fk
        FOREIGN KEY (realm_id, application_id) REFERENCES public.applications (realm_id, id),
    CONSTRAINT application_access_events_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

CREATE INDEX IF NOT EXISTS application_access_events_trio_idx
    ON public.application_access_events (realm_id, application_id, user_id, id DESC);

GRANT SELECT ON public.application_access_events TO idp_operator;
GRANT INSERT (realm_id, application_id, user_id, action, changed, correlation)
    ON public.application_access_events TO idp_operator;
