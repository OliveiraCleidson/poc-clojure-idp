CREATE TABLE IF NOT EXISTS realms (
    id UUID PRIMARY KEY,
    display_name TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT realms_display_name_nonblank CHECK (length(btrim(display_name)) > 0)
);
