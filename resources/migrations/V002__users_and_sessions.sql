CREATE TABLE IF NOT EXISTS realm_users (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL REFERENCES realms(id),
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT realm_users_email_notblank CHECK (length(btrim(email)) > 0),
    CONSTRAINT realm_users_realm_email_unique UNIQUE (realm_id, email)
);

CREATE TABLE IF NOT EXISTS realm_sessions (
    token_hash BYTEA PRIMARY KEY,
    realm_id UUID NOT NULL REFERENCES realms(id),
    user_id UUID NOT NULL REFERENCES realm_users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS realm_sessions_realm_idx ON realm_sessions (realm_id);

CREATE TABLE IF NOT EXISTS login_attempts (
    realm_id UUID NOT NULL REFERENCES realms(id),
    email TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, email)
);
