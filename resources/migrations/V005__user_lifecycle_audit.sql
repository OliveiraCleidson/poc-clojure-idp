ALTER TABLE realm_users
    ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE realm_users
    ADD COLUMN IF NOT EXISTS auth_epoch BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS user_admin_events (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL REFERENCES realms(id),
    user_id UUID NOT NULL,
    actor_role TEXT NOT NULL,
    connection_role TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('suspend', 'reactivate')),
    result TEXT NOT NULL CHECK (result IN ('changed', 'unchanged')),
    changed BOOLEAN NOT NULL,
    sessions_revoked INTEGER NOT NULL DEFAULT 0 CHECK (sessions_revoked >= 0),
    correlation UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT user_admin_events_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES realm_users(realm_id, id)
);

CREATE INDEX IF NOT EXISTS user_admin_events_realm_time_idx
    ON user_admin_events (realm_id, occurred_at DESC, id);

GRANT USAGE ON SCHEMA public TO idp_operator;
GRANT SELECT ON realms, realm_users TO idp_operator;
GRANT UPDATE (active, auth_epoch) ON realm_users TO idp_operator;
GRANT SELECT (realm_id, user_id) ON realm_sessions TO idp_operator;
GRANT DELETE ON realm_sessions TO idp_operator;
GRANT SELECT, INSERT ON user_admin_events TO idp_operator;
