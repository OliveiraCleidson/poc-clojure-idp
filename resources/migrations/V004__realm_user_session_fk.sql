DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'realm_users_realm_id_id_unique'
          AND conrelid = 'realm_users'::regclass
    ) THEN
        ALTER TABLE realm_users
            ADD CONSTRAINT realm_users_realm_id_id_unique UNIQUE (realm_id, id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'realm_sessions_realm_user_fk'
          AND conrelid = 'realm_sessions'::regclass
    ) THEN
        ALTER TABLE realm_sessions
            ADD CONSTRAINT realm_sessions_realm_user_fk
            FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id);
    END IF;
END
$$;
