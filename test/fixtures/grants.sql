-- Matriz de privilégios. É um único comando: se a conferência final recusar, nada do arquivo fica aplicado.
-- Não abre nem confirma transação, então pode rodar dentro de outra sem confirmá-la.
DO $grants$
DECLARE
    v_wrong text;
BEGIN
    GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_admin, idp_runtime;
    ALTER SCHEMA public OWNER TO idp_migrator;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT USAGE ON SCHEMA public TO idp_admin, idp_runtime;
    -- O GRANT da V005 não tem efeito quando o migrador não é dono de public; quem concede é o dono.
    GRANT USAGE ON SCHEMA public TO idp_operator;
    REVOKE DELETE ON realms FROM idp_admin;
    GRANT SELECT, INSERT, UPDATE ON realms TO idp_admin;
    -- Provisionamento: só as colunas que o INSERT usa. O REVOKE de tabela retira o grant amplo anterior,
    -- inclusive o de coluna, e torna a reaplicação equivalente ao caminho limpo.
    REVOKE INSERT ON realm_users FROM idp_admin;
    GRANT SELECT ON realm_users TO idp_admin;
    GRANT INSERT (id, realm_id, email, password_hash) ON realm_users TO idp_admin;
    GRANT SELECT, DELETE ON realm_sessions TO idp_admin;
    GRANT SELECT ON realms, realm_users TO idp_runtime;
    GRANT SELECT, INSERT, UPDATE, DELETE ON realm_sessions TO idp_runtime;
    GRANT SELECT, INSERT, UPDATE ON login_attempts TO idp_runtime;
    -- V006: a web lê mandatos e escreve contas somente pela função (bootstrap da API: test/fixtures/api-bootstrap.sql).
    -- Condicional para a matriz continuar aplicável a um schema anterior; reaplique depois de migrar para a V006.
    IF to_regclass('public.realm_administrators') IS NOT NULL THEN
        GRANT SELECT ON public.realm_administrators TO idp_runtime;
        GRANT USAGE ON SCHEMA idp_api TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) TO idp_runtime;
    END IF;
    -- V010: a web só aceita convite pela função; não recebe nada nas tabelas de convite e acesso.
    IF to_regprocedure('idp_api.accept_invite(uuid, uuid, text, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.accept_invite(uuid, uuid, text, uuid) TO idp_runtime;
    END IF;

    -- O provisionador insere exatamente nas quatro colunas. Excesso conta o que herda, o que vem de PUBLIC e o
    -- que pode assumir por vínculo. A matriz não revoga concessão feita a terceiros: recusa.
    SELECT string_agg(a.attname, ', ' ORDER BY a.attnum) INTO v_wrong
      FROM pg_attribute a
     WHERE a.attrelid = 'public.realm_users'::regclass AND a.attnum > 0 AND NOT a.attisdropped
       AND CASE WHEN a.attname IN ('id', 'realm_id', 'email', 'password_hash')
                THEN NOT has_column_privilege('idp_admin', a.attrelid, a.attnum, 'INSERT')
                ELSE EXISTS (SELECT 1 FROM pg_roles r
                              WHERE pg_has_role('idp_admin', r.oid, 'MEMBER')
                                AND has_column_privilege(r.oid, a.attrelid, a.attnum, 'INSERT'))
           END;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: INSERT de idp_admin em realm_users diverge nas colunas: %', v_wrong
            USING ERRCODE = '42501';
    END IF;
END
$grants$;
