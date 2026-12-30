-- Matriz de privilégios. É um único comando: se a conferência final recusar, nada do arquivo fica aplicado.
-- Não abre nem confirma transação, então pode rodar dentro de outra sem confirmá-la.
DO $grants$
DECLARE
    v_wrong text;
    -- O login configurado, como no bootstrap e na V006.
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
    -- MAINTAIN existe desde o PostgreSQL 17. No 16 fica nulo, has_table_privilege devolve nulo e o nome não é enviado.
    v_maintain text := CASE WHEN current_setting('server_version_num')::int >= 170000 THEN 'MAINTAIN' END;
    -- V030: a V4 e a leitura do fator que ela dá ao dono. Uma das duas já é o corte do resgate legado.
    v_v4 boolean := to_regprocedure('idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)')
        IS NOT NULL;
    v_evidence boolean := EXISTS (
        SELECT 1 FROM pg_attribute a
         WHERE a.attrelid = to_regclass('public.realm_sessions') AND a.attname = 'mfa_credential_id'
           AND NOT a.attisdropped
           AND has_column_privilege(to_regrole('idp_api_owner'), a.attrelid, a.attnum, 'SELECT'));
    v_cut boolean;
    -- V034: com a trilha ou a entrada da CLI, a matriz não volta ao UPDATE de tabela em realms.
    v_rename boolean := to_regclass('idp_installation.realm_rename_events') IS NOT NULL
        OR to_regprocedure('idp_installation.rename_realm(uuid,text,uuid)') IS NOT NULL;
BEGIN
    -- Instalação pela metade não é origem histórica: nada é concedido até o migrate completar a V030.
    v_cut := v_v4 OR v_evidence OR EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace = to_regnamespace('idp_api')
                                                   AND proname = 'redeem_oauth_code_v4');
    IF v_cut AND NOT (v_v4 AND v_evidence) THEN
        RAISE EXCEPTION 'grants: resgate: instalação parcial da V030' USING ERRCODE = '55000';
    END IF;

    GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_admin, idp_runtime;
    ALTER SCHEMA public OWNER TO idp_migrator;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT USAGE ON SCHEMA public TO idp_admin, idp_runtime;
    -- O GRANT da V005 não tem efeito quando o migrador não é dono de public; quem concede é o dono.
    GRANT USAGE ON SCHEMA public TO idp_operator;
    REVOKE DELETE ON realms FROM idp_admin;
    GRANT SELECT, INSERT ON realms TO idp_admin;
    -- V034: o nome só muda pela função auditada. O REVOKE de tabela retira o UPDATE amplo de uma passagem anterior,
    -- inclusive o de coluna. Antes dela vale o contrato publicado. Trilha sem a função falha no GRANT e nada se aplica.
    IF v_rename THEN
        REVOKE UPDATE ON realms FROM idp_admin;
        GRANT UPDATE (active, session_epoch) ON realms TO idp_admin;
        GRANT EXECUTE ON FUNCTION idp_installation.rename_realm(uuid, text, uuid) TO idp_admin;
    ELSE
        GRANT UPDATE ON realms TO idp_admin;
    END IF;
    -- Provisionamento: só as colunas que o INSERT usa. O REVOKE de tabela retira o grant amplo anterior,
    -- inclusive o de coluna, e torna a reaplicação equivalente ao caminho limpo.
    REVOKE INSERT ON realm_users FROM idp_admin;
    GRANT SELECT ON realm_users TO idp_admin;
    GRANT INSERT (id, realm_id, email, password_hash) ON realm_users TO idp_admin;
    GRANT SELECT, DELETE ON realm_sessions TO idp_admin;
    GRANT SELECT ON realms, realm_users TO idp_runtime;
    -- V029: o login insere só as colunas do próprio INSERT e o toque renova só a atividade. O REVOKE de tabela retira
    -- o grant amplo anterior, inclusive o de coluna.
    REVOKE INSERT, UPDATE ON realm_sessions FROM idp_runtime;
    GRANT SELECT, DELETE ON realm_sessions TO idp_runtime;
    GRANT INSERT (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at),
          UPDATE (last_seen_at, idle_expires_at) ON realm_sessions TO idp_runtime;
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
    -- V011: a web troca a senha só pela função; não recebe UPDATE de conta nem acesso ao evento.
    IF to_regprocedure('idp_api.change_password(uuid, text, uuid, bigint, text, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.change_password(uuid, text, uuid, bigint, text, uuid) TO idp_runtime;
    END IF;

    -- V027: rehash só pela função auditada, com a mesma fronteira de execução do runtime.
    IF to_regprocedure('idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid)') IS NOT NULL THEN
        IF v_runtime <> 'idp_runtime' THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid) FROM idp_runtime';
        END IF;
        EXECUTE format('GRANT EXECUTE ON FUNCTION idp_api.rehash_password_for_login(uuid, text, uuid, bigint, text, uuid) TO %I', v_runtime);
    END IF;

    -- V012: a web encerra as sessões do titular somente pela função.
    IF to_regprocedure('idp_api.logout_all(uuid, text, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.logout_all(uuid, text, uuid) TO idp_runtime;
    END IF;

    -- V013: o emissor reserva e conclui entregas somente pelas funções; não recebe nada em public.
    IF to_regrole('idp_mailer') IS NOT NULL
       AND to_regprocedure('idp_api.claim_invitation_delivery()') IS NOT NULL THEN
        GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_mailer;
        GRANT USAGE ON SCHEMA idp_api TO idp_mailer;
        GRANT EXECUTE ON FUNCTION idp_api.claim_invitation_delivery() TO idp_mailer;
        GRANT EXECUTE ON FUNCTION idp_api.finish_invitation_delivery(uuid, uuid, text, text, integer) TO idp_mailer;
    END IF;

    -- V014: a web pede, verifica e consome a recuperação somente pelas funções.
    IF to_regprocedure('idp_api.request_password_recovery(uuid, text)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.request_password_recovery(uuid, text) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.check_password_recovery(uuid, text) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid) TO idp_runtime;
    END IF;
    -- V014: o emissor da recuperação tem papel próprio e só reserva, prepara e conclui pelas funções.
    IF to_regrole('idp_recovery_issuer') IS NOT NULL
       AND to_regprocedure('idp_api.claim_password_recovery()') IS NOT NULL THEN
        GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_recovery_issuer;
        GRANT USAGE ON SCHEMA idp_api TO idp_recovery_issuer;
        GRANT EXECUTE ON FUNCTION idp_api.claim_password_recovery() TO idp_recovery_issuer;
        GRANT EXECUTE ON FUNCTION idp_api.prepare_password_recovery(uuid, uuid, bytea) TO idp_recovery_issuer;
        GRANT EXECUTE ON FUNCTION idp_api.finish_password_recovery(uuid, uuid, text, text, integer)
            TO idp_recovery_issuer;
    END IF;

    -- V016: a web lê o cliente e a API pedida somente pela função; não recebe nada nas tabelas.
    IF to_regprocedure('idp_api.read_oauth_client(uuid, uuid, text)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.read_oauth_client(uuid, uuid, text) TO idp_runtime;
    END IF;

    -- V017: a web abre, prepara, consome a prova de login e decide somente pelas funções; a interna fica com o dono.
    IF to_regprocedure('idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            idp_api.open_oauth_intent(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea)
            TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.prepare_oauth_intent(uuid, uuid, bytea, bytea, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.consume_oauth_login_proof(uuid, uuid, bytea, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION
            idp_api.decide_oauth_intent(uuid, uuid, bytea, bytea, bytea, boolean, bytea) TO idp_runtime;
    END IF;

    -- V018: a web troca o código somente pela função, até a V030: depois do corte, V1, V2 e V3 são só do dono e a
    -- matriz não as reabre.
    IF NOT v_cut AND to_regprocedure('idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.redeem_oauth_code(uuid, uuid, text, bytea, text, text) TO idp_runtime;
    END IF;

    -- V019: a web lista e revoga concessões somente pelas funções; a elegibilidade fica com o dono.
    IF to_regprocedure('idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.list_oauth_grants(uuid, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.revoke_oauth_grant(uuid, bytea, uuid, uuid) TO idp_runtime;
    END IF;

    -- V020: a web resgata também pela entrada que autentica o cliente; o núcleo fica com o dono. A gestão de
    -- credencial é do operador e a concessão dela vem da migração.
    IF NOT v_cut
       AND to_regprocedure('idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.redeem_oauth_code_v2(uuid, uuid, bytea, text, bytea, text, text)
            TO idp_runtime;
    END IF;

    -- V021: a web prepara e decide também o consentimento que apresenta a política; os núcleos ficam com o dono. A
    -- política é do operador e a concessão dela vem da migração.
    IF to_regprocedure('idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea)')
       IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.prepare_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION
            idp_api.decide_oauth_consent_v2(uuid, uuid, bytea, bytea, bytea, boolean, bytea) TO idp_runtime;
    END IF;

    -- V030: os controles do pedido, a tentativa de login e prompt=none, somente pelas funções; a conferência interna
    -- fica com o dono.
    IF to_regprocedure('idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            idp_api.open_oauth_intent_v2(uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea,
                                         text[], integer, text[]) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.consume_oauth_login_attempt(uuid, uuid, bytea, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.bind_oauth_login_session(uuid, uuid, bytea, uuid, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION
            idp_api.check_oauth_silent(uuid, uuid, uuid, uuid, text, text[], bytea, integer) TO idp_runtime;
    END IF;

    -- V035: a entrada V2 da tentativa informa o MFA do alvo; a V1 segue concedida na transição.
    IF to_regprocedure('idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea) TO idp_runtime;
    END IF;

    -- V022: a web resgata com refresh e rotaciona somente pelas funções; a política fica com o dono.
    IF to_regprocedure('idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid)')
       IS NOT NULL THEN
        IF NOT v_cut THEN
            GRANT EXECUTE ON FUNCTION
                idp_api.redeem_oauth_code_v3(uuid, uuid, bytea, text, bytea, text, text, bytea) TO idp_runtime;
        END IF;
        GRANT EXECUTE ON FUNCTION
            idp_api.rotate_oauth_refresh(uuid, uuid, bytea, bytea, bytea, text, text[], uuid) TO idp_runtime;
    END IF;

    -- V024: a web autentica a API e lê a decisão da introspecção somente pelas funções.
    IF to_regprocedure('idp_api.introspect_oauth_access(uuid, uuid, bytea, text, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.authenticate_oauth_resource(uuid, uuid, bytea) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.introspect_oauth_access(uuid, uuid, bytea, text, uuid) TO idp_runtime;
    END IF;

    -- V025: a web lê a decisão do UserInfo somente pela função.
    IF to_regprocedure('idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.read_oauth_userinfo(uuid, uuid, uuid, uuid) TO idp_runtime;
    END IF;

    -- V030: a web resgata o código pela V4, que compõe a V2 ou a V3 e devolve a evidência de autenticação.
    IF to_regprocedure('idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea)')
       IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            idp_api.redeem_oauth_code_v4(uuid, uuid, bytea, text, bytea, text, text, bytea) TO idp_runtime;
    END IF;

    -- V026: token de serviço e gestão delegada.
    IF to_regprocedure('idp_api.issue_service_access(uuid,uuid,bytea,text,text,bytea,uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.issue_service_access(uuid,uuid,bytea,text,text,bytea,uuid) TO idp_runtime;
        GRANT EXECUTE ON FUNCTION idp_api.manage_application(uuid,uuid,bytea,text,text,uuid,text,uuid,integer,integer,uuid) TO idp_runtime;
    END IF;

    -- V028: use somente o runtime configurado, com identificador citado pelo servidor.
    IF to_regprocedure('idp_installation.is_installation_admin(uuid,uuid)') IS NOT NULL THEN
        EXECUTE format('GRANT USAGE ON SCHEMA idp_installation TO %I', v_runtime);
        EXECUTE format('GRANT EXECUTE ON FUNCTION idp_installation.is_installation_admin(uuid,uuid) TO %I', v_runtime);
    END IF;

    -- V029: o verificador humano só pede o desafio e publica a sessão forte. Login, limites de log e vínculo ao papel
    -- são do DBA; a web não recebe nada daqui.
    IF to_regrole('idp_mfa_verifier') IS NOT NULL
       AND to_regprocedure('idp_api.publish_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea)')
           IS NOT NULL THEN
        GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_mfa_verifier;
        GRANT USAGE ON SCHEMA idp_api TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION idp_api.mfa_challenge(uuid, uuid, bigint, bigint) TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION
            idp_api.publish_mfa_session(uuid, uuid, uuid, bigint, bigint, bigint, bytea) TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION idp_api.begin_mfa_enrollment(
            uuid, uuid, bigint, bigint, uuid, smallint, bytea, bytea, bytea, bytea) TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION idp_api.mfa_enrollment_challenge(uuid, uuid, uuid, bytea) TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION
            idp_api.confirm_mfa_enrollment(uuid, uuid, uuid, bytea, bigint, bytea[], uuid) TO idp_mfa_verifier;
        GRANT EXECUTE ON FUNCTION
            idp_api.redeem_mfa_recovery_code(uuid, uuid, bigint, bigint, bytea, bytea, uuid) TO idp_mfa_verifier;
    END IF;

    -- V030: o verificador publica a sessão forte já vinculada ao pedido; o vínculo avulso continua só da web.
    IF to_regrole('idp_mfa_verifier') IS NOT NULL
       AND to_regprocedure('idp_api.publish_bound_mfa_session('
                           'uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.publish_bound_mfa_session(
            uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid) TO idp_mfa_verifier;
    END IF;

    -- V029: a autorização de inscrição ou substituição do fator é do operador.
    IF to_regprocedure('idp_api.authorize_mfa_enrollment(uuid, uuid, text, bytea, uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.authorize_mfa_enrollment(uuid, uuid, text, bytea, uuid) TO idp_operator;
    END IF;

    -- V031: a web lê só a chave pública ativa. A emissão por asserção é do papel emissor, em login próprio.
    IF to_regprocedure('idp_api.read_active_assertion_key(uuid,uuid,text)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION idp_api.read_active_assertion_key(uuid,uuid,text) TO idp_runtime;
    END IF;
    IF to_regrole('idp_assertion_issuer') IS NOT NULL
       AND to_regprocedure('idp_api.issue_assertion_service_access(uuid,uuid,uuid,bytea,text,text,timestamptz,timestamptz,timestamptz,bytea,uuid)')
           IS NOT NULL THEN
        GRANT CONNECT ON DATABASE poc_idp_local_test TO idp_assertion_issuer;
        GRANT USAGE ON SCHEMA idp_api TO idp_assertion_issuer;
        GRANT EXECUTE ON FUNCTION
            idp_api.issue_assertion_service_access(uuid,uuid,uuid,bytea,text,text,timestamptz,timestamptz,timestamptz,bytea,uuid)
            TO idp_assertion_issuer;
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

    -- V034: o mesmo alcance efetivo conferido pela migração, do papel e de cada login não superusuário que o recebe,
    -- inclusive por papel paralelo assumível por SET ROLE. Um login só entra neste ramo se for membro de idp_admin e
    -- puder assumir, ele mesmo incluído, papel com USAGE de idp_admin. A matriz recusa concessão feita a terceiros.
    SELECT string_agg(DISTINCT s.rolname::text || ' por ' || r.rolname::text, ', ') INTO v_wrong
      FROM pg_roles s
      JOIN pg_roles r ON pg_has_role(s.oid, r.oid, 'SET')
     WHERE v_rename
       AND (s.rolname = 'idp_admin'
            OR (s.rolcanlogin AND NOT s.rolsuper AND s.rolname <> 'idp_migrator'
                AND pg_has_role(s.oid, 'idp_admin', 'MEMBER')
                AND EXISTS (SELECT 1 FROM pg_roles p
                             WHERE pg_has_role(s.oid, p.oid, 'SET') AND pg_has_role(p.oid, 'idp_admin', 'USAGE'))))
       AND has_column_privilege(r.oid, 'public.realms'::regclass, 'display_name', 'UPDATE');
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: escrita direta do nome do realm: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- O hash de senha muda só pela função. Nem PUBLIC nem serviço escrevem a coluna, por tabela, coluna, herança
    -- ou papel assumível. A matriz não revoga concessão feita a terceiros: recusa.
    SELECT string_agg(s.name, ', ' ORDER BY s.name) INTO v_wrong
      FROM pg_attribute a
     CROSS JOIN LATERAL (
           SELECT 'PUBLIC'::text AS name WHERE has_column_privilege('public', a.attrelid, a.attnum, 'UPDATE')
           UNION ALL
           SELECT r.rolname::text FROM pg_roles r
            WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
              AND EXISTS (SELECT 1 FROM pg_roles g
                           WHERE g.rolname IN ('idp_runtime', 'idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                             AND pg_has_role(r.oid, g.oid, 'MEMBER'))
              AND EXISTS (SELECT 1 FROM pg_roles held
                           WHERE pg_has_role(r.oid, held.oid, 'MEMBER')
                             AND has_column_privilege(held.oid, a.attrelid, a.attnum, 'UPDATE'))) s
     WHERE a.attrelid = 'public.realm_users'::regclass AND a.attname = 'password_hash';
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: escrita direta do hash de senha: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V014: web e emissão da recuperação não se somam a outra autoridade, nem por SET sem herança.
    SELECT string_agg(DISTINCT x.kind || ' ao alcance de ' || r.rolname, '; ') INTO v_wrong
      FROM (VALUES ('operação da web',
                    ARRAY['request_password_recovery', 'check_password_recovery', 'consume_password_recovery'],
                    ARRAY['idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer']),
                   ('operação de emissão',
                    ARRAY['claim_password_recovery', 'prepare_password_recovery', 'finish_password_recovery'],
                    ARRAY['idp_operator', 'idp_admin', 'idp_mailer', 'idp_runtime']))
           AS x(kind, functions, others)
      JOIN pg_proc p ON p.pronamespace = to_regnamespace('idp_api') AND p.proname = ANY (x.functions)
      JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
      JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
       AND EXISTS (SELECT 1 FROM pg_roles g WHERE g.rolname = ANY (x.others) AND pg_has_role(r.oid, g.oid, 'MEMBER'));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: recuperação de senha: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V016 a V022, V024 e V025: a leitura do cliente, a intenção, o resgate, as concessões, a rotação, a introspecção
    -- e o UserInfo são só do runtime: nenhum outro login os alcança, por herança ou SET ROLE, e eles não se somam à
    -- autoridade de outro serviço. Vale também para a renomeação web da V034, idp_api.rename_realm; a entrada da CLI,
    -- em idp_installation, é administrativa e fica fora desta conferência.
    SELECT string_agg(DISTINCT CASE p.proname WHEN 'read_oauth_client' THEN 'leitura OAuth'
                                              WHEN 'redeem_oauth_code' THEN 'resgate OAuth'
                                              WHEN 'redeem_oauth_code_v2' THEN 'resgate OAuth'
                                              WHEN 'redeem_oauth_code_v3' THEN 'resgate OAuth'
                                              WHEN 'rotate_oauth_refresh' THEN 'refresh OAuth'
                                              WHEN 'list_oauth_grants' THEN 'concessão OAuth'
                                              WHEN 'revoke_oauth_grant' THEN 'concessão OAuth'
                                              WHEN 'authenticate_oauth_resource' THEN 'introspecção OAuth'
                                              WHEN 'introspect_oauth_access' THEN 'introspecção OAuth'
                                              WHEN 'issue_service_access' THEN 'emissão M2M'
                                                 WHEN 'manage_application' THEN 'gestão M2M'
                                                 WHEN 'read_active_assertion_key' THEN 'chave de asserção'
                                                 WHEN 'read_oauth_userinfo' THEN 'UserInfo OAuth'
                                                 WHEN 'redeem_oauth_code_v4' THEN 'resgate OAuth'
                                                 WHEN 'rename_realm' THEN 'renomeação de realm'
                                              ELSE 'intenção OAuth' END
                               || ' ao alcance de ' || r.rolname, '; ') INTO v_wrong
      FROM pg_proc p
      JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
      JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE p.pronamespace = to_regnamespace('idp_api')
       AND p.proname IN ('read_oauth_client', 'open_oauth_intent', 'prepare_oauth_intent', 'consume_oauth_login_proof',
                         'decide_oauth_intent', 'redeem_oauth_code', 'redeem_oauth_code_v2', 'list_oauth_grants',
                         'revoke_oauth_grant', 'prepare_oauth_consent_v2', 'decide_oauth_consent_v2',
                         'redeem_oauth_code_v3', 'rotate_oauth_refresh', 'authenticate_oauth_resource',
                         'introspect_oauth_access', 'read_oauth_userinfo', 'redeem_oauth_code_v4',
                         'issue_service_access', 'manage_application', 'read_active_assertion_key',
                         'open_oauth_intent_v2', 'consume_oauth_login_attempt', 'bind_oauth_login_session',
                         'check_oauth_silent', 'rename_realm', 'consume_oauth_login_attempt_v2')
       AND NOT r.rolsuper AND r.rolname <> 'idp_migrator'
       AND ((r.rolcanlogin AND r.rolname::text <> v_runtime)
            OR EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                          AND pg_has_role(r.oid, g.oid, 'MEMBER')));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V020: o núcleo do resgate é só do dono, em guarda própria, fora das entradas do runtime. Recusa concessão a
    -- qualquer outro papel ou a PUBLIC e quem alcança o dono; superusuários e idp_migrator são a manutenção confiável.
    SELECT string_agg(s.name, ', ' ORDER BY s.name) INTO v_wrong
      FROM (SELECT COALESCE(r.rolname::text, 'PUBLIC') AS name
              FROM pg_proc p
             CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
              LEFT JOIN pg_roles r ON r.oid = a.grantee
             WHERE p.oid = to_regprocedure('idp_api.redeem_oauth_code_core(uuid, uuid, text, bytea, text, text)')
               AND a.grantee <> p.proowner
             UNION
            SELECT r.rolname::text
              FROM pg_proc p
              JOIN pg_roles r ON pg_has_role(r.oid, p.proowner, 'MEMBER')
             WHERE p.oid = to_regprocedure('idp_api.redeem_oauth_code_core(uuid, uuid, text, bytea, text, text)')
               AND r.oid <> p.proowner AND NOT r.rolsuper AND r.rolname <> 'idp_migrator') AS s;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: núcleo do resgate: EXECUTE além do dono: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V021: os núcleos da preparação e da decisão são só do dono, na mesma regra do núcleo do resgate. Os predicados
    -- do MFA do alvo (V035) e do login recente para renomear realm (V036) também.
    SELECT string_agg(DISTINCT s.name, ', ') INTO v_wrong
      FROM (SELECT p.proname || ' para ' || COALESCE(r.rolname::text, 'PUBLIC') AS name
              FROM pg_proc p
             CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
              LEFT JOIN pg_roles r ON r.oid = a.grantee
             WHERE p.pronamespace = to_regnamespace('idp_api')
               AND p.proname IN ('prepare_oauth_consent_core', 'decide_oauth_consent_core',
                                 'oauth_authentication_current', 'oauth_target_mfa_required',
                                 'realm_rename_reauthentication_required')
               AND a.grantee <> p.proowner
             UNION ALL
            SELECT p.proname || ' para ' || r.rolname::text
              FROM pg_proc p
              JOIN pg_roles r ON pg_has_role(r.oid, p.proowner, 'MEMBER')
             WHERE p.pronamespace = to_regnamespace('idp_api')
               AND p.proname IN ('prepare_oauth_consent_core', 'decide_oauth_consent_core',
                                 'oauth_authentication_current', 'oauth_target_mfa_required',
                                 'realm_rename_reauthentication_required')
               AND r.oid <> p.proowner AND NOT r.rolsuper AND r.rolname <> 'idp_migrator') AS s;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: núcleo do consentimento: EXECUTE além do dono: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V022: a política do refresh é só do dono, na mesma regra.
    SELECT string_agg(DISTINCT s.name, ', ') INTO v_wrong
      FROM (SELECT COALESCE(r.rolname::text, 'PUBLIC') AS name
              FROM pg_proc p
             CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
              LEFT JOIN pg_roles r ON r.oid = a.grantee
             WHERE p.oid = to_regprocedure('idp_api.oauth_refresh_policy(uuid, uuid)') AND a.grantee <> p.proowner
             UNION ALL
            SELECT r.rolname::text
              FROM pg_proc p
              JOIN pg_roles r ON pg_has_role(r.oid, p.proowner, 'MEMBER')
             WHERE p.oid = to_regprocedure('idp_api.oauth_refresh_policy(uuid, uuid)')
               AND r.oid <> p.proowner AND NOT r.rolsuper AND r.rolname <> 'idp_migrator') AS s;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: política do refresh: EXECUTE além do dono: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V030: depois do corte, V1, V2 e V3 só têm o dono. A matriz não revoga o que sobrou: recusa.
    SELECT string_agg(DISTINCT p.proname || ' para ' || COALESCE(r.rolname::text, 'PUBLIC'), ', ') INTO v_wrong
      FROM pg_proc p
     CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
      LEFT JOIN pg_roles r ON r.oid = a.grantee
     WHERE v_cut AND p.pronamespace = to_regnamespace('idp_api')
       AND p.proname IN ('redeem_oauth_code', 'redeem_oauth_code_v2', 'redeem_oauth_code_v3')
       AND a.grantee <> p.proowner;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: resgate legado: EXECUTE além do dono: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V017 a V019 e V022: nenhum serviço nem PUBLIC acessa a intenção, o consentimento, o resgate, as gerações do
    -- refresh ou a auditoria da concessão, por coluna, tabela, herança ou SET ROLE.
    SELECT string_agg(DISTINCT t.label || ': acesso direto de ' || s.label, '; ') INTO v_wrong
      FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held
            UNION ALL
            SELECT r.rolname::text, h.rolname
              FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE (g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                                   OR g.rolname::text = v_runtime)
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s
     CROSS JOIN (VALUES ('intenção OAuth', to_regclass('public.oauth_intents')),
                        ('intenção OAuth', to_regclass('public.oauth_consents')),
                        ('intenção OAuth', to_regclass('public.oauth_intent_controls')),
                        ('resgate OAuth', to_regclass('public.oauth_redemptions')),
                        ('concessão OAuth', to_regclass('public.oauth_grant_revocations')),
                        ('refresh OAuth', to_regclass('public.oauth_refresh_generations'))) AS t(label, relation)
     WHERE has_any_column_privilege(s.held, t.relation, 'SELECT, INSERT, UPDATE, REFERENCES')
        OR has_table_privilege(s.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
        OR has_table_privilege(s.held, t.relation, v_maintain);
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V017 a V020, V022 e V023: o dono da API não faz manutenção da intenção, do consentimento, do resgate, da
    -- auditoria, das credenciais nem das gerações do refresh.
    SELECT string_agg(DISTINCT t.name, ', ') INTO v_wrong
      FROM pg_roles r JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
     CROSS JOIN (VALUES ('oauth_intents', to_regclass('public.oauth_intents')),
                        ('oauth_consents', to_regclass('public.oauth_consents')),
                       ('oauth_intent_controls', to_regclass('public.oauth_intent_controls')),
                        ('oauth_redemptions', to_regclass('public.oauth_redemptions')),
                        ('oauth_grant_revocations', to_regclass('public.oauth_grant_revocations')),
                        ('oauth_client_credentials', to_regclass('public.oauth_client_credentials')),
                        ('oauth_refresh_generations', to_regclass('public.oauth_refresh_generations')),
                        ('oauth_introspection_credentials', to_regclass('public.oauth_introspection_credentials')),
                        ('mfa_factors', to_regclass('public.mfa_factors')),
                        ('mfa_enrollments', to_regclass('public.mfa_enrollments')),
                        ('mfa_enrollment_authorizations', to_regclass('public.mfa_enrollment_authorizations')),
                        ('mfa_recovery_codes', to_regclass('public.mfa_recovery_codes')))
                   AS t(name, relation)
     WHERE r.rolname = 'idp_api_owner' AND has_table_privilege(held.oid, t.relation, v_maintain);
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: privilégio excessivo de MAINTAIN em %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V020 e V023: a gestão de credencial não fica ao alcance da web nem dos emissores, por herança ou SET ROLE.
    SELECT string_agg(DISTINCT CASE WHEN p.proname LIKE '%introspection%' THEN 'credencial de introspecção'
                                    ELSE 'credencial OAuth' END
                               || ': gestão ao alcance de ' || r.rolname, '; ') INTO v_wrong
      FROM pg_proc p
      JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
      JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE p.pronamespace = to_regnamespace('idp_api')
       AND p.proname IN ('add_oauth_client_credential', 'retire_oauth_client_credential',
                         'add_oauth_introspection_credential', 'retire_oauth_introspection_credential')
       AND NOT r.rolsuper AND r.rolname <> 'idp_migrator'
       AND EXISTS (SELECT 1 FROM pg_roles g
                    WHERE g.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
                      AND pg_has_role(r.oid, g.oid, 'MEMBER'));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V021: a política de refresh é do operador; web e emissores não a alcançam, por herança ou SET ROLE.
    SELECT string_agg(DISTINCT r.rolname::text, ', ') INTO v_wrong
      FROM pg_proc p
      JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
      JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE p.pronamespace = to_regnamespace('idp_api')
       AND p.proname = 'set_client_refresh'
       AND NOT r.rolsuper AND r.rolname <> 'idp_migrator'
       AND EXISTS (SELECT 1 FROM pg_roles g
                    WHERE g.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
                      AND pg_has_role(r.oid, g.oid, 'MEMBER'));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: política de refresh: gestão ao alcance de %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V020 e V023: nenhum serviço lê o verificador. O operador lê o resto, sem repasse; nenhum outro serviço nem
    -- PUBLIC acessa as tabelas de credencial. Na V023 o resto são só as colunas listadas.
    SELECT string_agg(DISTINCT t.label || ': acesso direto de ' || s.label, '; ') INTO v_wrong
      FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held, false AS diagnosis
            UNION ALL
            SELECT r.rolname::text, h.rolname,
                   pg_has_role(r.oid, 'idp_operator', 'MEMBER') AND NOT pg_has_role(r.oid, 'idp_runtime', 'MEMBER')
                   AND NOT COALESCE(pg_has_role(r.oid, to_regrole('idp_mailer'), 'MEMBER'), false)
                   AND NOT COALESCE(pg_has_role(r.oid, to_regrole('idp_recovery_issuer'), 'MEMBER'), false)
              FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE (g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                                   OR g.rolname::text = v_runtime)
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s
     CROSS JOIN (VALUES ('credencial OAuth', to_regclass('public.oauth_client_credentials'), NULL::text[]),
                        ('credencial de introspecção', to_regclass('public.oauth_introspection_credentials'),
                         ARRAY['id', 'realm_id', 'resource_id', 'slot', 'actor_role', 'connection_role',
                               'correlation', 'created_at', 'retired_at', 'retired_actor_role',
                               'retired_connection_role', 'retire_correlation']))
          AS t(label, relation, readable)
     WHERE EXISTS (SELECT 1 FROM pg_attribute a
                    CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
                    WHERE a.attrelid = t.relation
                      AND a.attnum > 0 AND NOT a.attisdropped
                      AND has_column_privilege(s.held, a.attrelid, a.attnum, p)
                      AND (has_column_privilege(s.held, a.attrelid, a.attnum, p || ' WITH GRANT OPTION')
                           OR NOT (p = 'SELECT' AND s.diagnosis AND a.attname <> 'secret_hash'
                                   AND (t.readable IS NULL OR a.attname::text = ANY (t.readable)))))
        OR has_table_privilege(s.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
        OR has_table_privilege(s.held, t.relation, v_maintain);
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V026: nem a web nem os emissores administram diretamente credenciais ou tokens.
    SELECT string_agg(DISTINCT t.relname, ', ') INTO v_wrong
      FROM pg_roles r JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
      CROSS JOIN pg_class t
     WHERE r.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
       AND t.relnamespace='public'::regnamespace
       AND t.relname IN ('service_identities','service_credentials','service_tokens','service_events',
                         'service_assertion_uses')
       AND (has_any_column_privilege(held.oid,t.oid,'SELECT, INSERT, UPDATE, REFERENCES')
            OR has_table_privilege(held.oid,t.oid,'DELETE, TRUNCATE, TRIGGER')
            OR has_table_privilege(held.oid,t.oid,v_maintain));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: tabela de serviço exposta: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V031: o emissor por asserção não tem login, atributo nem ADMIN, não se liga a outro papel, não executa outra
    -- função e não alcança tabela. Assim web e demais serviços não chegam à emissão, por herança ou SET ROLE.
    SELECT string_agg(DISTINCT x.problem, '; ') INTO v_wrong
      FROM (SELECT 'atributo administrativo ou login' AS problem FROM pg_roles
             WHERE rolname = 'idp_assertion_issuer'
               AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
            UNION ALL
            SELECT 'ADMIN em ' || r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
             WHERE m.roleid = to_regrole('idp_assertion_issuer') AND m.admin_option AND NOT r.rolsuper
            UNION ALL
            SELECT format('%s acumula o papel %s', r.rolname, g.rolname)
              FROM pg_roles r JOIN pg_roles g ON pg_has_role(r.oid, g.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_assertion_issuer'), 'MEMBER')
               AND g.rolname <> 'idp_assertion_issuer'
               AND (g.oid <> r.oid
                    OR r.rolname::text IN (v_runtime, 'idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer',
                                           'idp_mfa_verifier'))
            UNION ALL
            SELECT format('%s executa %s', r.rolname, p.proname)
              FROM pg_roles r
              JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
              JOIN pg_proc p ON p.pronamespace = to_regnamespace('idp_api')
                            AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_assertion_issuer'), 'MEMBER')
               AND p.proname <> 'issue_assertion_service_access'
            UNION ALL
            SELECT format('%s alcança a tabela %s', r.rolname, c.relname)
              FROM pg_roles r
              JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
             CROSS JOIN pg_class c
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_assertion_issuer'), 'MEMBER')
               AND c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
               AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                    OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER')
                    OR has_table_privilege(held.oid, c.oid, v_maintain))) AS x;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: emissor por asserção: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V008: o runtime lê o cliente só pela função; nem direto, nem por coluna, PUBLIC, herança ou SET ROLE.
    SELECT string_agg(DISTINCT held.rolname, ', ') INTO v_wrong
      FROM pg_roles r JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE r.rolname::text = v_runtime
       AND (has_any_column_privilege(held.oid, to_regclass('public.application_clients'),
                                     'SELECT, INSERT, UPDATE, REFERENCES')
            OR has_table_privilege(held.oid, to_regclass('public.application_clients'), 'DELETE, TRUNCATE, TRIGGER')
            OR has_table_privilege(held.oid, to_regclass('public.application_clients'), v_maintain));
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: cliente: acesso direto do runtime a application_clients por %', v_wrong
            USING ERRCODE = '42501';
    END IF;

    -- V016: o dono da API não faz manutenção do cliente.
    SELECT string_agg(DISTINCT held.rolname, ', ') INTO v_wrong
      FROM pg_roles r JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
     WHERE r.rolname = 'idp_api_owner'
       AND has_table_privilege(held.oid, to_regclass('public.application_clients'), v_maintain);
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: cliente: privilégio excessivo: application_clients:MAINTAIN por %', v_wrong
            USING ERRCODE = '42501';
    END IF;

    -- V013: a fila de entrega não é acessada pela web, pelo provisionador, pelo emissor ou por PUBLIC; o operador lê
    -- só o diagnóstico, sem repasse. Concessão a terceiros não é revogada: a matriz recusa.
    SELECT string_agg(DISTINCT s.label, ', ') INTO v_wrong
      FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held, false AS diagnosis
            UNION ALL
            SELECT r.rolname::text, h.rolname,
                   pg_has_role(r.oid, 'idp_operator', 'MEMBER') AND NOT pg_has_role(r.oid, 'idp_runtime', 'MEMBER')
                   AND NOT COALESCE(pg_has_role(r.oid, to_regrole('idp_mailer'), 'MEMBER'), false)
                   AND NOT COALESCE(pg_has_role(r.oid, to_regrole('idp_recovery_issuer'), 'MEMBER'), false)
              FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname IN ('idp_runtime', 'idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s
     WHERE EXISTS (SELECT 1 FROM pg_attribute a
                    CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
                    WHERE a.attrelid = to_regclass('public.invitation_deliveries')
                      AND a.attnum > 0 AND NOT a.attisdropped
                      AND has_column_privilege(s.held, a.attrelid, a.attnum, p)
                      AND (has_column_privilege(s.held, a.attrelid, a.attnum, p || ' WITH GRANT OPTION')
                           OR NOT (p = 'SELECT' AND s.diagnosis
                                   AND a.attname IN ('delivery_id', 'realm_id', 'application_id', 'user_id', 'status',
                                                     'attempts', 'max_attempts', 'next_attempt_at', 'last_attempt_at',
                                                     'last_outcome', 'last_stage', 'last_code', 'reprocessed_at',
                                                     'reprocessed_by', 'reprocess_correlation', 'created_at'))))
        OR has_table_privilege(s.held, to_regclass('public.invitation_deliveries'), 'DELETE, TRUNCATE, TRIGGER');
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: fila de entrega: acesso indevido de %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V014: nenhum serviço nem PUBLIC acessa a tabela de recuperação, por coluna, tabela, herança ou SET ROLE.
    SELECT string_agg(DISTINCT s.label, ', ') INTO v_wrong
      FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held
            UNION ALL
            SELECT r.rolname::text, h.rolname
              FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname IN ('idp_runtime', 'idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s
     WHERE has_any_column_privilege(s.held, to_regclass('public.password_recoveries'),
                                    'SELECT, INSERT, UPDATE, REFERENCES')
        OR has_table_privilege(s.held, to_regclass('public.password_recoveries'), 'DELETE, TRUNCATE, TRIGGER');
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: recuperação de senha: acesso indevido de %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V029: na sessão, o runtime só insere as colunas do login e só atualiza as de atividade; nenhum outro serviço nem
    -- PUBLIC insere ou atualiza. Vale por tabela, coluna, herança ou SET ROLE. A matriz não revoga concessão feita a
    -- terceiros: recusa.
    SELECT string_agg(DISTINCT s.label, ', ') INTO v_wrong
      FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held, false AS web
            UNION ALL
            SELECT r.rolname::text, h.rolname, r.rolname::text IN (v_runtime, 'idp_runtime')
              FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
             WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE (g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                                   OR g.rolname::text IN (v_runtime, 'idp_runtime'))
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s
     WHERE EXISTS (SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = 'public.realm_sessions'::regclass AND a.attnum > 0 AND NOT a.attisdropped
                      AND ((has_column_privilege(s.held, a.attrelid, a.attnum, 'INSERT')
                            AND NOT (s.web AND a.attname IN ('token_hash', 'realm_id', 'user_id', 'idle_expires_at',
                                                             'absolute_expires_at')))
                           OR (has_column_privilege(s.held, a.attrelid, a.attnum, 'UPDATE')
                               AND NOT (s.web AND a.attname IN ('last_seen_at', 'idle_expires_at')))))
        OR has_table_privilege(s.held, 'public.realm_sessions', 'TRUNCATE, TRIGGER');
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: sessão: escrita além do login e do toque: %', v_wrong USING ERRCODE = '42501';
    END IF;

    -- V029: o verificador não se soma a outro papel, não acessa tabela e não executa outra função da API; fator, pendência,
    -- autorização e códigos não ficam ao alcance de serviço nem de PUBLIC; as funções do fator só do verificador e a
    -- autorização só do operador. Vale por herança ou SET ROLE. A matriz não revoga concessão feita a terceiros: recusa.
    SELECT string_agg(DISTINCT s.item, '; ') INTO v_wrong
      FROM (SELECT 'com ADMIN: ' || r.rolname::text AS item
              FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
             WHERE m.roleid = to_regrole('idp_mfa_verifier') AND m.admin_option AND NOT r.rolsuper
             UNION ALL
            SELECT 'acumula papel: ' || r.rolname::text
              FROM pg_roles r
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_mfa_verifier'), 'MEMBER')
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer',
                                                      'idp_api_owner', 'idp_assertion_issuer',
                                                      'idp_runtime', v_runtime)
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))
             UNION ALL
            SELECT r.rolname::text || ' executa ' || p.proname::text
              FROM pg_roles r
              JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
              JOIN pg_proc p ON p.pronamespace = to_regnamespace('idp_api')
                            AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_mfa_verifier'), 'MEMBER')
               AND p.proname NOT IN ('mfa_challenge', 'publish_mfa_session', 'begin_mfa_enrollment',
                                     'mfa_enrollment_challenge', 'confirm_mfa_enrollment', 'redeem_mfa_recovery_code',
                                     'publish_bound_mfa_session')
             UNION ALL
            SELECT r.rolname::text || ' acessa ' || c.relname::text
              FROM pg_roles r
              JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
              JOIN pg_class c ON c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
             WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_mfa_verifier'), 'MEMBER')
               AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                    OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER'))
             UNION ALL
            SELECT 'fator ao alcance de ' || x.label
              FROM (SELECT 'PUBLIC'::text AS label, 'public'::name AS held
                    UNION ALL
                    SELECT r.rolname::text, h.rolname
                      FROM pg_roles r JOIN pg_roles h ON pg_has_role(r.oid, h.oid, 'MEMBER')
                     WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
                       AND EXISTS (SELECT 1 FROM pg_roles g
                                    WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_mailer',
                                                              'idp_recovery_issuer', 'idp_mfa_verifier',
                                                              'idp_runtime', v_runtime)
                                      AND pg_has_role(r.oid, g.oid, 'MEMBER'))) x
             CROSS JOIN (VALUES (to_regclass('public.mfa_factors')), (to_regclass('public.mfa_enrollments')),
                                (to_regclass('public.mfa_enrollment_authorizations')),
                                (to_regclass('public.mfa_recovery_codes'))) AS t(relation)
             WHERE has_any_column_privilege(x.held, t.relation, 'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(x.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(x.held, t.relation, v_maintain)
             UNION ALL
            SELECT p.proname::text || ' ao alcance de ' || r.rolname::text
              FROM pg_proc p
              JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
              JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
             WHERE p.pronamespace = to_regnamespace('idp_api')
               AND p.proname IN ('mfa_challenge', 'publish_mfa_session', 'begin_mfa_enrollment',
                                 'mfa_enrollment_challenge', 'confirm_mfa_enrollment', 'redeem_mfa_recovery_code',
                                 'publish_bound_mfa_session')
               AND NOT r.rolsuper AND r.rolname <> 'idp_migrator' AND r.oid <> p.proowner
               AND NOT pg_has_role(r.oid, to_regrole('idp_mfa_verifier'), 'MEMBER')
             UNION ALL
            SELECT p.proname::text || ' ao alcance de ' || r.rolname::text
              FROM pg_proc p
              JOIN pg_roles held ON has_function_privilege(held.oid, p.oid, 'EXECUTE')
              JOIN pg_roles r ON pg_has_role(r.oid, held.oid, 'MEMBER')
             WHERE p.pronamespace = to_regnamespace('idp_api')
               AND p.proname = 'authorize_mfa_enrollment'
               AND NOT r.rolsuper AND r.rolname <> 'idp_migrator'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname::text IN ('idp_mailer', 'idp_recovery_issuer', 'idp_mfa_verifier',
                                                      'idp_runtime', v_runtime)
                              AND pg_has_role(r.oid, g.oid, 'MEMBER'))) s;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION 'grants: verificador: %', v_wrong USING ERRCODE = '42501';
    END IF;
END
$grants$;
