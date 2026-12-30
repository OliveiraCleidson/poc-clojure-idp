-- V034: renomear realm pela web, com o mandato da instalação, e pela CLI SQL (ADM-11, TEN-02, AUTH-10, SES-05).
-- Exige V028 (mandato), V029 (fator da sessão) e o bootstrap da API. Reexecutável pelo migrate.

-- Tentativas autorizadas de renomear, inclusive alvo ausente e nome igual. Sem nome, token ou dado pessoal. O ator da
-- web é o titular derivado da sessão; na CLI só há o papel SQL.
CREATE TABLE IF NOT EXISTS idp_installation.realm_rename_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_realm_id uuid,
    actor_user_id uuid,
    actor_role text NOT NULL,
    connection_role text NOT NULL DEFAULT session_user,
    target_realm_id uuid NOT NULL,
    result text NOT NULL CHECK (result IN ('ok', 'not_found')),
    changed boolean NOT NULL,
    correlation uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT realm_rename_events_actor_check CHECK ((actor_realm_id IS NULL) = (actor_user_id IS NULL)),
    CONSTRAINT realm_rename_events_absent_check CHECK (result = 'ok' OR NOT changed)
);
REVOKE ALL ON idp_installation.realm_rename_events FROM PUBLIC;
GRANT SELECT ON idp_installation.realm_rename_events TO idp_operator;
GRANT INSERT (actor_realm_id, actor_user_id, actor_role, target_realm_id, result, changed, correlation)
    ON idp_installation.realm_rename_events TO idp_api_owner;

-- O resto do que a função web lê já foi concedido ao dono pela V006, V010, V013, V016, V020, V029 e V030.
GRANT UPDATE (display_name) ON public.realms TO idp_api_owner;
GRANT SELECT (realm_id, console_application_id, console_client_id, console_redirect_uri, administrator_user_id)
    ON idp_installation.master TO idp_api_owner;

-- Entrada da CLI. Mantém o contrato publicado do nome (poc-idp.realms/validate-name e V001): sem teto e sem recusa de
-- controles; branco é o de Character/isWhitespace. Vale para o realm master e antes do mandato. Trava só o alvo: chamar
-- em transação própria. Alvo ausente na trava da linha devolve zero linhas, sem nova busca.
CREATE OR REPLACE FUNCTION idp_installation.rename_realm(p_target uuid, p_name text, p_correlation uuid)
RETURNS TABLE (id uuid, display_name text, active boolean, created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $rename$
DECLARE
    v_actor text := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user::text);
    v_old_lock_timeout text := current_setting('lock_timeout');
    v_limit_ms integer;
    v_remaining_ms integer;
    v_deadline timestamptz;
    v_changed boolean := false;
    v_found boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rename_realm exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    -- Sem o papel idp_admin no banco, to_regrole é nulo e a chamada é recusada.
    IF NOT COALESCE(pg_has_role(session_user, to_regrole('idp_admin'), 'MEMBER')
                    AND pg_has_role(v_actor, to_regrole('idp_admin'), 'USAGE'), false) THEN
        RAISE EXCEPTION 'rename_realm exige idp_admin' USING ERRCODE = '42501';
    END IF;
    IF p_target IS NULL OR p_name IS NULL OR p_correlation IS NULL
       OR translate(p_name, E'\u0009\u000A\u000B\u000C\u000D\u001C\u001D\u001E\u001F\u0020\u1680'
                            || E'\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2008\u2009\u200A'
                            || E'\u2028\u2029\u205F\u3000', '') = '' THEN
        RAISE EXCEPTION 'argumento inválido em rename_realm' USING ERRCODE = '22023';
    END IF;

    -- O orçamento de 5 s é conferido entre os passos, e cada um começa com o que resta. lock_timeout vale por
    -- aquisição, sem promessa de teto acumulado de espera. Um limite positivo menor da conexão vale como está. O erro
    -- desfaz o valor local junto com a transação.
    SELECT CASE WHEN s.setting::integer <= 0 OR s.setting::integer > 5000 THEN 5000 ELSE s.setting::integer END
      INTO v_limit_ms FROM pg_catalog.pg_settings s WHERE s.name = 'lock_timeout';
    v_deadline := clock_timestamp() + interval '5 seconds';
    FOR v_step IN 1..2 LOOP
        v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
        IF v_remaining_ms < 1 THEN
            RAISE EXCEPTION 'prazo das travas de rename_realm esgotado' USING ERRCODE = '55P03';
        END IF;
        PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_limit_ms)::text || 'ms', true);
        IF v_step = 1 THEN
            PERFORM pg_advisory_xact_lock(hashtextextended(p_target::text, 0));
        ELSE
            PERFORM 1 FROM public.realms r WHERE r.id = p_target FOR NO KEY UPDATE;
            -- A presença é a que a trava da linha viu; FOUND só vale até o próximo comando.
            v_found := FOUND;
        END IF;
    END LOOP;

    -- Ausente não é relido: um INSERT concorrente não transforma not_found em resposta com linha.
    IF v_found THEN
        UPDATE public.realms r SET display_name = p_name
         WHERE r.id = p_target AND r.display_name IS DISTINCT FROM p_name;
        v_changed := FOUND;
        RETURN QUERY SELECT r.id, r.display_name, r.active, r.created_at FROM public.realms r WHERE r.id = p_target;
    END IF;
    INSERT INTO idp_installation.realm_rename_events(actor_role, target_realm_id, result, changed, correlation)
    VALUES (v_actor, p_target, CASE WHEN v_found THEN 'ok' ELSE 'not_found' END, v_changed, p_correlation);
    PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
END
$rename$;
ALTER FUNCTION idp_installation.rename_realm(uuid, text, uuid) OWNER TO idp_migrator;
REVOKE ALL ON FUNCTION idp_installation.rename_realm(uuid, text, uuid) FROM PUBLIC;

-- idp_admin deixa de escrever o nome fora da função auditada. Só converte quem já tinha UPDATE de tabela concedido
-- direto a ele (lido em relacl, sem contar PUBLIC, herança ou coluna): passa a ter a entrada da CLI e UPDATE só de
-- active e session_epoch. Sem essa concessão nada é concedido, nem por escrita parcial; em base nova quem provisiona é
-- a matriz. A reexecução encontra o papel já estreito e não muda nada. O USAGE do schema de instalação vem da herança
-- de idp_operator.
DO $admin$
DECLARE
    v_admin oid := to_regrole('idp_admin');
BEGIN
    IF v_admin IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
                WHERE c.oid = 'public.realms'::regclass AND a.grantee = v_admin AND a.privilege_type = 'UPDATE') THEN
        REVOKE UPDATE ON public.realms FROM idp_admin;
        GRANT UPDATE (active, session_epoch) ON public.realms TO idp_admin;
        GRANT EXECUTE ON FUNCTION idp_installation.rename_realm(uuid, text, uuid) TO idp_admin;
    END IF;
    -- Alcance efetivo do papel e de cada login não superusuário que o recebe: o que já tem (coluna, tabela, PUBLIC,
    -- herança) e o que assume por SET ROLE, inclusive um papel paralelo a idp_admin. Um login só entra neste ramo se
    -- for membro de idp_admin e puder assumir, ele mesmo incluído, papel com USAGE de idp_admin. Recusa sem revogar
    -- concessão feita a terceiros. idp_migrator é o dono da tabela.
    IF EXISTS (
        SELECT 1 FROM pg_roles s
          JOIN pg_roles r ON pg_has_role(s.oid, r.oid, 'SET')
         WHERE (s.oid = v_admin
                OR (s.rolcanlogin AND NOT s.rolsuper AND s.rolname <> 'idp_migrator'
                    AND pg_has_role(s.oid, v_admin, 'MEMBER')
                    AND EXISTS (SELECT 1 FROM pg_roles p
                                 WHERE pg_has_role(s.oid, p.oid, 'SET') AND pg_has_role(p.oid, v_admin, 'USAGE'))))
           AND has_column_privilege(r.oid, 'public.realms'::regclass, 'display_name', 'UPDATE')
    ) THEN
        RAISE EXCEPTION 'realms: idp_admin ou login que o recebe mantém escrita direta do nome' USING ERRCODE = '42501';
    END IF;
END
$admin$;

SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

-- Entrada web. A autoridade vem só da sessão do titular no realm master (p_origin); não há caminho sem token. Recusa
-- de autoridade é igual com alvo ausente ou existente. Só muda display_name: não toca sessões nem gerações. Chamar em
-- transação própria.
CREATE OR REPLACE FUNCTION idp_api.rename_realm(
    p_origin uuid, p_target uuid, p_name text, p_session_token text, p_correlation uuid
) RETURNS TABLE (rename_status text, name_changed boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $rename$
DECLARE
    v_invoker_setting text := current_setting('role');
    v_digest bytea;
    v_now timestamptz;
    v_user uuid;
    v_authorized boolean;
    v_found boolean := false;
    v_status text;
    v_changed boolean := false;
    v_old_lock_timeout text := current_setting('lock_timeout');
    v_limit_ms integer;
    v_remaining_ms integer;
    v_deadline timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rename_realm exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    -- Nome: 1 a 120 caracteres, sem controles (o regex usa faixas por código, não por locale) e não só de espaços
    -- Unicode. Não normaliza.
    IF p_origin IS NULL OR p_target IS NULL OR p_origin = p_target OR p_correlation IS NULL OR p_name IS NULL
       OR char_length(p_name) > 120
       OR p_name ~ E'[\u0001-\u001F\u007F-\u009F]'
       OR translate(p_name, E'\u0020\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007'
                            || E'\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000', '') = '' THEN
        RETURN QUERY SELECT 'invalid_request'::text, false;
        RETURN;
    END IF;
    v_digest := sha256(convert_to(p_session_token, 'UTF8'));

    -- A primeira volta filtra antes de qualquer trava, sem olhar o alvo. A segunda relê em comando novo, com o relógio
    -- atual, depois de todas as esperas.
    FOR v_pass IN 1..2 LOOP
        v_now := clock_timestamp();
        -- Sessão sem fator tem mfa_credential_id nulo e não casa com mfa_factors. O console é conferido como na V028:
        -- cliente e callback exatos, ativo, e o último evento da conta na aplicação é grant.
        SELECT s.user_id,
               EXISTS (SELECT 1 FROM public.mfa_factors f
                        WHERE f.realm_id = s.realm_id AND f.user_id = s.user_id
                          AND f.credential_id = s.mfa_credential_id)
               AND EXISTS (
                   SELECT 1 FROM idp_installation.master m
                    WHERE m.realm_id = s.realm_id AND m.administrator_user_id = s.user_id
                      AND EXISTS (SELECT 1 FROM public.application_clients c
                                   WHERE c.realm_id = m.realm_id AND c.application_id = m.console_application_id
                                     AND c.id = m.console_client_id AND c.redirect_uri = m.console_redirect_uri
                                     AND c.suspended_at IS NULL)
                      AND EXISTS (SELECT 1 FROM public.application_access_events e
                                   WHERE e.realm_id = m.realm_id AND e.application_id = m.console_application_id
                                     AND e.user_id = s.user_id AND e.action = 'grant'
                                     AND NOT EXISTS (SELECT 1 FROM public.application_access_events newer
                                                      WHERE newer.realm_id = e.realm_id
                                                        AND newer.application_id = e.application_id
                                                        AND newer.user_id = e.user_id AND newer.id > e.id)))
          INTO v_user, v_authorized
          FROM public.realm_sessions s
          JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id AND u.active
          JOIN public.realms r ON r.id = s.realm_id AND r.active
         WHERE s.realm_id = p_origin AND s.token_hash = v_digest
           AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now;
        IF NOT FOUND THEN
            v_status := 'session_invalid';
            EXIT;
        END IF;
        IF NOT v_authorized THEN
            v_status := 'forbidden';
            EXIT;
        END IF;

        IF v_pass = 1 THEN
            -- Instalação compartilhada, os dois realms em ordem de UUID e só então a linha do alvo. FOR NO KEY UPDATE
            -- não bloqueia o FOR KEY SHARE dos pedidos da V014, que esperam 1 ms. O orçamento de 5 s é conferido entre
            -- os passos e lock_timeout vale por aquisição, sem promessa de teto acumulado de espera; um limite positivo
            -- menor da conexão vale como está.
            SELECT CASE WHEN g.setting::integer <= 0 OR g.setting::integer > 5000 THEN 5000
                        ELSE g.setting::integer END
              INTO v_limit_ms FROM pg_catalog.pg_settings g WHERE g.name = 'lock_timeout';
            v_deadline := clock_timestamp() + interval '5 seconds';
            FOR v_step IN 1..4 LOOP
                v_remaining_ms := floor(extract(epoch FROM v_deadline - clock_timestamp()) * 1000);
                IF v_remaining_ms < 1 THEN
                    RAISE EXCEPTION 'prazo das travas de rename_realm esgotado' USING ERRCODE = '55P03';
                END IF;
                PERFORM set_config('lock_timeout', LEAST(v_remaining_ms, v_limit_ms)::text || 'ms', true);
                CASE v_step
                    WHEN 1 THEN
                        PERFORM pg_advisory_xact_lock_shared(
                            hashtextextended('poc-idp-installation-master', 0));
                    WHEN 2 THEN
                        PERFORM pg_advisory_xact_lock(hashtextextended(LEAST(p_origin, p_target)::text, 0));
                    WHEN 3 THEN
                        PERFORM pg_advisory_xact_lock(hashtextextended(GREATEST(p_origin, p_target)::text, 0));
                    ELSE
                        PERFORM 1 FROM public.realms r WHERE r.id = p_target FOR NO KEY UPDATE;
                        v_found := FOUND;
                END CASE;
            END LOOP;
        END IF;
    END LOOP;

    -- A autoridade já foi relida. Alvo ausente na trava da linha não é procurado de novo.
    IF v_status IS NULL THEN
        IF v_found THEN
            UPDATE public.realms r SET display_name = p_name
             WHERE r.id = p_target AND r.display_name IS DISTINCT FROM p_name;
            v_changed := FOUND;
        END IF;
        v_status := CASE WHEN v_found THEN 'ok' ELSE 'not_found' END;
        INSERT INTO idp_installation.realm_rename_events
            (actor_realm_id, actor_user_id, actor_role, target_realm_id, result, changed, correlation)
        VALUES
            (p_origin, v_user,
             CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END,
             p_target, v_status, v_changed, p_correlation);
    END IF;
    PERFORM set_config('lock_timeout', v_old_lock_timeout, true);
    RETURN QUERY SELECT v_status, v_changed;
END
$rename$;
REVOKE ALL ON FUNCTION idp_api.rename_realm(uuid, uuid, text, text, uuid) FROM PUBLIC;

-- Entre os consumidores, só o runtime configurado executa.
DO $runtime_grant$
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION idp_api.rename_realm(uuid, uuid, text, text, uuid) TO %I',
                   COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime'));
END
$runtime_grant$;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
