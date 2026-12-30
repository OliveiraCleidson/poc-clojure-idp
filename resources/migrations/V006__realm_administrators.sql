-- V006: administrador fixo do realm (TEN-04, ID-09).
-- Exige o bootstrap do DBA neste banco: papel idp_api_owner e schema idp_api (test/fixtures/api-bootstrap.sql).
-- Reexecutada junto com V001..V005 na mesma transação; o REVOKE abaixo desfaz o regrant da V005 antes do commit.

-- >>> fronteira idp_api (bloco idêntico em api-bootstrap.sql e V006; o teste de integração compara)
-- Não presume que papel, schema ou função preexistentes sejam seguros. Só lê o catálogo; recusa antes de alterar.
DO $boundary$
DECLARE
    v_owner oid := (SELECT oid FROM pg_roles WHERE rolname = 'idp_api_owner');
    v_runtime text := COALESCE(NULLIF(current_setting('idp.runtime_login', true), ''), 'idp_runtime');
    v_schema oid := to_regnamespace('idp_api');
    v_install_schema oid := to_regnamespace('idp_installation');
    v_install_pred oid := to_regprocedure('idp_installation.is_installation_admin(uuid, uuid)');
    v_database oid := (SELECT oid FROM pg_database WHERE datname = current_database());
    v_grantees name[];
    v_mailers name[];
    v_issuers name[];
    v_verifiers name[];
    v_asserters name[];
    -- 'final' é a repetição que o migrate faz depois de criar os objetos, na mesma transação.
    v_stage text := COALESCE(current_setting('poc_idp.boundary_stage', true), '');
    v_queue oid := to_regclass('public.invitation_deliveries');
    v_enqueue oid := to_regprocedure('public.enqueue_invitation_delivery()');
    v_recovery oid := to_regclass('public.password_recoveries');
    v_clients oid := to_regclass('public.application_clients');
    -- MAINTAIN existe desde o PostgreSQL 17. No 16 fica nulo, has_table_privilege devolve nulo e o nome não é enviado.
    v_maintain text := CASE WHEN current_setting('server_version_num')::int >= 170000 THEN 'MAINTAIN' END;
    -- Corte do resgate legado (V030): com a V4, ou com a leitura do fator que só a V030 dá ao dono, V1, V2 e V3 são só
    -- do dono. Sem as duas é a origem histórica, em que o runtime ainda resgata por elas.
    v_cut boolean := EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace = to_regnamespace('idp_api')
                                      AND proname = 'redeem_oauth_code_v4')
        OR EXISTS (SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = to_regclass('public.realm_sessions') AND a.attname = 'mfa_credential_id'
                      AND NOT a.attisdropped AND has_column_privilege(v_owner, a.attrelid, a.attnum, 'SELECT'));
    v_found text;
BEGIN
    -- Podem usar a API: o operador, o login efetivo e os logins que o DBA já deixou sem log de parâmetros aqui.
    SELECT ARRAY['idp_operator', v_runtime]::name[] || COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_grantees
      FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole
     WHERE s.setdatabase = v_database
       AND s.setconfig @> ARRAY['log_parameter_max_length=0', 'log_parameter_max_length_on_error=0'];
    -- O emissor e quem recebe o papel dele só executam a entrega, mas seguem sob a guarda do hash e do dono.
    SELECT COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_mailers
      FROM pg_roles r WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_mailer'), 'MEMBER');
    -- O emissor da recuperação (V014) tem papel próprio: a credencial dele é autoridade de emissão de senha.
    SELECT COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_issuers
      FROM pg_roles r WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_recovery_issuer'), 'MEMBER');
    -- O verificador humano (V029) tem login próprio: só pede o desafio e publica a sessão forte.
    SELECT COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_verifiers
      FROM pg_roles r WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_mfa_verifier'), 'MEMBER');
    -- Emissor por asserção (V031): o papel e quem o recebe. Só emitem; não somam outra autoridade.
    SELECT COALESCE(array_agg(r.rolname), ARRAY[]::name[]) INTO v_asserters
      FROM pg_roles r WHERE NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_assertion_issuer'), 'MEMBER');

    -- Funções legítimas são as de assinatura exata; a lista pode ser vazia e nunca contém NULL.
    -- No aceite de convite, na troca e na recuperação de senha só o runtime configurado executa; parâmetro de log
    -- não autoriza.
    WITH legit(fn, name, grantees) AS (
        SELECT p.oid, p.proname::text,
               CASE WHEN p.proname = 'account_write'
                        THEN ARRAY(SELECT g FROM unnest(v_grantees) AS g
                                    WHERE g <> ALL (v_mailers) AND g <> ALL (v_issuers)
                                      AND g <> ALL (v_verifiers) AND g <> ALL (v_asserters))
                    WHEN p.proname IN ('mfa_challenge', 'publish_mfa_session', 'begin_mfa_enrollment',
                                       'mfa_enrollment_challenge', 'confirm_mfa_enrollment',
                                       'redeem_mfa_recovery_code', 'publish_bound_mfa_session')
                        THEN ARRAY['idp_mfa_verifier']::name[]
                    WHEN p.proname IN ('claim_invitation_delivery', 'finish_invitation_delivery')
                        THEN ARRAY['idp_mailer']::name[]
                    WHEN p.proname IN ('claim_password_recovery', 'prepare_password_recovery',
                                       'finish_password_recovery')
                        THEN ARRAY['idp_recovery_issuer']::name[]
                    WHEN p.proname = 'issue_assertion_service_access'
                        THEN ARRAY['idp_assertion_issuer']::name[]
                    WHEN p.proname IN ('retry_invitation_delivery', 'add_oauth_client_credential',
                                       'retire_oauth_client_credential', 'set_client_refresh',
                                       'add_oauth_introspection_credential', 'retire_oauth_introspection_credential',
                                       'authorize_mfa_enrollment')
                        THEN ARRAY['idp_operator']::name[]
                    WHEN p.proname IN ('oauth_scope_mark', 'oauth_grant_eligible', 'redeem_oauth_code_core',
                                       'prepare_oauth_consent_core', 'decide_oauth_consent_core',
                                       'oauth_refresh_policy', 'oauth_authentication_current',
                                       'mfa_enrollment_authorization_required', 'mfa_enrollment_pending', 'mfa_step_valid',
                                       'lock_realm_creation', 'oauth_target_mfa_required',
                                       'realm_rename_reauthentication_required')
                        THEN ARRAY[]::name[]
                    WHEN v_cut AND p.proname IN ('redeem_oauth_code', 'redeem_oauth_code_v2', 'redeem_oauth_code_v3')
                        THEN ARRAY[]::name[]
                    ELSE ARRAY(SELECT r.rolname FROM pg_roles r
                               WHERE r.rolname::text = v_runtime AND r.rolcanlogin AND r.rolname <> 'idp_operator') END
          FROM pg_proc p
         WHERE p.pronamespace = v_schema
           AND (p.proname::text, oidvectortypes(p.proargtypes)) IN
               (('account_write', 'uuid, uuid, text, text, uuid'), ('accept_invite', 'uuid, uuid, text, uuid'),
                ('change_password', 'uuid, text, uuid, bigint, text, uuid'),
                ('rehash_password_for_login', 'uuid, text, uuid, bigint, text, uuid'),
                ('mfa_step_valid', 'bigint'),
                ('logout_all', 'uuid, text, uuid'), ('claim_invitation_delivery', ''),
                ('finish_invitation_delivery', 'uuid, uuid, text, text, integer'),
                ('retry_invitation_delivery', 'uuid, uuid, uuid'),
                ('request_password_recovery', 'uuid, text'), ('check_password_recovery', 'uuid, text'),
                ('consume_password_recovery', 'uuid, text, text, uuid'), ('claim_password_recovery', ''),
                ('prepare_password_recovery', 'uuid, uuid, bytea'),
                ('finish_password_recovery', 'uuid, uuid, text, text, integer'),
                ('read_oauth_client', 'uuid, uuid, text'),
                ('oauth_scope_mark', 'uuid, uuid, uuid, uuid, text, text[]'),
                ('open_oauth_intent', 'uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea'),
                ('prepare_oauth_intent', 'uuid, uuid, bytea, bytea, bytea'),
                ('consume_oauth_login_proof', 'uuid, uuid, bytea, bytea'),
                ('decide_oauth_intent', 'uuid, uuid, bytea, bytea, bytea, boolean, bytea'),
                ('redeem_oauth_code', 'uuid, uuid, text, bytea, text, text'),
                ('oauth_grant_eligible', 'uuid, uuid, timestamp with time zone'),
                ('list_oauth_grants', 'uuid, bytea'), ('revoke_oauth_grant', 'uuid, bytea, uuid, uuid'),
                ('redeem_oauth_code_core', 'uuid, uuid, text, bytea, text, text'),
                ('redeem_oauth_code_v2', 'uuid, uuid, bytea, text, bytea, text, text'),
                ('add_oauth_client_credential', 'uuid, uuid, uuid, bytea, uuid'),
                ('retire_oauth_client_credential', 'uuid, uuid, uuid, uuid'),
                ('set_client_refresh', 'uuid, uuid, uuid, uuid, boolean, bigint, uuid'),
                ('prepare_oauth_consent_core', 'uuid, uuid, bytea, bytea, bytea, boolean'),
                ('decide_oauth_consent_core', 'uuid, uuid, bytea, bytea, bytea, boolean, bytea, boolean'),
                ('prepare_oauth_consent_v2', 'uuid, uuid, bytea, bytea, bytea'),
                ('decide_oauth_consent_v2', 'uuid, uuid, bytea, bytea, bytea, boolean, bytea'),
                ('oauth_refresh_policy', 'uuid, uuid'),
                ('redeem_oauth_code_v3', 'uuid, uuid, bytea, text, bytea, text, text, bytea'),
                ('rotate_oauth_refresh', 'uuid, uuid, bytea, bytea, bytea, text, text[], uuid'),
                ('add_oauth_introspection_credential', 'uuid, uuid, uuid, bytea, uuid'),
                ('retire_oauth_introspection_credential', 'uuid, uuid, uuid, uuid'),
                ('authenticate_oauth_resource', 'uuid, uuid, bytea'),
                ('introspect_oauth_access', 'uuid, uuid, bytea, text, uuid'),
                ('oauth_authentication_current', 'uuid, uuid, bytea, bytea'),
                ('open_oauth_intent_v2',
                 'uuid, uuid, uuid, uuid, text, text, boolean, text, text, text[], bytea, text[], integer, text[]'),
                ('consume_oauth_login_attempt', 'uuid, uuid, bytea, bytea'),
                ('consume_oauth_login_attempt_v2', 'uuid, uuid, bytea, bytea'),
                ('oauth_target_mfa_required', 'uuid, uuid, uuid'),
                ('bind_oauth_login_session', 'uuid, uuid, bytea, uuid, bytea'),
                ('check_oauth_silent', 'uuid, uuid, uuid, uuid, text, text[], bytea, integer'),
                ('read_oauth_userinfo', 'uuid, uuid, uuid, uuid'),
                ('redeem_oauth_code_v4', 'uuid, uuid, bytea, text, bytea, text, text, bytea'),
                ('issue_service_access', 'uuid, uuid, bytea, text, text, bytea, uuid'),
                ('manage_application', 'uuid, uuid, bytea, text, text, uuid, text, uuid, integer, integer, uuid'),
                ('read_active_assertion_key', 'uuid, uuid, text'),
                ('issue_assertion_service_access',
                 'uuid, uuid, uuid, bytea, text, text, timestamp with time zone, timestamp with time zone, '
                 'timestamp with time zone, bytea, uuid'),
                ('mfa_challenge', 'uuid, uuid, bigint, bigint'),
                ('publish_mfa_session', 'uuid, uuid, uuid, bigint, bigint, bigint, bytea'),
                ('authorize_mfa_enrollment', 'uuid, uuid, text, bytea, uuid'),
                ('begin_mfa_enrollment',
                 'uuid, uuid, bigint, bigint, uuid, smallint, bytea, bytea, bytea, bytea'),
                ('mfa_enrollment_challenge', 'uuid, uuid, uuid, bytea'),
                ('confirm_mfa_enrollment', 'uuid, uuid, uuid, bytea, bigint, bytea[], uuid'),
                ('mfa_enrollment_authorization_required', 'uuid, uuid'),
                ('mfa_enrollment_pending', 'uuid, uuid, uuid, bytea'),
                ('redeem_mfa_recovery_code', 'uuid, uuid, bigint, bigint, bytea, bytea, uuid'),
                ('publish_bound_mfa_session',
                 'uuid, uuid, uuid, bigint, bigint, bigint, bytea, uuid, bytea, uuid'),
                ('rename_realm', 'uuid, uuid, text, text, uuid'),
                ('realm_rename_reauthentication_required', 'uuid'),
                ('lock_realm_creation', ''))
    ),
    allowed(item) AS (
        SELECT format('%s.%s:%s', t, c, 'SELECT') FROM (VALUES
            ('realms', ARRAY['id', 'active', 'display_name', 'session_epoch']),
            ('password_recoveries', ARRAY['recovery_id', 'realm_id', 'address_key', 'user_id', 'auth_epoch',
                                          'session_epoch', 'created_at', 'expires_at', 'digest', 'verifications',
                                          'verified_at', 'consumed_at', 'status', 'attempts', 'next_attempt_at',
                                          'attempt_id', 'lease_expires_at']),
            ('realm_users', ARRAY['id', 'realm_id', 'active', 'auth_epoch', 'suspension_protection', 'email']),
            ('applications', ARRAY['id', 'realm_id', 'name']),
            ('invitation_deliveries', ARRAY['delivery_id', 'invitation_id', 'realm_id', 'application_id', 'user_id',
                                            'status', 'attempts', 'max_attempts', 'next_attempt_at', 'attempt_id',
                                            'lease_expires_at', 'last_attempt_at']),
            ('realm_sessions', ARRAY['token_hash', 'realm_id', 'user_id', 'idle_expires_at', 'absolute_expires_at',
                                     'created_at', 'mfa_credential_id']),
            ('oauth_intent_controls', ARRAY['intent_id', 'realm_id', 'fresh_required', 'max_age', 'attempt_id',
                                            'session_hash']),
            ('realm_administrators', ARRAY['realm_id', 'user_id']),
            ('application_invitations', ARRAY['id', 'realm_id', 'application_id', 'user_id', 'access_mark', 'expires_at', 'cancelled_at']),
            ('application_access_events', ARRAY['id', 'realm_id', 'application_id', 'user_id', 'action', 'invitation_id']),
            ('application_clients', ARRAY['id', 'realm_id', 'application_id', 'redirect_uri', 'client_type',
                                          'suspended_at']),
            ('oauth_client_credentials', ARRAY['id', 'realm_id', 'application_id', 'client_id', 'slot',
                                               'secret_hash', 'retired_at']),
            ('oauth_introspection_credentials', ARRAY['id', 'realm_id', 'resource_id', 'slot', 'retired_at',
                                                      'secret_hash']),
            ('api_resources', ARRAY['id', 'realm_id', 'resource_key', 'environment', 'audience_uri']),
            ('client_scope_sets', ARRAY['id', 'realm_id', 'application_id', 'client_id', 'resource_id',
                                        'refresh_enabled']),
            ('client_scope_set_items', ARRAY['set_id', 'realm_id', 'resource_id', 'scope']),
            ('oauth_intents', ARRAY['id', 'realm_id', 'application_id', 'client_id', 'resource_id', 'redirect_uri',
                                    'state', 'openid', 'scopes', 'cookie_hash', 'expires_at', 'step', 'proof_hash',
                                    'session_hash', 'user_id', 'decision', 'nonce', 'code_challenge',
                                    'presented_scope_mark', 'mfa_invalidation_event_id']),
            ('oauth_consents', ARRAY['intent_id', 'realm_id', 'user_id', 'session_hash', 'access_mark', 'scope_mark',
                                     'code_hash', 'code_expires_at', 'refresh_authorized']),
            ('oauth_redemptions', ARRAY['intent_id', 'issuance_id', 'revoked_at', 'redeemed_at']),
            ('oauth_refresh_generations', ARRAY['intent_id', 'generation', 'digest', 'used_at', 'issuance_id',
                                                'issued_at']),
            ('mfa_factors', ARRAY['realm_id', 'user_id', 'credential_id', 'cipher_version', 'nonce', 'ciphertext',
                                  'last_step', 'attempts', 'window_started_at', 'recovery_attempts',
                                  'recovery_window_started_at']),
            ('mfa_recovery_codes', ARRAY['realm_id', 'user_id', 'credential_id', 'digest']),
            ('mfa_enrollment_authorizations', ARRAY['realm_id', 'user_id', 'digest', 'purpose', 'auth_epoch',
                                                    'session_epoch', 'previous_credential', 'attempts', 'expires_at']),
            ('mfa_enrollments', ARRAY['realm_id', 'user_id', 'attempt_id', 'proof_digest', 'authorization_digest',
                                      'purpose', 'auth_epoch', 'session_epoch', 'previous_credential',
                                      'credential_id', 'cipher_version', 'nonce', 'ciphertext', 'expires_at',
                                      'attempts', 'window_started_at']))
            AS s(t, cs), unnest(cs) AS c
        UNION ALL SELECT 'mfa_enrollment_authorizations.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'user_id', 'digest', 'purpose', 'auth_epoch', 'session_epoch',
                            'previous_credential', 'expires_at']) AS c
        UNION ALL SELECT 'mfa_enrollment_authorizations.attempts:UPDATE'
        UNION ALL SELECT 'mfa_enrollments.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'user_id', 'attempt_id', 'proof_digest', 'authorization_digest', 'purpose',
                            'auth_epoch', 'session_epoch', 'previous_credential', 'credential_id', 'cipher_version',
                            'nonce', 'ciphertext', 'expires_at']) AS c
        UNION ALL SELECT 'mfa_enrollments.' || c || ':UPDATE'
          FROM unnest(ARRAY['attempt_id', 'proof_digest', 'authorization_digest', 'purpose', 'auth_epoch',
                            'session_epoch', 'previous_credential', 'credential_id', 'cipher_version', 'nonce',
                            'ciphertext', 'expires_at', 'attempts', 'window_started_at']) AS c
        UNION ALL SELECT 'mfa_factors.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'user_id', 'credential_id', 'cipher_version', 'nonce', 'ciphertext',
                            'last_step']) AS c
        UNION ALL SELECT 'mfa_recovery_codes.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'user_id', 'credential_id', 'digest']) AS c
        UNION ALL SELECT 'mfa_factors.' || c || ':UPDATE'
          FROM unnest(ARRAY['last_step', 'attempts', 'window_started_at', 'recovery_attempts',
                            'recovery_window_started_at']) AS c
        UNION ALL SELECT 'realm_sessions.' || c || ':INSERT'
          FROM unnest(ARRAY['token_hash', 'realm_id', 'user_id', 'mfa_credential_id', 'idle_expires_at',
                            'absolute_expires_at']) AS c
        UNION ALL SELECT unnest(ARRAY['service_identities:SELECT', 'service_credentials:SELECT',
            'service_credentials.last_used_at:UPDATE','service_tokens:SELECT','service_tokens:INSERT',
            'service_tokens:DELETE','service_events:SELECT','service_events:INSERT',
            'service_assertion_uses:SELECT','service_assertion_uses:INSERT','service_assertion_uses:DELETE'])
        UNION ALL SELECT 'applications.name:UPDATE'
        -- V034: só o nome do realm, a conferência do mandato e a trilha da renomeação.
        UNION ALL SELECT 'realms.display_name:UPDATE'
        UNION ALL SELECT 'master.' || c || ':SELECT'
          FROM unnest(ARRAY['realm_id', 'console_application_id', 'console_client_id', 'console_redirect_uri',
                            'administrator_user_id']) AS c
        UNION ALL SELECT 'realm_rename_events.' || c || ':INSERT'
          FROM unnest(ARRAY['actor_realm_id', 'actor_user_id', 'actor_role', 'target_realm_id', 'result', 'changed',
                            'correlation']) AS c
        -- V035: a decisão da política de login, só estas colunas.
        UNION ALL SELECT 'login_policy_events.' || c || ':SELECT'
          FROM unnest(ARRAY['event_id', 'scope', 'target_id', 'result', 'required', 'changed']) AS c
        UNION ALL SELECT 'application_invitations.cancelled_at:UPDATE'
        UNION ALL SELECT 'application_invitations.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'application_id', 'user_id', 'access_mark', 'correlation']) AS c
        UNION ALL SELECT 'application_access_events.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'application_id', 'user_id', 'action', 'changed', 'actor_role',
                            'connection_role', 'correlation', 'invitation_id']) AS c
        UNION ALL SELECT 'realm_users.' || c || ':UPDATE'
          FROM unnest(ARRAY['active', 'auth_epoch', 'suspension_protection', 'password_hash']) AS c
        UNION ALL SELECT 'invitation_deliveries.' || c || ':UPDATE'
          FROM unnest(ARRAY['status', 'attempts', 'next_attempt_at', 'attempt_id', 'lease_expires_at',
                            'last_attempt_at', 'last_outcome', 'last_stage', 'last_code', 'reprocessed_at',
                            'reprocessed_by', 'reprocess_correlation']) AS c
        UNION ALL SELECT 'password_recoveries.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'address_key', 'user_id', 'auth_epoch', 'session_epoch', 'created_at',
                            'expires_at', 'status']) AS c
        UNION ALL SELECT 'password_recoveries.' || c || ':UPDATE'
          FROM unnest(ARRAY['expires_at', 'digest', 'verifications', 'verified_at', 'consumed_at', 'status',
                            'attempts', 'next_attempt_at', 'attempt_id', 'lease_expires_at', 'last_outcome',
                            'last_stage', 'last_code']) AS c
        UNION ALL SELECT 'oauth_intents.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'application_id', 'client_id', 'resource_id', 'redirect_uri', 'state',
                            'openid', 'nonce', 'code_challenge', 'scopes', 'cookie_hash', 'created_at',
                            'expires_at']) AS c
        UNION ALL SELECT 'oauth_intents.' || c || ':UPDATE'
          FROM unnest(ARRAY['step', 'proof_hash', 'session_hash', 'user_id', 'decision', 'decided_at',
                            'presented_scope_mark']) AS c
        UNION ALL SELECT 'oauth_intent_controls.' || c || ':INSERT'
          FROM unnest(ARRAY['intent_id', 'realm_id', 'prompt', 'max_age', 'acr_values']) AS c
        UNION ALL SELECT 'oauth_intent_controls.' || c || ':UPDATE'
          FROM unnest(ARRAY['attempt_id', 'session_hash']) AS c
        UNION ALL SELECT 'oauth_consents.' || c || ':INSERT'
          FROM unnest(ARRAY['intent_id', 'realm_id', 'user_id', 'session_hash', 'access_mark', 'scope_mark',
                            'code_hash', 'code_expires_at', 'approved_at', 'refresh_authorized']) AS c
        UNION ALL SELECT 'client_scope_sets.' || c || ':INSERT'
          FROM unnest(ARRAY['realm_id', 'application_id', 'client_id', 'resource_id', 'changed', 'refresh_enabled',
                            'actor_role', 'connection_role', 'correlation']) AS c
        UNION ALL SELECT 'client_scope_set_items.' || c || ':INSERT'
          FROM unnest(ARRAY['set_id', 'realm_id', 'resource_id', 'scope']) AS c
        UNION ALL SELECT 'oauth_redemptions.' || c || ':INSERT'
          FROM unnest(ARRAY['intent_id', 'realm_id', 'redeemed_at']) AS c
        UNION ALL SELECT 'oauth_redemptions.revoked_at:UPDATE'
        UNION ALL SELECT 'oauth_refresh_generations.' || c || ':INSERT'
          FROM unnest(ARRAY['intent_id', 'generation', 'digest', 'issuance_id', 'issued_at']) AS c
        UNION ALL SELECT 'oauth_refresh_generations.' || c || ':UPDATE'
          FROM unnest(ARRAY['used_at', 'reused_at', 'reuse_correlation']) AS c
        UNION ALL SELECT 'oauth_grant_revocations.' || c || ':INSERT'
          FROM unnest(ARRAY['intent_id', 'realm_id', 'user_id', 'reason', 'changed', 'correlation',
                            'occurred_at']) AS c
        UNION ALL SELECT 'oauth_client_credentials.' || c || ':INSERT'
          FROM unnest(ARRAY['id', 'realm_id', 'application_id', 'client_id', 'slot', 'secret_hash', 'actor_role',
                            'connection_role', 'correlation', 'created_at']) AS c
        UNION ALL SELECT 'oauth_client_credentials.' || c || ':UPDATE'
          FROM unnest(ARRAY['retired_at', 'retired_actor_role', 'retired_connection_role', 'retire_correlation']) AS c
        UNION ALL SELECT 'oauth_introspection_credentials.' || c || ':INSERT'
          FROM unnest(ARRAY['id', 'realm_id', 'resource_id', 'slot', 'secret_hash', 'actor_role', 'connection_role',
                            'correlation', 'created_at']) AS c
        UNION ALL SELECT 'oauth_introspection_credentials.' || c || ':UPDATE'
          FROM unnest(ARRAY['retired_at', 'retired_actor_role', 'retired_connection_role', 'retire_correlation']) AS c
        UNION ALL SELECT unnest(ARRAY['realm_sessions:DELETE', 'realm_administrators:INSERT',
                                      'realm_administrators:DELETE', 'user_admin_events:INSERT',
                                      'oauth_intents:DELETE', 'mfa_factors:DELETE', 'mfa_enrollments:DELETE',
                                      'mfa_enrollment_authorizations:DELETE', 'mfa_recovery_codes:DELETE'])
    ),
    idp_tables AS (
        SELECT c.oid, c.relname FROM pg_class c
         WHERE c.relnamespace = to_regnamespace('public')
           AND c.relname IN ('realms', 'realm_users', 'realm_sessions', 'login_attempts',
                             'realm_administrators', 'user_admin_events',
                             'application_invitations', 'application_access_events',
                             'applications', 'invitation_deliveries', 'password_recoveries', 'application_clients',
                             'api_resources', 'client_scope_sets', 'client_scope_set_items',
                             'oauth_intents', 'oauth_consents', 'oauth_redemptions', 'oauth_grant_revocations',
                             'oauth_client_credentials', 'oauth_refresh_generations',
                             'oauth_introspection_credentials', 'service_identities', 'service_credentials',
                             'service_tokens', 'service_events', 'service_assertion_uses', 'oauth_intent_controls',
                             'mfa_factors', 'mfa_enrollments', 'mfa_enrollment_authorizations', 'mfa_recovery_codes')
        -- V034 e V035: as únicas tabelas de instalação que o dono alcança, por schema e nome exatos; homônima não entra.
        -- Ausentes, to_regclass é nulo. Os privilégios delas são conferidos coluna a coluna, como os de public.
        UNION ALL SELECT c.oid, c.relname FROM pg_class c
         WHERE c.oid IN (to_regclass('idp_installation.master'), to_regclass('idp_installation.realm_rename_events'),
                         to_regclass('idp_installation.login_policy_events'))
    ),
    -- Serviço: os logins da API, o provisionador e quem os recebe por vínculo. Superusuários e o migrador são a
    -- manutenção confiável.
    service(oid, name) AS (
        SELECT r.oid, r.rolname::text FROM pg_roles r
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE (g.rolname = ANY (v_grantees)
                               OR g.rolname IN ('idp_admin', 'idp_mailer', 'idp_recovery_issuer',
                                                'idp_assertion_issuer', 'idp_mfa_verifier'))
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
    ),
    -- Fila de entrega (V013): a web, o provisionador, o emissor e PUBLIC não a acessam; o operador lê só o
    -- diagnóstico, sem repasse. Vale para o que cada um alcança, por herança ou SET ROLE.
    queue_reach(label, held, diagnosis) AS (
        SELECT 'PUBLIC', 'public'::name, false
        UNION ALL
        SELECT s.name, h.rolname,
               COALESCE(pg_has_role(s.oid, to_regrole('idp_operator'), 'MEMBER'), false)
               AND NOT s.name = ANY (v_mailers::text[])
               AND NOT s.name = ANY (v_issuers::text[])
               AND NOT s.name = ANY (v_asserters::text[])
               AND NOT EXISTS (SELECT 1 FROM pg_roles w
                                WHERE w.rolname::text = v_runtime AND pg_has_role(s.oid, w.oid, 'MEMBER'))
          FROM service s JOIN pg_roles h ON pg_has_role(s.oid, h.oid, 'MEMBER')
    ),
    problems(item) AS (
        -- atributos, vínculos herdados e quem consegue assumir o dono
        SELECT 'dono com atributo administrativo ou login' FROM pg_roles
         WHERE oid = v_owner AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        UNION ALL SELECT 'dono herda ' || roleid::regrole::text FROM pg_auth_members WHERE member = v_owner
        -- Manutenção confiável: superusuários e idp_migrator, este só com SET. ADMIN é recusado em qualquer
        -- vínculo, mesmo sem INHERIT e SET, porque permite conceder os dois.
        UNION ALL SELECT 'membro indevido do dono: ' || r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
         WHERE m.roleid = v_owner
           AND (m.admin_option OR m.inherit_option
                OR (m.set_option AND r.rolname <> 'idp_migrator' AND NOT r.rolsuper))
        -- Papéis do serviço não chegam ao dono nem por cadeia de vínculos.
        UNION ALL SELECT 'papel do serviço alcança o dono: ' || r.rolname FROM pg_roles r
         WHERE v_owner IS NOT NULL
           AND (r.rolname = ANY (v_grantees) OR r.rolname = ANY (v_mailers) OR r.rolname = ANY (v_issuers)
                OR r.rolname = ANY (v_verifiers)
                OR r.rolname = ANY (v_asserters)
                OR (NOT r.rolsuper AND pg_has_role(r.oid, to_regrole('idp_operator'), 'MEMBER')))
           AND pg_has_role(r.oid, v_owner, 'MEMBER')
        -- O papel do emissor não conecta nem administra, não se soma a outro papel do serviço e não lê tabelas.
        UNION ALL SELECT 'emissor com atributo administrativo ou login' FROM pg_roles
         WHERE rolname = 'idp_mailer'
           AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        UNION ALL SELECT 'emissor acumula papel do serviço: ' || r.rolname FROM pg_roles r
         WHERE r.rolname = ANY (v_mailers)
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_recovery_issuer', v_runtime)
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        -- Nem por papel assumível: o emissor executa só os atos de entrega.
        UNION ALL SELECT DISTINCT format('emissor executa além da entrega: %s em %s', r.rolname, p.proname)
          FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE r.rolname = ANY (v_mailers)
           AND p.proname NOT IN ('claim_invitation_delivery', 'finish_invitation_delivery')
        UNION ALL SELECT format('emissor com acesso direto: %s em %s', r.rolname, c.relname)
          FROM pg_roles r CROSS JOIN pg_class c
         WHERE r.rolname = ANY (v_mailers)
           AND c.relnamespace = to_regnamespace('public') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND EXISTS (SELECT 1 FROM pg_roles held
                        WHERE pg_has_role(r.oid, held.oid, 'MEMBER')
                          AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                               OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER')))
        -- O emissor da recuperação segue as mesmas restrições, com credencial própria.
        UNION ALL SELECT 'emissor de recuperação com atributo administrativo ou login' FROM pg_roles
         WHERE rolname = 'idp_recovery_issuer'
           AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        UNION ALL SELECT 'emissor de recuperação acumula papel do serviço: ' || r.rolname FROM pg_roles r
         WHERE r.rolname = ANY (v_issuers)
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_mailer', v_runtime)
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        UNION ALL SELECT DISTINCT format('emissor de recuperação executa além da emissão: %s em %s', r.rolname, p.proname)
          FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE r.rolname = ANY (v_issuers)
           AND p.proname NOT IN ('claim_password_recovery', 'prepare_password_recovery', 'finish_password_recovery')
        UNION ALL SELECT format('emissor de recuperação com acesso direto: %s em %s', r.rolname, c.relname)
          FROM pg_roles r CROSS JOIN pg_class c
         WHERE r.rolname = ANY (v_issuers)
           AND c.relnamespace = to_regnamespace('public') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND EXISTS (SELECT 1 FROM pg_roles held
                        WHERE pg_has_role(r.oid, held.oid, 'MEMBER')
                          AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                               OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER')))
        -- O verificador humano (V029) não conecta como grupo, não se soma a outro papel do serviço, não acessa tabelas
        -- e executa só o desafio e a publicação.
        UNION ALL SELECT 'verificador com atributo administrativo ou login' FROM pg_roles
         WHERE rolname = 'idp_mfa_verifier'
           AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        -- ADMIN permite repassar o papel: recusado em qualquer vínculo, mesmo sem INHERIT e SET.
        UNION ALL SELECT 'verificador com ADMIN: ' || r.rolname
          FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
         WHERE m.roleid = to_regrole('idp_mfa_verifier') AND m.admin_option AND NOT r.rolsuper
        UNION ALL SELECT 'verificador acumula papel do serviço: ' || r.rolname FROM pg_roles r
         WHERE r.rolname = ANY (v_verifiers)
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer',
                                                  'idp_assertion_issuer', v_runtime)
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        UNION ALL SELECT DISTINCT format('verificador executa além da verificação: %s em %s', r.rolname, p.proname)
          FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE r.rolname = ANY (v_verifiers)
           AND p.proname NOT IN ('mfa_challenge', 'publish_mfa_session', 'begin_mfa_enrollment',
                                 'mfa_enrollment_challenge', 'confirm_mfa_enrollment', 'redeem_mfa_recovery_code',
                                 'publish_bound_mfa_session')
        UNION ALL SELECT format('verificador com acesso direto: %s em %s', r.rolname, c.relname)
          FROM pg_roles r CROSS JOIN pg_class c
         WHERE r.rolname = ANY (v_verifiers)
           AND c.relnamespace = to_regnamespace('public') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND EXISTS (SELECT 1 FROM pg_roles held
                        WHERE pg_has_role(r.oid, held.oid, 'MEMBER')
                          AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                               OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER')))
        -- Fator e inscrição (V029): nenhum serviço nem PUBLIC acessa as tabelas; só as funções.
        UNION ALL SELECT DISTINCT 'fator: acesso direto de ' || q.label
          FROM queue_reach q
          CROSS JOIN (VALUES (to_regclass('public.mfa_factors')), (to_regclass('public.mfa_enrollments')),
                             (to_regclass('public.mfa_enrollment_authorizations')),
                             (to_regclass('public.mfa_recovery_codes'))) AS t(relation)
         WHERE t.relation IS NOT NULL
           AND (has_any_column_privilege(q.held, t.relation, 'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(q.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(q.held, t.relation, v_maintain))
        -- A autorização de inscrição é do operador: web, emissores e verificador não a alcançam, nem por SET ROLE.
        UNION ALL SELECT DISTINCT 'inscrição: autorização ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname = 'authorize_mfa_enrollment'
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer', 'idp_mfa_verifier')
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        -- Emissor por asserção (V031): sem login nem atributo, sem ADMIN, ligado só a ele e capaz de uma só função.
        -- Web e demais serviços não o alcançam por vínculo direto, indireto ou SET ROLE.
        UNION ALL SELECT 'emissor por asserção com atributo administrativo ou login' FROM pg_roles
         WHERE rolname = 'idp_assertion_issuer'
           AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolreplication OR rolbypassrls)
        UNION ALL SELECT 'emissor por asserção com ADMIN: ' || r.rolname
          FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
         WHERE m.roleid = to_regrole('idp_assertion_issuer') AND m.admin_option AND NOT r.rolsuper
        UNION ALL SELECT DISTINCT format('emissor por asserção acumula papel: %s em %s', r.rolname, g.rolname)
          FROM pg_roles r JOIN pg_roles g ON pg_has_role(r.oid, g.oid, 'MEMBER')
         WHERE r.rolname = ANY (v_asserters) AND g.rolname <> 'idp_assertion_issuer'
           AND (g.oid <> r.oid
                OR r.rolname::text IN (v_runtime, 'idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer',
                                       'idp_mfa_verifier'))
        UNION ALL SELECT DISTINCT format('emissor por asserção executa além da emissão: %s em %s', r.rolname, p.proname)
          FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE r.rolname = ANY (v_asserters) AND p.proname <> 'issue_assertion_service_access'
        UNION ALL SELECT format('emissor por asserção com acesso direto: %s em %s', r.rolname, c.relname)
          FROM pg_roles r CROSS JOIN pg_class c
         WHERE r.rolname = ANY (v_asserters)
           AND c.relnamespace = to_regnamespace('public') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND EXISTS (SELECT 1 FROM pg_roles held
                        WHERE pg_has_role(r.oid, held.oid, 'MEMBER')
                          AND (has_any_column_privilege(held.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                               OR has_table_privilege(held.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER')
                               OR has_table_privilege(held.oid, c.oid, v_maintain)))
        UNION ALL SELECT DISTINCT format('fila de entrega: acesso indevido de %s (%s)', q.label, p)
          FROM queue_reach q
          JOIN pg_attribute a ON a.attrelid = v_queue AND a.attnum > 0 AND NOT a.attisdropped
          CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
         WHERE has_column_privilege(q.held, a.attrelid, a.attnum, p)
           AND (has_column_privilege(q.held, a.attrelid, a.attnum, p || ' WITH GRANT OPTION')
                OR NOT (p = 'SELECT' AND q.diagnosis
                        AND a.attname IN ('delivery_id', 'realm_id', 'application_id', 'user_id', 'status',
                                          'attempts', 'max_attempts', 'next_attempt_at', 'last_attempt_at',
                                          'last_outcome', 'last_stage', 'last_code', 'reprocessed_at',
                                          'reprocessed_by', 'reprocess_correlation', 'created_at')))
        UNION ALL SELECT DISTINCT format('fila de entrega: acesso indevido de %s (%s)', q.label, p)
          FROM queue_reach q CROSS JOIN unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER']) AS p
         WHERE v_queue IS NOT NULL AND has_table_privilege(q.held, v_queue, p)
        -- Recuperação de senha (V014): nenhum serviço nem PUBLIC acessa a tabela; não há diagnóstico.
        UNION ALL SELECT DISTINCT 'recuperação de senha: acesso indevido de ' || q.label
          FROM queue_reach q
         WHERE v_recovery IS NOT NULL
           AND (has_any_column_privilege(q.held, v_recovery, 'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(q.held, v_recovery, 'DELETE, TRUNCATE, TRIGGER'))
        -- As operações web da recuperação não se somam a outra autoridade do serviço, nem por SET sem herança:
        -- a ACL nominal fica igual e o alcance muda. Vale nos dois sentidos do vínculo.
        UNION ALL SELECT DISTINCT 'recuperação de senha: operação da web ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname IN ('request_password_recovery', 'check_password_recovery', 'consume_password_recovery')
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        UNION ALL SELECT DISTINCT 'recuperação de senha: operação de emissão ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname IN ('claim_password_recovery', 'prepare_password_recovery', 'finish_password_recovery')
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN ('idp_operator', 'idp_admin', 'idp_mailer', v_runtime)
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        -- A leitura do cliente (V016) é só do runtime configurado: nenhum outro login a alcança, por herança ou SET ROLE,
        -- e ela não se soma à autoridade de outro serviço. Superusuários e o migrador são a manutenção confiável.
        -- A intenção (V017, V021), o resgate (V018, V020, V022), as concessões (V019), a rotação (V022), a
        -- introspecção (V024), o UserInfo (V025) e a renomeação de realm (V034) seguem a mesma regra.
        UNION ALL SELECT DISTINCT CASE p.proname WHEN 'read_oauth_client' THEN 'leitura OAuth'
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
               || ' ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname IN ('read_oauth_client', 'open_oauth_intent', 'prepare_oauth_intent',
                             'consume_oauth_login_proof', 'decide_oauth_intent', 'redeem_oauth_code',
                             'list_oauth_grants', 'revoke_oauth_grant', 'redeem_oauth_code_v2',
                             'prepare_oauth_consent_v2', 'decide_oauth_consent_v2', 'redeem_oauth_code_v3',
                             'rotate_oauth_refresh', 'authenticate_oauth_resource', 'introspect_oauth_access',
                             'read_oauth_userinfo', 'redeem_oauth_code_v4', 'issue_service_access',
                             'manage_application', 'read_active_assertion_key', 'open_oauth_intent_v2',
                             'consume_oauth_login_attempt', 'bind_oauth_login_session', 'check_oauth_silent',
                             'rename_realm', 'consume_oauth_login_attempt_v2')
           AND ((r.rolcanlogin AND r.rolname::text <> v_runtime)
                OR EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname IN ('idp_operator', 'idp_admin', 'idp_mailer', 'idp_recovery_issuer')
                              AND pg_has_role(r.oid, g.oid, 'MEMBER')))
        -- A gestão de credencial (V020, V023) é do operador: web e emissores não a alcançam, por herança ou SET ROLE.
        UNION ALL SELECT DISTINCT CASE WHEN p.proname LIKE '%introspection%' THEN 'credencial de introspecção'
                                       ELSE 'credencial OAuth' END
               || ': gestão ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname IN ('add_oauth_client_credential', 'retire_oauth_client_credential',
                             'add_oauth_introspection_credential', 'retire_oauth_introspection_credential')
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        -- A política de refresh (V021) é do operador, como a gestão de credencial.
        UNION ALL SELECT DISTINCT 'política de refresh: gestão ao alcance de ' || r.rolname FROM pg_roles r
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
          JOIN pg_proc p ON p.pronamespace = v_schema AND has_function_privilege(held.oid, p.oid, 'EXECUTE')
         WHERE NOT r.rolsuper AND r.rolname <> 'idp_migrator'
           AND p.proname = 'set_client_refresh'
           AND EXISTS (SELECT 1 FROM pg_roles g
                        WHERE g.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
                          AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        -- Intenção, consentimento (V017), resgate (V018), auditoria da concessão (V019) e gerações do refresh (V022):
        -- nenhum serviço nem PUBLIC acessa as tabelas.
        UNION ALL SELECT DISTINCT t.label || ': acesso direto de ' || q.label
          FROM queue_reach q CROSS JOIN (VALUES ('intenção OAuth', to_regclass('public.oauth_intents')),
                                                ('intenção OAuth', to_regclass('public.oauth_consents')),
                                                ('intenção OAuth', to_regclass('public.oauth_intent_controls')),
                                                ('resgate OAuth', to_regclass('public.oauth_redemptions')),
                                                ('concessão OAuth', to_regclass('public.oauth_grant_revocations')),
                                                ('refresh OAuth', to_regclass('public.oauth_refresh_generations')))
               AS t(label, relation)
         WHERE t.relation IS NOT NULL
           AND (has_any_column_privilege(q.held, t.relation, 'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(q.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(q.held, t.relation, v_maintain))
        -- Credencial (V020, V023): nenhum serviço lê o verificador; o operador lê o resto, sem repasse. Na V023 o
        -- resto são só as colunas listadas: coluna nova não entra por não ser o verificador.
        UNION ALL SELECT DISTINCT format('%s: acesso direto de %s (%s)', t.label, q.label, p)
          FROM queue_reach q
          CROSS JOIN (VALUES ('credencial OAuth', to_regclass('public.oauth_client_credentials'), NULL::text[]),
                             ('credencial de introspecção', to_regclass('public.oauth_introspection_credentials'),
                              ARRAY['id', 'realm_id', 'resource_id', 'slot', 'actor_role', 'connection_role',
                                    'correlation', 'created_at', 'retired_at', 'retired_actor_role',
                                    'retired_connection_role', 'retire_correlation']))
               AS t(label, relation, readable)
          JOIN pg_attribute a ON a.attrelid = t.relation AND a.attnum > 0 AND NOT a.attisdropped
          CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
         WHERE has_column_privilege(q.held, a.attrelid, a.attnum, p)
           AND (has_column_privilege(q.held, a.attrelid, a.attnum, p || ' WITH GRANT OPTION')
                OR NOT (p = 'SELECT' AND q.diagnosis AND a.attname <> 'secret_hash'
                        AND (t.readable IS NULL OR a.attname::text = ANY (t.readable))))
        UNION ALL SELECT DISTINCT t.label || ': acesso direto de ' || q.label
          FROM queue_reach q
          CROSS JOIN (VALUES ('credencial OAuth', to_regclass('public.oauth_client_credentials')),
                             ('credencial de introspecção', to_regclass('public.oauth_introspection_credentials')))
               AS t(label, relation)
         WHERE t.relation IS NOT NULL
           AND (has_table_privilege(q.held, t.relation, 'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(q.held, t.relation, v_maintain))
        -- O dono da API também não faz manutenção delas.
        UNION ALL SELECT DISTINCT 'privilégio excessivo: ' || t.name || ':MAINTAIN'
          FROM pg_roles held CROSS JOIN (VALUES ('oauth_intents', to_regclass('public.oauth_intents')),
                                                ('oauth_consents', to_regclass('public.oauth_consents')),
                                                ('oauth_intent_controls',
                                                 to_regclass('public.oauth_intent_controls')),
                                                ('oauth_redemptions', to_regclass('public.oauth_redemptions')),
                                                ('oauth_grant_revocations',
                                                 to_regclass('public.oauth_grant_revocations')),
                                                ('oauth_client_credentials',
                                                 to_regclass('public.oauth_client_credentials')),
                                                ('oauth_refresh_generations',
                                                 to_regclass('public.oauth_refresh_generations')),
                                                ('oauth_introspection_credentials',
                                                 to_regclass('public.oauth_introspection_credentials')),
                                                ('mfa_factors', to_regclass('public.mfa_factors')),
                                                ('mfa_enrollments', to_regclass('public.mfa_enrollments')),
                                                ('mfa_enrollment_authorizations',
                                                 to_regclass('public.mfa_enrollment_authorizations')),
                                                ('mfa_recovery_codes', to_regclass('public.mfa_recovery_codes')),
                                                ('master', to_regclass('idp_installation.master')),
                                                ('realm_rename_events',
                                                 to_regclass('idp_installation.realm_rename_events')),
                                                ('login_policy_events',
                                                 to_regclass('idp_installation.login_policy_events')))
               AS t(name, relation)
         WHERE pg_has_role(v_owner, held.oid, 'MEMBER') AND has_table_privilege(held.oid, t.relation, v_maintain)
        -- Cliente (V008): o runtime o lê só pela função; nem direto, nem por coluna, PUBLIC, herança ou SET ROLE.
        UNION ALL SELECT DISTINCT 'cliente: acesso direto do runtime a application_clients por ' || held.rolname
          FROM pg_roles r JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
         WHERE r.rolname::text = v_runtime
           AND (has_any_column_privilege(held.oid, v_clients, 'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(held.oid, v_clients, 'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(held.oid, v_clients, v_maintain))
        -- O dono da API não faz manutenção do cliente, por concessão, PUBLIC ou papel que alcance.
        UNION ALL SELECT DISTINCT 'privilégio excessivo: application_clients:MAINTAIN' FROM pg_roles held
         WHERE pg_has_role(v_owner, held.oid, 'MEMBER') AND has_table_privilege(held.oid, v_clients, v_maintain)
        -- A função do gatilho escreve como o dono das tabelas: sem EXECUTE alheio e só ligada ao convite novo.
        UNION ALL SELECT 'gatilho de entrega com outro dono' FROM pg_proc p
         WHERE p.oid = v_enqueue
           AND p.proowner IS DISTINCT FROM (SELECT relowner FROM pg_class
                                             WHERE oid = to_regclass('public.application_invitations'))
        UNION ALL SELECT 'gatilho de entrega: EXECUTE indevido de ' || COALESCE(r.rolname, 'PUBLIC')
          FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE p.oid = v_enqueue AND x.grantee IS DISTINCT FROM p.proowner
        UNION ALL SELECT format('gatilho de entrega fora da origem: %s (%s)', t.tgrelid::regclass, t.tgname)
          FROM pg_trigger t
         WHERE t.tgfoid = v_enqueue
           AND NOT (t.tgrelid IS NOT DISTINCT FROM to_regclass('public.application_invitations') AND t.tgtype = 5
                    AND t.tgname = 'application_invitations_delivery')
        UNION ALL SELECT 'gatilho de entrega sem vínculo ativo por linha no convite'
         WHERE v_stage = 'final'
           AND NOT EXISTS (SELECT 1 FROM pg_trigger t
                            WHERE t.tgfoid = v_enqueue AND t.tgrelid = to_regclass('public.application_invitations')
                              AND t.tgname = 'application_invitations_delivery'
                              AND t.tgtype = 5 AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL)
        UNION ALL SELECT 'gatilho de criação de realm com forma ou estado inesperado'
          FROM pg_trigger t
         WHERE t.tgfoid IN (SELECT fn FROM legit WHERE name = 'lock_realm_creation')
           AND NOT (t.tgrelid = to_regclass('public.realms') AND t.tgname = 'realms_installation_creation_lock'
                    AND t.tgtype = 6 AND t.tgnargs = 0 AND t.tgenabled = 'A'
                    AND t.tgqual IS NULL AND NOT t.tgisinternal)
        UNION ALL SELECT 'nome do gatilho de criação de realm usado por outro objeto'
          FROM pg_trigger t
         WHERE t.tgname = 'realms_installation_creation_lock'
           AND NOT (t.tgfoid IN (SELECT fn FROM legit WHERE name = 'lock_realm_creation')
                    AND t.tgrelid = to_regclass('public.realms') AND t.tgtype = 6 AND t.tgnargs = 0
                    AND t.tgenabled = 'A' AND t.tgqual IS NULL AND NOT t.tgisinternal)
        UNION ALL SELECT 'gatilho de criação de realm ausente ou não ativo por statement'
         WHERE v_stage = 'final'
           AND current_setting('poc_idp.installation_creation_lock_required', true) = 'true'
           AND NOT EXISTS (SELECT 1 FROM pg_trigger t
                            WHERE t.tgfoid IN (SELECT fn FROM legit WHERE name = 'lock_realm_creation')
                              AND t.tgrelid = to_regclass('public.realms')
                              AND t.tgname = 'realms_installation_creation_lock'
                              AND t.tgtype = 6 AND t.tgnargs = 0 AND t.tgenabled = 'A'
                              AND t.tgqual IS NULL AND NOT t.tgisinternal)
        -- posse: somente o schema e as funções, neste banco ou em objetos compartilhados
        UNION ALL SELECT 'posse inesperada: ' || pg_describe_object(d.classid, d.objid, d.objsubid) FROM pg_shdepend d
         WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = v_owner AND d.deptype = 'o'
           AND d.dbid IN (0, v_database)
           AND NOT (d.classid = 'pg_namespace'::regclass AND d.objid IS NOT DISTINCT FROM v_schema)
           AND NOT (d.classid = 'pg_proc'::regclass AND d.objid IN (SELECT fn FROM legit))
        -- concessões nominais ao dono fora das tabelas do IdP e do schema public
        UNION ALL SELECT 'concessão inesperada ao dono: ' || pg_describe_object(d.classid, d.objid, d.objsubid) FROM pg_shdepend d
         WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = v_owner AND d.deptype = 'a'
           AND d.dbid IN (0, v_database)
           AND NOT (d.classid = 'pg_class'::regclass AND d.objid IN (SELECT oid FROM idp_tables))
           AND NOT (d.classid = 'pg_namespace'::regclass
                    AND d.objid IN (to_regnamespace('public'), COALESCE(v_schema, 0), COALESCE(v_install_schema, 0)))
           AND NOT (d.classid = 'pg_proc'::regclass
                    AND (d.objid IN (SELECT fn FROM legit) OR d.objid IS NOT DISTINCT FROM v_install_pred))
        UNION ALL SELECT 'tabela de serviço exposta: ' || t.relname || ' a ' || r.rolname
          FROM idp_tables t JOIN pg_roles r ON r.rolname::text IN (v_runtime, 'idp_mailer', 'idp_recovery_issuer')
          JOIN pg_roles held ON pg_has_role(r.oid, held.oid, 'MEMBER')
         WHERE t.relname IN ('service_identities', 'service_credentials', 'service_tokens', 'service_events',
                             'service_assertion_uses')
           AND (has_any_column_privilege(held.oid,t.oid,'SELECT, INSERT, UPDATE, REFERENCES')
                OR has_table_privilege(held.oid,t.oid,'DELETE, TRUNCATE, TRIGGER')
                OR has_table_privilege(held.oid,t.oid,v_maintain))
        -- privilégios efetivos (inclusive via PUBLIC), por coluna e tabela; repasse nunca é esperado
        UNION ALL SELECT format('privilégio excessivo: %s.%s:%s', t.relname, a.attname, p)
          FROM idp_tables t
          JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
          CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p
         WHERE v_owner IS NOT NULL AND has_column_privilege(v_owner, t.oid, a.attnum, p)
           AND (has_column_privilege(v_owner, t.oid, a.attnum, p || ' WITH GRANT OPTION')
                OR (format('%s.%s:%s', t.relname, a.attname, p) NOT IN (SELECT item FROM allowed)
                    AND format('%s:%s', t.relname, p) NOT IN (SELECT item FROM allowed)))
        UNION ALL SELECT format('privilégio excessivo: %s:%s', t.relname, p)
          FROM idp_tables t CROSS JOIN unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER']) AS p
         WHERE v_owner IS NOT NULL AND has_table_privilege(v_owner, t.oid, p)
           AND (has_table_privilege(v_owner, t.oid, p || ' WITH GRANT OPTION')
                OR format('%s:%s', t.relname, p) NOT IN (SELECT item FROM allowed))
        -- O hash de senha muda só pela função: nem PUBLIC nem serviço o escrevem, por tabela, coluna, herança ou
        -- papel assumível. Vale desde que a coluna exista, mesmo antes do dono.
        UNION ALL SELECT 'escrita direta do hash de senha: PUBLIC' FROM pg_attribute a
         WHERE a.attrelid = to_regclass('public.realm_users') AND a.attname = 'password_hash' AND NOT a.attisdropped
           AND has_column_privilege('public', a.attrelid, a.attnum, 'UPDATE')
        UNION ALL SELECT 'escrita direta do hash de senha: ' || s.name FROM pg_attribute a CROSS JOIN service s
         WHERE a.attrelid = to_regclass('public.realm_users') AND a.attname = 'password_hash' AND NOT a.attisdropped
           AND EXISTS (SELECT 1 FROM pg_roles held
                        WHERE pg_has_role(s.oid, held.oid, 'MEMBER')
                          AND has_column_privilege(held.oid, a.attrelid, a.attnum, 'UPDATE'))
        -- CREATE nominal em public (o de PUBLIC é da matriz do ambiente) ou efetivo no banco
        UNION ALL SELECT 'dono cria no schema public' FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) x
         WHERE n.nspname = 'public' AND x.grantee = v_owner AND x.privilege_type = 'CREATE'
        UNION ALL SELECT 'dono cria no banco'
         WHERE v_owner IS NOT NULL AND has_database_privilege(v_owner, v_database, 'CREATE')
        -- schema e funções preexistentes: dono esperado, sem outros objetos, ACL nominal restrita
        UNION ALL SELECT 'schema idp_api com outro dono' FROM pg_namespace
         WHERE oid = v_schema AND nspowner IS DISTINCT FROM v_owner
        UNION ALL SELECT 'ACL inesperada no schema idp_api: ' || COALESCE(r.rolname, 'PUBLIC') || ':' || x.privilege_type
          FROM pg_namespace n
          CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE n.oid = v_schema AND x.grantee IS DISTINCT FROM n.nspowner
           AND NOT (x.privilege_type = 'USAGE' AND NOT x.is_grantable
                    AND COALESCE(r.rolname = ANY (v_grantees)
                                 OR r.rolname IN ('idp_mailer', 'idp_recovery_issuer', 'idp_assertion_issuer',
                                                  'idp_mfa_verifier'), false))
        UNION ALL SELECT 'objeto inesperado em idp_api: ' || pg_describe_object('pg_proc'::regclass, p.oid, 0) FROM pg_proc p
         WHERE p.pronamespace = v_schema AND p.oid NOT IN (SELECT fn FROM legit)
        UNION ALL SELECT 'schema idp_installation com outro dono' FROM pg_namespace
         WHERE oid = v_install_schema AND nspowner IS DISTINCT FROM to_regrole('idp_migrator')
        UNION ALL SELECT 'ACL inesperada no schema idp_installation: ' || COALESCE(r.rolname, 'PUBLIC') || ':' || x.privilege_type
          FROM pg_namespace n
          CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE n.oid = v_install_schema AND x.grantee IS DISTINCT FROM n.nspowner
           AND NOT (x.privilege_type = 'USAGE' AND NOT x.is_grantable
                    AND COALESCE(r.rolname IN (v_runtime, 'idp_operator', 'idp_api_owner'), false))
        UNION ALL SELECT 'predicado de titular com outro dono' FROM pg_proc p
         WHERE p.oid = v_install_pred AND p.proowner IS DISTINCT FROM to_regrole('idp_migrator')
        UNION ALL SELECT 'ACL inesperada no predicado de titular: ' || COALESCE(r.rolname, 'PUBLIC')
          FROM pg_proc p
          CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE p.oid = v_install_pred AND x.grantee IS DISTINCT FROM p.proowner
           AND NOT (NOT x.is_grantable AND COALESCE(r.rolname IN (v_runtime, 'idp_api_owner'), false))
        UNION ALL SELECT 'ACL em função homônima ou adicional de instalação: ' || p.proname
          FROM pg_proc p
          CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x
         WHERE p.pronamespace = v_install_schema AND x.grantee = v_owner
           AND p.oid IS DISTINCT FROM v_install_pred
        UNION ALL SELECT 'objeto inesperado em idp_api: ' || c.relname FROM pg_class c WHERE c.relnamespace = v_schema
        UNION ALL SELECT format('função %s com outro dono', l.name) FROM legit l JOIN pg_proc p ON p.oid = l.fn
         WHERE p.proowner IS DISTINCT FROM v_owner
        UNION ALL SELECT 'função de trava de criação com definição inesperada' FROM legit l JOIN pg_proc p ON p.oid = l.fn
         WHERE l.name = 'lock_realm_creation'
           AND (p.prorettype IS DISTINCT FROM 'trigger'::regtype OR p.prosecdef
                OR p.provolatile <> 'v' OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp'])
        -- CREATE OR REPLACE preserva a ACL anterior
        UNION ALL SELECT format('ACL inesperada em %s: %s', l.name, COALESCE(r.rolname, 'PUBLIC'))
          FROM legit l JOIN pg_proc p ON p.oid = l.fn
          CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x
          LEFT JOIN pg_roles r ON r.oid = x.grantee
         WHERE x.grantee IS DISTINCT FROM p.proowner
           AND NOT (NOT x.is_grantable AND COALESCE(r.rolname = ANY (l.grantees), false))
    )
    SELECT string_agg(item, '; ' ORDER BY item) INTO v_found FROM problems;

    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'idp_api: fronteira incompatível%: %',
            CASE WHEN v_stage = 'final' THEN ' após criar os objetos' ELSE '' END, v_found USING ERRCODE = '42501';
    END IF;
END
$boundary$;
-- <<< fronteira idp_api

CREATE TABLE IF NOT EXISTS public.realm_administrators (
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (realm_id, user_id),
    CONSTRAINT realm_administrators_realm_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES public.realm_users (realm_id, id)
);

ALTER TABLE public.realm_users ADD COLUMN IF NOT EXISTS suspension_protection TEXT;
-- Suspensão sem classificação (V005) fica reservada ao operador. Não toca estado, geração, sessões ou histórico.
UPDATE public.realm_users SET suspension_protection = 'operator_required'
 WHERE NOT active AND suspension_protection IS NULL;

ALTER TABLE public.user_admin_events ADD COLUMN IF NOT EXISTS actor_user_id UUID;
ALTER TABLE public.user_admin_events ADD COLUMN IF NOT EXISTS outcome TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.realm_users'::regclass
                   AND conname = 'realm_users_suspension_protection_check') THEN
        ALTER TABLE public.realm_users ADD CONSTRAINT realm_users_suspension_protection_check CHECK (
            (active AND suspension_protection IS NULL)
            OR (NOT active AND suspension_protection IS NOT NULL
                AND suspension_protection IN ('delegated', 'operator_required')));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_outcome_check') THEN
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_outcome_check
            CHECK (outcome IN ('state_changed', 'suspension_confirmed', 'no_change'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_actor_fk') THEN
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_actor_fk
            FOREIGN KEY (realm_id, actor_user_id) REFERENCES public.realm_users (realm_id, id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.user_admin_events'::regclass
                   AND conname = 'user_admin_events_action_v006_check') THEN
        ALTER TABLE public.user_admin_events DROP CONSTRAINT IF EXISTS user_admin_events_action_check;
        ALTER TABLE public.user_admin_events ADD CONSTRAINT user_admin_events_action_v006_check
            CHECK (action IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin'));
    END IF;
END $$;

-- A conta e a auditoria passam a ser escritas somente pela função. REVOKE de tabela alcança as colunas.
REVOKE INSERT, UPDATE ON public.realm_users FROM idp_operator;
REVOKE INSERT, UPDATE ON public.user_admin_events FROM idp_operator;

GRANT SELECT (id, active) ON public.realms TO idp_api_owner;
GRANT SELECT (id, realm_id, active, auth_epoch, suspension_protection) ON public.realm_users TO idp_api_owner;
GRANT UPDATE (active, auth_epoch, suspension_protection) ON public.realm_users TO idp_api_owner;
GRANT SELECT (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at) ON public.realm_sessions TO idp_api_owner;
GRANT DELETE ON public.realm_sessions TO idp_api_owner;
GRANT SELECT (realm_id, user_id), INSERT, DELETE ON public.realm_administrators TO idp_api_owner;
GRANT INSERT ON public.user_admin_events TO idp_api_owner;

-- O migrador assume o dono sem herdar os privilégios dele e volta ao papel anterior antes do fim.
SELECT pg_catalog.set_config('poc_idp.invoker_role', pg_catalog.current_setting('role'), true);
SET LOCAL ROLE idp_api_owner;

CREATE OR REPLACE FUNCTION idp_api.account_write(
    p_realm uuid, p_target uuid, p_action text, p_session_token text, p_correlation uuid,
    OUT write_status text, OUT write_outcome text, OUT write_changed boolean,
    OUT write_sessions_revoked integer, OUT write_event_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    -- current_user é o dono da função; o ator SQL é o papel assumido pelo chamador ou o login.
    v_invoker_setting text := current_setting('role');
    v_invoker name;
    v_now timestamptz;
    v_actor uuid;
    v_realm_active boolean;
    v_active boolean;
    v_protection text;
    v_target_is_administrator boolean;
    v_target_is_installation_admin boolean := false;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'account_write exige READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_realm IS NULL OR p_correlation IS NULL OR p_action IS NULL
       OR p_action NOT IN ('suspend', 'reactivate', 'grant_admin', 'revoke_admin') THEN
        RAISE EXCEPTION 'argumento invalido em account_write' USING ERRCODE = '22023';
    END IF;

    write_changed := false;
    write_sessions_revoked := 0;

    -- Mesma trava de auth/lock-realm!. Tudo abaixo é lido depois da espera.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text, 0));
    v_now := clock_timestamp();
    v_invoker := CASE WHEN v_invoker_setting = 'none' THEN session_user::text ELSE v_invoker_setting END;

    IF p_session_token IS NULL THEN
        IF NOT (pg_has_role(session_user, 'idp_operator', 'MEMBER')
                AND pg_has_role(v_invoker, 'idp_operator', 'USAGE')) THEN
            write_status := 'operator_required';
            RETURN;
        END IF;
    ELSE
        SELECT s.user_id INTO v_actor
          FROM public.realm_sessions s
          JOIN public.realm_users u ON u.realm_id = s.realm_id AND u.id = s.user_id
          JOIN public.realms r ON r.id = s.realm_id
         WHERE s.realm_id = p_realm
           AND s.token_hash = sha256(convert_to(p_session_token, 'UTF8'))
           AND s.idle_expires_at > v_now AND s.absolute_expires_at > v_now
           AND u.active AND r.active;
        IF v_actor IS NULL THEN
            write_status := 'session_invalid';
            RETURN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.realm_administrators a
                        WHERE a.realm_id = p_realm AND a.user_id = v_actor) THEN
            write_status := 'not_administrator';
            RETURN;
        END IF;
        IF p_action IN ('grant_admin', 'revoke_admin') THEN
            write_status := 'operator_required';
            RETURN;
        END IF;
    END IF;

    SELECT r.active INTO v_realm_active FROM public.realms r WHERE r.id = p_realm;
    IF v_realm_active IS NULL OR (NOT v_realm_active AND p_action <> 'revoke_admin') THEN
        write_status := 'realm_unavailable';
        RETURN;
    END IF;

    SELECT u.active, u.suspension_protection INTO v_active, v_protection
      FROM public.realm_users u WHERE u.realm_id = p_realm AND u.id = p_target;
    IF NOT FOUND THEN
        write_status := 'not_found';
        RETURN;
    END IF;
    v_target_is_administrator := EXISTS (SELECT 1 FROM public.realm_administrators a
                                          WHERE a.realm_id = p_realm AND a.user_id = p_target);
    -- Para o delegado, conta administrativa responde como ausente.
    IF v_actor IS NOT NULL AND v_target_is_administrator THEN
        write_status := 'not_found';
        RETURN;
    END IF;
    -- Depois que existe a tabela de mandato, a perda do predicado não pode reabrir a delegação.
    IF v_actor IS NOT NULL AND to_regclass('idp_installation.master') IS NOT NULL THEN
        IF to_regprocedure('idp_installation.is_installation_admin(uuid, uuid)') IS NULL THEN
            write_status := 'not_found';
            RETURN;
        END IF;
        EXECUTE 'SELECT idp_installation.is_installation_admin($1, $2)'
           INTO v_target_is_installation_admin USING p_realm, p_target;
        IF v_target_is_installation_admin THEN
            write_status := 'not_found';
            RETURN;
        END IF;
    END IF;

    write_outcome := 'no_change';
    IF p_action = 'suspend' THEN
        IF v_active THEN
            UPDATE public.realm_users
               SET active = false, auth_epoch = auth_epoch + 1,
                   suspension_protection = CASE WHEN v_actor IS NULL THEN 'operator_required' ELSE 'delegated' END
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        ELSIF v_actor IS NULL AND v_protection = 'delegated' THEN
            UPDATE public.realm_users SET suspension_protection = 'operator_required'
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'suspension_confirmed';
        END IF;
    ELSIF p_action = 'reactivate' THEN
        IF NOT v_active THEN
            IF v_actor IS NOT NULL AND v_protection IS DISTINCT FROM 'delegated' THEN
                write_outcome := NULL;
                write_status := 'protected';
                RETURN;
            END IF;
            UPDATE public.realm_users
               SET active = true, auth_epoch = auth_epoch + 1, suspension_protection = NULL
             WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    ELSIF p_action = 'grant_admin' THEN
        IF NOT v_active THEN
            write_outcome := NULL;
            write_status := 'account_unavailable';
            RETURN;
        END IF;
        IF NOT v_target_is_administrator THEN
            INSERT INTO public.realm_administrators (realm_id, user_id) VALUES (p_realm, p_target);
            UPDATE public.realm_users SET auth_epoch = auth_epoch + 1 WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    ELSE
        IF v_target_is_administrator THEN
            DELETE FROM public.realm_administrators WHERE realm_id = p_realm AND user_id = p_target;
            UPDATE public.realm_users SET auth_epoch = auth_epoch + 1 WHERE realm_id = p_realm AND id = p_target;
            write_outcome := 'state_changed';
        END IF;
    END IF;

    write_changed := write_outcome = 'state_changed';
    -- Reativar não revoga: a conta suspensa não tem sessão válida.
    IF write_changed AND p_action <> 'reactivate' THEN
        DELETE FROM public.realm_sessions WHERE realm_id = p_realm AND user_id = p_target;
        GET DIAGNOSTICS write_sessions_revoked = ROW_COUNT;
    END IF;

    write_event_id := gen_random_uuid();
    INSERT INTO public.user_admin_events
        (id, realm_id, user_id, actor_user_id, actor_role, connection_role, action, result, changed,
         outcome, sessions_revoked, correlation, occurred_at)
    VALUES
        (write_event_id, p_realm, p_target, v_actor, v_invoker, session_user, p_action,
         CASE WHEN write_changed THEN 'changed' ELSE 'unchanged' END, write_changed,
         write_outcome, write_sessions_revoked, p_correlation, clock_timestamp());
    write_status := 'ok';
END
$function$;

REVOKE ALL ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION idp_api.account_write(uuid, uuid, text, text, uuid) TO idp_operator;

SELECT pg_catalog.set_config('role', pg_catalog.current_setting('poc_idp.invoker_role'), true);
