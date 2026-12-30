(ns poc-idp.delegation-matrix
  "Valores esperados da matriz efetiva de privilégios. Só dados, sem deftest: a prova está em delegation-test.")

(defn- columns [table privilege names]
  (set (map #(str table "." % ":" privilege) names)))

(def owner-grants
  "Tabelas e colunas de idp_api_owner, na forma relação[.coluna]:privilégio."
  (reduce into #{"realm_sessions:DELETE" "realm_administrators:INSERT" "realm_administrators:DELETE"
                 "user_admin_events:INSERT" "oauth_intents:DELETE" "mfa_factors:DELETE"
                 "mfa_enrollments:DELETE" "mfa_enrollment_authorizations:DELETE" "mfa_recovery_codes:DELETE"
                 "service_identities:SELECT" "service_credentials:SELECT"
                 "service_tokens:SELECT" "service_tokens:INSERT" "service_tokens:DELETE"
                 "service_events:INSERT" "service_events:SELECT"
                 "service_assertion_uses:SELECT" "service_assertion_uses:INSERT"
                 "service_assertion_uses:DELETE"
                 "applications.name:UPDATE" "service_credentials.last_used_at:UPDATE"
                 "realms.display_name:UPDATE"
                 "application_invitations.cancelled_at:SELECT" "application_invitations.cancelled_at:UPDATE"}
          [(columns "application_invitations" "INSERT"
                    ["realm_id" "application_id" "user_id" "access_mark" "correlation"])
           ;; V034: conferência do mandato e trilha da renomeação.
           (columns "master" "SELECT"
                    ["realm_id" "console_application_id" "console_client_id" "console_redirect_uri"
                     "administrator_user_id"])
           (columns "realm_rename_events" "INSERT"
                    ["actor_realm_id" "actor_user_id" "actor_role" "target_realm_id" "result" "changed"
                     "correlation"])
           ;; V035: decisão da política de login; o operador conserva as leituras dele.
           (columns "login_policy_events" "SELECT" ["event_id" "scope" "target_id" "result" "required" "changed"])
           (columns "oauth_intents" "SELECT"
                    ["id" "realm_id" "application_id" "client_id" "resource_id" "redirect_uri" "state"
                     "openid" "scopes" "cookie_hash" "expires_at" "step" "proof_hash" "session_hash"
                     "user_id" "decision" "nonce" "code_challenge" "presented_scope_mark" "mfa_invalidation_event_id"])
           (columns "oauth_consents" "SELECT"
                    ["intent_id" "realm_id" "user_id" "session_hash" "access_mark" "scope_mark"
                     "code_hash" "code_expires_at" "refresh_authorized"])
           (columns "oauth_refresh_generations" "SELECT"
                    ["intent_id" "generation" "digest" "used_at" "issuance_id" "issued_at"])
           (columns "oauth_refresh_generations" "INSERT"
                    ["intent_id" "generation" "digest" "issuance_id" "issued_at"])
           (columns "oauth_refresh_generations" "UPDATE" ["used_at" "reused_at" "reuse_correlation"])
           (columns "oauth_redemptions" "SELECT" ["intent_id" "issuance_id" "revoked_at" "redeemed_at"])
           (columns "oauth_grant_revocations" "INSERT"
                    ["intent_id" "realm_id" "user_id" "reason" "changed" "correlation" "occurred_at"])
           (columns "oauth_redemptions" "INSERT" ["intent_id" "realm_id" "redeemed_at"])
           (columns "oauth_redemptions" "UPDATE" ["revoked_at"])
           (columns "oauth_intents" "INSERT"
                    ["realm_id" "application_id" "client_id" "resource_id" "redirect_uri" "state"
                     "openid" "nonce" "code_challenge" "scopes" "cookie_hash" "created_at" "expires_at"])
           (columns "oauth_intents" "UPDATE"
                    ["step" "proof_hash" "session_hash" "user_id" "decision" "decided_at"
                     "presented_scope_mark"])
           (columns "oauth_consents" "INSERT"
                    ["intent_id" "realm_id" "user_id" "session_hash" "access_mark" "scope_mark"
                     "code_hash" "code_expires_at" "approved_at" "refresh_authorized"])
           (columns "realms" "SELECT" ["id" "active" "display_name" "session_epoch"])
           (columns "password_recoveries" "SELECT"
                    ["recovery_id" "realm_id" "address_key" "user_id" "auth_epoch" "session_epoch"
                     "created_at" "expires_at" "digest" "verifications" "verified_at" "consumed_at" "status"
                     "attempts" "next_attempt_at" "attempt_id" "lease_expires_at"])
           (columns "password_recoveries" "INSERT"
                    ["realm_id" "address_key" "user_id" "auth_epoch" "session_epoch" "created_at"
                     "expires_at" "status"])
           (columns "password_recoveries" "UPDATE"
                    ["expires_at" "digest" "verifications" "verified_at" "consumed_at" "status" "attempts"
                     "next_attempt_at" "attempt_id" "lease_expires_at" "last_outcome" "last_stage"
                     "last_code"])
           (columns "realm_users" "SELECT" ["id" "realm_id" "active" "auth_epoch" "suspension_protection" "email"])
           (columns "applications" "SELECT" ["id" "realm_id" "name"])
           (columns "invitation_deliveries" "SELECT"
                    ["delivery_id" "invitation_id" "realm_id" "application_id" "user_id" "status" "attempts"
                     "max_attempts" "next_attempt_at" "attempt_id" "lease_expires_at" "last_attempt_at"])
           (columns "invitation_deliveries" "UPDATE"
                    ["status" "attempts" "next_attempt_at" "attempt_id" "lease_expires_at" "last_attempt_at"
                     "last_outcome" "last_stage" "last_code" "reprocessed_at" "reprocessed_by"
                     "reprocess_correlation"])
           (columns "realm_users" "UPDATE" ["active" "auth_epoch" "suspension_protection" "password_hash"])
           (columns "realm_sessions" "SELECT"
                    ["token_hash" "realm_id" "user_id" "idle_expires_at" "absolute_expires_at"
                     "created_at" "mfa_credential_id"])
           (columns "oauth_intent_controls" "SELECT"
                    ["intent_id" "realm_id" "fresh_required" "max_age" "attempt_id" "session_hash"])
           (columns "oauth_intent_controls" "INSERT"
                    ["intent_id" "realm_id" "prompt" "max_age" "acr_values"])
           (columns "oauth_intent_controls" "UPDATE" ["attempt_id" "session_hash"])
           (columns "realm_administrators" "SELECT" ["realm_id" "user_id"])
           (columns "application_invitations" "SELECT"
                    ["id" "realm_id" "application_id" "user_id" "access_mark" "expires_at"])
           (columns "application_access_events" "SELECT"
                    ["id" "realm_id" "application_id" "user_id" "action" "invitation_id"])
           (columns "application_access_events" "INSERT"
                    ["realm_id" "application_id" "user_id" "action" "changed" "actor_role"
                     "connection_role" "correlation" "invitation_id"])
           (columns "application_clients" "SELECT"
                    ["id" "realm_id" "application_id" "redirect_uri" "client_type" "suspended_at"])
           (columns "oauth_client_credentials" "SELECT"
                    ["id" "realm_id" "application_id" "client_id" "slot" "secret_hash" "retired_at"])
           (columns "oauth_client_credentials" "INSERT"
                    ["id" "realm_id" "application_id" "client_id" "slot" "secret_hash" "actor_role"
                     "connection_role" "correlation" "created_at"])
           (columns "oauth_client_credentials" "UPDATE"
                    ["retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"])
           (columns "oauth_introspection_credentials" "SELECT"
                    ["id" "realm_id" "resource_id" "slot" "retired_at" "secret_hash"])
           (columns "oauth_introspection_credentials" "INSERT"
                    ["id" "realm_id" "resource_id" "slot" "secret_hash" "actor_role" "connection_role"
                     "correlation" "created_at"])
           (columns "oauth_introspection_credentials" "UPDATE"
                    ["retired_at" "retired_actor_role" "retired_connection_role" "retire_correlation"])
           (columns "api_resources" "SELECT" ["id" "realm_id" "resource_key" "environment" "audience_uri"])
           (columns "client_scope_sets" "SELECT"
                    ["id" "realm_id" "application_id" "client_id" "resource_id" "refresh_enabled"])
           (columns "client_scope_sets" "INSERT"
                    ["realm_id" "application_id" "client_id" "resource_id" "changed" "refresh_enabled"
                     "actor_role" "connection_role" "correlation"])
           (columns "client_scope_set_items" "SELECT" ["set_id" "realm_id" "resource_id" "scope"])
           (columns "client_scope_set_items" "INSERT" ["set_id" "realm_id" "resource_id" "scope"])
           (columns "mfa_factors" "SELECT"
                    ["realm_id" "user_id" "credential_id" "cipher_version" "nonce" "ciphertext" "last_step"
                     "attempts" "window_started_at" "recovery_attempts" "recovery_window_started_at"])
           (columns "mfa_factors" "UPDATE"
                    ["last_step" "attempts" "window_started_at" "recovery_attempts" "recovery_window_started_at"])
           (columns "mfa_factors" "INSERT"
                    ["realm_id" "user_id" "credential_id" "cipher_version" "nonce" "ciphertext" "last_step"])
           (columns "mfa_recovery_codes" "INSERT" ["realm_id" "user_id" "credential_id" "digest"])
           (columns "mfa_recovery_codes" "SELECT" ["realm_id" "user_id" "credential_id" "digest"])
           (columns "mfa_enrollment_authorizations" "UPDATE" ["attempts"])
           (columns "mfa_enrollment_authorizations" "SELECT"
                    ["realm_id" "user_id" "digest" "purpose" "auth_epoch" "session_epoch"
                     "previous_credential" "attempts" "expires_at"])
           (columns "mfa_enrollment_authorizations" "INSERT"
                    ["realm_id" "user_id" "digest" "purpose" "auth_epoch" "session_epoch"
                     "previous_credential" "expires_at"])
           (columns "mfa_enrollments" "SELECT"
                    ["realm_id" "user_id" "attempt_id" "proof_digest" "authorization_digest" "purpose"
                     "auth_epoch" "session_epoch" "previous_credential" "credential_id" "cipher_version"
                     "nonce" "ciphertext" "expires_at" "attempts" "window_started_at"])
           (columns "mfa_enrollments" "INSERT"
                    ["realm_id" "user_id" "attempt_id" "proof_digest" "authorization_digest" "purpose"
                     "auth_epoch" "session_epoch" "previous_credential" "credential_id" "cipher_version"
                     "nonce" "ciphertext" "expires_at"])
           (columns "mfa_enrollments" "UPDATE"
                    ["attempt_id" "proof_digest" "authorization_digest" "purpose" "auth_epoch"
                     "session_epoch" "previous_credential" "credential_id" "cipher_version" "nonce"
                     "ciphertext" "expires_at" "attempts" "window_started_at"])
           (columns "realm_sessions" "INSERT"
                    ["token_hash" "realm_id" "user_id" "mfa_credential_id" "idle_expires_at"
                     "absolute_expires_at"])]))

(def operator-grants
  "Tabelas e colunas que o operador conserva."
  (reduce into #{"realms:SELECT" "realm_users:SELECT" "realm_sessions:DELETE" "user_admin_events:SELECT"
                 "applications:SELECT" "application_clients:SELECT"
                 "application_access_events:SELECT" "application_invitations:SELECT"
                 "api_resources:SELECT" "api_resource_scopes:SELECT"
                 "client_scope_sets:SELECT" "client_scope_set_items:SELECT"
                 "service_identities:SELECT" "service_identities.suspended_at:UPDATE"
                 "service_credentials.revoked_at:UPDATE"
                 ;; V028: leitura do mandato de instalação; a consulta de ACL não filtra schema.
                 "events:SELECT"
                 ;; V034: trilha da renomeação de realm.
                 "realm_rename_events:SELECT"}
          [(columns "master" "SELECT" ["id" "realm_id" "administrator_user_id"])
           (columns "login_policy_events" "SELECT"
                    ["event_id" "scope" "target_id" "actor_role" "connection_role" "result"
                     "required" "changed" "sessions_removed" "correlation" "occurred_at"])
           (columns "service_identities" "INSERT" ["id" "realm_id" "application_id" "scopes"])
           (columns "service_credentials" "INSERT"
                    ["id" "service_id" "digest" "assertion_kid" "assertion_jwk"])
           (columns "service_credentials" "SELECT" ["id" "service_id" "created_at" "last_used_at" "revoked_at"])
           (columns "service_events" "SELECT"
                    ["correlation" "service_id" "actor" "action" "target" "occurred_at"])
           (columns "service_events" "INSERT" ["correlation" "service_id" "action" "target"])
           (columns "realm_sessions" "SELECT" ["realm_id" "user_id"])
           (columns "applications" "INSERT" ["id" "realm_id" "name" "responsible_user_id"])
           (columns "application_registrations" "INSERT" ["realm_id" "application_id" "correlation"])
           (columns "application_clients" "INSERT"
                    ["id" "realm_id" "application_id" "redirect_uri" "client_type"])
           (columns "oauth_client_credentials" "SELECT"
                    ["id" "realm_id" "application_id" "client_id" "slot" "actor_role" "connection_role"
                     "correlation" "created_at" "retired_at" "retired_actor_role"
                     "retired_connection_role" "retire_correlation"])
           (columns "oauth_introspection_credentials" "SELECT"
                    ["id" "realm_id" "resource_id" "slot" "actor_role" "connection_role" "correlation"
                     "created_at" "retired_at" "retired_actor_role" "retired_connection_role"
                     "retire_correlation"])
           (columns "application_client_registrations" "INSERT" ["realm_id" "application_id" "client_id" "correlation"])
           (columns "application_access_events" "INSERT"
                    ["realm_id" "application_id" "user_id" "action" "changed" "correlation"])
           (columns "api_resources" "INSERT" ["id" "realm_id" "resource_key" "environment" "audience_uri"])
           (columns "api_resource_registrations" "INSERT" ["realm_id" "resource_id" "correlation"])
           (columns "api_resource_scopes" "INSERT" ["realm_id" "resource_id" "scope" "correlation"])
           (columns "client_scope_sets" "INSERT"
                    ["realm_id" "application_id" "client_id" "resource_id" "changed" "correlation"])
           (columns "client_scope_set_items" "INSERT" ["set_id" "realm_id" "resource_id" "scope"])
           (columns "application_invitations" "INSERT"
                    ["realm_id" "application_id" "user_id" "access_mark" "correlation"])
           (columns "invitation_deliveries" "SELECT"
                    ["delivery_id" "realm_id" "application_id" "user_id" "status" "attempts" "max_attempts"
                     "next_attempt_at" "last_attempt_at" "last_outcome" "last_stage" "last_code"
                     "reprocessed_at" "reprocessed_by" "reprocess_correlation" "created_at"])]))

(def function-names
  "Rotinas de idp_api em ordem de nome."
  ["accept_invite" "account_write" "add_oauth_client_credential"
   "add_oauth_introspection_credential" "authenticate_oauth_resource" "authorize_mfa_enrollment"
   "begin_mfa_enrollment" "bind_oauth_login_session" "change_password" "check_oauth_silent"
   "check_password_recovery"
   "claim_invitation_delivery" "claim_password_recovery" "confirm_mfa_enrollment"
   "consume_oauth_login_attempt" "consume_oauth_login_attempt_v2" "consume_oauth_login_proof"
   "consume_password_recovery" "decide_oauth_consent_core" "decide_oauth_consent_v2"
   "decide_oauth_intent" "finish_invitation_delivery"
   "finish_password_recovery" "introspect_oauth_access" "issue_assertion_service_access"
   "issue_service_access" "list_oauth_grants" "lock_realm_creation" "logout_all" "manage_application" "mfa_challenge"
   "mfa_enrollment_authorization_required" "mfa_enrollment_challenge" "mfa_enrollment_pending" "mfa_step_valid"
   "oauth_authentication_current" "oauth_grant_eligible"
   "oauth_refresh_policy" "oauth_scope_mark" "oauth_target_mfa_required" "open_oauth_intent" "open_oauth_intent_v2"
   "prepare_oauth_consent_core" "prepare_oauth_consent_v2"
   "prepare_oauth_intent" "prepare_password_recovery" "publish_bound_mfa_session"
   "publish_mfa_session"
   "read_active_assertion_key" "read_oauth_client" "read_oauth_userinfo"
   "realm_rename_reauthentication_required"
   "redeem_mfa_recovery_code" "redeem_oauth_code" "redeem_oauth_code_core" "redeem_oauth_code_v2" "redeem_oauth_code_v3"
   "redeem_oauth_code_v4" "rehash_password_for_login"
   "rename_realm" "request_password_recovery"
   "retire_oauth_client_credential"
   "retire_oauth_introspection_credential" "retry_invitation_delivery" "revoke_oauth_grant"
   "rotate_oauth_refresh" "set_client_refresh"])

(def function-grantees
  "Quem executa cada rotina de idp_api, dono incluído."
  {"account_write" #{"idp_api_owner" "idp_operator" "idp_runtime"}
   "accept_invite" #{"idp_api_owner" "idp_runtime"}
   "change_password" #{"idp_api_owner" "idp_runtime"}
   "logout_all" #{"idp_api_owner" "idp_runtime"}
   "claim_invitation_delivery" #{"idp_api_owner" "idp_mailer"}
   "finish_invitation_delivery" #{"idp_api_owner" "idp_mailer"}
   "retry_invitation_delivery" #{"idp_api_owner" "idp_operator"}
   "request_password_recovery" #{"idp_api_owner" "idp_runtime"}
   "check_password_recovery" #{"idp_api_owner" "idp_runtime"}
   "consume_password_recovery" #{"idp_api_owner" "idp_runtime"}
   "claim_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
   "prepare_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
   "finish_password_recovery" #{"idp_api_owner" "idp_recovery_issuer"}
   "read_oauth_client" #{"idp_api_owner" "idp_runtime"}
   "issue_service_access" #{"idp_api_owner" "idp_runtime"}
   "read_active_assertion_key" #{"idp_api_owner" "idp_runtime"}
   "issue_assertion_service_access" #{"idp_api_owner" "idp_assertion_issuer"}
   "manage_application" #{"idp_api_owner" "idp_runtime"}
   "read_oauth_userinfo" #{"idp_api_owner" "idp_runtime"}
   "oauth_scope_mark" #{"idp_api_owner"}
   "lock_realm_creation" #{"idp_api_owner"}
   "open_oauth_intent" #{"idp_api_owner" "idp_runtime"}
   "prepare_oauth_intent" #{"idp_api_owner" "idp_runtime"}
   "consume_oauth_login_proof" #{"idp_api_owner" "idp_runtime"}
   "decide_oauth_intent" #{"idp_api_owner" "idp_runtime"}
   "redeem_oauth_code" #{"idp_api_owner"}
   "oauth_grant_eligible" #{"idp_api_owner"}
   "list_oauth_grants" #{"idp_api_owner" "idp_runtime"}
   "revoke_oauth_grant" #{"idp_api_owner" "idp_runtime"}
   "redeem_oauth_code_core" #{"idp_api_owner"}
   "redeem_oauth_code_v4" #{"idp_api_owner" "idp_runtime"}
   "rehash_password_for_login" #{"idp_api_owner" "idp_runtime"}
   "rename_realm" #{"idp_api_owner" "idp_runtime"}
   "realm_rename_reauthentication_required" #{"idp_api_owner"}
   "open_oauth_intent_v2" #{"idp_api_owner" "idp_runtime"}
   "consume_oauth_login_attempt" #{"idp_api_owner" "idp_runtime"}
   "consume_oauth_login_attempt_v2" #{"idp_api_owner" "idp_runtime"}
   "oauth_target_mfa_required" #{"idp_api_owner"}
   "bind_oauth_login_session" #{"idp_api_owner" "idp_runtime"}
   "check_oauth_silent" #{"idp_api_owner" "idp_runtime"}
   "oauth_authentication_current" #{"idp_api_owner"}
   "redeem_oauth_code_v2" #{"idp_api_owner"}
   "add_oauth_client_credential" #{"idp_api_owner" "idp_operator"}
   "retire_oauth_client_credential" #{"idp_api_owner" "idp_operator"}
   "add_oauth_introspection_credential" #{"idp_api_owner" "idp_operator"}
   "retire_oauth_introspection_credential" #{"idp_api_owner" "idp_operator"}
   "set_client_refresh" #{"idp_api_owner" "idp_operator"}
   "prepare_oauth_consent_core" #{"idp_api_owner"}
   "decide_oauth_consent_core" #{"idp_api_owner"}
   "prepare_oauth_consent_v2" #{"idp_api_owner" "idp_runtime"}
   "decide_oauth_consent_v2" #{"idp_api_owner" "idp_runtime"}
   "oauth_refresh_policy" #{"idp_api_owner"}
   "redeem_oauth_code_v3" #{"idp_api_owner"}
   "rotate_oauth_refresh" #{"idp_api_owner" "idp_runtime"}
   "authenticate_oauth_resource" #{"idp_api_owner" "idp_runtime"}
   "introspect_oauth_access" #{"idp_api_owner" "idp_runtime"}
   "mfa_challenge" #{"idp_api_owner" "idp_mfa_verifier"}
   "publish_mfa_session" #{"idp_api_owner" "idp_mfa_verifier"}
   "begin_mfa_enrollment" #{"idp_api_owner" "idp_mfa_verifier"} "authorize_mfa_enrollment" #{"idp_api_owner" "idp_operator"}
   "mfa_enrollment_challenge" #{"idp_api_owner" "idp_mfa_verifier"} "mfa_enrollment_pending" #{"idp_api_owner"}
   "mfa_step_valid" #{"idp_api_owner"}
   "confirm_mfa_enrollment" #{"idp_api_owner" "idp_mfa_verifier"} "mfa_enrollment_authorization_required" #{"idp_api_owner"}
   "redeem_mfa_recovery_code" #{"idp_api_owner" "idp_mfa_verifier"}
   "publish_bound_mfa_session" #{"idp_api_owner" "idp_mfa_verifier"}})

(def separated-roles
  "Pares [membro papel] que não podem existir, nem de forma indireta."
  [["idp_assertion_issuer" "idp_mfa_verifier"]
   ["idp_mfa_verifier" "idp_assertion_issuer"]
   ["idp_assertion_login" "idp_mfa_verifier"]
   ["idp_mfa_login" "idp_assertion_issuer"]
   ["idp_runtime" "idp_assertion_issuer"]
   ["idp_runtime" "idp_mfa_verifier"]])
