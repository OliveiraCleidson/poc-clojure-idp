-- V031: emissão M2M por asserção de chave do serviço. A assinatura é verificada fora do banco, e o banco não aceita
-- alegação do login da web de que ela foi verificada: só o papel idp_assertion_issuer executa a emissão.
-- Exige o bootstrap do DBA (test/fixtures/api-bootstrap.sql). Reexecutada junto com as anteriores.

-- Uma credencial é Basic (digest) ou chave (kid e JWK RSA público): nunca as duas, nunca nenhuma. O kid não muda
-- nem volta a ser usado no serviço: ninguém tem UPDATE nessas colunas e a revogação conserva a linha.
ALTER TABLE public.service_credentials ADD COLUMN IF NOT EXISTS assertion_kid text;
ALTER TABLE public.service_credentials ADD COLUMN IF NOT EXISTS assertion_jwk jsonb;
ALTER TABLE public.service_credentials ALTER COLUMN digest DROP NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.service_credentials'::regclass
                   AND conname = 'service_credentials_method_check') THEN
        -- O JWK tem exatamente kty, use, alg, kid, n e e, como o perfil da JVM, que faz a validação criptográfica.
        -- CHECK aceita UNKNOWN: o coalesce recusa membro ausente ou nulo. A lista fechada recusa a parte privada.
        ALTER TABLE public.service_credentials ADD CONSTRAINT service_credentials_method_check CHECK (
            CASE
                WHEN digest IS NOT NULL THEN assertion_kid IS NULL AND assertion_jwk IS NULL
                WHEN assertion_kid IS NULL OR jsonb_typeof(assertion_jwk) IS DISTINCT FROM 'object' THEN false
                ELSE coalesce(
                    assertion_kid ~ '^[A-Za-z0-9._~-]{1,128}$'
                    AND assertion_jwk - ARRAY['kty', 'use', 'alg', 'kid', 'n', 'e'] = '{}'::jsonb
                    AND assertion_jwk -> 'kty' = '"RSA"'::jsonb
                    AND assertion_jwk -> 'use' = '"sig"'::jsonb
                    AND assertion_jwk -> 'alg' = '"RS256"'::jsonb
                    AND assertion_jwk -> 'kid' = to_jsonb(assertion_kid)
                    AND jsonb_typeof(assertion_jwk -> 'n') = 'string' AND assertion_jwk ->> 'n' ~ '^[A-Za-z0-9_-]+$'
                    AND jsonb_typeof(assertion_jwk -> 'e') = 'string' AND assertion_jwk ->> 'e' ~ '^[A-Za-z0-9_-]+$',
                    false)
            END);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.service_credentials'::regclass
                   AND conname = 'service_credentials_assertion_kid_unique') THEN
        ALTER TABLE public.service_credentials ADD CONSTRAINT service_credentials_assertion_kid_unique
            UNIQUE (service_id, assertion_kid);
    END IF;
END $$;

-- jti consumido, só o digest. Vale para o serviço inteiro, entre versões de chave e réplicas, até o fim da aceitação.
CREATE TABLE IF NOT EXISTS public.service_assertion_uses (
    service_id uuid NOT NULL REFERENCES public.service_identities(id),
    jti_digest bytea NOT NULL CHECK (octet_length(jti_digest)=32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (service_id, jti_digest)
);
REVOKE ALL ON public.service_assertion_uses FROM PUBLIC;
-- O operador cadastra a chave pública; revogar é o UPDATE(revoked_at) da V026. O digest ele continua sem ler.
GRANT INSERT(assertion_kid,assertion_jwk) ON public.service_credentials TO idp_operator;
GRANT SELECT, INSERT, DELETE ON public.service_assertion_uses TO idp_api_owner;

SELECT pg_catalog.set_config('poc_idp.invoker_role',pg_catalog.current_setting('role'),true);
SET LOCAL ROLE idp_api_owner;

-- A web só obtém a versão e a chave pública que continuam ativas, pelo kid exato.
CREATE OR REPLACE FUNCTION idp_api.read_active_assertion_key(p_realm uuid, p_client uuid, p_kid text)
RETURNS TABLE(key_version uuid, jwk jsonb) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT k.id, k.assertion_jwk FROM public.service_credentials k
      JOIN public.service_identities s ON s.id=k.service_id
      JOIN public.realms r ON r.id=s.realm_id
     WHERE s.id=p_client AND s.realm_id=p_realm AND r.active AND s.suspended_at IS NULL
       AND k.assertion_kid=p_kid AND k.revoked_at IS NULL
$fn$;
REVOKE ALL ON FUNCTION idp_api.read_active_assertion_key(uuid,uuid,text) FROM PUBLIC;

-- p_key é a versão que o chamador usou para conferir a assinatura; p_starts é o maior entre iat e nbf.
CREATE OR REPLACE FUNCTION idp_api.issue_assertion_service_access(
    p_realm uuid, p_client uuid, p_key uuid, p_jti bytea, p_audience text, p_scopes text,
    p_issued timestamptz, p_starts timestamptz, p_expires timestamptz, p_token bytea, p_correlation uuid)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    allowed text[];
    requested text[] := string_to_array(p_scopes,' ');
    epoch bigint;
    ts timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'isolation'; END IF;
    -- Audiência e escopo nulos têm resposta própria, como na V026. Os demais nunca chegam nulos do servidor.
    IF num_nulls(p_realm,p_client,p_key,p_jti,p_issued,p_starts,p_expires,p_token,p_correlation) > 0
       OR octet_length(p_jti) <> 32 OR octet_length(p_token) <> 32 OR p_jti = p_token THEN
        RAISE EXCEPTION 'argumento invalido' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_realm::text,0));
    -- Método, versão da chave, cliente, realm e relógio são lidos depois da espera.
    SELECT s.scopes,r.session_epoch INTO allowed,epoch
      FROM public.service_credentials k JOIN public.service_identities s ON s.id=k.service_id
      JOIN public.realms r ON r.id=s.realm_id
     WHERE k.id=p_key AND s.id=p_client AND s.realm_id=p_realm AND r.active AND s.suspended_at IS NULL
       AND k.assertion_jwk IS NOT NULL AND k.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN 'invalid_client'; END IF;
    ts := clock_timestamp();
    -- Sem tolerância: já emitida e iniciada, ainda não expirada, no máximo 60 s de iat a exp.
    IF (p_issued <= p_starts AND p_starts <= ts AND ts < p_expires
        AND p_expires <= p_issued + interval '60 seconds') IS NOT TRUE THEN RETURN 'invalid_client'; END IF;
    IF p_audience IS NULL THEN RETURN 'invalid_target'; END IF;
    IF coalesce(cardinality(requested),0)=0 OR NOT requested <@ allowed
       OR cardinality(requested) <> (SELECT count(DISTINCT x) FROM unnest(requested) x)
       THEN RETURN 'invalid_scope'; END IF;
    -- Primeira escrita: até aqui nenhuma recusa deixa efeito, e a repetição também não.
    INSERT INTO public.service_assertion_uses(service_id,jti_digest,expires_at)
        VALUES(p_client,p_jti,p_expires) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN 'invalid_client'; END IF;
    -- Só o próprio serviço, sob a trava do realm: a limpeza de outro realm não reabre um jti ainda aceito.
    DELETE FROM public.service_assertion_uses WHERE service_id=p_client AND expires_at<=ts;
    DELETE FROM public.service_tokens WHERE digest IN
        (SELECT digest FROM public.service_tokens WHERE expires_at <= ts ORDER BY expires_at LIMIT 100);
    INSERT INTO public.service_tokens(digest,credential_id,audience,scopes,epoch,expires_at)
        VALUES(p_token,p_key,p_audience,requested,epoch,ts+interval '300 seconds');
    UPDATE public.service_credentials SET last_used_at=ts WHERE id=p_key;
    -- Autoria como na V026: o ator é o serviço; papel e conexão vêm dos defaults das colunas.
    INSERT INTO public.service_events(correlation,service_id,actor,action,target)
        VALUES(p_correlation,p_client,p_client::text,'issue',p_key);
    RETURN 'ok';
END $fn$;
REVOKE ALL ON FUNCTION idp_api.issue_assertion_service_access(
    uuid,uuid,uuid,bytea,text,text,timestamptz,timestamptz,timestamptz,bytea,uuid) FROM PUBLIC;
SELECT pg_catalog.set_config('role',pg_catalog.current_setting('poc_idp.invoker_role'),true);
