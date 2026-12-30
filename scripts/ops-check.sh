#!/usr/bin/env bash
# Aceite local de operação (item 31) sobre uma imagem existente. Não constrói, etiqueta nem remove a imagem.
# Uso: OPS_IMAGE=sha256:<id> bash scripts/ops-check.sh
# Requer: docker, openssl, curl, expect, perl, python3 e shasum.
# Saída: 0 aceite completo, 1 há FAIL, 2 pré-condição ausente.
# OPS_KEEP=1 preserva o diretório temporário (contém segredos fictícios; apague depois).
set -uo pipefail
export DOCKER_CLI_HINTS=false

# Prazos declarados (segundos)
RECOVERY_S=45   # SQL de volta até ready 200, sem tocar no web
OUTAGE_S=30     # duração da indisponibilidade na partida
DRAIN_S=5       # prazo de drenagem declarado pelo produto
EXIT_LIMIT_S=8  # SIGTERM até o processo sair (drenagem mais folga do docker)

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG="${OPS_IMAGE:-}"
case "$IMG" in sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "Informe OPS_IMAGE=sha256:<64 hex> de uma imagem local." >&2; exit 2;; esac
[ "$(docker image inspect "$IMG" --format '{{.Id}}' 2>/dev/null)" = "$IMG" ] || { echo "Imagem local não encontrada: $IMG" >&2; exit 2; }
GRANTS="$ROOT/test/fixtures/grants.sql"
[ -f "$GRANTS" ] || { echo "Matriz de privilégios ausente: test/fixtures/grants.sql" >&2; exit 2; }
BOOTSTRAP="$ROOT/test/fixtures/api-bootstrap.sql"
[ -f "$BOOTSTRAP" ] || { echo "Bootstrap da API ausente: test/fixtures/api-bootstrap.sql" >&2; exit 2; }

DL="$ROOT/test/e2e/deadline.pl" # prazo com encerramento do grupo de processos
if ! S_SUFFIX=$(openssl rand -hex 4); then echo "Não foi possível gerar o sufixo temporário." >&2; exit 2; fi
if [[ ! "$S_SUFFIX" =~ ^[[:xdigit:]]{8}$ ]]; then echo "Sufixo temporário inválido." >&2; exit 2; fi
S="ops$S_SUFFIX"
if ! WORK=$(mktemp -d "${TMPDIR:-/tmp}/idp-$S.XXXXXX"); then echo "Não foi possível criar WORK." >&2; exit 2; fi
if [ -z "$WORK" ] || [ ! -d "$WORK" ]; then echo "WORK ausente ou inválido." >&2; exit 2; fi
LOGS="$WORK/logs"
if ! mkdir -p "$LOGS"; then echo "Não foi possível criar LOGS." >&2; exit 2; fi
NET="idp-net-$S"
PG="idp-pg-$S"
PGWRONG="idp-pgwrong-$S"
APP="idp-app-$S"
PGIMG="${OPS_PG_IMAGE:-postgres:17.6}"
DB=idp_ops
FAILS=0
SUP=""
LIMITS=(--read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --memory=512m --cpus=1)

log()  { printf '%s\n' "$*"; }
pass() { log "PASS $*"; }
fail() { log "FAIL $*"; FAILS=$((FAILS+1)); }
info() { log "INFO $*"; }
check() { # descrição esperado obtido
  if [ "$2" = "$3" ]; then pass "$1 ($3)"; else fail "$1 (esperado $2, obtido $3)"; fi
}
differs() { # descrição a b
  if [ -n "$2" ] && [ -n "$3" ] && [ "$2" != "$3" ]; then pass "$1"; else fail "$1 (diagnóstico igual ou vazio)"; fi
}

cleanup() {
  [ -n "$SUP" ] && { touch "$WORK/stop-sup"; wait "$SUP" 2>/dev/null; }
  docker ps -aq --filter "label=idp.ops=$S" | while read -r c; do docker rm -fv "$c" >/dev/null 2>&1; done
  docker network rm "$NET" >/dev/null 2>&1
  if [ "${OPS_KEEP:-0}" = 1 ]; then log "INFO temporários em $WORK"; else rm -rf "$WORK"; fi
  log "INFO limpeza do sufixo $S: contêineres restantes=$(docker ps -aq --filter "label=idp.ops=$S" | wc -l | tr -d ' ') redes=$(docker network ls -q --filter "name=$NET" | wc -l | tr -d ' ')"
}
trap cleanup EXIT

# ---------------------------------------------------------------- vínculo imagem, produto e receita
log "== vínculo ($S) =="
in_image() { perl "$DL" 120 docker run --rm --label "idp.ops=$S" --network none --entrypoint sh "$IMG" -c "$1"; }
in_image 'cd /opt/poc-idp && find deps.edn resources src -type f | LC_ALL=C sort | xargs sha256sum; sha256sum /usr/local/bin/poc-idp | sed "s| .*|  docker/entrypoint.sh|"' > "$WORK/product.txt" \
  || { fail "não foi possível ler o produto na imagem"; exit 2; }
(cd "$ROOT" && { find deps.edn resources src -type f | LC_ALL=C sort | xargs shasum -a 256; shasum -a 256 docker/entrypoint.sh; }) > "$WORK/tree.txt"
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
BINDING="imagem=$IMG produto=$(sha "$WORK/product.txt") receita=$(sha "$0") grants=$(sha "$GRANTS")"
cat "$WORK/product.txt"
info "$BINDING"
info "imagem $(docker image inspect "$IMG" --format '{{.Os}}/{{.Architecture}} bytes={{.Size}} user={{.Config.User}}')"
if diff <(LC_ALL=C sort "$WORK/tree.txt") <(LC_ALL=C sort "$WORK/product.txt") >/dev/null; then info "fontes do diretório iguais ao produto da imagem"
else info "fontes do diretório DIVERGEM da imagem; o resultado vale só para a imagem"; fi

# ---------------------------------------------------------------- PKI e PostgreSQL TLS
log "== PostgreSQL com TLS =="
C="$WORK/certs"; P="$WORK/pgtls"
if ! mkdir -p "$C" "$P"; then echo "Não foi possível criar C e P." >&2; exit 2; fi
mkca() { openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2" -keyout "$1.key" -out "$1.crt" 2>/dev/null; }
if ! mkca "$P/ca" "ops-ca-$S"; then echo "Não foi possível emitir a CA temporária." >&2; exit 2; fi
if ! mkca "$P/wrong" "ops-wrong-ca-$S"; then echo "Não foi possível emitir a CA de controle." >&2; exit 2; fi
if ! openssl req -newkey rsa:2048 -nodes -subj "/CN=$PG" -keyout "$P/server.key" -out "$P/server.csr" 2>/dev/null; then echo "Não foi possível emitir o pedido TLS." >&2; exit 2; fi
if ! printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$PG" > "$P/ext"; then echo "Não foi possível gravar a extensão TLS." >&2; exit 2; fi
if ! openssl x509 -req -in "$P/server.csr" -CA "$P/ca.crt" -CAkey "$P/ca.key" -CAserial "$P/ca.srl" -CAcreateserial -days 2 -extfile "$P/ext" -out "$P/server.crt" 2>/dev/null; then echo "Não foi possível emitir o certificado TLS." >&2; exit 2; fi
if ! cp "$P/ca.crt" "$C/ca.crt" || ! cp "$P/wrong.crt" "$C/wrong-ca.crt"; then echo "Não foi possível copiar as CAs temporárias." >&2; exit 2; fi
if ! chmod 755 "$C" "$P" || ! chmod 644 "$C"/* "$P"/server.*; then echo "Não foi possível ajustar as permissões TLS." >&2; exit 2; fi
cat > "$P/pg_hba.conf" <<'EOF'
local   all all                trust
hostssl all idp_blocked 0.0.0.0/0 reject
hostssl all idp_blocked ::/0      reject
hostssl all all 0.0.0.0/0      scram-sha-256
hostssl all all ::/0           scram-sha-256
EOF
chmod 644 "$P/pg_hba.conf"

rnd() { openssl rand -hex 16; }
BOOT_PW=$(rnd); MIG_PW=$(rnd); ADM_PW=$(rnd); RUN_PW=$(rnd)

docker network create --label "idp.ops=$S" "$NET" >/dev/null
docker run -d --name "$PG" --label "idp.ops=$S" --network "$NET" --network-alias "$PGWRONG" \
  -e POSTGRES_PASSWORD="$BOOT_PW" -e POSTGRES_DB="$DB" -v "$P:/pgtls:ro" --entrypoint sh "$PGIMG" -c '
  mkdir -p /etc/pgtls && cp /pgtls/server.crt /pgtls/server.key /pgtls/pg_hba.conf /etc/pgtls/ &&
  chown -R postgres:postgres /etc/pgtls && chmod 600 /etc/pgtls/server.key &&
  exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/pgtls/server.crt \
    -c ssl_key_file=/etc/pgtls/server.key -c hba_file=/etc/pgtls/pg_hba.conf -c log_connections=on' >/dev/null

psqlb() { docker exec -i "$PG" psql -X -q -At -v ON_ERROR_STOP=1 -U postgres -d "${PSQL_DB:-$DB}" "$@"; }
apply_grants() { sed "s/poc_idp_local_test/$1/g" "$GRANTS" | PSQL_DB=$1 psqlb; } # arquivo inteiro, sem filtrar
api_bootstrap() { PSQL_DB=$1 psqlb < "$BOOTSTRAP"; } # DBA, por banco, antes de migrar (PostgreSQL 16+)
# -h 127.0.0.1 evita aceitar o servidor temporário do initdb (só socket)
wait_pg() { for _ in $(seq 60); do docker exec "$PG" pg_isready -q -h 127.0.0.1 -d "$DB" && return 0; sleep 1; done; return 1; }
wait_pg || { fail "PostgreSQL não subiu"; docker logs "$PG" | tail; exit 1; }
info "PostgreSQL $(psqlb -c 'show server_version')"

psqlb <<EOF
CREATE ROLE idp_migrator LOGIN PASSWORD '$MIG_PW';
CREATE ROLE idp_admin    LOGIN PASSWORD '$ADM_PW';
CREATE ROLE idp_operator NOLOGIN;
GRANT idp_operator TO idp_admin;
CREATE ROLE idp_runtime  LOGIN PASSWORD '$RUN_PW';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator;
GRANT USAGE ON SCHEMA public TO idp_admin, idp_runtime;
EOF
api_bootstrap "$DB"

url() { # host ca sslmode [db]
  printf 'jdbc:postgresql://%s:5432/%s?sslmode=%s&sslrootcert=/certs/%s' "$1" "${4:-$DB}" "$3" "$2"
}
envfile() { # arquivo PREFIXO usuario senha url
  (umask 077; printf '%s_URL=%s\n%s_USER=%s\n%s_PASSWORD=%s\n' "$2" "$5" "$2" "$3" "$2" "$4" > "$1")
}
envfile "$WORK/mig.env" IDP_MIGRATION_DATABASE idp_migrator "$MIG_PW" "$(url "$PG" ca.crt verify-full)"
envfile "$WORK/adm.env" IDP_ADMIN_DATABASE idp_admin "$ADM_PW" "$(url "$PG" ca.crt verify-full)"
envfile "$WORK/run.env" IDP_RUNTIME_DATABASE idp_runtime "$RUN_PW" "$(url "$PG" ca.crt verify-full)"

# ---------------------------------------------------------------- utilitários
pglog() { docker logs "$PG" 2>&1; }
pglines() { pglog | wc -l | tr -d ' '; }
since() { pglog | tail -n +$(( $1 + 1 )); }
# CLI sem TTY; toda saída (stdout e stderr) entra na amostra de logs
cli() { # envfile args...
  local ef=$1 f; shift
  f=$(mktemp "$LOGS/cli.XXXXXX")
  perl "$DL" 180 docker run --rm --label "idp.ops=$S" --network "$NET" "${LIMITS[@]}" -v "$C:/certs:ro" --env-file "$ef" "$IMG" "$@" 2>&1 | tee "$f"
  return "${PIPESTATUS[0]}"
}
jget() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -1; }
ORIGIN=http://127.0.0.1:8080
rebase() { BASE="http://$(docker port "$APP" 8080/tcp 2>/dev/null | head -1)"; }
start_app() { # [envfile] [opções extras...]
  local ef=${1:-$WORK/run.env}; [ $# -gt 0 ] && shift
  docker run -d --name "$APP" --label "idp.ops=$S" --network "$NET" "${LIMITS[@]}" -p 127.0.0.1::8080 \
    -v "$C:/certs:ro" --env-file "$ef" -e IDP_PUBLIC_ORIGIN=$ORIGIN -e IDP_HTTP_HOST=0.0.0.0 "$@" "$IMG" serve >/dev/null
  rebase
}
rm_app() { # [arquivo de log]; guarda o log antes de remover
  docker logs "$APP" > "${1:-$(mktemp "$LOGS/web.XXXXXX")}" 2>&1
  docker rm -fv "$APP" >/dev/null 2>&1
}
running() { docker inspect -f '{{.State.Running}}' "$APP" 2>/dev/null; }
exit_code() { docker inspect -f '{{.State.ExitCode}}' "$APP" 2>/dev/null; }
code() { local c; c=$(curl -s -o /dev/null -w '%{http_code}' -m 15 "$@"); printf '%s' "${c:-000}"; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time()*1000'; }
wait_http() { for _ in $(seq 600); do rebase; [ "$(code -m 1 "$BASE/api/health/live")" = 200 ] && return 0; sleep 0.1; done; return 1; }
wait_ready() { # prazo_s
  local end=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt "$end" ]; do rebase; [ "$(code -m 2 "$BASE/api/health/ready")" = 200 ] && return 0; sleep 0.3; done; return 1
}
must_web() { start_app "$@"; wait_http || { fail "web não subiu"; docker logs "$APP" 2>&1 | tail -5; exit 1; }; }
csrf_of() { sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p'; }
login() { # realm senha jar [email]
  local csrf
  csrf=$(curl -s -m 15 -c "$3" -b "$3" "$BASE/realms/$1/login" | csrf_of)
  code -c "$3" -b "$3" -H "Origin: $ORIGIN" --data-urlencode "csrf=$csrf" \
    --data-urlencode "email=${4:-$EMAIL}" --data-urlencode "password=$2" "$BASE/realms/$1/login"
}
session() { code -b "$2" "$BASE/realms/$1/session"; } # realm jar

# ---------------------------------------------------------------- migração
log "== migração =="
envfile "$WORK/empty.env" IDP_UNUSED x x x
: > "$WORK/empty.env"
cli "$WORK/mig.env" migrate >/dev/null; check "migração em banco vazio" 0 $?
# todas as tabelas fora dos schemas do sistema, com schema e dono: tabela a mais, a menos, deslocada ou de outro dono reprova
TABLES=idp_installation.events:idp_migrator,idp_installation.login_policy_events:idp_migrator,idp_installation.master:idp_migrator,idp_installation.realm_rename_events:idp_migrator,public.api_resource_registrations:idp_migrator,public.api_resource_scopes:idp_migrator,public.api_resources:idp_migrator,public.application_access_events:idp_migrator,public.application_client_registrations:idp_migrator,public.application_clients:idp_migrator,public.application_invitations:idp_migrator,public.application_registrations:idp_migrator,public.applications:idp_migrator,public.client_scope_set_items:idp_migrator,public.client_scope_sets:idp_migrator,public.invitation_deliveries:idp_migrator,public.login_attempts:idp_migrator,public.mfa_enrollment_authorizations:idp_migrator,public.mfa_enrollments:idp_migrator,public.mfa_factors:idp_migrator,public.mfa_recovery_codes:idp_migrator,public.oauth_client_credentials:idp_migrator,public.oauth_consents:idp_migrator,public.oauth_grant_revocations:idp_migrator,public.oauth_intent_controls:idp_migrator,public.oauth_intents:idp_migrator,public.oauth_introspection_credentials:idp_migrator,public.oauth_redemptions:idp_migrator,public.oauth_refresh_generations:idp_migrator,public.password_recoveries:idp_migrator,public.realm_administrators:idp_migrator,public.realm_sessions:idp_migrator,public.realm_users:idp_migrator,public.realms:idp_migrator,public.service_assertion_uses:idp_migrator,public.service_credentials:idp_migrator,public.service_events:idp_migrator,public.service_identities:idp_migrator,public.service_tokens:idp_migrator,public.user_admin_events:idp_migrator
tables() { PSQL_DB=$1 psqlb -c "SELECT string_agg(schemaname||'.'||tablename||':'||tableowner, ',' ORDER BY schemaname COLLATE \"C\", tablename COLLATE \"C\") FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')"; }
v005() { PSQL_DB=$1 psqlb -c "SELECT (SELECT string_agg(column_name||':'||data_type||':'||is_nullable||':'||column_default, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_schema='public' AND table_name='realm_users' AND column_name IN ('active','auth_epoch'))||';'||(SELECT count(*) FROM pg_constraint WHERE convalidated AND conname='user_admin_events_realm_user_fk' AND conrelid=to_regclass('public.user_admin_events'))||';'||(SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname='user_admin_events_realm_time_idx')"; }
V005='active:boolean:NO:true,auth_epoch:bigint:NO:0;1;1'
check "serial: tabelas, schema e dono" "$TABLES" "$(tables "$DB")"
check "serial: colunas, FK e índice da V005" "$V005" "$(v005 "$DB")"
fingerprint() { docker exec "$PG" pg_dump -U postgres -s --no-owner --no-privileges "$1" | grep -v -e '^\\' -e '^--' -e '^$' | shasum -a 256 | cut -c1-16; }
REF=$(fingerprint "$DB")
cli "$WORK/mig.env" migrate >/dev/null; check "migração repetida" 0 $?
check "schema inalterado após repetição" "$REF" "$(fingerprint "$DB")"

mkdb() { # nome
  PSQL_DB=postgres psqlb -c "CREATE DATABASE $1"
  PSQL_DB=$1 psqlb -c "REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator"
  api_bootstrap "$1"
}
cons() { PSQL_DB=$1 psqlb -c "SELECT count(*) FROM pg_constraint WHERE convalidated AND conname IN ('realm_users_realm_id_id_unique','realm_sessions_realm_user_fk')"; }
migenv() { envfile "$WORK/$1.env" IDP_MIGRATION_DATABASE idp_migrator "$MIG_PW" "$(url "$PG" ca.crt verify-full "$1")"; }

endsleep() { psqlb -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname='$1' AND query LIKE '%pg_sleep%' AND pid<>pg_backend_pid()" >/dev/null; }
# V004 falha de verdade: schema V003 com uma sessão cujo usuário é de outro realm.
# A unicidade é criada antes da FK no mesmo bloco; as duas ausentes provam o rollback desta falha (não de interrupção).
mkdb idp_partial; migenv idp_partial
{ echo "SET ROLE idp_migrator;"; in_image 'cat /opt/poc-idp/resources/migrations/V00[123]__*.sql'
  cat <<'EOF'
INSERT INTO realms (id, display_name) VALUES ('00000000-0000-4000-8000-00000000000a', 'Realm ficticio antigo A'),
  ('00000000-0000-4000-8000-00000000000b', 'Realm ficticio antigo B');
INSERT INTO realm_users (id, realm_id, email, password_hash)
  VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-00000000000a', 'antigo@example.test', 'hash-ficticio');
INSERT INTO realm_sessions (token_hash, realm_id, user_id, idle_expires_at, absolute_expires_at)
  VALUES ('\x01', '00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000a1', now(), now()),
         ('\x02', '00000000-0000-4000-8000-00000000000b', '00000000-0000-4000-8000-0000000000a1', now(), now());
EOF
} | PSQL_DB=idp_partial psqlb || { fail "fixture V003 não foi criada"; exit 1; }
psqlb -c "ALTER ROLE idp_migrator IN DATABASE idp_partial SET log_error_verbosity = 'verbose'"
# web sobre o mesmo banco: V003 com todos os grants não pode aparentar pronto
apply_grants idp_partial
envfile "$WORK/run-partial.env" IDP_RUNTIME_DATABASE idp_runtime "$RUN_PW" "$(url "$PG" ca.crt verify-full idp_partial)"
must_web "$WORK/run-partial.env"; check "V003 com grants: ready" 503 "$(code -m 10 "$BASE/api/health/ready")"; rm_app
rows() { PSQL_DB=idp_partial psqlb -c "SELECT (SELECT count(*) FROM realms)||' '||(SELECT count(*) FROM realm_users)||' '||(SELECT count(*) FROM realm_sessions)"; }
n=$(pglines); cli "$WORK/idp_partial.env" migrate >/dev/null; check "V004 com linha incompatível: saída" 5 $?
since $n | grep -q 'ERROR:  23503: .*realm_sessions_realm_user_fk' && pass "V004 falhou com 23503 na FK composta" || fail "falha da V004 não é 23503 na FK composta"
check "falha na V004 não deixa constraint parcial" 0 "$(cons idp_partial)"
check "falha na V004 preserva os dados" "2 1 2" "$(rows)"
PSQL_DB=idp_partial psqlb -c "DELETE FROM realm_sessions WHERE token_hash = '\x02'"
cli "$WORK/idp_partial.env" migrate >/dev/null; check "reaplicação após corrigir só a fixture" 0 $?
apply_grants idp_partial # os grants da V006 só existem depois da migração
check "constraints V004 presentes" 2 "$(cons idp_partial)"
check "upgrade de V003: tabelas, schema e dono" "$TABLES" "$(tables idp_partial)"
check "upgrade de V003: colunas, FK e índice da V005" "$V005" "$(v005 idp_partial)"
check "dados compatíveis preservados" "2 1 1" "$(rows)"
must_web "$WORK/run-partial.env"; wait_ready 20 && pass "V004 validada: ready 200" || fail "V004 validada sem ready 200"; rm_app

# o migrador não deve herdar os prazos do runtime (lock 2 s, statement 5 s): a barreira fica acima dos dois
# concorrência: uma barreira externa detém a trava de migração até os dois CLIs esperarem, e por mais GATE_HOLD_S,
# acima do lock_timeout de 2 s. Prova contenção na trava; não põe um migrador como detentor. pg_sleep(90) é a segurança.
GATE_HOLD_S=6
data() { PSQL_DB=$1 psqlb -c "SELECT (SELECT coalesce(string_agg(t::text, ',' ORDER BY id), '') FROM (SELECT id, display_name, active, created_at FROM realms) t) || '|' || (SELECT count(*) FROM realm_users) || '|' || (SELECT count(*) FROM realm_sessions) || '|' || (SELECT count(*) FROM login_attempts)"; }
for i in 1 2 3; do
  db=idp_conc$i; mkdb $db; migenv $db; before=""
  if [ $i = 3 ]; then # rodada com dados anteriores à V004
    { echo "SET ROLE idp_migrator;"; in_image 'cat /opt/poc-idp/resources/migrations/V00[123]__*.sql'
      echo "INSERT INTO realms (id, display_name) VALUES (gen_random_uuid(), 'Realm ficticio anterior');"; } | PSQL_DB=$db psqlb
    before=$(data $db)
  fi
  printf "SELECT pg_advisory_lock(hashtextextended('poc-idp:migrations',0));\nSELECT pg_sleep(90);\n" | PSQL_DB=$db psqlb >/dev/null 2>&1 & gate=$!
  sleep 0.7
  n=$(pglines)
  cli "$WORK/$db.env" migrate >"$WORK/c1" & p1=$!
  cli "$WORK/$db.env" migrate >"$WORK/c2" & p2=$!
  w=0
  for _ in $(seq 400); do
    w=$(psqlb -c "SELECT count(*) FROM pg_stat_activity WHERE datname='$db' AND usename='idp_migrator' AND wait_event='advisory'")
    [ "$w" = 2 ] && break; sleep 0.05
  done
  check "rodada $i: dois migradores em espera na trava" 2 "$w"
  held_from=$(now_ms)
  sleep $GATE_HOLD_S
  check "rodada $i: os dois ainda em espera após ${GATE_HOLD_S}s" 2 "$(psqlb -c "SELECT count(*) FROM pg_stat_activity WHERE datname='$db' AND usename='idp_migrator' AND wait_event='advisory'")"
  info "rodada $i: barreira mantida $(( $(now_ms) - held_from )) ms após observar os dois em espera"
  endsleep $db; wait $gate
  wait $p1; r1=$?; wait $p2; r2=$?
  check "rodada $i: saídas" "0 0" "$r1 $r2"
  if [ "$r1 $r2" != "0 0" ]; then
    info "rodada $i: CLI 1: $(head -c 400 "$WORK/c1")"; info "rodada $i: CLI 2: $(head -c 400 "$WORK/c2")"
    info "rodada $i: motivo no servidor: $(since $n | grep -o 'ERROR: .*' | sort | uniq -c | tr '\n' ';')"
    cli "$WORK/$db.env" migrate >/dev/null; check "rodada $i: repetição após liberar a trava" 0 $?
  fi
  check "rodada $i: schema igual ao serial" "$REF" "$(fingerprint $db)"
  check "rodada $i: constraints V004" 2 "$(cons $db)"
  check "rodada $i: tabelas, schema e dono" "$TABLES" "$(tables $db)"
  check "rodada $i: colunas, FK e índice da V005" "$V005" "$(v005 $db)"
  if [ $i = 3 ]; then check "rodada $i: dados anteriores preservados" "$before" "$(data $db)"
  else check "rodada $i: dados como no serial (vazio)" "|0|0|0" "$(data $db)"; fi
done

# ---------------------------------------------------------------- privilégios e provisionamento
log "== privilégios (test/fixtures/grants.sql inteiro, sem concessões extras) =="
cat "$GRANTS" >&2; apply_grants "$DB"
# banco dedicado em que PUBLIC já tem CREATE: a política entregue precisa retirá-lo
mkdb idp_policy
# -1: a V006 usa SET LOCAL ROLE e exige uma transação, como faz o comando migrate
{ echo "SET ROLE idp_migrator;"; in_image 'cat /opt/poc-idp/resources/migrations/V0*__*.sql'; } | PSQL_DB=idp_policy psqlb -1 -f -
check "política avaliada sobre o schema com V010" "$TABLES" "$(tables idp_policy)"
PSQL_DB=idp_policy psqlb -c "GRANT CREATE ON SCHEMA public TO PUBLIC"
apply_grants idp_policy
check "runtime não herda CREATE de PUBLIC" f "$(PSQL_DB=idp_policy psqlb -c "SELECT has_schema_privilege('idp_runtime','public','CREATE')")"
check "admin não herda CREATE de PUBLIC" f "$(PSQL_DB=idp_policy psqlb -c "SELECT has_schema_privilege('idp_admin','public','CREATE')")"
check "operador não herda CREATE de PUBLIC" f "$(PSQL_DB=idp_policy psqlb -c "SELECT has_schema_privilege('idp_operator','public','CREATE')")"
# privilégios próprios do papel de capacidade: o que a V005 declara conceder, e nada de escrita além disso
check "V005: operador tem USAGE no schema public" t "$(psqlb -c "SELECT has_schema_privilege('idp_operator','public','USAGE')")"
check "V006: privilégios de tabela do operador, sem escrita de conta ou auditoria" "api_resource_scopes:SELECT,api_resources:SELECT,application_access_events:SELECT,application_clients:SELECT,application_invitations:SELECT,applications:SELECT,client_scope_set_items:SELECT,client_scope_sets:SELECT,events:SELECT,realm_rename_events:SELECT,realm_sessions:DELETE,realm_users:SELECT,realms:SELECT,service_identities:SELECT,user_admin_events:SELECT" "$(psqlb -c "SELECT string_agg(table_name||':'||privilege_type, ',' ORDER BY table_name COLLATE \"C\", privilege_type) FROM information_schema.role_table_grants WHERE grantee='idp_operator'")"
check "V006: privilégios de coluna do operador para escrita e sessões" "realm_sessions.realm_id:SELECT,realm_sessions.user_id:SELECT,service_credentials.revoked_at:UPDATE,service_identities.suspended_at:UPDATE" "$(psqlb -c "SELECT string_agg(table_name||'.'||column_name||':'||privilege_type, ',' ORDER BY table_name COLLATE \"C\", column_name COLLATE \"C\") FROM information_schema.column_privileges WHERE grantee='idp_operator' AND (privilege_type='UPDATE' OR table_name='realm_sessions')")"
check "V007: INSERT por coluna do operador, só cadastros e acesso de aplicação" "api_resource_registrations.correlation:INSERT,api_resource_registrations.realm_id:INSERT,api_resource_registrations.resource_id:INSERT,api_resource_scopes.correlation:INSERT,api_resource_scopes.realm_id:INSERT,api_resource_scopes.resource_id:INSERT,api_resource_scopes.scope:INSERT,api_resources.audience_uri:INSERT,api_resources.environment:INSERT,api_resources.id:INSERT,api_resources.realm_id:INSERT,api_resources.resource_key:INSERT,application_access_events.action:INSERT,application_access_events.application_id:INSERT,application_access_events.changed:INSERT,application_access_events.correlation:INSERT,application_access_events.realm_id:INSERT,application_access_events.user_id:INSERT,application_client_registrations.application_id:INSERT,application_client_registrations.client_id:INSERT,application_client_registrations.correlation:INSERT,application_client_registrations.realm_id:INSERT,application_clients.application_id:INSERT,application_clients.client_type:INSERT,application_clients.id:INSERT,application_clients.realm_id:INSERT,application_clients.redirect_uri:INSERT,application_invitations.access_mark:INSERT,application_invitations.application_id:INSERT,application_invitations.correlation:INSERT,application_invitations.realm_id:INSERT,application_invitations.user_id:INSERT,application_registrations.application_id:INSERT,application_registrations.correlation:INSERT,application_registrations.realm_id:INSERT,applications.id:INSERT,applications.name:INSERT,applications.realm_id:INSERT,applications.responsible_user_id:INSERT,client_scope_set_items.realm_id:INSERT,client_scope_set_items.resource_id:INSERT,client_scope_set_items.scope:INSERT,client_scope_set_items.set_id:INSERT,client_scope_sets.application_id:INSERT,client_scope_sets.changed:INSERT,client_scope_sets.client_id:INSERT,client_scope_sets.correlation:INSERT,client_scope_sets.realm_id:INSERT,client_scope_sets.resource_id:INSERT,service_credentials.assertion_jwk:INSERT,service_credentials.assertion_kid:INSERT,service_credentials.digest:INSERT,service_credentials.id:INSERT,service_credentials.service_id:INSERT,service_events.action:INSERT,service_events.correlation:INSERT,service_events.service_id:INSERT,service_events.target:INSERT,service_identities.application_id:INSERT,service_identities.id:INSERT,service_identities.realm_id:INSERT,service_identities.scopes:INSERT" "$(psqlb -c "SELECT string_agg(table_name||'.'||column_name||':'||privilege_type, ',' ORDER BY table_name COLLATE \"C\", column_name COLLATE \"C\") FROM information_schema.column_privileges WHERE grantee='idp_operator' AND privilege_type='INSERT'")"
check "V020: operador não lê o verificador da credencial" f "$(psqlb -c "SELECT has_column_privilege('idp_operator','public.oauth_client_credentials','secret_hash','SELECT')")"
POLITICA='idp_api.set_client_refresh(uuid,uuid,uuid,uuid,boolean,bigint,uuid)'
check "V021: operador não informa a política de refresh no cadastro" f "$(psqlb -c "SELECT has_column_privilege('idp_operator','public.client_scope_sets','refresh_enabled','INSERT')")"
check "V021: só o operador muda a política de refresh" "t|f" "$(psqlb -c "SELECT has_function_privilege('idp_operator','$POLITICA','EXECUTE'), has_function_privilege('idp_runtime','$POLITICA','EXECUTE')")"
check "V021: runtime decide o consentimento v2 e não alcança o núcleo" "t|f" "$(psqlb -c "SELECT has_function_privilege('idp_runtime','idp_api.decide_oauth_consent_v2(uuid,uuid,bytea,bytea,bytea,boolean,bytea)','EXECUTE'), has_function_privilege('idp_runtime','idp_api.decide_oauth_consent_core(uuid,uuid,bytea,bytea,bytea,boolean,bytea,boolean)','EXECUTE')")"
ROTACAO='idp_api.rotate_oauth_refresh(uuid,uuid,bytea,bytea,bytea,text,text[],uuid)'
check "V022: runtime rotaciona, sem alcançar a política" "t|f" "$(psqlb -c "SELECT has_function_privilege('idp_runtime','$ROTACAO','EXECUTE'), has_function_privilege('idp_runtime','idp_api.oauth_refresh_policy(uuid,uuid)','EXECUTE')")"
check "V022: operador não rotaciona" f "$(psqlb -c "SELECT has_function_privilege('idp_operator','$ROTACAO','EXECUTE')")"
RESGATE='idp_api.redeem_oauth_code_v4(uuid,uuid,bytea,text,bytea,text,text,bytea)'
check "V030: só o dono e o runtime resgatam pela V4, sem repasse" "idp_api_owner,idp_runtime|0" "$(psqlb -c "SELECT string_agg(a.grantee::regrole::text, ',' ORDER BY a.grantee::regrole::text COLLATE \"C\"), count(*) FILTER (WHERE a.is_grantable AND a.grantee <> p.proowner) FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.oid = '$RESGATE'::regprocedure")"
check "V030: V1, V2 e V3 do resgate só com o dono" "3|0" "$(psqlb -c "SELECT count(DISTINCT p.oid), count(*) FILTER (WHERE a.grantee <> p.proowner) FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'idp_api'::regnamespace AND p.proname IN ('redeem_oauth_code', 'redeem_oauth_code_v2', 'redeem_oauth_code_v3')")"
check "V030: o dono lê a autenticação da sessão" "t|t" "$(psqlb -c "SELECT has_column_privilege('idp_api_owner','public.realm_sessions','created_at','SELECT'), has_column_privilege('idp_api_owner','public.realm_sessions','mfa_credential_id','SELECT')")"
INTRO_ADD='idp_api.add_oauth_introspection_credential(uuid,uuid,uuid,bytea,uuid)'
INTRO_RET='idp_api.retire_oauth_introspection_credential(uuid,uuid,uuid,uuid)'
check "V023: operador não lê o verificador de introspecção" f "$(psqlb -c "SELECT has_column_privilege('idp_operator','public.oauth_introspection_credentials','secret_hash','SELECT')")"
check "V023: só o operador gere a credencial de introspecção" "t|t|f|f" "$(psqlb -c "SELECT has_function_privilege('idp_operator','$INTRO_ADD','EXECUTE'), has_function_privilege('idp_operator','$INTRO_RET','EXECUTE'), has_function_privilege('idp_runtime','$INTRO_ADD','EXECUTE'), has_function_privilege('idp_runtime','$INTRO_RET','EXECUTE')")"
AUTENTICA='idp_api.authenticate_oauth_resource(uuid,uuid,bytea)'
INTROSPECTA='idp_api.introspect_oauth_access(uuid,uuid,bytea,text,uuid)'
check "V024: só o runtime autentica a API e introspecta" "t|t|f|f|f|f" "$(psqlb -c "SELECT has_function_privilege('idp_runtime','$AUTENTICA','EXECUTE'), has_function_privilege('idp_runtime','$INTROSPECTA','EXECUTE'), has_function_privilege('idp_operator','$AUTENTICA','EXECUTE'), has_function_privilege('idp_operator','$INTROSPECTA','EXECUTE'), has_function_privilege('idp_admin','$AUTENTICA','EXECUTE'), has_function_privilege('idp_admin','$INTROSPECTA','EXECUTE')")"
check "V024: só o dono da API lê o verificador e a emissão da geração" "idp_api_owner:issuance_id,idp_api_owner:issued_at,idp_api_owner:secret_hash" "$(psqlb -c "SELECT string_agg(r||':'||c, ',' ORDER BY r COLLATE \"C\", c COLLATE \"C\") FROM (VALUES ('idp_api_owner'), ('idp_runtime'), ('idp_operator'), ('idp_admin')) AS x(r), (VALUES ('public.oauth_introspection_credentials','secret_hash'), ('public.oauth_refresh_generations','issuance_id'), ('public.oauth_refresh_generations','issued_at')) AS y(t, c) WHERE has_column_privilege(r, t, c, 'SELECT')")"
USERINFO='idp_api.read_oauth_userinfo(uuid,uuid,uuid,uuid)'
check "V025: só o dono e o runtime leem a decisão do UserInfo, sem repasse" "idp_api_owner,idp_runtime|0" "$(psqlb -c "SELECT string_agg(a.grantee::regrole::text, ',' ORDER BY a.grantee::regrole::text COLLATE \"C\"), count(*) FILTER (WHERE a.is_grantable AND a.grantee <> p.proowner) FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.oid = '$USERINFO'::regprocedure")"
check "V025: operador e provisionador não leem a decisão do UserInfo" "f|f" "$(psqlb -c "SELECT has_function_privilege('idp_operator','$USERINFO','EXECUTE'), has_function_privilege('idp_admin','$USERINFO','EXECUTE')")"
check "V025: guardas sem SECURITY DEFINER nem EXECUTE além do dono" "2|f|0" "$(psqlb -c "SELECT count(DISTINCT p.oid), bool_or(p.prosecdef), count(*) FILTER (WHERE a.grantee <> p.proowner) FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'public'::regnamespace AND p.proname IN ('guard_userinfo_resource', 'guard_userinfo_dependency')")"
check "V025: os cinco gatilhos de reserva e perfil estão ligados" 5 "$(psqlb -c "SELECT count(*) FROM pg_trigger WHERE tgname IN ('api_resources_userinfo_guard', 'api_resource_scopes_userinfo_guard', 'client_scope_sets_userinfo_guard', 'oauth_introspection_credentials_userinfo_guard', 'oauth_intents_userinfo_guard') AND tgenabled = 'O'")"
check "runtime sem acesso aos eventos administrativos" f "$(psqlb -c "SELECT has_table_privilege('idp_runtime','public.user_admin_events','SELECT,INSERT,UPDATE,DELETE')")"
as_admin() { docker exec -e PGPASSWORD="$ADM_PW" "$PG" psql -X -q "host=$PG dbname=$DB user=idp_admin sslmode=require" -c "$1" 2>&1; }
case "$(as_admin 'DELETE FROM realms WHERE false')" in *"permission denied for table realms"*) pass "admin não apaga realms";; *) fail "admin consegue apagar realms";; esac
as_admin 'DELETE FROM realm_sessions WHERE false' >/dev/null && pass "admin consegue revogar sessões" || fail "admin não consegue revogar sessões"
check "admin tem SELECT e DELETE em realm_sessions" "DELETE,SELECT" "$(psqlb -c "SELECT string_agg(privilege_type, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants WHERE grantee='idp_admin' AND table_name='realm_sessions'")"

new_realm() { # nome
  local id; id=$(cli "$WORK/adm.env" realm create "$1" | jget id)
  [ -n "$id" ] || { fail "criação do realm $1" >&2; return 1; }
  printf '%s' "$id"
}
A=$(new_realm 'Realm Ficticio A') && B=$(new_realm 'Realm Ficticio B') && C_R=$(new_realm 'Realm Ficticio C') \
  && D=$(new_realm 'Realm Ficticio D') && E=$(new_realm 'Realm Ficticio E') || { fail "criação de realms"; exit 1; }
pass "cinco realms criados com role admin"

EMAIL=pessoa@example.test
PW_A="Ficticia-A-$(openssl rand -hex 6)"; PW_B="Ficticia-B-$(openssl rand -hex 6)"; PW_X="Ficticia-X-$(openssl rand -hex 6)"
cat > "$WORK/provision.exp" <<'EOF'
set timeout 90
set pw $env(OPS_PW)
log_user 0
spawn -noecho {*}$argv
expect {
  "Senha: " {}
  eof { puts $expect_out(buffer); exit 9 }
  timeout { exit 8 }
}
send -- "$pw\r"
expect {
  "Confirme a senha: " {}
  eof { exit 9 }
  timeout { exit 8 }
}
send -- "$pw\r"
log_user 1
expect eof
exit [lindex [wait] 3]
EOF
provision() { # realm senha; TTY real, sem os prompts na amostra de logs
  local f rc; f=$(mktemp "$LOGS/tty.XXXXXX")
  OPS_PW=$2 expect "$WORK/provision.exp" docker run --rm -it --label "idp.ops=$S" --network "$NET" \
    "${LIMITS[@]}" -v "$C:/certs:ro" --env-file "$WORK/adm.env" "$IMG" user provision "$1" "$EMAIL" | tr -d '\r' \
    | sed -e 's/Confirme a senha: //g' -e 's/Senha: //g' | tee "$f"
  return "${PIPESTATUS[0]}"
}
uA=$(provision "$A" "$PW_A"); rc=$?; check "provisionamento A por TTY" 0 $rc
[ -n "$(echo "$uA" | jget id)" ] || { fail "sem conta A; interrompendo"; echo "$uA" | head -5; exit 1; }
provision "$B" "$PW_B" >/dev/null; check "provisionamento B (mesmo e-mail)" 0 $?
hashes() { psqlb -c "SELECT md5(string_agg(id::text||password_hash, ',' ORDER BY id)) FROM realm_users"; }
before=$(hashes)
uA2=$(provision "$A" "$PW_X"); check "provisionamento repetido" 0 $?
check "repetição devolve a mesma conta" "$(echo "$uA" | jget id)" "$(echo "$uA2" | jget id)"
check "repetição não redefine senha" "$before" "$(hashes)"
provision "$C_R" "$PW_A" >/dev/null & p1=$!
provision "$C_R" "$PW_A" >/dev/null & p2=$!
wait $p1; r1=$?; wait $p2; r2=$?
check "provisionamento concorrente, saídas" "0 0" "$r1 $r2"
check "provisionamento concorrente sem duplicar" 1 "$(psqlb -c "SELECT count(*) FROM realm_users WHERE realm_id='$C_R'")"
provision "$D" "$PW_A" >/dev/null; check "provisionamento D" 0 $?
provision "$E" "$PW_B" >/dev/null; check "provisionamento E" 0 $?

log "== negativas SQL pelo motivo certo =="
envfile "$WORK/mig-as-run.env" IDP_MIGRATION_DATABASE idp_runtime "$RUN_PW" "$(url "$PG" ca.crt verify-full)"
n=$(pglines); out=$(cli "$WORK/mig-as-run.env" migrate); rc=$?
check "runtime não migra: saída" 5 $rc
case "$out" in *'"code":"database_permission_error"'*) pass "runtime não migra: database_permission_error";; *) fail "runtime não migra: categoria diferente de database_permission_error";; esac
since $n | grep -q 'ERROR: .*permission denied for schema public' && pass "motivo: permission denied for schema public" || fail "motivo da recusa de migração não é privilégio no schema"
deny() { # sql mensagem
  local out; out=$(docker exec -e PGPASSWORD="$RUN_PW" "$PG" psql -X -q "host=$PG dbname=$DB user=idp_runtime sslmode=require" -c "$1" 2>&1)
  case "$out" in *"permission denied for $2"*) pass "runtime negado: $1 ($2)";; *) fail "runtime sem a recusa esperada em: $1 -> $(echo "$out" | head -1)";; esac
}
deny "CREATE TABLE x(i int)" "schema public"
deny "UPDATE realms SET display_name='x'" "table realms"
deny "INSERT INTO realm_users DEFAULT VALUES" "table realm_users"
deny "SELECT id FROM oauth_client_credentials" "table oauth_client_credentials"
deny "SELECT refresh_enabled FROM client_scope_sets" "table client_scope_sets"
deny "SELECT digest FROM oauth_refresh_generations" "table oauth_refresh_generations"
deny "SELECT id FROM oauth_introspection_credentials" "table oauth_introspection_credentials"
deny "SELECT idp_api.add_oauth_introspection_credential(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), sha256(''), gen_random_uuid())" "function add_oauth_introspection_credential"
deny "SELECT idp_api.retire_oauth_introspection_credential(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid())" "function retire_oauth_introspection_credential"
deny "SELECT * FROM idp_api.set_client_refresh(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), false, NULL, gen_random_uuid())" "function set_client_refresh"

# ---------------------------------------------------------------- web
log "== web, partida a frio =="
for i in 1 2 3; do
  t0=$(now_ms); must_web
  info "partida $i (docker run até live 200): $(( $(now_ms) - t0 )) ms; ready=$(code "$BASE/api/health/ready")"
  [ $i = 3 ] || rm_app
done
cg() { docker exec "$APP" cat "/sys/fs/cgroup/$1"; }
snapshot() { # rótulo
  info "[$1] cgroup atual=$(cg memory.current) pico=$(cg memory.peak) bytes; $(cg cpu.stat | grep -E 'usage_usec|nr_throttled|throttled_usec' | tr '\n' ' ')"
  info "[$1] processo 1: $(docker exec "$APP" sh -c 'grep -E "^(Name|VmRSS|VmHWM|Threads)" /proc/1/status' | tr -s ' \t\n' ' ')"
  info "[$1] /tmp: $(docker exec "$APP" sh -c 'df -k /tmp | tail -1' | awk '{print $3" KiB de "$2}')"
}
snapshot ocioso

JAR="$WORK/jar"
check "login válido A (role runtime)" 303 "$(login "$A" "$PW_A" "$JAR")"
check "sessão A" 200 "$(session "$A" "$JAR")"
check "senha de B recusada em A" 401 "$(login "$A" "$PW_B" "$WORK/jar-x")"
check "login válido B no mesmo jar" 303 "$(login "$B" "$PW_B" "$JAR")"
tokA=$(awk -v n="idp_session_$A" '$6==n{print $7}' "$JAR")
[ -n "$tokA" ] && pass "token de A não vazio" || fail "token de A vazio"
check "token de A aceito em A antes do replay" 200 "$(code -H "Cookie: idp_session_$A=$tokA" "$BASE/realms/$A/session")"
check "token de A recusado em B" 303 "$(code -H "Cookie: idp_session_$B=$tokA" "$BASE/realms/$B/session")"
check "realm desconhecido" 404 "$(code "$BASE/realms/00000000-0000-0000-0000-000000000000/login")"
big="email=corpo-grande@example.test&pad=$(printf '%09000d' 0)"
check "corpo acima de 8192 bytes" 413 "$(code -H "Origin: $ORIGIN" --data "$big" "$BASE/realms/$A/login")"
check "corpo recusado não executa SQL de login" 0 "$(psqlb -c "SELECT count(*) FROM login_attempts WHERE email='corpo-grande@example.test'")"

log "== desativação com sessão ativa =="
JD="$WORK/jar-d"
check "login em D" 303 "$(login "$D" "$PW_A" "$JD")"
check "login em B no mesmo navegador" 303 "$(login "$B" "$PW_B" "$JD")"
check "sessão D ativa antes" 200 "$(session "$D" "$JD")"
sessions_of() { psqlb -c "SELECT count(*) FROM realm_sessions WHERE realm_id='$1'"; }
b_before=$(sessions_of "$B")
cp "$JD" "$WORK/jar-d-old"
cli "$WORK/adm.env" realm deactivate "$D" >/dev/null; check "desativação de D" 0 $?
check "sessões de D removidas" 0 "$(sessions_of "$D")"
check "sessões de B preservadas" "$b_before" "$(sessions_of "$B")"
check "sessão D recusada" 403 "$(session "$D" "$WORK/jar-d-old")"
check "página de login de D recusada" 403 "$(code "$BASE/realms/$D/login")"
check "sessão B preservada" 200 "$(session "$B" "$JD")"
cli "$WORK/adm.env" realm activate "$D" >/dev/null; check "reativação de D" 0 $?
check "sessão antiga de D não volta" 303 "$(session "$D" "$WORK/jar-d-old")"
check "novo login em D" 303 "$(login "$D" "$PW_A" "$JD")"

log "== CLI do operador (realm C) =="
# get, list, suspend e reactivate devolvem o e-mail como resultado do comando; ficam fora da amostra de logs
cli_data() { local ef=$1; shift; perl "$DL" 180 docker run --rm --label "idp.ops=$S" --network "$NET" "${LIMITS[@]}" -v "$C:/certs:ro" --env-file "$ef" "$IMG" "$@" 2>&1; }
JC="$WORK/jar-c"
check "login em C" 303 "$(login "$C_R" "$PW_A" "$JC")"
UC=$(psqlb -c "SELECT id FROM realm_users WHERE realm_id='$C_R'")
state() { psqlb -c "SELECT active||' '||auth_epoch||' '||(SELECT count(*) FROM realm_sessions WHERE user_id='$UC')||' '||(SELECT count(*) FROM user_admin_events WHERE user_id='$UC') FROM realm_users WHERE id='$UC'"; }
out=$(cli_data "$WORK/adm.env" user get "$C_R" "$UC"); check "user get: saída" 0 $?
check "user get: conta consultada" "$UC" "$(echo "$out" | jget id)"
out=$(cli_data "$WORK/adm.env" user list "$C_R"); check "user list: saída" 0 $?
case "$out" in *'"count":1'*) pass "user list: uma conta no realm";; *) fail "user list: contagem inesperada";; esac
psqlb -c "REVOKE idp_operator FROM idp_admin"
before=$(state)
out=$(cli "$WORK/adm.env" user suspend "$C_R" "$UC"); check "sem membership: saída" 4 $?
case "$out" in *'"code":"operator_required"'*) pass "sem membership: operator_required";; *) fail "sem membership: outro diagnóstico -> $(echo "$out" | grep -o '"code":"[a-z_]*"' | head -1)";; esac
check "sem membership: conta, sessão e eventos intactos" "$before" "$(state)"
psqlb -c "GRANT idp_operator TO idp_admin"
out=$(cli_data "$WORK/adm.env" user suspend "$C_R" "$UC"); check "user suspend: saída" 0 $?
EVENT=$(echo "$out" | jget event_id)
[ -n "$EVENT" ] && pass "user suspend: devolve event_id" || fail "user suspend: sem event_id -> $(echo "$out" | grep -o '"code":"[a-z_]*"' | head -1)"
check "suspensão: conta inativa, geração avançada, sem sessão, um evento" "false 1 0 1" "$(state)"
check "suspensão: sessão recusada" 303 "$(session "$C_R" "$JC")"
check "suspensão: novo login recusado" 401 "$(login "$C_R" "$PW_A" "$WORK/jar-c2")"
out=$(cli "$WORK/adm.env" user event "$C_R" "$EVENT"); check "user event: saída" 0 $?
for field in '"action":"suspend"' "\"user_id\":\"$UC\"" '"changed":true' '"sessions_revoked":1' '"actor_role":"idp_admin"'; do
  case "$out" in *"$field"*) pass "evento contém $field";; *) fail "evento sem $field";; esac
done
out=$(cli_data "$WORK/adm.env" user reactivate "$C_R" "$UC"); check "user reactivate: saída" 0 $?
check "reativação: login volta" 303 "$(login "$C_R" "$PW_A" "$WORK/jar-c3")"
# login próprio de operação, só com a membership: confirma que o papel de capacidade basta por si
OPR_PW=$(rnd)
psqlb -c "CREATE ROLE idp_oper LOGIN PASSWORD '$OPR_PW'" -c "GRANT idp_operator TO idp_oper"
envfile "$WORK/oper.env" IDP_ADMIN_DATABASE idp_oper "$OPR_PW" "$(url "$PG" ca.crt verify-full)"
n=$(pglines); out=$(cli "$WORK/oper.env" user events "$C_R"); check "login só com idp_operator: user events" 0 $?
case "$out" in *'"command_complete"'*) ;; *) info "login só com idp_operator: $(echo "$out" | grep -o '"code":"[a-z_]*"' | head -1); servidor: $(since $n | grep -o 'ERROR: .*' | head -1)";; esac

log "== concorrência curta de login e conexões =="
( for _ in $(seq 80); do
    psqlb -c "SELECT usename||' '||count(*)||' ssl='||count(*) FILTER (WHERE s.ssl) FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE usename LIKE 'idp_%' GROUP BY usename"
    sleep 0.1
  done > "$WORK/conns" ) & sampler=$!
sleep 0.5
pids=""
for i in 1 2 3 4 5 6 7 8; do
  ( t0=$(now_ms); r=$(login "$A" "errada" "$WORK/jar-$i" "ninguem$i@example.test"); echo "$r $(( $(now_ms) - t0 ))" > "$WORK/burst-$i" ) & pids="$pids $!"
done
wait $pids
info "8 logins simultâneos inválidos (status ms): $(cat "$WORK"/burst-* | tr '\n' ';')"
# com 2 vagas de Argon2 e espera de 250 ms, parte da rajada pode ser recusada por sobrecarga (503)
check "8 respostas são recusa (401) ou sobrecarga (503)" 8 "$(cat "$WORK"/burst-* | grep -cE '^(401|503) ')"
[ "$(cat "$WORK"/burst-* | grep -c '^401 ')" -gt 0 ] && pass "ao menos uma recusa 401 na rajada" || fail "nenhuma recusa 401 na rajada"
wait $sampler
info "pico de conexões amostrado por role: $(sort -t' ' -k1,1 -k2,2nr "$WORK/conns" | awk '!seen[$1]++' | tr '\n' ';')"
snapshot "após 8 logins"
check "sem OOM" false "$(docker inspect -f '{{.State.OOMKilled}}' "$APP")"

log "== queda e volta do banco com o web no ar =="
check "antes: ready" 200 "$(code "$BASE/api/health/ready")"
docker stop "$PG" >/dev/null
check "banco parado: ready" 503 "$(code "$BASE/api/health/ready")"
check "banco parado: live" 200 "$(code "$BASE/api/health/live")"
docker start "$PG" >/dev/null; wait_pg
wait_ready $RECOVERY_S && pass "banco de volta: ready 200 sem reiniciar" || fail "sem ready 200 em ${RECOVERY_S}s"
check "banco de volta: sessão preservada" 200 "$(session "$A" "$JAR")"

log "== reinício, logout e revogação =="
docker restart -t 15 "$APP" >/dev/null
wait_http || fail "web não voltou após docker restart"
check "sessão válida após reinício" 200 "$(session "$A" "$JAR")"
cp "$JAR" "$WORK/jar-old"
csrf=$(curl -s -b "$JAR" "$BASE/realms/$A/session" | csrf_of)
check "logout" 303 "$(code -c "$JAR" -b "$JAR" -H "Origin: $ORIGIN" --data-urlencode "csrf=$csrf" "$BASE/realms/$A/logout")"
check "token revogado recusado" 303 "$(session "$A" "$WORK/jar-old")"
rm_app; must_web
check "token revogado segue recusado em nova instância" 303 "$(session "$A" "$WORK/jar-old")"
check "sessão de B segue válida" 200 "$(session "$B" "$JAR")"
rm_app

log "== partida com SQL indisponível (só o banco é devolvido) =="
# supervisor simulado: reinicia o mesmo contêiner, com espera 1, 2, 4, 8 s (teto), no máximo 10 vezes
supervise() {
  local delay=1 n=0 end=$(( $(date +%s) + OUTAGE_S + RECOVERY_S + 30 ))
  while [ ! -e "$WORK/stop-sup" ] && [ "$(date +%s)" -lt "$end" ] && [ $n -lt 10 ]; do
    if [ "$(running)" = false ]; then
      n=$((n+1)); echo "tentativa=$n saída=$(exit_code) espera=${delay}s em=$(date +%T)" >> "$WORK/sup.log"
      sleep $delay; [ -e "$WORK/stop-sup" ] && break
      docker start "$APP" >/dev/null
      delay=$((delay*2)); [ $delay -gt 8 ] && delay=8
    fi
    sleep 0.3
  done
}
docker stop "$PG" >/dev/null
: > "$WORK/sup.log"; rm -f "$WORK/stop-sup"
start_app; started=$(docker inspect -f '{{.State.StartedAt}}' "$APP")
for _ in $(seq 40); do [ "$(running)" = false ] && break; sleep 0.5; done
if [ "$(running)" = false ]; then
  STRATEGY=supervisor
  info "serve saiu na partida com código $(exit_code); estratégia: supervisor com espera progressiva"
  supervise & SUP=$!
  sleep $OUTAGE_S
else
  STRATEGY=processo
  info "serve permaneceu ativo sem SQL; estratégia: recuperação no próprio processo"
  rebase
  bad=0; for _ in $(seq 10); do
    r=$(code -m 5 "$BASE/api/health/ready"); l=$(code -m 2 "$BASE/api/health/live")
    [ "$r $l" = "503 200" ] || bad=$((bad+1)); sleep 2
  done
  check "sem SQL: amostras fora de ready 503 / live 200" 0 $bad
fi
t0=$(now_ms); docker start "$PG" >/dev/null   # única intervenção
wait_pg
left=$(( RECOVERY_S - ($(now_ms) - t0) / 1000 ))
if wait_ready $left; then pass "ready 200 em $(( $(now_ms) - t0 )) ms após devolver o banco (prazo ${RECOVERY_S}s)"
else fail "sem ready 200 em ${RECOVERY_S}s após devolver o banco (running=$(running))"; fi
if [ $STRATEGY = supervisor ]; then
  touch "$WORK/stop-sup"; wait $SUP; SUP=""
  cat "$WORK/sup.log" | sed 's/^/INFO supervisor /'
  n=$(wc -l < "$WORK/sup.log" | tr -d ' ')
  [ "$n" -ge 2 ] && [ "$n" -le 9 ] && pass "reinícios supervisionados limitados ($n)" || fail "quantidade de reinícios fora de 2..9 ($n)"
else
  check "sem reinício do processo" "$started" "$(docker inspect -f '{{.State.StartedAt}}' "$APP")"
fi
check "login após a recuperação" 303 "$(login "$A" "$PW_A" "$WORK/jar-rec")"
check "sessão após a recuperação" 200 "$(session "$A" "$WORK/jar-rec")"
rm_app

log "== SIGTERM com requisição em curso =="
# Caso curto: requisição parada no SQL e liberada antes do lock_timeout de 2 s.
# Caso longo: barreira fora do SQL (corpo retido após "100 Continue"), com controle equivalente sem SIGTERM.
# abre duas conexões persistentes antes do SIGTERM e tenta usá-las durante a drenagem
cat > "$WORK/keepalive.py" <<'EOF'
import http.client, os, re, socket, sys, time, urllib.parse
host, port, realm, origin, work = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
# O código só vale na primeira linha, antes do primeiro CRLF: HTTP/1.0 ou 1.1 e exatamente três dígitos.
def status_of(got):
    line = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?", got.split(b"\r\n", 1)[0])
    return line[1].decode() if line else "erro:linha"
# Decide pela linha de status, antes de cabeçalhos e corpo. "fechada" é só fim ou reset sem um byte de resposta;
# timeout, resposta parcial e qualquer outro erro saem como erro. Usa o socket cru, que nunca reconecta.
def attempt(s, method, path, headers={}, body=""):
    got = b""
    try:
        head = "".join("%s: %s\r\n" % h for h in headers.items())
        if body: head += "Content-Length: %d\r\n" % len(body)
        try: s.sendall(("%s %s HTTP/1.1\r\nHost: %s:%d\r\n%s\r\n%s" % (method, path, host, port, head, body)).encode())
        except (BrokenPipeError, ConnectionResetError): pass  # um status já enviado ainda vale
        while b"\r\n" not in got:
            chunk = s.recv(4096)
            if not chunk: return "erro:parcial" if got else "fechada"
            got += chunk
        return status_of(got)
    except ConnectionResetError: return "erro:parcial" if got else "fechada"
    except Exception as e: return "erro:" + type(e).__name__
def fresh(path):
    try: s = socket.create_connection((host, port), timeout=1)
    except ConnectionRefusedError: return "recusada"
    except ConnectionResetError: return "fechada"
    except Exception as e: return "erro:" + type(e).__name__
    with s: return attempt(s, "GET", path)
if sys.argv[6:] == ["novas"]:
    print("ready=" + fresh("/api/health/ready"))
    print("login=" + fresh("/realms/%s/login" % realm))
    sys.exit(0)
def conn():
    c = http.client.HTTPConnection(host, port, timeout=12); c.connect(); c.auto_open = 0; return c
def get(c, path, headers={}):
    c.request("GET", path, headers=headers); r = c.getresponse(); return r, r.read().decode("utf-8", "replace")
ready, post = conn(), conn()
get(ready, "/api/health/live")
r, body = get(post, "/realms/%s/login" % realm)
cookie = r.getheader("set-cookie", "").split(";")[0]
csrf = re.search(r'name="csrf" value="([^"]*)"', body).group(1)
open(os.path.join(work, "ka-open"), "w").close()
end = time.time() + 60
while not os.path.exists(os.path.join(work, "ka-go")):
    if time.time() > end: sys.exit("prazo sem ka-go")
    time.sleep(0.05)
print("ready=" + attempt(ready.sock, "GET", "/api/health/ready"))
data = urllib.parse.urlencode({"csrf": csrf, "email": os.environ["OPS_EMAIL"], "password": os.environ["OPS_PW"]})
print("login=" + attempt(post.sock, "POST", "/realms/%s/login" % realm,
                         {"Origin": origin, "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"}, data))
EOF
cat > "$WORK/held.py" <<'EOF'
import os, re, select, socket, sys, time, urllib.parse, http.client
host, port, realm, origin, work = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
def done(status): print(status, int(time.time() * 1000)); sys.exit(0)
def status_of(got): # só a primeira linha, antes do primeiro CRLF: HTTP/1.0 ou 1.1 e exatamente três dígitos
    line = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?", got.split(b"\r\n", 1)[0])
    return line[1].decode() if line else "erro:linha"
c = http.client.HTTPConnection(host, port, timeout=12)
c.request("GET", "/realms/%s/login" % realm); r = c.getresponse()
cookie = r.getheader("set-cookie", "").split(";")[0]
csrf = re.search(r'name="csrf" value="([^"]*)"', r.read().decode()).group(1); c.close()
# Todo byte em %XX: o corpo passa de 200 bytes sem campo a mais, que o login recusa.
body = "&".join(k + "=" + "".join("%%%02X" % b for b in v.encode()) for k, v in
                (("csrf", csrf), ("email", os.environ["OPS_EMAIL"]), ("password", os.environ["OPS_PW"]))).encode()
s = socket.create_connection((host, port), timeout=12)
s.sendall(("POST /realms/%s/login HTTP/1.1\r\nHost: %s:%d\r\nOrigin: %s\r\nCookie: %s\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
           % (realm, host, port, origin, cookie, len(body))).encode())
got = b""
while b"\r\n\r\n" not in got:
    chunk = s.recv(4096)
    if not chunk: done("parcial" if got else "closed")
    got += chunk
if status_of(got) != "100": done("sem-100-continue")
got = got.split(b"\r\n\r\n", 1)[1]
sent = len(body) - 200
# Só fim ou reset sem resposta é "closed"; timeout e outros erros encerram o auxiliar com falha.
try:
    try:
        s.sendall(body[:sent])
        open(os.path.join(work, "held-ready"), "w").close()
        end = time.time() + 60
        while not os.path.exists(os.path.join(work, "held-go")):
            if time.time() > end: done("prazo")
            if select.select([s], [], [], 0.2)[0]: break
            if sent < len(body) - 1: s.sendall(body[sent:sent + 1]); sent += 1
        if os.path.exists(os.path.join(work, "held-go")): s.sendall(body[sent:])
    except (BrokenPipeError, ConnectionResetError): pass  # um status já enviado ainda vale
    while b"\r\n" not in got:
        chunk = s.recv(4096)
        if not chunk: break
        got += chunk
except ConnectionResetError: pass
if b"\r\n" in got: done(status_of(got))
done("parcial" if got else "closed")
EOF
runtime_conns() { psqlb -c "SELECT count(*) FROM pg_stat_activity WHERE usename='idp_runtime'"; }
start_held() { # jar não é usado: o script obtém o próprio CSRF
  rm -f "$WORK/held-ready" "$WORK/held-go"
  OPS_EMAIL=$EMAIL OPS_PW=$PW_B python3 -I "$WORK/held.py" 127.0.0.1 "${BASE##*:}" "$E" "$ORIGIN" "$WORK" > "$WORK/held.out" 2>&1 & held=$!
  for _ in $(seq 100); do [ -e "$WORK/held-ready" ] && return 0; sleep 0.1; done
  return 1
}
control_round() { # mesma barreira do caso longo, sem SIGTERM
  local before
  must_web; wait_ready 20 || fail "controle: web não ficou pronto"
  before=$(sessions_of "$E")
  start_held || fail "controle: requisição não foi admitida"
  sleep 8; touch "$WORK/held-go"; wait $held
  check "controle sem SIGTERM: corpo retido por 8 s conclui" 303 "$(cut -d' ' -f1 "$WORK/held.out")"
  check "controle sem SIGTERM: uma sessão emitida" 1 "$(( $(sessions_of "$E") - before ))"
  rm_app
}
sigterm_round() { # sql | prazo
  local mode=$1 jar="$WORK/jar-term-$1" csrf new_ready="" new_page="" elapsed rc n before added waited="" status ended ka_email="ka-$1@example.test"
  local ka_rc ka_alive req_rc held_rc stop_rc state="" gate="" own="" blocked="" w=0 signalled="" gate_locks=""
  must_web; wait_ready 20 || fail "drenagem $mode: web não ficou pronto"
  csrf=$(curl -s -m 15 -c "$jar" -b "$jar" "$BASE/realms/$E/login" | csrf_of)
  rm -f "$WORK/ka-open" "$WORK/ka-go"
  before=$(sessions_of "$E")
  OPS_EMAIL=$ka_email OPS_PW=$PW_B python3 -I "$WORK/keepalive.py" 127.0.0.1 "${BASE##*:}" "$E" "$ORIGIN" "$WORK" > "$WORK/ka.out" 2>&1 & ka=$!
  for _ in $(seq 50); do [ -e "$WORK/ka-open" ] && break; sleep 0.1; done
  [ -e "$WORK/ka-open" ] || fail "drenagem $mode: conexões persistentes não abriram"
  n=$(pglines)
  if [ $mode = sql ]; then
    # barreira própria: nome da rodada, nesta base, com a trava concedida; só ela é sinalizada
    own="FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid WHERE a.datname=current_database() AND a.application_name='drain-$S' AND l.relation='public.login_attempts'::regclass AND l.mode='AccessExclusiveLock' AND l.granted"
    printf "BEGIN; SET LOCAL application_name='drain-%s'; LOCK TABLE public.login_attempts IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(30); COMMIT;\n" "$S" | psqlb >/dev/null 2>&1 & lock=$!
    for _ in $(seq 100); do gate=$(psqlb -c "SELECT a.pid $own"); [[ $gate =~ ^[0-9]+$ ]] && break; sleep 0.05; done
    [[ $gate =~ ^[0-9]+$ ]] || { gate=0; fail "drenagem $mode: barreira própria não identificada"; }
    blocked="(SELECT count(*) FROM pg_stat_activity r WHERE r.datname=current_database() AND r.usename='idp_runtime' AND r.wait_event_type='Lock' AND $gate = ANY(pg_blocking_pids(r.pid)))"
    waited=$(now_ms) # antes do envio: a medida não fica menor que a espera da requisição
    curl -s -o /dev/null -w '%{http_code}' -m 30 -c "$jar" -b "$jar" -H "Origin: $ORIGIN" --data-urlencode "csrf=$csrf" \
      --data-urlencode "email=$EMAIL" --data-urlencode "password=$PW_B" "$BASE/realms/$E/login" > "$WORK/inflight" & req=$!
    for _ in $(seq 100); do
      w=$(psqlb -c "SELECT $blocked")
      [ "$w" = 1 ] && break; sleep 0.02
    done
    check "drenagem $mode: requisição em curso no banco, presa na barreira própria" 1 "$w"
  else
    start_held || fail "drenagem $mode: requisição não foi admitida"
  fi
  t0=$(now_ms)
  docker stop -t 20 "$APP" >/dev/null & stopper=$!
  sleep 0.3; touch "$WORK/ka-go"
  # recusa só vale com o contêiner ainda no ar; status, erro ou amostra ausente nunca é descartado
  note() { case "$1" in 503|recusada|fechada) [ "$2" = true ] && printf ' %s' "$1";; *) printf ' %s' "${1:-ausente}";; esac; }
  probe() {
    local out alive
    out=$(python3 -I "$WORK/keepalive.py" 127.0.0.1 "${BASE##*:}" "$E" "$ORIGIN" "$WORK" novas) || out=""
    alive=$(running) || alive="" # true impresso por inspect com falha não vale
    new_ready+=$(note "$(sed -n 's/^ready=//p' <<<"$out")" "$alive")
    new_page+=$(note "$(sed -n 's/^login=//p' <<<"$out")" "$alive")
  }
  probe
  # par persistente completo e processo vivo, ainda com a barreira mantida
  wait $ka; ka_rc=$?; ka_alive=$(running) || ka_alive=""
  if [ $mode = sql ]; then
    signalled=$(psqlb -c "SELECT pg_terminate_backend(a.pid) $own AND a.pid=$gate AND $blocked = 1")
    for _ in $(seq 40); do
      gate_locks=$(psqlb -c "SELECT count(*) FROM pg_locks WHERE pid=$gate AND relation='public.login_attempts'::regclass")
      [ "$gate_locks" = 0 ] && break; sleep 0.02
    done
    waited=$(( $(now_ms) - waited ))
    check "drenagem $mode: barreira própria sinalizada" t "$signalled"
    [ "$gate_locks" = 0 ] && [ $waited -lt 1700 ] && pass "drenagem $mode: lock liberado antes do limite de 2 s (${waited} ms)" || fail "drenagem $mode: liberação tardia ou trava mantida (${waited} ms, travas ${gate_locks:-?})"
  else
    kill -0 $held 2>/dev/null && pass "drenagem $mode: barreira mantida após a coleta persistente" || fail "drenagem $mode: barreira desfeita antes da coleta persistente"
  fi
  while [ $(( $(now_ms) - t0 )) -lt 20000 ]; do
    state=$(running) || state="" # inspect com falha não é saída
    [ "$state" = false ] && break
    probe; sleep 0.2
  done
  elapsed=$(( $(now_ms) - t0 )); wait $stopper; stop_rc=$?
  [ $mode = sql ] && wait $lock
  rc=$(exit_code)
  check "drenagem $mode: docker stop concluído" 0 $stop_rc
  [ "$state" = false ] && [ $elapsed -le $(( EXIT_LIMIT_S * 1000 )) ] && pass "drenagem $mode: processo saiu em ${elapsed} ms (limite ${EXIT_LIMIT_S}s)" || fail "drenagem $mode: saída em ${elapsed} ms excede ${EXIT_LIMIT_S}s ou sem inspect válido (Running=${state:-?})"
  check "drenagem $mode: saída por SIGTERM, não SIGKILL" 143 "$rc"
  verdict() { # rótulo amostras: ao menos uma, todas 503, recusada ou fechada
    local x total=0 bad=0
    for x in $2; do total=$((total+1)); case "$x" in 503|recusada|fechada) ;; *) bad=1;; esac; done
    [ $total -gt 0 ] && [ $bad = 0 ] && pass "$1 ($total amostras)" || fail "$1 (amostras:${2:- nenhuma})"
  }
  verdict "drenagem $mode: conexões novas sem ready" "$new_ready"
  verdict "drenagem $mode: conexões novas sem login" "$new_page"
  info "drenagem $mode: conexões persistentes: $(tr '\n' ' ' < "$WORK/ka.out")"
  check "drenagem $mode: auxiliar persistente concluído" 0 $ka_rc
  check "drenagem $mode: processo vivo após a coleta persistente" true "$ka_alive"
  # só o par que o auxiliar imprime: ready e login, cada uma terminada em LF, sem linha nem resíduo a mais
  local ka_ready="" ka_login="" ka_rest="" ka_pair=""
  { IFS= read -r ka_ready && IFS= read -r ka_login && ! IFS= read -r ka_rest && [ -z "$ka_rest" ]; } < "$WORK/ka.out" &&
    [[ $ka_ready == ready=* && $ka_login == login=* ]] && ka_pair=1
  [ "$ka_pair" = 1 ] && [[ $ka_ready =~ ^ready=(503|fechada)$ ]] && pass "drenagem $mode: conexão persistente não vê ready" || fail "drenagem $mode: recusa de ready na conexão persistente não comprovada"
  [ "$ka_pair" = 1 ] && [[ $ka_login =~ ^login=(503|fechada)$ ]] && pass "drenagem $mode: trabalho novo não admitido" || fail "drenagem $mode: recusa de login na conexão persistente não comprovada"
  if [ $mode = sql ]; then
    wait $req; req_rc=$?; status=$(cat "$WORK/inflight")
    check "drenagem $mode: auxiliar da requisição em curso concluído" 0 $req_rc
  else
    wait $held; held_rc=$?; read -r status ended < "$WORK/held.out"
    check "drenagem $mode: auxiliar da requisição retida concluído" 0 $held_rc
  fi
  sleep 1
  check "drenagem $mode: recusa sem SQL de login" 0 "$(psqlb -c "SELECT count(*) FROM login_attempts WHERE email='$ka_email'")"
  added=$(( $(sessions_of "$E") - before ))
  if [ $mode = sql ]; then
    check "drenagem $mode: requisição em curso concluída" 303 "$status"
    check "drenagem $mode: uma sessão emitida" 1 "$added"
    check "drenagem $mode: sem estouro de prazo registrado" 0 "$(docker logs "$APP" 2>&1 | grep -c '"server_drain_deadline"')"
  else
    case "$status" in closed|500|503) pass "drenagem $mode: requisição além do prazo falhou explicitamente ($status)";; *) fail "drenagem $mode: desfecho inesperado ($status)";; esac
    if [[ ! $ended =~ ^[0-9]+$ ]]; then fail "drenagem $mode: tempo do desfecho ausente ou inválido" # sem duração fictícia
    else
      [ $(( ended - t0 )) -ge 4500 ] && [ $(( ended - t0 )) -le $(( EXIT_LIMIT_S * 1000 )) ] && pass "drenagem $mode: sem encerramento prematuro nem tardio ($(( ended - t0 )) ms)" || fail "drenagem $mode: requisição caiu cedo ou tarde ($(( ended - t0 )) ms)"
    fi
    check "drenagem $mode: estouro registrado como server_drain_deadline" 1 "$(docker logs "$APP" 2>&1 | grep -c '"server_drain_deadline"')"
    check "drenagem $mode: nenhuma sessão emitida" 0 "$added"
  fi
  check "drenagem $mode: sem conexões do runtime após a saída" 0 "$(runtime_conns)"
  check "drenagem $mode: sem transação abandonada no banco" 0 "$(since $n | grep -c 'unexpected EOF on client connection with an open transaction')"
  rm_app
}
sigterm_round sql
must_web
check "sessão emitida durante a drenagem vale na nova instância" 200 "$(session "$E" "$WORK/jar-term-sql")"
rm_app
control_round
sigterm_round prazo

log "== recusas na partida: configuração, credencial e TLS =="
cat > "$WORK/sig.py" <<'EOF'
import json, sys
seen = set()
for line in open(sys.argv[1], errors="replace"):
    try: o = json.loads(line)
    except ValueError: continue
    if isinstance(o, dict) and o.get("level") == "error":
        # só campos de causa: contadores, prazos ou hosts variáveis não podem "diferenciar" sozinhos
        err = o.get("error") if isinstance(o.get("error"), dict) else {}
        sig = {k: v for k, v in (("event", o.get("event")), ("code", err.get("code")), ("message", err.get("message")),
               ("cause", err.get("cause") or o.get("cause")), ("reason", err.get("reason") or o.get("reason"))) if v}
        seen.add(json.dumps(sig, sort_keys=True, ensure_ascii=False))
print(" ".join(sorted(seen)))
EOF
runenv() { envfile "$WORK/$1.env" IDP_RUNTIME_DATABASE idp_runtime "$2" "$(url "$3" "$4" "$5")"; }
BAD_PW=$(rnd)
reject() { # rótulo envfile_run chave código_esperado
  local f="$LOGS/reject-$3.log" got=ativo n
  n=$(pglines); start_app "$2"
  for _ in $(seq 60); do
    [ "$(running)" = false ] && { got="exit$(exit_code)"; break; }
    rebase; [ "$(code -m 1 "$BASE/api/health/ready")" = 200 ] && { got=ready; break; }
    sleep 0.5
  done
  check "$1: recusado na partida" exit5 "$got"
  rm_app "$f"
  SIG=$(python3 -I "$WORK/sig.py" "$f")
  info "$1: diagnóstico: ${SIG:-nenhum}"
  check "$1: código do diagnóstico" "$4" "$(printf '%s' "$SIG" | grep -o '"code": "[a-z_]*"' | cut -d'"' -f4 | sort -u | tr '\n' ' ' | sed 's/ $//')"
  if [ "$3" = ca ] || [ "$3" = name ]; then
    check "$1: nenhuma sessão autorizada no banco" 0 "$(since $n | grep -c 'connection authorized: user=idp_runtime')"
  fi
}
runenv bad-pw "$BAD_PW" "$PG" ca.crt verify-full
runenv bad-ca "$RUN_PW" "$PG" wrong-ca.crt verify-full
runenv bad-name "$RUN_PW" "$PGWRONG" ca.crt verify-full
reject "configuração ausente" "$WORK/empty.env" config configuration_error; S_CONFIG=$SIG
reject "credencial inválida" "$WORK/bad-pw.env" cred database_credentials_error; S_CRED=$SIG
reject "CA errada (verify-full)" "$WORK/bad-ca.env" ca database_tls_error; S_CA=$SIG
reject "nome errado (verify-full)" "$WORK/bad-name.env" name database_tls_error; S_NAME=$SIG
differs "diagnóstico separa configuração de credencial" "$S_CONFIG" "$S_CRED"
differs "diagnóstico separa configuração de CA" "$S_CONFIG" "$S_CA"
differs "diagnóstico separa configuração de nome" "$S_CONFIG" "$S_NAME"
differs "diagnóstico separa credencial de CA" "$S_CRED" "$S_CA"
differs "diagnóstico separa credencial de nome" "$S_CRED" "$S_NAME"
[ "$S_CA" = "$S_NAME" ] && info "CA e nome errados compartilham o diagnóstico (classe TLS)" || info "CA e nome errados têm diagnósticos distintos"
for k in bad-ca bad-name; do
  envfile "$WORK/tls-adm.env" IDP_ADMIN_DATABASE idp_admin "$ADM_PW" "$(url "$([ $k = bad-name ] && echo "$PGWRONG" || echo "$PG")" "$([ $k = bad-ca ] && echo wrong-ca.crt || echo ca.crt)" verify-full)"
  out=$(cli "$WORK/tls-adm.env" realm list); check "CLI recusa $k: saída" 5 $?
  case "$out" in *'"code":"database_tls_error"'*) pass "CLI recusa $k por TLS";; *) fail "CLI recusa $k por outro motivo";; esac
done
# controle: isola a verificação de nome
runenv control "$RUN_PW" "$PGWRONG" ca.crt verify-ca
must_web "$WORK/control.env"; wait_ready 20 && pass "controle: nome errado com verify-ca fica pronto" || fail "controle verify-ca não ficou pronto"; rm_app
runenv notls "$RUN_PW" "$PG" ca.crt disable
reject "sem TLS contra hostssl" "$WORK/notls.env" notls database_access_policy_error

log "== categorias de banco e códigos de saída da CLI =="
expect_cli() { # rótulo saída código envfile args...
  local label=$1 want=$2 code=$3 out rc; shift 3
  out=$(cli "$@"); rc=$?
  check "$label: saída" "$want" "$rc"
  check "$label: código" "$code" "$(printf '%s' "$out" | grep -o '"code":"[a-z_]*"' | head -1 | cut -d'"' -f4)"
}
psqlb -c "CREATE ROLE idp_blocked LOGIN PASSWORD '$BAD_PW'"
envfile "$WORK/blocked.env" IDP_ADMIN_DATABASE idp_blocked "$BAD_PW" "$(url "$PG" ca.crt verify-full)"
expect_cli "política de acesso (pg_hba reject)" 5 database_access_policy_error "$WORK/blocked.env" realm list
mkdb idp_empty; PSQL_DB=idp_empty psqlb -c "GRANT USAGE ON SCHEMA public TO idp_admin"
envfile "$WORK/schema.env" IDP_ADMIN_DATABASE idp_admin "$ADM_PW" "$(url "$PG" ca.crt verify-full idp_empty)"
expect_cli "banco não migrado" 5 database_schema_error "$WORK/schema.env" realm list
envfile "$WORK/down.env" IDP_ADMIN_DATABASE idp_admin "$ADM_PW" "jdbc:postgresql://127.0.0.1:1/$DB?sslmode=verify-full&sslrootcert=/certs/ca.crt"
expect_cli "banco inalcançável (porta fechada)" 5 database_unavailable "$WORK/down.env" realm list
expect_cli "uso inválido" 2 usage_error "$WORK/adm.env" realm bogus
expect_cli "UUID inválido" 3 invalid_uuid "$WORK/adm.env" realm get nao-e-uuid
expect_cli "realm ausente" 4 not_found "$WORK/adm.env" realm get 00000000-0000-0000-0000-000000000000

log "== memória nativa (NMT, amostra separada, fora da checagem de logs) =="
img_opts=$(docker image inspect "$IMG" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^JAVA_TOOL_OPTIONS=//p')
must_web "$WORK/run.env" -e "JAVA_TOOL_OPTIONS=$img_opts -XX:NativeMemoryTracking=summary"
login "$B" "$PW_B" "$WORK/jar-nmt" >/dev/null
docker exec "$APP" jcmd 1 VM.native_memory summary 2>&1 | grep -E '^Total|Java Heap|Metaspace|Thread \(|Code \(|GC \(' | sed 's/^ *-* */INFO NMT /'
snapshot NMT
docker rm -fv "$APP" >/dev/null

log "== logs: JSON e privacidade (web, CLI, TTY sem prompts, partidas recusadas) =="
{ printf '%s\n' "$PW_A" "$PW_B" "$PW_X" "$MIG_PW" "$ADM_PW" "$RUN_PW" "$BOOT_PW" "$BAD_PW" "${OPR_PW:-}" "@example.test" "jdbc:postgresql"
  cat "$WORK"/jar* 2>/dev/null | awk '$6 ~ /^idp_/ {print $7}'; } | LC_ALL=C sort -u > "$WORK/secrets"
cat > "$WORK/logs.py" <<'EOF'
import glob, json, sys
secrets = [s for s in open(sys.argv[2]).read().split("\n") if len(s) >= 8]
need = ("timestamp", "level", "source", "event", "correlation")
total = bad = leaks = 0
for path in glob.glob(sys.argv[1] + "/*"):
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line: continue
        total += 1
        if any(s in line for s in secrets): leaks += 1
        try:
            o = json.loads(line); ok = isinstance(o, dict) and all(o.get(k) for k in need)
        except ValueError: ok = False
        if not ok:
            bad += 1
            if bad <= 5:
                for s in secrets: line = line.replace(s, "[omitido]")
                why = "registros colados na mesma linha" if "}{" in line else "não é registro do contrato"
                print("INFO fora do contrato (%s, %d chars): %s: %s" % (why, len(line), path.rsplit("/", 1)[1].split(".")[0], line[:160]))
print("COUNT %d %d %d %d" % (total, bad, leaks, len(secrets)))
EOF
python3 -I "$WORK/logs.py" "$LOGS" "$WORK/secrets" > "$WORK/logs.out" || fail "validador de logs falhou"
grep '^INFO' "$WORK/logs.out"
read -r _ total bad leaks nsec < <(grep '^COUNT' "$WORK/logs.out")
info "linhas=${total:-0} valores sensíveis procurados=${nsec:-0}"
[ "${total:-0}" -gt 0 ] && pass "amostra de logs não vazia" || fail "amostra de logs vazia"
check "linhas fora do JSON com timestamp, level, source, event e correlation" 0 "${bad:-x}"
check "linhas com senha, token, e-mail ou URL de banco" 0 "${leaks:-x}"

log "== fim: $FAILS FAIL =="
log "RESULTADO $BINDING falhas=$FAILS"
exit $(( FAILS > 0 ))
