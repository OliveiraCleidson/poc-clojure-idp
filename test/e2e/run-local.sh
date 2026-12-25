#!/bin/sh
# E2E de navegador e drenagem sobre PostgreSQL local descartável. Não roda as suítes Clojure:
# unidade em `clojure -M:test`; SQL com Testcontainers em `clojure -M:test-integration`.
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
for tool in initdb pg_ctl psql clojure node npm python3 perl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Ferramenta local ausente: %s\n' "$tool" >&2
    exit 2
  fi
done
# Nenhuma configuração de banco do chamador chega aos processos do ensaio.
for name in IDP_DATABASE IDP_MIGRATION_DATABASE IDP_ADMIN_DATABASE IDP_RUNTIME_DATABASE; do
  unset "${name}_URL" "${name}_USER" "${name}_PASSWORD"
done
cd "$project_dir"
deadline="$project_dir/test/e2e/deadline.pl"

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/poc-idp-local-test.XXXXXX")
mkdir -p "$temp_dir/socket" "$temp_dir/home" "$temp_dir/deps"
server_started=0
cleanup() {
  if [ "$server_started" -eq 1 ]; then
    perl "$deadline" 30 pg_ctl -D "$temp_dir/pgdata" -m immediate -w stop >/dev/null 2>&1 || true
  fi
  rm -rf "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

libpq() { env -i PATH="$PATH" HOME="$temp_dir/home" LANG=C LC_ALL=C perl "$deadline" 60 "$@"; }
port=$(perl "$deadline" 30 node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')

# Dependências Node ficam no temporário próprio, instaladas antes de existir credencial no ambiente.
cp test/e2e/package.json test/e2e/package-lock.json "$temp_dir/deps/"
(cd "$temp_dir/deps" && perl "$deadline" 180 npm ci --ignore-scripts --no-audit --no-fund >/dev/null)

libpq initdb -D "$temp_dir/pgdata" -U postgres --auth-local=trust --auth-host=scram-sha-256 >/dev/null
# pg_ctl start fica fora do deadline.pl, que encerraria o postmaster junto com o grupo; -t limita a espera.
env -i PATH="$PATH" HOME="$temp_dir/home" LANG=C LC_ALL=C pg_ctl -D "$temp_dir/pgdata" -l "$temp_dir/pg.log" \
  -o "-h 127.0.0.1 -p $port -k $temp_dir/socket -c max_connections=30" -t 30 -w start >/dev/null
server_started=1
psql_boot() { libpq psql -X -v ON_ERROR_STOP=1 -h "$temp_dir/socket" -p "$port" -U postgres "$@"; }
psql_boot -d postgres -f test/e2e/create-roles.sql >/dev/null
psql_boot -d poc_idp_local_test -f test/fixtures/api-bootstrap.sql >/dev/null

url="jdbc:postgresql://127.0.0.1:$port/poc_idp_local_test"
as_migration() {
  env IDP_MIGRATION_DATABASE_URL="$url" IDP_MIGRATION_DATABASE_USER=idp_migrator \
    IDP_MIGRATION_DATABASE_PASSWORD=synthetic-migration-only "$@"
}
# Só a fixture, o preflight e os orquestradores Node recebem os três papéis; eles repassam um por processo.
as_harness() {
  env POC_IDP_TEST_DISPOSABLE=1 POC_IDP_TEST_DATABASE_URL="$url" E2E_DEPS_DIR="$temp_dir/deps" \
    IDP_MIGRATION_DATABASE_URL="$url" IDP_ADMIN_DATABASE_URL="$url" IDP_RUNTIME_DATABASE_URL="$url" \
    IDP_MIGRATION_DATABASE_USER=idp_migrator IDP_ADMIN_DATABASE_USER=idp_admin IDP_RUNTIME_DATABASE_USER=idp_runtime \
    IDP_MIGRATION_DATABASE_PASSWORD=synthetic-migration-only IDP_ADMIN_DATABASE_PASSWORD=synthetic-admin-only \
    IDP_RUNTIME_DATABASE_PASSWORD=synthetic-runtime-only "$@"
}
tables() { psql_boot -d poc_idp_local_test -tA -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"; }

status=0
as_harness IDP_RUNTIME_DATABASE_URL="${url}_conflict_test" perl "$deadline" 300 \
  clojure -J-Dclojure.main.report=stderr -M:fixtures -m poc-idp.browser-fixture \
  >"$temp_dir/preflight.out" 2>"$temp_dir/preflight.err" || status=$?
if [ "$status" -ne 1 ] || ! grep -q ':conflicting-role-database-url' "$temp_dir/preflight.err"; then
  cat "$temp_dir/preflight.err" >&2
  printf 'Destino conflitante não foi recusado pelo motivo esperado (saída %s).\n' "$status" >&2
  exit 1
fi
if [ "$(tables)" != 0 ]; then
  printf 'A recusa deixou tabelas no banco antes da primeira migração.\n' >&2
  exit 1
fi
echo 'Override conflitante recusado; catálogo vazio antes da primeira migração.'
perl "$deadline" 30 node test/e2e/test-target.test.mjs

echo 'Migrando em dois processos concorrentes...'
as_migration perl "$deadline" 300 clojure -M -m poc-idp.cli migrate >"$temp_dir/migrate-1.json" & first=$!
as_migration perl "$deadline" 300 clojure -M -m poc-idp.cli migrate >"$temp_dir/migrate-2.json" & second=$!
wait "$first"
wait "$second"
as_migration perl "$deadline" 300 clojure -M -m poc-idp.cli migrate >/dev/null
as_migration perl "$deadline" 300 clojure -M -m poc-idp.cli migrate >/dev/null

psql_boot -d poc_idp_local_test -f test/fixtures/grants.sql >/dev/null
CHROMIUM_PATH=${CHROMIUM_PATH:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}
export CHROMIUM_PATH
as_harness perl "$deadline" 600 node test/e2e/run.mjs
as_harness perl "$deadline" 300 node test/e2e/drain.mjs
