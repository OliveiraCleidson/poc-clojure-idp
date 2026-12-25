#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
for tool in clojure node python3 perl docker; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'Ferramenta local ausente: %s\n' "$tool" >&2; exit 2; }
done
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/poc-idp-image-test.XXXXXX")
http_port=$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')
suffix="$$-$(date +%s)"
network_name="poc-idp-image-net-$suffix"
web_network_name="poc-idp-web-net-$suffix"
database_name="poc-idp-image-db-$suffix"
container_name="poc-idp-image-web-$suffix"
image_tag="${POC_IDP_IMAGE_TAG:-poc-clojure-idp:review-$suffix}"
database_started=0
container_started=0
network_started=0
web_network_started=0
deadline="$project_dir/test/e2e/deadline.pl"
label="idp.image-test=$suffix"
cleanup() {
  if [ "$container_started" -eq 1 ]; then docker rm -f "$container_name" >/dev/null 2>&1 || true; fi
  if [ "$database_started" -eq 1 ]; then docker rm -f "$database_name" >/dev/null 2>&1 || true; fi
  # Contêineres avulsos cujo cliente foi encerrado por prazo ou sinal.
  docker ps -aq --filter "label=$label" | while read -r id; do docker rm -f "$id" >/dev/null 2>&1 || true; done
  if [ "$web_network_started" -eq 1 ]; then docker network rm "$web_network_name" >/dev/null 2>&1 || true; fi
  if [ "$network_started" -eq 1 ]; then docker network rm "$network_name" >/dev/null 2>&1 || true; fi
  rm -rf "$temp_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$project_dir"

perl "$deadline" 900 docker build --platform linux/arm64 -t "$image_tag" "$project_dir"
docker network create --internal "$network_name" >/dev/null
network_started=1
docker network create "$web_network_name" >/dev/null
web_network_started=1
docker run -d --name "$database_name" --network "$network_name" --network-alias poc-idp-test-db \
  --tmpfs /var/lib/postgresql/data:rw,nosuid,size=256m \
  -e POSTGRES_PASSWORD=local-bootstrap-only postgres:17.6-alpine >/dev/null
database_started=1
for attempt in $(seq 1 100); do
  # -h 127.0.0.1 não aceita o servidor temporário do initdb, que só escuta no socket.
  if docker exec "$database_name" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then break; fi
  [ "$attempt" -lt 100 ] || { docker logs "$database_name" >&2; exit 1; }
  sleep 0.2
done
docker exec -i -e PGPASSWORD=local-bootstrap-only "$database_name" \
  psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres < "$project_dir/test/e2e/create-roles.sql" >/dev/null
docker exec -i -e PGPASSWORD=local-bootstrap-only "$database_name" \
  psql -X -v ON_ERROR_STOP=1 -U postgres -d poc_idp_local_test < "$project_dir/test/fixtures/api-bootstrap.sql" >/dev/null

# Um arquivo de ambiente por unidade: cada contêiner recebe apenas a própria credencial.
role_env() { # arquivo papel usuário senha
  (umask 077; printf 'IDP_%s_DATABASE_URL=jdbc:postgresql://poc-idp-test-db:5432/poc_idp_local_test\nIDP_%s_DATABASE_USER=%s\nIDP_%s_DATABASE_PASSWORD=%s\n' \
    "$2" "$2" "$3" "$2" "$4" > "$1")
}
role_env "$temp_dir/migration.env" MIGRATION idp_migrator synthetic-migration-only
role_env "$temp_dir/admin.env" ADMIN idp_admin synthetic-admin-only
role_env "$temp_dir/runtime.env" RUNTIME idp_runtime synthetic-runtime-only
run_image() { # arquivo_env argumentos...
  env_file=$1; shift
  perl "$deadline" 180 docker run --rm --label "$label" --network "$network_name" --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=64m --memory=512m --cpus=1 \
    --env-file "$env_file" "$image_tag" "$@"
}

echo 'PostgreSQL somente na rede interna; nenhuma porta do banco publicada.'
ports=$(docker inspect "$database_name" --format '{{json .NetworkSettings.Ports}}')
case "$ports" in *HostPort*) echo 'PostgreSQL inesperadamente publicou porta.' >&2; exit 1;; esac

echo 'Executando migrate como UID 10001 com /tmp noexec...'
run_image "$temp_dir/migration.env" migrate
docker exec -i -e PGPASSWORD=local-bootstrap-only "$database_name" \
  psql -X -v ON_ERROR_STOP=1 -U postgres -d poc_idp_local_test < "$project_dir/test/fixtures/grants.sql" >/dev/null
realm_json=$(run_image "$temp_dir/admin.env" realm create 'Realm da imagem')
realm_id=$(printf '%s' "$realm_json" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(JSON.parse(s).data.id))')
echo 'Provisionando e repetindo provisionamento em TTY real da imagem...'
POC_TEST_REALM_ID="$realm_id" POC_TEST_ENV_FILE="$temp_dir/admin.env" POC_TEST_NETWORK="$network_name" POC_TEST_LABEL="$label" \
  perl "$deadline" 120 node "$project_dir/test/e2e/image-cli.mjs" --image "$image_tag"

docker run --detach --name "$container_name" --network "$web_network_name" --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m --memory=512m --cpus=1 \
  --publish "127.0.0.1:$http_port:8080" --env-file "$temp_dir/runtime.env" \
  --env IDP_PUBLIC_ORIGIN="http://127.0.0.1:$http_port" --env IDP_HTTP_HOST=0.0.0.0 --env IDP_HTTP_PORT=8080 \
  "$image_tag" serve >/dev/null
container_started=1
docker network connect "$network_name" "$container_name"
for attempt in $(seq 1 100); do
  if perl "$deadline" 5 node -e "fetch('http://127.0.0.1:$http_port/api/health/ready').then(r=>process.exit(r.status===200?0:1)).catch(()=>process.exit(1))"; then break; fi
  [ "$attempt" -lt 100 ] || { docker logs "$container_name" >&2; exit 1; }
  sleep 0.2
done
IDP_IMAGE_ORIGIN="http://127.0.0.1:$http_port" POC_TEST_REALM_ID="$realm_id" \
  perl "$deadline" 60 node "$project_dir/test/e2e/image-http.mjs"
docker logs "$container_name" 2>&1 | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const lines=s.split("\n").filter(l=>l.trim());if(!lines.length)throw Error("empty log sample");const secrets=["Synthetic-image-","synthetic-runtime-only","image-fixture@example.test","jdbc:postgresql"];for(const line of lines){let x;try{x=JSON.parse(line)}catch{throw Error("non JSON log line")}if(["timestamp","level","source","event","correlation"].some(k=>!x[k]))throw Error("missing log field");if(x.source!=="poc-idp.http"&&x.source!=="poc-idp.cli")throw Error("unexpected log source");if("password" in x||"token" in x||secrets.some(v=>line.includes(v)))throw Error("sensitive log content")}console.log("Logs JSON de stdout e stderr verificados.")})'
printf 'image_id='; docker image inspect "$image_tag" --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Size}}'
printf 'image_tag=%s\n' "$image_tag"
printf 'container_user='; docker exec "$container_name" id
