#!/usr/bin/env bash
# Jornada HTTP entre duas réplicas (item 58, critério 4) sobre uma imagem existente. Não constrói, etiqueta nem
# remove imagem. Só dados sintéticos, contêineres, rede
# e volume próprios, removidos ao fim e em erro pelo Python que os criou; o shell não remove nada, só reprova o que
# sobrar. Todo recurso é consultado apenas pelo rótulo único da rodada: nada de outros projetos é listado, comparado
# ou repassado em erro.
# Uso: REPLICAS_IMAGE=sha256:<id> bash scripts/replicas-check.sh
# Para alegar identidade com a base, informe as duas (qualquer divergência recusa a rodada):
#   REPLICAS_BASE_MANIFEST=<sha256 do manifesto da base> REPLICAS_BASE_IMAGE=sha256:<id>
# Requer: docker, python3 (3.9+, só biblioteca padrão), perl, shasum e a imagem PostgreSQL já local. Nada é instalado.
# REPLICAS_OUT escolhe o diretório da evidência, que não pode existir (padrão: .local/replicas/).
# Saída: 0 requisitos atendidos, 1 há FAIL, INVALID, interrupção ou limpeza não verificada, 2 pré-condição ausente.
set -uo pipefail
umask 077
export DOCKER_CLI_HINTS=false

CLOSE_S=180    # fechamento do Python (lab.CLOSE_S)
TOTAL_S=1140   # limite do processo: jornada (900), fechamento (180) e folga

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG="${REPLICAS_IMAGE:-}"
PGIMG="${REPLICAS_PG_IMAGE:-sha256:fd0bfa08287c27c8dc5187c93e041d60e6dac623a65117d3ac7f7e7988e01608}" # postgres:17.6

missing() { echo "pré-condição ausente: $*" >&2; exit 2; }
for tool in docker python3 perl shasum; do command -v "$tool" >/dev/null || missing "$tool"; done
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' || missing "python3 3.9+"
case "$IMG" in sha256:????????????????????????????????????????????????????????????????) ;;
  *) missing "REPLICAS_IMAGE=sha256:<64 hex> de uma imagem local";; esac
[[ "$PGIMG" =~ ^sha256:[0-9a-f]{64}$ ]] || missing "REPLICAS_PG_IMAGE=sha256:<64 hex> (o PostgreSQL só vai por ID)"
docker info >/dev/null 2>&1 || missing "Docker em execução"
# stderr do `image inspect` fica em arquivo privado (600), só lido para classificar; nunca é repassado
INSPECT_ERR=$(mktemp "${TMPDIR:-/tmp}/idp-inspect.XXXXXX") || missing "arquivo temporário privado"
trap 'rm -f "$INSPECT_ERR"' EXIT
image_inspect() { # <referência> <formato> <o que se lia>; chamar em $(...) seguido de `|| exit 2`
  local out rc reason
  out=$(docker image inspect "$1" --format "$2" 2>"$INSPECT_ERR")
  rc=$?
  if [ "$rc" != 0 ]; then
    case "$(cat "$INSPECT_ERR")" in
      *"No such image"*) reason="imagem ausente" ;;
      *"Cannot connect to the Docker daemon"*) reason="daemon inacessível" ;;
      *) reason="erro não classificado" ;;
    esac
    missing "docker image inspect ($3) saiu $rc: $reason"
  fi
  printf '%s' "$out"
}
found=$(image_inspect "$IMG" '{{.Id}}' "imagem ensaiada") || exit 2
[ "$found" = "$IMG" ] || missing "imagem local $IMG"
found=$(image_inspect "$PGIMG" '{{.Id}}' "PostgreSQL; o roteiro não baixa") || exit 2
[ "$found" = "$PGIMG" ] || missing "PostgreSQL local com o ID $PGIMG"
# volume anônimo não leva rótulo: só se aceita o do PostgreSQL, que o roteiro substitui por um volume rotulado
VOLUMES_FMT='{{range $path, $_ := .Config.Volumes}}{{$path}} {{end}}'
declared=$(image_inspect "$IMG" "$VOLUMES_FMT" "volumes da imagem") || exit 2
[ -z "${declared// /}" ] || missing "imagem sem VOLUME (declara: $declared)"
declared=$(image_inspect "$PGIMG" "$VOLUMES_FMT" "volumes do PostgreSQL") || exit 2
case "${declared// /}" in ""|/var/lib/postgresql/data) ;; *) missing "PostgreSQL com VOLUME inesperado: $declared";; esac
ENTRY=test/http/replicas.py
BASE_MANIFEST="${REPLICAS_BASE_MANIFEST:-}"
BASE_IMAGE="${REPLICAS_BASE_IMAGE:-}"
if [ -n "$BASE_MANIFEST$BASE_IMAGE" ]; then
  [ -n "$BASE_MANIFEST" ] && [ -n "$BASE_IMAGE" ] || missing "REPLICAS_BASE_MANIFEST e REPLICAS_BASE_IMAGE juntas"
fi
FILES="scripts/replicas-check.sh scripts/manifesto.sh test/http/lab.py test/http/replicas.py test/http/idle_timeout.py
test/e2e/pty_cli.py test/e2e/deadline.pl
test/fixtures/api-bootstrap.sql test/fixtures/grants.sql"
for f in $FILES; do [ -f "$ROOT/$f" ] || missing "$f"; done

RUN=$(python3 -I -c 'import secrets; print("r" + secrets.token_hex(16))')
[[ "$RUN" =~ ^r[0-9a-f]{32}$ ]] || missing "identificador de rodada"
if [ -n "${REPLICAS_OUT:-}" ]; then
  OUT=$REPLICAS_OUT
  mkdir -p "$(dirname "$OUT")" && mkdir "$OUT" 2>/dev/null || missing "REPLICAS_OUT novo (já existe ou não pôde ser criado)"
else
  mkdir -p "$ROOT/.local/replicas" || missing "diretório de evidência"
  OUT=$(mktemp -d "$ROOT/.local/replicas/$RUN.XXXXXX") || missing "diretório de saída"
fi
OUT=$(cd "$OUT" && pwd) || missing "diretório de saída"
MANIFEST="$OUT/regressao-clojure.sha256"
bash "$ROOT/scripts/manifesto.sh" > "$MANIFEST" || missing "geração do manifesto"
MANIFEST_SHA=$(cd "$ROOT" && shasum -a 256 "$MANIFEST" 2>/dev/null | cut -d' ' -f1)
[[ "$MANIFEST_SHA" =~ ^[0-9a-f]{64}$ ]] || missing "hash de $MANIFEST"
LOG="$OUT/resultado.log"
log_lost=0 # linha que o tee não gravou: a evidência não vale, mas a limpeza segue sendo conferida
say() { printf '%s\n' "$*" | tee -ia "$LOG" || log_lost=1; }

LABEL="idp.replicas=$RUN"

# Únicas consultas de recursos, sempre pelo rótulo da rodada. A saída de erro do Docker é descartada.
list() {
  case "$1" in
    contêineres) docker ps -aq --no-trunc --filter "label=$LABEL" 2>/dev/null ;;
    redes) docker network ls -q --no-trunc --filter "label=$LABEL" 2>/dev/null ;;
    volumes) docker volume ls -q --filter "label=$LABEL" 2>/dev/null ;;
  esac
}
# O shell não remove nada: não recebeu o ID de criação de recurso algum, e rótulo igual não prova que a rodada o
# criou. A contingência só detecta resíduo e reprova.
verify_clean() { # falha se qualquer consulta falhar: sem resposta não é o mesmo que sem resíduo
  local kind ids count bad=0
  for kind in contêineres redes volumes; do
    if ids=$(list "$kind"); then
      count=$(printf '%s' "$ids" | grep -c .)
      say "INFO restantes com o rótulo: $kind=$count"
      if [ "$count" != 0 ]; then
        bad=1
        say "FAIL resíduo preservado ($kind=$count): comunicar; o rótulo $LABEL isolado não autoriza remoção"
      fi
    else
      say "FAIL limpeza não verificada: consulta de $kind falhou"
      bad=1
    fi
  done
  return $bad
}
created=0
finish() {
  local rc=$?
  trap - EXIT
  rm -f "$INSPECT_ERR"
  [ "$created" != 1 ] || verify_clean || { [ "$rc" != 0 ] || rc=1; }
  [ "$log_lost" = 0 ] || [ "$rc" != 0 ] || rc=1
  [ "$created" != 1 ] || say "INFO saída final $rc"
  if [ "$log_lost" != 0 ]; then
    echo "FAIL gravação do log falhou: evidência incompleta" >&2
    [ "$rc" != 0 ] || rc=1
  fi
  # derivado gravado uma só vez, sem sobrescrever: o resíduo pode reprovar depois do resumo
  if ! (set -C; printf '{"rodada": "%s", "manifesto": "%s", "imagem": "%s", "postgres": "%s", "saida_final": %d}\n' \
      "$RUN" "$MANIFEST_SHA" "$IMG" "$PGIMG" "$rc" > "$OUT/saida.json"); then
    say "FAIL saida.json não gravada"
    [ "$rc" != 0 ] || rc=1
  fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

for kind in contêineres redes volumes; do
  ids=$(list "$kind") || missing "consulta de $kind pelo rótulo"
  [ -z "$ids" ] || missing "rótulo $LABEL sem uso (já há $kind)"
done

# alegação de identidade com a base: manifesto conferido antes de criar qualquer recurso
if [ -n "$BASE_MANIFEST" ]; then
  [ "$IMG" = "$BASE_IMAGE" ] || missing "identidade com a base: imagem ensaiada difere de REPLICAS_BASE_IMAGE"
  [ "$MANIFEST_SHA" = "$BASE_MANIFEST" ] \
    || missing "identidade com a base: hash de $MANIFEST difere do informado"
  (cd "$ROOT" && shasum -a 256 -c --strict --status "$MANIFEST") 2>/dev/null \
    || missing "identidade com a base: há arquivo do manifesto ausente ou alterado"
fi
say "INFO rodada $RUN em $(date '+%F %T %z'); saída $OUT"
say "INFO host $(uname -sm); $(docker info --format 'Docker {{.ServerVersion}} {{.OperatingSystem}} {{.Architecture}} {{.NCPU}} CPUs {{.MemTotal}} bytes' 2>/dev/null)"
say "INFO $(python3 -I -V); $(curl --version 2>/dev/null | head -1 | cut -d' ' -f1-2) (não usado pela jornada); bash ${BASH_VERSION%%(*}"
found=$(image_inspect "$IMG" '{{.Id}} {{.Os}}/{{.Architecture}} user={{.Config.User}}' "dados da imagem") || exit 2
say "INFO imagem $found"
found=$(image_inspect "$PGIMG" '{{.Id}}' "ID do PostgreSQL") || exit 2
say "INFO PostgreSQL $PGIMG $found"
say "INFO manifesto $(cd "$ROOT" && shasum -a 256 "$MANIFEST") ($(cd "$ROOT" && shasum -a 256 -c "$MANIFEST" 2>/dev/null | grep -c ': OK$')/$(wc -l < "$MANIFEST" | tr -d ' ') conferem)"
(cd "$ROOT" && shasum -a 256 $FILES) | sed 's/^/INFO roteiro /' | tee -ia "$LOG"
[ "${PIPESTATUS[2]}" = 0 ] || log_lost=1

# vínculo entre a imagem ensaiada e o produto deste diretório. Leitura integral, como o usuário da imagem: erro do
# find ou de um só sha256sum encerra com código próprio, nunca com uma listagem parcial aceita.
created=1
perl "$ROOT/test/e2e/deadline.pl" 120 docker run --rm --pull=never --cidfile "$OUT/cid-produto" --label "$LABEL" \
  --network none --entrypoint sh "$IMG" -c \
  'set -eu
cd /opt/poc-idp
files=$(find deps.edn resources src -type f)
printf "%s\n" "$files" | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f" || exit 1; done
entry=$(sha256sum /usr/local/bin/poc-idp)
echo "${entry%% *}  docker/entrypoint.sh"' \
  > "$OUT/produto-na-imagem.sha256" 2>/dev/null
read_rc=$?
# o contêiner de leitura precisa estar ausente pelo próprio ID, mesmo que a leitura tenha sido interrompida
cid=$(cat "$OUT/cid-produto" 2>/dev/null)
[[ "$cid" =~ ^[0-9a-f]{64}$ ]] || missing "leitura do produto na imagem sem ID de contêiner (saída $read_rc)"
still=$(docker ps -aq --no-trunc --filter "id=$cid" 2>/dev/null) || missing "ausência do contêiner de leitura não verificada"
[ -z "$still" ] || missing "contêiner de leitura ainda presente, preservado"
[ "$read_rc" = 0 ] || missing "leitura do produto na imagem (saída $read_rc)"
(cd "$ROOT" && find deps.edn resources src -type f | LC_ALL=C sort | xargs shasum -a 256 && shasum -a 256 docker/entrypoint.sh) \
  > "$OUT/produto-no-diretorio.sha256" || missing "leitura do produto no diretório"
if diff <(LC_ALL=C sort "$OUT/produto-no-diretorio.sha256") <(LC_ALL=C sort "$OUT/produto-na-imagem.sha256") >/dev/null
then say "INFO fontes do diretório iguais ao produto da imagem ($(wc -l < "$OUT/produto-na-imagem.sha256" | tr -d ' ') arquivos)"
else
  [ -z "$BASE_MANIFEST" ] || missing "identidade com a base: fontes do diretório divergem da imagem"
  say "INFO fontes do diretório DIVERGEM da imagem; o resultado vale só para a imagem"
fi
if [ -n "$BASE_MANIFEST" ]; then
  # todo arquivo de produto lido da imagem consta do manifesto, inclusive o entrypoint
  total=$(grep -c . "$OUT/produto-na-imagem.sha256")
  listed=$(grep -cFxf "$MANIFEST" "$OUT/produto-na-imagem.sha256")
  [ "$total" -gt 1 ] && [ "$listed" = "$total" ] \
    || missing "identidade com a base: imagem com arquivo fora do manifesto ($listed de $total)"
  say "INFO identidade com a base CONFERIDA: manifesto $BASE_MANIFEST, imagem $BASE_IMAGE, $listed arquivos de produto no manifesto"
else
  say "INFO sem alegação de identidade com a base"
fi

started=$(date +%s)
DEADLINE_GRACE=$CLOSE_S perl "$ROOT/test/e2e/deadline.pl" "$TOTAL_S" python3 -I "$ROOT/$ENTRY" "$IMG" "$PGIMG" "$ROOT" "$OUT" "$RUN" 2>&1 | tee -ia "$LOG" # -i: Ctrl-C não derruba o registro da limpeza
status=("${PIPESTATUS[@]}")
rc=${status[0]}
[ "${status[1]}" = 0 ] || log_lost=1

say "INFO duração $(( $(date +%s) - started ))s; saída do roteiro $rc"
[ "$rc" = 0 ] || exit 1

# êxito só com o resumo desta rodada, concordante, com o percurso inteiro e cada caso coberto
python3 -I - "$OUT/resumo.json" "$RUN" "$MANIFEST_SHA" "$IMG" "$PGIMG" <<'PY' 2>/dev/null || { say "FAIL resumo.json ausente, incompleto ou discordante da rodada"; exit 1; }
import json, sys


def unique(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        sys.exit(1)
    return dict(pairs)


CASES = {"I1", "I2", "I4", "T1", "T2", "T3", "T4a", "T5", "T5b", "T5k", "T5t", "T5t-GET", "T5t-POST", "T6", "T7",
         "SEG", "FIM"}
PHASES = ["I2", "T1", "T2", "T3", "T4a", "T7", "T5", "T5t", "T5b", "T5k", "T6", "SEG", "I1"]
path, run, manifest, image, postgres = sys.argv[1:]
with open(path, encoding="utf-8") as source:
    summary = json.load(source, object_pairs_hook=unique)
seen = tuple(summary[key] for key in ("cenario", "rodada", "manifesto", "imagem", "postgres"))
good = seen == ("jornada", run, manifest, image, postgres) and summary["FAIL"] == 0 and summary["INVALID"] == 0
good = good and summary["percurso"] == PHASES and set(summary["casos"]) == CASES
for case in summary["casos"].values():
    good = good and case["PASS"] > 0 and case["FAIL"] == 0 and case["INVALID"] == 0
sys.exit(0 if good else 1)
PY
