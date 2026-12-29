#!/usr/bin/env bash
# Controles sintéticos independentes do comando --contracts.
set -euo pipefail
umask 077
fail() { echo "aptidao-controles: $*" >&2; exit 1; }
TOOLING="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$TOOLING/../.." && pwd -P)"
REF_INPUT="${1:-}"
NAME="${2:-}"
[[ $# -eq 2 && -s "$REF_INPUT" ]] || fail "uso: bash contracts/tooling/aptidao-controles.sh <referencia.smithy> <nome>"
[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "nome inválido"
command -v python3 >/dev/null || fail "controle sintético requer Python 3"
REF="$(cd "$(dirname "$REF_INPUT")" && pwd -P)/$(basename "$REF_INPUT")"
[[ "$(shasum -a 256 "$REF" | cut -d' ' -f1)" == 6529fb448311d6de04d4eec23117c143c6996e07234cea5a633b54a74f55b792 ]] ||
  fail "referência deve ser o modelo H fixado"
SMITHY_CACHE="$ROOT/.local/generated/smithy/m2"
NPM_CACHE="$ROOT/.local/generated/npm/cache"
for dir in "$ROOT/.local" "$ROOT/.local/generated" "$ROOT/.local/generated/smithy" "$ROOT/.local/generated/npm"; do
  [[ -d "$dir" && ! -L "$dir" ]] || fail "diretório-base ausente ou link: $dir"
done
for cache in "$SMITHY_CACHE" "$NPM_CACHE"; do
  [[ -d "$cache" && ! -L "$cache" ]] || fail "cache ausente ou link: $cache"
  [[ -z "$(find "$cache" -type l -print -quit)" ]] || fail "link dentro do cache: $cache"
done
BASE="$ROOT/.local/generated/smithy/controles-$NAME"
[[ ! -e "$BASE" && ! -L "$BASE" ]] || fail "destino ocupado: $BASE"
mkdir "$BASE"

copy_file() {
  local rel="$1" src="$ROOT/$1" dst="$2/project/$1"
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
}
copy_case() {
  local kind="$1" w="$BASE/$1"
  mkdir "$w" "$w/project"
  for rel in \
    scripts/aptidao.sh \
    contracts/list-realm-users.smithy \
    contracts/tooling/aptidao.sh contracts/tooling/gerar.sh contracts/tooling/pacote.sh \
    contracts/tooling/pom.xml contracts/tooling/jars.sha256 contracts/tooling/protocolo-restjson1.smithy \
    contracts/tooling/settings.xml contracts/tooling/smithy-build.json; do
    copy_file "$rel" "$w"
  done
  mkdir -p "$w/project/contracts/tooling"
  cp -R "$ROOT/contracts/tooling/npm" "$w/project/contracts/tooling/npm"
  mkdir -p "$w/project/.local/generated/smithy" "$w/project/.local/generated/npm"
  cp -R "$SMITHY_CACHE" "$w/project/.local/generated/smithy/m2"
  cp -R "$NPM_CACHE" "$w/project/.local/generated/npm/cache"
  cp "$REF" "$w/reference.smithy"
  cp "$REF" "$w/project/contracts/list-realm-users.smithy"
  [[ -z "$(find "$w/project" -type l -print -quit)" ]] || fail "$kind contém link"
  [[ ! -e "$w/project/.git" && ! -e "$w/project/.env" && ! -e "$w/project/evidencia" ]] || fail "$kind copiou arquivo privado não permitido"
}

run_pass() {
  local kind="$1"
  (cd "$BASE/$kind/project" && bash scripts/aptidao.sh --contracts "$BASE/$kind/reference.smithy" "control-$NAME-$kind") >"$BASE/$kind/result.log" 2>&1 || {
    cat "$BASE/$kind/result.log" >&2
    fail "$kind reprovou"
  }
  grep -Fq 'contrato aprovado; evolução e repetibilidade verificadas' "$BASE/$kind/result.log" || fail "$kind não concluiu o comando"
  echo "$kind: rc=0"
}
expect_failure() {
  local kind="$1" diagnostic="$2" rc
  set +e
  (cd "$BASE/$kind/project" && bash scripts/aptidao.sh --contracts "$BASE/$kind/reference.smithy" "control-$NAME-$kind") >"$BASE/$kind/result.log" 2>&1
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || fail "$kind passou inesperadamente"
  grep -Fq "$diagnostic" "$BASE/$kind/result.log" || { cat "$BASE/$kind/result.log" >&2; fail "$kind falhou por motivo diferente"; }
  echo "$kind: rc=$rc; motivo exato confirmado"
}
insert_comparator_change() {
  local kind="$1"
  python3 - "$BASE/$kind/project/contracts/tooling/aptidao.sh" "$kind" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); kind = sys.argv[2]; s = p.read_text()
needle = 'compare_builds "$G1" "$G2" || fail "divergência entre gerações"'
assert s.count(needle) == 1
injections = {
  'manifest_invertido': """python3 - "$G2" <<'PY'
import pathlib, sys
p=next(pathlib.Path(sys.argv[1]).rglob("source/sources/manifest")); rows=p.read_bytes().splitlines(keepends=True)
assert len(rows)>1
p.write_bytes(b"".join(reversed(rows)))
PY""",
  'manifest_duplicado': """python3 - "$G2" <<'PY'
import pathlib, sys
p=next(pathlib.Path(sys.argv[1]).rglob("source/sources/manifest")); rows=p.read_bytes().splitlines(keepends=True)
assert rows and rows[0].endswith(b"\\n")
p.write_bytes(p.read_bytes()+rows[0])
PY""",
  'openapi_alterado': """python3 - "$G2" <<'PY'
import pathlib, sys
p=next(pathlib.Path(sys.argv[1]).rglob("*.openapi.json")); p.write_bytes(p.read_bytes()+b" ")
PY""",
}
assert kind in injections
s = s.replace(needle, injections[kind] + '\n' + needle)
p.write_text(s)
PY
}

# Each case has an independent copy of the fixed H model as reference and candidate.
copy_case adicao
python3 - "$BASE/adicao/project/contracts/list-realm-users.smithy" "$BASE/adicao/reference.smithy" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(); baseline=pathlib.Path(sys.argv[2]).read_text(); needle='    offset: Integer\n}'
assert s.count(needle)==1 and 'httpQuery("probe")' not in s and 'httpQuery("probe")' not in baseline
s=s.replace(needle, '    offset: Integer\n\n    @httpQuery("probe")\n    probe: String\n}')
p.write_text(s)
assert p.read_text()!=baseline and '    @httpQuery("probe")\n    probe: String' in p.read_text()
PY
run_pass adicao

copy_case remocao
python3 - "$BASE/remocao/project/contracts/list-realm-users.smithy" "$BASE/remocao/reference.smithy" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(); baseline=pathlib.Path(sys.argv[2]).read_text(); old='operations: [ListRealmUsers]'
assert s.count(old)==1 and baseline.count(old)==1
s=s.replace(old,'operations: [Probe]')
s += '\n@readonly\n@http(method: "GET", uri: "/realms/{realm}/admin/users", code: 200)\noperation Probe { input: ListRealmUsersInput, output: ListRealmUsersOutput }\n'
assert s!=baseline and 'operations: [Probe]' in s and 'operation Probe' in s and 'operations: [ListRealmUsers]' not in s
p.write_text(s)
PY
expect_failure remocao 'ListRealmUsers removida segundo Smithy Diff'
grep -Fq 'Operation binding of `poc.idp.contracts#ListRealmUsers` was removed from service' "$BASE/remocao/result.log" || fail 'Diff não apontou a remoção de ListRealmUsers'

copy_case q_obrigatorio
python3 - "$BASE/q_obrigatorio/project/contracts/list-realm-users.smithy" "$BASE/q_obrigatorio/reference.smithy" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(); baseline=pathlib.Path(sys.argv[2]).read_text(); old='    @httpQuery("q")'
assert s.count(old)==1 and baseline.count(old)==1 and '    @required\n    @httpQuery("q")' not in baseline
s=s.replace(old,'    @required\n    @httpQuery("q")')
assert s!=baseline and '    @required\n    @httpQuery("q")' in s
p.write_text(s)
PY
expect_failure q_obrigatorio 'q tornou-se obrigatório segundo Smithy Diff'
grep -Fq 'Member `q` changed from nullable to non-nullable' "$BASE/q_obrigatorio/result.log" || fail 'Diff não apontou q obrigatório'

# Reorder only the generated manifest: the real comparator must accept this.
copy_case manifest_invertido
insert_comparator_change manifest_invertido
run_pass manifest_invertido

# Appending one existing line preserves text but changes multiplicity and must fail.
copy_case manifest_duplicado
insert_comparator_change manifest_duplicado
expect_failure manifest_duplicado 'bytes divergentes: source/sources/manifest'

copy_case openapi_alterado
insert_comparator_change openapi_alterado
expect_failure openapi_alterado 'bytes divergentes: source/openapi/RealmAdminService.openapi.json'

copy_case referencia_ausente
set +e
(cd "$BASE/referencia_ausente/project" && bash scripts/aptidao.sh --contracts "$BASE/referencia_ausente/missing.smithy" "control-$NAME-missing") >"$BASE/referencia_ausente/result.log" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] && grep -Fq 'referência ausente ou inválida' "$BASE/referencia_ausente/result.log" || fail 'referência ausente não reprovou pelo motivo esperado'
echo "referencia_ausente: rc=$rc; motivo exato confirmado"
copy_case referencia_propria
set +e
(cd "$BASE/referencia_propria/project" && bash scripts/aptidao.sh --contracts "$BASE/referencia_propria/project/contracts/list-realm-users.smithy" "control-$NAME-self") >"$BASE/referencia_propria/result.log" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] && grep -Fq 'referência é o modelo atual' "$BASE/referencia_propria/result.log" || fail 'referência própria não reprovou pelo motivo esperado'
echo "referencia_propria: rc=$rc; motivo exato confirmado"
copy_case ferramenta_ausente
set +e
(cd "$BASE/ferramenta_ausente/project" && JAVA_HOME=/nao-existe bash scripts/aptidao.sh --contracts "$BASE/ferramenta_ausente/reference.smithy" "control-$NAME-tool") >"$BASE/ferramenta_ausente/result.log" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] && grep -Fq 'defina JAVA_HOME com JDK 21' "$BASE/ferramenta_ausente/result.log" || fail 'ferramenta ausente não reprovou pelo motivo esperado'
echo "ferramenta_ausente: rc=$rc; motivo exato confirmado"

copy_case base_link
mv "$BASE/base_link/project/.local/generated/npm" "$BASE/base_link/project/.local/generated/npm-saved"
ln -s npm-saved "$BASE/base_link/project/.local/generated/npm"
set +e
(cd "$BASE/base_link/project" && bash scripts/aptidao.sh --contracts "$BASE/base_link/reference.smithy" "control-$NAME-base-link") >"$BASE/base_link/result.log" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] && grep -Fq 'diretório-base é link' "$BASE/base_link/result.log" || fail 'diretório-base link não reprovou pelo motivo esperado'
[[ ! -e "$BASE/base_link/project/.local/generated/smithy/aptidao-control-$NAME-base-link-resolve" ]] || fail 'resolução foi criada apesar do link'
echo "base_link: rc=$rc; motivo exato confirmado"

copy_case saida_ocupada
occupied="$BASE/saida_ocupada/project/.local/generated/smithy/aptidao-control-$NAME-saida-ocupada-resolve"
mkdir "$occupied"
printf sentinel >"$occupied/preserve"
set +e
(cd "$BASE/saida_ocupada/project" && bash scripts/aptidao.sh --contracts "$BASE/saida_ocupada/reference.smithy" "control-$NAME-saida-ocupada") >"$BASE/saida_ocupada/result.log" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] && grep -Fq 'saída ocupada' "$BASE/saida_ocupada/result.log" || fail 'saída ocupada não reprovou pelo motivo esperado'
[[ "$(cat "$occupied/preserve")" == sentinel ]] || fail 'saída ocupada foi alterada'
echo "saida_ocupada: rc=$rc; motivo exato confirmado"

echo 'controles sintéticos concluídos'
