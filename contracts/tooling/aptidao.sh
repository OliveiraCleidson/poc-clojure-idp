#!/usr/bin/env bash
# Verifica contrato e repetibilidade sem servidor, banco ou rede.
set -euo pipefail
umask 077
fail() { echo "aptidao de contratos: $*" >&2; exit 1; }
TOOLING="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$TOOLING/../.." && pwd -P)"
MODEL="$ROOT/contracts/list-realm-users.smithy"
REF_INPUT="${1:-}"
NAME="${2:-}"
[[ $# -eq 2 ]] || fail "uso: bash scripts/aptidao.sh --contracts <referencia.smithy> <nome>"
[[ "$REF_INPUT" == *.smithy && -f "$REF_INPUT" && -s "$REF_INPUT" ]] || fail "referência ausente ou inválida"
[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "nome inválido"
REF="$(cd "$(dirname "$REF_INPUT")" && pwd -P)/$(basename "$REF_INPUT")"
[[ ! "$REF" -ef "$MODEL" ]] || fail "a referência é o modelo atual"
[[ -x "${JAVA_HOME:-}/bin/java" ]] || fail "defina JAVA_HOME com JDK 21"
[[ -x "${NODE_HOME:-}/bin/node" ]] || fail "defina NODE_HOME com Node 20 ou mais novo"
for file in "$MODEL" "$TOOLING/protocolo-restjson1.smithy" "$TOOLING/jars.sha256" \
  "$TOOLING/pom.xml" "$TOOLING/settings.xml" "$TOOLING/smithy-build.json" \
  "$TOOLING/npm/build/package.json" "$TOOLING/npm/build/package-lock.json" \
  "$TOOLING/npm/consumidor/package.json" "$TOOLING/npm/consumidor/package-lock.json" \
  "$TOOLING/npm/consumidor/tsconfig.json" "$TOOLING/npm/consumidor/consumo.ts" \
  "$TOOLING/npm/consumidor/importar.cjs" "$TOOLING/npm/consumidor/importar.mjs"; do
  [[ -f "$file" && -s "$file" && ! -L "$file" ]] || fail "arquivo ausente, vazio ou link: $file"
done

SMITHY_BASE="$ROOT/.local/generated/smithy"
NPM_BASE="$ROOT/.local/generated/npm"
RES="aptidao-$NAME-resolve"
G1_NAME="aptidao-$NAME-g1"
G2_NAME="aptidao-$NAME-g2"
N1_NAME="aptidao-$NAME-n1"
N2_NAME="aptidao-$NAME-n2"
RUN="$SMITHY_BASE/$RES"

check_dir() {
  local dir="$1"
  [[ ! -L "$dir" ]] || fail "diretório-base é link: $dir"
  [[ -d "$dir" ]] || fail "diretório-base ausente: $dir"
}
for dir in "$ROOT/.local" "$ROOT/.local/generated" "$SMITHY_BASE" "$NPM_BASE"; do check_dir "$dir"; done
for dir in "$SMITHY_BASE/m2" "$NPM_BASE/cache"; do
  [[ ! -L "$dir" && -d "$dir" ]] || fail "cache ausente ou link: $dir"
done
for target in "$RUN" "$SMITHY_BASE/$G1_NAME" "$SMITHY_BASE/$G2_NAME" "$NPM_BASE/$N1_NAME" "$NPM_BASE/$N2_NAME"; do
  [[ ! -e "$target" && ! -L "$target" ]] || fail "saída ocupada: $target"
done

# Resolve the pinned classpath from the copied Maven cache before validate/diff/build.
bash "$TOOLING/gerar.sh" resolve-offline "$RES" || fail "resolução Smithy offline falhou"

# Compare exact file paths and bytes; only source/sources/manifest may reorder its lines.
compare_builds() {
  "$NODE_HOME/bin/node" - "$1" "$2" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');
const [left, right] = process.argv.slice(2);
function files(root) {
  const out = new Map();
  function walk(dir, rel = '') {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const name = rel ? `${rel}/${e.name}` : e.name;
      const file = path.join(dir, e.name);
      if (e.isSymbolicLink()) throw Error(`link em build: ${name}`);
      if (e.isDirectory()) walk(file, name);
      else if (e.isFile()) out.set(name, fs.readFileSync(file));
      else throw Error(`tipo inesperado em build: ${name}`);
    }
  }
  walk(root); return out;
}
function sortedManifest(bytes) {
  const rows = bytes.toString('utf8').match(/[^\n]*\n|[^\n]+$/g) || [];
  return Buffer.from(rows.map((row, index) => ({ row, index, key: row.replace(/\r?\n$/, '') }))
    .sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : a.index - b.index)
    .map(x => x.row).join(''));
}
const a = files(left), b = files(right);
const keys = [...new Set([...a.keys(), ...b.keys()])].sort();
const errors = [];
for (const key of keys) {
  if (!a.has(key) || !b.has(key)) { errors.push(`caminho divergente: ${key}`); continue; }
  const x = key === 'source/sources/manifest' ? sortedManifest(a.get(key)) : a.get(key);
  const y = key === 'source/sources/manifest' ? sortedManifest(b.get(key)) : b.get(key);
  if (!x.equals(y)) errors.push(`bytes divergentes: ${key}`);
}
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log(`saídas iguais: ${a.size} arquivos`);
NODE
}

bash "$TOOLING/gerar.sh" validate "$RES" || fail "validação Smithy falhou"
if bash "$TOOLING/gerar.sh" diff "$RES" "$REF" >"$RUN/evolucao.log" 2>&1; then
  :
else
  rc=$?
  if grep -Eq 'Operation binding of .*ListRealmUsers.* was removed' "$RUN/evolucao.log"; then
    cat "$RUN/evolucao.log" >&2
    fail "ListRealmUsers removida segundo Smithy Diff (rc=$rc)"
  fi
  if grep -Eq 'Member `q` changed from nullable to non-nullable' "$RUN/evolucao.log"; then
    cat "$RUN/evolucao.log" >&2
    fail "q tornou-se obrigatório segundo Smithy Diff (rc=$rc)"
  fi
  cat "$RUN/evolucao.log" >&2
  fail "Smithy Diff falhou sem diagnóstico focal reconhecido (rc=$rc)"
fi

bash "$TOOLING/gerar.sh" build "$RES" "$G1_NAME" >"$RUN/build-g1.path" || fail "primeira geração falhou"
bash "$TOOLING/gerar.sh" build "$RES" "$G2_NAME" >"$RUN/build-g2.path" || fail "segunda geração falhou"
G1="$(cat "$RUN/build-g1.path")"
G2="$(cat "$RUN/build-g2.path")"
AST1="$(find "$G1" -type f -path '*/model/model.json' -print -quit)"
[[ -s "$AST1" ]] || fail "AST JSON não foi produzido"
"$NODE_HOME/bin/node" - "$AST1" <<'NODE' || fail "contrato projetado difere do AST esperado"
const fs = require('node:fs');
const ast = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const shapes = ast.shapes || {};
const op = shapes['poc.idp.contracts#ListRealmUsers'];
const svc = shapes['poc.idp.contracts#RealmAdminService'];
const input = shapes['poc.idp.contracts#ListRealmUsersInput'];
const output = shapes['poc.idp.contracts#ListRealmUsersOutput'];
const errors = [];
if (!svc || !svc.operations?.some(x => x.target === 'poc.idp.contracts#ListRealmUsers')) errors.push('serviço não expõe ListRealmUsers');
if (op?.input?.target !== 'poc.idp.contracts#ListRealmUsersInput' || op?.output?.target !== 'poc.idp.contracts#ListRealmUsersOutput') errors.push('vínculos de entrada/saída da operação');
const required = shape => Object.entries(shape?.members || {}).filter(([, m]) => m.traits?.['smithy.api#required']).map(([n]) => n);
if (['q', 'limit', 'offset'].some(f => required(input).includes(f))) errors.push('q/limit/offset devem ser opcionais');
if (!required(input).includes('realm')) errors.push('realm deve ser obrigatório');
for (const f of ['users', 'total', 'limit', 'offset']) if (!required(output).includes(f)) errors.push(`página.${f} deve ser obrigatório`);
for (const f of ['limit', 'offset']) if (input?.members?.[f]?.target !== 'smithy.api#Integer' || output?.members?.[f]?.target !== 'smithy.api#Integer') errors.push(`${f} deve ser Integer no parâmetro e na página`);
if (output?.members?.total?.target !== 'smithy.api#Long') errors.push('página.total deve ser Long');
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log('AST: serviço, operação, vínculos, opcionais e inteiros ok');
NODE
compare_builds "$G1" "$G2" || fail "divergência entre gerações"

OPENAPI="$(find "$G1" -type f -name '*.openapi.json' -print -quit)"
[[ -s "$OPENAPI" ]] || fail "OpenAPI ausente"
"$NODE_HOME/bin/node" - "$OPENAPI" "$AST1" <<'NODE' || fail "projeção OpenAPI inválida"
const fs = require('node:fs');
const doc = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const path = '/realms/{realm}/admin/users';
const op = doc.paths?.[path]?.get;
const errors = [];
if (!op || op.operationId !== 'ListRealmUsers') errors.push('GET ListRealmUsers ausente');
const params = new Map((op?.parameters || []).map(p => [p.name, p]));
for (const name of ['realm', 'q', 'limit', 'offset']) if (!params.has(name)) errors.push(`parâmetro ${name} ausente`);
if (params.get('realm')?.in !== 'path' || params.get('realm')?.required !== true || params.get('realm')?.schema?.type !== 'string') errors.push('realm deve ser string path obrigatório');
for (const name of ['q', 'limit', 'offset']) if (params.get(name)?.in !== 'query') errors.push(`${name} deve ser query`);
if (params.get('q')?.required === true) errors.push('q deve ser opcional');
for (const name of ['limit', 'offset']) if (params.get(name)?.schema?.type !== 'integer' || params.get(name)?.schema?.format !== 'int32') errors.push(`${name} deve ser int32`);
const response = doc.components?.schemas?.ListRealmUsersResponseContent;
for (const name of ['users', 'total', 'limit', 'offset']) if (!response?.required?.includes(name)) errors.push(`resposta 200 sem ${name} obrigatório`);
for (const name of ['limit', 'offset']) if (response?.properties?.[name]?.type !== 'integer' || response.properties[name].format !== 'int32') errors.push(`página.${name} deve ser int32`);
if (response?.properties?.total?.type !== 'integer' || response.properties.total.format !== 'int64') errors.push('página.total deve ser int64');
for (const status of ['200', '400', '401', '403', '404']) {
  const r = op?.responses?.[status];
  if (!r) { errors.push(`status ${status} ausente`); continue; }
  if (!r.headers?.['x-correlation-id']) errors.push(`${status} sem x-correlation-id`);
  const ref = r.content?.['application/json']?.schema?.$ref;
  const expected = { '200': 'ListRealmUsersResponseContent', '400': 'InvalidRequestResponseContent', '401': 'UnauthenticatedResponseContent', '403': 'ForbiddenResponseContent', '404': 'NotFoundResponseContent' }[status];
  if (ref !== `#/components/schemas/${expected}`) errors.push(`${status} sem o schema esperado`);
  if (status !== '200') {
    const name = ref?.split('/').pop();
    const shape = doc.components?.schemas?.[name];
    if (!shape?.required?.includes('error') || shape.properties?.error?.$ref !== '#/components/schemas/ApiErrorBody') errors.push(`${status} sem envelope error`);
  }
}
// A projeção de cada operação declarada deve manter as fronteiras HTTP da gestão.
const { shapes } = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
for (const { target } of shapes['poc.idp.contracts#RealmAdminService'].operations) {
  const { method, uri } = shapes[target].traits['smithy.api#http'];
  const operation = doc.paths?.[uri]?.[method.toLowerCase()];
  if (operation?.operationId !== target.split('#')[1]) {
    errors.push(target + ' ausente na projeção');
    continue;
  }
  if (!uri.includes('/management/')) continue;
  const params = operation.parameters ?? [];
  for (const label of ['realm', 'application']) {
    if (!params.some(p => p.in === 'path' && p.name === label && p.required))
      errors.push(target + ' sem vínculo obrigatório de ' + label);
  }
  if (method !== 'GET' && !params.some(p => p.in === 'header' && p.name === 'Idempotency-Key' && p.required))
    errors.push(target + ' sem chave de idempotência obrigatória');
  for (const status of ['200', '400', '401', '403', '404', '409', '503'])
    if (!operation.responses[status]?.headers?.['x-correlation-id']) errors.push(target + ' sem correlação ' + status);
}
const apiError = doc.components?.schemas?.ApiErrorBody;
if (!apiError?.required?.includes('code') || apiError.properties?.code?.type !== 'string') errors.push('envelope sem error.code string obrigatório');
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log('OpenAPI: rota, vínculos, 5 formatos int32/int64, 200/400/401/403/404 e envelopes ok');
NODE

NODE_HOME="$NODE_HOME" bash "$TOOLING/pacote.sh" compilar "$G1_NAME" "$N1_NAME" || fail "compilação/consumo g1 falhou"
NODE_HOME="$NODE_HOME" bash "$TOOLING/pacote.sh" compilar "$G2_NAME" "$N2_NAME" || fail "compilação/consumo g2 falhou"
T1="$NPM_BASE/$N1_NAME/poc-idp-admin-client-0.0.0.tgz"
T2="$NPM_BASE/$N2_NAME/poc-idp-admin-client-0.0.0.tgz"
[[ -s "$T1" && -s "$T2" ]] || fail "tarball ausente"
cmp -s "$T1" "$T2" || fail "tarballs das duas compilações divergem"
shasum -a 256 "$T1" "$T2"
printf 'contrato aprovado; evolução e repetibilidade verificadas\n'
