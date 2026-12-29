#!/usr/bin/env bash
# Compila, empacota e consome localmente a SDK gerada por gerar.sh. Não chama o IdP.
# Uso: NODE_HOME=<node >= 20> bash contracts/tooling/pacote.sh <comando>
#   baixar <nova>              popula o cache npm privado pelo lockfile (única etapa com rede)
#   compilar <geracao> <nova>  offline: compila, empacota e importa .local/generated/smithy/<geracao>
# Saídas em .local/generated/npm/<nova>. Nome ocupado ou link reprova; nada é apagado.
set -euo pipefail
umask 077

fail() { echo "pacote.sh: $*" >&2; exit 1; }

TOOLING="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$TOOLING/../.." && pwd -P)"
SPEC="$TOOLING/npm"
SDK="$ROOT/.local/generated/smithy"
BASE="$ROOT/.local/generated/npm"
NPM_CLI="${NODE_HOME:-}/lib/node_modules/npm/bin/npm-cli.js"

[[ -x "${NODE_HOME:-}/bin/node" && -f "$NPM_CLI" ]] || fail "defina NODE_HOME (contém bin/node e lib/node_modules/npm)"
"$NODE_HOME/bin/node" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 20 ? 0 : 1)' ||
  fail "a SDK exige Node 20 ou mais novo"

check_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "nome de execução inválido: '$1'"; }

prepare_base() { # um nível por vez, sem atravessar links
  local dir
  for dir in "$ROOT/.local" "$ROOT/.local/generated" "$BASE" "$BASE/cache"; do
    [[ ! -L "$dir" ]] || fail "link não permitido: $dir"
    [[ -d "$dir" ]] || mkdir "$dir"
  done
}

new_run() {
  check_name "$1"
  RUN="$BASE/$1"
  [[ ! -e "$RUN" && ! -L "$RUN" ]] || fail "destino ocupado: $RUN"
  mkdir "$RUN" "$RUN/home" "$RUN/tmp"
  : >"$RUN/npmrc-usuario"
  : >"$RUN/npmrc-global"
}

# Ambiente vazio: sem npmrc pessoal, tokens, AWS_* nem variáveis do shell.
isolado() {
  env -i PATH="$NODE_HOME/bin:/usr/bin:/bin" HOME="$RUN/home" TMPDIR="$RUN/tmp" \
    npm_config_userconfig="$RUN/npmrc-usuario" npm_config_globalconfig="$RUN/npmrc-global" \
    npm_config_cache="$BASE/cache" npm_config_registry=https://registry.npmjs.org/ \
    npm_config_strict_ssl=true npm_config_ignore_scripts=true npm_config_audit=false \
    npm_config_fund=false npm_config_update_notifier=false npm_config_loglevel=http \
    "$@"
}
npm_() { isolado "$NODE_HOME/bin/node" "$NPM_CLI" "$@"; }

# Todo pacote do lock vem do registro público com sha512; a única exceção é o tarball local.
check_lock() { # <lock>
  isolado "$NODE_HOME/bin/node" -e '
    const { packages } = require(process.argv[1]);
    const ruins = Object.entries(packages).filter(([nome, p]) => {
      if (nome === "") return false;
      if (nome === "node_modules/@poc-idp/admin-client") return p.resolved !== "file:poc-idp-admin-client-0.0.0.tgz";
      return p.link || !String(p.resolved).startsWith("https://registry.npmjs.org/") ||
        !String(p.integrity).startsWith("sha512-");
    });
    if (ruins.length) { console.error(ruins.map(([nome]) => nome).join("\n")); process.exit(1); }
  ' "$1" || fail "origem ou integridade inesperada em $1"
}

# O consumo só pode usar o que o lock do build já traz para o cache, e os pinos de build
# precisam continuar iguais aos do package.json gerado.
check_specs() { # <package.json gerado>
  isolado "$NODE_HOME/bin/node" -e '
    const assert = require("node:assert");
    const [gerado, build, lockBuild, lockConsumo] = process.argv.slice(1).map((f) => require(f));
    assert.deepStrictEqual(build.dependencies, gerado.dependencies, "dependencies divergem do pacote gerado");
    for (const [nome, faixa] of Object.entries(build.devDependencies))
      assert.strictEqual(faixa, gerado.devDependencies[nome], "devDependency diverge: " + nome);
    for (const [nome, p] of Object.entries(lockConsumo.packages)) {
      if (nome === "" || nome === "node_modules/@poc-idp/admin-client") continue;
      assert.strictEqual(p.integrity, lockBuild.packages[nome]?.integrity, "consumo fora do lock de build: " + nome);
    }
  ' "$1" "$SPEC/build/package.json" "$SPEC/build/package-lock.json" "$SPEC/consumidor/package-lock.json" ||
    fail "lockfiles ou dependências desatualizados"
}

instalar_build() { # argumentos extras do npm ci
  mkdir "$RUN/build"
  cp "$SPEC/build/package.json" "$SPEC/build/package-lock.json" "$RUN/build/"
  (cd "$RUN/build" && npm_ ci "$@")
}

case "${1:-}" in
  baixar)
    [[ $# -eq 2 ]] || fail "uso: baixar <nova>"
    prepare_base
    new_run "$2"
    check_lock "$SPEC/build/package-lock.json"
    instalar_build
    ;;
  compilar)
    [[ $# -eq 3 ]] || fail "uso: compilar <geracao> <nova>"
    check_name "$2"
    GERADO="$SDK/$2/build/source/typescript-codegen"
    [[ -f "$GERADO/package.json" && ! -L "$GERADO" ]] || fail "sem cliente gerado em $GERADO"
    [[ -z "$(find "$GERADO" -type l)" ]] || fail "link dentro do cliente gerado"
    prepare_base
    new_run "$3"
    check_lock "$SPEC/build/package-lock.json"
    check_lock "$SPEC/consumidor/package-lock.json"
    check_specs "$GERADO/package.json"
    # O consumidor não pode enxergar node_modules de nenhuma pasta acima dele.
    dir="$RUN"
    while [[ "$dir" != / ]]; do
      [[ ! -e "$dir/node_modules" ]] || fail "node_modules herdável em $dir"
      dir="$(dirname "$dir")"
    done

    instalar_build --offline
    # Cópia do gerado: o original não recebe dist-* e o tsc acha as dependências um nível acima.
    cp -R "$GERADO" "$RUN/build/sdk"
    (
      cd "$RUN/build/sdk"
      tsc="$RUN/build/node_modules/typescript/bin/tsc"
      isolado "$NODE_HOME/bin/node" "$tsc" -p tsconfig.es.json
      isolado "$NODE_HOME/bin/node" "$tsc" -p tsconfig.cjs.json
      isolado "$NODE_HOME/bin/node" "$tsc" -p tsconfig.types.json --noCheck false
      npm_ pack --ignore-scripts --pack-destination "$RUN"
    )

    mkdir "$RUN/consumidor"
    cp "$SPEC"/consumidor/* "$RUN/poc-idp-admin-client-0.0.0.tgz" "$RUN/consumidor/"
    (
      cd "$RUN/consumidor"
      npm_ ci --offline
      npm_ ls --all >/dev/null
      isolado "$NODE_HOME/bin/node" node_modules/typescript/bin/tsc -p tsconfig.json
      echo "tipos do consumidor: ok"
      isolado "$NODE_HOME/bin/node" importar.cjs
      isolado "$NODE_HOME/bin/node" importar.mjs
    )
    (cd "$RUN" && shasum -a 256 poc-idp-admin-client-0.0.0.tgz)
    ;;
  *)
    fail "comando: baixar <nova> | compilar <geracao> <nova>"
    ;;
esac
