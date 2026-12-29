#!/usr/bin/env bash
# Uso: JAVA_HOME=<jdk 21> MAVEN_HOME=<maven 3.10.0> bash contracts/tooling/gerar.sh <comando>
# Saídas em .local/generated/smithy/<nome>. Nome ocupado ou link reprova; nada é apagado.
#   resolve <nova>                      baixa o classpath do Maven Central (única etapa com rede)
#   resolve-offline <nova>              remonta o classpath só com o cache isolado (m2/)
#   validate <resolucao>                valida o modelo com o protocolo da projeção
#   build <resolucao> <nova>            gera OpenAPI e cliente TypeScript
#   diff <resolucao> <anterior.smithy>  compara um modelo anterior com o atual, sem o protocolo
# MAVEN_HOME só é usado em resolve e resolve-offline.
set -euo pipefail
umask 077

fail() { echo "gerar.sh: $*" >&2; exit 1; }

TOOLING="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$TOOLING/../.." && pwd -P)"
MODEL="$ROOT/contracts/list-realm-users.smithy"
PROTOCOL="$TOOLING/protocolo-restjson1.smithy"
BASE="$ROOT/.local/generated/smithy"
APPROVED="$TOOLING/jars.sha256"

# MAVEN_OPTS é expandido sem aspas pelo launcher do Maven.
[[ "$BASE" != *[[:space:]]* ]] || fail "caminho com espaços não é suportado: $BASE"
[[ -x "${JAVA_HOME:-}/bin/java" ]] || fail "defina JAVA_HOME com um JDK 21"
grep -q '^JAVA_VERSION="21[."]' "$JAVA_HOME/release" || fail "JAVA_HOME não é Java 21"

require_file() { [[ -f "$1" && -s "$1" ]] || fail "arquivo ausente ou vazio: $1"; }

check_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "nome de execução inválido: '$1'"; }

prepare_base() { # um nível por vez, sem atravessar links
  local dir
  for dir in "$ROOT/.local" "$ROOT/.local/generated" "$BASE" "$BASE/m2"; do
    [[ ! -L "$dir" ]] || fail "link não permitido: $dir"
    [[ -d "$dir" ]] || mkdir "$dir"
  done
}

fill_run() { mkdir "$RUN/home" "$RUN/tmp" "$RUN/work"; }

new_run() { # saída nomeada: o destino não pode existir
  check_name "$1"
  RUN="$BASE/$1"
  [[ ! -e "$RUN" && ! -L "$RUN" ]] || fail "destino ocupado: $RUN"
  mkdir "$RUN"
  fill_run
}

scratch_run() { # validate e diff não produzem saída a reaproveitar
  RUN="$(mktemp -d "$BASE/exec.XXXXXXXX")"
  fill_run
}

inventory() { # só aceita arquivos regulares *.jar visíveis
  local odd
  [[ -d "$1" && ! -L "$1" ]] || fail "sem diretório de jars: $1"
  odd="$(find "$1" -mindepth 1 \( ! -type f -o ! -name '*.jar' -o -name '.*' \))"
  [[ -z "$odd" ]] || fail "entrada inesperada no classpath: $odd"
  (cd "$1" && shasum -a 256 -- *.jar) | LC_ALL=C sort -k2
}

compare_inventory() {
  require_file "$APPROVED"
  diff -u "$APPROVED" "$RUN/jars.sha256" || fail "classpath difere do inventário aprovado"
}

check_jars() { # <resolucao>; define CP com os jars conferidos, em ordem
  local lib name
  check_name "$1"
  [[ -d "$BASE/$1" && ! -L "$BASE/$1" ]] || fail "resolução ausente: $BASE/$1"
  lib="$BASE/$1/lib"
  inventory "$lib" >"$RUN/jars.sha256"
  compare_inventory
  CP=""
  while read -r _ name; do CP="$CP${CP:+:}$lib/$name"; done <"$RUN/jars.sha256"
}

require_maven() {
  [[ -x "${MAVEN_HOME:-}/bin/mvn" && -f "$MAVEN_HOME/lib/maven-core-3.10.0.jar" ]] ||
    fail "defina MAVEN_HOME com o Maven 3.10.0 (diretório que contém bin/ e lib/)"
}

resolve() { # argumentos extras do Maven
  env -i PATH=/usr/bin:/bin HOME="$RUN/home" JAVA_HOME="$JAVA_HOME" \
    MAVEN_SKIP_RC=1 MAVEN_BASEDIR="$TOOLING" \
    MAVEN_OPTS="-Duser.home=$RUN/home -Djava.io.tmpdir=$RUN/tmp" \
    "$MAVEN_HOME/bin/mvn" -B -C -ntp "$@" \
    -s "$TOOLING/settings.xml" -gs "$TOOLING/settings.xml" \
    -f "$TOOLING/pom.xml" -Dmaven.repo.local="$BASE/m2" -Didp.run.dir="$RUN" \
    org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies \
    -DoutputDirectory="$RUN/lib" -Dmdep.prependGroupId=true
}

smithy() {
  (cd "$RUN/work" && env -i PATH=/usr/bin:/bin HOME="$RUN/home" LANG=en_US.UTF-8 \
    SMITHY_DEPENDENCY_MODE=forbid \
    "$JAVA_HOME/bin/java" -Duser.home="$RUN/home" -Djava.io.tmpdir="$RUN/tmp" \
    -cp "$CP" software.amazon.smithy.cli.SmithyCli "$@")
}

case "${1:-}" in
  resolve | resolve-offline)
    [[ $# -eq 2 ]] || fail "uso: $1 <nova>"
    require_maven
    prepare_base
    new_run "$2"
    if [[ "$1" == resolve ]]; then resolve; else resolve -o; fi
    inventory "$RUN/lib" >"$RUN/jars.sha256"
    [[ -e "$APPROVED" ]] ||
      fail "resolvido, mas não aprovado: revise $RUN/jars.sha256 e copie para $APPROVED"
    compare_inventory
    ;;
  validate)
    [[ $# -eq 2 ]] || fail "uso: validate <resolucao>"
    require_file "$MODEL"
    require_file "$PROTOCOL"
    prepare_base
    scratch_run
    check_jars "$2"
    smithy validate --no-config --discover "$MODEL" "$PROTOCOL"
    ;;
  build)
    [[ $# -eq 3 ]] || fail "uso: build <resolucao> <nova>"
    require_file "$MODEL"
    require_file "$PROTOCOL"
    prepare_base
    new_run "$3"
    check_jars "$2"
    smithy build --config "$TOOLING/smithy-build.json" --discover --output "$RUN/build" \
      "$MODEL" "$PROTOCOL"
    [[ -n "$(find "$RUN/build" -type f -name '*.openapi.json' -size +0)" ]] ||
      fail "build terminou sem OpenAPI"
    [[ -n "$(find "$RUN/build" -type f -path '*/typescript-codegen/package.json' -size +0)" ]] ||
      fail "build terminou sem cliente TypeScript"
    echo "$RUN/build"
    ;;
  diff)
    [[ $# -eq 3 ]] || fail "uso: diff <resolucao> <anterior.smithy>"
    require_file "$MODEL"
    [[ "$3" == *.smithy ]] || fail "a referência deve ser um arquivo .smithy"
    require_file "$3"
    # -ef compara o arquivo em si: pega link simbólico, hard link e caminho alternativo.
    [[ ! "$3" -ef "$MODEL" ]] || fail "a referência é o próprio modelo atual"
    OLD="$(cd "$(dirname "$3")" && pwd -P)/$(basename "$3")"
    prepare_base
    scratch_run
    check_jars "$2"
    # DiffCommand do Smithy 1.73.0 não aceita --discover.
    smithy diff --no-config --old "$OLD" --new "$MODEL"
    ;;
  *)
    fail "comando: resolve | resolve-offline | validate | build | diff"
    ;;
esac
