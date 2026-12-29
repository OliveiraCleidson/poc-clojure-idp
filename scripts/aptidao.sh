#!/usr/bin/env bash
# Verificação estática de arquitetura (docs/aptidao-clojure.md). Não inicia servidor, banco ou navegador.
set -euo pipefail
if [[ "${1:-}" == --contracts ]]; then
  shift
  [[ $# -eq 2 ]] || { echo "uso: bash scripts/aptidao.sh --contracts <referencia.smithy> <nome>" >&2; exit 2; }
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
  exec bash "$ROOT/contracts/tooling/aptidao.sh" "$@"
fi
cd "$(dirname "$0")/.."
# -A:lint herdaria os :main-opts do alias e sairia 0 sem verificar; por isso só o classpath é reaproveitado.
CP=$(clojure -Spath -M:lint)
exec clojure -Scp "$CP" -M test/architecture/aptidao.clj "$@"
