#!/usr/bin/env bash
# Verificação estática de arquitetura (docs/aptidao-clojure.md). Não inicia servidor, banco ou navegador.
set -euo pipefail
cd "$(dirname "$0")/.."
# -A:lint herdaria os :main-opts do alias e sairia 0 sem verificar; por isso só o classpath é reaproveitado.
CP=$(clojure -Spath -M:lint)
exec clojure -Scp "$CP" -M test/architecture/aptidao.clj "$@"
