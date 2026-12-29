#!/usr/bin/env bash
# Emite o manifesto da árvore sem depender de Git ou de uma execução anterior.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

{
  printf '%s\n' Dockerfile README.md deps.edn docker/entrypoint.sh test/e2e/deadline.pl test/e2e/pty_cli.py
  find src resources test/fixtures -type f
  find docs -path docs/reviews -prune -o -type f -name '*.md' ! -name 'revisao-*.md' -print
  find scripts -type f -name '*.sh'
  find test/architecture test/poc_idp -type f -name '*.clj'
  find test/http -type f -name '*.py'
} | sort | while IFS= read -r file; do
  printf '%s\0' "$file"
done | xargs -0 shasum -a 256
