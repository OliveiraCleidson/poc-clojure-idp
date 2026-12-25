#!/bin/sh
set -eu
cp -R /opt/poc-idp/. /tmp/poc-idp-runtime/
mkdir -p /tmp/poc-idp-runtime/home
cp -R /home/idp/.m2 /tmp/poc-idp-runtime/home/
export HOME=/tmp/poc-idp-runtime/home
export CLJ_CONFIG="$HOME/.clojure"
cd /tmp/poc-idp-runtime
exec clojure -J-Djna.boot.library.path=/opt/poc-idp/native/jna \
  -J-Djna.library.path=/opt/poc-idp/native/argon2 -M -m poc-idp.cli "$@"
