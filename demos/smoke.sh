#!/usr/bin/env bash
# Da raiz do IdP, L aponta ao modificador de loopback da prova da SDK.
set -eu
umask 077
test -f "$L/classes/META-INF/services/org.testcontainers.core.CreateContainerCmdModifier"
test -d demos/node_modules/@poc-idp/admin-client
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export TLS_KEY="$dir/key.pem" TLS_CERT="$dir/cert.pem" DEMO_STORE="$dir/idp.p12"
export NODE_EXTRA_CA_CERTS="$TLS_CERT"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout "$TLS_KEY" -out "$TLS_CERT" 2>"$dir/generation.log"
openssl pkcs12 -export -out "$DEMO_STORE" -inkey "$TLS_KEY" -in "$TLS_CERT" -passout pass:synthetic
JAVA_OPTS=-Djava.net.preferIPv4Stack=true clojure -Sdeps "{:deps {janela/loopback {:local/root \"$L\"}}}" \
  -M:test-integration --demo-tests
