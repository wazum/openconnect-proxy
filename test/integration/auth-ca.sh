#!/usr/bin/env bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
IMAGE="openconnectproxyit-auth"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

docker build -q -t "$IMAGE" "$SCRIPT_DIR/../../auth"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Test Private CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout "$WORK/server.key" -out "$WORK/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$WORK/server.ext"
openssl x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
  -CAcreateserial -days 2 -extfile "$WORK/server.ext" -out "$WORK/server.crt" 2>/dev/null
chmod 644 "$WORK"/server.*

# probe.py replaces saml-auth.py so the real entrypoint runs first.
if docker run --rm \
  -v "$WORK/ca.crt:/usr/local/share/ca-certificates/corporate-ca.crt:ro" \
  -v "$WORK:/certs:ro" \
  -v "$SCRIPT_DIR/auth-ca/probe.py:/app/saml-auth.py:ro" \
  "$IMAGE"; then
  echo "PASS: Chromium trusts a mounted CA certificate"
else
  echo "FAIL: Chromium rejects a mounted CA certificate"
  exit 1
fi
