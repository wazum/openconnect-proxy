#!/usr/bin/env bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=test/integration/certs.sh
. "$SCRIPT_DIR/certs.sh"
IMAGE="openconnectproxyit-auth"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

docker build -q -t "$IMAGE" "$SCRIPT_DIR/../../auth"
make_test_certs "$WORK" localhost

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
