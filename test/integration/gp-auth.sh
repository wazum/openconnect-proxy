#!/usr/bin/env bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=test/integration/certs.sh
. "$SCRIPT_DIR/certs.sh"
PROJECT="openconnectproxygp"
HOST="vpn.test"
WORK="$(mktemp -d)"

cleanup() {
  docker logs "$PROJECT-server" 2>&1 | tail -30 || true
  docker rm -f "$PROJECT-server" >/dev/null 2>&1 || true
  docker network rm "$PROJECT" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

docker build -q -t "$PROJECT-server" -f "$SCRIPT_DIR/fakegp.Dockerfile" "$SCRIPT_DIR"
docker build -q -t "$PROJECT-probe" -f "$SCRIPT_DIR/probe.Dockerfile" "$SCRIPT_DIR"
docker build -q -t "$PROJECT-auth" "$ROOT/auth"
docker build -q -t "$PROJECT-proxy" "$ROOT/build"

make_test_certs "$WORK" "$HOST"
mkdir "$WORK/auth"
SERVERCERT="pin-sha256:$(
  openssl x509 -in "$WORK/server.crt" -pubkey -noout \
    | openssl pkey -pubin -outform DER \
    | openssl dgst -sha256 -binary \
    | base64
)"

docker network create "$PROJECT" >/dev/null
docker run -d --name "$PROJECT-server" --network "$PROJECT" --network-alias "$HOST" \
  -v "$WORK:/certs:ro" "$PROJECT-server" \
  "$HOST" 443 /certs/server.crt /certs/server.key >/dev/null

configure_server() {
  docker run --rm --network "$PROJECT" -v "$WORK/ca.crt:/ca.crt:ro" "$PROJECT-probe" \
    curl -sf --cacert /ca.crt --max-time 5 "https://$HOST/CONFIGURE" "$@" >/dev/null
}

t=0
until configure_server \
  -d portal_saml=prelogin-cookie -d gateway_saml=prelogin-cookie -d portal_cookie=portal-userauthcookie; do
  t=$((t + 1))
  if [ "$t" -ge 30 ]; then echo "FAIL: fake GlobalProtect server did not start"; exit 1; fi
  sleep 1
done

saml_login() {
  local label="$1" usergroup="$2" output
  docker run --rm --network "$PROJECT" \
    -v "$WORK/ca.crt:/usr/local/share/ca-certificates/test-ca.crt:ro" \
    -v "$WORK/auth:/auth" \
    -e VPN_URL="https://$HOST" -e VPN_USER=alice -e VPN_PASSWORD=secret \
    -e VPN_PROTOCOL=gp -e VPN_AUTH_PROVIDER=generic -e AUTH_TIMEOUT=30 \
    "$PROJECT-auth"

  # --cookieonly: stop after login, the fake server has no tunnel.
  # The cookie file is root-only, so it is read through a container.
  if docker run --rm -v "$WORK/auth:/auth:ro" "$PROJECT-probe" \
      grep -q "\"usergroup\": \"$usergroup\"" /auth/cookie.json \
    && output="$(docker run --rm --network "$PROJECT" \
      -v "$WORK/auth:/auth:ro" \
      -e OPENCONNECT_URL="https://$HOST" -e OPENCONNECT_COOKIE_FILE=/auth/cookie.json \
      -e OPENCONNECT_OPTIONS="--protocol=gp --servercert $SERVERCERT --cookieonly" \
      -e TUNNEL_GATE=0 \
      "$PROJECT-proxy" 2>&1)" && printf '%s' "$output" | grep -q "authcookie="; then
    echo "PASS: $label"
  else
    printf '%s\n' "${output:-}"
    echo "FAIL: $label"
    exit 1
  fi
}

saml_login "openconnect logged in after SAML on the portal" "portal:prelogin-cookie"

configure_server -d gateway_saml=prelogin-cookie
saml_login "openconnect logged in after SAML on the gateway only" "gateway:prelogin-cookie"
