#!/usr/bin/env bats

setup() {
  load '../test_helper/bats-support/load'
  load '../test_helper/bats-assert/load'

  PROJECT_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  MOCK_DIR="$(mktemp -d)"

  export MOCK_ARGS_FILE="$MOCK_DIR/openconnect_args"
  export MOCK_STDIN_FILE="$MOCK_DIR/openconnect_stdin"

  cat > "$MOCK_DIR/openconnect" << 'MOCK'
#!/bin/sh
echo "$@" > "$MOCK_ARGS_FILE"
if [ -t 0 ]; then
  : > "$MOCK_STDIN_FILE"
else
  cat > "$MOCK_STDIN_FILE"
fi
exit 0
MOCK
  chmod +x "$MOCK_DIR/openconnect"
  export PATH="$MOCK_DIR:$PATH"

  # Extract the run() function from entrypoint.sh, renamed to vpn_run to avoid
  # conflicting with BATS's built-in run command
  eval "$(sed -n '/^run () {/,/^}/p' "$PROJECT_ROOT/build/entrypoint.sh" | sed 's/^run ()/vpn_run()/')"

  export OPENCONNECT_USER="testuser"
  export OPENCONNECT_URL="vpn.example.com"
  unset OPENCONNECT_PASSWORD
  unset OPENCONNECT_MFA_CODE
  unset OPENCONNECT_OPTIONS
  unset OPENCONNECT_COOKIE
  unset OPENCONNECT_COOKIE_FILE
  unset VPN_SPLIT
  unset VPN_ROUTES
  unset OPENCONNECT_TOTP_SECRET
  unset OPENCONNECT_MFA_FROM_TOTP

  export OATHTOOL_COUNTER_FILE="$MOCK_DIR/oathtool_counter"
  echo 0 > "$OATHTOOL_COUNTER_FILE"
  cat > "$MOCK_DIR/oathtool" << 'MOCK'
#!/bin/sh
n=$(cat "$OATHTOOL_COUNTER_FILE")
n=$((n + 1))
echo "$n" > "$OATHTOOL_COUNTER_FILE"
printf '12345%s\n' "$n"
MOCK
  chmod +x "$MOCK_DIR/oathtool"
}

teardown() {
  rm -rf "$MOCK_DIR"
}

# --- Password modes ---

@test "interactive mode when password is not set" {
  run vpn_run
  assert_success
  assert_output --partial "Password not set. Prompting for password..."

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "-u testuser vpn.example.com"
}

@test "password-only mode pipes password via --passwd-on-stdin" {
  export OPENCONNECT_PASSWORD="secret123"

  run vpn_run
  assert_success
  assert_output --partial "Password detected. Starting OpenConnect."

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "-u testuser --passwd-on-stdin vpn.example.com"

  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$stdin_content" "secret123"
}

@test "MFA mode pipes password and MFA code" {
  export OPENCONNECT_PASSWORD="secret123"
  export OPENCONNECT_MFA_CODE="654321"

  run vpn_run
  assert_success
  assert_output --partial "Password and MFA detected."

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "-u testuser --passwd-on-stdin vpn.example.com"

  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  expected="$(printf 'secret123\n654321')"
  assert_equal "$stdin_content" "$expected"
}

# --- TOTP auto-generation ---

@test "TOTP secret generates MFA code automatically" {
  export OPENCONNECT_PASSWORD="secret123"
  export OPENCONNECT_TOTP_SECRET="JBSWY3DPEHPK3PXP"

  run vpn_run
  assert_success
  assert_output --partial "TOTP code generated from secret."
  assert_output --partial "Password and MFA detected."

  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  expected="$(printf 'secret123\n123451')"
  assert_equal "$stdin_content" "$expected"
}

@test "TOTP secret is regenerated on every run" {
  export OPENCONNECT_PASSWORD="secret123"
  export OPENCONNECT_TOTP_SECRET="JBSWY3DPEHPK3PXP"

  # Must invoke vpn_run twice in the SAME shell so that OPENCONNECT_MFA_CODE
  # set/exported by the first call leaks into the second — that mirrors the
  # production retry-loop scenario. Using bats `run` would spawn a fresh
  # subshell and hide the bug.
  vpn_run >/dev/null
  first_stdin="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$first_stdin" "$(printf 'secret123\n123451')"

  vpn_run >/dev/null
  second_stdin="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$second_stdin" "$(printf 'secret123\n123452')"
}

@test "explicit MFA code takes precedence over TOTP secret" {
  export OPENCONNECT_PASSWORD="secret123"
  export OPENCONNECT_MFA_CODE="999999"
  export OPENCONNECT_TOTP_SECRET="JBSWY3DPEHPK3PXP"

  vpn_run >/dev/null
  first_stdin="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$first_stdin" "$(printf 'secret123\n999999')"

  # Reconnect must keep using the explicit code, not regenerate from the secret.
  vpn_run >/dev/null
  second_stdin="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$second_stdin" "$(printf 'secret123\n999999')"
}

# --- Cookie auth ---

@test "cookie mode uses --cookie-on-stdin when OPENCONNECT_COOKIE is set" {
  export OPENCONNECT_COOKIE="webvpn=ABC123DEF456"

  run vpn_run
  assert_success
  assert_output --partial "Cookie/token detected."

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--cookie-on-stdin vpn.example.com"

  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$stdin_content" "webvpn=ABC123DEF456"
}

@test "cookie mode does not pass -u username flag" {
  export OPENCONNECT_COOKIE="webvpn=ABC123DEF456"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  refute_output --partial "-u testuser"
}

@test "cookie mode with custom options passes them through" {
  export OPENCONNECT_COOKIE="webvpn=ABC123DEF456"
  export OPENCONNECT_OPTIONS="--protocol=anyconnect --servercert pin-sha256:abc"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--protocol=anyconnect --servercert pin-sha256:abc --cookie-on-stdin vpn.example.com"
}

@test "cookie file mode reads cookie from JSON file" {
  cookie_file="$MOCK_DIR/cookie.json"
  echo '{"cookie": "webvpn=FROM_FILE_789", "host": "vpn.example.com"}' > "$cookie_file"
  export OPENCONNECT_COOKIE_FILE="$cookie_file"

  run vpn_run
  assert_success
  assert_output --partial "Cookie/token detected."

  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$stdin_content" "webvpn=FROM_FILE_789"
}

@test "cookie file with a usergroup logs in with the SAML result as password" {
  cookie_file="$MOCK_DIR/cookie.json"
  echo '{"cookie": "SAML_RESULT", "user": "alice@example.com", "usergroup": "gateway:prelogin-cookie"}' > "$cookie_file"
  export OPENCONNECT_COOKIE_FILE="$cookie_file"
  export OPENCONNECT_OPTIONS="--protocol=gp"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--os=win --protocol=gp -u alice@example.com --usergroup=gateway:prelogin-cookie --passwd-on-stdin vpn.example.com"
  stdin_content="$(cat "$MOCK_STDIN_FILE")"
  assert_equal "$stdin_content" "SAML_RESULT"
}

@test "a SAML user name from the cookie file is never run as shell code" {
  cookie_file="$MOCK_DIR/cookie.json"
  printf '{"cookie": "SAML_RESULT", "user": "$(touch %s/injected)", "usergroup": "gateway:prelogin-cookie"}' \
    "$MOCK_DIR" > "$cookie_file"
  export OPENCONNECT_COOKIE_FILE="$cookie_file"

  run vpn_run
  assert_success

  assert [ ! -e "$MOCK_DIR/injected" ]
  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--os=win -u \$(touch $MOCK_DIR/injected) --usergroup=gateway:prelogin-cookie --passwd-on-stdin vpn.example.com"
}

@test "cookie file without a cookie falls back to password auth" {
  cookie_file="$MOCK_DIR/cookie.json"
  echo '{"host": "vpn.example.com"}' > "$cookie_file"
  export OPENCONNECT_COOKIE_FILE="$cookie_file"
  export OPENCONNECT_PASSWORD="secret123"

  run vpn_run
  assert_success
  assert_output --partial "Password detected."
}

@test "cookie takes precedence over password auth" {
  export OPENCONNECT_COOKIE="webvpn=PRIORITY"
  export OPENCONNECT_PASSWORD="secret123"

  run vpn_run
  assert_success
  assert_output --partial "Cookie/token detected."
  refute_output --partial "Password detected."
}

@test "cookie file is ignored when file does not exist" {
  export OPENCONNECT_COOKIE_FILE="/nonexistent/cookie.json"
  export OPENCONNECT_PASSWORD="secret123"

  run vpn_run
  assert_success
  assert_output --partial "Password detected."
}

# --- OPENCONNECT_OPTIONS ---

@test "custom options are passed through in password mode" {
  export OPENCONNECT_PASSWORD="secret123"
  export OPENCONNECT_OPTIONS="--authgroup MyGroup --protocol=gp"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--authgroup MyGroup --protocol=gp -u testuser --passwd-on-stdin vpn.example.com"
}

@test "custom options are passed through in interactive mode" {
  export OPENCONNECT_OPTIONS="--servercert pin-sha256:abc123"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--servercert pin-sha256:abc123 -u testuser vpn.example.com"
}

# --- VPN split ---

@test "VPN_SPLIT injects vpn-slice as script option" {
  export OPENCONNECT_PASSWORD="secret123"
  export VPN_SPLIT=1
  export VPN_ROUTES="10.0.0.0/8 172.16.0.0/12"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--script=vpn-slice 10.0.0.0/8 172.16.0.0/12 -u testuser --passwd-on-stdin vpn.example.com"
}

@test "VPN_SPLIT with custom options combines correctly" {
  export OPENCONNECT_PASSWORD="secret123"
  export VPN_SPLIT=1
  export VPN_ROUTES="10.0.0.0/8"
  export OPENCONNECT_OPTIONS="--protocol=anyconnect"

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "--protocol=anyconnect --script=vpn-slice 10.0.0.0/8 -u testuser --passwd-on-stdin vpn.example.com"
}

@test "VPN_SPLIT=0 leaves split routing off" {
  export OPENCONNECT_PASSWORD="secret123"
  export VPN_SPLIT=0

  run vpn_run
  assert_success

  args="$(cat "$MOCK_ARGS_FILE")"
  assert_equal "$args" "-u testuser --passwd-on-stdin vpn.example.com"
}

# --- Configurable ports and delay ---

@test "PROXY_PORT defaults to 8888" {
  run grep 'PROXY_PORT=' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
  assert_output --partial ':-8888'
}

@test "SOCKS_PORT defaults to 8889" {
  run grep 'SOCKS_PORT=' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
  assert_output --partial ':-8889'
}

@test "RECONNECT_DELAY defaults to 60" {
  run grep 'RECONNECT_DELAY=' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
  assert_output --partial ':-60'
}

@test "PROXY_PORT is used in tinyproxy sed and HEALTHCHECK" {
  count="$(grep -c 'PROXY_PORT' "$PROJECT_ROOT/build/entrypoint.sh")"
  [ "$count" -ge 2 ]
}

@test "SOCKS_PORT is used in microsocks startup" {
  run grep 'microsocks.*SOCKS_PORT' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
}

# --- Signal handling ---

@test "entrypoint.sh cleans up on every exit" {
  run grep 'trap cleanup EXIT' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
}

@test "entrypoint.sh converts TERM and INT into clean exits" {
  run grep "trap 'exit 0' TERM INT" "$PROJECT_ROOT/build/entrypoint.sh"
  assert_success
}

@test "cleanup function kills proxy PIDs" {
  run grep -A6 'cleanup()' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_output --partial 'TINYPROXY_PID'
  assert_output --partial 'MICROSOCKS_PID'
}

@test "cleanup preserves the entrypoint exit status" {
  run grep -A30 'cleanup()' "$PROJECT_ROOT/build/entrypoint.sh"
  assert_output --partial 'status=$?'
  assert_output --partial 'exit "$status"'
}
