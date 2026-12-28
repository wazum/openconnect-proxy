#!/bin/sh
# Install custom CA certificates if any were mounted, then run the auth script.
if [ -n "$(ls -A /usr/local/share/ca-certificates/ 2>/dev/null)" ]; then
    update-ca-certificates 2>/dev/null
    # Also set the env var so Python/Playwright pick up the system store
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
    export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt

    # Chromium ignores the system store; it trusts CAs from this NSS database.
    nssdb="sql:$HOME/.pki/nssdb"
    mkdir -p "$HOME/.pki/nssdb"
    certutil -d "$nssdb" -N --empty-password
    for certificate in /usr/local/share/ca-certificates/*.crt; do
        certutil -d "$nssdb" -A -t "C,," -n "$(basename "$certificate")" -i "$certificate"
    done
fi
exec python /app/saml-auth.py "$@"
