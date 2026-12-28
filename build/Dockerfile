FROM alpine:3.25
LABEL maintainer="Wolfgang Klinger <wolfgang@wazum.com>"
LABEL org.opencontainers.image.description="OpenConnect VPN client with TinyProxy (HTTP) and microsocks (SOCKS5) proxy servers"
LABEL org.opencontainers.image.source="https://github.com/wazum/openconnect-proxy"

RUN apk upgrade --no-cache \
    && apk add --no-cache --virtual .build-deps \
        gcc \
        make \
        musl-dev \
        git \
        openssl-dev \
        python3 \
        py3-pip \
        zlib-dev \
    && apk add --no-cache \
        libcrypto3 \
        libssl3 \
        libstdc++ \
        oath-toolkit-libpskc \
        oath-toolkit-oathtool \
        nettle \
        openconnect \
        tini \
        tinyproxy \
        iptables \
        jq \
    && git clone --depth=1 --branch v1.0.5 https://github.com/rofl0r/microsocks.git /tmp/microsocks \
    && [ "$(git -C /tmp/microsocks rev-parse HEAD)" = "98421a21c4adc4c77c0cf3a5d650cc28ad3e0107" ] \
    && make -C /tmp/microsocks > /tmp/microsocks_build.log 2>&1 \
    && tail -n 10 /tmp/microsocks_build.log \
    && make -C /tmp/microsocks install \
    && rm -rf /tmp/microsocks \
    && python3 -m venv /tmp/venv \
    && source /tmp/venv/bin/activate \
    && pip install --no-cache-dir pyinstaller==6.22.3 \
    && pip install --no-cache-dir "vpn-slice[dnspython,setproctitle] @ git+https://github.com/dlenski/vpn-slice.git@da919cd0e92213613d185c4634c33766eca77a9d" \
    && pyinstaller --onefile /tmp/venv/bin/vpn-slice \
    && mv dist/vpn-slice /usr/local/bin/ \
    && deactivate \
    && rm -rf /tmp/venv \
    && apk del .build-deps \
    && rm -rf /var/cache/apk/* /root/.cache /tmp/* build/ dist/ *.spec

RUN echo -e '#!/bin/sh\n\
[ "$(grep -c "nameserver 127.0.0.11" /etc/resolv.conf)" -eq 0 ] && \
echo "nameserver 127.0.0.11" >> /etc/resolv.conf\n\
exec "$@"' > /usr/local/bin/fix-dns && chmod +x /usr/local/bin/fix-dns

COPY --chmod=755 vpnc-script /etc/vpnc/vpnc-script
COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY --chmod=755 entrypoint.sh /entrypoint.sh
COPY --chmod=755 tunnel-gate.sh /usr/local/bin/tunnel-gate.sh

EXPOSE 8888 8889
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD ["sh", "-c", "ip -o link show dev \"${TUNNEL_GATE_INTERFACE:-tun0}\" 2>/dev/null | grep -Eq '[<,]UP[,>]' && ss -lnt \"sport = :${PROXY_PORT:-8888}\" | grep -q LISTEN && ss -lnt \"sport = :${SOCKS_PORT:-8889}\" | grep -q LISTEN"]
# tini -g signals the whole group; the shell defers its TERM trap behind openconnect.
ENTRYPOINT ["/sbin/tini", "-g", "--", "/usr/local/bin/fix-dns", "/entrypoint.sh"]
