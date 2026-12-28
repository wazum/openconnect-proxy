FROM python:3.15-slim-trixie

COPY requirements.txt /app/requirements.txt
# libatomic1: needed by Playwright's bundled node on arm64.
# libnss3-tools: certutil, for adding mounted CAs to Chromium's store.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 libnss3-tools \
    && pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# To trust a corporate CA, mount it at runtime:
#   -v ./my-ca.crt:/usr/local/share/ca-certificates/my-ca.crt:ro
# The entrypoint adds it to the system store and to Chromium's.
COPY entrypoint.sh /app/entrypoint.sh
COPY saml-auth.py /app/saml-auth.py
COPY providers/ /app/providers/

WORKDIR /app
ENTRYPOINT ["/app/entrypoint.sh"]
