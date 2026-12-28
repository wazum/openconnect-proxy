FROM python:3.15-slim-trixie

COPY requirements.txt /app/requirements.txt
# Playwright's bundled node needs libatomic on arm64, which the slim image lacks.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# To trust a corporate CA, mount it at runtime:
#   -v ./my-ca.crt:/usr/local/share/ca-certificates/my-ca.crt:ro
# The entrypoint will run update-ca-certificates automatically.
COPY entrypoint.sh /app/entrypoint.sh
COPY saml-auth.py /app/saml-auth.py
COPY providers/ /app/providers/

WORKDIR /app
ENTRYPOINT ["/app/entrypoint.sh"]
