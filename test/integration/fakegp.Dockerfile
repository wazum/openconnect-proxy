# Fake GlobalProtect server from the openconnect test suite: login only, no tunnel.
FROM python:3.15-slim-trixie

ARG OPENCONNECT_VER="9.12"
ARG FAKE_GP_SHA256="b74a24822acc6012de59a81f7c1e7de80ec0efc9a09c54815bc5c3efafe614bc"

RUN pip install --no-cache-dir flask==3.1.3

ADD --checksum=sha256:${FAKE_GP_SHA256} \
    https://gitlab.com/openconnect/openconnect/-/raw/v${OPENCONNECT_VER}/tests/fake-gp-server.py \
    /fake-gp-server.py

ENTRYPOINT ["python", "/fake-gp-server.py"]
