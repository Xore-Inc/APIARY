# Sigma converter / runner image (#4339): pySigma with the Elasticsearch
# backend, pinned by hash. Built on the homeserver by
# scripts/install-upstream-feeds.sh; runs with --network none for conversion
# and on apiary-es-clients for the scheduled run. No rule content or network
# access is baked in: rules come from /var/lib/apiary/rules at run time.
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:90cc3b51ed0f4f19011ceb917f8abbd558f8a4fce54d624144bd2ca10fb2089b
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/sigma \
    && /opt/sigma/bin/pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
RUN useradd --system --uid 10941 --home-dir /nonexistent --shell /usr/sbin/nologin sigma
USER sigma
ENV PATH=/opt/sigma/bin:/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "-I"]
