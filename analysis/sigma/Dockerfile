# Sigma converter / runner image (#4339): pySigma with the Elasticsearch
# backend, pinned by hash. Built on the homeserver by
# scripts/install-upstream-feeds.sh; runs with --network none for conversion
# and on apiary-es-clients for the scheduled run. No rule content or network
# access is baked in: rules come from /var/lib/apiary/rules at run time.
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:14717c3c047a1716f846a86b4fd9a4ab717fce715dc9dfdebf040017f3d19d2a
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# #4460: uv installs the hash-pinned wheels (requirements.txt is already the
# complete, hash-pinned set, see its header). uv is mounted from its
# digest-pinned image for this step only; its venv has no pip.
COPY requirements.txt /tmp/requirements.txt
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    /opt/uv/uv venv --python /usr/bin/python3 /opt/sigma \
    && /opt/uv/uv pip install --no-cache --no-deps --only-binary :all: --require-hashes \
        --python /opt/sigma/bin/python -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
RUN useradd --system --uid 10941 --home-dir /nonexistent --shell /usr/sbin/nologin sigma
USER sigma
ENV PATH=/opt/sigma/bin:/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "-I"]
