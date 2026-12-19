# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7 AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

# #4579: the base digest above already carries the Debian security updates
# Aikido flagged (openssl 3.5.10-1~deb13u1, glibc 2.41-12+deb13u6); the upgrade
# also takes the trixie-security fixes the digest has not picked up yet (shadow's
# passwd/login.defs at the time of writing), the #3923 stopgap.
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*

LABEL maintainer="honeypot-stack"
LABEL description="Knowledge-store vault-ingest worker (#1634 stage 2)"

WORKDIR /app

COPY --from=deps /install /usr/local
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin vaultworker \
    && mkdir -p /vault && chown vaultworker:vaultworker /vault

COPY sanitize.py worker.py ./

USER 10002:10002

CMD ["python", "-u", "worker.py"]
