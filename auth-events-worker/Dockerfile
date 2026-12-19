# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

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
LABEL description="Keycloak/gateway authentication-failure telemetry worker (#1066)"

WORKDIR /app

COPY --from=deps /install /usr/local

COPY worker.py .

# Fixed, known UID *and* GID (not auto-assigned) so the secrets bind
# mount's ownership can actually be set to match ahead of time -- same
# reasoning as vps/secrets/oidc/*'s "chown root:65532" convention
# (docs/KEYCLOAK-OPERATIONS.md), a different fixed GID here since this is
# an unrelated worker, not oauth2-proxy. `useradd -u 10101` alone auto-picks
# an unrelated GID (999, confirmed live) for the new user's own group --
# groupadd first, then useradd -g, is required to actually get GID 10101.
RUN groupadd -r -g 10101 authevents && useradd -r -u 10101 -g 10101 -s /bin/false authevents
USER authevents

CMD ["python", "-u", "worker.py"]
