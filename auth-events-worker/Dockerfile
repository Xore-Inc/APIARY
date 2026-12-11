# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM python:3.15-slim@sha256:63bb298d2b7b88f176f51b5189f54ce6535c997682ea70885d2132f5d473a8a5 AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM python:3.15-slim@sha256:63bb298d2b7b88f176f51b5189f54ce6535c997682ea70885d2132f5d473a8a5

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
