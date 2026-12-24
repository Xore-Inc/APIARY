# github.com/thinkst/canarytokens (self-hosted via the thinkst/canarytokens-docker
# deployment shape) -- #1426: honeytoken platform, vendored rather than
# reimplemented (token generation/validation for ~28 token types, webhook
# alerting, DNS/SMTP/MySQL/etc listener channels is a lot of real logic not
# worth rebuilding). Distributed under a modified GPLv3 (see the vendored
# LICENSE file) -- same internal/private-use posture already taken for
# Dionaea/Beelzebub/HellPot: the added "derivative work" language only
# matters if this code is embedded into a redistributed product, which it
# isn't here.
#
# Pinned to a specific commit (this repo's usual convention) instead of
# upstream's own Dockerfile, which defaults to floating `master`.
# CANARY_PLATFORM_REF is HEAD as of the #1415 epic's integration pass.
#
# Build-time patches (vendor + extend, matching dionaea/log_rotation_patch.py
# and hellpot/router_patch.py):
#   - webhook_ssrf_allowlist_patch.py: advocate's default SSRF protection
#     blocks webhook_url targets on any RFC1918 address, which would
#     silently blackhole every alert to our own adapter (a private-network-only
#     service, see docker-compose.canarytokens.yml). Every token this stack
#     creates sets its own fixed, non-attacker-controlled webhook_url, so
#     the SSRF threat model the check protects against doesn't apply here.
#   - starlette_1_patch.py (#4575): frontend/app.py on FastAPI/Starlette 1.x
#     (root_path= for the removed openapi_prefix=, request-first
#     TemplateResponse).

ARG ARCH=amd64
# the build pins its target platform on purpose (ARCH above)
# hadolint ignore=DL3029
FROM --platform=linux/${ARCH} ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b AS builder
# #4460: uv by digest (was the floating 0.11.24 tag). It stays in the image:
# compose starts frontend and switchboard with `uv run --no-sync`. The
# dependencies come from upstream's own uv.lock (hashes included) through
# `uv sync --frozen` below, which fails instead of re-resolving.
COPY --from=ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 /uv /uvx /usr/local/bin/
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
ENV UV_LINK_MODE=copy
# #5272 / apiary-sensors#8: the services run as 65534, so the Python that uv
# installs must not live in root's home folder.
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python

# #4575: `apt-get -y upgrade` takes the trixie-security fixes the pinned base
# digest has not picked up yet (the #3923 stopgap, as in snare's Dockerfile).
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
        ca-certificates dnsutils gcc iproute2 jq \
        libffi-dev libssl-dev libxml2-dev libxslt-dev \
        libz-dev locales lsof net-tools unzip wget zlib1g && \
    rm -rf /var/lib/apt/lists/*

# The upstream commit (thinkst/canarytokens), a public SHA. Named
# CANARY_PLATFORM_REF since #3941 B6: as CANARYTOKENS_REF the "TOKENS" in the
# name made secret scanners read the SHA as an API key.
ARG CANARY_PLATFORM_REF=61f3e0c7790f08f1be09a947cb0d68e6152cde6a
RUN wget -O archive.zip "https://github.com/thinkst/canarytokens/archive/${CANARY_PLATFORM_REF}.zip" && \
    unzip -q archive.zip && \
    mv /canarytokens-*/* /srv && \
    rm -rf /canarytokens-* archive.zip && \
    echo "${CANARY_PLATFORM_REF}" > /COMMIT_SHA

FROM ghcr.io/xore-inc/base-node:26@sha256:53df2f8b68da04831ad60b70b703d9cd4336181554969238ef76922b71e9b6ed AS frontend-builder
# #3923: the derived node base image ships without npm (npm bundles a tar copy whose
# findings are fixed only in tar 8, which breaks npm). The build fetches npm itself,
# checked against the registry's published integrity, into this stage only: it never
# reaches a scanned or shipped image. Same npm release the node 26 image carried.
ARG NPM_VERSION=11.21.3
ARG NPM_INTEGRITY=sha512-5Cf+jE+XctbhH/zjOOqXC+ity7eec/Tkk4Ql38tf6w+1htp2wYPHmE4c1R1Es3DY227Ac14+SLrlYJwkBicbTg==
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN set -eu; \
    curl -fsSL -o /tmp/npm.tgz "https://registry.npmjs.org/npm/-/npm-${NPM_VERSION}.tgz"; \
    test "sha512-$(openssl dgst -sha512 -binary /tmp/npm.tgz | openssl base64 -A)" = "${NPM_INTEGRITY}"; \
    mkdir -p /usr/local/lib/node_modules/npm; \
    tar -xzf /tmp/npm.tgz -C /usr/local/lib/node_modules/npm --strip-components=1; \
    ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm; \
    rm /tmp/npm.tgz; npm --version
WORKDIR /build
COPY --from=builder /srv/frontend_vue /build/frontend
WORKDIR /build/frontend
RUN npm ci && touch .env && npm run build

FROM builder AS canary-tokens
COPY --from=frontend-builder /build/dist /srv/dist
COPY webhook_ssrf_allowlist_patch.py /srv/apply_patches.py
RUN cd /srv && python3 apply_patches.py && rm apply_patches.py
# #4575: the FastAPI/Starlette releases below drop two call forms app.py uses.
# #4779: DNS-type tokens are minted in the delegated zone and NS answers name its nameserver.
COPY dns_token_zone_patch.py /srv/dns_token_zone_patch.py
RUN cd /srv && python3 dns_token_zone_patch.py && rm dns_token_zone_patch.py
COPY starlette_1_patch.py /srv/starlette_1_patch.py
RUN cd /srv && python3 starlette_1_patch.py && rm starlette_1_patch.py
WORKDIR /srv
# #4575: upstream's uv.lock (the pinned ref and master alike) still carries
# Starlette 0.50.0 (critical AIKIDO-2026-10923 plus three high CVEs), FastAPI
# 0.125.0, dnspython 2.7.0, Twisted 26.4.0, pyOpenSSL 26.4.0, requests 2.32.4
# and asgiref 3.8.1, all with fixed releases. Re-lock exactly those packages
# (plus coverage, which the runtime venv does contain, the packaging tools and
# the dev-only packages the lock names with advisories, so the lock itself
# scans clean) to their newest releases that fit
# upstream's own constraints, as a recorded deviation until upstream moves;
# `uv sync --locked` then installs that lock without re-resolving.
# #5247: cryptography with msal (1.40.0 is the first that takes 51), and pydantic,
# whose exact `==2.13.4` in upstream's pyproject.toml is raised first. The build
# fails if upstream has moved that line.
# `uv cache clean` drops the copy of every wheel that UV_LINK_MODE=copy left in
# /root/.cache/uv: it is not used at runtime and doubled every scanner finding.
RUN grep -qF '"pydantic[email]==2.13.4"' pyproject.toml \
 && sed -i 's/"pydantic\[email\]==2\.13\.4"/"pydantic[email]==2.14.4"/' pyproject.toml \
 && uv lock \
      --upgrade-package pydantic --upgrade-package pydantic-core \
      --upgrade-package cryptography --upgrade-package msal \
      --upgrade-package starlette --upgrade-package fastapi \
      --upgrade-package dnspython --upgrade-package twisted \
      --upgrade-package pyopenssl --upgrade-package requests \
      --upgrade-package asgiref --upgrade-package platformdirs \
      --upgrade-package setuptools --upgrade-package wheel \
      --upgrade-package coverage --upgrade-package filelock \
      --upgrade-package pypdf --upgrade-package virtualenv \
      --upgrade-package linkify-it-py --upgrade-package markdown-it-py \
      --upgrade-package pyngrok \
 && uv sync --no-default-groups --locked \
 && uv cache clean

# /logs is a bind-mount point for the adapter's own output, not written to
# by canarytokens itself (frontend/switchboard log to stdout/stderr, picked
# up via docker's own json-file logging driver -- operator-facing only,
# not shipped to Elasticsearch, since the actual token-fired events arrive
# via the webhook adapter, not these process logs).
#
# Runs as 65534 (nobody) without capabilities (apiary-sensors#8). The listeners
# use ports above 1023 inside the container; the only paths written are /uploads
# (volume owned by 65534), /logs (bind mount owned by 65534) and /tmp (the stack
# sets HOME=/tmp for uv's cache and puts switchboard.pid there). The program
# folder stays root's, read-only for the service.
RUN mkdir -p /uploads && chown 65534:65534 /uploads

EXPOSE 8082 8083
# docker-compose.canarytokens.yml overrides `command:` per-service (frontend
# vs switchboard), matching upstream's own canarytokens-docker shape exactly.
USER 65534:65534
CMD ["echo", "specify a command: in docker-compose.canarytokens.yml (frontend or switchboard)"]
