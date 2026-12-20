# Build mushorg/snare from source with a deterministic fictional portal.
#
# Python 3.15 since #3941 B6. Until then this was python:3.11-slim, because
# aiohttp 3.8.6 (a deliberate bump past upstream's 3.7.4) has no wheel past
# cp311 and its Cython C reads CPython internals that 3.12+ restructured.
# The fix is the dependency, not the interpreter: requirements.snare.txt pins
# every runtime package at its newest release (aiohttp 3.14), all of which
# have cp315 wheels or are pure Python, and compatibility_patch.py carries the
# few source changes 3.14+/aiohttp 3.14 need (an explicit event loop, ssl=False
# instead of the removed-in-4 verify_ssl).
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

# #4579: `apt-get -y upgrade` takes the trixie-security fixes the pinned base
# digest has not picked up yet (shadow's passwd/login.defs at the time of
# writing), the #3923 stopgap; the digest itself carries openssl
# 3.5.10-1~deb13u1 and glibc 2.41-12+deb13u6.
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
        git wget libxml2-dev libxslt-dev gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/snare

ARG SNARE_REF=b17fdfe7c2ba3ac540548763d73fc475cfc185c4
RUN git clone https://github.com/mushorg/snare.git . \
 && git checkout "$SNARE_REF" \
 && rm -rf .git

COPY compatibility_patch.py /tmp/snare-compatibility-patch.py
RUN python /tmp/snare-compatibility-patch.py \
 && rm /tmp/snare-compatibility-patch.py

# #4460: requirements.snare.lock is the hash-pinned lock of
# requirements.snare.txt (scripts/python-locks.sh), installed by uv; snare
# itself installs from the checkout with --no-deps. uv is mounted from its
# digest-pinned image for this step only, so it never becomes a layer. pip
# is in the lock because bin/snare imports it; pinning it there replaces the
# old `pip install -U pip` (the base image's pip vendors urllib3 and msgpack
# releases with fixable CVEs).
COPY requirements.snare.lock /tmp/requirements.snare.lock
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    /opt/uv/uv pip install --no-cache --require-hashes --system -r /tmp/requirements.snare.lock \
 && /opt/uv/uv pip install --no-cache --no-deps --system . \
 && rm /tmp/requirements.snare.lock

ARG PAGE_URL=portal.meridian.example
ARG TANNER=tanner
ARG PORT=8080
ENV PAGE_URL=${PAGE_URL} TANNER=${TANNER} PORT=${PORT}

# Emit SNARE's content-addressed page layout without cloning a real company.
COPY persona /tmp/persona
COPY build_persona.py /tmp/build-persona.py
RUN python /tmp/build-persona.py \
 && mkdir -p /opt/snare/pages \
 && cp -a /opt/persona-pages/. /opt/snare/pages/ \
 && rm -rf /tmp/persona /tmp/build-persona.py

COPY entrypoint.sh /usr/local/bin/snare-entry.sh
RUN chmod +x /usr/local/bin/snare-entry.sh

VOLUME ["/opt/snare/pages"]
EXPOSE ${PORT}
CMD ["/usr/local/bin/snare-entry.sh"]
