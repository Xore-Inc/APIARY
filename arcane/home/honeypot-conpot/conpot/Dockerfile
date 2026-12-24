# #4119: our own image, replacing dtagdevsec/conpot (T-Pot's base carried 8
# fixable HIGH findings -- libexpat and pyasn1 -- with no exemption route
# left once 24.04.2 dropped the one 24.04.1 had). Built from
# github.com/mushorg/conpot's own source at the v1.0.0 tag (c9245e6, "final
# step of the toml migration") instead, on python:3.15-slim: the gate scans
# this image, not T-Pot's.
#
# CONPOT_REF pinned the same way beelzebub/Dockerfile pins BEELZEBUB_REF:
# building an unpinned main would change behavior whenever this image
# happens to rebuild, and main has already drifted 44 commits past v1.0.0
# (#671, #672, #677, #679, #690 SECURITY.md, #696, #700, #702 as of
# 2026-12-02) -- real fixes, but not what Xore's decision named, and not
# this build's job to chase unreviewed.
#
# uv pip install --override overrides.txt (#4119 B6 analysis, 2026-12-01):
# conpot's own pyproject.toml pins pyasn1==0.6.4 and aiohttp==3.14.3 exactly,
# both one patch release behind a fixable-HIGH-clearing release that exists
# today (0.6.5, 3.14.5 -- confirmed newest via `pip index versions`, no
# newer release of either exists). `uv pip install .` alone takes the
# pyproject pin over anything already on the interpreter; --override is the
# one install-time lever that wins over an exact a==b dependency pin without
# patching pyproject.toml itself.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        libffi-dev \
        libssl-dev \
        libxml2-dev \
        libxslt1-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv==0.13.10

ARG CONPOT_REF=c9245e6cb0fe7166298068dc983f273ad282f0de
WORKDIR /build
RUN git clone https://github.com/mushorg/conpot /build \
 && git checkout "$CONPOT_REF"

COPY overrides.txt /tmp/overrides.txt
RUN uv pip install --system --override /tmp/overrides.txt /build \
    && rm -rf /root/.cache

# Every patch targets the INSTALLED package at
# /usr/local/lib/python3.15/site-packages/conpot (this repo's own base,
# not a hard-coded path borrowed from the git checkout) -- one COPY + RUN
# per script, each individually verifiable and individually removed, same
# convention the pre-#4119 Dockerfile used.
COPY cli_patch.py /tmp/cli_patch.py
RUN python3 /tmp/cli_patch.py && rm /tmp/cli_patch.py

COPY persona_patch.py /tmp/persona_patch.py
RUN python3 /tmp/persona_patch.py && rm /tmp/persona_patch.py

# proxy_patch.py targets conpot/utils/asyncio_serve.py specifically (#2883,
# the one patch with no conpot issue number of its own).
COPY proxy_patch.py /tmp/proxy_patch.py
RUN python3 /tmp/proxy_patch.py && rm /tmp/proxy_patch.py

# conn_limit_patch.py bounds threads, per-source connections and connection
# age in the same accept loop; it needs proxy_patch.py applied first.
COPY conn_limit_patch.py /tmp/conn_limit_patch.py
RUN python3 /tmp/conn_limit_patch.py && rm /tmp/conn_limit_patch.py

COPY s7comm_patch.py /tmp/s7comm_patch.py
RUN python3 /tmp/s7comm_patch.py && rm /tmp/s7comm_patch.py

COPY guardian_ast_patch.py /tmp/guardian_ast_patch.py
RUN python3 /tmp/guardian_ast_patch.py && rm /tmp/guardian_ast_patch.py

COPY ipmi_patch.py /tmp/ipmi_patch.py
RUN python3 /tmp/ipmi_patch.py && rm /tmp/ipmi_patch.py

COPY udp_session_patch.py /tmp/udp_session_patch.py
RUN python3 /tmp/udp_session_patch.py && rm /tmp/udp_session_patch.py

COPY json_log_rotation_patch.py /tmp/json_log_rotation_patch.py
RUN python3 /tmp/json_log_rotation_patch.py && rm /tmp/json_log_rotation_patch.py

COPY healthcheck.py /usr/local/bin/conpot-healthcheck.py
RUN chmod 755 /usr/local/bin/conpot-healthcheck.py

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b

# apt-get upgrade (not just install): trivy flagged libzstd1 HIGH
# (CVE-2026-124851) in this base's own Debian package set, fixed in a point
# release the base image's pin predates.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        libxml2 \
        libxslt1.1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 2000 conpot \
    && useradd -u 2000 -g 2000 -M -s /usr/sbin/nologin conpot

COPY --from=build /usr/local/lib/python3.15/site-packages /usr/local/lib/python3.15/site-packages
COPY --from=build /usr/local/bin/conpot /usr/local/bin/conpot
COPY --from=build /usr/local/bin/conpot-healthcheck.py /usr/local/bin/conpot-healthcheck.py
# The stacks' command: lines exec /usr/bin/conpot (T-Pot's own install
# path, unchanged since #2619) -- kept as a symlink so none of the 5
# sensor-conpot-* stacks or the main honeypot-conpot compose service need
# their command: line edited.
RUN ln -s /usr/local/bin/conpot /usr/bin/conpot

# pip is never run in this image (uv did the install, in the build stage) --
# only carried over as part of /usr/local/lib/python3.15/site-packages
# above. Its own vendored bundle (pip/_vendor/*, and a source snapshot
# under its licenses/ dir) ships older msgpack/urllib3/setuptools than the
# real installs above and is what trivy's python-pkg scan actually flags
# (confirmed: importlib.metadata reports the current, clean versions for
# all three; the flagged paths are all under site-packages/pip*). Dropping
# the unused package removes the false target instead of chasing pip's own
# release cadence for code this image never executes.
RUN rm -rf /usr/local/lib/python3.15/site-packages/pip \
           /usr/local/lib/python3.15/site-packages/pip-*.dist-info

COPY conpot.cfg /etc/conpot/conpot.cfg

# #4797: python:3.15-slim brings Debian's setuid/setgid set (chage chfn chsh
# expiry gpasswd mount newgrp passwd su umount). conpot runs as uid 2000 and
# never execs any of them, so the bits only matter as an escalation path. The
# swarm sensor gate (#3593) wants none in the image, independent of the
# host's daemon-wide no-new-privileges. Strip them and fail the build if any
# survive (a later base or package could add new ones).
RUN find / -xdev -type f -perm /6000 -exec chmod a-s,g-s {} + \
    && test -z "$(find / -xdev -type f -perm /6000)"

USER conpot

ENTRYPOINT []
