# Derived base image (#3923): ghcr.io/xore-inc/base-zeek:9.0.2.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
#
# The first FROM is the upstream pin (scripts/base-images.py reads and bumps it).
#
# #4572: python3-git 3.1.44 (Debian, zkg's git dependency) becomes GitPython
# 3.2.1 in /usr/local, which Debian's python puts ahead of dist-packages;
# zeek and zkg are kept as shipped.
# nodejs stays at Debian's 20.19.2: the zeek binary links libnode.so.115 (its
# embedded JavaScript runtime), so the node packages cannot be swapped for
# Node 22 without rebuilding zeek itself against it. Debian ships no newer 20.x.
FROM docker.io/zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366 AS upstream

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:03dcdbd5884394f64fe80fd54aff9ed7687af2a9d3e4ad09a62ff43c5d9a32f5 AS pylib
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-pip \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --break-system-packages --no-cache-dir --no-compile --target /out 'GitPython==3.2.1'

FROM upstream

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y python3-git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=pylib /out /usr/local/lib/python3.13/dist-packages
RUN python3 -c "import git; assert git.__version__ >= '3.2.1', git.__version__; print(git.__version__)" && zkg --version && zeek --version
