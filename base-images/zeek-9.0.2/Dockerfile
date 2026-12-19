# Derived base image (#3923): ghcr.io/xore-inc/base-zeek:9.0.2.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
#
# The first FROM is the upstream pin (scripts/base-images.py reads and bumps it).
#
# #4572: python3-git 3.1.44 (Debian, zkg's git dependency) becomes GitPython
# 3.2.1 in /usr/local, which Debian's python puts ahead of dist-packages.
# #4572 (nodejs): zeek and its JavaScript runtime are rebuilt. The
# zeek binary links libnode (its embedded JavaScript runtime, ZeekJS) and Debian
# ships only nodejs 20.19.2 (libnode.so.115), whose findings no package upgrade
# clears and no Debian 20.x update fixes. So the `zeek-build` stage compiles
# Node.js 22.24.0 as a shared libnode (checksum pinned), builds the same zeek
# 9.0.2 release from its release tarball (checksum pinned) with the flags the
# official image uses (docker/Makefile), against that libnode, and the final
# stage replaces /usr/local/zeek with the result, purges Debian's nodejs and
# libnode115, and ships libnode.so.127 in /opt/node/lib (the zeek binary's
# rpath). Everything else (packages, zkg, layout) stays the upstream image's.
# The build takes about an hour on a hosted runner (node is most of it), which
# is why base-images.yml gives the build job a longer timeout. Review trigger: a
# zeek release on a newer libnode, or a Node 22 security release (bump
# NODE_VERSION and NODE_SHA256 from nodejs.org/dist/vX/SHASUMS256.txt).
FROM docker.io/zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366 AS upstream

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:03dcdbd5884394f64fe80fd54aff9ed7687af2a9d3e4ad09a62ff43c5d9a32f5 AS toolchain
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bison ca-certificates cmake cppzmq-dev curl flex g++ gcc git libfl-dev libfl2 \
        libmaxminddb-dev libpcap-dev libssl-dev libz-dev make ninja-build \
        pkg-config python3-dev python3-minimal python3-pip swig xz-utils \
    && rm -rf /var/lib/apt/lists/*

FROM toolchain AS pylib
RUN pip install --break-system-packages --no-cache-dir --no-compile --target /out 'GitPython==3.2.1'

FROM toolchain AS node
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG NODE_VERSION=22.24.0
ARG NODE_SHA256=96126a642227a60dc2c2b30d8ded771141da9e126903618e6ce2a6ac6d452102
RUN curl -fsSL -o /tmp/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}.tar.xz" \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -C /tmp -xJf /tmp/node.tar.xz
WORKDIR /tmp/node-v${NODE_VERSION}
RUN ./configure --ninja --shared --prefix=/opt/node \
    && ninja -C out/Release -j"$(nproc)" \
    && make install

FROM toolchain AS zeek-build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=node /opt/node /opt/node
ARG ZEEK_VERSION=9.0.2
ARG ZEEK_SHA256=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
RUN curl -fsSL -o /tmp/zeek.tgz "https://download.zeek.org/zeek-${ZEEK_VERSION}.tar.gz" \
    && echo "${ZEEK_SHA256}  /tmp/zeek.tgz" | sha256sum -c - \
    && tar -C /tmp -xzf /tmp/zeek.tgz
WORKDIR /tmp/zeek-${ZEEK_VERSION}
ENV CMAKE_PREFIX_PATH=/opt/node \
    LDFLAGS="-Wl,-rpath,/opt/node/lib"
RUN ./configure --build-dir=build --generator=Ninja --build-type=Release \
        --disable-btest-pcaps --disable-broker-tests --disable-cpp-tests \
    && ninja -C build -j"$(nproc)" install

FROM upstream
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y python3-git \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y --auto-remove nodejs libnode115 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=zeek-build /usr/local/zeek /usr/local/zeek
COPY --from=node /opt/node/lib/libnode.so.* /opt/node/lib/
COPY --from=pylib /out /usr/local/lib/python3.13/dist-packages
RUN python3 -c "import git; assert git.__version__ >= '3.2.1', git.__version__; print(git.__version__)" \
    && zkg --version && zeek --version \
    && ldd /usr/local/zeek/bin/zeek | grep -q 'libnode.so.127 => /opt/node/lib' \
    && ! dpkg -s nodejs libnode115 >/dev/null 2>&1 \
    && printf 'zeek.on("zeek_init", () => { console.log("js-ok " + process.version); });\n' >/tmp/t.js \
    && zeek /tmp/t.js | grep -q 'js-ok v22' && rm -f /tmp/t.js
