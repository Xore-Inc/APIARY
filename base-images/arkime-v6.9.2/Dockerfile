# Derived base image (#3923): ghcr.io/xore-inc/base-arkime:v6.9.2.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
#
# The first FROM is the upstream pin (scripts/base-images.py reads and bumps it).
#
# #4572: three parts of the upstream image only a rebuild clears, so they are
# rebuilt here and arkime itself is kept as shipped:
# - /usr/bin/geoipupdate is built with Go 1.23.3 (54 stdlib findings). Rebuilt
#   from the same module line (v7, what upstream ships) with the current Go.
# - the bundled npm (and its dependencies) is older than its fixed releases.
# - arkime's node_modules pin vulnerable cross-spawn, net-snmp, thrift,
#   basic-ftp, ws and vite. Updated in place (no package.json change, no
#   install scripts), then the loaders arkime needs are required once as a
#   build-time smoke test. tar stays: it belongs to node-gyp (build tool of
#   re2) and its fix is a major release that node-gyp does not accept yet.
FROM ghcr.io/arkime/arkime/arkime:v6.9.2@sha256:8994622b07ba70db426f5405bede0614a54f339117b745e2cd56ac5eeac21b75 AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-trixie@sha256:752e3e7dd4eca3ba719dfe5ca53432572c0db55450121575506812f7ae7ac4de AS geoipupdate
ARG GEOIPUPDATE_VERSION=v7.1.1
ENV CGO_ENABLED=0 GOFLAGS=-trimpath PATH=/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN go install -ldflags "-s -w" "github.com/maxmind/geoipupdate/v7/cmd/geoipupdate@${GEOIPUPDATE_VERSION}"


FROM upstream

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*

COPY --from=geoipupdate /go/bin/geoipupdate /usr/bin/geoipupdate

RUN set -eux; \
    nodebin="$(ls -d /opt/arkime/node-v*-linux-x64/bin)"; \
    export PATH="$nodebin:$PATH" HOME=/tmp; \
    npm install -g npm@latest --no-audit --no-fund; \
    cd /opt/arkime; \
    npm update --no-save --ignore-scripts --omit=dev --no-audit --no-fund brace-expansion picomatch; \
    npm install --no-save --ignore-scripts --omit=dev --no-audit --no-fund \
        cross-spawn@7.1.1 net-snmp@3.29.3 thrift@0.25.0 basic-ftp@6.2.1 ws@5.2.8 vite@8; \
    node -e 'for (const m of ["cross-spawn","net-snmp","thrift","basic-ftp","ws","vite","better-sqlite3","re2","express","@elastic/elasticsearch"]) require.resolve(m, {paths: ["/opt/arkime"]})'; \
    rm -rf /tmp/.npm /root/.npm
