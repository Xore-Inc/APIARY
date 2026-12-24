# Derived base image (#3923): ghcr.io/xore-inc/base-arkime:v6.9.3.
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
# - the bundled npm carries tar 7 (22 findings, fix is tar 8, which npm does not
#   accept) and nothing at runtime uses npm: it is used once here, then removed.
# - arkime's node_modules pin vulnerable cross-spawn (v6.9.3 ships 7.1.2, kept), net-snmp, thrift,
#   basic-ftp, ws, vite, axios and undici (#5261). Updated in place (no package.json change, no
#   install scripts), then the loaders arkime needs are required once as a
#   build-time smoke test. get-uri's private basic-ftp 5 copy is removed so it
#   resolves the top-level 6.2.6 (ftp:// fetches only). node-gyp and its tar (build tool of re2, whose binary is
#   already built) are removed with npm.
FROM ghcr.io/arkime/arkime/arkime:v6.9.3@sha256:bb3b51700c62c372e1b59e849be3f2a8e9dd3fc7a0943aee29d1724a64590b3e AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-trixie@sha256:b39d86163150719970886801de13655eb91c37706ae417f7c9b84e49c9ef1792 AS geoipupdate
ARG GEOIPUPDATE_VERSION=v7.1.1
ENV CGO_ENABLED=0 GOFLAGS=-trimpath PATH=/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN go install -ldflags "-s -w" "github.com/maxmind/geoipupdate/v7/cmd/geoipupdate@${GEOIPUPDATE_VERSION}"


FROM upstream

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*

COPY --from=geoipupdate /go/bin/geoipupdate /usr/bin/geoipupdate

RUN set -eux; \
    nodedir="$(ls -d /opt/arkime/node-v*-linux-x64)"; \
    export PATH="$nodedir/bin:$PATH" HOME=/tmp; \
    cd /opt/arkime; \
    npm update --no-save --ignore-scripts --omit=dev --no-audit --no-fund brace-expansion picomatch basic-ftp; \
    npm install --no-save --ignore-scripts --omit=dev --no-audit --no-fund \
        cross-spawn@7.1.2 net-snmp@3.29.3 thrift@0.25.0 basic-ftp@6.2.6 ws@5.2.8 vite@8 \
        axios@1.22.0 undici@8.14.1; \
    node -e 'for (const m of ["cross-spawn","net-snmp","thrift","basic-ftp","ws","vite","axios","undici","better-sqlite3","re2","express","@elastic/elasticsearch"]) require.resolve(m, {paths: ["/opt/arkime"]}); require("/opt/arkime/node_modules/re2"); require("/opt/arkime/node_modules/better-sqlite3")'; \
    rm -rf /opt/arkime/node_modules/get-uri/node_modules/basic-ftp \
        /opt/arkime/node_modules/node-gyp /opt/arkime/node_modules/tar \
        "$nodedir/lib/node_modules/npm" "$nodedir/lib/node_modules/corepack" \
        "$nodedir/bin/npm" "$nodedir/bin/npx" "$nodedir/bin/corepack" /tmp/.npm /root/.npm

# Never as root (#5272): the stack runs capture and viewer as this user too.
USER nobody:daemon
