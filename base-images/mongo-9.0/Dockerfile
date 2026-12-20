# Derived base image (#3923): ghcr.io/xore-inc/base-mongo:9.0.
# The upstream image below with the Ubuntu fixes applied at build time, plus the
# four parts upstream ships that a package upgrade does not touch:
# - gosu is built with Go 1.24.6: rebuilt from source with the current Go
#   (base-golang), same version and `go install` path as the upstream Dockerfile.
# - /js-yaml.js and /opt/js-yaml (js-yaml 3.13.1, used by docker-entrypoint.sh
#   to read a YAML --config): the same major, js-yaml 3.15.3, fetched from the npm
#   registry and checked against its published sha512.
# - the mongodb-database-tools package (the mongodb-org and mongodb-org-tools
#   metapackages that pull it in are purged with it; the server, shell and mongosh
#   packages stay) (mongodump, mongorestore, ... : Go binaries
#   with old x/net and compress). Nothing in this repository runs them (CAPE only
#   needs mongod and the mongosh health check), so the package is removed.
# - /usr/bin/pebble, which the Ubuntu 26.04 base ships (a Go binary no package owns,
#   built with an old Go; the gate flags its stdlib). Nothing in a mongo image
#   starts it, so it is removed, as in the dotnet resolute definitions.
# mongod, mongosh and the entrypoint are unchanged. Review trigger: a mongo 9.0
# release that ships these parts fixed. See docs/CI-CD.md, "Derived base images".
FROM mongo:9.0@sha256:798193aa1672bb8afd04afd2d1cca5db88e9f2f4a269215e984fbb9ecebcdee5 AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS tools
ARG GOSU_VERSION=1.20
ARG JS_YAML_VERSION=3.15.3
ARG JS_YAML_SHA512=42c3dd0515ae222456cbd8a0f908d910a6834dcf3d175abc7ef7e24f664a3c49b48996c8c6c2f7cde8af150634ab218d21aaed6c5cf65049bc44680c53999505
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go install -ldflags "-s -w" "github.com/tianon/gosu@${GOSU_VERSION}" \
    && /go/bin/gosu --version
RUN wget -q -O /tmp/js-yaml.tgz "https://registry.npmjs.org/js-yaml/-/js-yaml-${JS_YAML_VERSION}.tgz" \
    && echo "${JS_YAML_SHA512}  /tmp/js-yaml.tgz" >/tmp/js-yaml.sha512 \
    && sha512sum -c /tmp/js-yaml.sha512 \
    && mkdir -p /out/opt/js-yaml \
    && tar -xzf /tmp/js-yaml.tgz -C /out/opt/js-yaml --strip-components=1 \
    && test -f /out/opt/js-yaml/dist/js-yaml.js

FROM upstream
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && dpkg --purge mongodb-org mongodb-org-tools mongodb-database-tools \
    && rm -rf /var/lib/apt/lists/* /opt/js-yaml /usr/bin/pebble /var/lib/pebble
COPY --from=tools /go/bin/gosu /usr/local/bin/gosu
COPY --from=tools /out/opt/js-yaml /opt/js-yaml
RUN test -s /js-yaml.js \
    && chmod 0755 /usr/local/bin/gosu \
    && gosu nobody true \
    && mongod --version | head -1 \
    && mongosh --version
