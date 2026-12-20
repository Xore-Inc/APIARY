# Derived base image (#3923): ghcr.io/xore-inc/base-filebeat:9.6.0.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (curl, glibc, openssl, expat, dbus, sqlite, ...) applied with microdnf;
# - the filebeat binary, which upstream builds with Go 1.27.4 and x/net 0.63,
#   is rebuilt from the v9.6.0 tag with the current Go (base-golang) and x/net
#   at its fixed release (-buildvcs=false: the binary then does not carry a +dirty pseudo-version for the beats module), replacing /usr/share/filebeat/filebeat. It is a plain static
#   build (no cgo, -buildvcs=false so the binary does not carry a +dirty pseudo-version of the beats module): every input this repository uses (filestream) and the elasticsearch
#   output are pure Go; the journald input and the cgo-only parts are not in it. The
#   modules, fields.yml and kibana assets of the upstream image are kept as shipped.
# The rebuilt binary is run against a live Elasticsearch (config test, a filestream
# input shipping lines that then show up in the index) before a re-pin merges.
# Review trigger: Filebeat 9.6.1 or later built with a fixed Go.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/beats/filebeat:9.6.0@sha256:b7b0986a3f50ad0973e7ddf5bb2ecf05d833530b12ed0580266dc07798af4b86 AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
ARG BEATS_VERSION=v9.6.0
ARG BEATS_COMMIT=65c673ed2474c0d30a862712d7d5289c0f169e9a
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN apk add --no-cache git \
    && git clone --depth 1 --branch "${BEATS_VERSION}" https://github.com/elastic/beats /src \
    && test "$(git -C /src rev-parse HEAD)" = "${BEATS_COMMIT}"
WORKDIR /src
RUN go get golang.org/x/net@v0.65.0 \
    && go build -buildvcs=false -ldflags "-s -w \
        -X github.com/elastic/beats/v7/libbeat/version.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
        -X github.com/elastic/beats/v7/libbeat/version.commit=${BEATS_COMMIT}" \
        -o /out/filebeat ./filebeat \
    && /out/filebeat version

FROM upstream
USER root
RUN microdnf -y upgrade && microdnf clean all
COPY --from=build --chown=root:root --chmod=0755 /out/filebeat /usr/share/filebeat/filebeat
USER 1000:0
