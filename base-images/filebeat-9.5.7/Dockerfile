# Derived base image (#3923): ghcr.io/xore-inc/base-filebeat:9.5.7.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (curl, glibc, openssl, expat, dbus, sqlite, ...) applied with microdnf;
# - the filebeat binary, which upstream builds with Go 1.26.10, x/net 0.62 and go-jose 4.1.4,
#   is rebuilt from the v9.5.7 tag with the current Go (base-golang) and x/net and go-jose
#   at their fixed releases (-buildvcs=false: the binary then does not carry a +dirty pseudo-version for the beats module), replacing /usr/share/filebeat/filebeat. It is a plain static
#   build (no cgo, -buildvcs=false so the binary does not carry a +dirty pseudo-version of the beats module): every input this repository uses (filestream) and the elasticsearch
#   output are pure Go; the journald input and the cgo-only parts are not in it. The
#   modules, fields.yml and kibana assets of the upstream image are kept as shipped.
# The rebuilt binary is run against a live Elasticsearch (config test, a filestream
# input shipping lines that then show up in the index) before a re-pin merges.
# Review trigger: Filebeat 9.5.8 or later built with a fixed Go.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/beats/filebeat:9.5.7@sha256:6249b9ebe009870253817e73276ada580751aba41844bbb7923f9b764d3e94ad AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
ARG BEATS_VERSION=v9.5.7
ARG BEATS_COMMIT=9455ccba703306aae4ed36b86a03976c963c0186
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN apk add --no-cache git \
    && git clone --depth 1 --branch "${BEATS_VERSION}" https://github.com/elastic/beats /src \
    && test "$(git -C /src rev-parse HEAD)" = "${BEATS_COMMIT}"
WORKDIR /src
RUN go get golang.org/x/net@v0.65.0 github.com/go-jose/go-jose/v4@v4.1.6 \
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
