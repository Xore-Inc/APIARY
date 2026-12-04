# Derived base image (#3923): ghcr.io/xore-inc/base-postgres:18.7-bookworm.
# The upstream image below with every Debian fix applied at build time and
# gosu rebuilt from source: the upstream image ships a gosu binary built with
# go1.24.6, whose standard library carries 26 fixable findings that no package
# upgrade touches. gosu 1.20 is built here with the current Go toolchain
# (base-golang), the same version and the same `go install` path the upstream
# Dockerfile uses, so entrypoint and behaviour are unchanged.
#
# Same Debian release as upstream (bookworm) on purpose: the Keycloak database
# lives in a volume, and a glibc major change would invalidate its text-index
# collation. The major version stays 18 (Keycloak stays on 18).
#
# The first FROM is the upstream image (base-images.py reads it as the pinned
# upstream); the build stage comes after it, the final stage reuses `upstream`.
FROM postgres:18.7-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35 AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:094c4082ee5002758fad019c7ea937cabed130bdc8e77997896f693be234fef4 AS gosu
ARG GOSU_VERSION=1.20
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go install -ldflags "-s -w" "github.com/tianon/gosu@${GOSU_VERSION}" \
    && /go/bin/gosu --version

FROM upstream
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
COPY --from=gosu /go/bin/gosu /usr/local/bin/gosu
RUN chmod 0755 /usr/local/bin/gosu && gosu nobody true
