# Derived base image (#3923): ghcr.io/xore-inc/base-oauth2-proxy:v7.15.6.
# oauth2-proxy v7.15.6 is the newest release and its binary is built with Go 1.26.10,
# x/net 0.59 and go-jose 4.1.5, all of which carry fixable findings that no package
# upgrade touches (the image has no package manager). The same release is built
# from its tag here with the current Go (base-golang), x/net and go-jose raised to
# the fixed versions, and the same build flags and version string as upstream's
# Makefile; it replaces /bin/oauth2-proxy in the upstream image. Review trigger: a
# new oauth2-proxy release built with a fixed Go.
FROM quay.io/oauth2-proxy/oauth2-proxy:v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048 AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
ARG OAUTH2_PROXY_VERSION=v7.15.6
RUN apk add --no-cache git \
    && git clone --depth 1 --branch "${OAUTH2_PROXY_VERSION}" https://github.com/oauth2-proxy/oauth2-proxy /src
WORKDIR /src
RUN go get golang.org/x/net@v0.65.0 github.com/go-jose/go-jose/v4@v4.1.6 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags="-X github.com/oauth2-proxy/oauth2-proxy/v7/pkg/version.VERSION=${OAUTH2_PROXY_VERSION}" \
        -o /out/oauth2-proxy github.com/oauth2-proxy/oauth2-proxy/v7 \
    && /out/oauth2-proxy --version

FROM upstream
COPY --from=build --chmod=0755 /out/oauth2-proxy /bin/oauth2-proxy
