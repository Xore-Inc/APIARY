# Derived base image (#3923): ghcr.io/xore-inc/base-docker:29.10.2-dind.
# docker:29.10.2-dind with the Alpine fixes applied (busybox, shadow) and the Go
# binaries that carry fixable findings rebuilt from their release tags with the
# current Go and x/net 0.65.0 (upstream ships x/net 0.55 to 0.62 and, for buildx
# and compose, Go 1.27.4): runc v1.5.3, containerd's containerd-shim-runc-v2 and
# ctr v2.4.3 (the tags upstream's image reports), docker-buildx v0.39.1 (also
# moby/go-archive 0.3.0) and docker-compose v5.8.1. dockerd, docker, docker-proxy
# and docker-init are left as shipped: they scan clean. The binaries replace the
# upstream ones at the same paths; nothing else changes (entrypoint, dind script,
# modprobe wrapper). The image is run as a nested daemon and a container is started
# in it before a re-pin merges. Review trigger: a docker:29.10.x-dind that scans clean.
# See docs/CI-CD.md, "Derived base images".
FROM docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c AS upstream

FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN apk add --no-cache git make bash gcc musl-dev linux-headers libseccomp-dev libseccomp-static
ARG NET=v0.65.0

RUN git clone --depth 1 --branch v1.5.3 https://github.com/opencontainers/runc /src/runc
WORKDIR /src/runc
RUN go get golang.org/x/net@${NET} && go mod tidy && go mod vendor \
    && CGO_ENABLED=1 make static BUILDTAGS="seccomp urfave_cli_no_docs netgo osusergo" EXTRA_LDFLAGS="-w" \
    && ./runc --version | head -1

RUN git clone --depth 1 --branch v2.4.3 https://github.com/containerd/containerd /src/containerd
WORKDIR /src/containerd
RUN go get golang.org/x/net@${NET} && go mod tidy && go mod vendor \
    && mkdir -p /out \
    && go build -mod=vendor -ldflags "-s -w -X github.com/containerd/containerd/v2/version.Version=v2.4.3" -o /out/containerd-shim-runc-v2 ./cmd/containerd-shim-runc-v2 \
    && go build -mod=vendor -ldflags "-s -w -X github.com/containerd/containerd/v2/version.Version=v2.4.3" -o /out/ctr ./cmd/ctr

RUN git clone --depth 1 --branch v0.39.1 https://github.com/docker/buildx /src/buildx
WORKDIR /src/buildx
RUN go get golang.org/x/net@${NET} github.com/moby/go-archive@v0.3.0 && go mod tidy && go mod vendor \
    && go build -mod=vendor -ldflags "-s -w -X github.com/docker/buildx/version.Version=v0.39.1" -o /out/docker-buildx ./cmd/buildx

RUN git clone --depth 1 --branch v5.8.1 https://github.com/docker/compose /src/compose
WORKDIR /src/compose
RUN go get golang.org/x/net@${NET} && go mod tidy && go mod vendor \
    && go build -mod=vendor -ldflags "-s -w -X github.com/docker/compose/v5/internal.Version=v5.8.1" -o /out/docker-compose ./cmd

FROM upstream
RUN apk --no-cache -U upgrade
COPY --from=build --chmod=0755 /src/runc/runc /usr/local/bin/runc
COPY --from=build --chmod=0755 /out/containerd-shim-runc-v2 /out/ctr /usr/local/bin/
COPY --from=build --chmod=0755 /out/docker-buildx /out/docker-compose /usr/local/libexec/docker/cli-plugins/
RUN runc --version | head -1 && ctr --version && docker buildx version && docker compose version
