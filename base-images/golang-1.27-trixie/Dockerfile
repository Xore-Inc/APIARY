# Derived base image (#3923): ghcr.io/xore-inc/base-golang:1.27-trixie.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM golang:1.27-trixie@sha256:ca6998586c00a2d9337f4ba25f3548ca39a5973b3f15e3d8353ed46fbb330fa2

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
