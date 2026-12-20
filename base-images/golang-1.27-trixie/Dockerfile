# Derived base image (#3923): ghcr.io/xore-inc/base-golang:1.27-trixie.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
