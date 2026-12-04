# Derived base image (#3923): ghcr.io/xore-inc/base-rust:1-trixie.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM rust:1-trixie@sha256:a089a104fd16213868771886c1975112d67643045402da01cdce676090f1bd44

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
