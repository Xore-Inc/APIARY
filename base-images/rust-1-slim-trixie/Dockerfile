# Derived base image (#3923): ghcr.io/xore-inc/base-rust:1-slim-trixie.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM rust:1-slim-trixie@sha256:996ea1f6b13cbc7c6af06cca5e109a178aadc9717bfcd58ca64240f9bbc15e7c

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
