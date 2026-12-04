# Derived base image (#3923): ghcr.io/xore-inc/base-arkime:v6.9.2.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM ghcr.io/arkime/arkime/arkime:v6.9.2@sha256:8994622b07ba70db426f5405bede0614a54f339117b745e2cd56ac5eeac21b75

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
