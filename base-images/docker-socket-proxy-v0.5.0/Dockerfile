# Derived base image (#3923): ghcr.io/xore-inc/base-docker-socket-proxy:v0.5.0.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM tecnativa/docker-socket-proxy:v0.5.0@sha256:1f5038b54f06c3e18422902cf00ba21803d1c97805aae032e5e6673d532d3459

RUN apk --no-cache -U upgrade
