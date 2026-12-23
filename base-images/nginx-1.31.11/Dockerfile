# Derived base image (#3923): ghcr.io/xore-inc/base-nginx:1.31.11-alpine-slim.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
# It runs as the image's own user nginx (101), not as root: a consumer listens
# above port 1024 and brings a configuration that writes only to /tmp.
FROM nginx:1.31.11-alpine-slim@sha256:16e1ee2677b0d3bd86f318c5d92e53e77fd84ee60a51313f712b805367059865

RUN apk --no-cache -U upgrade

USER 101:101
