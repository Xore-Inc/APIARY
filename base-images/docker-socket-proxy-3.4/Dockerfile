# Derived base image (#3923): ghcr.io/xore-inc/base-docker-socket-proxy:3.4.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM tecnativa/docker-socket-proxy:3.4@sha256:ce56048233667f37a67c5b5696782b513b14d3af22843db82bec9b2eb810b3c1

RUN apk --no-cache -U upgrade
