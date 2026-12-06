# Derived base image (#3923): ghcr.io/xore-inc/base-docker-socket-proxy:3.4.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM tecnativa/docker-socket-proxy:3.4@sha256:176254e4ac5b6d95baa498748b832b7473708154724c5208fbb788efa38a5c28

RUN apk --no-cache -U upgrade
