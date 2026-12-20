# Derived base image (#3923): ghcr.io/xore-inc/base-redis:8.12.2-alpine3.23.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM redis:8.12.2-alpine3.23@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2

RUN apk --no-cache -U upgrade
