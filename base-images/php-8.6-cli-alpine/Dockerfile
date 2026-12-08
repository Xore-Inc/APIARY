# Derived base image (#3923): ghcr.io/xore-inc/base-php:8.6-cli-alpine.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM php:8.6-cli-alpine@sha256:dd11cba860b5f3d6f11ed508641eec8d1d02ad073a0d6f41ad5b7ae3c66c001a

RUN apk --no-cache -U upgrade
