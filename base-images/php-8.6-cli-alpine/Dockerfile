# Derived base image (#3923): ghcr.io/xore-inc/base-php:8.6-cli-alpine.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM php:8.6-cli-alpine@sha256:d233e7d29ceec08025f014a2c3ca72b05447efd979e4e52d2d51731fc629adb5

RUN apk --no-cache -U upgrade
