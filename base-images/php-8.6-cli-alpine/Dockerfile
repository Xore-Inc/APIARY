# Derived base image (#3923): ghcr.io/xore-inc/base-php:8.6-cli-alpine.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM php:8.6-cli-alpine@sha256:ca671116dd094a156512b434feecf5b5c36864b06813135e356d3259fd453b19

RUN apk --no-cache -U upgrade
