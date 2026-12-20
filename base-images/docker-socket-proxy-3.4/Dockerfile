# Derived base image (#3923): ghcr.io/xore-inc/base-docker-socket-proxy:3.4.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM tecnativa/docker-socket-proxy:3.4@sha256:c515059ceacd2c91caae8c89476d2bdd16d5380cd87fd408dabc11a1ba106c78

RUN apk --no-cache -U upgrade
