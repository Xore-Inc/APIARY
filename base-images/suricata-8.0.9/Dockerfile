# Derived base image (#3923): ghcr.io/xore-inc/base-suricata:8.0.9.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM jasonish/suricata:8.0.9@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf

RUN dnf -y upgrade --refresh \
    && dnf clean all \
    && rm -rf /var/cache/dnf
