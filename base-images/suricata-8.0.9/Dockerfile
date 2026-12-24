# Derived base image (#3923): ghcr.io/xore-inc/base-suricata:8.0.9.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM jasonish/suricata:8.0.9@sha256:d9c4e269b2b461f7dad9a4a69ca5d94e41abaa05524e48e2aac3f837b1a169e4

RUN dnf -y upgrade --refresh \
    && dnf clean all \
    && rm -rf /var/cache/dnf
