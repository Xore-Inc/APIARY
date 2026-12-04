# Derived base image (#3923): ghcr.io/xore-inc/base-suricata:8.0.8.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3

RUN dnf -y upgrade --refresh \
    && dnf clean all \
    && rm -rf /var/cache/dnf
