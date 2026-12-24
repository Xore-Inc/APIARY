# Derived base image (#3923): ghcr.io/xore-inc/base-evebox:0.32.0.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM jasonish/evebox:0.32.0@sha256:363e6f7727e0daeff6af4746784a73947ad9e68030a530f497376ee7224762a0

RUN microdnf -y upgrade --refresh \
    && microdnf clean all
# The server needs no root: a fresh volume takes this folder's owner.
RUN chown 65534:65534 /var/lib/evebox
USER 65534:65534
