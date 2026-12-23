# Derived base image (#3923): ghcr.io/xore-inc/base-keycloak:26.8.4.
# The upstream image below with the Red Hat package fixes applied. Upstream is
# UBI micro without a package manager, so dnf runs in a UBI stage against a copy
# of its root filesystem, and only the packages' own files are copied back over
# the upstream image: /opt/keycloak, the user and the entrypoint are upstream's.
# The image is started against a real Postgres with the apiary realm import
# before a re-pin merges. Review trigger: a newer Keycloak image.
# See docs/CI-CD.md, "Derived base images".
FROM quay.io/keycloak/keycloak:26.8.4@sha256:2fb894a2f22d48cecaf538fa7c552e6cbd8958dbd4f39f5c2718fbdf37778b17 AS upstream

FROM registry.access.redhat.com/ubi9/ubi:latest@sha256:35c93b76060e80aa3c44d2581b35e8d8bc1273e49af5fcb26de3ddf0c8d2c61c AS patched
COPY --from=upstream / /rootfs/
RUN dnf -y --installroot /rootfs --releasever 9 --setopt=reposdir=/etc/yum.repos.d \
        --setopt=install_weak_deps=False --setopt=tsflags=nodocs --nobest upgrade \
    && dnf --installroot /rootfs clean all \
    && rm -rf /rootfs/opt/keycloak /rootfs/var/cache/* /rootfs/var/log/* /rootfs/tmp/* \
        /rootfs/proc /rootfs/sys /rootfs/dev

FROM upstream
USER root
COPY --from=patched /rootfs/ /
USER 1000
