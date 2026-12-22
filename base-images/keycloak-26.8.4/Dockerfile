# Derived base image (#3923): ghcr.io/xore-inc/base-keycloak:26.8.4.
# The upstream image below with the Red Hat package fixes applied. Upstream is
# UBI micro without a package manager, so dnf runs in a UBI stage against a copy
# of its root filesystem, and only the packages' own files are copied back over
# the upstream image: /opt/keycloak, the user and the entrypoint are upstream's.
# The image is started against a real Postgres with the apiary realm import
# before a re-pin merges. Review trigger: a newer Keycloak image.
# See docs/CI-CD.md, "Derived base images".
FROM quay.io/keycloak/keycloak:26.8.4@sha256:787cf57bff6f1b363a17e15bb87e08b9807159c67c22dc643cf794b740157504 AS upstream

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
