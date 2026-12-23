FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS command_rootfs

FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:83acee8b1bd9a26708d36049f5e762f10b5a9b83dcd8292453dd30a5ca151e74 AS template_rootfs
RUN apk add --no-cache python3 py3-jinja2 py3-mako py3-tornado

FROM ghcr.io/xore-inc/base-docker:29.10.2-dind@sha256:e461d6a5b91b9567d448c572c074b6c30c1211f63567215c2892bd43da001100

# Seed both emulator images without giving the nested daemon internet access.
COPY --from=command_rootfs / /seed/command-rootfs/
COPY --from=template_rootfs / /seed/template-rootfs/
COPY entrypoint.sh /usr/local/bin/tanner-sandbox-entrypoint
RUN chmod 755 /usr/local/bin/tanner-sandbox-entrypoint

# The same image is the root file system of the emulator VM (ops/emulator-vm).
RUN apk add --no-cache socat
COPY --chmod=755 guest/start /usr/local/bin/tanner-sandbox-guest
COPY --chmod=755 guest/initramfs-init /usr/local/share/tanner-sandbox/initramfs-init

ENTRYPOINT ["/usr/local/bin/tanner-sandbox-entrypoint"]
