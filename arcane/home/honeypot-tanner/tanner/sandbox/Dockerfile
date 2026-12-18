FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS command_rootfs

FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:3f829d39fe4f1ea58ea5d2936dcbaaad738862229b8ba7608e30920c4e0fad6c AS template_rootfs
RUN apk add --no-cache python3 py3-jinja2 py3-mako py3-tornado

FROM ghcr.io/xore-inc/base-docker:29.10.2-dind@sha256:6f7dc1d032d53813848fa817a65a65d8c4a57d6b6903dc6a07684e0ba0953edd

# Seed both emulator images without giving the nested daemon internet access.
COPY --from=command_rootfs / /seed/command-rootfs/
COPY --from=template_rootfs / /seed/template-rootfs/
COPY entrypoint.sh /usr/local/bin/tanner-sandbox-entrypoint
RUN chmod 755 /usr/local/bin/tanner-sandbox-entrypoint

ENTRYPOINT ["/usr/local/bin/tanner-sandbox-entrypoint"]
