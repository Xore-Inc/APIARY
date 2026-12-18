FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS command_rootfs

FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:3f829d39fe4f1ea58ea5d2936dcbaaad738862229b8ba7608e30920c4e0fad6c AS template_rootfs
# #4781: upgrade what the seed inherits (zlib, SQLite, Python) to the fixes
# Alpine already ships.
RUN apk upgrade --no-cache && apk add --no-cache python3 py3-jinja2 py3-mako py3-tornado

# #4781: 29.10.2 raises containerd-shim x/net 0.58 -> 0.60, dockerd x/net 0.62 ->
# 0.64 and x/crypto 0.58 -> 0.60. The image's own packages are upgraded below.
FROM docker:29.10.2-dind@sha256:13e787938caa6db4659ffe840640dddf1c406e2cff139d315df75c3407345ca5
RUN apk upgrade --no-cache

# Seed both emulator images without giving the nested daemon internet access.
COPY --from=command_rootfs / /seed/command-rootfs/
COPY --from=template_rootfs / /seed/template-rootfs/
COPY entrypoint.sh /usr/local/bin/tanner-sandbox-entrypoint
RUN chmod 755 /usr/local/bin/tanner-sandbox-entrypoint

ENTRYPOINT ["/usr/local/bin/tanner-sandbox-entrypoint"]
