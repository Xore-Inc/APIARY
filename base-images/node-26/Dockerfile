# Derived base image (#3923): ghcr.io/xore-inc/base-node:26.
# node:26 with the Debian fixes applied and npm removed from the image. npm bundles tar 7.x,
# which carries findings that are fixed only in tar 8, and tar 8 breaks npm, so the bundled copy
# cannot be patched in place. The image is the node runtime (node, nodejs, the entrypoint); a
# build that needs npm fetches it in its own build stage (see the canarytokens frontend-builder),
# so the tar copy never lands in an image that is scanned or shipped. Checked: node starts and
# runs a script, and the canarytokens frontend builds with the stage-local npm.
# See docs/CI-CD.md, "Derived base images".
FROM node:26@sha256:7cac8c49096be811e6fd4b965ace0998580f863837b09ad882cc236c461ac48a
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx \
    && node -e "console.log(process.version)" \
    && ! command -v npm
