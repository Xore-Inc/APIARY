# The threat-intel list updater of the init stack (#5272): the patched alpine
# base plus the three tools analysis/threat-intel/refresh-threat-cidrs.sh needs.
# The script itself is not in the image, it is in the folder the stack mounts.
# With the tools built in, the container installs nothing at start and needs no
# root; the stack runs it as the owner of that folder.
FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:83acee8b1bd9a26708d36049f5e762f10b5a9b83dcd8292453dd30a5ca151e74
RUN apk --no-cache add bash curl jq
USER 65534:65534
