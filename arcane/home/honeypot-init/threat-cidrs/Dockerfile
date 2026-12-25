# The threat-intel list updater of the init stack (#5272): the patched alpine
# base plus the three tools analysis/threat-intel/refresh-threat-cidrs.sh needs.
# The script itself is not in the image, it is in the folder the stack mounts.
# With the tools built in, the container installs nothing at start and needs no
# root; the stack runs it as the owner of that folder.
FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:1516bc1944a50c0ab95539e1dfdaef48174a90f905c3e0064b51f64d19787d78
RUN apk --no-cache add bash curl jq
USER 65534:65534
