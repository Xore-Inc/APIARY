# #4284: our own socat relay image, replacing alpine/socat. The upstream image
# is built from alpine 3.24 but is not rebuilt when the base gets fixes: its
# latest tag (socat 1.8.1.3) carried libssl3/libcrypto3 3.5.9-r1 with two fixable
# HIGH findings while the base repository already shipped 3.5.9-r2.
#
# `apk upgrade` pulls every fix the base repository already has at build time,
# so the image is as clean as alpine's own repository, and containers.yml
# rebuilds it on every main push and publishes the digest the relay refs pin.
#
# Same contract as alpine/socat so the 33 relay services keep their `command:`
# unchanged: ENTRYPOINT is socat, the arguments are the address pair. Unlike
# alpine/socat it does not run as root. Every relay only listens on an
# unprivileged TCP port and dials out, and Docker gives containers
# net.ipv4.ip_unprivileged_port_start=0 anyway.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk --no-cache -U upgrade \
    && apk --no-cache add socat \
    && addgroup -g 2000 socat \
    && adduser -S -s /sbin/nologin -u 2000 -D -G socat socat

USER socat
ENTRYPOINT ["socat"]
