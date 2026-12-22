# github.com/yunginnanet/HellPot -- #1419: HTTP bot tarpit, vendored rather
# than reimplemented (the Markov-chain garbage generator and streaming
# response writer is real logic not worth rebuilding for one sensor). MIT
# licensed -- no copyleft concern at all, confirmed directly against the
# vendored LICENSE file.
#
# Pinned the same way beelzebub/Dockerfile pins BEELZEBUB_REF: building an
# unpinned master would change behavior whenever this image happens to
# rebuild. HELLPOT_REF is the commit tagged v0.5.4+build2 (latest at
# integration time, confirmed via `git ls-remote --tags`).
#
# router_patch.py removes getRealRemote()'s X-Real-IP trust -- see that
# file's own doc comment for why (confirmed live, not assumed: an
# unpatched build logs an attacker-supplied X-Real-IP header verbatim as
# REMOTE_ADDR with zero validation of which hop set it).
#
# On the raw-port path the real attacker IP is resolved by
# ip-enrichment-worker's via_port join against portbridge's connection log,
# the same trusted mechanism every other non-PROXY-protocol sensor uses.
#
# #1876: that path is no longer the only one. #1509 added a Traefik route
# for the bare/www/static hosts, which reaches HellPot through socat rather
# than portbridge -- so portbridge writes no record for those connections
# and the via_port join misses permanently. No header can fill that gap,
# because anything Traefik adds an attacker can send too: the #1511-era
# rule that trusted X-Forwarded-For from the tunnel peer was removed along
# that line (#1885 -> #1891, where the same indistinguishability was
# proven live against galah). xff_trust_patch.py therefore records rather
# than decides: REMOTE_ADDR keeps the true TCP peer, the raw header is
# logged alongside it as XFF, and since #1908 a second listener on
# HELLPOT_PROXIED_PORT gives the socat path a door of its own, so the
# arrival port in each log line says which way in. ip-enrichment-worker
# adjudicates -- portbridge's record on the raw path, the forwarded chain
# on the proxied one. It must run after router_patch.py, whose output it
# matches on.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
RUN apk add --no-cache python3 git
ARG HELLPOT_REF=0ba62c99ea4599ec32474e4982a8ea4d4105c471
WORKDIR /build
RUN git clone https://github.com/yunginnanet/HellPot /build \
 && git checkout "$HELLPOT_REF"
COPY router_patch.py /tmp/router_patch.py
RUN python3 /tmp/router_patch.py
COPY xff_trust_patch.py /tmp/xff_trust_patch.py
RUN python3 /tmp/xff_trust_patch.py
# Every client arrives from the tunnel peer: upstream's cap of 10 connections
# per address would be a cap for all attackers together.
COPY conn_limit_patch.py /tmp/conn_limit_patch.py
RUN python3 /tmp/conn_limit_patch.py
RUN go mod download
# #4578: upstream's go.mod (v0.5.4+build2, also master) pins brotli v1.2.0,
# klauspost/compress v1.18.0, fasthttp v1.63.0, mapstructure v2.3.0 and
# x/sys v0.33.0, all with published advisories. Raise them to their newest
# releases as a recorded deviation from upstream until its go.mod moves.
RUN go get github.com/andybalholm/brotli@v1.3.0 github.com/klauspost/compress@v1.20.5 \
      github.com/valyala/fasthttp@v1.82.0 github.com/go-viper/mapstructure/v2@v2.5.0 \
      golang.org/x/sys@v0.51.0 \
 && go mod tidy
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X main.version=$HELLPOT_REF" \
    -o /hellpot cmd/HellPot/*.go

# alpine, not upstream's own distroless/static-debian11 choice: distroless
# has no shell/nc at all, which breaks this repo's established `nc -z`
# HEALTHCHECK pattern (beelzebub/Dockerfile, rdp-honeypot's Dockerfile,
# etc.) -- consistency with the rest of this stack wins over matching
# upstream's own base image exactly.
FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:83acee8b1bd9a26708d36049f5e762f10b5a9b83dcd8292453dd30a5ca151e74
RUN apk add --no-cache busybox-extras
COPY --from=build /hellpot /usr/local/bin/hellpot
COPY config.toml /config.toml

EXPOSE 8080

USER 65534

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["sh", "-c", "nc -z 127.0.0.1 8080 || exit 1"]

ENTRYPOINT ["/usr/local/bin/hellpot", "-c", "/config.toml"]
