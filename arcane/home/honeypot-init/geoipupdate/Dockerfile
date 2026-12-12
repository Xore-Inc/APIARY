# geoipupdate built from source (#3923). The upstream image
# (ghcr.io/maxmind/geoipupdate:v8.0.0, the newest release) is built with an old
# Go toolchain and carries 21 fixable findings in its Go standard library that
# only a rebuild clears. This is the same image, step for step: the binary from
# `go install .../cmd/geoipupdate@v8.0.0` built with the current Go (base-golang),
# MaxMind's own docker/entry.sh and docker/healthcheck.sh taken from that tagged
# module, on our patched alpine base plus jq (the healthcheck needs it). Runs as
# root like upstream: the host's GeoIP directory is owned by another uid and the
# stack grants only DAC_OVERRIDE.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:f6e175e05c7533f82b849424990f6610ff441cdf33939f88d1c4406f6cba247b AS build
ARG GEOIPUPDATE_VERSION=v8.0.0
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go install -ldflags "-s -w" "github.com/maxmind/geoipupdate/v8/cmd/geoipupdate@${GEOIPUPDATE_VERSION}" \
    && mkdir /out \
    && cp /go/bin/geoipupdate /out/geoipupdate \
    && src="$(go list -m -f '{{.Dir}}' "github.com/maxmind/geoipupdate/v8@${GEOIPUPDATE_VERSION}")" \
    && test -n "$src" \
    && cp "$src/docker/entry.sh" "$src/docker/healthcheck.sh" /out/ \
    && chmod 0755 /out/entry.sh /out/healthcheck.sh

FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:c3575271c0695d7b56052e0918af7f8fe8d1f13a139648267d85c61cdf88ad71
RUN apk --no-cache add jq
COPY --from=build /out/geoipupdate /usr/bin/geoipupdate
COPY --from=build /out/entry.sh /usr/bin/entry.sh
COPY --from=build /out/healthcheck.sh /usr/bin/healthcheck.sh
ENTRYPOINT ["/usr/bin/entry.sh"]
HEALTHCHECK --interval=10s --timeout=10s CMD [ "/usr/bin/healthcheck.sh" ]
VOLUME [ "/usr/share/GeoIP" ]
WORKDIR /var/lib/geoipupdate
