# Citrix ADC/NetScaler Gateway decoy (CVE-2019-19781), Go port of
# t3chn0m4g3/CitrixHoneypot (#238, #414) -- see main.go's own doc comment.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
WORKDIR /src
COPY go.mod .
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /citrix-honeypot .

FROM scratch
COPY --from=build /citrix-honeypot /citrix-honeypot
EXPOSE 443
USER 65534:65534
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/citrix-honeypot", "-healthcheck"]
ENTRYPOINT ["/citrix-honeypot"]
