FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:d9970aa00f9481be25ed3c88c914a1b63f35e29f7b8ebe475122066b44128a98 AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /dnp3-honeypot .

FROM scratch
COPY --from=build /dnp3-honeypot /dnp3-honeypot
USER 65534:65534
EXPOSE 20000
ENTRYPOINT ["/dnp3-honeypot"]
