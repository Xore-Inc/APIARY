FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:382d22f68426ce8b525160705ca8231e44e990ce124920ecbc1c891f0ab20098 AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /endlessh-honeypot .

FROM scratch
COPY --from=build /endlessh-honeypot /endlessh-honeypot
USER 65534:65534
EXPOSE 2222
ENTRYPOINT ["/endlessh-honeypot"]
