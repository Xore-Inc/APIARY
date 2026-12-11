# galah-llm-broker -- #1420: the sole bridge between the attacker-facing
# galah sensor and the shared Ollama instance on the honeypot-llm network.
# See main.go's own doc comment for what it does and doesn't allow.
# Written from scratch (not vendored): this is this stack's own boundary
# enforcement, not third-party sensor logic.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:382d22f68426ce8b525160705ca8231e44e990ce124920ecbc1c891f0ab20098 AS build
WORKDIR /build
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /galah-llm-broker .

FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:c3575271c0695d7b56052e0918af7f8fe8d1f13a139648267d85c61cdf88ad71
RUN apk add --no-cache busybox-extras
COPY --from=build /galah-llm-broker /usr/local/bin/galah-llm-broker

EXPOSE 11434

USER 65534

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=5 \
  CMD ["sh", "-c", "nc -z 127.0.0.1 11434 || exit 1"]

ENTRYPOINT ["/usr/local/bin/galah-llm-broker"]
