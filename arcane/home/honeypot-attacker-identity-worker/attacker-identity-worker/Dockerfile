# Static Go binary in a scratch image (~5 MB), same shape as ip-enrichment-worker/Dockerfile.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:47c1835acc808efc61f27f4d9921ff56f7bb62336716d79af7bedc8b803eccee AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /attacker-identity-worker .

FROM scratch
COPY --from=build /attacker-identity-worker /attacker-identity-worker
ENTRYPOINT ["/attacker-identity-worker"]
