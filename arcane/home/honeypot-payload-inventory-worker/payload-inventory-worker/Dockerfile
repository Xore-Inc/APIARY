# Static Go binary in a scratch image (~5 MB), same shape as ip-enrichment-worker/Dockerfile.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:f6e175e05c7533f82b849424990f6610ff441cdf33939f88d1c4406f6cba247b AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /payload-inventory-worker .

FROM scratch
COPY --from=build /payload-inventory-worker /payload-inventory-worker
ENTRYPOINT ["/payload-inventory-worker"]
