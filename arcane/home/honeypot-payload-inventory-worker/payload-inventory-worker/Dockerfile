# Static Go binary in a scratch image (~5 MB), same shape as ip-enrichment-worker/Dockerfile.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /payload-inventory-worker .

FROM scratch
COPY --from=build /payload-inventory-worker /payload-inventory-worker
ENTRYPOINT ["/payload-inventory-worker"]
