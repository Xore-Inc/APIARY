# Static Go binary in a scratch image (~5 MB).
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:a6c280c8b8565cfc44e31460eb4ffe0c0148175389933d3489dfce949a0cc50c AS build
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /portbridge .

FROM scratch
COPY --from=build /portbridge /portbridge
ENTRYPOINT ["/portbridge"]
