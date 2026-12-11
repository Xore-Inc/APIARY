# Static Go binary in a scratch image (~5 MB).
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:382d22f68426ce8b525160705ca8231e44e990ce124920ecbc1c891f0ab20098 AS build
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /portbridge .

FROM scratch
COPY --from=build /portbridge /portbridge
ENTRYPOINT ["/portbridge"]
