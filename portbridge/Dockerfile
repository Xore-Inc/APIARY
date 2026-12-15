# Static Go binary in a scratch image (~5 MB).
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:9c6316e836d00616da8671f6406fbf118ab976a37a810e028b571afeba5ec9cb AS build
WORKDIR /src
COPY go.mod .
COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /portbridge .

FROM scratch
COPY --from=build /portbridge /portbridge
ENTRYPOINT ["/portbridge"]
