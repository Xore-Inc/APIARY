FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:9c6316e836d00616da8671f6406fbf118ab976a37a810e028b571afeba5ec9cb AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /dnp3-honeypot .

FROM scratch
COPY --from=build /dnp3-honeypot /dnp3-honeypot
USER 65534:65534
EXPOSE 20000
ENTRYPOINT ["/dnp3-honeypot"]
