FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:9c6316e836d00616da8671f6406fbf118ab976a37a810e028b571afeba5ec9cb AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /endlessh-honeypot .

FROM scratch
COPY --from=build /endlessh-honeypot /endlessh-honeypot
USER 65534:65534
EXPOSE 2222
ENTRYPOINT ["/endlessh-honeypot"]
