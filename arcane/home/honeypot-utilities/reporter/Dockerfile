# Static Go binary in a scratch image, same pattern as multipot/http-honeypot.
# modernc.org/sqlite is pure Go (no cgo), so CGO_ENABLED=0 still holds despite
# the SQLite dependency -- see dedup.go's import comment.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:d9970aa00f9481be25ed3c88c914a1b63f35e29f7b8ebe475122066b44128a98 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /reporter .

FROM scratch
COPY --from=build /reporter /reporter

# No USER pin here (defaults to root) -- deliberately, matching filebeat's
# situation in docker-compose.yml (#118's comment there has the full
# reasoning): this container reads every sensor's own JSON log, each owned
# by that sensor's own UID (0640, no "other" read bit -- confirmed against
# multipot/http-honeypot's own logger.go). A fixed non-root UID could read
# none of them; root only gets that read-bypass back via an explicit
# DAC_READ_SEARCH cap_add in compose, not by running as root alone.

ENTRYPOINT ["/reporter"]
