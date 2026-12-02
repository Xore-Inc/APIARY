# Static Go binary in a scratch image, same pattern as multipot/http-honeypot.
# modernc.org/sqlite is pure Go (no cgo), so CGO_ENABLED=0 still holds despite
# the SQLite dependency -- see dedup.go's import comment.
FROM golang:1.27-alpine3.23@sha256:f70850ef6ce341e8b6427f677049145d63c0b7ce002d4d7e3d464828b1b96dcd AS build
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
