# github.com/beelzebub-labs/beelzebub (formerly mariocandela/beelzebub) --
# #1418: multi-protocol deception runtime, vendored rather than reimplemented
# (SSH/HTTP/TCP/TELNET/MCP protocol handling + LLM-driven adaptive responses
# is a lot of real logic not worth rebuilding for one sensor). GPL-3.0 --
# same posture already taken for Dionaea's GPL-2.0-or-later: internal/
# private use only, never redistributed, so copyleft has no practical effect
# here. Confirmed directly against the vendored LICENSE file, not assumed.
#
# Pinned the same way tanner/tanner/Dockerfile pins TANNER_REF: building an
# unpinned master would change behavior whenever this image happens to
# rebuild. BEELZEBUB_REF is the commit tagged v3.10.1 (#4576; v3.10.0 since #3941 B6,
# v3.9.0 at integration time, confirmed via `git ls-remote --tags`).
#
# No plugins (configurations/plugins.yaml ships empty in upstream and stays
# that way here) -- every service this stack uses is upstream's own built-in
# SSH/HTTP/TCP/MCP strategy, configured via YAML, not custom Go code.
#
# json_log_rotation_patch.py DOES patch source (#2892): beelzebub.json
# (core.yaml's logsPath) had neither half of the #120 contract --
# internal/builder/builder.go's buildLogger() os.OpenFile()s it once and
# hands the raw *os.File to logrus through io.MultiWriter with no size
# check and no rotation knob in core.yaml's Logging block. Same shape as
# galah/json_log_rotation_patch.py (the other vendored Go sensor): a
# close/rename/reopen io.Writer wrapper inserted at build time, keeping
# Builder.logsFile (which Builder.Close() closes) pointed at the live
# generation. See that patch's own docstring.
FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
# python3 only runs json_log_rotation_patch.py (#2892) below; the runtime
# stage never sees it.
RUN apk add --no-cache git python3
ARG BEELZEBUB_REF=6932956ed3e9cacabae3bdc4c94d38af03423edd
WORKDIR /build
RUN git clone https://github.com/mariocandela/beelzebub /build \
 && git checkout "$BEELZEBUB_REF"
COPY json_log_rotation_patch.py /tmp/json_log_rotation_patch.py
RUN python3 /tmp/json_log_rotation_patch.py
RUN go mod download
# #4576: upstream's go.mod (v3.10.1 and master) still requires golang.org/x/net
# v0.59.0 indirectly, which carries CVE-2026-78663 (critical) and five high
# advisories fixed in v0.60.0-v0.62.0. Raise the x/ modules to their newest
# releases here as a recorded deviation from upstream until its go.mod moves;
# drop this step once the pinned ref already requires these versions or newer.
RUN go get golang.org/x/net@v0.65.0 golang.org/x/crypto@v0.61.0 golang.org/x/sys@v0.51.0 \
 && go mod tidy
# go run . plugin install --no-build is upstream's own Dockerfile step for
# compiling declared plugins in -- skipped here, plugins.yaml is empty.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /beelzebub .

FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:83acee8b1bd9a26708d36049f5e762f10b5a9b83dcd8292453dd30a5ca151e74
RUN apk add --no-cache ca-certificates busybox-extras
COPY --from=build /beelzebub /usr/local/bin/beelzebub
COPY configurations /etc/beelzebub/configurations

# /var/log/honeypot is a bind-mount point (docker-compose.beelzebub.yml),
# same convention as every other sensor's image -- not created here.
# core.yaml's logsPath points at a file under it.

EXPOSE 2200 389 8000 8880

USER 65534

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["sh", "-c", "nc -z 127.0.0.1 8880 || exit 1"]

ENTRYPOINT ["/usr/local/bin/beelzebub", "run", "-c", "/etc/beelzebub/configurations/core.yaml", "-s", "/etc/beelzebub/configurations/services/"]
