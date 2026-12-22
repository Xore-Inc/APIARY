# apiary-backend — the Rust service tier (#1608). Multi-stage: cargo
# release build, then a slim runtime with just the binary. rustls-only
# (no OpenSSL); ca-certificates + curl for TLS trust and the container
# healthcheck.
FROM ghcr.io/xore-inc/base-rust:1-slim-trixie@sha256:87f8c43b59bcc0c2ac4eebdfe45592f39efd2ee1e4d0e739b58d3f06aa2c6da5 AS build
WORKDIR /src
# #4995: compile the dependencies in a layer of their own. It is reused until
# Cargo.toml, Cargo.lock or the base image changes; before, every source change
# (and every commit, through GIT_SHA) compiled all of them again. The crate is
# replaced by an empty library and binary, whose build output is removed so that
# cargo cannot mistake it for the real one.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src/bin && touch src/lib.rs \
    && echo 'fn main() {}' | tee src/main.rs >src/bin/openapi.rs \
    && cargo build --release \
    && rm -rf src target/release/build/apiary-backend-* \
        target/release/.fingerprint/apiary-backend-* \
        target/release/deps/*apiary_backend* target/release/apiary-backend* \
        target/release/deps/openapi-* target/release/openapi*

# #3315: which revision of the repository this binary is built from. Declared
# in the build stage as well as the runtime one because build.rs reads it from
# the environment to compile it in (/healthz's `revision` field) and the
# runtime stage's LABEL cannot reach back into the compiler. Unset is normal,
# not an error: a developer building this by hand gets "unknown" rather than a
# broken build, and the whole point is that the answer is honest when it is
# missing. Arcane passes it from the synced checkout via the stack's own
# `build.args`; CI passes ${{ github.sha }}.
ARG GIT_SHA
# build.rs stamps the binary with its compile time (see the file). It has to
# be copied explicitly: cargo only runs a build script that is actually in
# the crate root, and without it env!("APIARY_BUILD_EPOCH") is a compile
# error rather than a missing value. build.rs also carries GIT_SHA through as
# APIARY_GIT_SHA since #3315.
COPY build.rs ./
COPY src ./src
# report_pdf.rs's two include_bytes!("../assets_pdf/...") calls need this
# present at compile time, not just runtime -- omitting it here isn't a
# missing-at-runtime issue, it's a build failure (only caught now that
# #1628's prep work added this image to containers.yml's build matrix
# for the first time).
COPY assets_pdf ./assets_pdf
# Only the service: linking the openapi helper too would cost a second LTO pass.
RUN cargo build --release --bin apiary-backend

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:04559031762db41d0db094f917c797d4f7b30c613f4d7ce668ec8055f59735b9
# Redeclared per stage: Docker scopes an ARG to the stage that declares it, so
# the value the build stage compiled in is not in scope here on its own.
ARG GIT_SHA
# Static, so it is written here rather than taken from a build arg: the
# repository URL is the same for every build of this image and there is no
# reason to let a caller point the label somewhere else.
ARG GIT_SOURCE=https://github.com/Xore/APIARY
# Build time is the one label a build cannot honestly invent -- unlike the
# revision, there is no earlier source of truth to copy it from. So it stays
# "unknown" unless the builder supplies it, and CI does (containers.yml passes
# metadata-action's labels, which carry a real created/source pair and take
# precedence over these). An "unknown" here reads as "nobody told us", which is
# true; a plausible-looking wrong timestamp would not be.
ARG BUILD_DATE
# #3315: `docker images` shows no revision at all without these. `Labels: null`
# on a stale image is the exact state that let every merge since a redeploy go
# undeployed without anything saying so (see the issue's homeserver example).
# Read with: docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}'
LABEL org.opencontainers.image.revision="${GIT_SHA:-unknown}" \
      org.opencontainers.image.source="${GIT_SOURCE}" \
      org.opencontainers.image.created="${BUILD_DATE:-unknown}" \
      org.opencontainers.image.title="apiary-backend" \
      org.opencontainers.image.description="APIARY dashboard backend service (Rust, axum)"

# #3964: upgrade the packages this layer inherits from the trixie-slim digest to
# the Debian security fixes it predates (zlib1g CVE-2026-85091 and libzstd1
# CVE-2026-124851 are fixable in the pinned digest). A fix we can apply
# ourselves is applied here, not exempted.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/apiary-backend /usr/local/bin/apiary-backend
ENV LISTEN_ADDR=0.0.0.0:8081
# #4196: glibc gives each of tokio's worker threads (one per core, 48 on the
# homeserver) its own malloc arena and keeps freed memory in it. Measured with
# 16 parallel parses of a 12 MB result: 356 MB still resident after they
# finished, 23 MB with two arenas. The container limit is 1 GiB.
ENV MALLOC_ARENA_MAX=2
EXPOSE 8081
# Liveness, deliberately NOT /readyz (#3317). /livez is the bare question
# "is this process up" and never touches Elasticsearch; /readyz answers 503
# whenever ES is unreachable or write-blocked, and curling that from a
# container healthcheck would restart a perfectly healthy backend every time
# Elasticsearch had a bad minute -- turning a dependency's outage into a
# crash loop in the thing that was not broken. Anything that wants to know
# whether the backend can actually do its job probes /readyz itself
# (diagnostics, the deploy verifier); see docs/OPERATIONS.md.
#
# Port derived from $LISTEN_ADDR at check time, not hardcoded to the 8081
# default: every non-default LISTEN_ADDR consumer of this image (backend-
# worker at 127.0.0.1:8099, backend-worker-importer at 127.0.0.1:8098,
# backend-service-mounted at 0.0.0.0:8082 -- see honeypot-dashboard/
# compose.yml) curled the wrong port forever otherwise, reporting
# permanently unhealthy in `docker ps`/`docker inspect` despite actually
# serving correctly (caught live during #1628's first real preflight run,
# not by any test -- CI never runs the image under a non-default
# LISTEN_ADDR).
HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=20s \
    CMD ["sh", "-c", "curl -sf \"http://127.0.0.1:${LISTEN_ADDR##*:}/livez\" || exit 1"]
USER nobody
CMD ["apiary-backend"]
