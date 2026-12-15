# Build the sidecar, then ship only the binary and the signature database.
#
# Two stages because huginn-net pulls in a full Rust toolchain and ~200 crates
# to build, none of which belong on a VPS that also fronts every honeypot.
FROM ghcr.io/xore-inc/base-rust:1-trixie@sha256:dfe6cf6994593278b5f4fa75fb257a36ed87bd603ebfd82caec3264dab758634 AS build

# libpcap headers: huginn-net captures through libpcap, and the slim base has
# the runtime library but not the headers.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:740328858d3df3596a8f1349c7f68dfd4a3f763afc4aedaa456aa3c12bb8f7e3

# libpcap0.8 for capture; ca-certificates is not needed -- this talks to
# nothing, it only reads packets and writes stdout.
# #3964: upgrade the packages this layer inherits from the trixie-slim digest to
# the Debian security fixes it predates (zlib1g CVE-2026-85091 and libzstd1
# CVE-2026-124851 are fixable in the pinned digest). A fix we can apply
# ourselves is applied here, not exempted.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap0.8 && \
    apt-get upgrade -y && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --no-create-home --shell /usr/sbin/nologin huginn

COPY --from=build /src/target/release/huginn-sidecar /usr/local/bin/huginn-sidecar

# Runs as root only because packet capture needs NET_RAW/NET_ADMIN, which the
# compose service grants explicitly while dropping every other capability.
ENTRYPOINT ["/usr/local/bin/huginn-sidecar"]
