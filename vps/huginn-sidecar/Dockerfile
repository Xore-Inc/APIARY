# Build the sidecar, then ship only the binary and the signature database.
#
# Two stages because huginn-net pulls in a full Rust toolchain and ~200 crates
# to build, none of which belong on a VPS that also fronts every honeypot.
FROM ghcr.io/xore-inc/base-rust:1-trixie@sha256:5dfdc102cae0bc167c5b2860c9756c091c3df004047562e6206312e97cdf1983 AS build

# libpcap headers: huginn-net captures through libpcap, and the slim base has
# the runtime library but not the headers.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:90cc3b51ed0f4f19011ceb917f8abbd558f8a4fce54d624144bd2ca10fb2089b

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
