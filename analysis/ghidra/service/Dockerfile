# Replacement for the third-party biniamfd/ghidra-headless-rest image (#245):
# that image is a single, unofficial maintainer's packaging with no public
# source repo to check health/bus-factor on, stuck on Ghidra 11.3.2 with no
# newer tag in over a year. The actual hard part -- decompilation and
# function/string/import extraction -- turned out to already be a
# self-contained script using only Ghidra's own public scripting API
# (confirmed live against the running third-party image's own
# /opt/ghidra_*/ghidra_scripts/export_json.py before writing this); the only
# thing genuinely worth replacing was the thin HTTP/queue wrapper around it,
# which server.py/export_json.py in this directory do independently (not
# copied -- that file carried no license).
#
# Ghidra itself is fetched from its own official GitHub releases (the NSA's
# own repository, not a third party) and checksum-verified, the same
# pin-by-digest convention statictools/Dockerfile already uses for its own
# third-party artifacts (capa-rules/capa-sigs).
FROM ghcr.io/xore-inc/base-eclipse-temurin:27-jdk@sha256:3e7d5e4abe9d2e0625989551a9c64744867979fc8ee31e8c7c896374f4495b97

# #4574: `apt-get -y upgrade` takes the Ubuntu security updates the pinned base
# digest has not picked up yet (the #3923 stopgap). /usr/bin/pebble is the
# base image's service manager (no dpkg package owns it); nothing here runs it,
# and it is the only file carrying the Go stdlib that Aikido flags.
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
      python3 unzip curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/bin/pebble

# #4574: Ghidra 12.2 (was 11.3.2). It already moves most of the bundled
# libraries Aikido flagged (BouncyCastle 1.86, log4j 2.26.1, protobuf 4.31.0,
# commons-* in the core). The full distribution stays: GhidraServer with its
# yajsw service wrapper, BSim, and the Extensions/ tree of optional extension
# zips. On top of it:
# - Jython is an optional extension since Ghidra 12; export_json.py is a
#   Jython script, so the bundled Jython extension is installed into
#   Ghidra/Extensions (the install-time extension location), as is the
#   MachineLearning extension.
# - replace_jars.py swaps the bundled jars that 12.2 still ships vulnerable for
#   the patched Maven Central releases in maven-jars.list, checked by sha256
#   (guava and BouncyCastle in the core, ASM in Emulation, PostgreSQL JDBC in
#   BSim, netty and commons-* in yajsw).
ARG GHIDRA_VERSION=12.2
ARG GHIDRA_BUILD_DATE=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
COPY maven-jars.list replace_jars.py /tmp/jars/
# the pipe ends in `sha256sum -c -`, whose exit status already decides this step
# hadolint ignore=DL4006
RUN curl -fsSL -o /tmp/ghidra.zip \
      "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}.zip" \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra \
    && rm /tmp/ghidra.zip \
    && for ext in Jython MachineLearning; do \
         unzip -q "/opt/ghidra/Extensions/Ghidra/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}_${ext}.zip" \
           -d /opt/ghidra/Ghidra/Extensions || exit 1; \
       done \
    && python3 /tmp/jars/replace_jars.py /opt/ghidra /tmp/jars/maven-jars.list \
    && rm -rf /tmp/jars \
    && chmod +x /opt/ghidra/support/analyzeHeadless

COPY server.py /opt/service/server.py
COPY security_index.py /opt/service/security_index.py
COPY enable_analyzers.py go_symbols.py export_json.py BSimLocal.java /opt/service/

# #4631: names for uClibc's functions in stripped ARM and MIPS programs. The
# databases Ghidra brings cover Visual Studio only. fid/build.sh made them.
COPY fid/*.fidbf /opt/ghidra/Ghidra/Features/FunctionID/data/

RUN mkdir -p /data/ghidra_projects \
    && useradd -u 65532 -m -d /home/ghidra -s /usr/sbin/nologin ghidra \
    && chown -R ghidra:ghidra /data/ghidra_projects /opt/service /home/ghidra

USER ghidra:ghidra
WORKDIR /opt/service

ENV GHIDRA_ANALYZE_HEADLESS=/opt/ghidra/support/analyzeHeadless
ENV GHIDRA_SCRIPT_DIR=/opt/service
ENV GHIDRA_DATA_DIR=/data/ghidra_projects
ENV ANALYSIS_TIMEOUT=3600
ENV PORT=9090

EXPOSE 9090

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=10 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9090/v1/health', timeout=3).status==200 else 1)"]

ENTRYPOINT ["python3", "/opt/service/server.py"]
