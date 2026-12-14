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
FROM eclipse-temurin:27-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351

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
# commons-* in the core). The rest of this step trims or replaces what the
# headless service never uses or what 12.2 still ships vulnerable:
# - Jython is an optional extension since Ghidra 12; export_json.py is a
#   Jython script, so the bundled Jython extension is installed into
#   Ghidra/Extensions (the install-time extension location).
# - Extensions/ (the remaining extension zips and Eclipse plugins) is removed:
#   nothing is installed from it.
# - GhidraServer's yajsw service wrapper (netty 4.2.6, commons-*, groovy) only
#   runs a Ghidra Server as a system service; it is data, not on the classpath.
# - The BSim feature (PostgreSQL JDBC 42.7.13, h2, a PostgreSQL source tarball)
#   is a database-backed similarity search; no module depends on it and the
#   service never starts it.
# - guava 32.1.3 (core, CVE-2026-102554) is replaced by guava 33.8.0-jre with
#   the failureaccess 1.0.3 it requires, both from Maven Central and checked
#   against maven-jars.sha256 (bump the versions and that file together).
ARG GHIDRA_VERSION=12.2
ARG GHIDRA_BUILD_DATE=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ARG GUAVA_VERSION=33.8.0-jre
ARG FAILUREACCESS_VERSION=1.0.3
COPY maven-jars.sha256 /tmp/maven-jars.sha256
# the pipes end in `sha256sum -c -`, whose exit status already decides this step
# hadolint ignore=DL4006
RUN curl -fsSL -o /tmp/ghidra.zip \
      "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}.zip" \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra \
    && rm /tmp/ghidra.zip \
    && unzip -q "/opt/ghidra/Extensions/Ghidra/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}_Jython.zip" \
         -d /opt/ghidra/Ghidra/Extensions \
    && rm -rf /opt/ghidra/Extensions \
         /opt/ghidra/Ghidra/Features/GhidraServer/data/yajsw-stable-* \
         /opt/ghidra/Ghidra/Features/BSim \
    && lib=/opt/ghidra/Ghidra/Framework/Generic/lib \
    && rm "$lib"/guava-*.jar "$lib"/failureaccess-*.jar \
    && curl -fsSL -o "$lib/guava-${GUAVA_VERSION}.jar" \
      "https://repo1.maven.org/maven2/com/google/guava/guava/${GUAVA_VERSION}/guava-${GUAVA_VERSION}.jar" \
    && curl -fsSL -o "$lib/failureaccess-${FAILUREACCESS_VERSION}.jar" \
      "https://repo1.maven.org/maven2/com/google/guava/failureaccess/${FAILUREACCESS_VERSION}/failureaccess-${FAILUREACCESS_VERSION}.jar" \
    && (cd "$lib" && sha256sum -c /tmp/maven-jars.sha256) \
    && rm /tmp/maven-jars.sha256 \
    && chmod +x /opt/ghidra/support/analyzeHeadless

COPY server.py /opt/service/server.py
COPY security_index.py /opt/service/security_index.py
COPY export_json.py /opt/service/export_json.py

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
