# Derived base image (#3923): ghcr.io/xore-inc/base-elasticsearch:9.5.7.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (curl, glibc, openssl, sqlite, ...) applied with microdnf;
# - guava 32.0.1 and 33.4.0 in the x-pack-identity-provider, x-pack-security,
#   x-pack-inference, x-pack-watcher, repository-gcs, esql-datasource-gcs and
#   esql-datasource-grpc modules replaced with guava 33.7.2-jre (same major,
#   CVE-2026-102554);
# - owasp-java-html-sanitizer 20211018.2 in x-pack-watcher replaced with
#   20260101.1 (CVE-2025-66021), together with the java8-shim and java10-shim
#   jars that release loads;
# - the esql-datasource-iceberg module removed: it only adds Iceberg tables as an
#   ES|QL external data source (nothing here uses it, no other module extends it)
#   and it carries guava and jackson shaded inside iceberg-bundled-guava and
#   parquet-hadoop-bundle, which cannot be patched jar by jar.
# Every replacement jar is fetched from Maven Central and checked against its
# published sha1. The cluster is exercised (health, index, search, ES|QL) before
# a re-pin merges. Review trigger: Elastic 9.5.8 or later shipping fixed jars.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:8aa3b18f6a26880f4c2fa1ffb37a48213e201b0b6a1a47412c66b1f5d533de91

USER root
ARG GUAVA_VERSION=33.7.2-jre
ARG SANITIZER_VERSION=20260101.1
ARG MAVEN=https://repo1.maven.org/maven2
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN microdnf -y upgrade && microdnf clean all
RUN set -eu; \
    cd /usr/share/elasticsearch/modules; \
    fetch() { \
        curl -fsSL -o "/tmp/$2" "$MAVEN/$1/$2"; \
        echo "$(curl -fsSL "$MAVEN/$1/$2.sha1")  /tmp/$2" | sha1sum -c -; \
    }; \
    fetch "com/google/guava/guava/${GUAVA_VERSION}" "guava-${GUAVA_VERSION}.jar"; \
    fetch "com/googlecode/owasp-java-html-sanitizer/owasp-java-html-sanitizer/${SANITIZER_VERSION}" "owasp-java-html-sanitizer-${SANITIZER_VERSION}.jar"; \
    for shim in java8-shim java10-shim; do \
        fetch "com/googlecode/owasp-java-html-sanitizer/${shim}/${SANITIZER_VERSION}" "${shim}-${SANITIZER_VERSION}.jar"; \
    done; \
    rm -rf esql-datasource-iceberg; \
    find . -maxdepth 2 -name 'guava-*.jar' | while read -r old; do \
        d=$(dirname "$old"); rm -f "$old"; install -m 0644 -o root -g root "/tmp/guava-${GUAVA_VERSION}.jar" "$d/guava-${GUAVA_VERSION}.jar"; \
    done; \
    find . -maxdepth 2 -name 'owasp-java-html-sanitizer-*.jar' | while read -r old; do \
        d=$(dirname "$old"); rm -f "$old"; \
        for j in owasp-java-html-sanitizer java8-shim java10-shim; do \
            install -m 0644 -o root -g root "/tmp/${j}-${SANITIZER_VERSION}.jar" "$d/${j}-${SANITIZER_VERSION}.jar"; \
        done; \
    done; \
    rm -f /tmp/guava-*.jar /tmp/owasp-java-html-sanitizer-*.jar /tmp/java8-shim-*.jar /tmp/java10-shim-*.jar
USER 1000:0
