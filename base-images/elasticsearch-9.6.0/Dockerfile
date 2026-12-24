# Derived base image (#3923): ghcr.io/xore-inc/base-elasticsearch:9.6.0.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (glibc, openssl, zstd, ...) applied with microdnf;
# - owasp-java-html-sanitizer 20211018.2 in x-pack-watcher replaced with
#   20260101.1 (CVE-2025-66021), together with the java8-shim and java10-shim
#   jars that release loads;
# - the esql-datasource-iceberg module removed: it only adds Iceberg tables as an
#   ES|QL external data source (nothing here uses it, no other module extends it)
#   and it carries guava and jackson shaded inside iceberg-bundled-guava and
#   parquet-hadoop-bundle, which cannot be patched jar by jar.
# - #5263: parquet-hadoop-bundle 1.18.1 -> 1.18.2 (it carries jackson-databind inside,
#   2.22.2 -> 2.22.4), Bouncy Castle 1.86 -> 1.87 in the security tools, and
#   json-smart with accessors-smart 2.5.2 -> 2.6.1 in the modules that ship them.
# 9.6.0 ships guava 33.7.2-jre in every other module, so the guava swap the 9.5.7
# definition carried is gone. Every replacement jar is fetched from Maven Central
# and checked against its published sha1. The cluster is exercised (health,
# index, search, ES|QL) before a re-pin merges. Review trigger: an Elastic
# release shipping the fixed sanitizer and a patched Iceberg bundle.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/elasticsearch/elasticsearch:9.6.0@sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17

USER root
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
    fetch "com/googlecode/owasp-java-html-sanitizer/owasp-java-html-sanitizer/${SANITIZER_VERSION}" "owasp-java-html-sanitizer-${SANITIZER_VERSION}.jar"; \
    for shim in java8-shim java10-shim; do \
        fetch "com/googlecode/owasp-java-html-sanitizer/${shim}/${SANITIZER_VERSION}" "${shim}-${SANITIZER_VERSION}.jar"; \
    done; \
    rm -rf esql-datasource-iceberg; \
    find . -maxdepth 2 -name 'owasp-java-html-sanitizer-*.jar' | while read -r old; do \
        d=$(dirname "$old"); rm -f "$old"; \
        for j in owasp-java-html-sanitizer java8-shim java10-shim; do \
            install -m 0644 -o root -g root "/tmp/${j}-${SANITIZER_VERSION}.jar" "$d/${j}-${SANITIZER_VERSION}.jar"; \
        done; \
    done; \
    rm -f /tmp/owasp-java-html-sanitizer-*.jar /tmp/java8-shim-*.jar /tmp/java10-shim-*.jar
RUN set -eu; \
    cd /usr/share/elasticsearch; \
    swap() { \
        curl -fsSL -o /tmp/new.jar "$MAVEN/$1/$2/$4/$2-$4.jar"; \
        echo "$(curl -fsSL "$MAVEN/$1/$2/$4/$2-$4.jar.sha1")  /tmp/new.jar" | sha1sum -c -; \
        found=$(find lib modules -name "$2-$3.jar"); \
        [ -n "$found" ] || { echo "no $2-$3.jar in this release"; exit 1; }; \
        for old in $found; do \
            rm -f "$old"; install -m 0644 -o root -g root /tmp/new.jar "$(dirname "$old")/$2-$4.jar"; \
        done; \
        rm -f /tmp/new.jar; \
    }; \
    swap org/apache/parquet parquet-hadoop-bundle 1.18.1 1.18.2; \
    for jar in bcprov-jdk18on bcpkix-jdk18on bcutil-jdk18on; do swap org/bouncycastle "$jar" 1.86 1.87; done; \
    for jar in json-smart accessors-smart; do swap net/minidev "$jar" 2.5.2 2.6.1; done
USER 1000:0
