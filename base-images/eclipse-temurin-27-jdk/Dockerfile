# Derived base image (#3923): ghcr.io/xore-inc/base-eclipse-temurin:27-jdk.
# The upstream image below with the Ubuntu fixes (glibc, locales) applied at
# build time. Upstream also ships /usr/bin/pebble, a Go binary no package owns,
# built with an old Go (the gate flags its stdlib); nothing in a JDK image starts
# it, so it is removed rather than carried. The JDK itself is unchanged.
# See docs/CI-CD.md, "Derived base images".
FROM eclipse-temurin:27-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble \
    && java -version
