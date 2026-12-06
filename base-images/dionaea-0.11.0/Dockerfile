# Derived base image (#3923): ghcr.io/xore-inc/base-dionaea:0.11.0.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
#
# dinotools/dionaea:latest is the 0.11.0 release (2020) on Ubuntu 18.04. Its
# fixable findings are all bionic packages (openssl/libssl1.1, libexpat1,
# libsasl2, libsystemd0/libudev1) whose fixes are in the public bionic
# archive, so an upgrade clears them. libemu2, which the consumer's
# libemu-build stage pins by exact version, has no bionic update and is left
# as it is.
FROM dinotools/dionaea:latest@sha256:6f06d0a6035c865cb60ef51bd96ff3b1f25ee4bfcd852dad3f551bc2d93464ca

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
