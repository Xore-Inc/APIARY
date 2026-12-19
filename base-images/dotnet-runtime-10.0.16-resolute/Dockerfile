# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-runtime:10.0.16-resolute.
# The Ubuntu fixes are applied at build time. The image also ships /usr/bin/pebble
# (a Go binary no package owns, built with an old Go; the gate flags its stdlib).
# Nothing in a dotnet image starts it, so it is removed rather than carried.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/runtime:10.0.16-resolute@sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble
