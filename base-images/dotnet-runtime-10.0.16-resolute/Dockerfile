# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-runtime:10.0.16-resolute.
# The Ubuntu fixes are applied at build time. The image also ships /usr/bin/pebble
# (a Go binary no package owns, built with an old Go; the gate flags its stdlib).
# Nothing in a dotnet image starts it, so it is removed rather than carried.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/runtime:10.0.16-resolute@sha256:12ef51767d216c4ec9f1093701ad00b334bcd1a7ee28c8bc611771dc9e7b3cb8

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble
