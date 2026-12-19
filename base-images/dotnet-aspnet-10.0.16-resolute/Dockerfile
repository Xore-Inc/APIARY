# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-aspnet:10.0.16-resolute.
# The Ubuntu fixes are applied at build time. The image also ships /usr/bin/pebble
# (a Go binary no package owns, built with an old Go; the gate flags its stdlib).
# Nothing in a dotnet image starts it, so it is removed rather than carried.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-resolute@sha256:624589046f9171f87f3976dedc1467a3d1ae34898cf3fbe7056e7164b86271eb

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble
