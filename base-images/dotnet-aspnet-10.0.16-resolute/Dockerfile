# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-aspnet:10.0.16-resolute.
# The Ubuntu fixes are applied at build time. The image also ships /usr/bin/pebble
# (a Go binary no package owns, built with an old Go; the gate flags its stdlib).
# Nothing in a dotnet image starts it, so it is removed rather than carried.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-resolute@sha256:71f8a18b46c3ef17d1b9b5eb1dcaa99a81c67e3f3c9a450e617d7e2781127a27

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble
