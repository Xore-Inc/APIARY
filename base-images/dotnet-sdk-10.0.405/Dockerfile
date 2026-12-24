# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-sdk:10.0.405.
# The Ubuntu fixes are applied at build time. The SDK also ships the developer tool
# dotnet-user-jwts, whose deps.json pins Microsoft.Bcl.Cryptography 10.0.2
# (CVE-2026-128145, fixed in 10.0.16); the tool only issues development JWTs for
# ASP.NET projects and is not used by builds, so it is removed. dotnet-dev-certs,
# -format, -user-secrets and -watch stay.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/sdk:10.0.405@sha256:5545bf4f5f5188257bfb050ddc66001bb2307f92d198d637108ffd9e397ec644

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /usr/share/dotnet/sdk/*/DotnetTools/dotnet-user-jwts \
    && dotnet --version
