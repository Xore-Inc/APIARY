# Derived base image (#3923): ghcr.io/xore-inc/base-dotnet-aspnet:10.0.16-azurelinux3.0.
# Azure Linux fixes applied at build time (tdnf upgrade): the pinned digest lags the distribution.
# See docs/CI-CD.md, "Derived base images".
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-azurelinux3.0@sha256:1d1cc18e4952d44d45a89efb21b4f70bc8a1a9b64eccea575dcf5c1b2c99b2ea

RUN tdnf -y upgrade && tdnf clean all
