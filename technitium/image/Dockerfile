# Technitium DNS Server built from source (#3923). The upstream image
# (technitium/dns-server:15.6.2) carries findings in the ASP.NET Core runtime it
# is built on. This builds the same release from the tagged sources, as the
# project's build.md describes (TechnitiumLibrary, then DnsServerApp publish),
# on the patched .NET SDK, and runs it on the current aspnet runtime, with the
# same packages and layout as upstream's own Dockerfile (libmsquic for
# DNS-over-QUIC, dig/ping/curl for troubleshooting, /etc/dns as config folder).
# The commits are the tagged releases: DnsServer v15.6.2 and TechnitiumLibrary
# dns-server-v15.6.2. This node is the secondary of a cluster whose members must
# agree on the major version (see compose.yml); a release bump changes both
# commits together. #4783: Microsoft.Bcl.Cryptography 10.0.2 (transitive) is raised to
# 10.0.16, the release that fixes CVE-2026-128145.
FROM ghcr.io/xore-inc/base-dotnet-sdk:10.0.405@sha256:5230b9a79aaf59fc24695e72a17dc7932e0c94427c6b265b300ff19fbb64c546 AS build
ARG DNSSERVER_COMMIT=0dd592aad21eced4221a9a46204cb1a299972ca0
ARG LIBRARY_COMMIT=4a5a530ac6c4114e72216e0b9c74208a7a5e3fa0
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN for r in "TechnitiumLibrary:${LIBRARY_COMMIT}" "DnsServer:${DNSSERVER_COMMIT}"; do \
      name="${r%%:*}"; sha="${r##*:}"; \
      git init -q "$name" \
      && git -C "$name" remote add origin "https://github.com/TechnitiumSoftware/$name.git" \
      && git -C "$name" fetch -q --depth 1 origin "$sha" \
      && git -C "$name" checkout -q FETCH_HEAD; \
    done
RUN dotnet build TechnitiumLibrary/TechnitiumLibrary.ByteTree/TechnitiumLibrary.ByteTree.csproj -c Release \
    && dotnet build TechnitiumLibrary/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj -c Release \
    && dotnet build TechnitiumLibrary/TechnitiumLibrary.Security.OTP/TechnitiumLibrary.Security.OTP.csproj -c Release \
    && dotnet add DnsServer/DnsServerApp/DnsServerApp.csproj package Microsoft.Bcl.Cryptography --version 10.0.16 --no-restore \
    && dotnet publish DnsServer/DnsServerApp/DnsServerApp.csproj -c Release

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:48d998547a4ababd526e52f9d11420393ca8671648025978813ec7f46feae8b4
ADD --link https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb /
RUN dpkg -i packages-microsoft-prod.deb && rm packages-microsoft-prod.deb \
    && apt-get update \
    && apt-get install -y libmsquic dnsutils iputils-ping curl \
    && apt-get -y upgrade \
    && apt-get clean -y && rm -rf /var/lib/apt/lists/* \
    && mkdir /etc/dns
WORKDIR /opt/technitium/dns
COPY --from=build /src/DnsServer/DnsServerApp/bin/Release/publish /opt/technitium/dns
ENTRYPOINT ["/usr/bin/dotnet", "/opt/technitium/dns/DnsServerApp.dll"]
CMD ["/etc/dns"]
EXPOSE 53/udp 53/tcp 853/udp 853/tcp 443/udp 443/tcp 80/tcp 8053/tcp 5380/tcp 53443/tcp 67/udp
LABEL org.opencontainers.image.title="Technitium DNS Server" \
      org.opencontainers.image.version="15.6.2" \
      org.opencontainers.image.vendor="Technitium" \
      org.opencontainers.image.source="https://github.com/TechnitiumSoftware/DnsServer" \
      org.opencontainers.image.url="https://technitium.com/dns/"
