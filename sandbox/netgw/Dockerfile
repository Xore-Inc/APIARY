# honeypot-sandbox-netgw:local — the services behind the per-run network modes
# of the Linux sandbox and CAPE (#4102 phase 3, #4157).
#
# One image, three roles, chosen by the command each container runs
# (netgw.py): Tor client (`tor`), logging resolver (`dnsmasq`) and the TLS
# interceptor (`/opt/mitm/bin/mitmdump`). INetSim keeps its own image
# (sandbox/windows/gateway/inetsim). The containers share one network
# namespace, the gateway's; the nft rules in it are applied from the host by
# netgw.py, so this image carries no NET_ADMIN user and no firewall tooling.
#
# mitmproxy is installed from PyPI at an exact version into its own venv. The
# upstream mitmproxy/mitmproxy image was not used: its Debian layer and Python
# dependencies carried fixable HIGH findings the base-image gate refuses, so
# the dependency pins below lift msgpack, pyasn1, urllib3 and setuptools above
# the fixed versions. Rebuild on a host WITH internet; the containers run on
# an internal macvlan or the guarded egress bridge only.
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:90cc3b51ed0f4f19011ceb917f8abbd558f8a4fce54d624144bd2ca10fb2089b

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tor tor-geoipdb dnsmasq-base python3 python3-venv ca-certificates \
    && python3 -m venv /opt/mitm \
    && /opt/mitm/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/mitm/bin/pip install --no-cache-dir \
        'mitmproxy==12.3.1' 'msgpack>=1.2.3' 'pyasn1>=0.6.5' 'urllib3>=2.8.0' 'setuptools>=78.1.1' \
    && useradd --system --no-create-home --uid 1100 --shell /usr/sbin/nologin mitm \
    && useradd --system --no-create-home --uid 1101 --shell /usr/sbin/nologin sbxdns \
    && install -d -o mitm -g mitm -m 0700 /home/mitm \
    && install -d -m 0755 /opt/netgw \
    && rm -rf /var/lib/apt/lists/*

COPY mitm-addon.py /opt/netgw/mitm-addon.py

# No ENTRYPOINT: netgw.py gives every container its own command and user
# (Tor, mitmproxy and the resolver each run as their own unprivileged account);
# an unconfigured start is nobody.
USER 65534:65534
CMD ["sh", "-c", "echo honeypot-sandbox-netgw: run a role command (tor, dnsmasq or mitmdump)"]
