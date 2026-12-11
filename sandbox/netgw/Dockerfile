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
# requirements.txt lifts msgpack, pyasn1 and urllib3 above the fixed
# versions. Rebuild on a host WITH internet; the containers run on
# an internal macvlan or the guarded egress bridge only.
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:03dcdbd5884394f64fe80fd54aff9ed7687af2a9d3e4ad09a62ff43c5d9a32f5

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tor tor-geoipdb dnsmasq-base python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# #4460: mitmproxy and its dependencies from requirements.lock, the
# hash-pinned lock of requirements.txt (scripts/python-locks.sh), installed by
# uv into its own venv on trixie's python3. uv is mounted from its
# digest-pinned image for this step only; its venv has no pip or setuptools.
# --no-deps: the lock is complete and carries overrides.txt's aioquic, which
# mitmproxy's own metadata still pins lower, so a re-resolve would refuse it.
COPY requirements.lock /tmp/requirements.lock
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    /opt/uv/uv venv --python /usr/bin/python3 /opt/mitm \
    && /opt/uv/uv pip install --no-cache --require-hashes --no-deps --python /opt/mitm/bin/python -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock \
    && useradd --system --no-create-home --uid 1100 --shell /usr/sbin/nologin mitm \
    && useradd --system --no-create-home --uid 1101 --shell /usr/sbin/nologin sbxdns \
    && install -d -o mitm -g mitm -m 0700 /home/mitm \
    && install -d -m 0755 /opt/netgw

COPY mitm-addon.py /opt/netgw/mitm-addon.py

# No ENTRYPOINT: netgw.py gives every container its own command and user
# (Tor, mitmproxy and the resolver each run as their own unprivileged account);
# an unconfigured start is nobody.
USER 65534:65534
CMD ["sh", "-c", "echo honeypot-sandbox-netgw: run a role command (tor, dnsmasq or mitmdump)"]
