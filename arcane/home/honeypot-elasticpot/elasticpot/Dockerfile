# github.com/bontchev/elasticpot -- #1423: Elasticsearch decoy, vendored
# rather than reimplemented. GPL-3.0 licensed, confirmed directly against
# the vendored LICENSE file (same posture as Dionaea's GPL-2.0-or-later,
# already vendored here for equivalent internal/private use).
#
# NOT schmalle/ElasticpotPY (T-Pot's own historical choice, and the tool
# named in issue #1423): checked directly via `gh api repos/.../license` --
# it ships no LICENSE file at all and GitHub's own detector reports
# license: null, meaning no explicit permission is granted for use even
# internally. bontchev/elasticpot is a from-scratch rewrite crediting
# ElasticpotPY as one of its influences, is GPL-3.0, and has a real plugin
# architecture (output_plugins/jsonlog.py) with native JSON logging --
# no logging-format patch needed, unlike hellpot/router_patch.py or
# dionaea's own patches. It DOES need no_egress_patch.py -- see that
# file's own doc comment: honeypot.py unconditionally calls out to
# https://ident.me at startup (now caught, but still a 10s hang and a call
# this stack has no route for), which this stack's sensors deliberately
# don't have by default.
#
# #4277: pinned to v2.0.3 (57fdc0e, 2026-05, 143 commits past the 2020
# `develop` HEAD this used to pin) -- the project restructured
# (elasticpot.py -> honeypot.py, a new elasticpot/ package + setup.py,
# requirements.txt retired in favor of setup.py's install_requires) and
# is now the newest tagged release.
#
# Everything in elasticpot/data/etc/honeypot.cfg.base's [output_*] plugins
# defaults to `enabled = false`, including output_hpfeed (community
# threat-intel sharing) -- honeypot.cfg below only turns on output_jsonlog,
# matching this repo's declined-third-party-sharing stance
# (docs/community-threat-intel-sharing.md).
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ARG ELASTICPOT_REF=8f827e68377181db7680e0b04830f49c24148bac
WORKDIR /build
RUN git clone https://gitlab.com/bontchev/elasticpot /build \
 && git checkout "$ELASTICPOT_REF"
COPY no_egress_patch.py /tmp/no_egress_patch.py
RUN python3 /tmp/no_egress_patch.py
# setup.py's install_requires covers core + every output plugin's common
# deps (requests, pytz, twisted, service_identity, geoip2, maxminddb,
# configparser) -- only output_jsonlog is enabled (honeypot.cfg below),
# which needs nothing beyond core, so `pip install .` alone (no extras)
# installs exactly this set, at the newest versions pip resolves.
RUN python3 -m venv /elasticpot-env \
 && /elasticpot-env/bin/pip install --no-cache-dir --upgrade pip \
 && /elasticpot-env/bin/pip install --no-cache-dir . \
 # pip is never run at container runtime -- only carried into the final
 # image as part of this venv. Its own vendored bundle (pip/_vendor/*, plus
 # a BOM/vendor manifest) names old msgpack/urllib3/setuptools as pip's own
 # internal build dependencies, which is what the scan gate actually flags
 # (the real, installed packages above are current and clean). Dropping
 # the unused package removes the false target.
 && venv_site=$(/elasticpot-env/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))') \
 && rm -rf "$venv_site"/pip "$venv_site"/pip-*.dist-info

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
# apt-get upgrade (not just install): trivy flags libzstd1 HIGH
# (CVE-2026-124851) in this base's own Debian package set, fixed in a point
# release the base image's pin predates.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends netcat-openbsd \
 && rm -rf /var/lib/apt/lists/* \
 # This base image's own system pip (ensurepip, not the venv's own copy
 # already stripped in the build stage) carries the same vendored
 # old-package-version false target -- nothing here ever calls system pip.
 && rm -rf /usr/local/lib/python3.15/site-packages/pip \
           /usr/local/lib/python3.15/site-packages/pip-*.dist-info
COPY --from=build /elasticpot-env /elasticpot-env
COPY --from=build /build /elasticpot
COPY honeypot.cfg /elasticpot/honeypot.cfg
WORKDIR /elasticpot
# #4277: v2.0.3 moved the Elasticsearch wire-protocol response stubs
# core/protocol.py reads from into elasticpot/data/responses/ (bundled
# inside the package, resolved via paths.py's bundled()) -- but
# responses_dir itself (honeypot.py's set_options()) is still a plain
# workdir-relative path, defaulting to "responses", with no bundled()
# fallback of its own. Upstream's own `elasticpot init` scaffolds a new
# workdir by copying bundled('responses') into <workdir>/responses/ (see
# elasticpot/cli.py's cmd_init) -- this Dockerfile has never run that CLI
# (it invokes honeypot.py directly, same as before the restructure), so
# the same copy is done here instead. Without this, every faked
# Elasticsearch response 404s with "responses/banner.json: No such file
# or directory" -- confirmed live against the unpatched v2.0.3 build.
RUN cp -r /elasticpot/elasticpot/data/responses /elasticpot/responses

EXPOSE 9200

USER 65534

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["sh", "-c", "nc -z 127.0.0.1 9200 || exit 1"]

ENTRYPOINT ["/elasticpot-env/bin/python", "/elasticpot/honeypot.py"]
