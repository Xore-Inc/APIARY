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
# uv (#4460): the official image, pinned by digest. It is copied into the
# build stage only; the final image gets the venv, not uv.
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7 AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ARG ELASTICPOT_REF=8f827e68377181db7680e0b04830f49c24148bac
WORKDIR /build
RUN git clone https://gitlab.com/bontchev/elasticpot /build \
 && git checkout "$ELASTICPOT_REF"
COPY no_egress_patch.py /tmp/no_egress_patch.py
RUN python3 /tmp/no_egress_patch.py
# #4460: setup.py's install_requires (core plus every output plugin's common
# deps) is locked with hashes in requirements.elasticpot.lock
# (scripts/python-locks.sh) and installed by uv; elasticpot itself installs
# from the checkout with --no-deps. Only output_jsonlog is enabled
# (honeypot.cfg below). uv's venv carries no pip, so pip's vendored bundle
# (old msgpack/urllib3/setuptools the scan gate flagged) never lands in it.
COPY --from=uv /uv /opt/uv/uv
COPY requirements.elasticpot.lock /tmp/requirements.elasticpot.lock
RUN /opt/uv/uv venv --python /usr/local/bin/python3 /elasticpot-env \
 && /opt/uv/uv pip install --no-cache --require-hashes \
      --python /elasticpot-env/bin/python -r /tmp/requirements.elasticpot.lock \
 && /opt/uv/uv pip install --no-cache --no-deps --python /elasticpot-env/bin/python .

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7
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
