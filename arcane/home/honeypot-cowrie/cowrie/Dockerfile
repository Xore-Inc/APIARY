# Cowrie SSH/Telnet honeypot -- GPU server persona (Dell PowerEdge R7525 / dual EPYC 7742 / 2x A100)
# Preserves the two-stage build, uid 2000, sync-fs.py, and the dropin cache
# pre-build from the original honeypot-stack Dockerfile.
#
# Dynamic txtcmds (free / df / ss / top / proc/* ...) are generated at runtime
# by bin/gen-dynamic-txtcmds.py via the entrypoint wrapper so values differ
# between sessions and don't look static/canned.
#
# Scripts are placed in /cowrie/cowrie-git/bin/ -- a directory that already
# exists from the upstream git clone -- to avoid the custom /cowrie/bin/
# directory that caused 'exec: no such file or directory' on multi-stage builds.

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:90cc3b51ed0f4f19011ceb917f8abbd558f8a4fce54d624144bd2ca10fb2089b AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      git python3 python3-venv python3-pip \
      libssl-dev libffi-dev build-essential ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 2000 cowrie && useradd -u 2000 -g cowrie -d /cowrie -s /sbin/nologin cowrie

# #1488: pinned to an exact commit -- was an unpinned `--depth 1` HEAD
# clone, which is exactly how the honeyfs.py rewrite below silently landed
# and broke the entire honeyfs mechanism. Shallow-fetch of the exact commit,
# not a full clone, so this stays fast.
#
# #4277: v3.0.12 (ced855a) -> v3.1.10 (ce7cbcb4, 390 commits, newest tagged
# release). txtcmds_priority_patch.py's and service_request_log_patch.py's
# anchors re-checked against this checkout; only service_request_log_patch's
# class header needed re-anchoring (HoneyPotSSHTransport now extends the new
# KexMessageTransport mixin) -- see that file's own comment.
RUN git init -q /cowrie/cowrie-git \
 && cd /cowrie/cowrie-git \
 && git remote add origin https://github.com/cowrie/cowrie \
 && git fetch -q --depth 1 origin ce7cbcb4fa7fdaf6e9d6f453013ce116efd5f79c \
 && git checkout -q FETCH_HEAD

WORKDIR /cowrie/cowrie-git

# #2926: make a bare-name txtcmds_path overlay take priority over a
# same-named builtin -- upstream returned the builtin for both the bare and
# the path form (it keys self.commands by each), so this persona's overlay
# entries for free/uptime/w/id/... were silently unreachable however an
# attacker typed them. Scoped to bare names and an allow-list of
# argument-insensitive informational commands; see the patch's docstring
# for the two regressions that scoping prevents.
COPY txtcmds_priority_patch.py /tmp/txtcmds_priority_patch.py
RUN python3 /tmp/txtcmds_priority_patch.py && rm /tmp/txtcmds_priority_patch.py
# #3307: answer the CVE-2026-67279 auth-phase probe in the auth phase -- log
# SSH service requests other than ssh-userauth with the auth state and KEXINIT
# count, log a rekey before authentication was attempted, and REFUSE a
# channel open that arrives before any authentication was attempted instead of
# routing it. The refusal is the decoy's own auth fact, not
# hasattr(transport, "avatar"), which is the only thing that currently stops an
# unauthenticated client reaching the connection service; see the patch's
# docstring.
COPY service_request_log_patch.py /tmp/service_request_log_patch.py
RUN python3 /tmp/service_request_log_patch.py && rm /tmp/service_request_log_patch.py

# #4277: requirements-output.txt's txmongo==26.0.0 pins `pymongo<=4.18.2`,
# one fixable HIGH behind (CVE-2026-106435, fixed in 4.18.3) -- the same
# shape upstream's own file already handles twice in its comments (s3's
# botocore disabled as "too large", Oracle Cloud's oci disabled because it
# "downgrades our cryptography package to vulnerable version"): an optional
# output integration whose own pin drags in a vulnerable transitive
# dependency. mongodb output is not configured in this stack's cowrie.cfg
# (no [output_mongodb] section), so txmongo is dropped from the installed
# set here -- the file itself is upstream's, left unedited; this filters the
# one line that would install a package we never use and cannot clear the
# gate with, rather than disabling it upstream never would.
RUN python3 -m venv /cowrie/cowrie-env \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir -r requirements.txt \
 && if [ -f requirements-output.txt ]; then \
        grep -v '^txmongo' requirements-output.txt > /tmp/requirements-output.filtered.txt; \
        /cowrie/cowrie-env/bin/pip install --no-cache-dir -r /tmp/requirements-output.filtered.txt; \
        rm /tmp/requirements-output.filtered.txt; \
    fi \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir .

# #1488: the old `cowrie.shell.fs.CowrieFilesystem('/').fs` snippet this
# replaced no longer exists in current Cowrie (renamed to HoneyPotFilesystem
# as part of the honeyfs.py rewrite) and was failing silently behind
# `|| true`. `createfs` (a real installed console script, walking this
# builder stage's own root filesystem as the template) is upstream's own
# documented replacement -- same node format bin/sync-fs.py already merges
# onto, no `|| true`: a real failure here should fail the build.
#
# #1487: this baseline pickle is built to fs.pickle.dist, not the live
# share/cowrie/fs.pickle path -- see the honeyfs.dist comment below for why.
RUN mkdir -p share/cowrie \
 && /cowrie/cowrie-env/bin/createfs -l / -d 100 -o fs.pickle.dist

# Static honeyfs and txtcmds.
#
# #1487: honeyfs lands at honeyfs.dist, not the live honeyfs/ path.
# compose.yml now bind-mounts honeyfs/ and share/cowrie/ from the host (same
# reasoning as cowrie.cfg/userdb.txt's existing bind mounts) so the
# honeyfs-implant service (arcane/home/honeypot-cowrie/honeyfs-implant/) can
# write a new artifact into a persona's fake filesystem live, without a
# rebuild -- planting a file into a running container is not enough on its
# own, since fs.pickle (not the directory listing) is what Cowrie's `ls`
# actually consults (see bin/sync-fs.py's own docstring). A bind mount would
# shadow this image's own baked content with an empty host directory on
# first run, so the real content stays here, outside the mount points, as a
# seed source entrypoint.sh copies from on first boot.
#
# #2926: txtcmds lands at txtcmds.dist for the same reason, one mount type
# further along -- compose.yml tmpfs-mounts /cowrie/cowrie-git/txtcmds (the
# generator rewrites it every boot, so it is deliberately ephemeral), and a
# tmpfs masks whatever the image baked at that path. Before this, every
# committed overlay file the generator does NOT rewrite -- netstat, ps, id,
# lspci, who, klist, nmap, nvcc, nvidia-smi, wbinfo, smbstatus, dmesg,
# mount -- simply did not exist in a running container. entrypoint.sh seeds
# the tmpfs from .dist before running the generator.
COPY honeyfs/   /cowrie/cowrie-git/honeyfs.dist/
COPY txtcmds/   /cowrie/cowrie-git/txtcmds.dist/

# sync-fs.py now also runs at every container startup (entrypoint.sh) to
# merge whatever's live in the bind-mounted honeyfs/ into fs.pickle -- kept
# here as a permanent runtime script, not a /tmp scratch file.
COPY bin/sync-fs.py /cowrie/cowrie-git/bin/sync-fs.py
RUN /cowrie/cowrie-env/bin/python3 /cowrie/cowrie-git/bin/sync-fs.py \
      /cowrie/cowrie-git/fs.pickle.dist \
      /cowrie/cowrie-git/honeyfs.dist

ENV PYTHONPATH="/cowrie/cowrie-git/src"
RUN /cowrie/cowrie-env/bin/python3 /cowrie/cowrie-git/bin/regen-dropin.cache

# Place both runtime scripts inside the existing cowrie-git/bin/ directory
# so the --from=builder copy lands them in a path that is guaranteed to exist.
COPY bin/gen-dynamic-txtcmds.py /cowrie/cowrie-git/bin/gen-dynamic-txtcmds.py
COPY bin/healthcheck-probe.py   /cowrie/cowrie-git/bin/healthcheck-probe.py
COPY bin/entrypoint.sh           /cowrie/cowrie-git/bin/entrypoint.sh
RUN chmod +x \
      /cowrie/cowrie-git/bin/entrypoint.sh \
      /cowrie/cowrie-git/bin/gen-dynamic-txtcmds.py \
      /cowrie/cowrie-git/bin/healthcheck-probe.py

# pip is never run at container runtime (installs are finished here, in the
# builder stage) -- only carried into the final image as part of the venv
# this COPY --from=builder below. Its own vendored bundle (pip/_vendor/*,
# plus a BOM/vendor manifest) names an old setuptools (70.3.0) as one of
# pip's internal build dependencies, which is what the scan gate actually
# flags (confirmed: `pip show setuptools` in this venv reports the real,
# current, clean install; the flagged path is under pip's own tree).
# Dropping the unused package removes the false target.
RUN set -eu; venv_site=$(/cowrie/cowrie-env/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))'); \
    rm -rf "$venv_site"/pip "$venv_site"/pip-*.dist-info

RUN chown -R cowrie:cowrie /cowrie

# ---- Stage 2: lean runtime ----
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:90cc3b51ed0f4f19011ceb917f8abbd558f8a4fce54d624144bd2ca10fb2089b

ENV DEBIAN_FRONTEND=noninteractive
# #3964: upgrade the packages this layer inherits from the trixie-slim digest to
# the Debian security fixes it predates (zlib1g CVE-2026-85091 and libzstd1
# CVE-2026-124851 are fixable in the pinned digest). A fix we can apply
# ourselves is applied here, not exempted.
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 libssl3 ca-certificates tzdata \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 2000 cowrie && useradd -u 2000 -g cowrie -d /cowrie -s /sbin/nologin cowrie

COPY --from=builder --chown=cowrie:cowrie /cowrie /cowrie

COPY cowrie.cfg  /cowrie/cowrie-git/etc/cowrie.cfg
COPY userdb.txt  /cowrie/cowrie-git/etc/userdb.txt

ENV PATH="/cowrie/cowrie-env/bin:$PATH"
ENV PYTHONPATH="/cowrie/cowrie-git/src"
ENV PYTHONUNBUFFERED=1

WORKDIR /cowrie/cowrie-git
USER cowrie

EXPOSE 2222 2223
ENTRYPOINT ["/cowrie/cowrie-git/bin/entrypoint.sh"]
