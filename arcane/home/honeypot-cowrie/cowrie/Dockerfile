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

# uv (#4460): the official image, pinned by digest. It is copied into the
# build stage only; the final image gets the venv, not uv.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:8ba306b76bfefd1e0e07206e0bddc97c517813078e9b1420585687d07d5d85bf AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      git python3 \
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
# Reply to an exec request before running it, as the protocol orders it and
# as cowrie already does for shell; see the patch's docstring.
COPY exec_reply_patch.py /tmp/exec_reply_patch.py
RUN python3 /tmp/exec_reply_patch.py && rm /tmp/exec_reply_patch.py
# Login policy with a fixed set of accounts, private to the installation; see
# account_auth.py.
COPY account_auth.py account_auth_patch.py /tmp/
RUN python3 /tmp/account_auth_patch.py /tmp/account_auth.py \
 && rm /tmp/account_auth.py /tmp/account_auth_patch.py

# #4460: the dependencies come from requirements.cowrie.lock, a hash-pinned
# lock of upstream's requirements.txt at the commit above
# (scripts/python-locks.sh), installed by uv into a venv on trixie's python3.
# Upstream's optional output-plugin requirements stay out, as they always
# did in practice: see requirements.cowrie.txt for why the old pip step never
# installed them. Cowrie itself installs from the checkout with --no-deps.
# uv's venv carries no pip, so nothing of pip's vendored tree reaches the
# image.
COPY --from=uv /uv /opt/uv/uv
COPY requirements.cowrie.lock /tmp/requirements.cowrie.lock
RUN /opt/uv/uv venv --python /usr/bin/python3 /cowrie/cowrie-env \
 && /opt/uv/uv pip install --no-cache --require-hashes \
      --python /cowrie/cowrie-env/bin/python -r /tmp/requirements.cowrie.lock \
 && /opt/uv/uv pip install --no-cache --no-deps --python /cowrie/cowrie-env/bin/python . \
 && rm /tmp/requirements.cowrie.lock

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

RUN chown -R cowrie:cowrie /cowrie

# ---- Stage 2: lean runtime ----
FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:8ba306b76bfefd1e0e07206e0bddc97c517813078e9b1420585687d07d5d85bf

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
