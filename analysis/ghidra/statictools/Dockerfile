# statictools — ssdeep/tlsh fuzzy hashing, lief structural parsing, capa
# capability tagging, and floss obfuscated-string extraction, as an isolated
# sidecar rather than a host pip install.
# See server.py's module docstring for why: worker/ghidra-worker.py is
# deliberately stdlib-only on the host, and these are exactly the compiled/
# C-extension dependencies that rule exists to keep off it.
# Digest moved to python:3.14-slim 3.14.10 (catch-up, 2026-11-28; B5a #3941 kept 3.14):
# python-flirt (pulled in by flare-capa) has no cp315 wheel and its pyo3 build
# fails on 3.15 (max 3.14), verified 2026-11-27. Follow-up: move to 3.15 once python-flirt ships a cp315 wheel.
FROM ghcr.io/xore-inc/base-python:3.14-slim@sha256:e9ceafdce131a1c0cf85ac3ecb95de4497699f1265c13763ddad586ade4c6647

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential libfuzzy-dev curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ssdeep's own packaging (last touched years ago) needs all four of these
# pinned/present before it will build at all, verified against a clean
# python:3.12-slim image (2026-08-01):
#   - setuptools<81: its setup.py does `import pkg_resources` at build time,
#     which setuptools removed in 81 (deprecated since 2025-11-30). Newer
#     setuptools installed and still failing is this, not a stale cache.
#   - --no-build-isolation: pip's isolated build env ignores the pin above
#     and fetches current setuptools regardless unless the build shares the
#     outer environment.
#   - six, cffi: imported directly by ssdeep/binding.py at build time; not
#     declared as build requirements, so pip's dependency resolution never
#     installs them on its own.
# flare-floss's own binary2strings dependency needs a C++11 compiler at
# build time (build-essential above already covers it, verified against
# this same base image, 2026-08-01 -- no separate package needed).

# lief is pinned like every other tool here (#2072): an unpinned install is
# exactly the "one version drift from breaking" risk this container exists to
# prevent -- lief crossed its 1.0 major boundary, and server.py talks to its
# API surface directly (machine_type/machine/cpu_type per format). CI reads
# this pin back out of this file when it exercises lief_parse(), so the
# version under test and the version shipped cannot drift apart.
RUN pip install --no-cache-dir -U pip 'setuptools<81' wheel six cffi \
    && pip install --no-cache-dir --no-build-isolation ssdeep \
    && pip install --no-cache-dir py-tlsh lief==1.0.0 flare-capa==9.4.0 flare-floss==3.1.1

# capa-rules must match capa's own version exactly (Mandiant's own
# requirement -- rule schema drifts between releases). Pinned by tag and
# verified by digest, same convention as GhidrAssist's release zip in
# ghidrassist/README.md: a third-party artifact pulled at build time gets a
# checksum, not just a URL.
ARG CAPA_RULES_VERSION=v9.4.0
ARG CAPA_RULES_SHA256=273591b11737181b3bdaac18964f23627cf10c21c2b143fc9be88e4a33217669
# the pipe ends in `sha256sum -c -`, whose exit status already decides this step
# hadolint ignore=DL4006
RUN curl -fsSL -o /tmp/capa-rules.tar.gz \
      "https://github.com/mandiant/capa-rules/archive/refs/tags/${CAPA_RULES_VERSION}.tar.gz" \
    && echo "${CAPA_RULES_SHA256}  /tmp/capa-rules.tar.gz" | sha256sum -c - \
    && mkdir -p /app/capa-rules \
    && tar -xzf /tmp/capa-rules.tar.gz -C /app/capa-rules --strip-components=1 \
    && rm /tmp/capa-rules.tar.gz

# capa's own library-function signatures (.sig files, used to recognise
# statically-linked library code so it isn't misidentified as sample logic)
# -- separate from capa-rules above, and NOT bundled into the flare-capa pip
# package the way capa's own CLI docs imply ("use embedded signatures by
# default"). Found live (#498): every capa call failed with "Using default
# signature path, but it doesn't exist" because nothing had ever fetched
# them. They live in the main capa repo (not capa-rules), same
# version-pinned-by-tag-and-digest convention as the rules above.
ARG CAPA_SIGS_VERSION=v9.4.0
ARG CAPA_SIGS_SHA256=562edd9617b23286e74d06f0115d99217a4df178e43925375af0c35d5cae8d66
# the pipe ends in `sha256sum -c -`, whose exit status already decides this step
# hadolint ignore=DL4006
RUN curl -fsSL -o /tmp/capa.tar.gz \
      "https://github.com/mandiant/capa/archive/refs/tags/${CAPA_SIGS_VERSION}.tar.gz" \
    && echo "${CAPA_SIGS_SHA256}  /tmp/capa.tar.gz" | sha256sum -c - \
    && mkdir -p /app/capa-sigs \
    && tar -xzf /tmp/capa.tar.gz -C /app/capa-sigs --strip-components=2 "capa-${CAPA_SIGS_VERSION#v}/sigs" \
    && rm /tmp/capa.tar.gz

# #4631: UPX's own decompressor for embedded.py. Most captured MIPS programs
# are UPX-packed; `upx -d` reads the compressed blocks and never runs the file.
ARG UPX_VERSION=5.3.1
ARG UPX_SHA256=a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad
RUN curl -fsSL -o /tmp/upx.tar.xz \
      "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-amd64_linux.tar.xz" \
    && echo "${UPX_SHA256}  /tmp/upx.tar.xz" > /tmp/upx.sha256 \
    && sha256sum -c /tmp/upx.sha256 \
    && mkdir -p /usr/local/share/doc/upx \
    && python3 -c "import tarfile; t = tarfile.open('/tmp/upx.tar.xz'); d = 'upx-${UPX_VERSION}-amd64_linux/'; [open(o, 'wb').write(t.extractfile(d + n).read()) for n, o in (('upx', '/usr/local/bin/upx'), ('COPYING', '/usr/local/share/doc/upx/COPYING'), ('LICENSE', '/usr/local/share/doc/upx/LICENSE'))]" \
    && chmod 0755 /usr/local/bin/upx \
    && rm /tmp/upx.tar.xz /tmp/upx.sha256 \
    && /usr/local/bin/upx --version | head -n 1

# #3564: ILSpy's command line for .NET programs (MIT), a self-contained native
# program: no .NET runtime. dotnet.py uses it to read samples, never to run
# them. The package signature and metadata stay out of the image.
ARG ILSPY_VERSION=11.3.0.10298
ARG ILSPY_SHA256=3b903b2d54eca2a1efa5299a4020acde4908edafd8a3162beb90e822f135fc03
RUN curl -fsSL -o /tmp/ilspy.nupkg \
      "https://api.nuget.org/v3-flatcontainer/ilspycmd.linux-x64/${ILSPY_VERSION}/ilspycmd.linux-x64.${ILSPY_VERSION}.nupkg" \
    && echo "${ILSPY_SHA256}  /tmp/ilspy.nupkg" > /tmp/ilspy.sha256 \
    && sha256sum -c /tmp/ilspy.sha256 \
    && python3 -c "import zipfile; open('/usr/local/bin/ilspycmd', 'wb').write(zipfile.ZipFile('/tmp/ilspy.nupkg').read('tools/any/linux-x64/ilspycmd'))" \
    && chmod 0755 /usr/local/bin/ilspycmd \
    && rm /tmp/ilspy.nupkg /tmp/ilspy.sha256 \
    && HOME=/tmp /usr/local/bin/ilspycmd --disable-updatecheck --version

# What the system libraries declare (MIT, declarations only). Without them
# ILSpy leaves async methods and native imports half decompiled.
ARG NETCORE_REF_VERSION=11.0.1
ARG NETCORE_REF_SHA256=bfac48f29c233676ff6e96e74f79f7e63cff0ba39bae052ba5ce4fc5a70ca497
ARG NETFX_REF_VERSION=1.0.3
ARG NETFX_REF_SHA256=8a7e348538e7eb91351696911689f49e3d4f63f8bab517432bbe159b8b1104a2
RUN curl -fsSL -o /tmp/core.nupkg \
      "https://api.nuget.org/v3-flatcontainer/microsoft.netcore.app.ref/${NETCORE_REF_VERSION}/microsoft.netcore.app.ref.${NETCORE_REF_VERSION}.nupkg" \
    && curl -fsSL -o /tmp/framework.nupkg \
      "https://api.nuget.org/v3-flatcontainer/microsoft.netframework.referenceassemblies.net48/${NETFX_REF_VERSION}/microsoft.netframework.referenceassemblies.net48.${NETFX_REF_VERSION}.nupkg" \
    && printf '%s  /tmp/core.nupkg\n%s  /tmp/framework.nupkg\n' "${NETCORE_REF_SHA256}" "${NETFX_REF_SHA256}" > /tmp/refs.sha256 \
    && sha256sum -c /tmp/refs.sha256 \
    && python3 -c "import pathlib, zipfile; [(pathlib.Path('/app/dotnet-refs', k).mkdir(parents=True), [pathlib.Path('/app/dotnet-refs', k, n.split('/')[-1]).write_bytes(z.read(n)) for z in [zipfile.ZipFile(f'/tmp/{k}.nupkg')] for n in z.namelist() if n.endswith('.dll') and '/Facades/' not in n]) for k in ('core', 'framework')]" \
    && rm /tmp/core.nupkg /tmp/framework.nupkg /tmp/refs.sha256

COPY server.py /app/server.py
COPY dotnet.py /app/dotnet.py
COPY embedded.py /app/embedded.py

# py-tlsh's compiled extension calls into libstdc++ (C++ exception-handling
# symbols like __gxx_personality_v0) but its own build doesn't declare
# libstdc++ as a needed shared library -- ldd on the built .so shows only
# libgcc_s/libc/ld-linux, no libstdc++.so.6, even though build-essential
# (providing it) is installed above. This is the well-known "a C++ Python
# extension got linked via the C compiler frontend, which doesn't
# auto-add -lstdc++ the way g++ does" packaging gap: the shared-object
# link step doesn't error on the unresolved symbol (most toolchains don't
# reject undefined symbols in a `-shared` build by default), so it only
# surfaces at import time. Found live during #787's homeserver reinstall
# (2026-08-09): every statictools container crash-looped on `import tlsh`
# with `undefined symbol: __gxx_personality_v0`. LD_PRELOAD-ing the
# library that's already installed on this same image (just never linked
# against) is the standard fix for this exact, well-known failure mode.
ENV LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libstdc++.so.6

# Non-root. capa needs the sample on disk (it has no stdin mode), so this
# service writes one file per request under $TMPDIR -- /tmp is world-writable
# by default, so 65534 can do that without owning anything else. It reads
# capa-rules/capa-sigs and its own code, and reads sample bytes into memory
# otherwise; it has no reason to write anywhere outside of that.
RUN chown -R 65534:65534 /app/capa-rules /app/capa-sigs
USER 65534:65534
EXPOSE 9091

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=5 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9091/v1/health', timeout=3).status==200 else 1)"]

ENTRYPOINT ["python3", "/app/server.py"]
