# #4013: libemu with the SIGFPE hazards removed. The packaged libemu (Ubuntu
# 18.04, 0.2.0+git20120122) divides by zero in emu_hashtable_search() for a
# one-byte 0xe8 chunk, which dionaea's filter_emu hands it from any port, and
# overflows the host's idiv on a guest INT_MIN / -1. See libemu_patch.py.
# Built from the same package source the image installed, on the same base,
# so the ABI is the one emu.so was linked against. The stage's last step runs
# tests/libemu_sigfpe_repro.c against the new library and fails the build if
# any of the crashing inputs still kills the process.
FROM ghcr.io/xore-inc/base-dionaea:0.11.0@sha256:252f6037e168d79e2daeb73d9de3e90a1c950e988c09408626fdb7c7257f8fdc AS libemu-build
# libemu2 is in bionic/universe; deb-src lines are added from the image's own
# deb lines, so the source comes from the same mirrors (retried like the
# runtime stage's apt step below). Pinned to the exact package version the
# image has installed.
RUN set -eux; \
    printf '%s\n' 'Acquire::Retries "3";' 'Acquire::http::Timeout "20";' 'Acquire::https::Timeout "20";' \
        > /etc/apt/apt.conf.d/80-ci-resilient; \
    sed -n 's/^deb /deb-src /p' /etc/apt/sources.list > /tmp/deb-src.list; \
    cat /tmp/deb-src.list >> /etc/apt/sources.list; \
    rm -f /tmp/deb-src.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends build-essential autoconf automake libtool pkg-config dpkg-dev patch; \
    rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY libemu_patch.py /build/libemu_patch.py
COPY tests/libemu_sigfpe_repro.c /build/libemu_sigfpe_repro.c
RUN set -eux; \
    ver="$(dpkg-query -W -f='${Version}' libemu2)"; \
    test "$ver" = "0.2.0+git20120122-1.2build1"; \
    apt-get update; \
    apt-get source --download-only "libemu2=$ver"; \
    dpkg-source -x ./libemu_*.dsc libemu-src; \
    python3 /build/libemu_patch.py /build/libemu-src; \
    cd libemu-src; \
    autoreconf -vi; \
    ./configure --prefix=/usr; \
    make -j"$(nproc)" -C src; \
    ls src/.libs/libemu.so.2.0.0; \
    # the unpatched package must crash on the harness (proves it tests something) and the patched build must not
    gcc -O1 -I include -o /build/repro-old /build/libemu_sigfpe_repro.c /usr/lib/libemu.so.2; \
    if /build/repro-old; then echo "harness did not crash the packaged libemu" >&2; exit 1; fi; \
    gcc -O1 -I include -o /build/repro-new /build/libemu_sigfpe_repro.c src/.libs/libemu.so.2.0.0; \
    LD_LIBRARY_PATH=/build/libemu-src/src/.libs /build/repro-new; \
    mkdir -p /out; cp src/.libs/libemu.so.2.0.0 /out/libemu.so.2.0.0

FROM ghcr.io/xore-inc/base-dionaea:0.11.0@sha256:252f6037e168d79e2daeb73d9de3e90a1c950e988c09408626fdb7c7257f8fdc

# getfacl/setfacl, for store_acl_patch.py. A captured payload is hardlinked
# into download.dir, and a hardlink carries the inode's permissions rather than
# the directory's default ACL -- so the one entry that lets the inventory
# worker read the sample has to be applied explicitly (#1789).
#
# The base image is Ubuntu 18.04 (bionic) and its sources.list points at
# archive.ubuntu.com / security.ubuntu.com. GitHub-hosted runners time out on
# those hosts intermittently, so the step retries with apt timeouts and then
# tries regional/official mirrors that carry the same bionic suites. The
# first entry is the upstream archive, so a healthy network changes nothing.
# Each mirror is applied to a copy of the original sources.list, which is
# restored afterwards, so the image keeps its upstream sources.
ARG APT_MIRRORS="http://archive.ubuntu.com/ubuntu http://de.archive.ubuntu.com/ubuntu http://mirrors.edge.kernel.org/ubuntu"
RUN set -eux; \
    printf '%s\n' \
        'Acquire::Retries "3";' \
        'Acquire::http::Timeout "20";' \
        'Acquire::https::Timeout "20";' \
        > /etc/apt/apt.conf.d/80-ci-resilient; \
    cp /etc/apt/sources.list /etc/apt/sources.list.upstream; \
    ok=; \
    for mirror in ${APT_MIRRORS}; do \
        sed -e "s|http://archive.ubuntu.com/ubuntu|${mirror}|g" \
            -e "s|http://security.ubuntu.com/ubuntu|${mirror}|g" \
            /etc/apt/sources.list.upstream > /etc/apt/sources.list; \
        if apt-get update > /tmp/apt-update.log 2>&1 \
            && ! grep -q 'Failed to fetch\|Some index files failed' /tmp/apt-update.log; then \
            ok=1; break; \
        fi; \
        echo "apt-get update failed via ${mirror}, trying the next mirror" >&2; \
    done; \
    test -n "$ok" || { cat /tmp/apt-update.log >&2; exit 1; }; \
    apt-get install -y --no-install-recommends acl; \
    cp /etc/apt/sources.list.upstream /etc/apt/sources.list; \
    rm -f /etc/apt/sources.list.upstream /tmp/apt-update.log; \
    rm -rf /var/lib/apt/lists/*

# #4013: the patched libemu replaces the package's file (same soname and path,
# so emu.so loads it unchanged).
COPY --from=libemu-build /out/libemu.so.2.0.0 /usr/lib/libemu.so.2.0.0
RUN ldconfig

# No USER directive: the base image already runs as root by default
# (confirmed via `docker inspect --format '{{.Config.User}}'`, empty) so
# dionaea can bind its privileged ports (21, 69, 445, ...); this Dockerfile
# must not change that.
COPY tftp_patch.py /tmp/tftp_patch.py
COPY printer_patch.py /tmp/printer_patch.py
COPY ftp_patch.py /tmp/ftp_patch.py
COPY smb_exploit_patch.py /tmp/smb_exploit_patch.py
COPY sip_patch.py /tmp/sip_patch.py
COPY log_rotation_patch.py /tmp/log_rotation_patch.py
COPY store_acl_patch.py /tmp/store_acl_patch.py
COPY mssql_patch.py /tmp/mssql_patch.py
COPY mongo_patch.py /tmp/mongo_patch.py
COPY mqtt_patch.py /tmp/mqtt_patch.py
RUN python3 /tmp/tftp_patch.py \
    && python3 /tmp/printer_patch.py \
    && python3 /tmp/ftp_patch.py \
    && python3 /tmp/smb_exploit_patch.py \
    && python3 /tmp/sip_patch.py \
    && python3 /tmp/log_rotation_patch.py \
    && python3 /tmp/store_acl_patch.py \
    && python3 /tmp/mssql_patch.py \
    && python3 /tmp/mongo_patch.py \
    && python3 /tmp/mqtt_patch.py \
    && rm /tmp/tftp_patch.py /tmp/printer_patch.py /tmp/ftp_patch.py /tmp/smb_exploit_patch.py /tmp/sip_patch.py /tmp/log_rotation_patch.py /tmp/store_acl_patch.py /tmp/mssql_patch.py /tmp/mongo_patch.py /tmp/mqtt_patch.py
