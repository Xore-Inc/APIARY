FROM dinotools/dionaea:latest@sha256:6f06d0a6035c865cb60ef51bd96ff3b1f25ee4bfcd852dad3f551bc2d93464ca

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
RUN python3 /tmp/tftp_patch.py \
    && python3 /tmp/printer_patch.py \
    && python3 /tmp/ftp_patch.py \
    && python3 /tmp/smb_exploit_patch.py \
    && python3 /tmp/sip_patch.py \
    && python3 /tmp/log_rotation_patch.py \
    && python3 /tmp/store_acl_patch.py \
    && python3 /tmp/mssql_patch.py \
    && rm /tmp/tftp_patch.py /tmp/printer_patch.py /tmp/ftp_patch.py /tmp/smb_exploit_patch.py /tmp/sip_patch.py /tmp/log_rotation_patch.py /tmp/store_acl_patch.py /tmp/mssql_patch.py
