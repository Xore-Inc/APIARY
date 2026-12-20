# Derived base image (#3923): ghcr.io/xore-inc/base-kibana:9.6.0.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (curl, glibc, openssl, python, sqlite, ...) applied with microdnf;
# - the node modules the gate flags are replaced in place with their fixed releases:
#   cross-spawn 7.0.6 -> 7.1.1, dompurify 3.4.17 -> 3.5.0, minimatch 11.0.4 -> 11.0.7,
#   ws 8.22.0 -> 8.23.0, tedious 20.0.0 -> 20.4.1 (same majors) and tar 7.5.22 -> 8.0.2 (the 7.x line has no fix
#   for most of its findings; tar 8 has no dependencies of its own). Each package is
#   installed with its dependencies by npm in a throwaway stage (Debian's own npm,
#   which does not use the tar module being replaced) and copied over the old
#   directory with the dependencies nested next to it, so no other module sees a
#   different version.
# The change is exercised against a live Elasticsearch (Kibana starts, answers its
# status API and a saved-object request) before a re-pin merges. Review trigger: a
# Kibana 9.6.1 or later that ships these modules fixed.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/kibana/kibana:9.6.0@sha256:3f5058edf5156bd99aa0c0fb0dac50a662f46e87b56fbbc64a98aa4b21a1e3d4 AS upstream

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:03dcdbd5884394f64fe80fd54aff9ed7687af2a9d3e4ad09a62ff43c5d9a32f5 AS modules
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y install --no-install-recommends nodejs npm ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# every spec in the loop is pinned to an exact version
# hadolint ignore=DL3016
RUN set -eu; \
    for spec in cross-spawn@7.1.1 dompurify@3.5.0 minimatch@11.0.7 ws@8.23.0 tedious@20.4.1 tar@8.0.2; do \
        name=${spec%@*}; \
        mkdir -p "/stage/$name"; cd "/stage/$name"; \
        npm install --omit=dev --ignore-scripts --no-audit --no-fund --no-package-lock --prefix . "$spec"; \
        mkdir -p "/out/$name"; \
        cp -a "node_modules/$name/." "/out/$name/"; \
        rm -rf "/out/$name/node_modules"; \
        for dep in node_modules/* node_modules/.bin; do \
            [ "$dep" = "node_modules/$name" ] && continue; [ "$dep" = "node_modules/.bin" ] && continue; \
            mkdir -p "/out/$name/node_modules"; cp -a "$dep" "/out/$name/node_modules/"; \
        done; \
    done; \
    ls /out

FROM upstream
USER root
RUN microdnf -y upgrade && microdnf clean all
RUN for p in cross-spawn dompurify minimatch ws tedious tar; do rm -rf "/usr/share/kibana/node_modules/$p"; done
COPY --from=modules --chown=root:root /out/ /usr/share/kibana/node_modules/
RUN chown -R root:root /usr/share/kibana/node_modules/cross-spawn /usr/share/kibana/node_modules/dompurify /usr/share/kibana/node_modules/minimatch /usr/share/kibana/node_modules/ws /usr/share/kibana/node_modules/tedious /usr/share/kibana/node_modules/tar \
    && chmod -R go-w,a+rX /usr/share/kibana/node_modules/cross-spawn /usr/share/kibana/node_modules/dompurify /usr/share/kibana/node_modules/minimatch /usr/share/kibana/node_modules/ws /usr/share/kibana/node_modules/tedious /usr/share/kibana/node_modules/tar
USER 1000:0
