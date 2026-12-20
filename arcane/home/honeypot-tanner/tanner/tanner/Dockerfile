# mushorg/tanner — built from source (no published Docker Hub image)
# Supports three run-modes: tanner | tannerapi | tannerweb
# Set `command:` in docker-compose.yml to the desired mode.
#
# Python 3.15 since #3941 B6. It was held on 3.10 because pylibinjection's
# 2014 sdist ships Cython C generated for Python <= 3.10 (PyCode_New's old
# 14-argument form). The .pyx is in the same sdist, so the build below
# regenerates the C with current Cython and compiles that instead; the sdist
# is pinned by hash. aioredis (dead, does not import on 3.11+) is replaced by
# redis.asyncio in compatibility_patch.py, which also carries the event-loop
# change Python 3.14 needs.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

LABEL maintainer="honeypot-stack"

RUN apt-get update && apt-get install -y --no-install-recommends \
      git \
      build-essential \
      libffi-dev \
      libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Pin the audited source revision. Building an unpinned master made dependency
# and emulator behaviour change whenever Dockge happened to rebuild the image.
ARG TANNER_REF=3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c
RUN git clone https://github.com/mushorg/tanner /opt/tanner \
 && git -C /opt/tanner checkout "$TANNER_REF" \
 && rm -rf /opt/tanner/.git

WORKDIR /opt/tanner

# The patch also rewrites requirements.txt, so it runs before the install.
COPY compatibility_patch.py /tmp/compatibility_patch.py
RUN python /tmp/compatibility_patch.py \
 && rm /tmp/compatibility_patch.py

# #4460: the dependencies come from requirements.tanner.lock, a hash-pinned
# lock of upstream's requirements.txt as compatibility_patch.py rewrites it
# (scripts/python-locks.sh), installed by uv into the venv. uv is mounted
# from its digest-pinned image for these steps only, so it never becomes a
# layer of this single-stage image.
COPY requirements.tanner.lock /tmp/requirements.tanner.lock
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    /opt/uv/uv venv --python /usr/local/bin/python /opt/tanner/tanner-env \
 && /opt/uv/uv pip install --no-cache --require-hashes \
      --python /opt/tanner/tanner-env/bin/python -r /tmp/requirements.tanner.lock \
 && rm /tmp/requirements.tanner.lock

# pylibinjection 0.2.4 (the latest release) from its hash-pinned sdist, with
# the shipped Python<=3.10 C replaced by a fresh Cython translation of the
# same .pyx. Cython (locked above, with the setuptools this build uses) is a
# build-only tool and is removed afterwards.
ARG PYLIBINJECTION_SDIST=https://files.pythonhosted.org/packages/15/ab/cb9def9573641030c30d1738b3eff3aca80ccfbfcc3080d3f40f54f43d19/pylibinjection-0.2.4.tar.gz
ARG PYLIBINJECTION_SHA256=7ec090b437c2024886af3e3185c2cae6166628ce2198c8a92c23307e35e50f42
# pipefail: the hash check below is a pipe, and a failed checksum must fail the build.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    cd /tmp \
 && python -c "import urllib.request; urllib.request.urlretrieve('${PYLIBINJECTION_SDIST}', 'pylibinjection.tar.gz')" \
 && echo "${PYLIBINJECTION_SHA256}  pylibinjection.tar.gz" | sha256sum -c - \
 && tar xzf pylibinjection.tar.gz \
 && rm pylibinjection-0.2.4/src/pylibinjection.c \
 && /opt/tanner/tanner-env/bin/cython -3 pylibinjection-0.2.4/src/pylibinjection.pyx -o pylibinjection-0.2.4/src/pylibinjection.c \
 && /opt/uv/uv pip install --no-cache --no-build-isolation --no-deps \
      --python /opt/tanner/tanner-env/bin/python ./pylibinjection-0.2.4 \
 && /opt/uv/uv pip uninstall --python /opt/tanner/tanner-env/bin/python cython \
 && rm -rf /tmp/pylibinjection.tar.gz /tmp/pylibinjection-0.2.4 \
 && /opt/tanner/tanner-env/bin/python -c "import pylibinjection; assert pylibinjection.detect_sqli(b'1 UNION SELECT password FROM users--')['sqli']"

RUN --mount=from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8,source=/uv,target=/opt/uv/uv \
    /opt/uv/uv pip install --no-cache --no-deps --python /opt/tanner/tanner-env/bin/python . \
 && /opt/tanner/tanner-env/bin/python -c "import redis.asyncio, mimesis, aiohttp; mimesis.Person('en').username()"

# #4278: setup.py's data_files have absolute targets ("/opt/tanner/db/",
# "/opt/tanner/data/"), which a wheel install puts under
# <venv>/lib/pythonX/site-packages/opt/tanner/... -- so the paths config.yaml
# names never existed: dorks.pickle and crawler_user_agents.txt were missing
# (dorks never loaded, session analysis could not open its files) and
# /opt/tanner/db was absent. The read-only data files are installed into
# /opt/tanner/data from the source tree instead (config.yaml points db_config
# and geo_db there), and /opt/tanner/db is left free for the SQLi emulator's
# working directory, a tmpfs in the compose file. The asserts fail the build
# if upstream renames a file.
RUN mkdir -p /opt/tanner/data \
 && cp tanner/data/dorks.pickle tanner/data/crawler_user_agents.txt \
       tanner/data/db_config.json tanner/data/GeoLite2-City.mmdb \
       tanner/files/engines/mako.py tanner/files/engines/tornado.py \
       /opt/tanner/data/ \
 && test -s /opt/tanner/data/dorks.pickle \
 && test -s /opt/tanner/data/GeoLite2-City.mmdb \
 && /opt/tanner/tanner-env/bin/python -c "import json, pickle; json.load(open('/opt/tanner/data/db_config.json')); assert len(pickle.load(open('/opt/tanner/data/dorks.pickle', 'rb'))) > 100"

ENV PATH="/opt/tanner/tanner-env/bin:$PATH"

# Runtime dirs — owned by nobody so the process can write to them.
# Log files go to /tmp/tanner (writable tmpfs) not /opt/tanner (read-only layer).
# /opt/tanner/db is the SQLite emulator's working directory (root_dir + "db/");
# compose mounts a tmpfs over it, the mkdir keeps `docker run` without one working.
RUN mkdir -p /tmp/tanner /opt/tanner/files /opt/tanner/db \
 && chown -R nobody:nogroup /tmp/tanner /opt/tanner /opt/tanner/files

USER nobody

CMD ["tanner"]
