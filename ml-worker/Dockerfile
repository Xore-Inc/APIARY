# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7 AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --index-strategy unsafe-best-match \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

LABEL maintainer="honeypot-stack"
LABEL description="ML anomaly detection worker for the honeypot stack"

WORKDIR /app

# System deps for PyTorch (CPU-only) and scipy
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=deps /install /usr/local

COPY . .

# Non-root user
RUN useradd -r -s /bin/false mlworker

# Model persistence volume -- created and chowned to mlworker BEFORE the
# volume mount happens, so a *fresh* named volume inherits writable
# ownership from the image instead of defaulting to root:root (a fresh
# volume on first mount copies in whatever the image already has at that
# path). Without this, the container's own cap_drop: [ALL] means not even
# `docker exec --user root` can chown it after the fact -- discovered when
# save_buffers() (#170) hit this on every cycle; retrain()'s _save() would
# have hit the identical error the first time a retrain fired (#65).
RUN mkdir -p /models && chown mlworker:mlworker /models
VOLUME ["/models"]

USER mlworker

CMD ["python", "-u", "worker.py"]
