# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7 AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

LABEL maintainer="honeypot-stack"
LABEL description="Guarded local LLM analysis worker"

WORKDIR /app

COPY --from=deps /install /usr/local
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin llmworker

COPY contracts.py gpu_queue.py injection_suite.py injection_corpus.jsonl worker.py ./

USER 10001:10001

CMD ["python", "-u", "worker.py"]
