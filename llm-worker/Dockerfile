# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b

LABEL maintainer="honeypot-stack"
LABEL description="Guarded local LLM analysis worker"

WORKDIR /app

COPY --from=deps /install /usr/local
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin llmworker

COPY contracts.py gpu_queue.py injection_suite.py injection_corpus.jsonl worker.py ./

USER 10001:10001

CMD ["python", "-u", "worker.py"]
