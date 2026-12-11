# uv (#4460): the official image, pinned by digest. It runs only in the deps
# stage; the final image gets the installed packages, not uv.
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# The packages from the hash-pinned lock (scripts/python-locks.sh), installed
# under /install; the final stage copies that tree over /usr/local.
FROM python:3.15-slim@sha256:63bb298d2b7b88f176f51b5189f54ce6535c997682ea70885d2132f5d473a8a5 AS deps
COPY --from=uv /uv /opt/uv/uv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/uv/uv pip install --no-cache --require-hashes \
    --python /usr/local/bin/python3 --prefix /install -r /tmp/requirements.lock

FROM python:3.15-slim@sha256:63bb298d2b7b88f176f51b5189f54ce6535c997682ea70885d2132f5d473a8a5

LABEL maintainer="honeypot-stack"
LABEL description="#154 phase 5: correlates real sensor events into campaigns and scores them against deterministic criticality rules"

WORKDIR /app

COPY --from=deps /install /usr/local

# decode_correlate.py/campaign_correlator.py/criticality_rules.py are the
# same, unmodified modules already proven against corpus.jsonl in CI (see
# tests/) -- this container runs the exact code that testing already
# covers, not a copy or a reimplementation.
COPY decode_correlate.py campaign_correlator.py criticality_rules.py worker.py ./

CMD ["python", "-u", "worker.py"]
