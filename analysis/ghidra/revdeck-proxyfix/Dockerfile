# Rev·Deck (biniamf/ai-reverse-engineering) as an image CI builds and pushes
# to GHCR (ghcr.io/xore-inc/honeypot-revdeck, #3587), so the `ghidra` swarm
# stack can run it by digest. A worker node cannot pull a local tag, and the
# Compose build needed a hand-cloned checkout next to the compose file.
#
# The upstream source is fetched by BuildKit at exactly the pinned commit
# (the same REVDECK_REF as analysis/ghidra/install-analysis-host.sh; bump both
# together). The steps after that mirror upstream's own webui/Dockerfile at
# that commit: non-root appuser (uid 10001), /data and /var/log/revdeck as the
# only writable paths, the vendored Mermaid integrity gate, gunicorn.
#
# Two differences from upstream's file:
# - The base is the fleet's digest-pinned Python base instead of the unpinned
#   python:3.10.15-slim-bookworm, so the base-image CVE gate and the re-pin
#   flow cover it like every other image here.
# - APIARY's two files in this directory are baked in instead of bind-mounted
#   (wsgi_proxyfix.py and preset_prompts.js explain themselves), and the
#   command runs the ProxyFix shim, as the Compose service did.
FROM scratch AS upstream
ADD https://github.com/biniamf/ai-reverse-engineering.git#741520f4756f0e0758eba0faa0cd12a58220deca /

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:da3c44e44a68c7b1404d5a54e053d24cef3ef22c941c50705576eaeab2cb11e7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app /data/chats /var/log/revdeck \
    && chown -R appuser:appuser /app /data /var/log/revdeck

WORKDIR /app

COPY --from=upstream /requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

COPY --from=upstream /webui/ /app/webui/
# Upstream's build-time gate: every vendored Mermaid file matches its
# committed SHA-256 manifest.
RUN python /app/webui/verify_vendor.py

COPY wsgi_proxyfix.py /app/webui/wsgi_proxyfix.py
COPY preset_prompts.js /app/webui/static/js/preset_prompts.js

ENV CHATS_DIR=/data/chats \
    HOST=0.0.0.0 \
    PORT=5000 \
    DEBUG=false \
    LOG_LEVEL=INFO \
    GUNICORN_BIND=0.0.0.0:5000

EXPOSE 5000
# appuser, numeric so the runtime never has to resolve the name.
USER 10001:10001
WORKDIR /app/webui

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3).status==200 else 1)"]

CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi_proxyfix:app"]
