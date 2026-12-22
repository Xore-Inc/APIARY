# APIARY-owned proxy-scheme shim for the vendored Rev·Deck build. Never
# patch webui/ itself -- that's biniamf/ai-reverse-engineering's own tree at
# a pinned commit, not tracked in this repo. This file lives outside that
# tree: the Dockerfile next to it bakes it into the honeypot-revdeck image
# the ghidra swarm stack runs (#3587), and the legacy Compose service
# (docker-compose.ghidra.yml) bind-mounts it read-only.
#
# The bug: webui/app.py's own same-origin guard (_reject_cross_origin)
# rejects every state-changing route with 403 "cross-origin request is not
# allowed" whenever the browser's Origin header doesn't match
# request.host_url. request.host_url is built by Werkzeug from the raw
# connection gunicorn accepted, and this build configures zero proxy trust
# anywhere (no ProxyFix, no X-Forwarded-* handling at all -- confirmed by
# grepping the built image). Traefik terminates TLS at the public edge
# (vps/traefik/dynamic.yml's honeypot-revdeck router, entrypoint
# `websecure`) and relays plain HTTP from there through oauth2-proxy and a
# raw socat TCP bridge (vps/docker-compose.yml's socat-hp-revdeck) to this
# container, so request.host_url comes out "http://rev.<domain>/" while the
# browser's own Origin is "https://rev.<domain>" -- scheme-only mismatch.
# Confirmed live 2026-08-11 against the deployed container's own request
# log (POST /upload -> 403) before this fix existed.
#
# x_proto=1: Traefik is the only hop in this chain that actually derives
# X-Forwarded-Proto from anything real (the entrypoint TLS terminates on);
# oauth2-proxy and socat both relay it through unchanged rather than
# re-deriving or appending their own value, so there is exactly one
# trustworthy value to read here, not one per network hop.
# x_host=1: Host is already passed through byte-for-byte end to end
# (passHostHeader: true on the same Traefik router), so this is a no-op in
# practice today -- kept for correctness if that ever stops being true.
import os

import ghidra_assistant
from ghidra_client import GhidraClient
from werkzeug.middleware.proxy_fix import ProxyFix
from wsgi import app

app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)


# The Ghidra service needs a client token on every route (#3974), and the
# vendored client has no setting for one. Every call it makes goes through
# GhidraClient._request, so the header is added there. A configured but
# unreadable file stops the container: without it every analysis would fail
# with a 401 much later.
_token_file = os.environ.get("GHIDRA_SERVICE_TOKEN_FILE")
if _token_file:
    with open(_token_file, encoding="utf-8") as _handle:
        _ghidra_authorization = f"Bearer {_handle.read().strip()}"
    _unauthenticated_request = GhidraClient._request

    def _authenticated_request(self, method, path, **kwargs):
        headers = {**(kwargs.pop("headers", None) or {}), "Authorization": _ghidra_authorization}
        return _unauthenticated_request(self, method, path, headers=headers, **kwargs)

    GhidraClient._request = _authenticated_request


# Machine-readable next steps (#4173): APIARY's worker runs the steps Rev·Deck
# recommends as automatic follow-up turns, and reads them from a fenced
# ```next_steps JSON block at the end of each answer. Same "never patch webui/"
# reasoning as above: the instruction is appended to the vendored system prompt
# here, at import time. chat_completion_stream() reads the module-level
# SYSTEM_PROMPT when it starts a thread, so every new thread carries it. The
# worker repeats the instruction in its own request, so a container without
# this shim still produces the block most of the time. Must equal
# analysis/ghidra/worker/revdeck_followup.py NEXT_STEPS_PROTOCOL
# (test_revdeck_followup.py checks it).
NEXT_STEPS_PROTOCOL = (
    "Machine-readable next steps: end every final answer with one fenced code"
    " block whose info string is next_steps and whose body is a JSON array of"
    " at most 5 read-only follow-up steps you recommend, most useful first. "
    'Each step is an object: {"tool": "<exact name of one of your tools>", '
    '"function": "<function entry address like 0x401000 or exact function '
    'name, only when the step is about one specific function>", "args": '
    '{<optional tool arguments>}, "why": "<one sentence>"}. Name a function '
    "only if a tool result in this conversation showed it. Write [] when no "
    "further step is worth running. Do not mention the block in your prose."
)
if NEXT_STEPS_PROTOCOL not in ghidra_assistant.SYSTEM_PROMPT:
    ghidra_assistant.SYSTEM_PROMPT = ghidra_assistant.SYSTEM_PROMPT + "\n\n" + NEXT_STEPS_PROTOCOL


# Preset-prompts composer button: same "never patch webui/ itself" reasoning
# as the ProxyFix wrapping above. preset_prompts.js (this directory,
# bind-mounted read-only into webui/static/js/ alongside the vendored
# composer.js/app.js -- see docker-compose.ghidra.yml's revdeck service)
# does the actual DOM work; this hook's only job is getting a <script> tag
# for it onto every HTML page, since the vendored index.html template can't
# be edited to reference it directly.
#
# CSP-safe without a nonce: app.py's own Content-Security-Policy header sets
# script-src to same-origin only (no 'unsafe-inline', no nonce requirement
# for a same-origin src URL) -- confirmed by reading that header's own
# construction. A same-origin <script src> tag needs nothing special here.
#
# Registered after create_app() already added its own after_request hooks
# inside app.py (this decorator runs at import time, after that factory
# function returns), so Flask's LIFO after_request order runs this one
# FIRST, before app.py's own CSP/security-header hooks -- irrelevant here
# since this only rewrites the HTML body, never touches headers.
@app.after_request
def _inject_preset_prompts_script(response):
    if response.content_type and response.content_type.startswith("text/html"):
        body = response.get_data(as_text=True)
        if "</body>" in body:
            response.set_data(
                body.replace(
                    "</body>",
                    '<script defer src="/static/js/preset_prompts.js"></script></body>',
                    1,
                )
            )
    return response
