# APIARY-owned proxy-scheme shim for the vendored Rev·Deck build. Never
# patch webui/ itself -- that's biniamf/ai-reverse-engineering's own tree,
# cloned by hand into ./revdeck/ai-reverse-engineering
# (docker-compose.ghidra.yml's own comment), not tracked in this repo, and
# liable to be silently reset by a future re-clone. This file lives outside
# that tree and is bind-mounted in read-only at container start instead.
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
from werkzeug.middleware.proxy_fix import ProxyFix

import ghidra_assistant
from wsgi import app

app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)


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
    'Machine-readable next steps: end every final answer with one fenced code'
    ' block whose info string is next_steps and whose body is a JSON array of'
    ' at most 5 read-only follow-up steps you recommend, most useful first. '
    'Each step is an object: {"tool": "<exact name of one of your tools>", '
    '"function": "<function entry address like 0x401000 or exact function '
    'name, only when the step is about one specific function>", "args": '
    '{<optional tool arguments>}, "why": "<one sentence>"}. Name a function '
    'only if a tool result in this conversation showed it. Write [] when no '
    'further step is worth running. Do not mention the block in your prose.'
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
