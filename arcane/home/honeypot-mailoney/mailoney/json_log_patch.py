#!/usr/bin/env python3
"""Add per-event JSON-line logging to Mailoney, unmodified otherwise (#1422).

Mailoney persists each SMTP session's event list to a SQLAlchemy database
only (SQLite by default, mailoney/db.py's update_session_data()) --
confirmed by reading mailoney/core.py directly, not assumed from the
README. Every other sensor in this stack writes one JSON line per event
to a bind-mounted file for ip-enrichment-worker/Filebeat; Mailoney has no
equivalent.

Rather than dump the whole session as one line at the end (which would
need a bespoke nested-event enrich function, like beelzebub.go's), this
emits one flat JSON line per meaningful event -- login/envelope/mail-body,
and unknown-command for a line that is no command (#3489) --
at the points where core.py already logs them, mirroring
multipot's own now-retired SMTP handler's inline emit-per-event style
(multipot/protocols.go's handleSMTP, removed in this same change since
Mailoney now owns port 25). Flat "src_ip"/"src_port"/"sensor" fields mean
this needs no bespoke ip-enrichment-worker enrich function either --
reuses enrichLine() directly, the same pattern elasticpot/honeypot.cfg's
own sensor_name override established (#1423). The existing DB write
(update_session_data) is untouched -- this only adds a second, additive
sink.

The receive-line patch keeps a case-preserved copy of the request: core.py lowercases
every line, and the base64 of an AUTH command needs its case.

Since #2196 the injected sink also self-rotates (MAILONEY_JSON_MAX_BYTES,
default 64MiB, 0 disables): rename-aside as mailoney.json.<utcstamp>[.N],
digit-leading suffix per the #120 pruner contract that
analysis/log-maintenance.sh's glob family matches.

The replies themselves come from smtp_dialogue.py, copied into the package next to
core.py: this patch routes every send through it, so lines end in CRLF, the EHLO reply is
well formed, and AUTH LOGIN is captured as well as AUTH PLAIN.

Same shape as dionaea/log_rotation_patch.py and hellpot/router_patch.py:
exact-match string replacement with a marker for idempotency, applied at
Docker build time.
"""

import re
from pathlib import Path

MARKER = "honeypot-stack: JSON-line event log sink (#1422)"
TARGET = Path("/build/mailoney/core.py")

IMPORTS_OLD = """import re
import socket
import threading
import logging
import json
import sys
import uuid
import argparse
from time import strftime
from typing import Optional, Tuple, Dict, Any, List

from .db import create_session, update_session_data, log_credential, init_db
from .config import get_settings, configure_logging
from .mail_storage import store_mail_body

logger = logging.getLogger(__name__)"""

IMPORTS_NEW = '''import re
import socket
import threading
import logging
import json
import os
import sys
import uuid
import argparse
from time import gmtime, strftime
from typing import Optional, Tuple, Dict, Any, List

from .db import create_session, update_session_data, log_credential, init_db
from .config import get_settings, configure_logging
from .mail_storage import store_mail_body
from . import smtp_dialogue

logger = logging.getLogger(__name__)

# --- MARKER_PLACEHOLDER ---
def _rotate_json_log(path):
    """Rename mailoney.json aside as <path>.<utcstamp>[.N] (#120, #2196).

    Same rotation contract as dionaea/log_rotation_patch.py's FileHandler
    and multipot/http-honeypot's logger.rotate(): generations get a
    digit-leading suffix so analysis/log-maintenance.sh's pruner family
    ('mailoney.json.[0-9]*', -mmin json_retention_min) deletes them once
    aged out. This sink opens per event instead of holding one fd (as
    dionaea's does), so "close/rename/reopen" collapses to rename-aside;
    the next event's open(path, "a") recreates the live file. A same-
    second collision appends .2/.3 like dionaea -- without it a rapid
    second rotate silently replaces the first generation and loses it.
    Two handlers racing one rename is possible under core.py's threading;
    the loser's OSError is swallowed, which is the same tolerance every
    other rotating writer here already accepts.
    """
    stamp = strftime("%Y%m%d-%H%M%S", gmtime())
    target = path + "." + stamp
    if os.path.exists(target):
        n = 2
        while os.path.exists(target + "." + str(n)):
            n += 1
        target = target + "." + str(n)
    try:
        os.rename(path, target)
    except OSError:
        pass


_ACCOUNTS = smtp_dialogue.accounts_from_environment()


def _emit_json_event(event, addr, dest_ip, dest_port, server_name, **fields):
    """Append one flat JSON line, matching enrichLine's expected shape
    (top-level "src_ip" string + "src_port" number) and this repo's
    "sensor" literal convention (elasticpot/honeypot.cfg's own
    sensor_name override established the same pattern for #1423)."""
    path = os.environ.get("MAILONEY_JSON_LOG", "/var/log/honeypot/mailoney.json")
    # Same "0 means unbounded" env-knob contract as DIONAEA_LOG_MAX_BYTES
    # and the Go writers' LOG_MAX_BYTES. Port 25 is continuously probed and
    # every connection emits at least an envelope event, so an unbounded
    # flat append filled the bind mount on the live host (#120, #2196) --
    # which takes out neighbors sharing /logs, not just this sensor.
    try:
        max_bytes = int(os.environ.get("MAILONEY_JSON_MAX_BYTES", "67108864"))
    except ValueError:
        max_bytes = 67108864  # a hostile/garbage env must not kill SMTP sessions
    record = {
        # Explicit-UTC stamp: strftime renders process-local wall clock, and
        # this container pins TZ=Europe/Berlin (compose.yml), so a bare
        # "%Y-%m-%dT%H:%M:%SZ" emits Berlin time wearing a Z -- off by the
        # DST offset (2h summer / 1h winter) while claiming UTC. The
        # ip-enrichment-worker parses exactly this field as RFC3339 UTC for
        # its portbridge join (sensors.rs), so that skew directly widened
        # the time-since-dial window and re-created the wrong-attribution
        # ambiguity #1917 shrank. gmtime() is the deliberate UTC source;
        # do not "derive" it from the TZ env var, which is set to Berlin
        # here on purpose (#2197).
        "timestamp": strftime("%Y-%m-%dT%H:%M:%SZ", gmtime()),
        "sensor": "mailoney",
        "event": event,
        "src_ip": addr[0],
        "src_port": addr[1],
        "dst_ip": dest_ip,
        "dst_port": dest_port,
        "server_name": server_name,
    }
    record.update(fields)
    try:
        if max_bytes > 0:
            # Probe is isolated: a not-yet-existing live file (first event
            # after boot or a previous rotation) must read as "nothing to
            # rotate", not fall into the write-failure path below.
            try:
                needs_rotate = os.path.getsize(path) >= max_bytes
            except OSError:
                needs_rotate = False
            if needs_rotate:
                _rotate_json_log(path)
        with open(path, "a") as f:
            f.write(json.dumps(record) + "\\n")
    except OSError as e:
        logger.error(f"Failed to write JSON event log: {e}")'''.replace(
    "MARKER_PLACEHOLDER", MARKER
)

RECEIVE_OLD = (
    "                    request = client_socket.recv(4096).decode().strip().lower()\n"
    "                    if not request:\n"
)

RECEIVE_NEW = (
    '                    line = client_socket.line().decode("utf-8", "replace")\n'
    "                    request_raw = line.strip()\n"
    "                    request = request_raw.lower()\n"
    "                    if not line:\n"
)

START_OLD = "            error_count = 0\n            while error_count < 10:\n"

START_NEW = """            error_count = 0
            conversation = smtp_dialogue.Conversation()
            while error_count < 10:
"""

COMMANDS_OLD = """                    if request.startswith('ehlo') or request.startswith('helo'):
"""

COMMANDS_NEW = """                    refusal = conversation.refuse(request_raw)
                    if refusal is not None:
                        client_socket.send(refusal.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": refusal})
                        if request.startswith(('mail', 'rcpt')):
                            _emit_json_event(
                                "envelope", addr, self.bind_ip, self.bind_port, self.server_name,
                                session_id=str(session_record.id), command=request,
                            )
                        if refusal == smtp_dialogue.FORBIDDEN:
                            fields = conversation.unknown(request_raw)
                            if fields is not None:
                                _emit_json_event(
                                    "unknown-command", addr, self.bind_ip, self.bind_port, self.server_name,
                                    session_id=str(session_record.id), **fields,
                                )
                            break
                        error_count += 1

                    elif request.startswith('ehlo') or request.startswith('helo'):
"""

AUTH_OLD = (
    "                    elif request.startswith('auth plain'):\n"
    "                        # Extract auth string\n"
    "                        parts = request.split()\n"
    "                        if len(parts) >= 3:\n"
    "                            auth_string = parts[2]\n"
    "                            log_credential(session_record.id, auth_string)\n"
    '                            logger.info(f"Captured credential: {auth_string}")\n'
    "                            \n"
    '                        response = "235 2.7.0 Authentication failed\\n"'
)

AUTH_NEW = """                    # request_raw keeps the case (see the receive-line patch above):
                    # the base64 alphabet needs it.
                    elif request.startswith('auth '):
                        def _ask(prompt):
                            client_socket.send(prompt.encode())
                            return client_socket.line().decode("utf-8", "replace")

                        _username, _password, auth_string, response = smtp_dialogue.authenticate(
                            request_raw, _ask, _ACCOUNTS.accept
                        )
                        conversation.authenticated = response == smtp_dialogue.ACCEPTED
                        if auth_string:
                            log_credential(session_record.id, auth_string)
                            _emit_json_event(
                                "login", addr, self.bind_ip, self.bind_port, self.server_name,
                                session_id=str(session_record.id), username=_username, password=_password,
                            )
                        client_socket.send(response.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": response})

                    elif smtp_dialogue.simple(request_raw) is not None:
                        response = smtp_dialogue.simple(request_raw)"""

ENVELOPE_OLD = """                    elif request.startswith(('mail from:', 'rcpt to:')):
                        response = "250 2.1.0 OK\\n"
                        client_socket.send(response.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": response})
                        error_count = 0"""

ENVELOPE_NEW = """                    elif request.startswith(('mail from:', 'rcpt to:')):
                        response = smtp_dialogue.envelope(request)
                        client_socket.send(response.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": response})
                        _emit_json_event(
                            "envelope", addr, self.bind_ip, self.bind_port, self.server_name,
                            session_id=str(session_record.id), command=request,
                        )
                        error_count = 0"""

# A line that is no command is answered as before and then logged (#3489).
UNKNOWN_OLD = """                    else:
                        response = "502 5.5.2 Error: command not recognized\\n"
                        client_socket.send(response.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": response})
                        error_count += 1
"""

UNKNOWN_NEW = """                    else:
                        response = "502 5.5.2 Error: command not recognized\\n"
                        client_socket.send(response.encode())
                        session_log.append({"timestamp": strftime("%Y-%m-%d %H:%M:%S"), "direction": "out", "data": response})
                        error_count += 1
                        fields = conversation.unknown(request_raw)
                        if fields is not None:
                            _emit_json_event(
                                "unknown-command", addr, self.bind_ip, self.bind_port, self.server_name,
                                session_id=str(session_record.id), **fields,
                            )
"""

BODY_OLD = """                        # If self.mail_dir is unset, only metadata (size,
                        # truncated) is retained. Operators opt in to body
                        # retention by setting MAIL_DIR.
                        session_log.append(body_entry)"""

BODY_NEW = """                        # If self.mail_dir is unset, only metadata (size,
                        # truncated) is retained. Operators opt in to body
                        # retention by setting MAIL_DIR.
                        session_log.append(body_entry)
                        _emit_json_event(
                            "mail-body", addr, self.bind_ip, self.bind_port, self.server_name,
                            session_id=str(session_record.id),
                            size=body_entry.get("size"),
                            truncated=body_entry.get("truncated"),
                            body_path=body_entry.get("body_path"),
                            body_preview=body[:512].decode("utf-8", "replace"),
                        )"""


def _apply(text, old, new, label):
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"json_log_patch.py: expected exactly 1 match for {label}, found {count}")
    return text.replace(old, new, 1)


# Every reply core.py sends is `client_socket.send(<text>.encode())`.
SEND_OLD = re.compile(r"client_socket\.send\((\w+)\.encode\(\)\)")
SEND_NEW = r"client_socket.send(smtp_dialogue.wire(\1))"

REPLIES = (
    (
        "greeting",
        'f"220 {self.server_name} ESMTP Service Ready\\n"',
        "smtp_dialogue.greeting(self.server_name)",
    ),
    ("queued", '"250 2.0.0 Ok\\n"', "smtp_dialogue.queued()"),
    ("goodbye", '"221 2.0.0 Goodbye\\n"', '"221 2.0.0 Bye\\n"'),
)


def apply_replies(text):
    """Route the replies through smtp_dialogue."""
    for label, old, new in REPLIES:
        text = _apply(text, old, new, label)
    if text.count("self.ehlo_response") != 3:  # the definition, the send and the session log
        raise SystemExit("json_log_patch.py: unexpected use of ehlo_response")
    before, handler = text.split("    def _handle_client(", 1)
    handler = handler.replace(
        "client_socket.send(self.ehlo_response.encode())",
        "response = smtp_dialogue.hello(self.server_name, request)\n                        client_socket.send(response.encode())",
    )
    handler = handler.replace("self.ehlo_response", "response")
    handler, sends = SEND_OLD.subn(SEND_NEW, handler)
    handler = _apply(
        handler,
        "        session_uuid = str(uuid.uuid4())\n",
        "        client_socket = smtp_dialogue.Lines(client_socket)\n        session_uuid = str(uuid.uuid4())\n",
        "client socket",
    )
    if sends < 9:
        raise SystemExit(f"json_log_patch.py: only {sends} sends found")
    return f"{before}    def _handle_client({handler}"


def main():
    text = TARGET.read_text()
    if MARKER in text:
        return  # already patched
    text = _apply(text, IMPORTS_OLD, IMPORTS_NEW, "imports/logger block")
    text = _apply(text, RECEIVE_OLD, RECEIVE_NEW, "raw request receive")
    text = _apply(text, START_OLD, START_NEW, "conversation")
    text = _apply(text, COMMANDS_OLD, COMMANDS_NEW, "order of commands")
    text = _apply(text, AUTH_OLD, AUTH_NEW, "AUTH PLAIN credential capture")
    text = _apply(text, ENVELOPE_OLD, ENVELOPE_NEW, "MAIL FROM/RCPT TO envelope")
    text = _apply(text, BODY_OLD, BODY_NEW, "DATA body capture")
    text = _apply(text, UNKNOWN_OLD, UNKNOWN_NEW, "unknown command")
    TARGET.write_text(apply_replies(text))


if __name__ == "__main__":
    main()
