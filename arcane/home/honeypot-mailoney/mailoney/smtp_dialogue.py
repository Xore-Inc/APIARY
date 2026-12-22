"""SMTP replies for the mail decoy, in the form a Postfix server gives them.

mailoney's own dialogue ends lines with a bare LF, marks the wrong line of the EHLO
reply as the last one, offers AUTH LOGIN and STARTTLS without implementing them, and
answers every login with the success code 235 and the text of a refusal. Clients that check any of this leave
before they send something worth recording. json_log_patch.py wires these functions into
core.py at image build.
"""

import base64
import binascii
import hashlib
import hmac
import os
import secrets
from pathlib import Path

EXTENSIONS = (
    "PIPELINING",
    "SIZE 10240000",
    "VRFY",
    "ETRN",
    "AUTH PLAIN LOGIN",
    "ENHANCEDSTATUSCODES",
    "8BITMIME",
    "DSN",
)
ACCEPTED = "235 2.7.0 Authentication successful\n"
REFUSED = "535 5.7.8 Error: authentication failed: authentication failure\n"
CANCELLED = "501 5.7.0 Authentication aborted\n"
UNKNOWN_MECHANISM = "535 5.7.8 Error: authentication failed: Invalid authentication mechanism\n"
QUEUE_ALPHABET = "0123456789ABCDEF"


def wire(text):
    """The bytes of a reply: every line ends in CRLF."""
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode()


def greeting(server_name):
    return f"220 {server_name} ESMTP Postfix\n"


def hello(server_name, request):
    """HELO gets the name only, EHLO the extensions; the last line has no hyphen."""
    if request.lower().startswith("helo"):
        return f"250 {server_name}\n"
    lines = (server_name, *EXTENSIONS)
    return "".join(
        f"250{' ' if number == len(lines) else '-'}{line}\n" for number, line in enumerate(lines, 1)
    )


def envelope(request):
    return "250 2.1.5 Ok\n" if request.lower().startswith("rcpt") else "250 2.1.0 Ok\n"


def queued():
    return f"250 2.0.0 Ok: queued as {''.join(secrets.choice(QUEUE_ALPHABET) for _ in range(10))}\n"


def simple(request):
    """The reply to a command without state, or None for a command not handled here."""
    verb, _, argument = request.strip().partition(" ")
    verb = verb.lower()
    if verb in ("noop", "rset"):
        return "250 2.0.0 Ok\n"
    if verb == "vrfy":
        return (
            f"252 2.0.0 {argument.strip()}\n"
            if argument.strip()
            else "501 5.5.4 Syntax: VRFY address\n"
        )
    return None


def _decode(text):
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


class Accounts:
    """Which logins work: a fixed share of all account and password pairs.

    A keyed hash of the pair decides, so the same login always gets the same answer,
    whoever tries it and however often. The key is private to the installation: made once,
    kept in `path` (0600). Without a writable path it lives as long as the process.
    """

    def __init__(self, path, one_in):
        self.path, self.one_in = Path(path), one_in
        self.key = self._load()

    def _load(self):
        try:
            key = self.path.read_bytes()
            if len(key) >= 32:
                return key
        except OSError:
            pass
        key = secrets.token_bytes(32)
        try:
            handle = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(handle, "wb") as file:
                file.write(key)
        except OSError:
            pass
        return key

    def accept(self, username, password):
        if self.one_in <= 0 or not username or not password:
            return False
        pair = f"{username.lower()}\0{password}".encode()
        digest = hmac.new(self.key, pair, hashlib.sha256).digest()
        return int.from_bytes(digest[:8], "big") % self.one_in == 0


def accounts_from_environment():
    log = Path(os.environ.get("MAILONEY_JSON_LOG", "/var/log/honeypot/mailoney.json"))
    try:
        one_in = int(os.environ.get("MAILONEY_ACCEPT_ONE_IN", "8"))
    except ValueError:
        one_in = 8
    return Accounts(os.environ.get("MAILONEY_ACCOUNT_KEY", log.with_name("accounts.key")), one_in)


def authenticate(request, ask, accept):
    """Run AUTH PLAIN or AUTH LOGIN and return (username, password, sent, reply).

    `request` is the command line with its case kept. `ask(prompt)` sends a prompt and
    returns the client's next line. `accept(username, password)` decides. `sent` is what
    the client transmitted, still encoded.
    """

    def answer(username, password):
        return ACCEPTED if accept(username, password) else REFUSED

    _, _, rest = request.strip().partition(" ")
    mechanism, _, initial = rest.strip().partition(" ")
    mechanism, initial = mechanism.lower(), initial.strip()
    if mechanism == "plain":
        sent = initial or ask("334 \n").strip()
        if sent == "*":
            return "", "", "", CANCELLED
        parts = _decode(sent).split("\x00")
        username, password = parts[-2:] if len(parts) >= 2 else ("", "")
        return username, password, sent, answer(username, password)
    if mechanism == "login":
        user = initial or ask("334 VXNlcm5hbWU6\n").strip()
        if user == "*":
            return "", "", "", CANCELLED
        second = ask("334 UGFzc3dvcmQ6\n").strip()
        if second == "*":
            return _decode(user), "", user, CANCELLED
        username, secret = _decode(user), _decode(second)
        return username, secret, f"{user} {second}", answer(username, secret)
    return "", "", "", UNKNOWN_MECHANISM
