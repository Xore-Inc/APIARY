"""SMTP replies for the mail decoy, in the form a Postfix server gives them.

mailoney's own dialogue ends lines with a bare LF, marks the wrong line of the EHLO
reply as the last one, offers PIPELINING, AUTH LOGIN and STARTTLS without implementing
them, and answers every login with the success code 235 and the text of a refusal.
Clients that check any of this leave before they send something worth recording.
json_log_patch.py wires these functions into core.py at image build.
"""

import base64
import binascii
import hashlib
import os
import re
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
UNKNOWN_MECHANISM = "535 5.7.8 Error: authentication failed: no mechanism available\n"
FORBIDDEN = "221 2.7.0 Error: I can break rules, too. Goodbye.\n"  # and the server hangs up
QUEUE_ALPHABET = "0123456789ABCDEF"
MAX_LINE = 4096
END_OF_MESSAGE = re.compile(rb"\r?\n\.\r?\n")
# Lines that are no SMTP command are logged (#3489): this many per session, this long.
MAX_RECORDED_LINES = 20
MAX_RECORDED_CHARS = 512
BASE64_LINE = re.compile(r"[A-Za-z0-9+/]{4,}={0,2}")
URL_LOGIN = re.compile(r"(?<=://)([^/@\s:]*):([^/@\s]*)@")
PASSWORD_ASSIGNMENT = re.compile(r"(?i)\b(pass(?:word|wd)?|pwd)=([^&;\s]+)")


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


class Lines:
    """A client socket that is read line by line, as PIPELINING needs: several commands
    can arrive in one packet, and one command in several."""

    def __init__(self, client):
        self.client, self.buffer, self.tail = client, b"", b"\r\n"
        self.send, self.close, self.settimeout = client.sendall, client.close, client.settimeout

    def line(self):
        """The next line with its end; what is there when the client closes; at most MAX_LINE."""
        while b"\n" not in self.buffer and len(self.buffer) < MAX_LINE:
            data = self.client.recv(MAX_LINE)
            if not data:
                break
            self.buffer += data
        end = self.buffer.find(b"\n") + 1 or MAX_LINE
        line, self.buffer = self.buffer[: min(end, MAX_LINE)], self.buffer[min(end, MAX_LINE) :]
        return line

    def recv(self, size):
        """The next part of a message body. What follows the end of the message stays."""
        data = self.buffer[:size] or self.client.recv(size)
        self.buffer = self.buffer[size:]
        seen = self.tail + data
        end = END_OF_MESSAGE.search(seen)
        if end is None:
            self.tail = seen[-4:]
            return data
        self.buffer = seen[end.end() :] + self.buffer
        kept = seen[len(self.tail) : end.end()]
        self.tail = b"\r\n"
        return kept


def separate_secret(line, auth_tried):
    """(the line without a secret, the login fields it held).

    A password typed into a line goes where the passwords of AUTH go, the `username` and
    `password` fields of the event, and is taken out of the logged line.
    """
    if auth_tried and BASE64_LINE.fullmatch(line):  # sent on after a refused or odd AUTH
        return "", {"password": line}
    words = line.split()
    for at in (0, 1):  # IMAP puts a tag in front of the verb
        if len(words) <= at + 1:
            break
        verb, head = words[at].lower(), " ".join(words[: at + 1])
        rest = line.split(None, at + 1)[at + 1]
        if verb in ("pass", "passwd", "password", "authorization:", "proxy-authorization:"):
            return head, {"password": rest}
        if verb == "login":
            username, _, password = rest.partition(" ")
            return head, {"username": username, "password": password.strip()}
        if verb == "authenticate":
            mechanism, _, sent = rest.partition(" ")
            return f"{head} {mechanism}", {"password": sent.strip()} if sent else {}
        if verb == "user":
            return line, {"username": rest}
    found = URL_LOGIN.search(line)
    if found:
        return URL_LOGIN.sub("", line), {"username": found[1], "password": found[2]}
    found = PASSWORD_ASSIGNMENT.search(line)
    if found:
        return PASSWORD_ASSIGNMENT.sub(r"\1=", line), {"password": found[2]}
    return line, {}


class Conversation:
    """The order of commands Postfix insists on, and what the session has done so far."""

    def __init__(self):
        self.authenticated = False
        self.auth_tried = self.delivered = False
        self.recorded = 0
        self.reset()

    def unknown(self, request):
        """The event fields for a line that is no SMTP command, or None once the session
        has had enough of them. Changes no reply."""
        if self.recorded >= MAX_RECORDED_LINES:
            return None
        self.recorded += 1
        command, login = separate_secret(request[:MAX_RECORDED_CHARS], self.auth_tried)
        if "authenticate" in command.lower().split()[:2]:
            self.auth_tried = True  # the secret can follow on the next line
        return {
            "command": command.lower(),
            **login,
            "after_message": self.delivered,
            "truncated": len(request) > MAX_RECORDED_CHARS,
        }

    def reset(self):
        self.sender = self.recipient = False

    def refuse(self, request):
        """The error for a command that is incomplete or out of order, otherwise None."""
        verb, _, argument = request.strip().partition(" ")
        verb, argument = verb.lower(), argument.strip().lower()
        if verb == "":
            return "500 5.5.2 Error: bad syntax\n"
        if verb in ("get", "post", "connect"):
            return FORBIDDEN
        if verb in ("ehlo", "helo"):
            if not argument:
                return f"501 Syntax: {verb.upper()} hostname\n"
            self.reset()
        elif verb == "rset":
            self.reset()
        elif verb == "starttls":
            return "502 5.5.1 Error: command not implemented\n"
        elif verb == "auth":
            self.auth_tried = True
            if self.authenticated:
                return "503 5.5.1 Error: already authenticated\n"
            if self.sender:
                return "503 5.5.1 Error: MAIL transaction in progress\n"
            if not argument:
                return "501 5.5.4 Syntax: AUTH mechanism\n"
        elif verb == "mail":
            if self.sender:
                return "503 5.5.1 Error: nested MAIL command\n"
            if not argument.startswith("from:"):
                return "501 5.5.4 Syntax: MAIL FROM:<address>\n"
            self.sender = True
        elif verb == "rcpt":
            if not self.sender:
                return "503 5.5.1 Error: need MAIL command\n"
            if not argument.startswith("to:"):
                return "501 5.5.4 Syntax: RCPT TO:<address>\n"
            self.recipient = True
        elif verb == "data":
            if not self.recipient:
                return (
                    "554 5.5.1 Error: no valid recipients\n"
                    if self.sender
                    else "503 5.5.1 Error: need RCPT command\n"
                )
            self.reset()
        if verb.startswith("data"):  # the message follows; later lines come after it
            self.delivered = True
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
        digest = hashlib.scrypt(pair, salt=self.key, n=4096, r=8, p=1, dklen=8)
        return int.from_bytes(digest, "big") % self.one_in == 0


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
