#!/usr/bin/env python3
"""The mail decoy's replies: well formed, logins captured, one answer per login.

Usage: mailoney/tests/test_smtp_dialogue.py
"""

import base64
import importlib.util
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "smtp_dialogue.py"
spec = importlib.util.spec_from_file_location("smtp_dialogue", SOURCE)
dialogue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dialogue)


def b64(text):
    return base64.b64encode(text.encode()).decode()


class Client:
    """Answers the server's prompts in order and keeps them."""

    def __init__(self, *lines):
        self.lines, self.prompts = list(lines), []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        return self.lines.pop(0) if self.lines else ""


class Replies(unittest.TestCase):
    def test_every_line_ends_in_crlf(self):
        reply = dialogue.wire(dialogue.hello("mx.example", "EHLO a"))
        self.assertEqual(reply.count(b"\n"), reply.count(b"\r\n"))
        self.assertTrue(reply.endswith(b"\r\n"))
        self.assertEqual(dialogue.wire("250 Ok\r\n"), b"250 Ok\r\n")

    def test_only_the_last_ehlo_line_has_no_hyphen(self):
        lines = dialogue.hello("mx.example", "ehlo a").splitlines()
        self.assertEqual(lines[0], "250-mx.example")
        self.assertTrue(all(line.startswith("250-") for line in lines[:-1]))
        self.assertTrue(lines[-1].startswith("250 "))

    def test_helo_gets_one_line(self):
        self.assertEqual(dialogue.hello("mx.example", "HELO a"), "250 mx.example\n")

    def test_nothing_is_offered_that_is_not_there(self):
        self.assertNotIn("STARTTLS", dialogue.hello("mx.example", "ehlo a"))

    def test_plain_commands(self):
        self.assertEqual(dialogue.simple("NOOP"), "250 2.0.0 Ok\n")
        self.assertEqual(dialogue.simple("rset"), "250 2.0.0 Ok\n")
        self.assertEqual(dialogue.simple("VRFY root"), "252 2.0.0 root\n")
        self.assertTrue(dialogue.simple("VRFY").startswith("501 "))
        self.assertIsNone(dialogue.simple("HELP"))


class Socket:
    """A client that sends these packets and closes."""

    def __init__(self, *packets):
        self.packets = list(packets)
        self.sendall = self.close = self.settimeout = None

    def recv(self, size):
        packet = self.packets.pop(0) if self.packets else b""
        if len(packet) > size:
            self.packets.insert(0, packet[size:])
        return packet[:size]


class ReadingLines(unittest.TestCase):
    def test_several_commands_in_one_packet_and_one_in_several(self):
        lines = dialogue.Lines(Socket(b"MAIL FROM:<a>\r\nRCPT TO:<b>\r\nDA", b"TA\r\n", b"rest"))
        read = [lines.line() for _ in range(5)]
        self.assertEqual(
            read, [b"MAIL FROM:<a>\r\n", b"RCPT TO:<b>\r\n", b"DATA\r\n", b"rest", b""]
        )

    def test_a_line_without_an_end_is_cut(self):
        lines = dialogue.Lines(Socket(b"x" * 5000))
        self.assertEqual([len(lines.line()) for _ in range(3)], [dialogue.MAX_LINE, 904, 0])

    def test_what_follows_a_message_is_the_next_command(self):
        message = b"Subject: x\r\n\r\n..\r\nhello\r\n.\r\n"
        whole = b"DATA\r\n" + message + b"QUIT\r\n"
        for size in range(1, len(whole) + 1):
            packets = [whole[at : at + size] for at in range(0, len(whole), size)]
            lines = dialogue.Lines(Socket(*packets))
            self.assertEqual(lines.line(), b"DATA\r\n")
            body = b""
            while not body.endswith(b"\r\n.\r\n"):
                body += lines.recv(4096)
            self.assertEqual((body, lines.line()), (message, b"QUIT\r\n"), size)

    def test_an_empty_message(self):
        lines = dialogue.Lines(Socket(b"DATA\r\n.\r\nQUIT\r\n"))
        self.assertEqual(
            [lines.line(), lines.recv(4096), lines.line()], [b"DATA\r\n", b".\r\n", b"QUIT\r\n"]
        )


class OrderOfCommands(unittest.TestCase):
    def codes(self, *requests):
        talk = dialogue.Conversation()
        return [(talk.refuse(request) or "ok").split()[0] for request in requests]

    def test_a_complete_mail_and_a_second_one(self):
        mail = ("MAIL FROM:<a>", "RCPT TO:<b>", "rcpt to:<c>", "DATA")
        self.assertEqual(self.codes("EHLO x", *mail, *mail, "QUIT"), ["ok"] * 10)

    def test_commands_out_of_order(self):
        requests = ("RCPT TO:<a>", "DATA", "MAIL FROM:<a>", "MAIL FROM:<a>", "DATA", "AUTH PLAIN", "RSET", "RCPT TO:<a>")  # fmt: skip
        self.assertEqual(self.codes(*requests), ["503", "503", "ok", "503", "554", "503", "ok", "503"])  # fmt: skip

    def test_incomplete_commands(self):
        self.assertEqual(
            self.codes("", "EHLO", "HELO ", "MAIL", "AUTH", "STARTTLS", "GET / HTTP/1.1"),
            ["500", "501", "501", "501", "501", "502", "221"],
        )

    def test_a_second_login_after_success(self):
        talk = dialogue.Conversation()
        self.assertIsNone(talk.refuse("AUTH LOGIN"))
        talk.authenticated = True
        self.assertIn("already authenticated", talk.refuse("AUTH LOGIN"))


class Logins(unittest.TestCase):
    def login(self, request, *lines, accept=lambda *_: False):
        client = Client(*lines)
        return dialogue.authenticate(request, client, accept), client.prompts

    def test_plain_with_and_without_an_initial_response(self):
        token = b64("\0User@example.org\0Secret1")
        for request, lines in ((f"AUTH PLAIN {token}", ()), ("AUTH PLAIN", (token + "\r\n",))):
            (username, password, sent, reply), _ = self.login(request, *lines)
            self.assertEqual((username, password, sent), ("User@example.org", "Secret1", token))
            self.assertEqual(reply, dialogue.REFUSED)

    def test_missing_padding_is_tolerated(self):
        token = b64("\0user@example.org\0pw").rstrip("=")
        self.assertEqual(self.login(f"AUTH PLAIN {token}")[0][:2], ("user@example.org", "pw"))

    def test_login_with_and_without_an_initial_response(self):
        user, secret = b64("User"), b64("Secret1")
        for request, lines in (
            ("AUTH LOGIN", (user + "\r\n", secret + "\r\n")),
            (f"AUTH LOGIN {user}", (secret + "\r\n",)),
        ):
            (username, password, _, _), prompts = self.login(request, *lines)
            self.assertEqual((username, password), ("User", "Secret1"))
            self.assertEqual(base64.b64decode(prompts[-1].split()[1]), b"Password:")

    def test_an_accepted_login_says_so(self):
        (*_, reply), _ = self.login(
            f"AUTH PLAIN {b64(chr(0) + 'a' + chr(0) + 'b')}", accept=lambda *_: True
        )
        self.assertEqual(reply, dialogue.ACCEPTED)

    def test_cancelled_broken_and_unknown_attempts(self):
        self.assertEqual(self.login("AUTH LOGIN", "*\r\n")[0][3], dialogue.CANCELLED)
        self.assertEqual(self.login("AUTH PLAIN *")[0][3], dialogue.CANCELLED)
        self.assertEqual(self.login("AUTH PLAIN !!!")[0][:2], ("", ""))
        self.assertEqual(self.login("AUTH GSSAPI")[0][3], dialogue.UNKNOWN_MECHANISM)


class AccountDecision(unittest.TestCase):
    PAIRS = [(f"user{n}", f"password{m}") for n in range(10) for m in range(30)]

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "key"

    def test_the_same_login_gets_the_same_answer_after_a_restart(self):
        before = dialogue.Accounts(self.path, 8)
        after = dialogue.Accounts(self.path, 8)
        self.assertEqual(
            [before.accept(*p) for p in self.PAIRS], [after.accept(*p) for p in self.PAIRS]
        )
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_some_logins_work_and_most_do_not(self):
        accepted = sum(dialogue.Accounts(self.path, 8).accept(*p) for p in self.PAIRS)
        self.assertGreater(accepted, len(self.PAIRS) / 16)
        self.assertLess(accepted, len(self.PAIRS) / 4)

    def test_another_installation_accepts_other_logins(self):
        here = dialogue.Accounts(self.path, 8)
        there = dialogue.Accounts(self.path.with_name("other"), 8)
        self.assertNotEqual(
            [here.accept(*p) for p in self.PAIRS], [there.accept(*p) for p in self.PAIRS]
        )

    def test_an_unwritable_place_still_gives_stable_answers(self):
        accounts = dialogue.Accounts("/proc/none/key", 8)
        self.assertEqual(
            [accounts.accept(*p) for p in self.PAIRS], [accounts.accept(*p) for p in self.PAIRS]
        )

    def test_empty_logins_and_a_share_of_zero_are_refused(self):
        self.assertFalse(dialogue.Accounts(self.path, 1).accept("", ""))
        self.assertTrue(dialogue.Accounts(self.path, 1).accept("a", "b"))
        self.assertFalse(dialogue.Accounts(self.path, 0).accept("a", "b"))


class UnknownLines(unittest.TestCase):
    """#3489: lines that are no command are logged, with secrets in their own fields."""

    def setUp(self):
        self.conversation = dialogue.Conversation()

    def fields(self, line):
        return self.conversation.unknown(line)

    def test_a_plain_line_and_whether_a_message_came_first(self):
        self.assertEqual(
            self.fields("HELLO there"),
            {"command": "hello there", "after_message": False, "truncated": False},
        )
        for line in ("MAIL FROM:<a@b.example>", "RCPT TO:<c@d.example>", "DATA"):
            self.assertIsNone(self.conversation.refuse(line))
        self.conversation.refuse("RSET")
        self.assertTrue(self.fields("GET /x HTTP/1.1")["after_message"])

    def test_a_refused_data_is_no_message(self):
        self.assertIsNotNone(self.conversation.refuse("DATA"))
        self.assertFalse(self.fields("hello")["after_message"])

    def test_length_and_number_are_limited(self):
        long = self.fields("x" * 5000)
        self.assertEqual((len(long["command"]), long["truncated"]), (512, True))
        kept = [self.fields(f"line {n}") for n in range(40)]
        self.assertEqual(sum(f is not None for f in kept), dialogue.MAX_RECORDED_LINES - 1)

    def test_a_password_never_stays_in_the_line(self):
        cases = (
            ("PASS Secret 1", "pass", None, "Secret 1"),
            ("a1 LOGIN bob Secret", "a1 login", "bob", "Secret"),
            ("AUTHINFO PASS Secret", "authinfo pass", None, "Secret"),
            ("Authorization: Basic U2VjcmV0", "authorization:", None, "Basic U2VjcmV0"),
            (
                "a2 AUTHENTICATE PLAIN AGJvYgBTZWNyZXQ=",
                "a2 authenticate plain",
                None,
                "AGJvYgBTZWNyZXQ=",
            ),
            (
                "GET http://bob:Secret@host.test/ HTTP/1.1",
                "get http://host.test/ http/1.1",
                "bob",
                "Secret",
            ),
            (
                "POST /l?user=bob&Password=Secret HTTP/1.1",
                "post /l?user=bob&password= http/1.1",
                None,
                "Secret",
            ),
        )
        for line, command, username, password in cases:
            fields = dialogue.Conversation().unknown(line)
            self.assertEqual(fields["command"], command, line)
            self.assertEqual(fields.get("username"), username, line)
            self.assertEqual(fields.get("password"), password, line)

    def test_what_follows_a_refused_auth_is_a_secret(self):
        for line in ("MAIL FROM:<a@b.example>", "AUTH LOGIN"):
            self.conversation.refuse(line)
        fields = self.fields("U2VjcmV0")
        self.assertEqual((fields["command"], fields["password"]), ("", "U2VjcmV0"))

    def test_the_same_line_without_an_auth_is_kept_as_it_is(self):
        self.assertEqual(self.fields("U2VjcmV0")["command"], "u2vjcmv0")

    def test_a_user_name_is_no_secret(self):
        fields = self.fields("USER bob")
        self.assertEqual((fields["command"], fields["username"]), ("user bob", "bob"))


if __name__ == "__main__":
    unittest.main()
