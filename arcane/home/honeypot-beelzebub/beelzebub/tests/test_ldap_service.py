#!/usr/bin/env python3
"""The LDAP service's answers are valid BER and match the requests they are for (#1418).

Usage: beelzebub/tests/test_ldap_service.py
"""

import re
import unittest
from pathlib import Path

import yaml

SERVICE = Path(__file__).resolve().parent.parent / "configurations/services/ldap-389.yaml"
OK = b"\x0a\x01\x00\x04\x00\x04\x00"


def read(data, at=0):
    """One BER element: tag, value and the offset behind it."""
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        width = size & 0x7F
        size, at = int.from_bytes(data[at : at + width], "big"), at + width
    if at + size > len(data):
        raise ValueError("element runs past the end")
    return tag, data[at : at + size], at + size


def elements(data):
    at, found = 0, []
    while at < len(data):
        tag, value, at = read(data, at)
        found.append((tag, value))
    return found


def bind(message_id):
    return bytes([0x30, 0x0C, 2, 1, message_id, 0x60, 7, 2, 1, 3, 4, 0, 0x80, 0])


def search(message_id, base=b"", scope=0):
    op = b"\x04" + bytes([len(base)]) + base + b"\x0a\x01" + bytes([scope])
    op += bytes.fromhex("0a0100020100020100010100870b") + b"objectClass" + b"\x30\x00"
    return bytes([0x30, 5 + len(op), 2, 1, message_id, 0x63, len(op)]) + op


class LdapService(unittest.TestCase):
    def setUp(self):
        self.service = yaml.safe_load(SERVICE.read_text())

    def answer(self, request):
        text = request.decode("latin-1")
        for command in self.service["commands"]:
            if re.search(command["regex"], text):
                return command["handler"].encode("latin-1")
        return b""

    def test_bytes_go_out_one_per_character_and_nothing_before_the_client(self):
        self.assertEqual(self.service["wireEncoding"], "latin1")
        self.assertEqual(self.service["framing"], {"mode": "ber"})
        self.assertNotIn("banner", self.service)

    def test_a_bind_succeeds_with_the_clients_message_id(self):
        for message_id in (1, 2):
            ((tag, body),) = elements(self.answer(bind(message_id)))
            self.assertEqual(tag, 0x30)
            self.assertEqual(elements(body), [(2, bytes([message_id])), (0x61, OK)])

    def test_a_bind_in_long_length_form_is_matched_too(self):
        request = b"\x30\x84\x00\x00\x00\x0c" + bind(1)[2:]
        self.assertEqual(self.answer(request), self.answer(bind(1)))

    def test_a_search_returns_the_root_entry_and_a_result(self):
        for message_id in (1, 2, 3):
            entry, done = elements(self.answer(search(message_id)))
            self.assertEqual(elements(done[1]), [(2, bytes([message_id])), (0x65, OK)])
            number, result = elements(entry[1])
            self.assertEqual(number, (2, bytes([message_id])))
            self.assertEqual(result[0], 0x64)
            name, attributes = elements(result[1])
            self.assertEqual(name, (4, b""))
            values = {}
            for _, attribute in elements(attributes[1]):
                key, members = elements(attribute)
                values[key[1].decode()] = [value.decode() for _, value in elements(members[1])]
            self.assertIn(values["defaultNamingContext"][0], values["namingContexts"])
            self.assertEqual(values["dnsHostName"], [self.service["serverName"]])

    def test_any_other_search_asks_for_a_login(self):
        for message_id in (1, 2, 3):
            for base, scope in ((b"DC=nexusai,DC=local", 2), (b"DC=nexusai,DC=local", 0), (b"", 2)):
                ((_, body),) = elements(self.answer(search(message_id, base, scope)))
                number, (tag, result) = elements(body)
                self.assertEqual((number, tag), ((2, bytes([message_id])), 0x65))
                code, _, text = elements(result)
                self.assertEqual(code, (0x0A, b"\x01"))
                self.assertTrue(text[1].startswith(b"000004DC: ") and text[1].endswith(b"\0"))

    def test_an_unbind_gets_no_answer(self):
        self.assertEqual(self.answer(bytes.fromhex("30050201034200")), b"")


if __name__ == "__main__":
    unittest.main()
