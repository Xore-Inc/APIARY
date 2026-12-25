"""#5411: every variable in an example settings file has a reader.

An example file promises that a value put into the file made from it does
something. For each example file this names the files that read that file, and
fails for a variable none of them reads. A mention in a comment, in a document
or in a stack that hard-codes the value is no reader.

Variables that are not read yet are listed in NOT_READ with a reason. An entry
whose variable is gone, or has a reader by now, fails too: the list only
shrinks.
"""

import re
import subprocess
import unittest
from fnmatch import fnmatch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# example file -> the files that read the settings file made from it. Named one
# by one on purpose: a program that reads the same name from its own
# environment does not read the file.
READERS = {
    ".env.example": [],
    "arcane/home/honeypot-elk/.env.example": ["arcane/home/honeypot-elk/compose.yml"],
    "arcane/home/honeypot-init/.env.example": ["arcane/home/honeypot-init/compose.yml"],
    "arcane/home/honeypot-keycloak/.env.example": ["arcane/home/honeypot-keycloak/keycloak/*.sh"],
    "ops/arcane-agent/.env.example": ["ops/arcane-agent/compose.yml"],
    "ops/ssh/hosts/ssh-policy.env.example": [
        "ops/ssh/apply-ssh-policy.sh",
        "ops/ssh/apiary-ssh-guard",
        "ops/ssh/install-guard.sh",
    ],
    # detect-capture-interface.sh only rewrites its own line, so it is not listed.
    "vps/.env.example": [
        "vps/install-manual-blackhole-pull.sh",
        "vps/oidc-gateway-config.sh",
    ],
}

_WHOLE_FILE = "left over from the single Compose file, nothing reads it (#5411)"
_NOT_TAKEN = "no stack or script takes it from this file (#5411)"


def _not_read(example: str, names_: str) -> dict:
    return {(example, name): _NOT_TAKEN for name in names_.split()}


# (example file, name or "*" for the whole file) -> why it has no reader yet.
NOT_READ = {
    (".env.example", "*"): _WHOLE_FILE,
    **_not_read(
        "arcane/home/honeypot-elk/.env.example",
        "APIARY_ES_CA_CERT ARKIME_CAPTURE_ES_BASIC_AUTH ARKIME_ES_URL ARKIME_PASSWORD_SECRET"
        " ARKIME_VIEWER_ES_BASIC_AUTH EVEBOX_ES_PASSWORD EVEBOX_ES_URL EVEBOX_ES_USERNAME"
        " EXTRACTED_FILES_ES_PASSWORD EXTRACTED_FILES_ES_URL EXTRACTED_FILES_ES_USERNAME"
        " EXTRACT_IMPORT_INTERVAL FILEBEAT_ES_PASSWORD FILEBEAT_ES_URL FILEBEAT_ES_USERNAME"
        " HP_BIND KIBANA_ENCRYPTION_KEY LEGACY_KIBANA_ES_TOKEN LEGACY_ROLLBACK_ALLOW_INSECURE"
        " PCAP_MAX_GB PCAP_RETENTION_DAYS ZEEK_PROXY_IFACE",
    ),
    **_not_read("arcane/home/honeypot-init/.env.example", "MAXMIND_ACCOUNT_ID MAXMIND_LICENSE_KEY"),
    **_not_read(
        "arcane/home/honeypot-keycloak/.env.example",
        "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME KEYCLOAK_THEME_DIR KEYCLOAK_URL",
    ),
    **_not_read(
        "vps/.env.example",
        "CAPTURE_INTERFACE HONEYPOT_RETENTION_DAYS SURICATA_EXTERNAL_NET SURICATA_HOME_NET",
    ),
}

_ASSIGNMENT = re.compile(r"(?:#\s?)?([A-Z][A-Z0-9_]{2,})=\S*\s*$")
_EXAMPLE = re.compile(r"(^|/)(\.env|env|[\w-]+\.env)\.example$")


def tracked() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [path for path in out.splitlines() if (ROOT / path).is_file()]


def names(text: str) -> list[str]:
    found = (_ASSIGNMENT.match(line) for line in text.splitlines())
    return sorted({match.group(1) for match in found if match})


def reads(name: str, code: str) -> bool:
    """`$NAME` or `${NAME` (not `$$`), a quoted name, `^NAME=`, or a helper call."""
    pattern = rf"(?<!\$)\$\{{?{name}\b|[\"']{name}[\"']|\^{name}=|\b(?:env_get|kc_env)\s+{name}\b"
    return re.search(pattern, code) is not None


def code_of(patterns: list[str], files: list[str]) -> str:
    """The non-comment lines of every file the patterns name."""
    lines = []
    for pattern in patterns:
        matched = [path for path in files if fnmatch(path, pattern)]
        if not matched:
            raise AssertionError(f"reader {pattern} names no file")
        for path in matched:
            text = (ROOT / path).read_text(errors="replace")
            lines += [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    return "\n".join(lines)


class EnvExampleReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.files = tracked()
        self.examples = [path for path in self.files if _EXAMPLE.search(path)]

    def unread(self) -> set[tuple[str, str]]:
        found = set()
        for example in self.examples:
            code = code_of(READERS.get(example, []), self.files)
            for name in names((ROOT / example).read_text()):
                if not reads(name, code):
                    found.add((example, name))
        return found

    def test_every_example_file_says_who_reads_it(self) -> None:
        self.assertEqual(sorted(self.examples), sorted(READERS))

    def test_every_variable_has_a_reader(self) -> None:
        missing = sorted(
            (example, name)
            for example, name in self.unread()
            if (example, name) not in NOT_READ and (example, "*") not in NOT_READ
        )
        self.assertEqual(missing, [], "nothing reads these; wire them in or say why in NOT_READ")

    def test_no_stale_exception(self) -> None:
        unread = self.unread()
        whole = {example for example, _ in unread}
        stale = sorted(
            (example, name)
            for example, name in NOT_READ
            if not ((example, name) in unread or (name == "*" and example in whole))
        )
        self.assertEqual(stale, [])

    def test_a_comment_or_a_fixed_value_is_no_reader(self) -> None:
        self.assertFalse(reads("A_B", '      A_B: "14"'))
        self.assertFalse(reads("A_B", "find /x -mtime +$${A_B:-14}"))
        self.assertTrue(reads("A_B", "      KEY: ${A_B:-14}"))
        self.assertTrue(reads("A_B", 'value="$(env_get A_B)"'))


if __name__ == "__main__":
    unittest.main()
