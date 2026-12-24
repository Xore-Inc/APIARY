"""Login policy with a fixed set of accounts, one password each.

A server accepts the passwords its accounts have, whoever asks and however
often, so the answer depends only on the account and the password.

The accounts live in `accounts.txt` in cowrie's state directory, one
`user:password` per line. The file is private to the installation. If it is
missing it is generated once at random from the well-known weak passwords
below; after that it only changes when somebody edits it. It is read on every
login, so an edit needs no restart.

Installed next to cowrie's own auth module by account_auth_patch.py and
selected with `auth_class = AccountList`.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cowrie.core.config import CowrieConfig
from twisted.logger import Logger

# Account name -> (chance in percent that it exists, weak passwords seen in
# every public word list). One password is picked per installation.
CANDIDATES: dict[str, tuple[int, tuple[str, ...]]] = {
    "root": (
        100,
        (
            "root",
            "admin",
            "123456",
            "password",
            "12345",
            "1234",
            "toor",
            "default",
            "root123",
            "admin123",
            "12345678",
            "qwerty",
            "P@ssw0rd",
        ),
    ),
    "admin": (
        100,
        ("admin", "admin123", "1234", "12345", "123456", "password", "admin1234", "P@ssw0rd"),
    ),
    "support": (70, ("support", "123456", "support123")),
    "user": (70, ("user", "123456", "user123", "1234")),
    "guest": (50, ("guest", "12345", "123456", "guest123")),
    "test": (60, ("test", "123456", "test123", "1234")),
    "ubuntu": (60, ("ubuntu", "123456", "ubuntu123")),
    "deploy": (60, ("deploy", "123456", "deploy123")),
    "oracle": (40, ("oracle", "oracle123", "123456")),
    "postgres": (40, ("postgres", "postgres123", "123456")),
    "ftpuser": (40, ("ftpuser", "123456", "ftpuser123")),
    "git": (30, ("git", "git123", "123456")),
}


def generate() -> dict[str, str]:
    """Draw the accounts of one installation."""
    return {
        user: secrets.choice(passwords)
        for user, (chance, passwords) in CANDIDATES.items()
        if secrets.randbelow(100) < chance
    }


def parse(text: str) -> dict[str, str]:
    """Read `user:password` lines; `#` starts a comment line."""
    accounts = {}
    for line in text.splitlines():
        user, separator, password = line.partition(":")
        if separator and user and not line.startswith("#"):
            accounts[user] = password
    return accounts


class AccountList:
    """Accept a login only with the password of an existing account."""

    _log = Logger()
    # Used when the state directory cannot be written: stable until a restart.
    _fallback: dict[str, str] | None = None

    def __init__(self) -> None:
        state_path = CowrieConfig.get("honeypot", "state_path")
        self.accounts = self.load(Path(state_path) / "accounts.txt")

    @classmethod
    def load(cls, path: Path) -> dict[str, str]:
        try:
            return parse(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            pass
        except (OSError, UnicodeDecodeError) as error:
            cls._log.error("cannot read {path}: {error}", path=str(path), error=str(error))
            return cls.fallback()
        accounts = cls.fallback()
        temporary = path.with_name(path.name + ".new")
        try:
            temporary.unlink(missing_ok=True)
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
                out.writelines(f"{user}:{password}\n" for user, password in accounts.items())
            temporary.replace(path)
        except OSError as error:
            cls._log.error("cannot write {path}: {error}", path=str(path), error=str(error))
        return accounts

    @classmethod
    def fallback(cls) -> dict[str, str]:
        if cls._fallback is None:
            cls._fallback = generate()
        return cls._fallback

    def checklogin(self, thelogin: bytes, thepasswd: bytes, src_ip: str = "") -> bool:
        password = self.accounts.get(thelogin.decode("utf-8", errors="replace"))
        return password is not None and password == thepasswd.decode("utf-8", errors="replace")
