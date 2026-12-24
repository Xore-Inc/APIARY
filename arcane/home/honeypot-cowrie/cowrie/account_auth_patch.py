#!/usr/bin/env python3
"""Install account_auth.py as cowrie.core.account_auth and expose its class in
cowrie.core.auth, where cowrie looks up `auth_class`.

Applied at image build time, like the other patches here.
Usage: python3 account_auth_patch.py <account_auth.py>
"""

import sys
from pathlib import Path

CORE = Path("/cowrie/cowrie-git/src/cowrie/core")
IMPORT = "from cowrie.core.account_auth import AccountList  # noqa: E402, F401\n"


def apply_patch(source: Path, core: Path) -> str:
    """Idempotently apply the change; returns a one-line status message."""
    auth = core / "auth.py"
    text = auth.read_text()
    if "class AuthRandom:" not in text:
        raise SystemExit(f"account_auth_patch: {auth} is not the expected auth module")
    (core / "account_auth.py").write_text(source.read_text())
    if IMPORT in text:
        return f"account_auth_patch: {auth} already patched, skipping"
    auth.write_text(text.rstrip("\n") + "\n\n\n" + IMPORT)
    return f"account_auth_patch: patched {auth}"


if __name__ == "__main__":
    print(apply_patch(Path(sys.argv[1]), CORE))
