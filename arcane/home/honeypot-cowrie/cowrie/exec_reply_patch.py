#!/usr/bin/env python3
"""Confirm an `exec` channel request before the command runs.

An SSH server answers a request (CHANNEL_SUCCESS) before it sends anything the
request produces. Twisted sends that reply only after the handler returns, and
cowrie's handler runs a one-off command to completion inside it. Cowrie already
replies early for `shell`; this adds `exec` to the same branch. Only the order
of messages on the channel changes, not what cowrie records.

Applied at image build time by exact-match replacement, like the other patches
here. Usage: python3 exec_reply_patch.py
"""

from pathlib import Path

TARGET = Path("/cowrie/cowrie-git/src/cowrie/ssh/connection.py")

# Verbatim from the pinned cowrie commit (see Dockerfile).
OLD = """        if requestType == b"shell" and self.transport is not None:
            wantReply = 0
"""

NEW = """        if self.transport is not None and (
            requestType == b"shell" or (requestType == b"exec" and wantReply)
        ):
            wantReply = 0
"""


def apply_patch(target: Path) -> str:
    """Idempotently apply the change; returns a one-line status message."""
    text = target.read_text()
    if NEW in text:
        return f"exec_reply_patch: {target} already patched, skipping"
    count = text.count(OLD)
    if count != 1:
        raise SystemExit(
            f"exec_reply_patch: expected exactly 1 match for the shell reply branch "
            f"in {target}, found {count}"
        )
    target.write_text(text.replace(OLD, NEW, 1))
    return f"exec_reply_patch: patched {target}"


if __name__ == "__main__":
    print(apply_patch(TARGET))
