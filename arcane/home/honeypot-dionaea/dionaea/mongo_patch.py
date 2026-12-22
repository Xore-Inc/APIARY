#!/usr/bin/env python3
"""Keep dionaea's event loop moving on a bad MongoDB header (#4800).

mongo/mongo.py's handle_io_in() walks the receive buffer with

    while len(data) - offset >= 16:
        h = packets.MsgHeader(data[offset:offset+16])
        ...
        offset = offset + h.messageLength

messageLength counts its own 16-byte header, but nothing rejects a value that
cannot be right. dionaea runs every protocol on this one thread, so a loop that
does not advance silences the whole sensor: the same class of bug as
mssql_patch.py (#3658).

A real mongod closes the connection when the length is below the header size or
above its 48,000,000-byte maximum, so this does too.
"""

from pathlib import Path

MARKER = "honeypot-stack: MongoDB header length guard (#4800)"
TARGET = Path("/opt/dionaea/lib/dionaea/python/dionaea/mongo/mongo.py")

OLD = """            if len(data) - offset < h.messageLength:
                break"""

NEW = f"""            # --- {MARKER} ---
            if not 16 <= h.messageLength <= 48000000:
                logger.warning("Bad message length %d", h.messageLength)
                self.close()
                return len(data)
            # --- end {MARKER} ---
            if len(data) - offset < h.messageLength:
                break"""


def apply_patch(target=TARGET):
    """Patch mongo.py in place. Returns the message describing what happened."""
    text = target.read_text()
    if MARKER in text:
        return f"mongo_patch: {target} already patched, skipping"
    if text.count(OLD) != 1:
        raise SystemExit(
            "mongo_patch: expected exactly one occurrence of the messageLength "
            "check, refusing to patch blind"
        )
    target.write_text(text.replace(OLD, NEW, 1))
    return f"mongo_patch: invalid message lengths now close the connection in {target}"


if __name__ == "__main__":
    print(apply_patch())
