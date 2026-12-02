#!/usr/bin/env python3
"""Fix a Python-2-era except syntax error in conpot v1.0.0's cli.py (#4119).

conpot/cli.py's drop-privileges branch (only reached when the process
starts as root) still has:

    except NoSectionError, NoOptionError:

which is a SyntaxError under every Python 3 interpreter -- confirmed
against this v1.0.0 checkout with `ast.parse`. Because Python compiles a
whole module at import time regardless of which branches actually run,
this makes `import conpot.cli` (and therefore `conpot --help`, `conpot
--version`, everything) fail unconditionally, root or not. Filed upstream
as mushorg/conpot#4119-upstream-cli-syntax (tracked here as part of #4119
since a build that cannot import is not something to carry silently).

Two occurrences, same typo, same fix: parenthesize the tuple.
"""
from pathlib import Path

MARKER = "honeypot-stack: cli.py except-tuple syntax fix"
TARGET = Path("/usr/local/lib/python3.15/site-packages/conpot/cli.py")

OLD = "except NoSectionError, NoOptionError:"
NEW = "except (NoSectionError, NoOptionError):  # {marker}".format(marker=MARKER)


def apply_patch(target: Path) -> str:
    text = target.read_text()
    if MARKER in text:
        return f"cli_patch: {target} already patched, skipping"
    count = text.count(OLD)
    if count != 2:
        raise SystemExit(
            f"cli_patch: expected exactly 2 occurrences of the except-tuple typo in {target}, found {count}"
        )
    text = text.replace(OLD, NEW)
    target.write_text(text)
    import ast

    ast.parse(text)  # fail loudly here, at build time, not at container start
    return f"cli_patch: fixed {count} except-tuple syntax error(s) in {target}"


if __name__ == "__main__":
    print(apply_patch(TARGET))
