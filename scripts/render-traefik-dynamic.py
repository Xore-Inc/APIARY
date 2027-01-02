#!/usr/bin/env python3
"""Render vps/traefik/dynamic.yml for one domain, refusing any leftover placeholder.

  render-traefik-dynamic.py DOMAIN SRC DST
  render-traefik-dynamic.py --check FILE      exit 1 if FILE still holds a placeholder

The committed file names every host as `<label>.honeypot.example`. A Host()
rule carries the placeholder as written, and a HostRegexp rule carries it
regex-escaped (`honeypot\\\\.example` inside the YAML string, the regex
`honeypot\\.example`). A plain `sed s/honeypot\\.example/DOMAIN/` replaces only
the first form. The canarytokens wildcard router is written in the second form
(#1930), so a sed render shipped it with the placeholder, and from at least
2026-10-30 no public token trigger reached canarytokens (APIARY#4613). This
renderer replaces both forms and checks for both, outside comments, so the
same mistake cannot pass the check again.

`SLOW_ANSWER_VISITOR_CONNECTIONS` is how many answers without an end one visitor may
hold at the same time. The number is private: it comes from the environment variable of
that name, and without one this host makes its own and keeps it (own_limits.py).
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import own_limits
import yaml

PLAIN = "honeypot.example"
# The text as it stands in a YAML double-quoted string: two backslashes, a dot.
ESCAPED = "honeypot\\\\.example"
# Not followed by another label: "honeypot.example.org" is a real host name.
LEFTOVER = re.compile(r"honeypot(\\\\)?\.example(?![.a-z0-9-])|: SLOW_ANSWER_VISITOR_CONNECTIONS")
VISITOR = "SLOW_ANSWER_VISITOR_CONNECTIONS"
RANGES = {VISITOR: (2, 64)}
OWN = Path(os.environ.get("SLOW_ANSWER_OWN_FILE", "/etc/apiary/slow-answer.own"))


def leftovers(text: str) -> list[str]:
    """Non-comment lines that still name the placeholder, in either form."""
    return [
        line.strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#") and LEFTOVER.search(line)
    ]


def render(domain: str, text: str, visitor_connections: int = RANGES[VISITOR][0]) -> str:
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise SystemExit(f"DOMAIN {domain!r} is not a bare lower-case domain")
    escaped = domain.replace(".", "\\\\.")
    text = text.replace(f": {VISITOR}", f": {visitor_connections}")
    return text.replace(ESCAPED, escaped).replace(PLAIN, domain)


def main() -> None:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--check":
        left = leftovers(open(args[1]).read())
        for line in left:
            print(f"placeholder left: {line}", file=sys.stderr)
        sys.exit(1 if left else 0)
    if len(args) != 3:
        raise SystemExit(__doc__)
    domain, src, dst = args
    visitor_connections = own_limits.limits(RANGES, os.environ, OWN)[VISITOR]
    out = render(domain, open(src).read(), visitor_connections)
    yaml.safe_load(out)
    left = leftovers(out)
    if left:
        raise SystemExit(
            "generated dynamic.yml still contains placeholder domains: " + "; ".join(left)
        )
    with open(dst, "w") as f:
        f.write(out)


if __name__ == "__main__":
    main()
