"""Build-time patch: DNS-type tokens live in a delegated zone (APIARY#4779).

A DNS-type token fires when anyone resolves its hostname, so canarytokens'
own DNS server has to be authoritative for that hostname. The token domain's
apex is answered by the public DNS provider (a proxied wildcard), so a token
hostname under the apex never reaches the switchboard. A subdomain of it is
delegated by NS record to the switchboard instead (`APIARY_CANARY_DNS_ZONE`,
e.g. `t.<apex>`).

1. frontend/app.py: the hostname every token is minted with comes from the
   Redis domain set, which startup fills with DOMAINS[0] (the apex). With
   `APIARY_CANARY_DNS_ZONE` set, startup fills it with that zone, so new
   hostnames are `<token>.<zone>`. Web, Office, PDF and image tokens are
   unaffected: their URLs use DOMAINS[0] directly, and PDFs use NXDOMAINS.
   The switchboard's DNS channel already answers for the zone, because it
   matches any name ending in the apex.
2. canarytokens/channel_dns.py: an NS query answered `ns1.<name>` with
   CANARY_PUBLIC_IP, the WireGuard-side address no resolver can reach. A
   resolver that asked would cache an unreachable nameserver for the zone.
   With `APIARY_CANARY_NS_HOST` set, the answer names the delegation's own
   nameserver host and adds no address (the parent zone serves it).

Both are off when the variable is unset: upstream behaviour is unchanged.
Exact-match replace + idempotency marker, as webhook_ssrf_allowlist_patch.py.
"""

import pathlib
import sys

PATCHES = [
    (
        pathlib.Path("/srv/frontend/app.py"),
        "# apiary-patch: APIARY_CANARY_DNS_ZONE",
        "    add_canary_domain(domain=frontend_settings.DOMAINS[0])\n",
        "    # apiary-patch: APIARY_CANARY_DNS_ZONE (#4779)\n"
        '    add_canary_domain(domain=__import__("os").environ.get("APIARY_CANARY_DNS_ZONE") or frontend_settings.DOMAINS[0])\n',
    ),
    (
        pathlib.Path("/srv/canarytokens/channel_dns.py"),
        "# apiary-patch: APIARY_CANARY_NS_HOST",
        "        answers = [answer]\n"
        "        authority: list[str] = []\n"
        "        additional = [additional]\n"
        "        return answers, authority, additional\n",
        "        answers = [answer]\n"
        "        authority: list[str] = []\n"
        "        additional = [additional]\n"
        "        # apiary-patch: APIARY_CANARY_NS_HOST (#4779)\n"
        '        ns_host = __import__("os").environ.get("APIARY_CANARY_NS_HOST", "")\n'
        "        if ns_host:\n"
        "            answers = [\n"
        "                dns.RRHeader(\n"
        "                    name=name,\n"
        "                    payload=dns.Record_NS(ttl=300, name=ns_host),\n"
        "                    type=dns.NS,\n"
        "                    auth=True,\n"
        "                    ttl=300,\n"
        "                )\n"
        "            ]\n"
        "            additional = []\n"
        "        return answers, authority, additional\n",
    ),
]

for target, marker, old, new in PATCHES:
    text = target.read_text()
    if marker in text:
        continue
    if text.count(old) != 1:
        sys.exit(
            f"{target}: expected exactly one match for the patched block, found {text.count(old)}"
        )
    target.write_text(text.replace(old, new))
    print(f"patched {target}")
