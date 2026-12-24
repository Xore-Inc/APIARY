#!/usr/bin/env python3
"""Regression test for #2368: sync-client-secrets.sh must target exactly the
oauth2-proxy gateways that exist on the VPS.

The bug: the script's client map still carried two rows whose gateway had been
deleted elsewhere in the repo, and one stale row kept every valid gateway from
restarting with its new secret. The failure is a disagreement between files, so
the checks compare the map with the stacks that run the gateways
(swarm/stacks/edge-*, vps-edge): every mapped service exists, every gateway is
mapped, and the map key is both the secrets folder the gateway mounts and the
client it presents to Keycloak. The runbook's tables have to agree too.
"""

import pathlib
import re

import pytest
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
KEYCLOAK_DIR = REPO_ROOT / "arcane/home/honeypot-keycloak/keycloak"
SCRIPT = KEYCLOAK_DIR / "sync-client-secrets.sh"
STACKS = REPO_ROOT / "swarm/stacks"
RUNBOOK = REPO_ROOT / "docs/KEYCLOAK-OPERATIONS.md"

# The five VPS-fronted oauth2-proxy gateway clients as of #2368. Pinned so
# that adding or dropping a gateway has to be a deliberate edit here.
EXPECTED_GATEWAY_CLIENTS = {
    "kibana",
    "evebox",
    "arkime",
    "tanner",
    "traefik-dashboard",
}

# Confidential clients that exist in the realm but have no VPS gateway, so
# sync-client-secrets.sh must NOT touch them: client id -> provisioner that
# owns its rotation instead.
NON_GATEWAY_PROVISIONERS = {
    # #3834: the legacy apiary-dashboard client was removed from the realm.
    "apiary-dashboard-rewrite": "provision-dashboard-oidc-secret.sh",  # #3578
    "arcane": "provision-arcane-oidc-secret.sh",
    "auth-events-poller": "provision-events-poller.sh",
}

# The rows that rotted, as (map key, old gateway name). Neither may come back.
DECOMMISSIONED_ROWS = {
    "dockge": "oidc-dockge",  # #1185 replaced Dockge with Arcane
    "apiary-dashboard": "oidc-dashboard",  # #1026 follow-up: native OIDC
}

SCRIPT_TEXT = SCRIPT.read_text(encoding="utf-8")
RUNBOOK_TEXT = RUNBOOK.read_text(encoding="utf-8")


def _client_services() -> dict:
    """Parse `declare -A CLIENT_SERVICES=(...)` into {client: service}.

    Values are taken up to whitespace so the trailing `# ...` comments the
    fix added do not become part of the service name.
    """
    block = re.search(
        r"declare\s+-A\s+CLIENT_SERVICES=\(\s*\n(.*?)\n\s*\)\s*$",
        SCRIPT_TEXT,
        re.DOTALL | re.MULTILINE,
    )
    assert block, "could not find `declare -A CLIENT_SERVICES=(...)` in the script"
    # A key may be quoted (`["traefik-dashboard"]=`): shfmt rewrites an unquoted
    # hyphenated key as arithmetic, so hyphenated keys are quoted (#4460).
    rows = re.findall(r"^\s*\[\"?([^\]\"]+)\"?\]=(\S+)", block.group(1), re.MULTILINE)
    mapping = dict(rows)
    assert len(mapping) == len(rows), f"duplicate CLIENT_SERVICES keys: {rows!r}"
    return mapping


def _gateways() -> dict:
    """{<stack>_<service>: service} of every oauth2-proxy gateway in the stacks."""
    found = {}
    for path in sorted(STACKS.glob("*/stack.yml")):
        for name, service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].items():
            if "OAUTH2_PROXY_CLIENT_ID" in (service.get("environment") or {}):
                found[f"{path.parent.name}_{name}"] = service
    return found


# Parsed once at import so the per-row tests below are parametrized over the
# rows the script ACTUALLY declares. Parametrizing over EXPECTED_GATEWAY_CLIENTS
# instead would skip exactly the rogue row this file exists to catch.
CLIENT_SERVICES = _client_services()


def _markdown_table_after(heading_regex: str) -> list:
    """Return the rows of the first markdown table following a heading line.

    Rows come back as lists of stripped cells with surrounding backticks
    removed. Scoping to one table matters: the runbook has four of them and
    a document-wide scan cannot tell the gateway enumeration apart from the
    non-gateway one.
    """
    anchor = re.search(heading_regex, RUNBOOK_TEXT, re.MULTILINE)
    assert anchor, f"could not locate {heading_regex!r} in the runbook"
    table = re.search(
        r"^\|.*\|\s*\n\|[-|\s]+\|\s*\n((?:\|.*\|\s*\n)+)",
        RUNBOOK_TEXT[anchor.start() :],
        re.MULTILINE,
    )
    assert table, f"no markdown table follows {heading_regex!r}"
    rows = []
    for line in table.group(1).strip().splitlines():
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        rows.append(cells)
    return rows


def test_client_containers_map_is_exactly_the_seven_gateway_clients():
    """The pinned key set. Anything else is a deliberate gateway change and
    should have to be written down here too."""
    assert set(CLIENT_SERVICES) == EXPECTED_GATEWAY_CLIENTS


def test_the_map_and_the_gateways_in_the_stacks_are_the_same():
    """A mapped service that doesn't exist is #2368. The opposite fails quietly:
    the gateway keeps a secret from the previous realm and every login through
    it breaks after the next `--import-realm`."""
    assert set(CLIENT_SERVICES.values()) == set(_gateways())


@pytest.mark.parametrize("client,service", sorted(DECOMMISSIONED_ROWS.items()))
def test_decommissioned_gateway_row_stays_out(client, service):
    assert client not in CLIENT_SERVICES
    assert not any(value.endswith(service) for value in CLIENT_SERVICES.values())


@pytest.mark.parametrize("client", sorted(CLIENT_SERVICES))
def test_client_id_matches_the_gateways_secret_mount_and_oauth2_proxy_client(client):
    """If the map key drifts from the mounted folder or the presented client,
    the secret lands beside the gateway that needs it and logins fail with
    invalid_client while every step reports success."""
    gateway = _gateways()[CLIENT_SERVICES[client]]
    sources = [v["source"] for v in gateway["volumes"] if v["target"] == "/run/secrets/oidc"]
    assert sources == [f"/root/vps/secrets/oidc/{client}"]
    assert gateway["environment"]["OAUTH2_PROXY_CLIENT_ID"] == client


def test_preflight_realm_check_aborts_before_any_write():
    """#2195's gate is only worth anything ahead of the first write.

    Presence alone is not the contract: an abort placed after the sync loop
    would still leave the half-applied state (#2368: secrets on disk, no
    gateway restarted) it exists to prevent.
    """
    abort = SCRIPT_TEXT.find("ABORT: listed in CLIENT_SERVICES but absent")
    assert abort != -1, "the #2195 realm-mismatch abort is gone"
    # #3824: the list comes from the admin REST API (lib-admin.sh) rather than
    # kcadm, and the secret reaches ssh on stdin from a 0600 file.
    assert 'kc_api GET "/${REALM}/clients"' in SCRIPT_TEXT, (
        "the pre-flight must query the realm's own client list, not trust the map"
    )
    write = SCRIPT_TEXT.find('ssh "$VPS_HOST" "install -d')
    recreate = SCRIPT_TEXT.find("for svc in ${synced_services[*]}; do")
    assert write != -1 and recreate != -1, "the sync/restart steps moved; update this test"
    assert abort < write < recreate, (
        "the realm-mismatch abort must precede the first secret write (and the "
        "recreate) -- aborting afterwards still leaves the half-applied state "
        "#2368 reported"
    )
    assert re.search(r"^\s*exit 2\s*$", SCRIPT_TEXT, re.MULTILINE), (
        "the pre-flight must exit non-zero on drift rather than continue"
    )


def test_only_the_synced_gateways_restart_and_one_failure_does_not_stop_the_rest():
    """#2195's other half: restart what changed hands this run, never the full list."""
    loop = SCRIPT_TEXT[SCRIPT_TEXT.index("for svc in ${synced_services[*]}; do") :]
    assert "docker service update --force" in loop
    assert "rc=1" in loop and "set -e" not in loop
    assert "no secrets synced; nothing to restart" in SCRIPT_TEXT


@pytest.mark.parametrize("client,provisioner", sorted(NON_GATEWAY_PROVISIONERS.items()))
def test_non_gateway_client_is_documented_and_its_provisioner_exists(client, provisioner):
    """The three clients this script deliberately skips must be named in the
    preamble next to the script that does rotate them -- and that script has
    to be a real file, or the note is a dead end at the next rebuild."""
    assert client not in CLIENT_SERVICES, (
        f"{client!r} has no VPS oauth2-proxy gateway and must not be in CLIENT_SERVICES -- #2368"
    )
    assert client in SCRIPT_TEXT, (
        f"the preamble must name non-gateway client {client!r} so a reader "
        f"knows the script is the gateway rotater, not the realm's"
    )
    assert provisioner in SCRIPT_TEXT, (
        f"the preamble must point at {provisioner} as {client!r}'s rotater"
    )
    assert (KEYCLOAK_DIR / provisioner).is_file(), (
        f"{provisioner} referenced by the preamble does not exist on disk"
    )


def test_script_preamble_states_the_realm_client_total():
    """5 handled here + 3 elsewhere = 8 (#3834, #4072, #4152). The count is what makes a future
    reader notice the script is not the all-secrets rotater."""
    assert re.search(r"\b8 confidential clients\b", SCRIPT_TEXT), (
        "the preamble must state the realm's 8-confidential-client total"
    )
    assert re.search(r"\b5 VPS oauth2-proxy gateway\b", SCRIPT_TEXT), (
        "the preamble must state how many of them this script handles"
    )


def test_runbook_gateway_table_matches_the_script_map():
    """§3's per-client directory table is the manual fallback for the same
    five clients; if it and the map disagree, one of them is wrong."""
    rows = _markdown_table_after(r"^\| Directory/client \| Public consumer \|")
    listed = {row[0] for row in rows}
    assert listed == set(CLIENT_SERVICES), (
        f"the runbook's per-client gateway table and CLIENT_SERVICES have "
        f"diverged -- #2368.\n  runbook only: {sorted(listed - set(CLIENT_SERVICES))}"
        f"\n  script only: {sorted(set(CLIENT_SERVICES) - listed)}"
    )


def test_runbook_non_gateway_table_lists_every_client_with_real_provisioners():
    """The others, with links that resolve -- the runbook is the only
    place the full clean-rebuild sequence is written down."""
    rows = _markdown_table_after(r"^### Non-gateway confidential clients\s*$")
    listed = {row[0] for row in rows}
    assert listed == set(NON_GATEWAY_PROVISIONERS), (
        f"the runbook's non-gateway client table lists {sorted(listed)}, "
        f"expected {sorted(NON_GATEWAY_PROVISIONERS)} -- #2368"
    )
    for client, _surface, provisioner_cell in rows:
        link = re.search(r"\]\(([^)]+)\)", provisioner_cell)
        assert link, f"the {client!r} row must link its provisioner script"
        target = (RUNBOOK.parent / link.group(1)).resolve()
        assert target.is_file(), f"the {client!r} row links {link.group(1)}, which does not exist"
        assert target.name == NON_GATEWAY_PROVISIONERS[client], (
            f"the {client!r} row links {target.name}, expected {NON_GATEWAY_PROVISIONERS[client]}"
        )


def test_runbook_carries_no_stale_gateway_or_client_counts():
    """The counting mismatch #2368 flagged: the runbook claimed 8 gateways
    against 9 confidential clients, so neither number could be trusted."""
    stale = re.findall(
        r"\b(?:6|7|8|9|six|seven|eight|nine)\s+(?:VPS\s+)?gateway\w*"
        r"|\b(?:7|9|10|11|seven|nine|ten|eleven)\s+confidential\w*",
        RUNBOOK_TEXT,
        re.IGNORECASE,
    )
    assert not stale, (
        f"the runbook still carries pre-#2368 counts: {stale!r}. There are five "
        f"VPS gateways and eight confidential clients."
    )
    assert re.search(r"\b(?:5|five)\s+(?:VPS\s+)?gateway", RUNBOOK_TEXT, re.IGNORECASE)
    assert re.search(r"\b(?:8|eight)\s+confidential", RUNBOOK_TEXT, re.IGNORECASE)


def test_runbook_never_names_dockge_as_a_client():
    """`/var/dockge/stacks/...` is the real Keycloak stack path on the
    homeserver and must stay; `dockge` as a table's client cell must not."""
    for line in RUNBOOK_TEXT.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        first = line.strip().strip("|").split("|")[0].strip().strip("`")
        assert first != "dockge", (
            f"the runbook names dockge as a client in a table row: {line.strip()!r} "
            f"-- its Keycloak client and gateway were removed under #1185/#2195 (#2368)"
        )


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
