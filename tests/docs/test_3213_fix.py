#!/usr/bin/env python3
"""Regression tests for #3213: the backend never serves a captured password back.

http-honeypot and cisco-asa-honeypot no longer store the text of a credential, only
whether there was one and what was found. Documents indexed before that still have it,
so every read of them goes through secrets_boundary.rs. The sensors' half of these tests
is tools/tests/test_credential_handling.py in Xore-Inc/apiary-sensors.
"""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ARCANE = REPO_ROOT / "arcane/home"

BACKEND = ARCANE / "honeypot-dashboard/backend-service/src"
# The dashboard half (frontend-next credentialState.ts) left with #3749; its
# port to apiary-dashboard is Xore-Inc/apiary-dashboard#271.

# The two decoys this issue is about, and the only two the boundary covers.
SENSORS = {"http-honeypot", "cisco-asa-honeypot"}

# The word the sensors write in place of a secret, so a fresh capture and a scrubbed
# document look the same.
MARKER = "[redacted]"


def _read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def test_the_backend_uses_the_sensors_marker():
    assert f'MARKER: &str = "{MARKER}"' in _read(BACKEND / "secrets_boundary.rs")


# ------------------------------------------- the API does not serve it back ----


def test_the_api_boundary_covers_the_read_sites():
    """One choke point per entry point, and the files that read a credential.

    `honeypot.password` is read in several files. Each one that can reach a
    boundary sensor's document has to route through `secrets_boundary`
    instead, because Elasticsearch keeps every document it was ever given --
    redacting at the sensor fixes tomorrow's events and does nothing for the
    ones already indexed, which are the ones an analyst opens.
    """
    required = {
        "event_detail.rs": "detail_for",
        "event_page.rs": "scrub_source",
        "events.rs": "scrub_source",
        "sensors.rs": "scrub_event",
        "session.rs": "scrub_event",
    }
    for filename, symbol in required.items():
        text = _read(BACKEND / filename)
        assert "secrets_boundary" in text, f"{filename} never mentions the boundary"
        assert symbol in text, f"{filename} should reach the boundary through {symbol}"


def test_the_event_page_scrubs_the_raw_record_passthrough():
    """`record` is the document AS STORED, and the page's sharpest edge.

    Every derived field is guarded, and a page that returns the whole
    unscrubbed `_source` beside them hands over everything the guards removed.
    """
    page = _read(BACKEND / "event_page.rs")
    assert "secrets_boundary::scrub_source(&sensor, &source)" in page
    assert "record: record," in page or "record," in page, (
        "the scrubbed value is what the field is built from"
    )


def test_the_http_request_response_no_longer_offers_a_password_field():
    """Removed from the API too, not only from the event."""
    sensors = _read(BACKEND / "sensors.rs")
    struct = sensors[sensors.index("pub struct HttpRequest") :]
    struct = struct[: struct.index("\n}\n")]
    assert "pub password: String" not in struct
    assert "pub credential_status: String" in struct
    assert "pub credential_present: Option<bool>" in struct, (
        "credential_present must stay an Option so unknown is null on the wire"
    )


def test_the_boundary_is_scoped_to_the_two_sensors_in_this_issue():
    """Narrow on purpose, and the narrowing has to stay visible.

    cowrie, tanner, multipot and the rest still return their passwords. That
    is the remaining exposure the PR declares rather than hides; quietly
    changing ten sensors inside a fix for two would be a much larger breaking
    change than the one this already documents.
    """
    boundary = _read(BACKEND / "secrets_boundary.rs")
    match = re.search(r"pub const CREDENTIAL_SENSORS: &\[&str\] = &\[(.*?)\];", boundary, re.S)
    assert match, "the sensor scope is no longer a single named list"
    names = set(re.findall(r'"([^"]+)"', match.group(1)))
    assert names == SENSORS, f"the boundary's scope changed to {sorted(names)}"


def test_the_envelope_allowlist_is_not_reachable_from_attacker_data():
    """The allowlist that protects the axis fields must be envelope-only.

    `credential` and `auth` are both substrings of the axis field names, so
    the scrubber needs an exemption for them -- and an exemption honoured at
    any depth is a bypass: POST a field called `auth_type` and its value walks
    straight through. The depth has to be carried, not inferred.
    """
    boundary = _read(BACKEND / "secrets_boundary.rs")
    assert "depth == 0" in boundary, "the envelope exemption is no longer depth-guarded"
    assert "fn scrub_nested(node: &mut Map<String, Value>, depth: usize)" in boundary


def test_the_password_aggregation_cannot_be_asked_for_over_the_api():
    """An aggregation bucket key is assembled by Elasticsearch, not by us.

    The overview and attacker-profile panels used to be `multi_terms` over
    (username, password), so the top passwords in the fleet were returned in
    the response. Nothing downstream can scrub a bucket key -- it never
    passes through a document -- so the field must not be requested at all.
    """
    for filename in ("dashboard.rs", "investigate.rs"):
        text = _read(BACKEND / filename)
        if filename == "dashboard.rs":
            # D4 (Xore, 2026-11-29): the one exception is the admin-only pairs
            # query, the only function allowed to name the password, and the BFF
            # refuses it to a viewer (ADMIN_READS in authorize.ts). Everything
            # else in this file, the overview included, stays password-free.
            text, found = re.subn(
                r"pub\(crate\) fn credential_pairs_body\(\) -> Value \{.*?\n\}\n",
                "",
                text,
                count=1,
                flags=re.S,
            )
            assert found == 1, "the admin-only pairs body is no longer the one named exception"
            # Its unit tests name the field they check; they are part of the same exception.
            text = re.sub(r"mod credential_pair_tests \{.*?\n\}\n", "", text, count=1, flags=re.S)
        assert "honeypot.password" not in text, (
            f"{filename} still asks Elasticsearch to aggregate honeypot.password; "
            "a bucket key carrying a secret cannot be scrubbed on the way out"
        )
        assert "honeypot.username" in text, f"{filename} should still aggregate the account"


# ------------------------------------------------------ the proof is intact ----


def test_the_boundary_tests_are_still_here():
    for path, names in {
        BACKEND / "secrets_boundary.rs": [
            "fn the_axis_fields_survive_their_own_key_list",
            "fn the_envelope_allowlist_is_not_a_bypass",
            "fn the_password_field_is_removed_not_blanked",
        ],
    }.items():
        text = _read(path)
        for name in names:
            assert name in text, f"{path.name} no longer asserts {name!r}"


def test_the_api_response_tests_exist_on_both_sides_of_the_boundary():
    """The sensor proves it for the event; the API proves it for the response."""
    for filename, name in {
        "events.rs": "fn a_stored_password_never_reaches_an_event_row",
        "sensors.rs": "fn a_stored_password_never_reaches_the_http_request_response",
    }.items():
        assert name in _read(BACKEND / filename), f"{filename} no longer has {name}"
