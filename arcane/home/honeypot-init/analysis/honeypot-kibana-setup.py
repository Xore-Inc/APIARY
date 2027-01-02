#!/usr/bin/env python3
"""Installs the data views, saved searches and dashboards in Kibana.

Every step reads what Kibana holds and writes only what is missing or differs,
so a second run changes nothing. An answer that is not a success ends the run
and names the step. The default data view is set only when none is set or the
set one no longer exists, so an administrator's own choice stays.

Environment: KIBANA_URL, KIBANA_USERNAME, KIBANA_PASSWORD, and the limits in
seconds KIBANA_WAIT_SECONDS (until Kibana is available) and
KIBANA_REQUEST_SECONDS (one request). compose.yml passes neither limit, so the
installation has the defaults; the tests shorten them.
"""

import base64
import contextlib
import http.client
import json
import os
import signal
import sys
import time
import urllib.parse

# The name under which a saved search and its search source name the data view.
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"

DATA_VIEWS = (
    ("honeypot-events", "honeypot-v2-*", "Honeypot normalized events"),
    ("suricata-events", "suricata-*", "Suricata all protocols"),
    ("own-service-requests", "own-service-v1-*", "Requests to our own services"),
    ("dead-letter-events", "dead-letter-honeypot*", "Honeypot ingest errors"),
)
DEFAULT_VIEW = "honeypot-events"


def search(object_id, view, title, description, query, columns, order="desc"):
    source = {
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        # Without this name Kibana does not connect the reference below to the
        # search, and a dashboard panel finds no data view.
        "indexRefName": INDEX_REF,
    }
    return {
        "type": "search",
        "id": object_id,
        "attributes": {
            "title": title,
            "description": description,
            "columns": columns.split(),
            "sort": [["@timestamp", order]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)},
        },
        "references": [{"name": INDEX_REF, "type": "index-pattern", "id": view}],
    }


SEARCHES = (
    search(
        "hp-enriched-recent",
        "honeypot-events",
        "Honeypot — enriched recent events",
        "All sensors with persona, site, asset, GeoIP, ASN, provider and OT context",
        "",
        "event.sensor honeypot.persona_id honeypot.site_id honeypot.asset_id source.ip"
        " source.geo.country_iso_code source.geo.city_name source.as.asn"
        " source.as.organization_name source.as.type network.protocol destination.port"
        " user.name process.command_line url.path file.hash.sha256 ot.persona",
    ),
    search(
        "hp-ot-activity",
        "honeypot-events",
        "Honeypot — industrial OT activity",
        "Conpot PLC, S7, IEC-104, Guardian and Kamstrup personas",
        "event.sensor: conpot* or ot.persona: *",
        "event.sensor honeypot.persona_id honeypot.site_id honeypot.asset_id ot.persona"
        " ot.protocol source.ip source.geo.country_iso_code source.as.organization_name"
        " destination.port network.protocol honeypot.protocol honeypot.request",
    ),
    search(
        "hp-commands",
        "honeypot-events",
        "Honeypot — executed commands and credentials",
        "Cowrie and multipot commands with session/source context, plus SSH client"
        " fingerprinting (hassh)",
        "process.command_line: * or honeypot.input: * or honeypot.command: *",
        "event.sensor honeypot.persona_id honeypot.asset_id source.ip"
        " source.as.organization_name user.name honeypot.password process.command_line"
        " honeypot.session honeypot.hassh network.protocol destination.port",
    ),
    search(
        "hp-payloads",
        "honeypot-events",
        "Honeypot — payloads and downloads",
        "Captured hashes, URLs and source attribution",
        "file.hash.sha256: * or honeypot.shasum: * or honeypot.md5hash: *",
        "event.sensor honeypot.persona_id honeypot.asset_id source.ip"
        " source.geo.country_iso_code source.as.organization_name file.hash.sha256"
        " file.hash.md5 honeypot.shasum honeypot.url honeypot.destfile honeypot.filename"
        " destination.port",
    ),
    search(
        "hp-ids-alerts",
        "suricata-events",
        "Suricata — enriched alerts",
        "IDS alerts with GeoIP/ASN and flow context",
        "suricata.eve.event_type: alert",
        "source.ip source.geo.country_iso_code source.as.organization_name source.as.type"
        " destination.ip destination.port network.transport suricata.eve.alert.severity"
        " suricata.eve.alert.category suricata.eve.alert.signature suricata.eve.app_proto"
        " suricata.eve.flow_id",
    ),
    search(
        "hp-ingest-errors",
        "dead-letter-events",
        "Pipeline — rejected/dead-letter events",
        "Filebeat records rejected by Elasticsearch with the original document and cause",
        "",
        "error.type error.message message",
    ),
    search(
        "hp-ot-control",
        "suricata-events",
        "OT - process and PLC state changes",
        "High-impact S7, Modbus and DNP3 write, operate, restart, start, stop, download"
        " and force activity",
        'suricata.eve.event_type: alert and suricata.eve.alert.signature: ("*WRITE*" or'
        ' "*OPERATE*" or "*RESTART*" or "*START*" or "*STOP*" or "*DOWNLOAD*" or "*FORCE*")',
        "@timestamp source.ip source.geo.country_iso_code source.as.organization_name"
        " destination.port network.protocol suricata.eve.alert.signature"
        " suricata.eve.alert.category suricata.eve.alert.metadata.mitre_tactic_id"
        " suricata.eve.alert.metadata.mitre_technique_id suricata.eve.flow_id",
    ),
    search(
        "hp-custom-ids",
        "suricata-events",
        "IDS - local honeypot rules",
        "Alerts produced by the local HONEYPOT rule set, including OT ATT&CK metadata",
        "suricata.eve.event_type: alert and suricata.eve.alert.signature: HONEYPOT-*",
        "@timestamp source.ip source.geo.country_iso_code source.as.organization_name"
        " destination.port network.protocol suricata.eve.alert.signature_id"
        " suricata.eve.alert.signature suricata.eve.alert.category"
        " suricata.eve.alert.severity suricata.eve.alert.metadata.mitre_tactic_id"
        " suricata.eve.alert.metadata.mitre_technique_id suricata.eve.flow_id",
    ),
    search(
        "hp-attack-progression",
        "honeypot-events",
        "Investigation - attack progression",
        "Chronological sensor, credential, command and payload context; filter source.ip"
        " or session to pivot. Cross-reference IDS alerts for the same source.ip"
        " separately via the Suricata — enriched alerts search: alert data lives in a"
        " different index and does not join into this view.",
        "",
        "@timestamp event.sensor honeypot.persona_id honeypot.asset_id source.ip"
        " source.as.asn source.as.organization_name event.category network.protocol"
        " destination.port user.name process.command_line url.path file.hash.sha256"
        " honeypot.session",
        order="asc",
    ),
)


def dashboard(object_id, title, description, panels):
    """`panels`: (saved search, x, y, width, height) in the order shown."""
    grid = [
        {
            "version": "8.13.4",
            "type": "search",
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(number + 1)},
            "panelIndex": str(number + 1),
            "embeddableConfig": {},
            "panelRefName": f"panel_{number}",
        }
        for number, (_, x, y, w, h) in enumerate(panels)
    ]
    options = {
        "useMargins": True,
        "syncColors": False,
        "syncCursor": True,
        "syncTooltips": False,
        "hidePanelTitles": False,
    }
    source = {"query": {"query": "", "language": "kuery"}, "filter": []}
    return {
        "type": "dashboard",
        "id": object_id,
        "attributes": {
            "title": title,
            "description": description,
            "panelsJSON": json.dumps(grid),
            "optionsJSON": json.dumps(options),
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)},
        },
        "references": [
            {"name": f"panel_{number}", "type": "search", "id": panel[0]}
            for number, panel in enumerate(panels)
        ],
    }


DASHBOARDS = (
    dashboard(
        "xore-honeypot-enriched",
        "XORE Honeypot — enriched investigation",
        "Unified dashboard for honeypots, OT personas, commands, payloads, GeoIP/ASN,"
        " IDS alerts and pipeline errors",
        (
            ("hp-enriched-recent", 0, 0, 48, 18),
            ("hp-ot-activity", 0, 18, 24, 16),
            ("hp-commands", 24, 18, 24, 16),
            ("hp-payloads", 0, 34, 24, 16),
            ("hp-ids-alerts", 24, 34, 24, 16),
            ("hp-ingest-errors", 0, 50, 48, 12),
        ),
    ),
    dashboard(
        "xore-ot-investigation",
        "XORE OT - control activity and ATT&CK",
        "Focused S7, Modbus and DNP3 process-change investigation with local rule and"
        " chronological progression views",
        (
            ("hp-ot-control", 0, 0, 48, 18),
            ("hp-custom-ids", 0, 18, 48, 18),
            ("hp-attack-progression", 0, 36, 48, 20),
        ),
    ),
)


class Failed(Exception):
    """A step that did not succeed; the text names it."""


class TimedOut(Exception):
    pass


def alarm(_signal, _frame):
    raise TimedOut


@contextlib.contextmanager
def limit(seconds):
    """A hard limit for the whole request: name lookup, connection and answer."""
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


class Kibana:
    """Kibana's address and account. No redirect is followed and no proxy is
    used: the credential goes to the configured address and nowhere else."""

    def __init__(self, base, username, password, request_seconds):
        address = urllib.parse.urlsplit(base)
        if address.scheme not in ("http", "https") or not address.hostname:
            raise Failed("settings: KIBANA_URL is not an http or https address")
        secure = address.scheme == "https"
        self.connect = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        self.host, self.port = address.hostname, address.port
        self.prefix = address.path.rstrip("/")
        self.request_seconds = request_seconds
        self.headers = {"kbn-xsrf": "honeypot-setup", "Content-Type": "application/json"}
        if username:
            token = base64.b64encode(f"{username}:{password}".encode()).decode()
            self.headers["Authorization"] = f"Basic {token}"

    def ask(self, method, path, body=None, seconds=None):
        """(status, answer bytes). Raises OSError, HTTPException or TimedOut
        without an answer."""
        seconds = seconds or self.request_seconds
        data = None if body is None else json.dumps(body).encode()
        with limit(seconds):
            connection = self.connect(self.host, self.port, timeout=seconds)
            try:
                connection.request(method, self.prefix + path, data, self.headers)
                answer = connection.getresponse()
                return answer.status, answer.read()
            finally:
                connection.close()

    def call(self, step, method, path, body=None, missing=False):
        """The JSON answer of a successful request; None for a 404 if `missing`."""
        try:
            status, answer = self.ask(method, path, body)
        except TimedOut:
            raise Failed(f"{step}: no answer within {self.request_seconds} s") from None
        except (OSError, http.client.HTTPException) as error:
            raise Failed(f"{step}: {type(error).__name__}: {error}") from None
        if status == 404 and missing:
            return None
        if status != 200:
            raise Failed(f"{step}: HTTP {status}: {short(answer)}")
        try:
            document = json.loads(answer)
        except ValueError:
            raise Failed(f"{step}: the answer is not JSON: {short(answer)}") from None
        if not isinstance(document, dict):
            raise Failed(f"{step}: unexpected answer: {short(answer)}")
        return document


def short(answer):
    """The start of an answer, on one line, for the log."""
    return " ".join(answer[:300].decode(errors="replace").split())


def wait_until_available(kibana, seconds):
    end = time.monotonic() + seconds
    last = "no attempt"
    while (left := end - time.monotonic()) > 0:
        try:
            status, answer = kibana.ask(
                "GET", "/api/status", seconds=min(left, kibana.request_seconds)
            )
            if status != 200:
                last = f"HTTP {status}"
            else:
                level = json.loads(answer)["status"]["overall"]["level"]
                if level == "available":
                    return
                last = f"overall state {level!r}"
        except TimedOut:
            last = "no answer in time"
        except (OSError, http.client.HTTPException) as error:
            last = f"{type(error).__name__}: {error}"
        except (ValueError, KeyError, TypeError):
            last = "the status answer has no overall state"
        time.sleep(max(0, min(5, end - time.monotonic())))
    raise Failed(f"wait for Kibana: not available after {seconds} s (last: {last})")


def ensure_data_view(kibana, view_id, title, name):
    step = f"data view {view_id}"
    wanted = {"title": title, "name": name, "timeFieldName": "@timestamp", "allowNoIndex": True}
    path = f"/api/data_views/data_view/{view_id}"
    held = kibana.call(step, "GET", path, missing=True)
    if held is None:
        body = {"data_view": {"id": view_id, **wanted}}
        kibana.call(step, "POST", "/api/data_views/data_view", body)
        return "created"
    if all(held.get("data_view", {}).get(key) == value for key, value in wanted.items()):
        return "unchanged"
    # An update keeps what else the view holds (field formats, runtime fields).
    kibana.call(step, "POST", path, {"data_view": wanted})
    return "updated"


def comparable(key, value):
    return json.loads(value) if key.endswith("JSON") and isinstance(value, str) else value


def holds(wanted, stored):
    """True if Kibana holds everything `wanted` says. A saved search comes back
    with its view in `tabs`; Kibana may add fields of its own."""
    attributes = dict(stored.get("attributes", {}))
    if wanted["type"] == "search" and attributes.get("tabs"):
        attributes.update(attributes["tabs"][0].get("attributes", {}))

    def same(key, want, have):
        if key == "kibanaSavedObjectMeta":
            return isinstance(have, dict) and same(
                "searchSourceJSON", want["searchSourceJSON"], have.get("searchSourceJSON")
            )
        try:
            return comparable(key, want) == comparable(key, have)
        except ValueError:
            return False

    def references(items):
        return sorted((item["name"], item["type"], item["id"]) for item in items)

    return all(
        same(key, value, attributes.get(key)) for key, value in wanted["attributes"].items()
    ) and references(wanted["references"]) == references(stored.get("references", []))


def ensure_object(kibana, wanted):
    step = f"saved {wanted['type']} {wanted['id']}"
    path = f"/api/saved_objects/{wanted['type']}/{wanted['id']}"
    body = {"attributes": wanted["attributes"], "references": wanted["references"]}
    stored = kibana.call(step, "GET", path, missing=True)
    if stored is not None and holds(wanted, stored):
        return "unchanged"
    kibana.call(step, "POST", f"{path}?overwrite=true", body)
    if not holds(wanted, kibana.call(step, "GET", path)):
        raise Failed(f"{step}: Kibana does not hold what was written")
    return "created" if stored is None else "updated"


def check_panels(kibana):
    """Follows every panel the way Kibana does: to its search, from the search
    source's `indexRefName` to the reference, and from there to the data view."""
    views = set()
    for wanted in DASHBOARDS:
        step = f"panels of {wanted['id']}"
        stored = kibana.call(step, "GET", f"/api/saved_objects/dashboard/{wanted['id']}")
        searches = {r["name"]: r["id"] for r in stored["references"] if r["type"] == "search"}
        for reference in wanted["references"]:
            name = reference["name"]
            if name not in searches:
                raise Failed(f"{step}: {name} has no saved search")
            found = kibana.call(step, "GET", f"/api/saved_objects/search/{searches[name]}")
            held = {r["name"]: r["id"] for r in found["references"] if r["type"] == "index-pattern"}
            tabs = found["attributes"].get("tabs") or [{"attributes": found["attributes"]}]
            for tab in tabs:
                try:
                    source = tab["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
                    view = held[json.loads(source)["indexRefName"]]
                except (KeyError, TypeError, ValueError):
                    raise Failed(f"{step}: {searches[name]} names no data view") from None
                views.add(view)
    for view in sorted(views):
        kibana.call(f"data view {view} of a panel", "GET", f"/api/data_views/data_view/{view}")


def ensure_default_view(kibana):
    step = "default data view"
    path = "/api/data_views/default"
    held = kibana.call(step, "GET", path).get("data_view_id")
    if held:
        view = f"/api/data_views/data_view/{held}"
        if kibana.call(step, "GET", view, missing=True) is not None:
            if held != DEFAULT_VIEW:
                print(f"honeypot-kibana-setup: {step}: kept the chosen {held}")
            return "unchanged"
    # `force` replaces a default whose view is gone, never one that exists.
    body = {"data_view_id": DEFAULT_VIEW, "force": bool(held)}
    if kibana.call(step, "POST", path, body).get("acknowledged") is not True:
        raise Failed(f"{step}: Kibana did not acknowledge")
    now = kibana.call(step, "GET", path).get("data_view_id")
    if now != DEFAULT_VIEW:
        raise Failed(f"{step}: reads {now!r} after setting {DEFAULT_VIEW!r}")
    return "updated"


def run(kibana):
    results = []

    def note(what, result):
        print(f"honeypot-kibana-setup: {what}: {result}", flush=True)
        results.append(result)

    for view_id, title, name in DATA_VIEWS:
        note(f"data view {view_id}", ensure_data_view(kibana, view_id, title, name))
    for wanted in SEARCHES + DASHBOARDS:
        note(f"saved {wanted['type']} {wanted['id']}", ensure_object(kibana, wanted))
    check_panels(kibana)
    print("honeypot-kibana-setup: every dashboard panel finds its data view")
    note("default data view", ensure_default_view(kibana))
    return sum(result != "unchanged" for result in results)


def main():
    signal.signal(signal.SIGALRM, alarm)
    username = os.environ.get("KIBANA_USERNAME", "")
    password = os.environ.get("KIBANA_PASSWORD", "")
    try:
        if username and not password:
            raise Failed("settings: KIBANA_PASSWORD is required with KIBANA_USERNAME")
        kibana = Kibana(
            os.environ.get("KIBANA_URL") or "http://10.8.0.2:19601",
            username,
            password,
            float(os.environ.get("KIBANA_REQUEST_SECONDS") or 30),
        )
        wait_until_available(kibana, float(os.environ.get("KIBANA_WAIT_SECONDS") or 300))
        written = run(kibana)
    except Failed as reason:
        print(f"honeypot-kibana-setup: FAILED at {reason}", file=sys.stderr)
        return 1
    print(f"honeypot-kibana-setup: done, {written} written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
