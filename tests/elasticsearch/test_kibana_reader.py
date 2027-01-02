#!/usr/bin/env python3
"""What the shared Kibana account may do, tried on a real Kibana.

Kibana is behind the sign-in gateway, and everybody it lets through is the
account apiary-kibana-viewer. This starts the Elasticsearch and the Kibana of
the stack files with the repository's roles, installs the views with
honeypot-kibana-setup.py and opens Kibana the way a browser does, without
credentials of its own. Then

  - Discover, the installed searches and dashboards, saving a view and
    choosing the default view work;
  - rules, connectors, spaces, accounts and the indices that are not
    events are refused;
  - installing the views again leaves the default view an administrator chose
    and the views somebody saved exactly as they are.

Exit: 0 all as expected, 1 a difference, 2 something unmeasured. Needs docker
and PyYAML.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml
from test_role_privileges import ROOT, Unmeasured, docker, provisioned, unmeasured

NAME = f"kibana-reader-test-{os.getpid()}"
VIEWS = {
    "discover_v2": ("show", "save"),
    "dashboard_v2": ("show", "createNew", "showWriteControls"),
    "visualize_v2": ("show", "save"),
    "maps_v2": ("show", "save"),
}

failures = 0


def check(ok: bool, what: str, detail: object = "") -> None:
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok or detail == "" else f"  [{detail}]"))
    failures += not ok


class Kibana:
    """One browser at Kibana's address, or an account with its password."""

    def __init__(self, base: str, auth: str | None = None) -> None:
        self.base, self.auth = base, auth
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def open(self, path: str) -> int:
        """A page as a browser asks for it; the session starts here."""
        request = urllib.request.Request(f"{self.base}{path}", headers={"Accept": "text/html"})
        try:
            with self.opener.open(request, timeout=90) as answer:
                return answer.status
        except urllib.error.HTTPError as error:
            return error.code

    def ask(self, method: str, path: str, body: object = None) -> tuple[int, object]:
        headers = {
            "kbn-xsrf": "test",
            "x-elastic-internal-origin": "Kibana",
            "Content-Type": "application/json",
        }
        if self.auth:
            headers["Authorization"] = f"Basic {self.auth}"
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"{self.base}{path}", data, headers, method=method)
        try:
            with self.opener.open(request, timeout=90) as answer:
                status, text = answer.status, answer.read()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read()
        try:
            return status, json.loads(text)
        except ValueError:
            return status, text[:200]


def create(container: str, env: dict[str, str], *args: str) -> None:
    """A container whose settings are handed over in the environment, so that no
    value is written to disk or shown in the process list."""
    subprocess.run(
        ["docker", "create", f"--name={container}", f"--network={NAME}",
         *(f"-e={name}" for name in env), *args],
        env=os.environ | env, check=True, capture_output=True,
    )  # fmt: skip


def kibana_image() -> str:
    stack = yaml.safe_load((ROOT / "swarm/stacks/kibana/stack.yml").read_text())
    return stack["services"]["kibana"]["image"]


def start_kibana(work: Path, es) -> str:  # noqa: ANN001
    token = es.call("POST", "/_security/service/elastic/kibana/credential/token")[1]
    password = (work / "users/apiary-kibana-viewer.pass").read_text().strip()
    container = f"{NAME}-kibana"
    create(
        container,
        {
            "APIARY_KIBANA_ES_TOKEN": token["token"]["value"],
            "APIARY_KIBANA_ANONYMOUS_PASSWORD": password,
            "APIARY_KIBANA_ENCRYPTION_KEY": secrets.token_hex(16),
        },
        "--network-alias=kibana",
        "-p=127.0.0.1::5601",
        kibana_image(),
    )
    config = ROOT / "swarm/stacks/kibana/configs/kibana.yml"
    docker("cp", str(config), f"{container}:/usr/share/kibana/config/kibana.yml")
    (work / "secrets").mkdir()
    shutil.copyfile(work / "ca.crt", work / "secrets/es_ca_crt")
    (work / "secrets/es_ca_crt").chmod(0o644)
    docker("cp", str(work / "secrets"), f"{container}:/run/")
    docker("start", container)
    base = f"http://127.0.0.1:{docker('port', container, '5601/tcp').rsplit(':', 1)[1]}"
    for _ in range(120):
        try:
            status, doc = Kibana(base).ask("GET", "/api/status")
            if status == 200 and doc["status"]["overall"]["level"] == "available":
                return base
        except (OSError, KeyError, TypeError):
            pass
        time.sleep(3)
    raise Unmeasured("Kibana never became available")


def run_setup(work: Path, **env: str) -> subprocess.CompletedProcess:
    """The set-up job as compose.yml runs it: its image, interpreter and user, no
    capabilities, as the account apiary-kibana-setup."""
    init = yaml.safe_load((ROOT / "arcane/home/honeypot-init/compose.yml").read_text())
    job = init["services"]["honeypot-kibana-setup"]
    container = f"{NAME}-setup"
    # The file compose.yml mounts where its command looks. Here it gets another
    # place: the mounted path reads like an installed program of the host, which
    # no test names on a command line (#4172).
    mounted = {target: source for source, target, _ in (v.split(":") for v in job["volumes"])}
    *interpreter, script = job["entrypoint"]
    create(
        container,
        {
            "KIBANA_URL": "http://kibana:5601",
            "KIBANA_USERNAME": "apiary-kibana-setup",
            "KIBANA_PASSWORD": (work / "users/apiary-kibana-setup.pass").read_text().strip(),
        }
        | env,
        f"--user={job['user']}",
        *(f"--cap-drop={capability}" for capability in job["cap_drop"]),
        f"--entrypoint={interpreter[0]}",
        job["image"],
        *interpreter[1:],
        "/setup.py",
    )
    try:
        source = ROOT / "arcane/home/honeypot-init" / mounted[script]
        docker("cp", str(source), f"{container}:/setup.py")
        return subprocess.run(
            ["docker", "start", "-a", container], capture_output=True, text=True, timeout=600
        )
    finally:
        subprocess.run(["docker", "rm", "-fv", container], capture_output=True)


def install_views(work: Path) -> None:
    done = run_setup(work)
    check(done.returncode == 0, "the views are installed", done.stderr[-300:])


def main() -> int:
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        return unmeasured("no container engine")
    work = Path(tempfile.mkdtemp(prefix="kibana-reader-"))
    try:
        docker("network", "create", NAME)
        es, _ = provisioned(work, f"{NAME}-es", f"--network={NAME}")
        event = {"@timestamp": "2026-01-01T00:00:00Z", "event": {"sensor": "fixture"}}
        template = {"index_patterns": ["honeypot-v2-*"], "data_stream": {}, "priority": 500}
        for method, path, body in (
            ("PUT", "/_index_template/reader-fixture", template),
            ("POST", "/honeypot-v2-fixture/_doc?refresh=true", event),
            ("POST", "/sandbox-analysis-v1/_doc?refresh=true", event),
        ):
            if es.call(method, path, body)[0] not in (200, 201):
                return unmeasured(f"{path} could not be seeded")
        base = start_kibana(work, es)
        install_views(work)

        reader = Kibana(base)
        status = reader.open("/app/discover")
        check(status == 200, "Kibana opens without a sign-in of its own", status)
        status, me = reader.ask("GET", "/internal/security/me")
        check(
            status == 200
            and (me["username"], me["roles"]) == ("apiary-kibana-viewer", ["apiary_kibana_reader"]),
            "the browser is the shared account, with one role",
            me,
        )

        # What administrators use.
        _, can = reader.ask("POST", "/api/core/capabilities", {"applications": []})
        for view, needed in VIEWS.items():
            got = can.get(view, {})
            check(all(got.get(n) for n in needed), f"{view}: open and save", got)

        def search(index: str) -> tuple[int, object]:
            return reader.ask(
                "POST",
                "/internal/search/ese",
                {"params": {"index": index, "body": {"query": {"match_all": {}}}}},
            )

        status, found = search("honeypot-v2-*")
        check(
            status == 200 and found["rawResponse"]["hits"]["total"] == 1,
            "Discover finds the event",
            f"{status} {str(found)[:300]}",
        )
        status, fields = reader.ask(
            "GET", "/internal/data_views/fields?pattern=honeypot-v2-*&apiVersion=1"
        )
        check(
            status == 200 and any(f["name"] == "event.sensor" for f in fields["fields"]),
            "the view's fields are read",
            f"{status} {str(fields)[:200]}",
        )
        for kind, name in (("search", "hp-commands"), ("dashboard", "xore-honeypot-enriched")):
            status, _ = reader.ask("GET", f"/api/saved_objects/{kind}/{name}")
            check(status == 200, f"opens the installed {kind}", status)

        def default() -> object:
            return reader.ask("GET", "/api/data_views/default")

        check(
            default() == (200, {"data_view_id": "honeypot-events"}),
            "the default view is the events",
            default(),
        )
        mine = {
            "attributes": {
                "title": "own view", "columns": ["event.sensor"], "sort": [],
                "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"},
            }
        }  # fmt: skip
        status, _ = reader.ask("POST", "/api/saved_objects/search/own-view", mine)
        check(status == 200, "saves a view", status)
        view = {"data_view": {"id": "own-data", "title": "zeek-v1-*", "name": "own data"}}
        status, _ = reader.ask("POST", "/api/data_views/data_view", view)
        check(status == 200, "saves a data view", status)
        status, answer = reader.ask(
            "POST", "/api/data_views/default", {"data_view_id": "suricata-events", "force": True}
        )
        check(status == 200, "chooses another default view", f"{status} {answer}")

        # Installing again leaves those choices alone.
        version = kibana_image().split("@")[0].rsplit(":", 1)[1]

        def chosen() -> bytes:
            """The stored records themselves, read by name: no waiting for a refresh."""
            records = [
                es.call("GET", f"/{index}/_doc/{name}")[1].get("_source")
                for index, name in (
                    (".kibana", f"config:{version}"),
                    (".kibana_analytics", "search:own-view"),
                    (".kibana_analytics", "index-pattern:own-data"),
                )
            ]
            return json.dumps(records, sort_keys=True).encode()

        before = chosen()
        check(
            all(n in before for n in (b"own view", b"own data", b"suricata-events")),
            "the choices are stored",
            before,
        )
        install_views(work)
        check(chosen() == before, "installing again changes no byte of them")
        check(
            default() == (200, {"data_view_id": "suricata-events"}),
            "the chosen default view stays",
            default(),
        )

        # What the shared account has no part in.
        status, found = search("sandbox-analysis-v1")
        # Kibana asks for what is available: refused is the same as not there.
        check(
            status == 403 or found["rawResponse"]["hits"]["total"] == 0,
            "an index that holds no events shows nothing",
            f"{status} {str(found)[:300]}",
        )
        status, found = search("*")
        names = {h["_index"] for h in found["rawResponse"]["hits"]["hits"]} if status == 200 else {}
        check(
            status == 200 and all(n.startswith(".ds-honeypot-v2-") for n in names) and names,
            "a search over everything finds events only",
            f"{status} {names}",
        )
        for what, method, path, body in (
            ("a space", "POST", "/api/spaces/space", {"id": "x", "name": "x", "disabledFeatures": []}),
            ("the roles", "GET", "/api/security/role", None),
            ("the accounts", "GET", "/internal/security/users", None),
            ("a connector", "POST", "/api/actions/connector",
             {"name": "x", "connector_type_id": ".server-log", "config": {}, "secrets": {}}),
            ("a rule", "POST", "/api/alerting/rule",
             {"name": "x", "rule_type_id": ".index-threshold", "consumer": "stackAlerts",
              "schedule": {"interval": "1h"}, "actions": [],
              "params": {"index": ["honeypot-v2-*"], "timeField": "@timestamp", "aggType": "count",
                         "groupBy": "all", "timeWindowSize": 5, "timeWindowUnit": "m",
                         "thresholdComparator": ">", "threshold": [1]}}),
            ("the console", "POST", "/api/console/proxy?path=_search&method=GET", {}),
        ):  # fmt: skip
            status, answer = reader.ask(method, path, body)
            check(status in (403, 404), f"{what}: refused", f"{status} {str(answer)[:200]}")
        print(f"\n{'FAIL' if failures else 'PASS'}: {failures} failed")
        return 1 if failures else 0
    except Unmeasured as reason:
        return unmeasured(str(reason))
    finally:
        for part in ("setup", "kibana", "es"):
            subprocess.run(["docker", "rm", "-fv", f"{NAME}-{part}"], capture_output=True)
        subprocess.run(["docker", "network", "rm", NAME], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
