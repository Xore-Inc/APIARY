#!/usr/bin/env python3
"""The Kibana set-up job on the Kibana and Elasticsearch of the stack files.

An empty start, a second run, saved searches that lost their data view, a
default view that is gone or unset, a data view that differs, a request Kibana answers with 400 and a Kibana that
does not come up (#5639, #5393, #5581). scripts/tests/test_5639_kibana_setup.py
refuses every single step against a stand-in.

Exit: 0 all as expected, 1 a difference, 2 something unmeasured. Needs docker
and PyYAML.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import test_kibana_reader as reader
from test_kibana_reader import NAME, Kibana, check, run_setup, start_kibana
from test_role_privileges import Unmeasured, docker, provisioned, unmeasured

DASHBOARDS = ("xore-honeypot-enriched", "xore-ot-investigation")


def panels(kibana: Kibana) -> dict[str, str | None]:
    """Every panel's saved search and the data view Kibana would find for it:
    from the search source in the tab, by `indexRefName`, to the reference."""
    found: dict[str, str | None] = {}
    for dashboard in DASHBOARDS:
        status, doc = kibana.ask("GET", f"/api/saved_objects/dashboard/{dashboard}")
        if status != 200:
            raise Unmeasured(f"dashboard {dashboard}: {status}")
        targets = {r["name"]: r["id"] for r in doc["references"] if r["type"] == "search"}
        for panel in json.loads(doc["attributes"]["panelsJSON"]):
            search = targets[panel["panelRefName"]]
            status, stored = kibana.ask("GET", f"/api/saved_objects/search/{search}")
            views = {r["name"]: r["id"] for r in stored["references"]} if status == 200 else {}
            source = "{}"
            if status == 200:
                tab = stored["attributes"]["tabs"][0]["attributes"]
                source = tab["kibanaSavedObjectMeta"]["searchSourceJSON"]
            view = views.get(json.loads(source).get("indexRefName"))
            if view and kibana.ask("GET", f"/api/data_views/data_view/{view}")[0] != 200:
                view = None
            found[search] = view
    return found


def stored(es) -> str:  # noqa: ANN001
    """Every stored data view, saved search, dashboard and setting."""
    records = []
    for index in (".kibana", ".kibana_analytics"):
        es.call("POST", f"/{index}/_refresh")
        status, found = es.call(
            "POST",
            f"/{index}/_search",
            {
                "size": 200,
                "query": {"terms": {"type": ["config", "index-pattern", "search", "dashboard"]}},
            },
        )
        if status != 200:
            raise Unmeasured(f"{index} could not be read: {status}")
        records += [(h["_id"], h["_source"]) for h in found["hits"]["hits"]]
    return json.dumps(sorted(records), sort_keys=True)


def job(work: Path, **env: str) -> tuple[int, str, str]:
    done = run_setup(work, **env)
    return done.returncode, done.stdout, done.stderr


def all_found(found: dict[str, str | None]) -> bool:
    return len(found) == 9 and all(found.values())


def main() -> int:
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        return unmeasured("no container engine")
    work = Path(tempfile.mkdtemp(prefix="kibana-setup-"))
    try:
        docker("network", "create", NAME)
        es, _ = provisioned(work, f"{NAME}-es", f"--network={NAME}")
        base = start_kibana(work, es)
        password = (work / "users/apiary-kibana-setup.pass").read_text().strip()
        auth = base64.b64encode(f"apiary-kibana-setup:{password}".encode()).decode()
        kibana = Kibana(base, auth)

        def default() -> object:
            return kibana.ask("GET", "/api/data_views/default")[1].get("data_view_id")

        # Empty start.
        code, out, err = job(work)
        check(code == 0, "empty start: the job ends well", err[-400:])
        found = panels(kibana)
        check(all_found(found), "empty start: every panel finds its data view", found)
        check(default() == "honeypot-events", "empty start: the default view is set", default())

        # Second run.
        before = stored(es)
        code, out, err = job(work)
        check(code == 0 and "done, 0 written" in out, "second run: nothing written", out + err)
        check(stored(es) == before, "second run: no stored record changed")

        # What is live: the searches without the name that connects their view.
        for search in found:
            _, doc = kibana.ask("GET", f"/api/saved_objects/search/{search}")
            tabs = doc["attributes"]["tabs"]
            meta = tabs[0]["attributes"]["kibanaSavedObjectMeta"]
            source = json.loads(meta["searchSourceJSON"])
            source.pop("indexRefName", None)
            meta["searchSourceJSON"] = json.dumps(source)
            status, answer = kibana.ask(
                "PUT",
                f"/api/saved_objects/search/{search}",
                {"attributes": {"tabs": tabs}, "references": doc["references"]},
            )
            if status != 200:
                raise Unmeasured(f"{search} could not be broken: {status} {answer}")
        broken = panels(kibana)
        check(not any(broken.values()), "broken searches: no panel finds a view", broken)
        code, out, err = job(work)
        check(code == 0 and "done, 9 written" in out, "broken searches: repaired", out + err)
        check(all_found(panels(kibana)), "broken searches: every panel finds its view again")
        code, out, err = job(work)
        check(code == 0 and "done, 0 written" in out, "broken searches: then nothing", out + err)

        # The default view is gone.
        view = {"data_view": {"id": "gone", "title": "zeek-v1-*", "allowNoIndex": True}}
        kibana.ask("POST", "/api/data_views/data_view", view)
        kibana.ask("POST", "/api/data_views/default", {"data_view_id": "gone", "force": True})
        kibana.ask("DELETE", "/api/data_views/data_view/gone")
        check(default() == "gone", "a deleted view stays named as default", default())
        code, out, err = job(work)
        check(code == 0 and default() == "honeypot-events", "gone default: replaced", out + err)

        # No default view at all: the job sets it. (On an empty start Kibana
        # has already named the first view the job made.)
        kibana.ask("POST", "/api/data_views/default", {"data_view_id": None, "force": True})
        check(not default(), "the default view can be unset", default())
        code, out, err = job(work)
        check(
            code == 0 and "default data view: updated" in out and default() == "honeypot-events",
            "no default: set",
            out + err,
        )

        # A data view that differs is updated under its id.
        path = "/api/data_views/data_view/honeypot-events"
        kibana.ask("POST", path, {"data_view": {"name": "renamed"}})
        code, out, err = job(work)
        held = kibana.ask("GET", path)[1]["data_view"]
        check(
            code == 0 and "done, 1 written" in out and held["name"] == "Honeypot normalized events",
            "changed data view: updated",
            out + err,
        )

        # Kibana answers 400: another view already has the name of ours.
        kibana.ask("DELETE", "/api/data_views/data_view/suricata-events")
        taken = {"data_view": {"id": "other", "title": "other-*", "name": "Suricata all protocols"}}
        status, answer = kibana.ask("POST", "/api/data_views/data_view", taken)
        if status != 200:
            raise Unmeasured(f"the other view could not be made: {status} {answer}")
        code, out, err = job(work)
        check(
            code == 1 and "FAILED at data view suricata-events: HTTP 400" in err,
            "a 400: the job fails and names the step",
            f"{code} {err[-400:]}",
        )
        check("done," not in out, "a 400: no success is reported", out)

        # Kibana does not come up: nothing listens, then no answer, then no Elasticsearch.
        short = {"KIBANA_WAIT_SECONDS": "20", "KIBANA_REQUEST_SECONDS": "5"}

        def never(what: str, **env: str) -> None:
            code, _, err = job(work, **(short | env))
            check(
                code == 1 and "FAILED at wait for Kibana" in err,
                f"{what}: the job gives up and says so",
                f"{code} {err[-400:]}",
            )

        never("nothing listens", KIBANA_URL="http://kibana:9")
        docker("pause", f"{NAME}-kibana")
        never("Kibana does not answer")
        docker("unpause", f"{NAME}-kibana")
        docker("stop", f"{NAME}-es")
        never("Kibana without Elasticsearch")

        failed = reader.failures
        print(f"\n{'FAIL' if failed else 'PASS'}: {failed} failed")
        return 1 if failed else 0
    except Unmeasured as reason:
        return unmeasured(str(reason))
    finally:
        for name in ("kibana", "setup", "es"):
            subprocess.run(["docker", "rm", "-fv", f"{NAME}-{name}"], capture_output=True)
        subprocess.run(["docker", "network", "rm", NAME], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
