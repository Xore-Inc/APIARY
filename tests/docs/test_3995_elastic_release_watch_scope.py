#!/usr/bin/env python3
"""Regression test for #3995: the Elastic release watcher must see every
Elastic image pin in the repository, not only the two Compose files.

It used to scan arcane/home/honeypot-elk and honeypot-init only, so the live
Swarm stacks (elasticsearch, kibana), the weekly schemathesis workflow and the
analysis/tests harnesses could drift unseen. This test loads the watcher and
asserts those places are in its scan, and that every elasticsearch pin in the
repo agrees (a divergence is what the watcher reports as a failure).
"""

import importlib.util
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WATCH = REPO_ROOT / "scripts" / "elastic-release-watch.py"


def _load():
    spec = importlib.util.spec_from_file_location("elastic_release_watch", WATCH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rel(paths):
    return {str(p.relative_to(REPO_ROOT)) for p in paths}


def test_scan_covers_swarm_stacks_workflows_and_test_harnesses():
    watch = _load()
    scanned = _rel(watch.pin_files())
    assert "swarm/stacks/elasticsearch/stack.yml" in scanned
    assert "swarm/stacks/kibana/stack.yml" in scanned
    assert ".github/workflows/weekly-schemathesis.yml" in scanned
    assert "analysis/tests/test_geoip_pipeline.sh" in scanned
    assert "arcane/home/honeypot-init/compose.yml" in scanned


def test_docs_are_not_scanned():
    watch = _load()
    assert not [p for p in _rel(watch.pin_files()) if p.startswith("docs/") or p.endswith(".md")]


def test_every_elasticsearch_pin_in_the_repo_agrees():
    watch = _load()
    pins = watch.find_pins("elasticsearch/elasticsearch")
    derived = watch.find_derived_pins("elasticsearch")
    files = _rel(p for p, _, _ in pins + derived)
    assert len(files) >= 8, f"expected every ES pin to be seen, got {sorted(files)}"
    assert len({ref for _, _, ref in pins}) == 1, "elasticsearch upstream pins disagree"
    assert len({ref for _, _, ref in derived}) == 1, "elasticsearch derived pins disagree"
    assert {v for _, v, _ in pins + derived} == {"9.6.0"}


def test_only_our_own_tracking_issue_is_reused():
    watch = _load()
    title = "Elastic trio has a newer release available"
    ours = {"number": 3, "title": title, "author": {"login": "app/github-actions"}}
    outsider = {"number": 1, "title": title, "author": {"login": "someone"}}
    similar = {"number": 2, "title": title + " too", "author": {"login": "Xore"}}
    assert watch.tracking_issue([outsider, similar, ours], title) == 3
    assert watch.tracking_issue([outsider, similar], title) is None


def test_every_copy_of_the_trusted_logins_agrees():
    scripts = REPO_ROOT / "scripts"
    wanted = 'TRUSTED_LOGINS = frozenset({"xore", "xore-agent", "github-actions"})'
    for name in ("main-health-watch", "elastic-release-watch", "live-file-drift-check"):
        assert wanted in (scripts / f"{name}.py").read_text(encoding="utf-8"), name
    wrapper = (REPO_ROOT / "ops/alarms/bin/gh").read_text(encoding="utf-8")
    assert '["xore", "xore-agent", "github-actions"]' in wrapper
