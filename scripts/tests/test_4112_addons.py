"""Sensor add-ons (#4112): manifest schema, `apiary addon` and the phase-1 parity contract.

The contract (research comment on #4112): for every pilot the manifest, the generated
route, the Filebeat input, the indexed event and the catalog row have exactly one owner;
an invalid manifest is rejected; uninstall and reinstall render cleanly and keep the
history; the golden mail fixture is redacted. The Filebeat/Elasticsearch half of the
parity proof is addons/tests/test_golden.sh (real images, Docker).

Every mutation runs on a scratch copy of the files the tool reads; the repo is not touched.
"""

from __future__ import annotations

import importlib.util
import io
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytest.importorskip("jsonschema")
yaml = pytest.importorskip("yaml")

spec = importlib.util.spec_from_file_location("apiary_addon", ROOT / "scripts/apiary_addon.py")
addon = importlib.util.module_from_spec(spec)
sys.modules["apiary_addon"] = addon
spec.loader.exec_module(addon)

# The three ports the cutover, uninstall and rejection tests run on. The repo may have
# them enabled already; scratch() puts them back to `pilot` with hand-kept wiring.
PILOTS = ("dns-honeypot", "endlessh", "mailoney")
EXAMPLE = "example-banner"
COPY = [
    "addons",
    "swarm",
    addon.GUARD,
    # #4974: the stack lint also reads the loopback-only guard list (ghidra).
    "ops/firewall/hosts/homeserver-swarm-loopback-ports.txt",
    "ops/firewall/hosts/homeserver-swarm-builder-ports.txt",
    "ops/firewall/hosts/precision-swarm-builder-ports.txt",
    addon.FILEBEAT,
    addon.VPS_COMPOSE,
    addon.FIREWALL,
    addon.ROSTER,
    addon.TOPOLOGY,
]
# What enable/disable may write. Anything else (log directories, indices, the
# Compose rollback copies) is out of its reach by construction.
WRITABLE = {
    addon.GUARD,
    addon.FILEBEAT,
    addon.ELK_FILEBEAT,
    addon.ELK_STACK,
    addon.VPS_COMPOSE,
    addon.VPS_PORTBRIDGE_STACK,
    addon.FIREWALL,
    addon.CATALOG,
    addon.BACKEND_CATALOG,
}


def as_pilots(root: Path, names: tuple[str, ...]) -> None:
    """Undo the adoption of names in a scratch tree: the hand-written files own them again."""
    tree = addon.Tree(root)
    addons = addon.load(tree)
    mine = [a for a in addons if a["name"] in names and a["status"] == "enabled"]
    for a in mine:
        text = addon.set_manifest_field(tree.need(a["_file"]), "status", "pilot")
        repo = addon.repository(a["image"]["ref"])
        tree.write(a["_file"], addon.set_manifest_field(text, "ref", repo, indent="  "))
        stack = tree.need(addon.stack_path(a)).splitlines(keepends=True)
        tree.write(addon.stack_path(a), "".join(stack[1:]))
        a["status"], a["image"]["ref"] = "pilot", repo
    addon.render_regions(tree, addons)
    guard = tree.need(addon.GUARD)
    at = guard.find("# BEGIN GENERATED apiary-addon:guard-rows")
    at = len(guard) if at < 0 else at
    rows = "".join(f"{row}\n" for a in mine for row in addon.guard_rows(a))
    tree.write(addon.GUARD, guard[:at] + rows + guard[at:])
    fb = tree.need(addon.FILEBEAT)
    paths = "".join(f"      {p}\n" for a in mine for p in addon.filebeat_paths(a))
    fb = fb.replace("      - /logs/*.json\n", "      - /logs/*.json\n" + paths, 1)
    addon.write_filebeat(tree, fb)
    addon.write_catalog(tree, addons)
    tree.flush()


def scratch() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="addon-test-"))
    for rel in COPY:
        src = ROOT / rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    as_pilots(tmp, PILOTS)
    return tmp


def elk_version(root: Path) -> int:
    text = (root / addon.ELK_STACK).read_text(encoding="utf-8")
    return int(re.search(r"elk_filebeat_config_v(\d+)", text)[1])


def run(root: Path, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = addon.main(["--root", str(root), *argv])
    return rc, out.getvalue(), err.getvalue()


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def edit(root: Path, rel: str, fn) -> None:
    f = root / rel
    f.write_text(fn(f.read_text(encoding="utf-8")), encoding="utf-8")


class RepoState(unittest.TestCase):
    """The tree as committed: valid, rendered, every pilot in parity."""

    def test_validate(self):
        rc, out, err = run(ROOT, "validate")
        self.assertEqual(rc, 0, err)
        for n in (*PILOTS, EXAMPLE):
            self.assertIn(n, out)

    def test_render_check_in_sync(self):
        rc, out, err = run(ROOT, "render", "--check")
        self.assertEqual(rc, 0, out + err)

    def test_every_addon_in_parity(self):
        rc, out, err = run(ROOT, "parity")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("FAIL", out)
        for a in addon.load(addon.Tree(ROOT)):
            if a["status"] in ("pilot", "enabled"):
                self.assertIn(f"## {a['name']} ({a['status']})", out)

    def test_parity_can_compare_with_a_commit(self):
        root = scratch()
        self.addCleanup(shutil.rmtree, root)
        git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "base", "--no-verify"]):
            subprocess.run([*git, *args], check=True)
        rc, out, _ = run(root, "parity", "hellpot", "--against", "HEAD")
        self.assertEqual(rc, 0, out)
        self.assertIn("stack.yml at HEAD: the manifest renders the same", out)

        edit(root, "addons/hellpot/addon.yaml", lambda t: t.replace("memory: 512M", "memory: 600M"))
        self.assertEqual(run(root, "render")[0], 0)
        self.assertEqual(run(root, "parity", "hellpot")[0], 0, "its own output always matches")
        rc, out, _ = run(root, "parity", "hellpot", "--against", "HEAD")
        self.assertEqual(rc, 1)
        self.assertIn("600M", out)
        self.assertEqual(run(root, "parity", "hellpot", "--against", "nope")[0], 1)

    def test_the_digest_has_one_owner(self):
        tree = addon.Tree(ROOT)
        for a in addon.load(tree):
            if a["status"] not in ("pilot", "enabled"):
                continue
            text = tree.need(addon.stack_path(a))
            generated = text.startswith("# GENERATED by scripts/apiary addon")
            pinned = "@sha256:" in a["image"]["ref"]
            # pilot: the hand-written stack file owns the pin; enabled: the manifest does.
            self.assertEqual((generated, pinned), (a["status"] == "enabled",) * 2, a["name"])

    def test_elk_copy_follows_filebeat_yml(self):
        self.assertEqual(
            (ROOT / addon.ELK_FILEBEAT).read_bytes(), (ROOT / addon.FILEBEAT).read_bytes()
        )

    def test_catalog_one_row_per_sensor(self):
        cat = json.loads((ROOT / addon.CATALOG).read_text(encoding="utf-8"))
        ids = [s["id"] for s in cat["sensors"]]
        want = [
            a["name"]
            for a in addon.load(addon.Tree(ROOT))
            # snare ships no events itself (tanner records them), so it has no page.
            if a["status"] != "example" and a["ingest"]["read_from"] != "none"
        ]
        self.assertEqual(ids, want)
        self.assertEqual(len(ids), len(set(ids)))
        for s in cat["sensors"]:
            self.assertEqual(s["active"], s["status"] in ("pilot", "enabled"), s["id"])

    def test_every_manifest_item_has_one_owner(self):
        tree = addon.Tree(ROOT)
        for a in addon.load(tree):
            if a["status"] == "example":
                continue
            rows = addon.ownership(tree, a)
            bad = [r for r in rows if not r[2]]
            self.assertEqual(bad, [], a["name"])
            items = [r[0] for r in rows]
            self.assertEqual(len(items), len(set(items)), f"{a['name']}: item listed twice")


class InvalidManifests(unittest.TestCase):
    """Each broken manifest is rejected with a message naming the problem."""

    def reject(self, name: str, fn, expect: str, cmd=("validate",)) -> None:
        root = scratch()
        try:
            edit(root, f"addons/{name}/addon.yaml", fn)
            rc, out, err = run(root, *cmd)
            self.assertNotEqual(rc, 0, f"accepted: {out}")
            self.assertRegex(err, expect)
        finally:
            shutil.rmtree(root)

    def test_unknown_key(self):
        self.reject("endlessh", lambda t: t + "surprise: 1\n", "Additional properties")

    def test_bad_status(self):
        self.reject("endlessh", lambda t: t.replace("status: pilot", "status: live"), "status")

    def test_port_out_of_range(self):
        self.reject("endlessh", lambda t: t.replace("public: 2022", "public: 70000"), "70000")

    def test_secret_looking_environment(self):
        self.reject(
            "endlessh",
            lambda t: t.replace("    TZ: Europe/Berlin", "    TZ: Europe/Berlin\n    API_TOKEN: x"),
            "API_TOKEN",
        )

    def test_unpinned_example(self):
        self.reject(EXAMPLE, lambda t: re.sub(r"@sha256:[0-9a-f]+", "", t), "pinned by digest")

    def test_pilot_must_not_carry_the_digest(self):
        self.reject(
            "endlessh",
            lambda t: t.replace(
                "honeypot-endlessh-honeypot\n",
                "honeypot-endlessh-honeypot@sha256:" + "a" * 64 + "\n",
            ),
            "digest is owned by",
        )

    def test_raw_read_with_roster_ships_twice(self):
        self.reject("endlessh", lambda t: t.replace("roster: none", "roster: enrich_line"), "ship")

    def test_duplicate_host_port(self):
        self.reject("endlessh", lambda t: t.replace("host: 19024", "host: 25"), "also claimed")

    def test_subnet_of_a_hand_written_stack(self):
        # 10.200.42.0 is dns-honeypot's; take one a non-add-on stack uses instead.
        theirs = yaml.safe_load((ROOT / "swarm/stacks/kibana/stack.yml").read_text())
        subnet = theirs["networks"]["front"]["ipam"]["config"][0]["subnet"]
        self.reject("endlessh", lambda t: t.replace("10.200.9.0/24", subnet), "also used by")

    def test_manifest_drifts_from_the_stack_file(self):
        self.reject(
            "endlessh",
            lambda t: t.replace('DELAY_MS: "10000"', 'DELAY_MS: "5000"'),
            "DELAY_MS",
            ("check",),
        )

    def test_wrong_attribution_breaks_ownership(self):
        # tunnel-join renders a token without :pp; RULES has the :pp one.
        self.reject(
            "endlessh",
            lambda t: t.replace("attribution: proxy-protocol", "attribution: tunnel-join"),
            "RULES",
        )

    def test_compose_form_replaces_the_single_service_fields(self):
        self.reject(
            "dionaea",
            lambda t: t.replace("  service: dionaea\n", "  service: dionaea\n  pause: safe\n", 1),
            "stack.compose carries the whole stack; drop pause",
        )

    def test_compose_ports_must_match_the_declared_ones(self):
        self.reject(
            "dionaea", lambda t: t.replace("    host: 1069\n", "    host: 1070\n"), "publishes"
        )

    def test_public_port_needs_an_attribution(self):
        self.reject(
            "hellpot",
            lambda t: t.replace("    attribution: tunnel-join\n", ""),
            "public and attribution go together",
        )

    def test_event_less_sensor_has_no_dashboard_entry(self):
        self.reject(
            "endlessh", lambda t: t.replace("read_from: raw", "read_from: none"), "ships no events"
        )

    def test_conpot_persona_needs_the_roster_loop(self):
        self.reject(
            "conpot-guardian",
            lambda t: t.replace("roster: enrich_line", "roster: enrich_galah_line"),
            "enrichment roster",
        )

    def test_scaffold_needs_filling_in(self):
        root = scratch()
        try:
            rc, out, err = run(root, "new", "fresh-sensor")
            self.assertEqual(rc, 0, err)
            rc, out, err = run(root, "validate", "fresh-sensor")
            self.assertNotEqual(rc, 0)
            self.assertIn("minimum", err)  # the TODO ports are 0
            rc, _, _ = run(root, "new", "Bad_Name")
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(root)


class OneOwner(unittest.TestCase):
    """A second copy, or a missing copy, of a pilot's item is a failure."""

    def broken(self, rel: str, fn, expect: str) -> None:
        root = scratch()
        try:
            edit(root, rel, fn)
            rc, out, err = run(root, "validate")
            self.assertNotEqual(rc, 0, out)
            self.assertRegex(err, expect)
        finally:
            shutil.rmtree(root)

    def test_duplicate_guard_row(self):
        self.broken(addon.GUARD, lambda t: t + "tcp 19024\n", r"guard tcp 19024: 2x")

    def test_missing_rules_token(self):
        self.broken(
            addon.VPS_COMPOSE,
            lambda t: t.replace(" tcp:25:10.8.0.2:25 ", " "),
            r"RULES tcp:25:.*0x",
        )

    def test_missing_firewall_port(self):
        self.broken(addon.FIREWALL, lambda t: t.replace(" 2022 ", " "), r"firewall tcp 2022: 0x")

    def test_enriched_sensor_tailed_raw(self):
        self.broken(
            addon.FILEBEAT,
            lambda t: t.replace(
                "      - /logs/dnp3/*.json\n",
                "      - /logs/dnp3/*.json\n      - /logs/mailoney/*.json\n",
            ),
            "ships twice",
        )

    def test_raw_path_tailed_twice(self):
        self.broken(
            addon.FILEBEAT,
            lambda t: t.replace(
                "      - /logs/dnp3/*.json\n",
                "      - /logs/dnp3/*.json\n      - /logs/endlessh/*.json\n",
            ),
            r"filebeat path /logs/endlessh/\*.json: 2x",
        )


EXPOSURE_HEAD = "const EXPOSURE: &[SensorExposure] = &[\n"
EXAMPLE_ROW = (
    "    SensorExposure {\n"
    '        sensor: "example-banner",\n'
    '        stack: "sensor-example-banner",\n'
    "        containers: &[],\n"
    "        ingress: &[PORTBRIDGE],\n"
    "        ports: &[tcpx(8023, 19623)],\n"
    "        hostnames: &[],\n"
    "    },\n"
)


class InstallCycle(unittest.TestCase):
    """adopt (cutover) -> disable (uninstall) -> enable (reinstall) on a scratch tree."""

    def setUp(self):
        self.root = scratch()
        self.orig = snapshot(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def stack(self, name: str) -> dict:
        return yaml.safe_load((self.root / f"swarm/stacks/sensor-{name}/stack.yml").read_text())

    def guard_rows(self) -> list:
        return addon.guard_row_list((self.root / addon.GUARD).read_text())

    def lint_stacks(self) -> None:
        """The stack lint, after recording the config version the edit made (as the
        docs say to). The record is put back, so byte comparisons stay about the add-on."""
        lock = self.root / "swarm/stacks/config-versions.json"
        before = lock.read_bytes()
        lint = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/check-swarm-stacks.py"),
                "--root",
                str(self.root),
                "--record-configs",
            ],
            capture_output=True,
            text=True,
        )
        lock.write_bytes(before)
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)

    def tailed(self) -> list:
        return addon.honeypot_json_paths((self.root / addon.FILEBEAT).read_text())

    def rules(self) -> list:
        return addon.compose_rules((self.root / addon.VPS_COMPOSE).read_text())

    def fw(self) -> dict:
        return addon.firewall_lists((self.root / addon.FIREWALL).read_text())

    def changed(self, before: dict[str, bytes]) -> set[str]:
        after = snapshot(self.root)
        return {p for p in set(before) | set(after) if before.get(p) != after.get(p)}

    def test_pilot_cycle(self):
        before = {n: self.stack(n) for n in PILOTS}
        rows, tailed = sorted(self.guard_rows()), sorted(self.tailed())
        rules, fw = sorted(self.rules()), self.fw()
        version = elk_version(self.root)
        for n in PILOTS:
            rc, out, err = run(self.root, "enable", n)
            self.assertNotEqual(rc, 0, "a pilot is cut over with --adopt only")
        rc, out, err = run(self.root, "enable", *PILOTS, "--adopt")
        self.assertEqual(rc, 0, err)
        # The elk stack mounts a copy as an immutable config: same content, one new version.
        self.assertEqual(
            (self.root / addon.ELK_FILEBEAT).read_bytes(), (self.root / addon.FILEBEAT).read_bytes()
        )
        self.assertEqual(elk_version(self.root), version + 1)
        # Cutover is a no-op on everything deployed: same service specs, same rows.
        for n in PILOTS:
            self.assertEqual(self.stack(n), before[n], n)
        self.assertEqual(sorted(self.guard_rows()), rows)
        self.assertEqual(sorted(self.tailed()), tailed)
        self.assertEqual(sorted(self.rules()), rules)
        self.assertEqual(self.fw(), fw)
        rc, out, err = run(self.root, "check")
        self.assertEqual(rc, 0, out + err)
        self.lint_stacks()
        adopted = snapshot(self.root)
        cat = json.loads((self.root / addon.CATALOG).read_text())
        states = {s["id"]: s["status"] for s in cat["sensors"]}
        self.assertEqual({states[n] for n in PILOTS}, {"enabled"})

        for n in PILOTS:
            snap = snapshot(self.root)
            rc, out, err = run(self.root, "disable", n)
            self.assertEqual(rc, 0, err)
            allowed = WRITABLE | {f"addons/{n}/addon.yaml", f"swarm/stacks/sensor-{n}/stack.yml"}
            self.assertLessEqual(self.changed(snap), allowed)
            self.assertFalse((self.root / f"swarm/stacks/sensor-{n}/stack.yml").exists())
            self.assertTrue((self.root / f"swarm/stacks/sensor-{n}/README.md").exists())
            rc, out, err = run(self.root, "validate", n)
            self.assertEqual(rc, 0, f"uninstalled {n} leaves an item behind: {err}")
            row = next(
                s
                for s in json.loads((self.root / addon.CATALOG).read_text())["sensors"]
                if s["id"] == n
            )
            self.assertEqual(
                (row["status"], row["active"]), ("disabled", False), "history stays listed"
            )
        for p in ("tcp", 19024), ("tcp", 25), ("udp", 19053):
            self.assertNotIn(p, self.guard_rows())
        self.assertNotIn("/logs/endlessh/*.json", self.tailed())

        for n in PILOTS:
            rc, out, err = run(self.root, "enable", n)
            self.assertEqual(rc, 0, err)
        again = snapshot(self.root)
        diff = {p for p in set(adopted) | set(again) if adopted.get(p) != again.get(p)}
        # Reinstall renders byte-identical to the cutover. The one exception is the
        # RULES string: a reinstalled token is appended, so only its position moves
        # (portbridge opens one listener per token; order carries no meaning).
        # The elk config version only moves forward (swarm configs are immutable).
        self.assertEqual(
            diff, {addon.VPS_COMPOSE, addon.VPS_PORTBRIDGE_STACK, addon.ELK_STACK}, diff
        )
        self.assertEqual(sorted(self.rules()), rules)
        # #3595: the vps-portbridge stack's copy follows the compose file.
        stack_rules = addon.compose_rules(
            (self.root / addon.VPS_PORTBRIDGE_STACK).read_text(encoding="utf-8")
        )
        self.assertEqual(
            stack_rules, addon.compose_rules((self.root / addon.VPS_COMPOSE).read_text())
        )

    def test_adopting_everything_changes_no_deployed_value(self):
        """The rest of the migration, batch by batch or at once, is a no-op on the live specs."""
        names = [a["name"] for a in addon.load(addon.Tree(self.root)) if a["status"] == "pilot"]
        self.assertGreaterEqual(set(names), set(PILOTS))
        paths = {
            a["name"]: self.root / addon.stack_path(a)
            for a in addon.load(addon.Tree(self.root), names)
        }

        def stacks() -> dict:
            return {
                n: addon.without_extensions(yaml.safe_load(p.read_text())) for n, p in paths.items()
            }

        def shared() -> tuple:
            fb = yaml.safe_load((self.root / addon.FILEBEAT).read_text())
            keyed = [json.dumps(x, sort_keys=True) for x in fb.pop("processors")]
            paths_of = sorted(fb["filebeat.inputs"][0].pop("paths"))
            # A persona rule matches one file, so its place among the processors is free.
            rest = [x for x in keyed if '"target": "honeypot"' not in x]
            return sorted(self.guard_rows()), paths_of, sorted(keyed), rest, fb, self.fw()

        before, rules = (stacks(), shared()), self.rules()
        version = elk_version(self.root)
        rc, out, err = run(self.root, "enable", *names, "--adopt")
        self.assertEqual(rc, 0, err)
        self.assertEqual((stacks(), shared()), before)
        self.assertEqual(self.rules(), rules)
        self.assertEqual(elk_version(self.root), version + 1)
        rc, out, err = run(self.root, "check")
        self.assertEqual(rc, 0, out + err)
        for f in paths.values():
            text = f.read_text()
            self.assertTrue(text.startswith("# GENERATED by scripts/apiary addon"), f)
            self.assertNotRegex(text, r"(?m)[&*]id\d+", "aliases")
        self.lint_stacks()

    def test_fresh_addon_cycle_restores_every_byte(self):
        edit(
            self.root,
            f"addons/{EXAMPLE}/addon.yaml",
            lambda t: t.replace("status: example", "status: disabled"),
        )
        # The EXPOSURE row is code (checked, not generated): a new sensor adds it by hand.
        edit(
            self.root,
            addon.TOPOLOGY,
            lambda t: t.replace(EXPOSURE_HEAD, EXPOSURE_HEAD + EXAMPLE_ROW, 1),
        )
        self.assertEqual(run(self.root, "render")[0], 0)  # the catalog lists it as disabled
        base = snapshot(self.root)
        rc, out, err = run(self.root, "enable", EXAMPLE)
        self.assertEqual(rc, 0, err)
        self.assertIn("tcp:8023:10.8.0.2:19623:pp", self.rules())
        self.assertIn(8023, self.fw()["tcp"])
        self.assertIn(("tcp", 19623), self.guard_rows())
        self.assertIn("/logs/example-banner/*.json", self.tailed())
        fb = (self.root / addon.FILEBEAT).read_text()
        self.assertIn("persona_id: meridian-iot-gw", fb)
        doc = yaml.safe_load(fb)
        self.assertTrue(doc["filebeat.inputs"], "filebeat.yml still parses")
        rc, out, err = run(self.root, "validate", EXAMPLE)
        self.assertEqual(rc, 0, err)
        self.lint_stacks()
        installed = snapshot(self.root)
        rc, out, err = run(self.root, "disable", EXAMPLE)
        self.assertEqual(rc, 0, err)
        after = snapshot(self.root)
        # Byte for byte the pre-install tree.
        diff = {p for p in set(base) | set(after) if base.get(p) != after.get(p)}
        self.assertIn(addon.ELK_STACK, diff, "the elk config version only moves forward")
        diff.remove(addon.ELK_STACK)
        self.assertEqual(
            diff,
            set(),
            [
                (
                    p,
                    addon.diff_text(
                        p, (base.get(p) or b"").decode(), (after.get(p) or b"").decode()
                    ),
                )
                for p in diff
            ],
        )
        rc, out, err = run(self.root, "enable", EXAMPLE)
        again = snapshot(self.root)
        for snap in (again, installed):
            snap.pop(addon.ELK_STACK)
        self.assertEqual(again, installed)

    def test_unknown_name_in_a_list_changes_nothing(self):
        rc, out, err = run(self.root, "enable", "endlessh", "no-such-sensor", "--adopt")
        self.assertNotEqual(rc, 0)
        self.assertIn("no-such-sensor", err)
        self.assertEqual(snapshot(self.root), self.orig)

    def test_dry_run_writes_nothing(self):
        edit(
            self.root,
            f"addons/{EXAMPLE}/addon.yaml",
            lambda t: t.replace("status: example", "status: disabled"),
        )
        base = snapshot(self.root)
        rc, out, err = run(self.root, "enable", EXAMPLE, "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("+tcp 19623", out)
        self.assertEqual(snapshot(self.root), base)

    def test_example_is_never_enabled(self):
        rc, out, err = run(self.root, "enable", EXAMPLE)
        self.assertNotEqual(rc, 0)
        self.assertIn("never deployed", err)

    def test_cutover_preview_is_outside_the_tree(self):
        out_dir = Path(tempfile.mkdtemp(prefix="addon-preview-"))
        try:
            rc, out, err = run(self.root, "render", "--out", str(out_dir))
            self.assertEqual(rc, 0, err)
            self.assertEqual(snapshot(self.root), self.orig)
            fb = (out_dir / addon.FILEBEAT).read_text()
            self.assertEqual(addon.honeypot_json_paths(fb).count("/logs/endlessh/*.json"), 1)
            self.assertIn("BEGIN GENERATED apiary-addon:filebeat-paths", fb)
        finally:
            shutil.rmtree(out_dir)


class Repin(unittest.TestCase):
    """After the cutover the manifest owns the digest: re-pins edit it and render."""

    def setUp(self):
        self.root = scratch()

    def tearDown(self):
        shutil.rmtree(self.root)

    def digests(self, refs: dict[str, str]) -> Path:
        f = self.root / "image-digests.json"
        images = {
            repo.rsplit("/", 1)[1]: {"repository": repo, "digest": ref.split("@")[1], "ref": ref}
            for repo, ref in refs.items()
        }
        f.write_text(json.dumps({"schema": 1, "commit": "0" * 40, "images": images}))
        return f

    def test_enabled_addon_follows_the_digest_list(self):
        self.assertEqual(run(self.root, "enable", "endlessh", "--adopt")[0], 0)
        repo = "ghcr.io/xore-inc/honeypot-endlessh-honeypot"
        new = f"{repo}@sha256:{'c' * 64}"
        mail = "ghcr.io/xore-inc/honeypot-mailoney"
        mail_before = (self.root / "swarm/stacks/sensor-mailoney/stack.yml").read_bytes()
        f = self.digests({repo: new, mail: f"{mail}@sha256:{'d' * 64}"})
        rc, out, err = run(self.root, "repin", "--digests", str(f))
        self.assertEqual(rc, 0, err)
        self.assertRegex(out, r"endlessh\s+re-pinned")
        self.assertRegex(out, r"mailoney\s+skipped\s+pilot")
        man = yaml.safe_load((self.root / "addons/endlessh/addon.yaml").read_text())
        self.assertEqual(man["image"]["ref"], new)
        stack = yaml.safe_load((self.root / "swarm/stacks/sensor-endlessh/stack.yml").read_text())
        self.assertEqual(stack["services"]["endlessh"]["image"], new)
        # A pilot's pin stays with its stack file; repin never touches it.
        self.assertEqual(
            (self.root / "swarm/stacks/sensor-mailoney/stack.yml").read_bytes(), mail_before
        )
        rc, out, err = run(self.root, "check")
        self.assertEqual(rc, 0, out + err)
        rc, out, err = run(self.root, "repin", "--digests", str(f))
        self.assertRegex(out, r"endlessh\s+unchanged\s+already pinned")

    def test_every_image_of_a_multi_service_addon_moves(self):
        if addon.load(addon.Tree(self.root), ["dionaea"])[0]["status"] == "pilot":
            self.assertEqual(run(self.root, "enable", "dionaea", "--adopt")[0], 0)
        repos = [f"ghcr.io/xore-inc/honeypot-{x}" for x in ("dionaea", "tftp-relay")]
        refs = {repo: f"{repo}@sha256:{c * 64}" for repo, c in zip(repos, "ab", strict=True)}
        rc, out, err = run(self.root, "repin", "dionaea", "--digests", str(self.digests(refs)))
        self.assertEqual(rc, 0, err)
        stack = yaml.safe_load((self.root / "swarm/stacks/sensor-dionaea/stack.yml").read_text())
        self.assertEqual(
            {n: s["image"] for n, s in stack["services"].items()},
            {"dionaea": refs[repos[0]], "tftp-relay": refs[repos[1]]},
        )
        self.assertEqual(run(self.root, "check")[0], 0)

    def test_hand_edit_of_a_generated_stack_is_caught(self):
        self.assertEqual(run(self.root, "enable", "endlessh", "--adopt")[0], 0)
        edit(
            self.root,
            "swarm/stacks/sensor-endlessh/stack.yml",
            lambda t: re.sub(r"@sha256:[0-9a-f]{64}", "@sha256:" + "e" * 64, t),
        )
        rc, out, err = run(self.root, "check")
        self.assertNotEqual(rc, 0)
        self.assertIn("addon repin", err)

    def test_single_ref_and_dry_run(self):
        good = f"ghcr.io/xore-inc/honeypot-example-banner@sha256:{'a' * 64}"
        before = snapshot(self.root)
        rc, out, err = run(self.root, "repin", EXAMPLE, "--ref", good, "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("re-pinned", out)
        self.assertEqual(snapshot(self.root), before)
        rc, out, err = run(self.root, "repin", EXAMPLE, "--ref", good)
        self.assertEqual(rc, 0, err)
        gen = (self.root / f"addons/{EXAMPLE}/generated/stack.yml").read_text()
        self.assertIn(good, gen)
        self.assertEqual(run(self.root, "check")[0], 0)

    def test_wrong_repository_or_tag_is_refused(self):
        for bad in (
            f"ghcr.io/xore-inc/honeypot-other@sha256:{'a' * 64}",
            "ghcr.io/xore-inc/honeypot-example-banner:latest",
        ):
            rc, out, err = run(self.root, "repin", EXAMPLE, "--ref", bad)
            self.assertNotEqual(rc, 0, bad)
        rc, out, err = run(self.root, "repin", EXAMPLE)
        self.assertEqual(rc, 2)


class SafeWrites(unittest.TestCase):
    """Every write goes through safe_path: nothing lands outside the tree."""

    def test_refuses_paths_outside_the_tree(self):
        root = Path(tempfile.mkdtemp(prefix="addon-safe-"))
        try:
            for bad in ("../escape.txt", "/tmp/escape.txt", "addons/../../escape.txt", "."):
                with self.assertRaises(addon.Problem, msg=bad):
                    addon.write_file(root, bad, "x")
            (root / "link").symlink_to(root.parent)
            with self.assertRaises(addon.Problem):
                addon.write_file(root, "link/escape.txt", "x")
            addon.write_file(root, "addons/ok/addon.yaml", "ok\n")
            self.assertEqual((root / "addons/ok/addon.yaml").read_text(), "ok\n")
            addon.remove_file(root, "addons/ok/addon.yaml")
            self.assertFalse((root / "addons/ok/addon.yaml").exists())
        finally:
            shutil.rmtree(root)


class CustomIndex(unittest.TestCase):
    """The template and pipeline generators (rendered for examples, refused by enable)."""

    def test_custom_index_renders_template_and_pipeline(self):
        root = scratch()
        try:
            custom = (
                "  index: custom\n"
                "  custom:\n"
                "    index: example-banner-v1\n"
                "    logset: example-banner\n"
                "    priority: 470\n"
                "    ilm_policy: honeypot-30d\n"
                "    mappings:\n"
                "      timestamp: { type: date }\n"
                "      line: { type: keyword, ignore_above: 4096 }\n"
                "    processors:\n"
                "      - date: { field: timestamp, formats: [ISO8601], target_field: '@timestamp' }\n"
            )
            edit(
                root,
                f"addons/{EXAMPLE}/addon.yaml",
                lambda t: t.replace("  index: honeypot-v2\n", custom),
            )
            rc, out, err = run(root, "render")
            self.assertEqual(rc, 0, err)
            gen = root / f"addons/{EXAMPLE}/generated"
            tpl = json.loads((gen / "index-template.json").read_text())
            self.assertEqual(tpl["index_patterns"], ["example-banner-v1-*"])
            self.assertEqual(
                tpl["template"]["settings"]["index.default_pipeline"], "example-banner-v1-pipeline"
            )
            self.assertEqual(tpl["template"]["mappings"]["properties"]["line"]["type"], "keyword")
            pipe = json.loads((gen / "ingest-pipeline.json").read_text())
            self.assertEqual(pipe["processors"][-1]["set"]["value"], EXAMPLE)
            fb = yaml.safe_load(
                (gen / "filebeat.yml").read_text().split("# output.elasticsearch")[0]
            )
            self.assertEqual(fb[0]["fields"]["logset"], "example-banner")
            edit(
                root,
                f"addons/{EXAMPLE}/addon.yaml",
                lambda t: t.replace("status: example", "status: disabled"),
            )
            rc, out, err = run(root, "enable", EXAMPLE)
            self.assertNotEqual(rc, 0)
            self.assertIn("phase 2", err)
        finally:
            shutil.rmtree(root)


# ----------------------------------------------------------------------------- golden fixtures

DOC_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.8.0.0/24",
        "0.0.0.0/32",
        "127.0.0.0/8",
    )
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# Domains that may appear in a fixture: documentation names and the decoys' own personas.
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
ALLOWED_DOMAIN = re.compile(
    r"(golden\.example|\.example|\.local|\.invalid|^example\.(com|org|net))$|"
    # CHAOS-class probes every DNS scanner sends; not about anyone.
    r"^(version\.bind|hostname\.bind|id\.server)$|"
    # Event ids the sensors write, not host names.
    r"^(cowrie|elasticpot)\.[a-z_.]+$",
    re.I,
)


def golden_files() -> list[Path]:
    return sorted(
        p
        for p in (ROOT / "addons").glob("*/golden/**/*")
        if p.is_file() and p.name != ".gitattributes"
    )


class GoldenFixtures(unittest.TestCase):
    def test_fixtures_exist_for_every_sensor(self):
        for a in addon.load(addon.Tree(ROOT)):
            n = a["name"]
            if a["status"] == "example" or a["ingest"]["read_from"] == "none":
                continue
            g = ROOT / "addons" / n / "golden"
            self.assertTrue(list((g / "logs").rglob("*.json")), n)
            for stage in ("filebeat.ndjson", "expected.ndjson"):
                self.assertTrue((g / stage).is_file(), f"{n}/{stage}")

    def test_addresses_are_documentation_ranges(self):
        for f in golden_files():
            text = f.read_text(encoding="utf-8", errors="replace")
            for ip in IPV4.findall(text):
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue  # version strings and the like
                self.assertTrue(
                    any(addr in n for n in DOC_NETS),
                    f"{f.relative_to(ROOT)}: unredacted address {ip}",
                )

    def test_domains_are_redacted(self):
        for f in golden_files():
            if f.suffix == ".ndjson":
                continue  # derived from the logs below; checked there
            text = f.read_text(encoding="utf-8", errors="replace")
            for host in DOMAIN.findall(text):
                if IPV4.fullmatch(host) or re.fullmatch(r"[\d.]+", host):
                    continue
                if re.search(r"\.(json|eml|log|mmdb|php|ico|toml|bak|txt|env)$", host, re.I):
                    continue  # file names
                self.assertRegex(
                    host, ALLOWED_DOMAIN, f"{f.relative_to(ROOT)}: unredacted name {host}"
                )

    def test_mail_fixture_matches_its_event(self):
        g = ROOT / "addons/mailoney/golden"
        events = [
            json.loads(x) for x in (g / "logs/enriched/mailoney.json").read_text().splitlines() if x
        ]
        bodies = [
            e
            for e in events
            if e["event"] == "mail-body" and (g / "mail" / e["body_path"]).is_file()
        ]
        self.assertTrue(bodies, "a mail-body event with its redacted .eml fixture")
        for e in bodies:
            raw = (g / "mail" / e["body_path"]).read_bytes()
            self.assertEqual(e["size"], len(raw))
            self.assertEqual(e["body_preview"], raw[:512].decode("utf-8", "replace"))
            self.assertIn(b"\r\n", raw, "SMTP DATA keeps CRLF (see golden/.gitattributes)")
            self.assertIn(b"[REDACTED", raw)
        logins = [e for e in events if e["event"] == "login"]
        self.assertTrue(logins, "an AUTH PLAIN login event")
        self.assertTrue(all(e["password"] == "<redacted>" for e in logins))
        expected = [json.loads(x) for x in (g / "expected.ndjson").read_text().splitlines() if x]
        self.assertEqual(len(expected), len(events))
        self.assertTrue(any(d["honeypot"].get("event") == "login" for d in expected))


if __name__ == "__main__":
    unittest.main()
