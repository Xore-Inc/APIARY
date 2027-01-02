"""The module pins (scripts/apiary_modules.py) and stackctl's choice of repository (#4111)."""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


am = load("apiary_modules", "scripts/apiary_modules.py")
stackctl = load("stackctl", "ops/swarm/stackctl.py")


def module(*ports, **extra):
    stacks = sorted({p["stack"] for p in ports})
    return {
        "schema": 1,
        "repo": "apiary-x",
        "stacks": [{"name": s, "path": f"addons/{s}/stack.yml"} for s in stacks],
        "ports": list(ports),
        "subnets": [],
        "images": [],
        **extra,
    }


def port(stack, host, public=None, proto="tcp", proxy=False):
    row = {"stack": stack, "node": "sensor=true", "port": host, "proto": proto}
    if public:
        row |= {"public_port": public, "public_proto": proto, "proxy_protocol": proxy}
    return row


NODES = {"sensor=true": ["supermicro"]}


class Repository(unittest.TestCase):
    def test_pins_and_shared_files_are_current(self):
        self.assertEqual(am.pin_problems(ROOT), [])
        self.assertEqual(sorted(am.render(ROOT)), [])


def unmatched_ids(docs):
    """Sensor IDs on one side only: sources a sensor ships events from against catalog entries.

    Compared as sets, so one ID swapped for another fails although the count stays. A source
    with read_from "none" ships no events of its own and needs no entry. A disabled add-on
    stays listed (active: false) without a source.
    """
    shipping = {
        s["sensor"] for d in docs.values() for s in d.get("sources", []) if s["read_from"] != "none"
    }
    entries = [s for d in docs.values() for s in d.get("sensors", [])]
    ids = [s["id"] for s in entries]
    repeated = {i for i in ids if ids.count(i) > 1}
    disabled = {s["id"] for s in entries if s.get("active") is False}
    return sorted(shipping - set(ids)), sorted(set(ids) - shipping - disabled), sorted(repeated)


class CatalogIds(unittest.TestCase):
    def docs(self, *ids):
        sources = [{"sensor": s, "read_from": "raw"} for s in ("a", "b")]
        sources.append({"sensor": "front", "read_from": "none"})
        return {"m": {"sources": sources, "sensors": [{"id": i} for i in ids]}}

    def test_the_pinned_modules_name_the_same_sensors(self):
        self.assertEqual(unmatched_ids(am.module_pins.documents(ROOT)), ([], [], []))

    def test_a_disabled_entry_needs_no_source(self):
        docs = self.docs("a", "b")
        docs["m"]["sensors"].append({"id": "off", "active": False})
        self.assertEqual(unmatched_ids(docs), ([], [], []))
        docs["m"]["sensors"][-1]["active"] = True
        self.assertEqual(unmatched_ids(docs), ([], ["off"], []))

    def test_order_does_not_matter(self):
        self.assertEqual(unmatched_ids(self.docs("b", "a")), ([], [], []))

    def test_a_swapped_id_fails_although_the_count_stays(self):
        self.assertEqual(unmatched_ids(self.docs("a", "c")), (["b"], ["c"], []))

    def test_a_repeated_id_fails(self):
        self.assertEqual(unmatched_ids(self.docs("a", "b", "b")), ([], [], ["b"]))


class Rendering(unittest.TestCase):
    def test_rules_keep_their_order_and_lose_only_what_a_module_dropped(self):
        text = '      - "RULES=tcp:9:10.8.0.2:9 tcp:2:10.8.0.2:20:pp tcp:1:10.8.0.2:10"\n'
        old = {"m": module(port("a", 20, 2, proxy=True), port("b", 10, 1))}
        self.assertEqual(am.edit_rules(text, old, old), text)
        new = {"m": module(port("b", 10, 1), port("c", 30, 3))}
        self.assertIn(
            '"RULES=tcp:9:10.8.0.2:9 tcp:1:10.8.0.2:10 tcp:3:10.8.0.2:30"',
            am.edit_rules(text, old, new),
        )

    def test_firewall_ports_are_added_in_place_and_foreign_ones_stay(self):
        text = 'TCP_PORTS="22 80 443"\nUDP_PORTS="53"\n'
        old = {"m": module(port("a", 80, 80))}
        new = {"m": module(port("a", 81, 81), port("a", 99, 69, "udp"))}
        out = am.edit_firewall(text, old, new)
        self.assertEqual(out, 'TCP_PORTS="22 81 443"\nUDP_PORTS="53 69"\n')

    def test_guard_lists_only_ports_of_the_homeserver(self):
        vps = {**port("b", 5), "node": "edge=true"}
        rows = am.guard_rows({"m": module(port("a", 7), vps)}, {**NODES, "edge=true": ["vps"]})
        self.assertEqual(rows, ["# a", "tcp 7"])

    def test_a_placement_nobody_explained_is_an_error(self):
        nodes = {**NODES, "role=manager": ["supermicro", "precision"]}
        both = {**port("a", 5), "node": "role=manager & sensor=true"}
        self.assertEqual(am.guard_rows({"m": module(both)}, nodes), ["# a", "tcp 5"])
        anywhere = {"m": module({**both, "node": ""})}
        self.assertEqual(am.guard_rows(anywhere, nodes), ["# a", "tcp 5"])
        for where in ("zone=x", "sensor=true & zone=x"):
            with self.assertRaisesRegex(am.Problem, "does not say which hosts"):
                am.guard_rows({"m": module({**both, "node": where})}, nodes)

    def test_a_loopback_port_never_reaches_the_list_the_vps_may_use(self):
        docs = {"m": module(port("a", 7), port("a", 8), loopback_only=["tcp 8"])}
        self.assertEqual(am.guard_rows(docs, NODES), ["# a", "tcp 7"])
        self.assertEqual(am.guard_rows(docs, NODES, loopback=True), ["# a", "tcp 8"])
        self.assertEqual(am.loopback_problems(docs), [])
        docs["m"]["loopback_only"] = ["tcp 80"]
        self.assertEqual(len(am.loopback_problems(docs)), 1)

    def test_a_row_written_by_hand_is_not_repeated(self):
        begin, end = (f"# {x} GENERATED apiary-addon:guard-rows" for x in ("BEGIN", "END"))
        docs = {"m": module(port("a", 7), port("b", 8))}
        out = am.edit_ports(f"tcp 7\n{begin} (x)\n{end}\n", "guard-rows", docs, NODES, False)
        self.assertEqual(out, f"tcp 7\n{begin} (x)\n# b\ntcp 8\n{end}\n")

    def test_a_missing_region_is_an_error(self):
        with self.assertRaises(am.Problem):
            am.set_region("nothing\n", "guard-rows", ["x"])


class Moving(unittest.TestCase):
    def test_a_stack_in_both_repositories_must_claim_the_same(self):
        own, doc = module(port("a", 7)), module(port("a", 7))
        self.assertEqual(am.moved_differently(own, {"m": doc}), [])
        doc["ports"][0]["port"] = 8
        self.assertEqual(len(am.moved_differently(own, {"m": doc})), 1)

    def test_the_init_stack_uses_the_locked_commit(self):
        commit = am.module_pins.lock(ROOT)["apiary-sensors"]["commit"]
        self.assertEqual((ROOT / am.INIT_COMMIT).read_text(), commit + "\n")

    def test_an_edited_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "modules").mkdir()
            (Path(tmp) / "modules/m.json").write_text("{}")
            pin = {"m": {"commit": "a" * 40, "sha256": "0" * 64}}
            (Path(tmp) / "modules/lock.json").write_text(json.dumps(pin))
            self.assertEqual(len(am.pin_problems(Path(tmp))), 1)


class StackHomes(unittest.TestCase):
    REPOS = [{"id": "1", "name": "apiary"}, {"id": "2", "name": "apiary-x"}]

    def homes(self, names, sync_repo=None, wanted=None):
        syncs = [{"targetType": "swarm_stack", "projectName": "a", "repositoryId": sync_repo}]
        here = {"a": "swarm/stacks/a/stack.yml", "own": "swarm/stacks/own/stack.yml"}
        there = {"a": ("apiary-x", "addons/a/stack.yml"), "b": ("apiary-x", "addons/b/stack.yml")}
        with (
            mock.patch.object(stackctl, "repo_stacks", return_value=here),
            mock.patch.object(stackctl.module_pins, "stacks", return_value=there),
        ):
            return stackctl.stack_homes(names, syncs, self.REPOS, wanted)

    def test_a_stack_in_both_stays_where_its_sync_is(self):
        self.assertEqual(self.homes(["a"], "1"), {"apiary": {"a": "swarm/stacks/a/stack.yml"}})
        self.assertEqual(self.homes(["a"], "2"), {"apiary-x": {"a": "addons/a/stack.yml"}})

    def test_a_named_repository_moves_it(self):
        moved = self.homes(["a"], "1", "apiary-x")
        self.assertEqual(moved, {"apiary-x": {"a": "addons/a/stack.yml"}})
        with self.assertRaises(stackctl.Abort):
            self.homes(["own"], None, "apiary-x")

    def test_every_stack_is_covered_once(self):
        homes = self.homes([], "2")
        self.assertEqual(homes["apiary"], {"own": "swarm/stacks/own/stack.yml"})
        self.assertEqual(set(homes["apiary-x"]), {"a", "b"})
        with self.assertRaises(stackctl.Abort):
            self.homes(["nowhere"])


if __name__ == "__main__":
    unittest.main()
