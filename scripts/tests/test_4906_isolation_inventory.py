"""scripts/isolation-audit.sh looks at swarm tasks, not only at hp-*/sbx-* (#4906)."""

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

DOCKER = """#!/usr/bin/env python3
import json, os, sys
rows = json.load(open(os.environ["FAKE_CONTAINERS"]))
if sys.argv[1] == "ps":
    if any(a.startswith("{{.Names}}\\\\t{{.State}}") for a in sys.argv):
        for r in rows:
            print(r["name"], r.get("state", "running"), r.get("service", ""), sep="\\t")
elif sys.argv[1] == "inspect":
    r = next((r for r in rows if r["name"] == sys.argv[2]), None)
    if r is None:
        sys.exit(1)
    f = sys.argv[-1]
    if "Privileged" in f: print(str(r.get("privileged", False)).lower())
    elif "CapAdd" in f: print(" ".join(r.get("add", [])))
    elif "CapDrop" in f: print("[" + " ".join(r.get("drop", ["ALL"])) + "]")
    elif "Mounts" in f: print(" ".join(r.get("mounts", [])))
"""


def audit(rows: list[dict]) -> str:
    """The audit's lines about containers, with a fake docker and nothing else to ask."""
    with tempfile.TemporaryDirectory() as tmp:
        fakes = pathlib.Path(tmp)
        (fakes / "docker").write_text(DOCKER)
        for name in ("sudo", "virsh", "ip", "iptables", "nft", "ss", "gh", "systemctl", "curl"):
            (fakes / name).write_text("#!/bin/sh\nexit 1\n")
        for f in fakes.iterdir():
            f.chmod(0o755)
        (fakes / "rows.json").write_text(json.dumps(rows))
        out = subprocess.run(
            ["bash", str(ROOT / "scripts/isolation-audit.sh")],
            env={
                **os.environ,
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "FAKE_CONTAINERS": str(fakes / "rows.json"),
            },
            capture_output=True,
            text=True,
            timeout=120,
        ).stdout
    return out[out.index("Stack containers (") : out.index("Host posture")]


def task(service: str, **kw) -> dict:
    return {"name": f"{service}.1.abc", "service": service, **kw}


class IsolationInventoryTest(unittest.TestCase):
    def test_a_hardened_task_is_reported_by_its_service_name(self):
        out = audit([task("sensor-cowrie_cowrie")])
        self.assertIn("sensor-cowrie_cowrie has cap_drop: ALL", out)
        self.assertNotIn("FAIL", out)

    def test_each_rule_reaches_swarm_tasks(self):
        sock = ["/var/run/docker.sock"]
        out = audit(
            [
                task("a_priv", privileged=True),
                task("b_sock", mounts=sock),
                task("c_net", add=["CAP_NET_ADMIN"]),
                task("d_soft", drop=[]),
            ]
        )
        fails = [line for line in out.splitlines() if "FAIL" in line]
        for name in ("a_priv", "b_sock", "c_net", "d_soft"):
            self.assertEqual(sum(name in line for line in fails), 1, (name, fails))

    def test_the_known_exceptions_hold_under_their_service_names(self):
        sock = ["/var/run/docker.sock"]
        out = audit(
            [
                task("utilities_docker-socket-proxy", mounts=sock),
                task("backend-workers_services-adapter", mounts=sock),
                task("elk_zeek-proxy", add=["CAP_NET_ADMIN", "CAP_NET_RAW"]),
            ]
        )
        self.assertNotIn("FAIL", out)

    def test_finished_tasks_are_left_out_and_compose_containers_stay_in(self):
        out = audit(
            [
                task("old_web", state="exited", drop=[]),
                {"name": "hp-copy", "state": "exited", "drop": []},
                {"name": "technitium-dns", "drop": []},
            ]
        )
        self.assertNotIn("old_web", out)
        self.assertIn("hp-copy has no cap_drop", out)
        self.assertNotIn("technitium", out)

    def test_an_empty_host_is_a_fault(self):
        self.assertIn("no swarm task and no hp-*", audit([]))


if __name__ == "__main__":
    unittest.main()
