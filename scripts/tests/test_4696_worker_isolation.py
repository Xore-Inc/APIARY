"""Workers against their reviewed stacks: scripts/worker-isolation.py (#4696)."""

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wi", ROOT / "scripts/worker-isolation.py")
assert spec and spec.loader
wi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wi)

NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)
IMAGE = "example/worker@sha256:1"
STRICT = {
    "user": "non-root",
    "no_new_privileges": True,
    "seccomp": True,
    "read_only_root": True,
    "capabilities": [],
    "host_access": [],
    "host_paths": [],
    "writable": [],
}


def service(**more) -> dict:
    return {"image": IMAGE, "read_only": True, "cap_drop": ["ALL"], "user": "1000", **more}


def task(worker="a_worker", **measured) -> dict:
    return {"worker": worker, "started_at": "x", "measured": STRICT | measured}


def compare(services, tasks, *, approvals=(), image=("1000", ()), age=0, now=NOW) -> dict:
    images = {IMAGE: {"user": image[0], "volumes": list(image[1])}} if image else {}
    observed_at = (now - timedelta(minutes=age)).isoformat()
    observation = {"observed_at": observed_at, "tasks": tasks, "images": images}
    return wi.compare(services, observation, list(approvals), now)


def approval(setting, **more) -> dict:
    return {
        "worker": "a_worker",
        "setting": setting,
        "reason": "made up",
        "owner": "somebody",
        "review_by": "2026-06-20",
        "expires": "2026-06-30",
    } | more


def tiers(report) -> list[str]:
    return [tier for tier, _ in wi.totals(report)]


class WorkerIsolationTest(unittest.TestCase):
    def setting(self, report, name):
        return report["workers"][0]["settings"][name]

    def test_a_worker_as_reviewed_agrees(self):
        report = compare({"a_worker": service()}, [task()])
        self.assertEqual(tiers(report), ["ok"])
        self.assertEqual(report["workers"][0]["observed"], "agrees")

    def test_the_image_decides_what_the_stack_leaves_out(self):
        spec = service()
        del spec["user"]
        root = [task(user="root", writable=["volume /data"])]
        report = compare({"a_worker": spec}, root, image=("", ["/data"]))
        self.assertEqual(report["workers"][0]["observed"], "agrees")
        # Reviewed, but still below the baseline.
        self.assertEqual(self.setting(report, "user")["disposition"], "none")
        report = compare({"a_worker": spec}, root, image=("app", []))
        self.assertEqual(self.setting(report, "user")["observed"], "differs")
        self.assertEqual(self.setting(report, "writable")["observed"], "differs")

    def test_an_image_that_is_not_here_leaves_the_question_open(self):
        spec = service()
        del spec["user"]
        report = compare({"a_worker": spec}, [task(user="root")], image=None)
        self.assertEqual(self.setting(report, "user")["observed"], "unmeasured")
        report = compare({"a_worker": spec}, [task()], image=None)
        self.assertEqual(report["workers"][0]["observed"], "agrees")
        # What the stack itself says needs no image.
        report = compare({"a_worker": service()}, [task(user="root")], image=None)
        self.assertEqual(self.setting(report, "user")["observed"], "differs")

    def test_every_loss_is_a_difference_and_no_gain_is(self):
        for field, value in {
            "user": "root",
            "no_new_privileges": False,
            "seccomp": False,
            "read_only_root": False,
            "capabilities": ["NET_ADMIN"],
            "writable": ["bind /etc"],
        }.items():
            with self.subTest(field):
                report = compare({"a_worker": service()}, [task(**{field: value})])
                self.assertEqual(tiers(report), ["bad"])
                self.assertEqual(self.setting(report, field)["observed"], "differs")
        loose = service(user="0:0", read_only=False, cap_add=["CAP_DAC_READ_SEARCH"])
        loose["volumes"] = ["data:/data", {"type": "bind", "source": "/x", "target": "/x/"}]
        self.assertEqual(tiers(compare({"a_worker": loose}, [task()])), ["ok"])

    def test_an_approval_changes_the_disposition_and_nothing_else(self):
        services, tasks = {"a_worker": service()}, [task(read_only_root=False)]
        for change, state, tier in (
            ({}, "approved", "expect"),
            ({"review_by": "2026-05-31"}, "review_due", "bad"),
            ({"expires": "2026-06-01"}, "expired", "bad"),
            ({"owner": " "}, "incomplete", "bad"),
            ({"review_by": None}, "incomplete", "bad"),
            ({"expires": "soon"}, "incomplete", "bad"),
            ({"worker": "b_worker"}, "none", "bad"),
        ):
            with self.subTest(change):
                given = [approval("read_only_root", **change)]
                report = compare(services, tasks, approvals=given)
                setting = self.setting(report, "read_only_root")
                self.assertEqual((setting["observed"], setting["disposition"]), ("differs", state))
                self.assertEqual(tiers(report), [tier])

    def test_reviewed_but_weak_is_a_warning_until_approved(self):
        services, tasks = {"a_worker": service(read_only=False)}, [task(read_only_root=False)]
        self.assertEqual(tiers(compare(services, tasks)), ["ok", "warn"])
        given = [approval("read_only_root")]
        self.assertEqual(tiers(compare(services, tasks, approvals=given)), ["ok", "expect"])

    def test_nothing_measured_is_never_agreement(self):
        services = {"a_worker": service(), "b_worker": service()}
        half = task("b_worker")
        del half["measured"]["seccomp"]
        report = compare(services, [half])
        self.assertEqual([w["observed"] for w in report["workers"]], ["unmeasured"] * 2)
        self.assertEqual(tiers(report), ["unmeasured"])

    def test_a_stale_observation_keeps_the_approval_out_of_it(self):
        services = {"a_worker": service()}
        for age in (61, -10):
            report = compare(services, [task(user="root")], approvals=[approval("user")], age=age)
            self.assertEqual(tiers(report), ["unmeasured"])
            self.assertNotIn("disposition", self.setting(report, "user"))

    def test_a_changed_stack_is_a_new_revision(self):
        # Two tasks of one worker while an update is under way.
        tasks = [task(), task(read_only_root=False)]
        before = compare({"a_worker": service(read_only=False)}, tasks)
        after = compare({"a_worker": service()}, tasks)
        revisions = {w["profile_revision"] for r in (before, after) for w in r["workers"]}
        self.assertEqual(len(revisions), 2)
        self.assertEqual([w["observed"] for w in before["workers"]], ["agrees", "agrees"])
        self.assertEqual([w["observed"] for w in after["workers"]], ["agrees", "differs"])

    def test_a_worker_that_is_switched_off_is_not_counted(self):
        services = {"a_worker": service(), "old_worker": service(deploy={"replicas": 0})}
        report = compare(services, [task()])
        self.assertEqual((len(report["workers"]), report["dormant"]), (1, ["old_worker"]))
        self.assertIn("1 of 1", dict(wi.totals(report))["ok"])
        # Running all the same: then it counts.
        report = compare(services, [task(), task("old_worker")])
        self.assertEqual((len(report["workers"]), report["dormant"]), (2, []))

    def test_a_part_of_the_host_is_a_difference_even_read_only(self):
        self.assertEqual(
            wi.host_access(
                {"network": "host", "pid": "", "ipc": "private"},
                [{}],
                ["label:disable"],
                ["/run/docker.sock", "/etc", "/etc/hosts", "/var/lib/apiary"],
            ),
            ["container engine", "devices", "host network", "no security label", "system path"],
        )
        engine = ("/var", "/", "/var/lib", "/var/lib/docker/volumes", "/var/run/docker.sock")
        for path in (*engine, "/run/user/1000/docker.sock", "/run/podman/podman.sock"):
            self.assertEqual(wi.host_path(path), "container engine", path)
        system = ("/etc/shadow", "/root/.ssh", "/run/secrets", "/home/x", "/usr", "/etc/../etc")
        for path in (*system, "/run/dbus/system_bus_socket", "/etc/apiary/../shadow", "/mnt/usb"):
            self.assertEqual(wi.host_path(path), "system path", path)
        for path in ("/dev/null", "/etc/apiary/es-ca", "/opt/stacks/apiary/logs", "/var/lib/x"):
            self.assertIsNone(wi.host_path(path), path)
        self.assertEqual(
            wi.host_access({"user": "host", "uts": "host", "cgroup": "host"}, None, [], []),
            ["host cgroup", "host user", "host uts"],
        )
        socket = service(volumes=["/var/run/docker.sock:/s:ro"])
        for spec, observed in ((service(), "differs"), (socket, "agrees")):
            report = compare({"a_worker": spec}, [task(host_access=["container engine"])])
            self.assertEqual(self.setting(report, "host_access")["observed"], observed)
        self.assertEqual(tiers(report), ["ok", "warn"])

    def test_a_path_that_nobody_reviewed_is_a_difference_even_read_only(self):
        spec = service(volumes=["/var/lib/a/:/a:ro", {"type": "tmpfs", "target": "/t"}])
        for paths, observed in ((["/var/lib/a"], "agrees"), (["/var/lib/b"], "differs")):
            report = compare({"a_worker": spec}, [task(host_paths=wi.path_marks(paths))])
            self.assertEqual(self.setting(report, "host_paths")["observed"], observed)
            self.assertNotIn("/var/lib", json.dumps(report))
        self.assertEqual(wi.path_marks(["/var/run/x"]), wi.path_marks(["/etc/..//run/x/"]))

    def test_a_service_on_the_host_network_is_read_from_the_stack(self):
        with tempfile.TemporaryDirectory() as tmp:
            stack = pathlib.Path(tmp, "stacks/a/stack.yml")
            stack.parent.mkdir(parents=True)
            stack.write_text(
                json.dumps(
                    {
                        "networks": {"outside": {"external": True, "name": "host"}, "own": None},
                        "services": {
                            "one": service(networks=["outside"]),
                            "two": service(networks={"own": None}),
                        },
                    }
                )
            )
            services = wi.stack_services([pathlib.Path(tmp)])
        access = [wi.expected_profile(s, None)["host_access"] for s in services.values()]
        self.assertEqual(access, [["host network"], []])

    def test_the_kernels_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = pathlib.Path(tmp, "7")
            proc.mkdir()
            (proc / "status").write_text(
                "Uid:\t0\t1000\t0\t0\nCapBnd:\t0000000000001004\nNoNewPrivs:\t0\nSeccomp:\t2\n"
            )
            os.environ["APIARY_PROC"] = tmp
            try:
                self.assertEqual(
                    wi.process_status(7),
                    {
                        "user": "non-root",
                        "no_new_privileges": False,
                        "seccomp": True,
                        "capabilities": ["DAC_READ_SEARCH", "NET_ADMIN"],
                    },
                )
                self.assertEqual(wi.process_status(8), {})
            finally:
                del os.environ["APIARY_PROC"]


FAKE_DOCKER = """#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
name, svc = "a_secretname.1.x", "a_secretname"
if a[0] == "ps":
    print(name, "running", svc, sep="\\t") if any("State" in x for x in a) else print(name, svc, "example/worker", sep="\\t")
    if not any("State" in x for x in a):
        print("b", "a_other", "example/else", sep="\\t"), print("c", "", "example/worker:dev", sep="\\t"), print("d", "", "far/away", sep="\\t")
elif a[:2] == ["image", "inspect"]:
    print(json.dumps([{"Config": {"User": "app", "Volumes": None}}]))
elif a[0] == "inspect" and "--format" in a:
    print("[ALL]" if "CapDrop" in a[-1] else "")
elif a[0] == "inspect":
    print(json.dumps([{
        "State": {"Pid": 7, "StartedAt": "x"},
        "HostConfig": {"ReadonlyRootfs": False, "NetworkMode": "n", "PidMode": "", "IpcMode": "private",
            "UsernsMode": "", "UTSMode": "", "CgroupnsMode": "private",
            "Devices": None, "SecurityOpt": None},
        "NetworkSettings": {"Networks": {"n": {}}},
        "Config": {"Env": ["TOKEN=hidden"], "Labels": {"com.docker.swarm.service.name": svc}},
        "Mounts": [{"Type": "bind", "Source": "/hidden", "Destination": "/d", "RW": True}],
    }]))
"""


class AuditTest(unittest.TestCase):
    def audit(self, **env) -> tuple[str, int, pathlib.Path]:
        """This section of the audit, its faults and the details file."""
        tmp = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp / "bin").mkdir()
        (tmp / "bin/docker").write_text(FAKE_DOCKER)
        for name in ("sudo", "virsh", "ip", "iptables", "ss", "gh", "systemctl"):
            (tmp / "bin" / name).write_text("#!/bin/sh\nexit 1\n")
        for f in (tmp / "bin").iterdir():
            f.chmod(0o755)
        (tmp / "proc/7").mkdir(parents=True)
        (tmp / "proc/7/status").write_text(
            "Uid:\t5\t5\t5\t5\nCapBnd:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n"
        )
        (tmp / "co/stacks/a").mkdir(parents=True)
        (tmp / "co/stacks/a/stack.yml").write_text(
            json.dumps({"services": {"secretname": service(volumes=["/hidden:/d"])}})
        )
        out = subprocess.run(
            ["bash", str(ROOT / "scripts/isolation-audit.sh")],
            env={
                **os.environ,
                "PATH": f"{tmp}/bin:{os.environ['PATH']}",
                "APIARY_PROC": f"{tmp}/proc",
                "APIARY_STACK_CHECKOUTS": f"{tmp}/co",
                "APIARY_ISOLATION_APPROVALS": f"{tmp}/none.json",
                "APIARY_ISOLATION_DETAILS": f"{tmp}/state/details.json",
                **env,
            },
            capture_output=True,
            text=True,
            timeout=120,
        ).stdout
        start = out.index("Workers against their reviewed")
        section = out[start : out.index("Host posture")]
        faults = int(re.search(r"(\d+) fault\(s\)", out)[1])  # type: ignore[index]
        return section, faults, tmp / "state/details.json"

    def test_the_public_part_has_totals_and_the_host_keeps_the_names(self):
        out, _, details = self.audit()
        self.assertIn("FAIL    1 setting(s) differ", out)
        self.assertIn("not deployed yet", out)
        self.assertIn("WARN    2 running worker container(s) without a reviewed stack", out)
        self.assertNotIn("secretname", out)
        self.assertNotIn("read_only_root", out)
        text = details.read_text()
        self.assertIn("a_secretname", text)
        self.assertNotIn("hidden", text)
        self.assertEqual(details.stat().st_mode & 0o777, 0o600)

    def test_no_stack_files_is_an_open_question(self):
        _, with_a_difference, _ = self.audit()
        for checkouts in ("", "/nonexistent"):
            out, faults, _ = self.audit(APIARY_STACK_CHECKOUTS=checkouts)
            self.assertIn("UNMEAS", out)
            self.assertNotIn("OK  ", out)
            # Open, not a fault: the difference is the one fault more.
            self.assertEqual(faults, with_a_difference - 1)


if __name__ == "__main__":
    unittest.main()
