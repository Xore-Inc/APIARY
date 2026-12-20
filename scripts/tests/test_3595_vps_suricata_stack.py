"""#3595 (#3587 phase H step 2): the vps-suricata stack does what the VPS Compose Suricata does."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STACK_DIR = ROOT / "swarm/stacks/vps-suricata"
STACK = yaml.safe_load((STACK_DIR / "stack.yml").read_text())
SS = STACK["services"]
COMPOSE = yaml.safe_load((ROOT / "vps/docker-compose.yml").read_text())["services"]
MOVED = {
    "suricata": "suricata",
    "suricata-rules-refresh": "rules-refresh",
    "suricata-log-maintenance": "log-maintenance",
}
COPIES = {
    "suricata.yaml": ROOT / "vps/suricata/suricata.yaml",
    "threshold.config": ROOT / "vps/suricata/threshold.config",
    "disable.conf": ROOT / "vps/suricata/disable.conf",
    "honeypot-ics.rules": ROOT / "vps/suricata/rules/honeypot-ics.rules",
    "honeypot-scan.rules": ROOT / "vps/suricata/rules/honeypot-scan.rules",
    "honeypot-web.rules": ROOT / "vps/suricata/rules/honeypot-web.rules",
    "suricata-rules-refresh.sh": ROOT / "vps/suricata-rules-refresh.sh",
    "suricata-log-maintenance.sh": ROOT / "vps/suricata-log-maintenance.sh",
    "suricata-runtime-conf.sh": ROOT / "vps/suricata-runtime-conf.sh",
}


class VpsSuricataStackTest(unittest.TestCase):
    def test_config_copies_match_compose(self) -> None:
        for name, source in COPIES.items():
            self.assertEqual(
                (STACK_DIR / "configs" / name).read_bytes(),
                source.read_bytes(),
                f"{name}: bump its vps-suricata_*_vN config and copy it again",
            )

    def test_every_config_file_is_wired(self) -> None:
        files = {c["x-apiary-file"] for c in STACK["configs"].values()}
        self.assertEqual(files, {f"./configs/{n}" for n in COPIES})

    def test_moved_services_are_legacy_and_the_one_shot_stays(self) -> None:
        self.assertEqual(sorted(SS), sorted(MOVED.values()))
        for name in MOVED:
            self.assertEqual(COMPOSE[name].get("profiles"), ["legacy"], name)
        self.assertNotIn("profiles", COMPOSE["suricata-update"])

    def test_same_image_caps_and_engine_settings(self) -> None:
        cs, s = COMPOSE["suricata"], SS["suricata"]
        self.assertEqual(s["image"], cs["image"])
        self.assertEqual(SS["rules-refresh"]["image"], COMPOSE["suricata-rules-refresh"]["image"])
        self.assertEqual(
            SS["log-maintenance"]["image"], COMPOSE["suricata-log-maintenance"]["image"]
        )
        self.assertEqual(sorted(s["cap_add"]), sorted(cs["cap_add"]))
        line = s["command"][0]
        for arg in cs["command"]:
            if arg.startswith("app-layer."):
                self.assertIn(f"--set {arg}", line)
        self.assertIn(
            "suricata-runtime-conf.sh /etc/suricata-conf/suricata.yaml"
            " /etc/suricata/suricata-runtime.yaml",
            line,
        )
        self.assertIn("/etc/suricata-conf/threshold.config /docker-entrypoint.sh", line)
        self.assertIn("-c /etc/suricata/suricata-runtime.yaml", line)
        self.assertIn("-i eth0", line)
        self.assertEqual(
            s["deploy"]["resources"]["limits"]["memory"],
            cs["deploy"]["resources"]["limits"]["memory"],
        )

    def test_home_net_is_never_a_command_line_override(self) -> None:
        """#4921: a live reload drops `--set`, so the address groups and the
        threshold file must live in the rendered `-c` file of both engines."""
        stack_line = SS["suricata"]["command"][0]
        compose_args = COMPOSE["suricata"]["command"]
        for text in (stack_line, " ".join(compose_args)):
            self.assertNotIn("vars.address-groups", text)
            self.assertNotIn("threshold-file=", text)
        self.assertEqual(
            COMPOSE["suricata"]["entrypoint"],
            ["/bin/sh", "/usr/local/bin/suricata-runtime-conf.sh"],
        )
        self.assertEqual(compose_args[1], "/etc/suricata/suricata-runtime.yaml")
        self.assertEqual(compose_args[5:8], ["/docker-entrypoint.sh", "-c", compose_args[1]])
        self.assertIn(
            "./suricata-runtime-conf.sh:/usr/local/bin/suricata-runtime-conf.sh:ro",
            COMPOSE["suricata"]["volumes"],
        )
        mounts = {c["source"]: c["target"] for c in SS["suricata"]["configs"]}
        self.assertEqual(mounts["runtime_conf_script"], "/usr/local/bin/suricata-runtime-conf.sh")

    def test_pinned_to_the_edge_node_on_the_host_network(self) -> None:
        self.assertEqual(STACK["networks"]["hostnet"], {"external": True, "name": "host"})
        for name, svc in SS.items():
            self.assertIn("node.labels.edge == true", svc["deploy"]["placement"]["constraints"])
            self.assertIn("@sha256:", svc["image"], name)
        self.assertEqual(SS["suricata"]["networks"], ["hostnet"])
        self.assertEqual(SS["rules-refresh"]["networks"], ["hostnet"])

    def test_reload_goes_over_the_shared_command_socket(self) -> None:
        conf = yaml.safe_load((ROOT / "vps/suricata/suricata.yaml").read_text())
        sock = conf["unix-command"]["filename"]
        self.assertTrue(conf["unix-command"]["enabled"])
        run_dir = str(Path(sock).parent)

        def run_mount(svc: dict) -> list[dict]:
            return [v for v in svc["volumes"] if v.get("source") == "run"]

        for name in ("suricata", "rules-refresh"):
            self.assertEqual([v["target"] for v in run_mount(SS[name])], [run_dir], name)
            self.assertNotIn("pid", SS[name], name)
        self.assertEqual(
            STACK["volumes"]["rules"], {"external": True, "name": "vps_suricata-rules"}
        )
        self.assertIn(sock, SS["suricata"]["healthcheck"]["test"])


class RuntimeConfTest(unittest.TestCase):
    """vps/suricata-runtime-conf.sh renders the values into the yaml (#4921)."""

    def render(self, *values: str, src: Path | None = None, cmd: tuple[str, ...] = ()):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "runtime.yaml"
            proc = subprocess.run(
                [
                    "sh",
                    str(ROOT / "vps/suricata-runtime-conf.sh"),
                    str(src or ROOT / "vps/suricata/suricata.yaml"),
                    str(dst),
                    *values,
                    *cmd,
                ],
                capture_output=True,
                text=True,
            )
            text = dst.read_text() if dst.exists() else None
            leftovers = [p.name for p in Path(tmp).iterdir() if p != dst]
            return proc, text, leftovers

    def test_renders_address_groups_and_threshold_file(self) -> None:
        proc, text, _ = self.render(
            "203.0.113.7/32", "!203.0.113.7/32", "/etc/suricata-conf/threshold.config"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        conf = yaml.safe_load(text)
        groups = conf["vars"]["address-groups"]
        self.assertEqual(groups["HOME_NET"], "203.0.113.7/32")
        self.assertEqual(groups["EXTERNAL_NET"], "!203.0.113.7/32")
        self.assertEqual(groups["HTTP_SERVERS"], "$HOME_NET")
        self.assertEqual(conf["threshold-file"], "/etc/suricata-conf/threshold.config")
        source = yaml.safe_load((ROOT / "vps/suricata/suricata.yaml").read_text())
        for key in ("af-packet", "outputs", "rule-files", "unix-command", "app-layer"):
            self.assertEqual(conf[key], source[key], key)

    def test_list_values_and_exec(self) -> None:
        proc, text, _ = self.render(
            "[203.0.113.7/32,10.8.0.0/24]",
            "![203.0.113.7/32,10.8.0.0/24]",
            "/t",
            cmd=("echo", "engine-started"),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "engine-started")
        groups = yaml.safe_load(text)["vars"]["address-groups"]
        self.assertEqual(groups["HOME_NET"], "[203.0.113.7/32,10.8.0.0/24]")

    def test_refuses_unsafe_or_empty_values(self) -> None:
        for bad in ("", 'a"b', "a|b", "a&b", "a\\nb"):
            proc, text, leftovers = self.render(bad, "!x", "/t", cmd=("echo", "ran"))
            self.assertNotEqual(proc.returncode, 0, bad)
            self.assertNotIn("ran", proc.stdout)
            self.assertIsNone(text)
            self.assertEqual(leftovers, [])

    def test_fails_when_the_layout_has_no_line_to_render(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "other.yaml"
            src.write_text("vars:\n  address-groups:\n    HOME_NET: x\n")
            proc, text, leftovers = self.render(
                "203.0.113.7/32", "!x", "/t", src=src, cmd=("echo", "ran")
            )
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("ran", proc.stdout)
        self.assertIn("no line to render", proc.stderr)
        self.assertIsNone(text)
        self.assertEqual(leftovers, [])


FAKE_SURICATASC = """#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
echo "$REPLY"
"""


class RefreshReloadTest(unittest.TestCase):
    """reload_suricata() of vps/suricata-rules-refresh.sh, run in isolation."""

    def reload(self, *, socket: bool, reply: str = '{"message": "done", "return": "OK"}'):
        script = (ROOT / "vps/suricata-rules-refresh.sh").read_text()
        body = script[: script.index('sleep "$start_delay"')]
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "bin").mkdir()
            fake = t / "bin" / "suricatasc"
            fake.write_text(FAKE_SURICATASC)
            fake.chmod(0o755)
            sock = t / "cmd.socket"
            if socket:
                import socket as s

                srv = s.socket(s.AF_UNIX, s.SOCK_STREAM)
                srv.bind(str(sock))
            calls = t / "calls"
            calls.touch()
            env = dict(
                os.environ,
                PATH=f"{t / 'bin'}:{os.environ['PATH']}",
                CALLS=str(calls),
                REPLY=reply,
                ENABLE_LIVE_RELOAD="1",
                SURICATA_COMMAND_SOCKET=str(sock),
                STATUS_DIR=str(t / "nostatus"),
            )
            proc = subprocess.run(
                ["sh", "-c", body + "\nreload_suricata"],
                capture_output=True,
                text=True,
                env=env,
            )
            if socket:
                srv.close()
            return proc.returncode, proc.stderr, calls.read_text()

    def test_socket_reload_ok(self) -> None:
        code, err, calls = self.reload(socket=True)
        self.assertEqual(code, 0, err)
        self.assertIn("-c reload-rules", calls)

    def test_socket_reload_failure_is_reported(self) -> None:
        code, err, _ = self.reload(socket=True, reply='{"message": "busy", "return": "NOK"}')
        self.assertEqual(code, 1)
        self.assertIn("failed", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
