"""Swarm stacks under Arcane GitOps (#3590): the conventions lint and stackctl.

No Arcane, Docker or network: stackctl's API is replaced by an in-memory fake
that models what the live proof on 2026-10-11 showed (a sync restores the stack
file's replicas, update states, config labels).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]

try:
    import yaml  # noqa: F401

    HAVE_YAML = True
except ImportError:  # pragma: no cover - CI installs PyYAML
    HAVE_YAML = False


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


stackctl = load("stackctl_3590", "ops/swarm/stackctl.py")
lint = load("check_swarm_stacks_3590", "scripts/check-swarm-stacks.py") if HAVE_YAML else None

GOOD_SERVICE = """
    image: busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e
    environment:
      APP_TOKEN_FILE: /run/secrets/app_token
    healthcheck:
      test: ["CMD", "true"]
    deploy:
      placement:
        constraints: [node.labels.role == manager, node.labels.sensor == false]
      restart_policy: {condition: any}
      update_config: {failure_action: rollback, order: start-first, monitor: 30s}
      rollback_config: {failure_action: pause, order: start-first}
      labels:
        apiary.pause: safe
        apiary.pause.reason: test
"""


def good_stack(extra_service: str = "", top: str = "") -> str:
    return (
        "services:\n  app:"
        + textwrap.indent(textwrap.dedent(GOOD_SERVICE), "    ")
        + extra_service
        + top
    )


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class LintTest(unittest.TestCase):
    def write(
        self, body: str, name: str = "demo", files: dict[str, str] | None = None
    ) -> tuple[Path, Path]:
        tmp = Path(tempfile.mkdtemp())
        d = tmp / "swarm" / "stacks" / name
        d.mkdir(parents=True)
        (d / "stack.yml").write_text(body)
        for rel, content in (files or {}).items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(content)
        return tmp, d / "stack.yml"

    def errors(self, body: str, **kw) -> list[str]:
        root, path = self.write(body, **kw)
        return lint.check_file(path, root)

    def test_repo_tree_and_template_pass(self):
        self.assertEqual(lint.main(["--root", str(ROOT)]), 0)
        self.assertEqual(lint.check_file(ROOT / lint.TEMPLATE, ROOT, template=True), [])

    def test_good_stack_with_secret_and_config(self):
        top = textwrap.dedent("""
            secrets:
              app_token: {external: true, name: app_token_v3}
            configs:
              index: {external: true, name: index_v2, x-apiary-file: ./configs/index.html}
        """)
        self.assertEqual(self.errors(good_stack(top=top), files={"configs/index.html": "x"}), [])

    def assertFlags(self, body: str, needle: str, **kw):
        errs = self.errors(body, **kw)
        self.assertTrue(any(needle in e for e in errs), f"{needle!r} not in {errs}")

    def test_secret_must_be_external_and_versioned(self):
        self.assertFlags(
            good_stack(top="secrets:\n  s: {file: ./s.txt, name: s_v1}\n"),
            "must be `external: true`",
        )
        self.assertFlags(good_stack(top="secrets:\n  s: {external: true, name: s}\n"), "versioned")

    def test_config_rules(self):
        self.assertFlags(
            good_stack(top="configs:\n  c: {name: c_v1, file: ./c.txt}\n"),
            "prune",
            files={"c.txt": "x"},
        )
        self.assertFlags(
            good_stack(top="configs:\n  c: {external: true, name: c_v1}\n"), "x-apiary-file"
        )
        self.assertFlags(
            good_stack(top="configs:\n  c: {external: true, name: c_v1, x-apiary-file: ../../x}\n"),
            "leaves the stack directory",
        )
        self.assertFlags(
            good_stack(
                top="configs:\n  c: {external: true, name: c_v1, x-apiary-file: ./missing}\n"
            ),
            "does not exist",
        )
        self.assertFlags(
            good_stack(top="configs:\n  c: {external: true, name: c, x-apiary-file: ./c}\n"),
            "versioned",
            files={"c": "x"},
        )

    def test_a_changed_config_needs_a_new_version(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        stack = root / "swarm/stacks/web"
        (stack / "configs").mkdir(parents=True)
        body = stack / "configs/app.conf"

        def problems(version: int, text: str, record: bool = False) -> list[str]:
            (stack / "stack.yml").write_text(
                "configs:\n  app:\n    external: true\n"
                f"    name: web_app_v{version}\n    x-apiary-file: ./configs/app.conf\n"
            )
            body.write_text(text)
            lock = root / lint.CONFIG_VERSIONS
            if record:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    lint.main(["--root", str(root), "--record-configs"])
            recorded = json.loads(lock.read_text()) if lock.is_file() else {}
            return lint.config_problems(lint.config_versions(root), recorded)

        self.assertIn("--record-configs", problems(1, "a")[0])
        self.assertEqual(problems(1, "a", record=True), [])
        # Recording again never covers up a changed file.
        self.assertIn("Rename it to web_app_v2", problems(1, "b", record=True)[0])
        self.assertEqual(problems(2, "b", record=True), [])
        self.assertIn("Rename it to web_app_v3", problems(1, "c")[0])

    def test_service_rules(self):
        body = good_stack()
        self.assertFlags(
            body.replace('    healthcheck:\n      test: ["CMD", "true"]\n', ""), "healthcheck"
        )
        self.assertFlags(body + "    restart: unless-stopped\n", "restart")
        self.assertFlags(
            body.replace(
                "apiary.pause.reason: test", "apiary.pause.reason: test\n        autoheal: 'true'"
            ),
            "autoheal",
        )
        self.assertFlags(
            body.replace("failure_action: rollback", "failure_action: pause"), "must be `rollback`"
        )
        self.assertFlags(body.replace("monitor: 30s", "delay: 1s"), "monitor")
        self.assertFlags(
            body.replace("{failure_action: pause, order: start-first}", "{order: start-first}"),
            "rollback_config.failure_action",
        )
        self.assertFlags(
            body.replace("apiary.pause: safe", "apiary.pause: maybe"), "safe|unit|never"
        )
        self.assertFlags(
            body.replace("restart_policy: {condition: any}", "replicas: 1"), "restart_policy"
        )
        self.assertFlags(
            body.replace("APP_TOKEN_FILE: /run/secrets/app_token", "DB_PASSWORD: hunter2"),
            "use DB_PASSWORD_FILE",
        )
        self.assertFlags(
            body.replace("deploy:\n", "deploy:\n      mode: global\n"), "global service"
        )
        self.assertFlags(
            body.replace(
                "apiary.pause.reason: test",
                "apiary.pause.reason: test\n        apiary.probe: udp:53",
            ),
            "apiary.probe",
        )

    def test_job_rules(self):
        # #4806: a run-to-completion job has no rolling update, needs no
        # healthcheck, restarts on failure and is never paused.
        job = (
            good_stack()
            .replace('    healthcheck:\n      test: ["CMD", "true"]\n', "")
            .replace("deploy:\n", "deploy:\n      mode: replicated-job\n")
            .replace("restart_policy: {condition: any}", "restart_policy: {condition: on-failure}")
            .replace(
                "      update_config: {failure_action: rollback, order: start-first, monitor: 30s}\n"
                "      rollback_config: {failure_action: pause, order: start-first}\n",
                "",
            )
            .replace("apiary.pause: safe", "apiary.pause: never")
        )
        self.assertEqual(self.errors(job), [])
        self.assertFlags(
            job.replace(
                "restart_policy: {condition: on-failure}", "restart_policy: {condition: any}"
            ),
            "a job's deploy.restart_policy",
        )
        self.assertFlags(
            job.replace(
                "      labels:\n",
                "      update_config: {failure_action: rollback, order: start-first, monitor: 30s}\n"
                "      labels:\n",
            ),
            "drop deploy.update_config",
        )
        self.assertFlags(
            job.replace("apiary.pause: never", "apiary.pause: safe"), "a job is apiary.pause: never"
        )
        # The rest of the service rules still apply to a job.
        self.assertFlags(
            job.replace("APP_TOKEN_FILE: /run/secrets/app_token", "DB_PASSWORD: hunter2"),
            "use DB_PASSWORD_FILE",
        )

    def test_homeserver_placement_is_explicit(self):
        # #3722: the homeserver is an Active node; placement, not availability,
        # keeps generic services off it.
        body = good_stack()
        no_sensor = body.replace(
            "[node.labels.role == manager, node.labels.sensor == false]",
            "[node.labels.role == manager]",
        )
        self.assertFlags(no_sensor, "placement must decide the homeserver")
        for pin in (
            "node.labels.sensor == true",
            "node.labels.gpu==true",
            "node.hostname == supermicro",
        ):
            self.assertEqual(
                self.errors(
                    no_sensor.replace(
                        "[node.labels.role == manager]", f"[node.labels.role == manager, {pin}]"
                    )
                ),
                [],
                pin,
            )
        allowed = no_sensor.replace(
            "apiary.pause.reason: test",
            "apiary.pause.reason: test\n        apiary.homeserver: allow",
        )
        self.assertFlags(allowed, "apiary.homeserver.reason")
        self.assertEqual(
            self.errors(allowed + "        apiary.homeserver.reason: cross-host canary\n"), []
        )
        self.assertFlags(
            no_sensor.replace(
                "apiary.pause.reason: test",
                "apiary.pause.reason: test\n        apiary.homeserver: 'yes'",
            ),
            "must be `allow`",
        )

    def test_sensor_ports_host_mode_and_guarded(self):
        # #3593: a sensor publishes in host mode, and the LAN guard lists the port.
        body = good_stack().replace("node.labels.sensor == false", "node.labels.sensor == true")
        ingress = body + "    ports: ['25:25']\n"
        self.assertFlags(ingress, "mode: host")
        host = body + "    ports:\n      - {target: 25, published: 25, mode: host, protocol: tcp}\n"
        self.assertFlags(host, "homeserver-swarm-host-ports.txt")
        root, path = self.write(host)
        guard = root / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
        guard.parent.mkdir(parents=True)
        guard.write_text("# c\ntcp 25\n")
        self.assertEqual(lint.check_file(path, root), [])
        guard.write_text("udp 25\n")
        self.assertTrue(any("not in" in e for e in lint.check_file(path, root)))

    def test_homeserver_pinned_ports_host_mode_guarded(self):
        # #3596: phase 9 stacks pinned by hostname follow the sensor port rules.
        body = good_stack().replace("node.labels.sensor == false", "node.hostname == supermicro")
        self.assertFlags(
            body + "    ports: ['19601:5601']\n", "every node, the VPS public address included"
        )
        self.assertFlags(
            body + "    ports:\n      - {target: 5601, published: 19601, mode: ingress}\n",
            "every node, the VPS public address included",
        )
        host = (
            body
            + "    ports:\n      - {target: 5601, published: 19601, mode: host, protocol: tcp}\n"
        )
        self.assertFlags(host, "homeserver-swarm-host-ports.txt")
        root, path = self.write(host)
        guard = root / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
        guard.parent.mkdir(parents=True)
        guard.write_text("tcp 19601\n")
        self.assertEqual(lint.check_file(path, root), [])
        # Off-homeserver services keep their freedom (edge stacks publish nothing,
        # but a precision service may use ingress).
        self.assertEqual(self.errors(good_stack() + "    ports: ['8080:8080']\n"), [])

    def test_loopback_list_guards_a_homeserver_port(self):
        # #3587: the ghidra stack's 127.0.0.1-only ports live in the
        # loopback list; a port there counts as guarded, a port in both
        # lists is refused.
        body = good_stack().replace("node.labels.sensor == false", "node.labels.sensor == true")
        host = body + "    ports:\n      - {target: 9090, published: 9090, mode: host}\n"
        root, path = self.write(host)
        hosts = root / "ops/firewall/hosts"
        hosts.mkdir(parents=True)
        (hosts / "homeserver-swarm-loopback-ports.txt").write_text("# x\ntcp 9090\n")
        self.assertEqual(lint.check_file(path, root), [])
        self.assertEqual(lint.guard_list_overlap(root), [])
        (hosts / "homeserver-swarm-host-ports.txt").write_text("tcp 9090\n")
        overlap = lint.guard_list_overlap(root)
        self.assertEqual(len(overlap), 1)
        self.assertIn("tcp 9090 is in both", overlap[0])
        self.assertEqual(lint.main(["--root", str(root)]), 1)

    def test_builder_lists_guard_both_ci_hosts(self):
        # #3587: the CI mirror's port is guarded by the host's builder list.
        port = "    ports:\n      - {target: 5000, published: 15555, mode: host}\n"
        for host, pin in (
            ("homeserver", "node.labels.sensor == true"),
            ("precision", "node.labels.sensor == false, node.hostname == precision"),
        ):
            with self.subTest(host=host):
                body = good_stack().replace("node.labels.sensor == false", pin) + port
                self.assertFlags(body, f"{host}-swarm-host-ports.txt")
                root, path = self.write(body)
                hosts = root / "ops/firewall/hosts"
                hosts.mkdir(parents=True)
                (hosts / f"{host}-swarm-builder-ports.txt").write_text("tcp 15555\n")
                self.assertEqual(lint.check_file(path, root), [])
                (hosts / f"{host}-swarm-host-ports.txt").write_text("tcp 15555\n")
                self.assertEqual(len(lint.guard_list_overlap(root)), 1)
        ingress = good_stack().replace(
            "node.labels.sensor == false", "node.labels.sensor == false, node.hostname == precision"
        )
        self.assertFlags(ingress + "    ports: ['8080:8080']\n", "precision-pinned port")

    def test_loopback_list_needs_the_input_chain(self):
        # #4990: swarm tasks reach docker-proxy as host INPUT.
        root = Path(tempfile.mkdtemp())
        hosts = root / "ops/firewall/hosts"
        hosts.mkdir(parents=True)
        (hosts / "homeserver-swarm-loopback-ports.txt").write_text("tcp 9090\n")
        guard = root / lint.HOST_GUARD
        text = (ROOT / lint.HOST_GUARD).read_text()
        guard.write_text(text)
        self.assertEqual(lint.loopback_ipv6_cover(root), [])
        guard.write_text(text.replace('iptables -w -I INPUT 1 -j "$chain_in"', ":"))
        self.assertEqual(len(lint.loopback_ipv6_cover(root)), 1)

    def test_loopback_list_needs_ipv6_cover_and_no_cockpit(self):
        # #4977: docker-proxy listens on [::] as well; the guard must drop the
        # loopback list over IPv6 and the installer must take cockpit (9090)
        # out of firewalld public.
        self.assertEqual(lint.loopback_ipv6_cover(ROOT), [])
        root = Path(tempfile.mkdtemp())
        hosts = root / "ops/firewall/hosts"
        hosts.mkdir(parents=True)
        (hosts / "homeserver-swarm-loopback-ports.txt").write_text("tcp 9090\ntcp 11434\n")
        # Neither file in the tree: nothing to check.
        self.assertEqual(lint.loopback_ipv6_cover(root), [])
        guard = root / lint.HOST_GUARD
        guard.write_text((ROOT / lint.HOST_GUARD).read_text())
        installer = root / lint.HOMESERVER_INSTALLER
        installer.parent.mkdir(parents=True)
        installer.write_text(
            "firewall-cmd --permanent --zone=public --remove-service=cockpit >/dev/null\n"
        )
        self.assertEqual(lint.loopback_ipv6_cover(root), [])
        # An IPv4-only guard is refused.
        guard.write_text('chain=APIARY-SWARM-HOST\ndone <"$loopback"\n')
        errs = lint.loopback_ipv6_cover(root)
        self.assertEqual(len(errs), 2, "no IPv6 chain (#4977), no INPUT chain (#4990)")
        self.assertIn("no IPv6 drop", errs[0])
        guard.write_text((ROOT / lint.HOST_GUARD).read_text())
        # An installer that keeps or adds cockpit, or opens a loopback port.
        installer.write_text(
            "firewall-cmd --zone=public --add-service=cockpit\n"
            "firewall-cmd --permanent --zone=public --add-port=11434/tcp\n"
        )
        errs = lint.loopback_ipv6_cover(root)
        self.assertEqual(len(errs), 3, errs)
        self.assertTrue(any("must remove the cockpit service" in e for e in errs))
        self.assertTrue(any("adds firewalld service cockpit" in e for e in errs))
        self.assertTrue(any("opens loopback-only tcp 11434" in e for e in errs))

    def test_edge_ports_host_mode_only(self):
        # #3595 step 5: Traefik's 80/443 on the VPS. Ingress would publish them
        # on every node and replace the client's source address.
        body = good_stack().replace("node.labels.sensor == false", "node.labels.edge == true")
        self.assertFlags(body + "    ports: ['443:443']\n", "an edge port must use long syntax")
        self.assertFlags(
            body + "    ports:\n      - {target: 443, published: 443, mode: ingress}\n",
            "an edge port must use long syntax",
        )
        host = (
            body + "    ports:\n      - {target: 443, published: 443, mode: host, protocol: tcp}\n"
        )
        self.assertEqual(self.errors(host), [])

    def test_published_port_needs_a_non_internal_network(self):
        # #3596 gate G1: swarm publishes no host-mode port for a task whose
        # networks are all internal.
        nets = (
            "networks:\n  a: {driver: overlay, internal: true, ipam: {config: [{subnet: 10.200.97.0/24}]}}\n"
            "  b: {driver: overlay, ipam: {config: [{subnet: 10.200.96.0/24}]}}\n"
        )
        port = "    ports: ['8080:8080']\n"
        self.assertFlags(
            good_stack(port + "    networks: [a]\n", top=nets), "every network is internal"
        )
        self.assertEqual(self.errors(good_stack(port + "    networks: [a, b]\n", top=nets)), [])
        self.assertEqual(self.errors(good_stack("    networks: [a]\n", top=nets)), [])

    def test_homeserver_stack_never_publishes_decoy_forwarded_ports(self):
        # #3596: portbridge forwards public 5432/6379/9200 to 10.8.0.2 for decoys.
        body = good_stack().replace("node.labels.sensor == false", "node.hostname == supermicro")
        root, path = self.write(
            body
            + "    ports:\n      - {target: 5432, published: 5432, mode: host, protocol: tcp}\n"
        )
        guard = root / "ops/firewall/hosts/homeserver-swarm-host-ports.txt"
        guard.parent.mkdir(parents=True)
        guard.write_text("tcp 5432\n")
        errs = lint.check_file(path, root)
        self.assertTrue(any("must not publish tcp 5432" in e for e in errs), errs)
        root2, path2 = self.write(
            body
            + "    ports:\n      - {target: 5432, published: 15432, mode: host, protocol: tcp}\n"
        )
        (root2 / "ops/firewall/hosts").mkdir(parents=True)
        (root2 / "ops/firewall/hosts/homeserver-swarm-host-ports.txt").write_text("tcp 15432\n")
        self.assertEqual(lint.check_file(path2, root2), [])

    def test_short_syntax_tmpfs_refused(self):
        # #3888: Arcane drops short-syntax tmpfs; long syntax is fine.
        self.assertFlags(good_stack("    tmpfs: ['/tmp:size=8m']\n"), "short-syntax `tmpfs:`")
        self.assertEqual(
            self.errors(
                good_stack(
                    "    volumes:\n      - {type: tmpfs, target: /tmp, tmpfs: {size: 8388608}}\n"
                )
            ),
            [],
        )
        # #3888 converted the last two (backend-api, dashboard-sessions): no exceptions
        for name in ("backend-api", "dashboard-sessions"):
            self.assertFlags(
                good_stack("    tmpfs: ['/tmp:size=8m']\n"), "short-syntax `tmpfs:`", name=name
            )

    def test_gpu_reservation_rules(self):
        # #3594: one GPU as a swarm generic resource.
        body = (
            good_stack()
            .replace(
                "[node.labels.role == manager, node.labels.sensor == false]",
                "[node.labels.role == manager, node.labels.gpu == true]",
            )
            .replace(
                "restart_policy: {condition: any}",
                "restart_policy: {condition: any}\n      resources:\n        reservations:\n"
                "          generic_resources:\n            - discrete_resource_spec: {kind: NVIDIA-GPU, value: 1}",
            )
        )
        self.assertFlags(body, "stop-first update_config")
        stop = body.replace("order: start-first", "order: stop-first")
        self.assertEqual(self.errors(stop), [])
        self.assertFlags(
            stop.replace("node.labels.gpu == true", "node.labels.sensor == true"),
            "needs the constraint node.labels.gpu == true",
        )
        devices = good_stack().replace(
            "restart_policy: {condition: any}",
            "restart_policy: {condition: any}\n      resources:\n        reservations:\n"
            "          devices: [{driver: nvidia, count: 1, capabilities: [gpu]}]",
        )
        self.assertFlags(devices, "ignored by swarm")

    def test_external_none_network_refused(self):
        # #3595: swarm has no `none` network; the first vps-suricata deploy failed on it.
        self.assertFlags(
            good_stack(top="networks:\n  nonet: {external: true, name: none}\n"),
            "predefined `none` network",
        )

    def test_overlay_subnet_pinned_in_pool(self):
        # #3763: overlays pin a /24 inside 10.200.0.0/16.
        net = "networks:\n  n:\n    driver: overlay\n"
        self.assertFlags(good_stack(top=net), "pin exactly one")
        for bad in ("10.0.1.0/24", "10.200.0.0/24", "10.200.8.0/23"):
            self.assertFlags(
                good_stack(top=net + f"    ipam: {{config: [{{subnet: {bad}}}]}}\n"),
                "must be a /24",
            )
        ok = net + "    ipam: {config: [{subnet: 10.200.9.0/24}]}\n"
        self.assertEqual(self.errors(good_stack(top=ok)), [])
        self.assertEqual(
            self.errors(good_stack(top="networks:\n  x: {external: true, name: y}\n")), []
        )

    def test_overlay_long_encrypt_key_rejected(self):
        # #3890: the overlay driver only reads `encrypted`; the long key is ignored.
        net = (
            "networks:\n  n:\n    driver: overlay\n    ipam: {config: [{subnet: 10.200.9.0/24}]}\n"
        )
        long_key = net + '    driver_opts: {com.docker.network.driver.overlay.encrypt: "true"}\n'
        self.assertFlags(good_stack(top=long_key), "only reads `encrypted`")
        ok = net + '    driver_opts: {encrypted: "true"}\n'
        self.assertEqual(self.errors(good_stack(top=ok)), [])

    def test_overlay_subnets_unique_across_stacks(self):
        ok = "networks:\n  n:\n    driver: overlay\n    ipam: {config: [{subnet: 10.200.9.0/24}]}\n"
        root, _ = self.write(good_stack(top=ok), name="one")
        d = root / "swarm/stacks/two"
        d.mkdir(parents=True)
        (d / "stack.yml").write_text(good_stack(top=ok))
        self.assertEqual(lint.main(["--root", str(root)]), 1)

    def test_bad_stack_name(self):
        self.assertFlags(good_stack(), "not a valid stack name", name="Bad.Name")

    def test_glob_matches_image_lint(self):
        images = ROOT / "scripts" / "check-swarm-images.py"
        if not images.is_file():
            self.skipTest("#3597 image lint not on this tree yet")
        mod = load("check_swarm_images_3590", "scripts/check-swarm-images.py")
        self.assertEqual(tuple(mod.SWARM_STACK_GLOBS), tuple(lint.SWARM_STACK_GLOBS))
        self.assertEqual(
            tuple(stackctl.STACK_FILES), tuple(Path(g).name for g in lint.SWARM_STACK_GLOBS)
        )


class PlanSyncsTest(unittest.TestCase):
    def test_create_ok_update_and_duplicates(self):
        stacks = {"probe": "swarm/stacks/probe/stack.yml"}
        plans = stackctl.plan_syncs(stacks, [], "repo", "main")
        self.assertEqual(plans[0].action, "create")
        body = plans[0].body
        self.assertEqual(
            (body["targetType"], body["projectName"], body["name"]),
            ("swarm_stack", "probe", "swarm-probe"),
        )
        self.assertIs(body["autoSync"], False)
        self.assertIs(body["syncDirectory"], True)

        existing = dict(body, id="s1", autoSync=True)  # autoSync held by a pause: left alone
        self.assertEqual(stackctl.plan_syncs(stacks, [existing], "repo", "main")[0].action, "ok")
        drift = dict(existing, branch="other", syncDirectory=False)
        plan = stackctl.plan_syncs(stacks, [drift], "repo", "main")[0]
        self.assertEqual(
            (plan.action, plan.body, plan.sync_id),
            ("update", {"branch": "main", "syncDirectory": True}, "s1"),
        )
        with self.assertRaises(stackctl.Abort):
            stackctl.plan_syncs(stacks, [existing, dict(existing, id="s2")], "repo", "main")

    def test_repo_stacks_reads_layout(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "swarm/stacks/a").mkdir(parents=True)
        (tmp / "swarm/stacks/a/stack.yml").write_text("services: {}\n")
        (tmp / "swarm/stacks/nofile").mkdir(parents=True)
        self.assertEqual(stackctl.repo_stacks(tmp), {"a": "swarm/stacks/a/stack.yml"})


def ask_for(self, repository, _path, commit, _root):
    self.commit = commit
    self.record["repository"] = repository


class CommitRaceTest(unittest.TestCase):
    def test_deploy_reports_a_different_synced_commit_as_failure(self):
        sync = {
            "id": "s1",
            "targetType": "swarm_stack",
            "projectName": "probe",
            "branch": "main",
            "composePath": "swarm/stacks/probe/stack.yml",
            "repositoryId": "repo",
            "lastSyncCommit": "newer",
        }
        api = FakeArcane({})
        api.syncs_rows = [sync]
        with (
            mock.patch.object(stackctl, "fetch_ref", return_value="expected"),
            mock.patch.object(stackctl, "push_configs", return_value=[]),
            mock.patch.object(stackctl.Deployment, "ask_for", ask_for),
            mock.patch.object(stackctl, "read_inventory", return_value=[]),
            mock.patch.object(stackctl, "run_sync"),
            mock.patch.object(stackctl, "wait_rollout", return_value=0),
            mock.patch.object(stackctl, "stack_reservations", return_value={}),
            mock.patch.object(stackctl, "log"),
        ):
            self.assertEqual(
                stackctl.cmd_deploy(
                    api, argparse.Namespace(stack="probe", no_wait=False, timeout=30)
                ),
                1,
            )

    def test_ensure_reports_a_different_initial_commit_as_failure(self):
        api = FakeArcane({})
        sync = {
            "id": "s1",
            "targetType": "swarm_stack",
            "projectName": "probe",
            "lastSyncCommit": "newer",
        }
        with (
            mock.patch.object(
                stackctl, "repo_stacks", return_value={"probe": "swarm/stacks/probe/stack.yml"}
            ),
            mock.patch.object(stackctl, "resolve_repository", return_value="repo"),
            mock.patch.object(stackctl, "fetch_ref", return_value="expected"),
            mock.patch.object(stackctl, "push_configs", return_value=[]),
            mock.patch.object(stackctl.Deployment, "ask_for", ask_for),
            mock.patch.object(stackctl, "find_sync", return_value=sync),
            mock.patch.object(stackctl, "wait_rollout", return_value=0),
            mock.patch.object(stackctl, "stack_reservations", return_value={}),
            mock.patch.object(stackctl, "log"),
        ):
            args = argparse.Namespace(
                stacks=["probe"], repository="apiary", branch="main", dry_run=False, timeout=30
            )
            self.assertEqual(stackctl.cmd_ensure(api, args), 1)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, d):
        self.t += d


class FakeArcane:
    """Services keyed by id; `script` mutates state on every poll."""

    def __init__(self, services: dict[str, dict], script=None):
        self.services = services
        self.repositories = lambda: [{"id": "repo", "name": "apiary"}]
        self.script = script or (lambda fake: None)
        self.calls: list[tuple] = []
        self.syncs_rows: list[dict] = []
        self.configs: list[dict] = []

    def stack_services(self, stack):
        self.script(self)
        return [
            {
                "id": sid,
                "name": s["name"],
                "replicas": s["replicas"],
                "runningReplicas": s["running"],
                "mode": s.get("mode", "replicated"),
                "labels": s.get("labels", {}),
            }
            for sid, s in self.services.items()
        ]

    def service(self, sid):
        s = self.services[sid]
        return {
            "version": {"Index": s["version"]},
            "updateStatus": s.get("update"),
            "spec": {
                "TaskTemplate": {
                    "ContainerSpec": {"Configs": [{"ConfigName": c} for c in s.get("configs", [])]}
                }
            },
        }

    def syncs(self):
        return self.syncs_rows

    def paged(self, path):
        if path.endswith("/swarm/configs"):
            return list(self.configs)
        return self.call("GET", path).get("data") or []

    def call(self, method, path, body=None, timeout=600):
        self.calls.append((method, path, body))
        if method == "PATCH" and "/swarm/services/" in path:
            sid = path.rsplit("/", 1)[-1]
            self.services[sid]["replicas"] = body["replicas"]
            self.services[sid]["running"] = body["replicas"]
        if method == "GET" and path.endswith("/swarm/configs"):
            # The real list answers 20 rows unless it is paged.
            return {"data": self.configs[:20]}
        if method == "POST" and path.endswith("/swarm/configs"):
            self.configs.append({"id": f"c{len(self.configs)}", "spec": body["spec"]})
        return {"data": {}}


def svc(name="probe_web", replicas=1, running=1, version=10, update=None, **kw):
    return dict(name=name, replicas=replicas, running=running, version=version, update=update, **kw)


GPU = {"NVIDIA-GPU": 1}
GPU_STACK = b"""
services:
  web:
    deploy:
      resources:
        reservations:
          generic_resources:
            - discrete_resource_spec: {kind: NVIDIA-GPU, value: 1}
  relay: {}
"""


class DroppingArcane(FakeArcane):
    """Arcane <= v3.4.2: the deployed spec has no generic resources; an update
    of the service through PUT keeps them (#4988)."""

    def __init__(self, services, put_works=True):
        super().__init__(services)
        self.put_works = put_works
        self.specs = {
            sid: {
                "Name": s["name"],
                "TaskTemplate": {
                    "ContainerSpec": {"Image": "x"},
                    "Resources": {"Reservations": {"MemoryBytes": 5}},
                },
            }
            for sid, s in services.items()
        }

    def service(self, sid):
        return {**super().service(sid), "spec": json.loads(json.dumps(self.specs[sid]))}

    def call(self, method, path, body=None, timeout=600):
        if method == "PUT" and self.put_works:
            self.specs[path.rsplit("/", 1)[-1]] = body["spec"]
        return super().call(method, path, body, timeout)


@unittest.skipUnless(HAVE_YAML, "PyYAML missing")
class ReservationTest(unittest.TestCase):
    """The GPU reservation Arcane drops is put back and checked (#4988)."""

    def setUp(self):
        self.enterContext(mock.patch.object(stackctl, "log"))
        self.enterContext(mock.patch.object(stackctl, "wait_rollout", return_value=0))
        self.wanted = stackctl.stack_reservations(
            "probe", "swarm/stacks/probe/stack.yml", "c", lambda _c, _p: GPU_STACK
        )

    def puts(self, api):
        return [(path, body) for method, path, body in api.calls if method == "PUT"]

    def test_wanted_reservations_come_from_the_stack_file(self):
        self.assertEqual(self.wanted, {"probe_web": GPU, "probe_relay": {}})

    def test_the_dropped_reservation_is_put_back_and_nothing_else_changes(self):
        api = DroppingArcane({"a": svc(), "b": svc(name="probe_relay")})
        self.assertEqual(stackctl.repair_reservations(api, "probe", self.wanted), 0)
        [(path, body)] = self.puts(api)
        self.assertEqual(path, "/agents/{env}/swarm/services/a")
        self.assertEqual(body["version"], 10)
        template = body["spec"]["TaskTemplate"]
        self.assertEqual(template["ContainerSpec"], {"Image": "x"})
        self.assertEqual(
            template["Resources"]["Reservations"],
            {
                "MemoryBytes": 5,
                "GenericResources": [{"DiscreteResourceSpec": {"Kind": "NVIDIA-GPU", "Value": 1}}],
            },
        )
        self.assertEqual(stackctl.repair_reservations(api, "probe", self.wanted), 0)
        self.assertEqual(len(self.puts(api)), 1, "a second pass has nothing to repair")

    def test_a_reservation_that_does_not_stick_fails_the_deploy(self):
        api = DroppingArcane({"a": svc()}, put_works=False)
        self.assertEqual(stackctl.repair_reservations(api, "probe", self.wanted), 1)

    def test_a_global_service_is_refused(self):
        api = DroppingArcane({"a": svc(mode="global")})
        with self.assertRaises(stackctl.Abort):
            stackctl.repair_reservations(api, "probe", self.wanted)
        self.assertEqual(self.puts(api), [])

    def test_status_fails_when_the_reservation_is_missing(self):
        api = DroppingArcane({"a": svc()})
        api.syncs_rows = [
            {
                "id": "s1",
                "targetType": "swarm_stack",
                "projectName": "probe",
                "branch": "main",
                "composePath": "swarm/stacks/probe/stack.yml",
                "repositoryId": "repo",
                "lastSyncCommit": "c",
            }
        ]
        with (
            mock.patch.object(stackctl, "fetch_ref", return_value="c"),
            mock.patch.object(stackctl, "show", return_value=GPU_STACK),
            redirect_stdout(io.StringIO()),
        ):
            args = argparse.Namespace(stack="probe")
            self.assertEqual(stackctl.cmd_status(api, args), 1)
            stackctl.repair_reservations(api, "probe", self.wanted)
            self.assertEqual(stackctl.cmd_status(api, args), 0)

    def ensure(self, api, dry_run=False):
        sync = {
            "id": "s1",
            "targetType": "swarm_stack",
            "projectName": "probe",
            "branch": "main",
            "composePath": "swarm/stacks/probe/stack.yml",
            "repositoryId": "repo",
            "lastSyncCommit": "c",
        }
        api.syncs_rows = [sync]
        plan = stackctl.SyncPlan("probe", "ok", {}, "s1")
        with (
            mock.patch.object(
                stackctl, "repo_stacks", return_value={"probe": "swarm/stacks/probe/stack.yml"}
            ),
            mock.patch.object(stackctl, "resolve_repository", return_value="repo"),
            mock.patch.object(stackctl, "plan_syncs", return_value=[plan]),
            mock.patch.object(stackctl, "fetch_ref", return_value="c"),
            mock.patch.object(stackctl, "show", return_value=GPU_STACK) as self.show,
        ):
            args = argparse.Namespace(
                stacks=["probe"], repository="apiary", branch="main", dry_run=dry_run, timeout=30
            )
            return stackctl.cmd_ensure(api, args)

    def test_ensure_repairs_the_reservation_of_a_sync_that_already_matches(self):
        api = DroppingArcane({"a": svc(), "b": svc(name="probe_relay")})
        self.assertEqual(self.ensure(api, dry_run=True), 1, "a dry run only reports")
        self.assertEqual(self.puts(api), [])
        self.assertEqual(self.ensure(api), 0)
        self.assertEqual(len(self.puts(api)), 1)
        self.assertEqual(self.ensure(api, dry_run=True), 0)

    def test_ensure_reads_the_stack_file_from_the_stacks_own_repository(self):
        """#4111: a module's commit isn't in this repository's clone."""
        api = DroppingArcane({"a": svc(), "b": svc(name="probe_relay")})
        with mock.patch.object(stackctl, "checkout", return_value=Path("/module.git")):
            self.ensure(api, dry_run=True)
        self.assertEqual({call.args[2] for call in self.show.call_args_list}, {Path("/module.git")})


@unittest.skipUnless(HAVE_YAML, "PyYAML missing")
class MovedSourceTest(unittest.TestCase):
    """#5388: a sync moved to another repository keeps the commit it last deployed from
    the old one until the next deploy. `status` and `ensure` crashed on it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        stack = self.repo / "swarm/stacks/probe/stack.yml"
        stack.parent.mkdir(parents=True)
        stack.write_bytes(GPU_STACK)
        git = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "stack"]):
            subprocess.run([*git, *args], check=True)
        head = subprocess.run(
            [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        )
        self.head = head.stdout.strip()
        self.sync = {
            "id": "s1",
            "targetType": "swarm_stack",
            "projectName": "probe",
            "branch": "main",
            "composePath": "swarm/stacks/probe/stack.yml",
            "repositoryId": "repo",
            "lastSyncCommit": "23d727a4" + "0" * 32,
        }

    def run_command(self, api, command, args):
        api.syncs_rows = [self.sync]
        messages = []
        with (
            mock.patch.object(stackctl, "checkout", return_value=self.repo),
            mock.patch.object(stackctl, "fetch_ref", return_value=self.head),
            mock.patch.object(stackctl, "resolve_repository", return_value="repo"),
            mock.patch.object(
                stackctl, "stack_homes", return_value={"apiary": {"probe": "unused"}}
            ),
            mock.patch.object(
                stackctl, "plan_syncs", return_value=[stackctl.SyncPlan("probe", "ok", {}, "s1")]
            ),
            mock.patch.object(stackctl, "log", side_effect=messages.append),
            redirect_stdout(io.StringIO()),
        ):
            rc = command(api, args)
        self.assertTrue(any("source moved" in m for m in messages), messages)
        return rc

    def test_status_and_ensure_report_and_change_nothing(self):
        ensure = argparse.Namespace(
            stacks=["probe"], repository="apiary", branch="main", dry_run=False, timeout=30
        )
        for command, args in (
            (stackctl.cmd_status, argparse.Namespace(stack="probe")),
            (stackctl.cmd_ensure, ensure),
        ):
            api = DroppingArcane({"a": svc(), "b": svc(name="probe_relay")})
            self.assertEqual(self.run_command(api, command, args), 1, "the dropped GPU shows")
            self.assertEqual([c for c in api.calls if c[0] == "PUT"], [])

    def test_a_stack_file_moved_inside_the_repository_is_reported_too(self):
        git = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        self.sync["lastSyncCommit"] = self.head
        self.sync["composePath"] = "addons/probe/stack.yml"
        (self.repo / "addons/probe").mkdir(parents=True)
        for args in (
            ["mv", "swarm/stacks/probe/stack.yml", "addons/probe/"],
            ["commit", "-qm", "mv"],
        ):
            subprocess.run([*git, *args], check=True)
        done = subprocess.run(
            [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        )
        self.head = done.stdout.strip()
        ensure = argparse.Namespace(
            stacks=["probe"], repository="apiary", branch="main", dry_run=False, timeout=30
        )
        api = DroppingArcane({"a": svc(), "b": svc(name="probe_relay")})
        self.assertEqual(self.run_command(api, stackctl.cmd_ensure, ensure), 1)
        self.assertEqual([c for c in api.calls if c[0] == "PUT"], [])


class ListTest(unittest.TestCase):
    """`stackctl list` must not crash on a sync row or live stack without a
    name (found by ty, #4460): None used to reach sorted() next to str."""

    def test_rows_without_a_name_are_skipped(self):
        fake = FakeArcane({})
        fake.syncs_rows = [
            {"id": "s1", "targetType": "swarm_stack", "projectName": "probe"},
            {"id": "s2", "targetType": "swarm_stack"},
        ]
        fake.stacks = lambda: [{"name": "probe", "services": 1}, {"services": 2}]
        out = io.StringIO()
        with (
            mock.patch.object(stackctl, "repo_stacks", return_value={"probe": {}}),
            mock.patch.object(stackctl.module_pins, "stacks", return_value={}),
            redirect_stdout(out),
        ):
            self.assertEqual(stackctl.cmd_list(fake, argparse.Namespace()), 0)
        rows = out.getvalue().splitlines()[1:]
        self.assertEqual([r.split()[0] for r in rows], ["probe"])


class WaitRolloutTest(unittest.TestCase):
    def run_wait(self, before_services, after_services, script=None, **kw):
        api = FakeArcane(before_services)
        before = stackctl.snapshot(api, "probe")
        api.services = after_services
        api.script = script or (lambda f: None)
        clock = Clock()
        with mock.patch.object(stackctl, "log"):
            return stackctl.wait_rollout(api, "probe", before, sleep=clock.sleep, clock=clock, **kw)

    def test_new_stack_settles_when_running(self):
        api = FakeArcane({"a": svc(update=None)})
        clock = Clock()
        with mock.patch.object(stackctl, "log"):
            self.assertEqual(
                stackctl.wait_rollout(api, "probe", {}, sleep=clock.sleep, clock=clock), 0
            )

    def test_completed_update(self):
        old = {"State": "completed", "StartedAt": "t1"}
        rc = self.run_wait(
            {"a": svc(update=old)},
            {"a": svc(version=11, update={"State": "completed", "StartedAt": "t2"})},
        )
        self.assertEqual(rc, stackctl.EXIT_OK)

    def test_old_completed_status_is_not_mistaken_for_the_new_update(self):
        old = {"State": "completed", "StartedAt": "t1"}
        steps = iter(
            [{"State": "completed", "StartedAt": "t1"}] * 2
            + [{"State": "rollback_completed", "StartedAt": "t2"}] * 20
        )

        def script(fake):
            fake.services["a"]["update"] = next(steps)

        rc = self.run_wait(
            {"a": svc(update=old)}, {"a": svc(version=11, update=old)}, script=script, grace=60
        )
        self.assertEqual(rc, stackctl.EXIT_ROLLED_BACK)

    def test_rollback_paused_is_failure(self):
        rc = self.run_wait(
            {"a": svc(update=None)},
            {
                "a": svc(
                    version=11,
                    update={"State": "rollback_paused", "StartedAt": "t2", "Message": "x"},
                )
            },
        )
        self.assertEqual(rc, stackctl.EXIT_FAIL)

    def test_spec_change_without_rolling_update(self):
        # Seen live: a revert to the running spec bumps the version and clears UpdateStatus.
        rc = self.run_wait(
            {"a": svc(update={"State": "rollback_completed", "StartedAt": "t1"})},
            {"a": svc(version=11, update=None)},
            grace=20,
        )
        self.assertEqual(rc, stackctl.EXIT_OK)

    def test_timeout(self):
        rc = self.run_wait(
            {"a": svc()},
            {"a": svc(version=11, running=0, update={"State": "updating", "StartedAt": "t2"})},
            timeout=30,
        )
        self.assertEqual(rc, stackctl.EXIT_FAIL)


class PauseTest(unittest.TestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        patcher = mock.patch.object(stackctl, "STATE_DIR", self.state)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("log",):
            p = mock.patch.object(stackctl, name)
            p.start()
            self.addCleanup(p.stop)
        self.no_cold = lambda host, script: mock.Mock(stdout="", returncode=0)

    def test_default_deny(self):
        with self.assertRaises(stackctl.Abort):
            stackctl.pause_plan(
                [{"name": "a", "mode": "replicated", "labels": {"apiary.pause": "never"}}]
            )
        with self.assertRaises(stackctl.Abort):
            stackctl.pause_plan([{"name": "a", "mode": "replicated", "labels": {}}])
        with self.assertRaises(stackctl.Abort):
            stackctl.pause_plan(
                [{"name": "a", "mode": "global", "labels": {"apiary.pause": "safe"}}]
            )
        with self.assertRaises(stackctl.Abort):
            stackctl.pause_plan([])
        order = stackctl.pause_plan(
            [
                {
                    "name": "b",
                    "mode": "replicated",
                    "labels": {"apiary.pause": "unit", "apiary.pause.order": "2"},
                },
                {
                    "name": "a",
                    "mode": "replicated",
                    "labels": {"apiary.pause": "unit", "apiary.pause.order": "1"},
                },
            ]
        )
        self.assertEqual([s["name"] for s in order], ["a", "b"])

    def test_pause_does_not_accept_a_disappeared_service_as_settled(self):
        entry = {"kind": "service", "stack": "probe", "id": "s1", "name": "probe_web"}
        with self.assertRaisesRegex(stackctl.Abort, "disappeared"):
            stackctl.settle_paused(FakeArcane({}), [entry], quiet=0)

    def fake(self, auto_sync=True, script=None):
        api = FakeArcane(
            {
                "s1": svc(
                    name="probe_web",
                    replicas=2,
                    running=2,
                    labels={"apiary.pause": "safe", "apiary.probe": "tcp:8080"},
                )
            },
            script,
        )
        api.syncs_rows = [
            {
                "id": "sync1",
                "name": "swarm-probe",
                "targetType": "swarm_stack",
                "projectName": "probe",
                "autoSync": auto_sync,
            }
        ]
        return api

    def run_pause(self, api):
        clock = Clock()
        real = stackctl.settle_paused
        with (
            mock.patch.object(
                stackctl, "settle_paused", lambda a, e: real(a, e, sleep=clock.sleep, clock=clock)
            ),
            mock.patch.object(stackctl, "wait_replicas", lambda *a, **k: True),
        ):
            return stackctl.cmd_pause(api, mock.Mock(stacks=["probe"]), runner=self.no_cold)

    def test_pause_gate_and_resume_reverse(self):
        api = self.fake()
        self.assertEqual(self.run_pause(api), 0)
        self.assertEqual(api.services["s1"]["replicas"], 0)
        puts = [c for c in api.calls if c[0] == "PATCH" and "/gitops/syncs/" in c[1]]
        self.assertEqual(puts, [("PATCH", "/agents/{env}/gitops/syncs/sync1", {"autoSync": False})])
        inv = stackctl.read_inventory()
        self.assertEqual([e["kind"] for e in inv], ["gate", "service"])
        self.assertEqual(inv[1]["replicas"], 2)

        api.calls.clear()
        probe = mock.Mock(return_value=mock.Mock(returncode=0, stdout=""))
        rc = stackctl.cmd_resume(
            api, mock.Mock(timeout=5, probe_host="10.8.0.2", probe_via="homeserver"), runner=probe
        )
        self.assertEqual(rc, 0)
        self.assertEqual(api.services["s1"]["replicas"], 2)
        # service first, gate last
        self.assertEqual(
            [(c[0], c[1].split("/")[3]) for c in api.calls],
            [("PATCH", "swarm"), ("PATCH", "gitops")],
        )
        self.assertEqual(api.calls[-1][2], {"autoSync": True})
        self.assertIn("/dev/tcp/10.8.0.2/8080", probe.call_args[0][1])
        self.assertEqual(stackctl.read_inventory(), [])

    def test_pause_reasserts_when_a_sync_restores_replicas(self):
        hits = {"n": 0}

        def sync_lands_late(fake):
            hits["n"] += 1
            if hits["n"] == 3:  # an in-flight sync deploys the file's replicas
                fake.services["s1"]["replicas"] = fake.services["s1"]["running"] = 2

        api = self.fake(auto_sync=False, script=sync_lands_late)
        self.assertEqual(self.run_pause(api), 0)
        scales = [c for c in api.calls if c[0] == "PATCH" and "/swarm/services/" in c[1]]
        self.assertEqual(len(scales), 2)
        self.assertEqual(api.services["s1"]["replicas"], 0)

    def test_refuses_second_pause_cold_run_and_deploy(self):
        api = self.fake()
        self.run_pause(api)
        with self.assertRaises(stackctl.Abort):
            self.run_pause(api)
        with self.assertRaises(stackctl.Abort):
            stackctl.cmd_deploy(api, mock.Mock(stack="probe"))
        (self.state / stackctl.INVENTORY).unlink()

        def busy(host, script):
            return mock.Mock(stdout="123 bash coldrun.sh\n", returncode=0)

        with self.assertRaises(stackctl.Abort):
            stackctl.cmd_pause(api, mock.Mock(stacks=["probe"]), runner=busy)


class ConfigsTest(unittest.TestCase):
    STACK = textwrap.dedent("""
        services: {}
        configs:
          index: {external: true, name: probe_index_v3, x-apiary-file: ./configs/index.html}
          other: {external: true, name: other_v1}
    """).encode()

    def reader(self, files):
        return lambda commit, path: files[path]

    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_push_creates_then_refuses_changed_content(self):
        files = {
            "swarm/stacks/probe/stack.yml": self.STACK,
            "swarm/stacks/probe/configs/index.html": b"v3\n",
        }
        api = FakeArcane({})
        with mock.patch.object(stackctl, "log"):
            out = stackctl.push_configs(
                api, "probe", "swarm/stacks/probe/stack.yml", "abc12345", self.reader(files)
            )
        self.assertEqual(len(api.configs), 1)
        spec = api.configs[0]["spec"]
        self.assertEqual(spec["Name"], "probe_index_v3")
        self.assertEqual(base64.b64decode(spec["Data"]), b"v3\n")
        self.assertEqual(
            spec["Labels"]["apiary.config.sha256"], hashlib.sha256(b"v3\n").hexdigest()
        )
        self.assertEqual(
            (spec["Labels"]["apiary.stack"], spec["Labels"]["apiary.config.version"]),
            ("probe", "3"),
        )
        self.assertIn("created", out[0])
        # same content again: no second create
        stackctl.push_configs(
            api, "probe", "swarm/stacks/probe/stack.yml", "abc12345", self.reader(files)
        )
        self.assertEqual(len(api.configs), 1)
        files["swarm/stacks/probe/configs/index.html"] = b"edited\n"
        with self.assertRaisesRegex(stackctl.Abort, "probe_index_v4"):
            stackctl.push_configs(
                api, "probe", "swarm/stacks/probe/stack.yml", "abc12346", self.reader(files)
            )

    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_existing_config_past_the_first_page_is_found(self):
        """#4921: an unpaged list stops at 20 rows; the 21st config was
        missed and created again (409 from the daemon)."""
        files = {
            "swarm/stacks/probe/stack.yml": self.STACK,
            "swarm/stacks/probe/configs/index.html": b"v3\n",
        }
        api = FakeArcane({})
        api.configs = [{"id": f"o{i}", "spec": {"Name": f"other_{i}_v1"}} for i in range(25)]
        api.configs.append(
            {
                "id": "probe",
                "spec": {
                    "Name": "probe_index_v3",
                    "Labels": {"apiary.config.sha256": hashlib.sha256(b"v3\n").hexdigest()},
                },
            }
        )
        with mock.patch.object(stackctl, "log"):
            out = stackctl.push_configs(
                api, "probe", "swarm/stacks/probe/stack.yml", "abc12345", self.reader(files)
            )
        self.assertEqual(out, ["probe_index_v3 (exists)"])
        self.assertFalse([c for c in api.calls if c[0] == "POST"])

    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_escaping_source_refused(self):
        files = {
            "swarm/stacks/probe/stack.yml": b"configs:\n  c: {external: true, name: c_v1, x-apiary-file: ../../../etc/passwd}\n"
        }
        with self.assertRaises(stackctl.Abort):
            stackctl.stack_configs("swarm/stacks/probe/stack.yml", "abc", self.reader(files))

    def test_prune_keeps_in_use_rollback_target_and_newer(self):
        def cfg(v, stack="probe", base="probe_index"):
            return {
                "id": f"id{v}",
                "spec": {
                    "Name": f"{base}_v{v}",
                    "Labels": {
                        "apiary.stack": stack,
                        "apiary.config.base": base,
                        "apiary.config.version": str(v),
                    },
                },
            }

        configs = (
            [cfg(v) for v in (2, 3, 5, 6, 7)]
            + [cfg(1, stack="other")]
            + [cfg(v, base="unused") for v in (1, 2, 3)]
        )
        doomed = stackctl.prune_plan(configs, "probe", 2, in_use={"probe_index_v5"})
        self.assertEqual(sorted(c["spec"]["Name"] for c in doomed), ["probe_index_v2", "unused_v1"])
        doomed = stackctl.prune_plan(configs, "probe", 3, in_use={"probe_index_v5"})
        self.assertEqual(sorted(c["spec"]["Name"] for c in doomed), [])

    def test_prune_keeps_previous_spec_after_skipped_versions(self):
        api = FakeArcane({"s1": svc(configs=["index_v8"])})
        api.configs = [
            {
                "id": f"id{v}",
                "spec": {
                    "Name": f"index_v{v}",
                    "Labels": {
                        "apiary.stack": "probe",
                        "apiary.config.base": "index",
                        "apiary.config.version": str(v),
                    },
                },
            }
            for v in (2, 3, 5, 6, 7, 8)
        ]
        prior = json.dumps(
            {"TaskTemplate": {"ContainerSpec": {"Configs": [{"ConfigName": "index_v5"}]}}}
        )

        def runner(host, script):
            return mock.Mock(returncode=0, stdout=prior, stderr="")

        with mock.patch.object(stackctl, "log"):
            self.assertEqual(
                stackctl.cmd_prune(api, argparse.Namespace(stack="probe", keep=2), runner=runner), 0
            )
        removed = [path.rsplit("/", 1)[-1] for method, path, _ in api.calls if method == "DELETE"]
        self.assertEqual(removed, ["id2"])
        api.calls.clear()

        def broken(host, script):
            return mock.Mock(returncode=1, stdout="", stderr="manager unavailable")

        with self.assertRaisesRegex(stackctl.Abort, "manager unavailable"):
            stackctl.cmd_prune(api, argparse.Namespace(stack="probe", keep=2), runner=broken)
        self.assertFalse(any(method == "DELETE" for method, _, _ in api.calls))


class SecretTest(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(stackctl, "log")
        p.start()
        self.addCleanup(p.stop)

    def api(self, names=()):
        api = FakeArcane({})
        api.secret_rows = [{"id": n, "spec": {"Name": n}} for n in names]
        orig = api.call

        def call(method, path, body=None, timeout=600):
            if method == "GET" and path.endswith("/swarm/secrets"):
                return {"data": api.secret_rows}
            return orig(method, path, body, timeout)

        api.call = call
        return api

    def stdin(self, data: bytes):
        s = io.TextIOWrapper(io.BytesIO(data))
        s.isatty = lambda: False
        return s

    def test_create_versioned_from_stdin(self):
        api = self.api()
        stackctl.cmd_secret(
            api, argparse.Namespace(action="create", name="tok_v2"), stdin=self.stdin(b"s3cret")
        )
        method, path, body = api.calls[-1]
        self.assertEqual((method, path), ("POST", "/agents/{env}/swarm/secrets"))
        self.assertEqual(base64.b64decode(body["spec"]["Data"]), b"s3cret")
        self.assertEqual(
            body["spec"]["Labels"], {"apiary.secret.base": "tok", "apiary.secret.version": "2"}
        )

    def test_refusals(self):
        with self.assertRaisesRegex(stackctl.Abort, "_vN"):
            stackctl.cmd_secret(
                self.api(), argparse.Namespace(action="create", name="tok"), stdin=self.stdin(b"x")
            )
        with self.assertRaisesRegex(stackctl.Abort, "tok_v3"):
            stackctl.cmd_secret(
                self.api(["tok_v2"]),
                argparse.Namespace(action="create", name="tok_v2"),
                stdin=self.stdin(b"x"),
            )
        with self.assertRaisesRegex(stackctl.Abort, "empty"):
            stackctl.cmd_secret(
                self.api(),
                argparse.Namespace(action="create", name="tok_v1"),
                stdin=self.stdin(b""),
            )


if __name__ == "__main__":
    unittest.main()
