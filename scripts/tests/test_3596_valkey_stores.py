"""Swarm phase 9 leg C (#3596): the valkey/redis stores as homeserver stacks.

Pins what each redeploy relies on: the homeserver pin, dnsrr, a
single stop-first replica, an internal attachable overlay and no published
port (6379 is a decoy port portbridge forwards to 10.8.0.2).
"""

from __future__ import annotations

import shlex
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover - CI installs PyYAML
    HAVE_YAML = False


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


class StoreStackMixin:
    stack_name: str
    service: str

    def setUp(self) -> None:  # noqa: D401 - unittest hook
        self.stack = load(f"swarm/stacks/{self.stack_name}/stack.yml")
        self.svc = self.stack["services"][self.service]
        self.deploy = self.svc["deploy"]

    def test_pinned_single_stop_first_replica(self) -> None:
        d = self.deploy
        self.assertEqual(d["placement"]["constraints"], ["node.hostname == supermicro"])
        self.assertIn(d["replicas"], (0, 1))
        self.assertEqual(d["endpoint_mode"], "dnsrr")
        self.assertEqual(d["update_config"]["order"], "stop-first")
        self.assertEqual(d["rollback_config"]["order"], "stop-first")
        self.assertEqual(d["labels"]["apiary.pause"], self.pause)

    def test_no_port_and_internal_attachable_store_overlay(self) -> None:
        self.assertNotIn("ports", self.svc)
        self.assertEqual(self.svc["networks"], ["store"])
        net = self.stack["networks"]["store"]
        self.assertTrue(net["internal"])
        self.assertTrue(net["attachable"], "the Compose relay attaches to it")
        self.assertIn(
            "encrypted", net["driver_opts"], "#3890: the overlay driver only reads `encrypted`"
        )

    def test_hardened(self) -> None:
        self.assertTrue(self.svc["read_only"])
        self.assertEqual(self.svc["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", self.svc["security_opt"])
        self.assertNotIn("tmpfs", self.svc, "short-syntax tmpfs is dropped by Arcane (#3888)")


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class DashboardSessionsTest(StoreStackMixin, unittest.TestCase):
    stack_name = "dashboard-sessions"
    service = "valkey"
    pause = "never"  # apiary-dashboard is NEVER in honeypot-pause.sh
    # The relay lives in Xore-Inc/apiary-dashboard (compose.honeynet.yml).
    relay_container = "hp-apiary-dashboard-oidc-sessions-relay"

    def test_memory_only_on_a_long_syntax_tmpfs(self) -> None:
        # The server is started by a shell line that hands it the password.
        (line,) = [ln for ln in self.svc["command"][0].splitlines() if ln.startswith("exec ")]
        cmd = shlex.split(line)
        self.assertEqual(cmd[1:3], ["valkey-server", "-"])
        self.assertEqual(cmd[cmd.index("--save") + 1], "")
        self.assertEqual(cmd[cmd.index("--appendonly") + 1], "no")
        self.assertEqual(self.svc["user"], "999:1000")
        (mount,) = self.svc["volumes"]
        self.assertEqual((mount["type"], mount["target"]), ("tmpfs", "/data"))
        # The server's user does not own the mount, as nothing can chown it.
        self.assertEqual(mount["tmpfs"]["mode"], 0o1777)

    def test_old_session_overlay_is_gone(self) -> None:
        self.assertNotIn("session", self.stack["networks"])
        subnet = self.stack["networks"]["store"]["ipam"]["config"][0]["subnet"]
        self.assertEqual(subnet, "10.200.34.0/24")


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class CanarytokensRedisTest(StoreStackMixin, unittest.TestCase):
    stack_name = "canarytokens-redis"
    service = "redis"
    pause = "unit"  # honeypot-canarytokens pauses as a unit
    relay_container = "hp-canarytokens-redis-relay"
    compose_rel = "arcane/home/honeypot-canarytokens/compose.yml"
    relay_service = "canarytokens-redis-relay"
    compose_store = "canarytokens-redis"
    bridge = "canarytokens_net"
    alias = "canarytokens-redis"

    def test_canarytokens_stack_joins_the_store(self) -> None:
        stack = load("swarm/stacks/canarytokens/stack.yml")
        self.assertEqual(
            stack["networks"]["redis_store"],
            {"external": True, "name": "canarytokens-redis_store"},
        )
        for name in ("frontend", "switchboard", "http-router"):
            self.assertIn("redis_store", stack["services"][name]["networks"], name)
        self.assertNotIn("redis_store", stack["services"]["adapter"]["networks"])
        env = stack["services"]["http-router"]["environment"]
        self.assertEqual(env["REDIS_ADDR"], "canarytokens-redis_redis:6379")
        # Every webhook name an issued token can carry must resolve.
        aliases = stack["services"]["adapter"]["networks"]["canary"]["aliases"]
        self.assertEqual(set(aliases), {"canarytokens-adapter", "canarytokens-adapter.internal"})


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class TannerRedisTest(StoreStackMixin, unittest.TestCase):
    stack_name = "tanner-redis"
    service = "redis"
    pause = "never"  # the tanner group is NEVER in honeypot-pause.sh
    relay_container = "hp-tanner-redis-relay"
    compose_rel = "arcane/home/honeypot-tanner/compose.yml"
    relay_service = "tanner_redis_relay"
    compose_store = "tanner_redis"
    bridge = "tanner_local"
    alias = "tanner_redis"

    def test_same_base_image_and_redis_conf_as_flags(self) -> None:
        dockerfile = (ROOT / "arcane/home/honeypot-tanner/tanner/redis/Dockerfile").read_text()
        (base,) = [ln.split()[1] for ln in dockerfile.splitlines() if ln.startswith("FROM ")]
        self.assertEqual(self.svc["image"], base)
        self.assertEqual(self.svc["user"], "redis")
        conf = {}
        for line in (
            (ROOT / "arcane/home/honeypot-tanner/tanner/redis/redis.conf").read_text().splitlines()
        ):
            line = line.strip()
            if line and not line.startswith("#"):
                key, _, value = line.partition(" ")
                conf[key] = value.strip().strip('"')
        cmd = self.svc["command"]
        self.assertEqual(cmd[0], "redis-server")
        flags = dict(zip([c[2:] for c in cmd[1::2]], cmd[2::2], strict=False))
        self.assertEqual(flags, conf)

    def test_ephemeral_no_volume(self) -> None:
        self.assertNotIn("volumes", self.svc)
        self.assertNotIn("volumes", self.stack)

    def test_consumers_keep_the_name(self) -> None:
        cfg = yaml.safe_load(
            (ROOT / "arcane/home/honeypot-tanner/tanner/tanner/config.yaml").read_text()
        )
        self.assertEqual(cfg["REDIS"]["host"], self.alias)

    # #4838 (#3587 phase F): the tanner group runs as the `tanner` stack and
    # joins `store` itself; the store answers there as `tanner_redis`.
    def test_no_port_and_internal_attachable_store_overlay(self) -> None:
        self.assertNotIn("ports", self.svc)
        self.assertEqual(self.svc["networks"], {"store": {"aliases": [self.alias]}})
        net = self.stack["networks"]["store"]
        self.assertTrue(net["internal"])
        self.assertIn("encrypted", net["driver_opts"])

    def test_tanner_stack_joins_the_store(self) -> None:
        tanner = load("swarm/stacks/tanner/stack.yml")
        self.assertEqual(
            tanner["networks"]["redis_store"], {"external": True, "name": "tanner-redis_store"}
        )
        for name in ("tanner", "tanner_api", "tanner_web"):
            self.assertIn("redis_store", tanner["services"][name]["networks"], name)
        self.assertNotIn("redis_store", tanner["services"]["tanner_phpox"]["networks"])


if __name__ == "__main__":
    unittest.main()
