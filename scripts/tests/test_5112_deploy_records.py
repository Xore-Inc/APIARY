"""#5399, #5112, #5533, #5598, #5469: stackctl knows which version it deployed, and goes back to it.

The stand-in for Arcane below reads real git repositories and keeps services the way the
swarm does: one earlier version of each. ops/swarm/test-stackctl-swarm.py runs the same story
against a real Arcane and a real swarm.
"""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ops/swarm"), str(ROOT / "scripts")]
import apiary_modules  # noqa: E402
import deploy_records  # noqa: E402
import module_pins  # noqa: E402
import stackctl  # noqa: E402

A, B, C = (f"ghcr.io/example/web@sha256:{ch * 64}" for ch in "abc")


def stack(
    image: str, page: int = 1, extra: str = "", env: str = "x", command: str = "serve"
) -> str:
    return f"""
services:
  web:
    image: {image}
    command: [{command}]
    environment: {{MODE: {env}}}
    configs: [{{source: page, target: /page}}]
    secrets: [token]
{extra}
configs:
  page: {{external: true, name: probe_page_v{page}, x-apiary-file: ./configs/page.txt}}
secrets:
  token: {{external: true, name: probe_token_v1}}
"""


RELAY = f"  relay: {{image: {A}}}\n"


class Repo:
    """A repository with an origin, as an admin machine has it."""

    def __init__(self, tmp: Path, name: str, path: str = "swarm/stacks/probe/stack.yml"):
        self.origin, self.root, self.path = tmp / f"{name}-origin.git", tmp / name, path
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.origin], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", self.root], check=True)
        self.git("remote", "add", "origin", str(self.origin))

    def git(self, *args: str) -> str:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        command = ["git", "-C", str(self.root), *who, *args]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, text: str, page: str = "one") -> str:
        file = self.root / self.path
        (file.parent / "configs").mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        (file.parent / "configs/page.txt").write_text(page)
        self.git("add", ".")
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        self.git("push", "-q", "origin", "main")
        return self.git("rev-parse", "HEAD")

    def mark(self, commit: str, at: str | None = None) -> None:
        self.git("push", "-q", "-f", "origin", f"{at or commit}:refs/heads/approved/{commit}")


class Swarm:
    """Arcane in front of a swarm. `before_sync` runs between the question and Arcane's clone."""

    def __init__(self, repos: dict[str, Repo]):
        self.repos = repos
        self.services: dict[str, dict] = {}
        self.configs: list[dict] = []
        self.secrets = [{"id": "s1", "spec": {"Name": "probe_token_v1"}}]
        self.rows: list[dict] = []
        self.calls: list[tuple] = []
        self.clock = self.ids = 0
        self.before_sync = self.after_change = lambda: None
        self.failing: set[str] = set()  # images whose tasks never get healthy
        self.hidden: set[str] = set()  # services the list leaves out

    # what the client offers
    def syncs(self):
        return copy.deepcopy(self.rows)

    def repositories(self):
        return [{"id": name, "name": name} for name in self.repos]

    def paged(self, path):
        kind = path.rsplit("/", 1)[-1]
        return copy.deepcopy({"configs": self.configs, "secrets": self.secrets}[kind])

    def stack_services(self, name):
        return [
            {
                "id": sid,
                "name": s["spec"]["Name"],
                "mode": "replicated",
                "replicas": s["spec"]["Mode"]["Replicated"]["Replicas"],
                "runningReplicas": s["spec"]["Mode"]["Replicated"]["Replicas"],
            }
            for sid, s in self.services.items()
            if s["spec"]["Name"].startswith(f"{name}_") and s["spec"]["Name"] not in self.hidden
        ]

    def service(self, sid):
        s = self.services[sid]
        return copy.deepcopy(
            {"version": {"Index": s["index"]}, "updateStatus": s["update"], "spec": s["spec"]}
        )

    def call(self, method, path, body=None, timeout=600):
        self.calls.append((method, path, body))
        tail = path.removeprefix("/agents/{env}/")
        if method == "GET" and tail.endswith("/source"):
            raise stackctl.NotFound("no source")
        if method == "POST" and tail == "gitops/syncs":
            self.rows.append({**body, "id": f"sync{len(self.rows)}"})
            return {"data": self.sync(self.rows[-1])}
        if method == "PATCH" and tail.startswith("gitops/syncs/"):
            next(r for r in self.rows if tail.endswith(r["id"])).update(body)
            return {}
        if method == "POST" and tail.endswith("?action=sync"):
            row = next(r for r in self.rows if f"/{r['id']}?" in tail)
            self.before_sync()
            self.sync(row)
            return {"data": {"success": True, "message": "synced"}}
        if method == "POST" and tail == "swarm/stacks":
            self.deploy(body["name"], body["composeContent"])
            return {"data": {"name": body["name"]}}
        if method == "POST" and tail == "swarm/configs":
            if any(c["spec"]["Name"] == body["spec"]["Name"] for c in self.configs):
                raise stackctl.Abort("409: the name is taken")
            self.configs.append({"id": self.new_id("c"), "spec": body["spec"]})
            return {}
        if method == "DELETE" and tail.startswith("swarm/configs/"):
            self.configs = [c for c in self.configs if not tail.endswith(c["id"])]
            return {}
        if method == "POST" and tail.endswith("?action=rollback"):
            sid = tail.split("/")[-1].partition("?")[0]
            s = self.services[sid]
            self.change(sid, s["earlier"], "rollback_completed")
            self.after_change()
            return {}
        raise AssertionError((method, path))

    # the inside
    def new_id(self, kind):
        self.ids += 1
        return f"{kind}{self.ids}"

    def sync(self, row):
        repo = self.repos[row["repositoryId"]]
        git = ["git", "-C", str(repo.origin)]
        ref = f"refs/heads/{row['branch']}"
        commit = subprocess.run(
            [*git, "rev-parse", ref], check=True, capture_output=True, text=True
        )
        row["lastSyncCommit"] = commit.stdout.strip()
        where = f"{row['lastSyncCommit']}:{row['composePath']}"
        text = subprocess.run([*git, "show", where], check=True, capture_output=True, text=True)
        self.clock += 1
        row |= {"lastSyncAt": str(self.clock), "lastSyncStatus": "success"}
        self.deploy(row["projectName"], text.stdout)
        return row

    def deploy(self, name, text):
        doc = yaml.safe_load(text)
        ids = {s["spec"]["Name"]: sid for sid, s in self.services.items()}
        known = {c["spec"]["Name"]: c["id"] for c in self.configs}
        wanted = {}
        for key, svc in doc["services"].items():
            configs = [doc["configs"][c["source"]]["name"] for c in svc.get("configs", [])]
            secrets = [doc["secrets"][s]["name"] for s in svc.get("secrets", [])]
            for c in configs:
                if c not in known:
                    raise stackctl.Abort(f"external config {c} is unavailable")
            wanted[f"{name}_{key}"] = {
                "Name": f"{name}_{key}",
                "Mode": {"Replicated": {"Replicas": 1}},
                "TaskTemplate": {
                    "ForceUpdate": 0,
                    "ContainerSpec": {
                        "Image": svc["image"],
                        "Args": svc.get("command", []),
                        "Env": [f"{k}={v}" for k, v in (svc.get("environment") or {}).items()],
                        "Configs": [{"ConfigName": c, "ConfigID": known[c]} for c in configs],
                        "Secrets": [{"SecretName": s, "SecretID": "s1"} for s in secrets],
                    },
                },
            }
        for service, spec in wanted.items():
            if service not in ids:
                sid = self.new_id("svc")
                self.services[sid] = {"spec": spec, "earlier": None, "index": 1, "update": {}}
            elif spec["TaskTemplate"]["ContainerSpec"]["Image"] in self.failing:
                self.change(ids[service], self.services[ids[service]]["spec"], "rollback_completed")
            else:
                self.change(ids[service], spec, "completed")
        for service, sid in ids.items():
            if service.startswith(f"{name}_") and service not in wanted:
                del self.services[sid]
        self.after_change()

    def change(self, sid, spec, state):
        s = self.services[sid]
        self.clock += 1
        s |= {
            "earlier": s["spec"],
            "spec": copy.deepcopy(spec),
            "index": s["index"] + 1,
            "update": {"State": state, "StartedAt": str(self.clock)},
        }

    def docker(self, host, command):
        """`docker service inspect` on the manager."""
        s = self.services[command.split()[-1]]
        now = copy.deepcopy(s["spec"])  # Docker shows its defaults here, and only here
        now["TaskTemplate"]["RestartPolicy"] = dict(deploy_records.RESTART)
        now["TaskTemplate"]["ContainerSpec"] |= {"DNSConfig": {}, "StopGracePeriod": 10**10}
        now["RollbackConfig"] = dict(deploy_records.STEPS)
        out = json.dumps({"now": now, "before": s["earlier"]})
        return subprocess.CompletedProcess(command, 0, out, "")

    def image(self, name="probe_web"):
        s = next(s for s in self.services.values() if s["spec"]["Name"] == name)
        return s["spec"]["TaskTemplate"]["ContainerSpec"]["Image"]

    def changes(self):
        """Calls that touch a service."""
        return [c for c in self.calls if c[0] != "GET" and "/swarm/configs" not in c[1]]


@unittest.skipUnless(yaml, "PyYAML missing")
class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.home = Repo(self.tmp, "apiary")
        self.swarm = Swarm({"apiary": self.home})
        self.now = 0.0
        real_wait = stackctl.wait_rollout
        self.said: list[str] = []

        def sleep(seconds):
            self.now += seconds

        def wait(*args, **kw):
            return real_wait(*args, **{**kw, "sleep": sleep, "clock": lambda: self.now})

        for target, name, value in (
            (stackctl, "REPO_ROOT", self.home.root),
            (stackctl, "STATE_DIR", self.tmp / "state"),
            (stackctl, "wait_rollout", wait),
            (stackctl, "log", self.said.append),
            (module_pins, "CACHE", self.tmp / "cache"),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_ctl(self, *argv: str) -> int:
        args = stackctl.build_parser().parse_args(argv)
        kw = {"runner": self.swarm.docker} if argv[0] == "rollback" else {}
        self.out = StringIO()
        with redirect_stdout(self.out):
            return stackctl.COMMANDS[argv[0]](self.swarm, args, **kw)

    def records(self, name="probe"):
        return stackctl.records_of(self.swarm, name)

    def deploy(self, text, page="one") -> str:
        commit = self.home.commit(text, page)
        command = (
            ("deploy", "probe") if self.swarm.rows else ("ensure", "probe", "--follow", "newest")
        )
        self.assertEqual(self.run_ctl(*command), 0, self.said)
        return commit

    def refused(self, needle: str, *argv: str) -> None:
        before = copy.deepcopy(self.swarm.services)
        with self.assertRaisesRegex(stackctl.Abort, needle):
            self.run_ctl(*argv)
        self.assertEqual(self.swarm.services, before, "a refused command changes no service")


class RecordTest(Case):
    def test_a_deploy_says_what_was_wanted_and_what_runs(self):
        commit = self.deploy(stack(A))
        (record,) = self.records()
        self.assertEqual((record["wanted"], record["observed"]), (commit, commit))
        self.assertEqual((record["action"], record["result"]), ("ensure", "ok"))
        self.assertEqual(record["follows"], "newest")
        self.assertEqual(record["account"], stackctl.account())
        self.assertEqual(record["services"]["probe_web"]["image"], A)
        self.assertEqual(record["secrets"], ["probe_token_v1"])
        self.assertEqual(list(record["configs"]), ["probe_page_v1"])

    def test_no_environment_value_gets_into_a_record(self):
        self.deploy(stack(A, env="do-not-keep-me"))
        stored = [base64.b64decode(c["spec"]["Data"]).decode() for c in self.swarm.configs]
        self.assertFalse([t for t in stored if "do-not-keep-me" in t])
        self.assertTrue([t for t in stored if '"schema":1' in t])

    def test_a_value_that_differs_is_named_but_not_shown(self):
        self.deploy(stack(A))
        self.home.commit(stack(B, env="wanted-value"))

        real = self.swarm.deploy

        def deploy(name, text):
            real(name, text)
            for service in self.swarm.services.values():
                service["spec"]["Labels"] = {"note": "running-value"}
                container = service["spec"]["TaskTemplate"]["ContainerSpec"]
                container["Env"] = ["MODE=running-value"]
                container["Args"] = ["--key=running-value"]

        with mock.patch.object(self.swarm, "deploy", deploy):
            self.assertEqual(self.run_ctl("deploy", "probe"), 1)
        last = self.records()[-1]
        self.assertIn("MODE", last["why"])
        for text in (json.dumps(last), " ".join(self.said), self.out.getvalue()):
            self.assertNotIn("running-value", text)
            self.assertNotIn("wanted-value", text)

    def test_a_push_between_preparation_and_sync_is_never_a_good_version(self):
        self.deploy(stack(A))
        self.home.commit(stack(B))
        self.swarm.before_sync = lambda: self.home.commit(stack(C))
        self.assertEqual(self.run_ctl("deploy", "probe"), 1)
        last = self.records()[-1]
        self.assertEqual((last["result"], last["restorable"]), ("failed", False))
        self.assertNotEqual(last["wanted"], last["observed"])

    def test_a_service_that_did_not_come_fails_the_deploy(self):
        self.deploy(stack(A))
        self.home.commit(stack(B, extra=RELAY))
        self.swarm.hidden = {"probe_relay"}
        self.assertEqual(self.run_ctl("deploy", "probe"), 1)
        self.assertIn("service probe_relay is missing", " ".join(self.said))

    def test_what_an_older_tool_deployed_gets_a_record_first(self):
        first = self.deploy(stack(A))
        self.swarm.configs = [c for c in self.swarm.configs if "deploy" not in c["spec"]["Name"]]
        self.deploy(stack(B))
        found, new = self.records()
        self.assertEqual((found["action"], found["observed"]), ("found", first))
        self.assertEqual(new["action"], "deploy")
        self.assertEqual(self.run_ctl("rollback", "probe"), 0)
        self.assertEqual(self.swarm.image(), A)

    def test_something_else_than_git_says_is_not_recorded_as_a_version(self):
        self.deploy(stack(A))
        self.swarm.configs = [c for c in self.swarm.configs if "deploy" not in c["spec"]["Name"]]
        (service,) = self.swarm.services.values()
        service["spec"]["TaskTemplate"]["ContainerSpec"]["Image"] = C
        self.deploy(stack(B))
        self.assertEqual([r["action"] for r in self.records()], ["deploy"])
        self.assertIn("cannot be recorded", " ".join(self.said))

    def test_an_interrupted_run_leaves_a_record(self):
        self.deploy(stack(A))
        self.home.commit(stack(B))
        self.swarm.after_change = mock.Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            self.run_ctl("deploy", "probe")
        self.assertEqual(self.records()[-1]["result"], "interrupted")

    def test_a_record_that_cannot_be_kept_is_a_failure(self):
        self.home.commit(stack(A))
        with mock.patch.object(stackctl.Deployment, "save", side_effect=stackctl.Abort("full")):
            self.assertEqual(self.run_ctl("ensure", "probe", "--follow", "newest"), 1)
        self.assertIn("NOT kept", " ".join(self.said))

    def test_old_records_go_but_the_last_good_versions_stay(self):
        rows = [
            {
                "number": n,
                "restorable": n <= 4,
                "manifest_sha256": str(n),
                "configs": {},
                "services": {},
            }
            for n in range(1, 31)
        ]
        gone = {r["number"] for r in deploy_records.outdated(rows)}
        self.assertEqual(gone, {1, *range(5, 21)})


class RollbackTest(Case):
    def test_same_image_other_config(self):
        old = self.deploy(stack(A, page=1), page="one")
        self.deploy(stack(A, page=2), page="two")
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        record = self.records()[-1]
        self.assertEqual((record["observed"], record["restores"]), (old, 1))
        self.assertEqual(record["services"]["probe_web"]["configs"], ["probe_page_v1"])
        self.assertEqual(record["services"], self.records()[0]["services"])
        self.assertEqual(record["manifest_sha256"], self.records()[0]["manifest_sha256"])

    def test_a_pruned_config_comes_back_from_git(self):
        self.deploy(stack(A, page=1), page="one")
        self.deploy(stack(B, page=2), page="two")
        self.swarm.configs = [c for c in self.swarm.configs if c["spec"]["Name"] != "probe_page_v1"]
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        page = next(c for c in self.swarm.configs if c["spec"]["Name"] == "probe_page_v1")
        self.assertEqual(base64.b64decode(page["spec"]["Data"]), b"one")

    def test_only_the_command_changed(self):
        self.deploy(stack(A, command="old"))
        self.deploy(stack(A, command="new"))
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        (service,) = self.swarm.services.values()
        self.assertEqual(service["spec"]["TaskTemplate"]["ContainerSpec"]["Args"], ["old"])

    def test_services_come_and_go_with_the_version(self):
        self.deploy(stack(A, extra=RELAY))
        self.deploy(stack(B))
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        self.assertEqual(self.swarm.image("probe_relay"), A)
        self.assertEqual(self.run_ctl("rollback", "probe", "--to", "2"), 0, self.said)
        self.assertEqual(len(self.swarm.services), 1)

    def test_the_next_rollback_goes_further_back_and_not_forward(self):
        for image in (A, B, C):
            self.deploy(stack(image))
        self.assertEqual(self.run_ctl("rollback", "probe"), 0)
        self.assertEqual(self.swarm.image(), B)
        self.assertEqual(self.run_ctl("rollback", "probe"), 0)
        self.assertEqual(self.swarm.image(), A)
        self.refused("no older good version", "rollback", "probe")

    def test_after_the_swarm_went_back_by_itself_nothing_is_guessed(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        self.home.commit(stack(C))
        self.swarm.failing = {C}
        self.assertEqual(self.run_ctl("deploy", "probe"), 3)
        self.assertFalse(self.records()[-1]["restorable"])
        self.refused("already left the version of record 2 running", "rollback", "probe")
        self.deploy(stack(A, page=2), page="two")
        self.assertNotIn("cannot be recorded", " ".join(self.said))
        self.assertEqual(self.run_ctl("rollback", "probe"), 0)
        self.assertEqual(self.swarm.image(), B, "what ran before the last deploy")

    def test_a_half_done_version_goes_back_to_the_last_good_one(self):
        self.deploy(stack(A))
        self.home.commit(stack(B, extra=RELAY))
        self.swarm.hidden = {"probe_relay"}
        self.run_ctl("deploy", "probe")
        self.swarm.hidden = set()
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        self.assertEqual((self.swarm.image(), len(self.swarm.services)), (A, 1))

    def test_what_is_missing_is_named_and_nothing_changes(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        self.swarm.secrets = []
        self.refused("the secret probe_token_v1 is gone.*Nothing was changed", "rollback", "probe")

    def test_a_config_with_other_bytes_is_refused_whatever_its_label_says(self):
        self.deploy(stack(A, page=1), page="one")
        self.deploy(stack(B, page=2), page="two")
        page = next(c for c in self.swarm.configs if c["spec"]["Name"] == "probe_page_v1")
        page["spec"]["Data"] = base64.b64encode(b"other").decode()
        self.refused("probe_page_v1 has other content", "rollback", "probe")

    def test_a_record_of_another_format_is_refused(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        row = {"stack": "probe", "number": 3}
        spec = deploy_records.config_spec(row)
        spec["Data"] = base64.b64encode(json.dumps({"schema": 9, **row}).encode()).decode()
        self.swarm.configs.append({"id": "x", "spec": spec})
        self.refused("record 3 cannot be read: its format is 9", "rollback", "probe")
        self.assertEqual(self.run_ctl("history", "probe"), 0)
        self.assertIn("cannot be read", self.out.getvalue())

    def test_a_record_cannot_send_git_elsewhere(self):
        self.deploy(stack(A))
        good = json.loads(base64.b64decode(self.swarm.configs[-1]["spec"]["Data"]))
        for field, value in (
            ("repository", "../../etc"),
            ("path", "../outside.yml"),
            ("path", "--output=x"),
            ("observed", "main"),
            ("stack", "other"),
        ):
            config = {"spec": deploy_records.config_spec(good)}
            doc = {**good, field: value}
            config["spec"]["Data"] = base64.b64encode(json.dumps(doc).encode()).decode()
            self.assertIn("unreadable", deploy_records.parse(config), field)

    def test_a_service_that_never_answers_fails(self):
        self.deploy(stack(A, extra=RELAY))
        self.deploy(stack(B, extra=RELAY))

        def lose():
            self.swarm.hidden = {"probe_web"}

        self.swarm.after_change = lose
        self.assertEqual(self.run_ctl("rollback", "probe", "--timeout", "30"), 1)
        self.assertIn("probe_web=missing", " ".join(self.said))
        self.assertFalse(self.records()[-1]["restorable"])

    def test_it_needs_no_origin(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        self.home.git("remote", "set-url", "origin", "/nowhere/x.git")
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        self.assertEqual(self.swarm.image(), A)

    def test_dry_run_changes_nothing(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        calls = len(self.swarm.changes())
        self.assertEqual(self.run_ctl("rollback", "probe", "--dry-run"), 0)
        self.assertEqual(len(self.swarm.changes()), calls)
        self.assertIn("going back to record 1", " ".join(self.said))

    def test_a_paused_stack_stays_paused(self):
        self.deploy(stack(A))
        self.deploy(stack(B))
        with mock.patch.object(stackctl, "read_inventory", return_value=[{"stack": "probe"}]):
            self.refused("paused", "rollback", "probe")

    def test_status_and_repair_go_by_what_was_put_back(self):
        old = self.deploy(stack(A))
        new = self.deploy(stack(B))
        self.assertEqual(self.run_ctl("rollback", "probe"), 0)
        (sync,) = self.swarm.syncs()
        self.assertEqual(sync["lastSyncCommit"], new)
        self.assertEqual(stackctl.deployed_source(self.swarm, sync)[0], old)
        self.assertEqual(self.run_ctl("status", "probe"), 0)
        self.assertRegex(self.out.getvalue(), rf"running +{old[:12]} +record 3, rollback by")


class ServiceRollbackTest(Case):
    """-s, and every stack that no record describes yet."""

    def both(self):
        self.deploy(stack(A, extra=RELAY))
        self.deploy(stack(B, extra=RELAY.replace(A, C)))

    def asked(self):
        return [c[1] for c in self.swarm.calls if c[1].endswith("?action=rollback")]

    def test_one_missing_name_stops_everything(self):
        self.both()
        self.refused(
            "no service probe_gone", "rollback", "probe", "-s", "probe_web", "-s", "probe_gone"
        )
        self.assertEqual(self.asked(), [])

    def test_a_name_given_twice_goes_back_once(self):
        self.both()
        self.assertEqual(
            self.run_ctl("rollback", "probe", "-s", "probe_web", "-s", "probe_web"), 0, self.said
        )
        self.assertEqual(len(self.asked()), 1)
        self.assertEqual((self.swarm.image(), self.swarm.image("probe_relay")), (A, C))
        self.assertFalse(self.records()[-1]["restorable"])
        self.refused("no recorded version. Name the record", "rollback", "probe")

    def test_after_single_services_went_back_to_a_recorded_version(self):
        for image in (A, B, C):
            self.deploy(stack(image))
        self.assertEqual(self.run_ctl("rollback", "probe", "-s", "probe_web"), 0, self.said)
        self.assertEqual(self.records()[-1]["restores"], 2)
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        self.assertEqual(self.swarm.image(), A, "not forward to the version that was left")

    def test_two_names_and_no_name(self):
        self.both()
        names = ("-s", "probe_web", "-s", "probe_relay")
        self.assertEqual(self.run_ctl("rollback", "probe", *names), 0, self.said)
        self.assertEqual(len(self.asked()), 2)
        self.assertEqual(self.run_ctl("rollback", "probe", "--previous-spec"), 0, self.said)
        self.assertEqual(len(self.asked()), 4)

    def test_a_stack_without_a_record_goes_back_to_what_the_swarm_keeps(self):
        self.both()
        self.swarm.configs = [c for c in self.swarm.configs if "deploy" not in c["spec"]["Name"]]
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, self.said)
        self.assertEqual((self.swarm.image(), self.swarm.image("probe_relay")), (A, A))
        self.assertIn(f"probe_web: {B} -> {A}", self.said)

    def test_a_second_deploy_leaves_nothing_to_go_back_to(self):
        self.both()
        self.assertEqual(self.run_ctl("deploy", "probe"), 0)
        self.refused("is the same as now", "rollback", "probe", "-s", "probe_web")
        self.refused("keeps no other version", "rollback", "probe", "--previous-spec")
        self.assertEqual(self.run_ctl("rollback", "probe"), 0, "the record still knows it")
        self.assertEqual(self.swarm.image(), A)

    def test_a_pause_is_no_version(self):
        self.both()
        sid = next(iter(self.swarm.services))
        off = copy.deepcopy(self.swarm.services[sid]["spec"])
        off["Mode"]["Replicated"]["Replicas"] = 0
        off["TaskTemplate"]["ContainerSpec"]["Image"] = C
        self.swarm.services[sid]["earlier"] = off
        self.refused("0 replicas", "rollback", "probe", "-s", "probe_web")

    def test_a_config_the_earlier_version_needs_is_gone(self):
        self.deploy(stack(A, page=1), page="one")
        self.deploy(stack(B, page=2), page="two")
        self.swarm.configs = [c for c in self.swarm.configs if c["spec"]["Name"] != "probe_page_v1"]
        self.refused(
            "the config probe_page_v1, which is gone", "rollback", "probe", "-s", "probe_web"
        )

    def test_the_wait_needs_a_result_for_each_service(self):
        self.both()

        def lose():
            self.swarm.hidden = {"probe_web"}

        self.swarm.after_change = lose
        code = self.run_ctl("rollback", "probe", "-s", "probe_web", "--timeout", "30")
        self.assertEqual(code, 1, "probe_relay is healthy, but nobody asked for it")
        self.assertIn("probe_web=missing", " ".join(self.said))

    def test_a_late_answer_is_fine_and_another_id_is_not(self):
        self.both()
        before = stackctl.snapshot(self.swarm, "probe")
        sid = next(i for i, s in before.items() if s["name"] == "probe_web")
        polls = []
        real = self.swarm.stack_services

        def late(name):
            polls.append(name)
            self.swarm.hidden = {"probe_web"} if len(polls) < 4 else set()
            return real(name)

        with mock.patch.object(self.swarm, "stack_services", late):
            args = (self.swarm, "probe", before)
            self.assertEqual(stackctl.wait_rollout(*args, required={"probe_web": sid}), 0)
        self.assertEqual(
            stackctl.wait_rollout(*args, timeout=30, required={"probe_web": "other"}), 1
        )


class FollowTest(Case):
    """#5399: newest for a running installation, exactly the approved commit for a new one."""

    def setUp(self):
        super().setUp()
        self.module = Repo(self.tmp, "apiary-probe", "addons/a/stack.yml")
        text = stack(A).replace("probe_", "modstack_")
        self.approved = self.module.commit(text)
        self.newest = self.module.commit(text.replace(A, B))
        self.swarm.repos["apiary-probe"] = self.module
        cached = self.tmp / "cache/apiary-probe.git"
        cached.parent.mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", self.module.origin, cached], check=True)
        folder = self.home.root / "modules"
        folder.mkdir()
        doc = {"stacks": [{"name": "modstack", "path": self.module.path}]}
        (folder / "apiary-probe.json").write_text(json.dumps(doc))
        self.lock(self.approved)
        self.swarm.secrets.append({"id": "s1", "spec": {"Name": "modstack_token_v1"}})

    def lock(self, commit):
        pin = {"apiary-probe": {"commit": commit, "sha256": "x"}}
        (self.home.root / "modules/lock.json").write_text(json.dumps(pin))

    def test_a_new_installation_gets_the_approved_commit(self):
        self.module.mark(self.approved)
        self.assertEqual(self.run_ctl("ensure", "modstack"), 0, self.said)
        self.assertEqual(self.swarm.rows[0]["branch"], f"approved/{self.approved}")
        self.assertEqual(self.swarm.image("modstack_web"), A)
        self.module.commit(stack(C).replace("probe_", "modstack_"))
        self.assertEqual(self.run_ctl("deploy", "modstack"), 0, self.said)
        self.assertEqual(self.swarm.image("modstack_web"), A, "a week later it is the same")
        self.assertEqual({r["follows"] for r in self.records("modstack")}, {"approved"})

    def test_the_approved_commit_moves_only_with_the_lock(self):
        self.module.mark(self.approved)
        self.run_ctl("ensure", "modstack")
        self.module.mark(self.newest)
        self.lock(self.newest)
        self.assertEqual(self.run_ctl("ensure", "modstack"), 0)
        self.assertEqual(self.swarm.image("modstack_web"), A, "ensure only points the sync there")
        self.assertEqual(self.run_ctl("deploy", "modstack"), 0)
        self.assertEqual(self.swarm.image("modstack_web"), B)

    def test_without_a_mark_or_with_a_moved_one_nothing_happens(self):
        with self.assertRaisesRegex(stackctl.Abort, "only a release has these marks"):
            self.run_ctl("ensure", "modstack")
        self.module.mark(self.approved, at=self.newest)
        with self.assertRaisesRegex(stackctl.Abort, "was moved"):
            self.run_ctl("ensure", "modstack")
        self.assertEqual([c for c in self.swarm.calls if c[0] != "GET"], [])

    def test_a_mark_that_moves_later_stops_the_deploy_before_any_config(self):
        self.module.mark(self.approved)
        self.run_ctl("ensure", "modstack")
        self.module.mark(self.approved, at=self.newest)
        calls = len(self.swarm.calls)
        with self.assertRaisesRegex(stackctl.Abort, "was moved"):
            self.run_ctl("deploy", "modstack")
        self.assertEqual([c for c in self.swarm.calls[calls:] if c[0] != "GET"], [])

    def test_marks_are_set_once_and_only_for_merged_commits(self):
        own = self.home.commit(stack(A))
        found = apiary_modules.marks(self.home.root, push=False)
        self.assertEqual(len([f for f in found if "is missing" in f]), 2, found)
        with redirect_stdout(StringIO()):
            self.assertEqual(apiary_modules.marks(self.home.root, push=True), [])
            self.assertEqual(apiary_modules.marks(self.home.root, push=False), [])
        for repo, commit in ((self.home, own), (self.module, self.approved)):
            head = module_pins.branch_head(repo.root, f"approved/{commit}")
            self.assertEqual(head, commit)
        self.module.mark(self.approved, at=self.newest)
        self.home.git("commit", "-q", "--allow-empty", "-m", "not merged")
        found = " ".join(apiary_modules.marks(self.home.root, push=True))
        self.assertIn("is not on main", found)
        self.assertIn("was moved", found)

    def test_our_installation_keeps_the_newest(self):
        self.deploy(stack(A))
        self.assertEqual(self.run_ctl("ensure", "modstack"), 0, self.said)
        self.assertEqual(self.swarm.rows[1]["branch"], "main")
        self.assertEqual(self.swarm.image("modstack_web"), B)
        self.assertEqual(self.run_ctl("ensure"), 0)
        self.assertEqual({r["branch"] for r in self.swarm.rows}, {"main"}, "nothing is repointed")
        self.run_ctl("status", "modstack")
        self.assertRegex(self.out.getvalue(), r"approved +\w{12} +running has newer stack files")

    def test_a_mixed_installation_has_to_say_it(self):
        self.module.mark(self.approved)
        self.deploy(stack(A))
        self.assertEqual(self.run_ctl("ensure", "modstack", "--follow", "approved"), 0, self.said)
        syncs = self.swarm.syncs()
        with self.assertRaisesRegex(stackctl.Abort, "--follow"):
            stackctl.choose_branch("another", "apiary", syncs, None)
        self.assertEqual(stackctl.choose_branch("probe", "apiary", syncs, None), "main")


class WholeListTest(unittest.TestCase):
    def test_a_list_is_read_whole_or_not_used(self):
        api, rows = stackctl.Arcane.__new__(stackctl.Arcane), [{"id": str(i)} for i in range(250)]
        paths, limit = [], None

        def call(_method, path, *_):
            paths.append(path)
            page = rows[:limit]
            more = len(page) < len(rows)
            return {"data": page, "pagination": {"totalItems": len(rows), "hasNextPage": more}}

        api.call = call
        self.assertEqual(api.paged("/x"), rows)
        self.assertEqual(paths, ["/x?limit=-1&includeTotal=true"], "one request, so no gap")
        limit = 100
        with self.assertRaisesRegex(stackctl.Abort, "not all of them"):
            api.paged("/x")


class GitMessageTest(Case):
    """#5469: git's own message on one line, without access data, and no traceback."""

    def abort(self, *argv: str) -> str:
        said = []
        with (
            mock.patch.object(stackctl, "KEY_FILE", self.tmp / "key"),
            mock.patch.object(stackctl, "Arcane", lambda *a: self.swarm),
            mock.patch.object(stackctl, "log", said.append),
        ):
            (self.tmp / "key").write_text("k")
            self.assertEqual(stackctl.main(["--arcane-url", "http://x", *argv]), 1)
        aborts = [s for s in said if s.startswith("ABORT: ")]
        self.assertEqual(len(aborts), 1, said)
        self.assertNotIn("\n", aborts[0])
        return aborts[0]

    def test_a_failed_fetch(self):
        self.deploy(stack(A))
        calls = len(self.swarm.calls)
        self.home.git("remote", "set-url", "origin", "/nowhere/x.git")
        line = self.abort("deploy", "probe")
        self.assertIn("APIARY: cannot ask for branch main: fatal: '/nowhere/x.git'", line)
        self.assertEqual([c for c in self.swarm.calls[calls:] if c[0] != "GET"], [])

    def test_a_file_that_cannot_be_read(self):
        commit = self.deploy(stack(A))
        blob = self.home.git("rev-parse", f"{commit}:{self.home.path}")
        file = self.home.root / ".git/objects" / blob[:2] / blob[2:]
        file.chmod(0o600)
        file.write_bytes(b"broken")
        self.assertIn(
            f"cannot read {self.home.path} at {commit[:12]}", self.abort("deploy", "probe")
        )

    def test_access_data_and_control_characters_stay_out(self):
        text = module_pins.plain(
            b"fatal: unable to access 'https://user:secret@git.example/x.git?key=secret':\n"
            b"hint: try secret\n\x1b[31mAuthorization: Basic secret\nghp_secret \xff",
            128,
        )
        self.assertNotIn("secret", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("https://git.example/x.git", text)
        self.assertEqual(module_pins.plain(b"", 128), "git ended with 128 and said nothing")
        login = "user:se/cret"
        for address in ("user:secret@host (port 9418)", f"git://{login}@host/x", "secret@host:x"):
            text = module_pins.plain(f"fatal: unable to look up {address}", 128)
            self.assertNotIn("cret", text)
            self.assertIn("host", text)

    def test_every_change_is_logged_with_its_account(self):
        self.deploy(stack(A))
        self.home.git("remote", "set-url", "origin", "/nowhere/x.git")
        self.abort("deploy", "probe")
        rows = (self.tmp / "state/record.log").read_text().splitlines()
        who = f"action=deploy target=probe account={stackctl.account()}"
        self.assertEqual(
            [r.split(" ", 1)[1] for r in rows], [f"{who} result=started", f"{who} result=failed"]
        )


if __name__ == "__main__":
    unittest.main()
