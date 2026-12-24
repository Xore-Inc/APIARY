"""#4995, #5001: which images a run builds, what the others are copied from,
and the nightly run that builds them all."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


plan = load("container_image_plan", "container-image-plan.py")
nightly = load("nightly_image_build", "nightly-image-build.py")

D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


class Repo(unittest.TestCase):
    """A scratch repository with two images and a fake GitHub API."""

    IMAGES = "images:\n  - image: one\n    context: a/one\n  - image: two\n    context: a/two\n"

    def setUp(self) -> None:
        # A CI run of a pull request on another base must not decide these tests.
        env = mock.patch.dict(os.environ, {"GITHUB_BASE_REF": "main"})
        env.start()
        self.addCleanup(env.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.org")
        self.git("config", "user.name", "t")
        self.artifacts: list[dict] = []
        self.runs: dict[int, dict] = {}
        self.zips: dict[int, bytes] = {}
        self.base = self.commit(
            {
                plan.IMAGES_FILE: self.IMAGES,
                "a/one/Dockerfile": "FROM scratch\n",
                "a/one/f": "text that is long enough to be found again after a move\n" * 3,
                "a/two/Dockerfile": "FROM scratch\nCOPY . /\n",
            }
        )

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.root, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, files: dict[str, str] | None = None) -> str:
        for name, text in (files or {}).items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def publish(self, commit: str, images: dict[str, str] | None = None, **over) -> None:
        """Pretend `commit`'s run published a manifest; newest goes first."""
        rid = len(self.artifacts) + 1
        run = {"path": plan.WORKFLOW, "event": "push", **over.pop("run", {})}
        images = {"one": D1, "two": D2} if images is None else images
        manifest = {
            "schema": 1,
            "commit": commit,
            "images": {k: {"digest": v} for k, v in images.items()},
        }
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as z:
            z.writestr("image-digests.json", json.dumps(manifest))
        artifact = {
            "id": rid,
            "expired": False,
            "workflow_run": {
                "id": rid,
                "head_branch": "main",
                "head_sha": commit,
                "repository_id": 7,
                "head_repository_id": 7,
            },
        }
        artifact["workflow_run"].update(over)
        self.artifacts.insert(0, artifact)
        self.runs[rid], self.zips[rid] = run, blob.getvalue()

    def api(self, path: str) -> bytes:
        if "/actions/artifacts?" in path:
            return json.dumps({"artifacts": self.artifacts}).encode()
        if m := re.search(r"/actions/runs/(\d+)$", path):
            return json.dumps(self.runs[int(m.group(1))]).encode()
        if m := re.search(r"/actions/artifacts/(\d+)/zip$", path):
            return self.zips[int(m.group(1))]
        raise AssertionError(path)

    def plan(self, event: str = "push", **kw):
        return plan.make_plan(self.root, event, "o/r", "main", api=self.api, **kw)


class PushTests(Repo):
    def test_only_the_changed_image_is_built_and_the_other_is_copied(self) -> None:
        self.publish(self.base)
        self.commit({"a/one/f": "new", "docs/x.md": "x"})
        reasons, copies, base = self.plan()
        self.assertEqual(reasons, {"one": "a/one/f changed"})
        self.assertEqual(copies, {"two": {"digest": D2, "source_commit": self.base}})
        self.assertEqual(base, self.base)

    def test_a_file_moved_out_of_a_context_rebuilds_the_image_that_lost_it(self) -> None:
        """#5001: with rename detection git lists only the new path."""
        self.publish(self.base)
        self.git("mv", "a/one/f", "a/two/f")
        self.commit()
        self.assertEqual(sorted(self.plan()[0]), ["one", "two"])

    def test_a_red_or_running_commit_in_between_is_not_the_base(self) -> None:
        """`one` changed in a commit that never published. A later commit that
        does not touch it still has to build it."""
        self.publish(self.base)
        self.commit({"a/one/f": "changed, but its run failed or is still going"})
        self.commit({"docs/x.md": "x"})
        reasons, copies, base = self.plan()
        self.assertEqual(sorted(reasons), ["one"])
        self.assertEqual(sorted(copies), ["two"])
        self.assertEqual(base, self.base)

    def test_the_closest_published_commit_wins_over_the_newest_artifact(self) -> None:
        second = self.commit({"a/one/f": "second"})
        self.publish(second)
        self.publish(self.base)  # an old run that was finished later
        self.commit({"docs/x.md": "x"})
        reasons, _, base = self.plan()
        self.assertEqual((reasons, base), ({}, second))

    def test_manifests_that_are_not_mains_are_ignored(self) -> None:
        self.git("checkout", "-q", "-b", "side")
        side = self.commit({"docs/side.md": "x"})
        self.git("checkout", "-q", "main")
        self.commit({"docs/x.md": "x"})
        self.publish(side)  # not an ancestor
        self.publish(self.base, head_repository_id=8)  # a fork's branch named main
        self.publish(self.base, head_branch="v1")
        self.publish(self.base, run={"event": "pull_request"})
        self.publish(self.base, run={"path": ".github/workflows/other.yml"})
        reasons, copies, _ = self.plan()
        self.assertEqual(sorted(reasons), ["one", "two"])
        self.assertEqual(copies, {})

    def test_an_unknown_base_builds_everything(self) -> None:
        for api in (self.api, mock.Mock(side_effect=RuntimeError("503"))):
            reasons, copies, _ = plan.make_plan(self.root, "push", "o/r", "main", api=api)
            self.assertEqual(sorted(reasons), ["one", "two"])
            self.assertEqual(copies, {})

    def test_a_full_build_copies_nothing(self) -> None:
        self.publish(self.base)
        reasons, copies, _ = self.plan(full=True)
        self.assertEqual((sorted(reasons), copies), (["one", "two"], {}))

    def test_inputs_outside_the_context(self) -> None:
        flagged = self.IMAGES.replace("a/one\n", "a/one\n    boot_smoke: true\n")
        self.publish(self.commit({plan.IMAGES_FILE: flagged}))
        self.commit({"scripts/boot-smoke-image.sh": "x"})
        self.assertEqual(sorted(self.plan()[0]), ["one"])
        self.commit({plan.WORKFLOW: "x"})
        self.assertEqual(sorted(self.plan()[0]), ["one", "two"])

    def test_a_changed_or_new_list_entry_builds_only_that_image(self) -> None:
        self.publish(self.base)
        self.commit(
            {
                plan.IMAGES_FILE: self.IMAGES.replace("a/two\n", "a/two\n    dockerfile: D\n")
                + "  - image: three\n    context: a/three\n"
            }
        )
        self.assertEqual(sorted(self.plan()[0]), ["three", "two"])

    def test_an_image_missing_from_the_manifest_is_built(self) -> None:
        self.publish(self.base, images={"one": D1})
        self.assertEqual(self.plan()[0], {"two": "it was never published"})

    def test_a_copied_image_keeps_the_commit_it_was_built_from(self) -> None:
        self.publish(self.base)
        manifest = json.loads(zipfile.ZipFile(io.BytesIO(self.zips[1])).read("image-digests.json"))
        manifest["images"]["two"]["source_commit"] = "older"
        with mock.patch.object(plan, "read_manifest", return_value=manifest):
            self.assertEqual(self.plan()[1]["two"]["source_commit"], "older")


class PullRequestTests(Repo):
    def test_the_diff_is_the_pull_request_and_nothing_is_copied(self) -> None:
        self.git("checkout", "-q", "-b", "pr")
        self.commit({"a/two/new": "x"})
        self.git("checkout", "-q", "main")
        self.commit({"a/one/f": "main moved on"})
        self.git("merge", "-q", "--no-ff", "-m", "merge", "pr")
        reasons, copies, _ = self.plan("pull_request", pr_base_sha=self.base)
        self.assertEqual((reasons, copies), ({"two": "a/two/new changed"}, {}))

    def test_a_pull_request_on_another_base_is_compared_with_main(self) -> None:
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "-b", "parent")
        parent = self.commit({"a/one/f": "changed by the parent"})
        self.git("checkout", "-q", "-b", "pr")
        self.commit({"docs/x": "x"})
        self.git("checkout", "-q", "parent")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "pr")
        with mock.patch.dict(os.environ, {"GITHUB_BASE_REF": "parent"}):
            self.assertEqual(sorted(self.plan("pull_request", pr_base_sha=parent)[0]), ["one"])
        with mock.patch.dict(os.environ, {"GITHUB_BASE_REF": "main"}):
            self.assertEqual(self.plan("pull_request", pr_base_sha=parent)[0], {})

    def test_without_a_merge_commit_the_event_base_is_used(self) -> None:
        self.commit({"a/two/new": "x"})
        self.commit({"docs/x": "x"})
        self.assertEqual(sorted(self.plan("pull_request", pr_base_sha=self.base)[0]), ["two"])
        self.assertEqual(sorted(self.plan("pull_request")[0]), ["one", "two"])


class PublishTests(Repo):
    def setUp(self) -> None:
        super().setUp()
        self.tags: dict[str, str] = {}

    def tag(self, repo: str, digest: str, tags: list[str]) -> None:
        self.tags.update({f"{repo}:{t}": digest for t in tags})

    def build(self, copies: dict, sha: str = "0123456789abcdef") -> dict:
        return plan.build_manifest(
            self.root, "Example-Org", sha, copies, lambda ref: self.tags[ref], self.tag
        )

    def test_built_images_are_resolved_and_the_others_tagged(self) -> None:
        repo = "ghcr.io/example-org/honeypot-"
        self.tags[f"{repo}one:sha-0123456"] = D1  # pushed by the build job
        manifest = self.build({"two": {"digest": D2, "source_commit": "old"}})
        self.assertEqual(self.tags[f"{repo}two:sha-0123456"], D2)
        one, two = manifest["images"]["one"], manifest["images"]["two"]
        self.assertEqual((one["digest"], one["source_commit"]), (D1, "0123456789abcdef"))
        self.assertEqual((two["digest"], two["source_commit"]), (D2, "old"))
        self.assertEqual(two["ref"], f"{repo}two@{D2}")
        self.assertEqual(manifest["schema"], 1)
        self.assertIn(two["ref"], plan.manifest_markdown(manifest))

    def test_a_copy_that_changed_the_digest_is_refused(self) -> None:
        self.tag = lambda repo, digest, tags: self.tags.update({f"{repo}:{tags[0]}": D1})
        copies = {i: {"digest": D2, "source_commit": "x"} for i in ("one", "two")}
        with self.assertRaisesRegex(RuntimeError, "copied"):
            self.build(copies)

    def test_a_missing_image_or_non_digest_is_refused(self) -> None:
        with self.assertRaises(KeyError):
            self.build({})
        with self.assertRaisesRegex(RuntimeError, "not a sha256 digest"):
            plan.build_manifest(self.root, "o", "0123456", {}, lambda ref: "latest", self.tag)

    def test_moving_tags(self) -> None:
        self.assertEqual(plan.extra_tags("refs/heads/main", "main", "main"), ["main", "latest"])
        self.assertEqual(plan.extra_tags("refs/tags/v1.2", "v1.2", "main"), ["v1.2"])
        self.assertEqual(plan.extra_tags("refs/heads/fix/x y", "fix/x y", "main"), ["fix-x-y"])

    def test_an_older_run_does_not_take_latest_back(self) -> None:
        newer = self.commit({"docs/x": "x"})
        self.publish(self.base)
        self.publish(newer)
        for status, want in (("ahead", newer), ("behind", None), ("diverged", None)):
            compare = json.dumps({"status": status}).encode()

            def api(path: str, answer: bytes = compare) -> bytes:
                return answer if "/compare/" in path else self.api(path)

            self.assertEqual(plan.superseded("o/r", "main", self.base, api), want)


class WorkflowContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = yaml.safe_load((ROOT / plan.WORKFLOW).read_text(encoding="utf-8"))
        cls.steps = cls.workflow["jobs"]["build"]["steps"]
        cls.images = yaml.safe_load((ROOT / plan.IMAGES_FILE).read_text(encoding="utf-8"))["images"]

    def test_every_script_the_build_job_runs_is_a_known_input(self) -> None:
        """A script that runs against an image decides whether that image is
        good. Changing it has to rebuild the image, or be listed here as not
        affecting it."""
        no_effect = {
            "scripts/ci-retry.sh",
            "scripts/registry-login.sh",
            "scripts/prune-buildx-cache.sh",
            # Named in a message to the operator, not run.
            "scripts/github-ci-runner/provision-buildx-cache.sh",
            "scripts/github-ci-runner/install-registry-mirror.sh",
            "scripts/install-homeserver.sh",
        }
        for step in self.steps:
            if step.get("if") == "inputs.full":
                continue  # the nightly comparison (#5240): it judges no image
            code = re.sub(r"(?m)^\s*#.*$", "", step.get("run", ""))
            for script in re.findall(r"scripts/[\w./-]+\.(?:sh|py)", code):
                if script in no_effect:
                    continue
                flags = [f for f, paths in plan.ROW_INPUTS.items() if script in paths]
                self.assertEqual(len(flags), 1, f"{script} is not in ROW_INPUTS")
                self.assertIn(f"matrix.{flags[0]} == true", step["if"], script)

    def test_every_input_exists(self) -> None:
        for path in (*plan.GLOBAL_INPUTS, *(p for ps in plan.ROW_INPUTS.values() for p in ps)):
            self.assertTrue((ROOT / path).is_file(), path)

    def test_no_context_links_out_of_itself(self) -> None:
        """A symlink that leaves the context would be an input the plan cannot see."""
        for entry in self.images:
            for context in plan.contexts(entry):
                base = (ROOT / context).resolve()
                for path in base.rglob("*"):
                    if path.is_symlink():
                        self.assertTrue(path.resolve().is_relative_to(base), path)

    def test_the_only_build_arg_is_the_revision(self) -> None:
        build = next(s for s in self.steps if s.get("id") == "build_try")["with"]
        self.assertEqual(
            build["build-args"],
            "${{ matrix.stamp == true && format('GIT_SHA={0}', github.sha) || '' }}",
        )
        self.assertNotIn("build-contexts", build)
        self.assertEqual(build["no-cache"], "${{ inputs.full == true }}")

    def test_the_gate_accepts_a_skipped_build_only_when_nothing_was_planned(self) -> None:
        gate = self.workflow["jobs"]["containers-gate"]
        self.assertEqual(gate["name"], "Containers gate")
        self.assertEqual(sorted(gate["needs"]), ["attest", "build", "publish", "sandbox", "scope"])
        script = gate["steps"][0]["run"]
        for scope, count, build, changed, sandbox, ok in (
            ("success", "3", "success", "false", "skipped", True),
            ("success", "0", "skipped", "true", "success", True),
            ("success", "3", "skipped", "false", "skipped", False),
            ("success", "3", "failure", "false", "skipped", False),
            ("success", "3", "cancelled", "false", "skipped", False),
            ("success", "0", "skipped", "true", "skipped", False),
            ("success", "0", "skipped", "true", "failure", False),
            ("success", "0", "skipped", "", "skipped", False),
            ("failure", "", "skipped", "", "skipped", False),
        ):
            with self.subTest(scope=scope, count=count, build=build, sandbox=sandbox):
                env = {"SCOPE": scope, "COUNT": count, "BUILD": build}
                env |= {"SANDBOX_CHANGED": changed, "SANDBOX": sandbox, "ATTEST": "skipped"}
                out = subprocess.run(["bash", "-c", script], env=env, capture_output=True)
                self.assertEqual(out.returncode == 0, ok)
        # #3512: a failed attestation fails the gate, whatever the rows did.
        env = {
            "SCOPE": "success",
            "COUNT": "3",
            "BUILD": "success",
            "SANDBOX_CHANGED": "false",
            "SANDBOX": "skipped",
        }
        for attest, ok in (("success", True), ("failure", False), ("cancelled", False)):
            out = subprocess.run(
                ["bash", "-c", script], env=env | {"ATTEST": attest}, capture_output=True
            )
            self.assertEqual(out.returncode == 0, ok, attest)

    def test_only_the_last_job_moves_the_shared_tags(self) -> None:
        metadata = next(s for s in self.steps if s.get("id") == "metadata")
        self.assertEqual(
            metadata["with"]["tags"],
            "${{ inputs.full && 'type=raw,value=nightly' || 'type=sha' }}",
        )
        # A full build only checks: it publishes nothing under the commit's name.
        self.assertIn("!inputs.full", self.workflow["jobs"]["digest-manifest"]["if"])
        manifest = self.workflow["jobs"]["digest-manifest"]
        self.assertEqual(manifest["needs"], ["scope", "publish", "attest", "sandbox"])
        for result in ("failure", "cancelled"):
            self.assertIn(f"needs.sandbox.result != '{result}'", manifest["if"])


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def run(hours: float, conclusion: str | None = "success", title: str | None = None) -> dict:
    created = NOW - timedelta(hours=hours)
    return {
        "id": int(hours * 10),
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),  # utc-verified: NOW is UTC
        "conclusion": conclusion,
        "status": "completed" if conclusion else "in_progress",
        "display_title": nightly.FULL_TITLE if title is None else title,
        "html_url": f"u/{hours}",
    }


OURS = {"login": "app/github-actions"}


class NightlyTests(unittest.TestCase):
    def sweep(self, builds, scans=None, issues=(), now=NOW):
        calls = []

        def gh_json(*args):
            if args[0] == "api":
                rows = builds if nightly.BUILD in args[1] else (scans or [run(5)])
                return {"workflow_runs": rows}
            return list(issues)

        with (
            mock.patch.object(nightly.mhw, "gh_json", gh_json),
            mock.patch.object(nightly.mhw, "gh", lambda *a: calls.append(a[:3])),
        ):
            self.assertEqual(nightly.sweep("o/r", now), 0)
        return calls

    STARTED = [("workflow", "run", nightly.BUILD), ("workflow", "run", nightly.SCAN)]

    def test_due(self) -> None:
        night = NOW.replace(hour=2)
        self.assertEqual(self.sweep([]), self.STARTED)
        self.assertEqual(self.sweep([run(20)]), [])  # noon: wait for the night
        self.assertEqual(self.sweep([run(10 + 20)], now=night), self.STARTED)
        self.assertEqual(self.sweep([run(27)]), self.STARTED)  # missed the night
        self.assertEqual(self.sweep([run(27, None)]), [])  # still running
        self.assertEqual(self.sweep([run(3, title="Merge x"), run(27)]), self.STARTED)
        self.assertEqual(self.sweep([run(3, "cancelled"), run(27)]), self.STARTED)

    def test_a_red_build_opens_one_issue_and_a_green_one_closes_it(self) -> None:
        red = [run(5, "failure"), run(29)]
        self.assertEqual(
            [c[:2] for c in self.sweep(red)], [("label", "create"), ("issue", "create")]
        )
        known = {
            "number": 9,
            "author": OURS,
            "body": nightly.MARKER.format(key=red[0]["id"]),
            "comments": [],
        }
        self.assertEqual(self.sweep(red, issues=[known]), [])
        self.assertEqual(
            self.sweep([run(4, "failure"), *red], issues=[known]), [("issue", "comment", "9")]
        )
        self.assertEqual(self.sweep([run(4)], issues=[known]), [("issue", "close", "9")])

    def test_an_outsiders_comment_cannot_silence_the_alarm(self) -> None:
        red = [run(5, "failure"), run(29)]
        marker = nightly.MARKER.format(key=red[0]["id"])
        for login, role, commented in (
            ("someone", "NONE", 1),
            ("someone", "CONTRIBUTOR", 1),
            ("someone", "MEMBER", 1),
            ("github-actions", "NONE", 0),
            ("Xore", "MEMBER", 0),
        ):
            comment = {"body": marker, "author": {"login": login}, "authorAssociation": role}
            issue = {"number": 9, "author": OURS, "body": "", "comments": [comment]}
            calls = self.sweep(red, issues=[issue])
            self.assertEqual(calls.count(("issue", "comment", "9")), commented, login)

    def test_a_build_or_scan_that_stopped_running_is_reported(self) -> None:
        self.assertIn(("issue", "create", "-R"), self.sweep([run(41)]))
        self.assertIn(("issue", "create", "-R"), self.sweep([run(5)], scans=[run(41)]))

    def test_the_workflow_sets_the_title_and_input_the_sweep_uses(self) -> None:
        text = (ROOT / plan.WORKFLOW).read_text(encoding="utf-8")
        self.assertIn(f"run-name: ${{{{ inputs.full && '{nightly.FULL_TITLE}' || '' }}}}", text)
        for name in (nightly.BUILD, nightly.SCAN):
            doc = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))
            self.assertIn("workflow_dispatch", doc[True])  # YAML 1.1 reads `on` as True


if __name__ == "__main__":
    unittest.main()
