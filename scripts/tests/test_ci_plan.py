"""Where CI jobs run, which ones a pull request gets, and that the gate notices a gap."""

from __future__ import annotations

import ast
import importlib.util
import json
import posixpath
import re
import subprocess
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

_spec = importlib.util.spec_from_file_location("ci_plan", ROOT / "scripts" / "ci-plan.py")
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)

RULE = (
    "vars.CI_OWN_RUNNERS != 'off' && {extra}github.event_name != 'pull_request' && "
    "(github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v')) && "
    """fromJSON('["self-hosted", "linux", "x64", "honeypot-ci"]') || 'ubuntu-latest'"""
)
MODULES = ("portbridge/", "vps/portbridge/")
QUALITY = yaml.safe_load((WORKFLOWS / "quality.yml").read_text())["jobs"]


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def used_files(user: str, tracked: set[str]) -> set[str]:
    """Tracked files that a script or Go file names, seen from its folder and those above."""
    folder = PurePosixPath(user).parent
    if user.endswith(".go"):
        text = (ROOT / user).read_text(encoding="utf-8")
        names = re.findall(r'"((?:\.\./)+\w[\w./-]*)"', text)
        found = {posixpath.normpath(folder / name) for name in names}
        return {t for t in tracked for f in found if t == f or t.startswith(f + "/")}
    if not user.endswith((".py", ".sh")):
        return set()
    text = (ROOT / user).read_text(encoding="utf-8")
    script = r"[\w-][\w./-]*\.(?:py|sh)"
    if user.endswith(".sh"):
        code = "\n".join(line for line in text.split("\n") if not line.strip().startswith("#"))
        code = re.sub(r"""\$\{?\w+\}?["']?/""", " ", code)  # "$folder/name.py" -> name.py
        names = set(re.findall(script + r"\b", code))
    else:
        names = set()
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Import):
                names |= {alias.name.replace(".", "/") + ".py" for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.replace(".", "/") + ".py")
            elif isinstance(node, ast.Constant) and re.fullmatch(script, str(node.value)):
                names.add(node.value)
    return {
        path
        for name in names
        for place in (folder, *folder.parents)
        if (path := posixpath.normpath(place / name)) in tracked
    }


class WhereJobsRun(unittest.TestCase):
    def test_our_runners_only_take_main_and_release_tags(self) -> None:
        """Every job on the honeypot-ci label uses the one rule, or the answer of a job that does."""
        allowed = {
            "${{ " + RULE.format(extra=extra) + " }}"
            for extra in ("", "inputs.force_github_hosted != true && ")
        }
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = load(path.name)
            # PyYAML reads the key `on` as True.
            if not {"push", "pull_request"} & set(workflow[True]):
                continue  # only a schedule or by hand; job-started-hook.sh checks the branch
            jobs = workflow["jobs"]
            for name, job in jobs.items():
                runs_on = job.get("runs-on", "")
                if "honeypot-ci" not in str(runs_on) or str(runs_on) in allowed:
                    continue
                with self.subTest(workflow=path.name, job=name):
                    source = re.search(
                        r"needs\.([a-z-]+)\.outputs\.(\w+) == 'true'", job.get("if", "")
                    )
                    if isinstance(runs_on, str):
                        source = re.search(
                            r"needs\.([a-z-]+)\.outputs\.(own|build_on_own) == 'true' &&", runs_on
                        )
                    self.assertIsNotNone(source)
                    self.assertIn(source[1], job["needs"])
                    self.assertIn(jobs[source[1]]["runs-on"], allowed)

    def test_no_job_of_main_waits_for_a_hosted_machine(self) -> None:
        """Image builds and the sandbox checks need one; both run only for what changed."""
        hosted = [
            f"{file}:{name}"
            for file in (
                "quality.yml",
                "containers.yml",
                "security.yml",
                "image-security-scan.yml",
                "main-health-watch.yml",
            )
            for name, job in load(file)["jobs"].items()
            if "honeypot-ci" not in str(job["runs-on"])
        ]
        self.assertEqual(
            sorted(hosted), ["containers.yml:sandbox", "quality.yml:backend-service-cloud"]
        )
        self.assertIn("own != 'true'", QUALITY["backend-service-cloud"]["if"])
        self.assertEqual(
            load("containers.yml")["jobs"]["scope"]["outputs"]["build_on_own"], "false"
        )


class WhatAPullRequestRuns(unittest.TestCase):
    def pick(self, *paths: str) -> set[str]:
        return set(ci.select(list(paths), MODULES)) - set(ci.QUICK)

    def test_the_quick_jobs_always_run(self) -> None:
        self.assertEqual(ci.select(["docs/README.md"], MODULES), list(ci.QUICK))

    def test_a_path_selects_what_it_can_change(self) -> None:
        self.assertEqual(self.pick("swarm/stacks/dashboard/stack.yml"), set())
        self.assertEqual(self.pick("vps/portbridge/go.sum"), {"go"})
        self.assertEqual(self.pick("vps/portbridge/testdata/x"), {"go"})
        self.assertEqual(self.pick(ci.BACKEND + "src/main.rs"), {"backend-service"})
        self.assertEqual(
            self.pick(ci.ES_SETUP), {"backend-service", "elasticsearch-tests", "sensor-golden"}
        )

    def test_doubt_selects_everything(self) -> None:
        for path in (
            ".github/workflows/pages.yml",
            "scripts/ci-plan.py",
            "new-tree/file",
            "conftest.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(ci.select(["docs/README.md", path], MODULES), ci.jobs())
        self.assertEqual(ci.select(None, MODULES), ci.jobs())
        self.assertEqual(ci.select([], MODULES), ci.jobs())

    def test_main_runs_everything_and_a_draft_little(self) -> None:
        for event in ("push", "workflow_dispatch", "schedule"):
            self.assertEqual(ci.plan(event, False), ci.jobs())
            self.assertEqual(ci.languages(event, False), list(ci.LANGUAGES))
        self.assertEqual(ci.plan("pull_request", True), list(ci.DRAFT))

    def test_another_base_than_main_runs_everything(self) -> None:
        self.assertEqual(ci.plan("pull_request", False, "topic"), ci.jobs())
        self.assertEqual(ci.languages("pull_request", False, "topic"), list(ci.LANGUAGES))
        self.assertEqual(ci.plan("pull_request", True, "topic"), list(ci.DRAFT))
        with mock.patch.object(ci, "changed_in_merge", return_value=["docs/README.md"]):
            self.assertEqual(ci.plan("pull_request", False, "main"), list(ci.QUICK))
            self.assertEqual(ci.languages("pull_request", False, "main"), [])

    def test_every_file_an_area_uses_from_another_folder_selects_it(self) -> None:
        """Python imports, files a script calls and "../" paths in Go, followed to the end."""
        tracked = set(
            subprocess.run(
                ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
            ).stdout.splitlines()
        )
        modules = ci.go_modules()
        gaps = {}
        for job in ci.AREAS:
            steps = QUALITY[job]["steps"]
            run = "\n".join(str(step.get("run", "")) for step in steps)
            todo = [p for p in tracked if p.endswith((".py", ".sh")) and p in run]
            if job == "go":
                todo += [p for p in tracked if p.startswith(modules) and p.endswith(".go")]
            seen = set(todo)
            while todo:
                user = todo.pop()
                for path in used_files(user, tracked) - seen:
                    seen.add(path)
                    todo.append(path)
                    if job not in ci.select([path], modules):
                        gaps[f"{job}: {path}"] = user
        self.assertEqual(gaps, {})

    def test_the_search_for_used_files_finds_an_import_of_the_parent_folder(self) -> None:
        folder = "analysis/ghidra/benchmarks/"
        script, corpus = folder + "corpus/ci_verify.sh", folder + "corpus/validate_manifest.py"
        polarity = folder + "polarity.py"
        self.assertEqual(used_files(script, {corpus, polarity}), {corpus})
        self.assertEqual(used_files(corpus, {corpus, polarity}), {polarity})

    def test_every_file_a_slow_test_names_selects_it(self) -> None:
        tests = {
            "elasticsearch-tests": sorted((ROOT / "analysis/tests").glob("test_*.sh")),
            "keycloak-tests": [
                ROOT / "scripts/test-keycloak-realm-import.sh",
                ROOT / "scripts/test-keycloak-realm-rules.py",
                ROOT / "scripts/test-oauth2-proxy-gateway-resilience.sh",
            ],
            "sensor-golden": [ROOT / "addons/tests/test_golden.sh"],
        }
        for job, files in tests.items():
            used = "\n".join(str(s.get("run", "")) for s in QUALITY[job]["steps"])
            for file in files:
                name = file.relative_to(ROOT).as_posix()
                if name not in used:
                    continue
                code = "\n".join(
                    line
                    for line in file.read_text().split("\n")
                    if not line.strip().startswith("#")
                )
                named = set(
                    re.findall(r"(?:arcane|swarm|addons|analysis|scripts)/[\w./-]+\w", code)
                )
                for path in {name, *named}:
                    if not (ROOT / path).is_file():
                        continue
                    with self.subTest(job=job, path=path):
                        self.assertIn(job, ci.select([path], MODULES))

    def test_every_gateway_stack_selects_the_keycloak_tests(self) -> None:
        text = (ROOT / "scripts/test-keycloak-realm-rules.py").read_text()
        block = text[text.index("GATEWAYS = {") : text.index("}", text.index("GATEWAYS = {"))]
        stacks = re.findall(r': \("([\w-]+)"', block)
        self.assertGreater(len(stacks), 3)
        for stack in stacks:
            self.assertIn("keycloak-tests", self.pick(f"swarm/stacks/{stack}/stack.yml"))

    def test_every_file_the_backend_reads_outside_its_folder_selects_it(self) -> None:
        crate = ROOT / ci.BACKEND
        found = 0
        for source in crate.rglob("*.rs"):
            if "target" in source.relative_to(crate).parts:
                continue
            for ref in re.findall(r'"((?:\.\./){2,}[\w./-]+)"', source.read_text(encoding="utf-8")):
                for base in (source.parent, crate):
                    target = (base / ref).resolve()
                    if (
                        target.exists()
                        and target.is_relative_to(ROOT)
                        and not target.is_relative_to(crate)
                    ):
                        found += 1
                        path = target.relative_to(ROOT).as_posix() + (
                            "/x" if target.is_dir() else ""
                        )
                        self.assertIn("backend-service", self.pick(path), path)
        self.assertGreater(found, 3)

    def test_the_merge_commit_is_compared_with_its_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args: str) -> None:
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                    cwd=repo,
                    check=True,
                    capture_output=True,
                )

            git("init", "-q", "-b", "main")
            for branch, name in (("main", "a"), ("topic", "docs/b")):
                git("checkout", "-q", "-B", branch)
                (repo / name).parent.mkdir(exist_ok=True)
                (repo / name).write_text(name)
                git("add", ".")
                git("commit", "-qm", name)
            self.assertIsNone(ci.changed_in_merge(repo))
            git("checkout", "-q", "main")
            git("merge", "-q", "--no-ff", "-m", "merge", "topic")
            self.assertEqual(ci.changed_in_merge(repo), ["docs/b"])


class TheGate(unittest.TestCase):
    def needs(self, planned: list[str], **changes: str) -> dict:
        results = {"plan": "success", "backend-service-cloud": "skipped"}
        results |= {job: "success" if job in planned else "skipped" for job in ci.jobs()}
        results |= {key.replace("_", "-"): value for key, value in changes.items()}
        return {job: {"result": result} for job, result in results.items()}

    def test_the_gate_needs_every_job(self) -> None:
        others = set(QUALITY) - {"quality-gate"}
        self.assertEqual(set(QUALITY["quality-gate"]["needs"]), others)
        self.assertEqual(others - {"plan", "backend-service-cloud"}, set(ci.jobs()))
        for name in ci.jobs():
            self.assertIn(f"contains(needs.plan.outputs.jobs, '\"{name}\"')", QUALITY[name]["if"])

    def test_required_names_stay(self) -> None:
        names = {
            job["name"]
            for file in WORKFLOWS.glob("*.yml")
            for job in load(file.name)["jobs"].values()
            if "name" in job
        }
        # Its name changes for an edit of the text only, see the next test.
        self.assertIn("&& 'Quality gate' ||", QUALITY["quality-gate"]["name"])
        names.add("Quality gate")
        self.assertLessEqual(
            {
                "Quality gate",
                "Containers gate",
                "Go formatting and tests",
                "Scripts and Compose",
                "Base-image scan gate",
                "Main is green",
            },
            names,
        )

    def test_a_new_base_starts_a_run_and_a_text_edit_does_not(self) -> None:
        self.assertIn("edited", load("quality.yml")[True]["pull_request"]["types"])
        code = "github.event.action != 'edited' || github.event.changes.base"
        self.assertEqual(QUALITY["plan"]["if"], code)
        gate = QUALITY["quality-gate"]
        self.assertEqual(gate["if"], f"always() && ({code})")
        self.assertEqual(
            gate["name"],
            "${{ (" + code + ") && 'Quality gate' || 'Quality gate, not run for a text edit' }}",
        )
        # No other job overrides the skip that follows from the skipped plan.
        for name in ci.jobs():
            self.assertNotRegex(QUALITY[name]["if"], r"always\(|cancelled\(|failure\(")
        # The run of a text edit does not cancel the run that tests the code.
        self.assertIn(
            "github.event.action == 'edited' && !github.event.changes.base && github.run_id ||",
            load("quality.yml")["concurrency"]["group"],
        )

    def test_green_only_if_the_plan_was_carried_out(self) -> None:
        planned = [*ci.QUICK, "go"]
        self.assertEqual(ci.verdict(self.needs(planned), planned, False), [])
        self.assertEqual(ci.verdict(self.needs(ci.jobs()), ci.jobs(), False), [])
        for changes in (
            {"go": "skipped"},
            {"go": "failure"},
            {"go": "cancelled"},
            {"plan": "failure"},
            {"new_job": "success"},
        ):
            with self.subTest(changes=changes):
                self.assertTrue(ci.verdict(self.needs(planned, **changes), planned, False))
        self.assertTrue(ci.verdict(self.needs([]), [], False))
        self.assertTrue(ci.verdict(self.needs(planned), planned, True), "a draft stays red")

    def test_one_backend_twin_has_to_succeed(self) -> None:
        planned = ci.jobs()
        hosted = self.needs(planned, backend_service="skipped", backend_service_cloud="success")
        self.assertEqual(ci.verdict(hosted, planned, False), [])
        for own, cloud in (("skipped", "skipped"), ("skipped", "failure"), ("failure", "success")):
            needs = self.needs(planned, backend_service=own, backend_service_cloud=cloud)
            self.assertTrue(ci.verdict(needs, planned, False), (own, cloud))

    def test_the_command_reads_the_needs_context(self) -> None:
        planned = list(ci.QUICK)
        for needs, code in ((self.needs(planned), 0), (self.needs(planned, go="failure"), 1)):
            out = subprocess.run(
                ["python3", str(ROOT / "scripts/ci-plan.py"), "gate"],
                input=json.dumps(needs),
                env={"PLANNED": json.dumps(planned), "PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(out.returncode, code, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
