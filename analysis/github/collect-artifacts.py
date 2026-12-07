#!/usr/bin/env python3
"""collect-artifacts.py -- finish each on-demand GitHub analysis (#4141).

Runs on a timer (honeypot-github-collect.timer). For every <sha256>.pending that
publish-archive.py recorded:
  1. waits for the payload-static-scan run on the pushed commit (GitHub API, never a git clone);
  2. downloads only the report JSON for that sample from the run's shard artifacts
     (payload-scan-<run>-shard-NNN). Archives, unpacked files and anything not .json/.md
     are ignored. Nothing is executed;
  3. maps the report into the dashboard result shape (results dir, read by the importer);
  4. on a clean scan: generates and validates YARA rules (gh_rules), commits them as
     rules/yara/<family>/<sha256>.yar, then removes the archive in a normal commit and sets
     the index status "analysed, rules generated, archive removed";
  5. on any failure: keeps the archive, sets the index status "failed: <step>", and writes
     the reason into the result.

The finish-up steps run under the repo lock and re-sync the clone first. No force-push.
"""

from __future__ import annotations

import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gh_analysis_lib as lib  # noqa: E402
import gh_rules  # noqa: E402
from gh_analysis_lib import StepError  # noqa: E402

SCAN_WORKFLOW = "payload-static-scan.yml"
MAX_WAIT = int(os.environ.get("GITHUB_ANALYSIS_MAX_WAIT", "5400"))
ARTIFACT_PREFIX = "payload-scan-"


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _age_seconds(stamp: str) -> float:
    started = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return (datetime.now(UTC) - started).total_seconds()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None


def download_report(run_id: int, artifact: dict, sha: str):
    """The sample's JSON report from one artifact zip, or None. Token stays on the API host."""
    req = urllib.request.Request(artifact["archive_download_url"])
    req.add_header("Authorization", f"Bearer {lib._token()}")
    req.add_header("Accept", "application/vnd.github+json")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        opener.open(req, timeout=120)
        raise StepError("github-api", "artifact download did not redirect")
    except urllib.error.HTTPError as e:
        if e.code not in (301, 302, 303, 307, 308):
            raise StepError("github-api", f"artifact {artifact['name']} -> HTTP {e.code}") from e
        location = e.headers.get("Location", "")
    if not location:
        raise StepError("github-api", f"artifact {artifact['name']} had no download location")
    with urllib.request.urlopen(location, timeout=300) as resp:  # no token on the signed URL
        blob = resp.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith(f"{sha}.json") and not name.endswith("/"):
                return json.loads(zf.read(info))
    return None


def find_run(commit: str) -> dict | None:
    data = lib.api_json(f"/actions/runs?head_sha={commit}&per_page=10")
    for run in data.get("workflow_runs", []):
        if run.get("path", "").endswith(SCAN_WORKFLOW):
            return run
    return None


def find_report(run: dict, sha: str) -> dict | None:
    data = lib.api_json(f"/actions/runs/{run['id']}/artifacts?per_page=100")
    for artifact in data.get("artifacts", []):
        if not artifact.get("name", "").startswith(f"{ARTIFACT_PREFIX}{run['id']}-shard-"):
            continue
        if artifact.get("expired"):
            continue
        report = download_report(run["id"], artifact, sha)
        if report is not None:
            return report
    return None


def scanners_from(report: dict, run: dict) -> tuple:
    """Dashboard scanner rows plus the static summary, from the scan report JSON."""
    members = report.get("members", [])
    clam = report.get("clamav") or {}
    clam_ok = clam.get("exit") in (0, 1)
    yara_ok = not report.get("yara_rule_compile_errors") or report.get("yara_rule_files", 0) > 0
    permalink = run.get("html_url", "")
    scanners = [
        {
            "source": "yara (repo rules)",
            "ok": yara_ok,
            "positives": report.get("yara_hit_members", 0),
            "total": report.get("yara_rule_files", 0),
            "suspicious": False,
            "permalink": permalink,
            "error": "",
        },
        {
            "source": "clamav",
            "ok": clam_ok,
            "positives": report.get("clamav_hit_members", 0),
            "total": 1 if clam_ok else 0,
            "suspicious": False,
            "permalink": permalink,
            "error": clam.get("error", "") if not clam_ok else "",
        },
    ]
    static = {
        "member_count": report.get("member_count", len(members)),
        "kind_counts": report.get("kind_counts", {}),
        "capa_ok": report.get("capa_ok", 0),
        "capa_not_ok": report.get("capa_not_ok", 0),
        "capa_rule_count": sum((m.get("capa") or {}).get("rule_count", 0) for m in members),
        "floss_string_count": sum(
            (m.get("floss") or {}).get("static_string_count", 0) for m in members
        ),
        "yara_hit_rules": sorted({r for m in members for r in m.get("yara", [])}),
    }
    return scanners, static


def scan_failure(report: dict) -> str:
    """Empty string when the scan is clean enough to generate rules from."""
    if report.get("integrity_mismatch"):
        return "member does not match its SHA-256 name"
    if report.get("errors"):
        return "; ".join(report["errors"])[:300]
    if not report.get("members"):
        return "archive has no members"
    return ""


def result_base(pending: dict, run: dict | None) -> dict:
    return {
        "version": lib.RESULT_VERSION,
        "sha256": pending["sha256"],
        "requested_at": pending.get("requested_at", ""),
        "started_at": pending.get("requested_at", ""),
        "commit": pending.get("commit", ""),
        "run_id": (run or {}).get("id"),
        "run_url": (run or {}).get("html_url", ""),
        "archive": pending.get("archive", ""),
        "family": pending.get("family", ""),
        "platform": pending.get("platform", ""),
        "sample_path": "",
        "report_pdf": None,
        "yara_auto_rules": [],
        "steps": [],
    }


def set_status(sha: str, status: str, verdict_level: str = "") -> None:
    with lib.repo_lock():
        lib.sync_clone()
        fields, rows = lib.read_index(lib.CLONE / lib.INDEX_REL)
        if sha not in rows:
            return
        rows[sha]["status"] = status
        if verdict_level:
            rows[sha]["verdict"] = verdict_level
        lib.write_index(lib.CLONE / lib.INDEX_REL, fields, rows)
        lib.commit_and_push(f"payloads: {status} {sha}", [lib.INDEX_REL])


def finish_ok(pending: dict, row: dict, result: dict, report: dict) -> None:
    sha = pending["sha256"]
    rules_rel = lib.rules_rel_path(row)
    covered = False
    with lib.work_dir(sha) as work:
        sample = lib.decrypt_store_sample(row, work)
        # #4339: custom rules only for gaps. When an active upstream rule
        # (YARA-Forge, Elastic, signature-base, ReversingLabs) already matches
        # the sample, it is linked in the result and nothing is generated.
        coverage = gh_rules.upstream_coverage(sample)
        result["rule_coverage"] = coverage
        if coverage.get("covered"):
            covered = True
            names = [c.get("rule", "") for c in coverage.get("upstream", [])][:10]
            result["rules"] = {
                "status": "covered",
                "covered_by": coverage.get("upstream", [])[:10],
                "release": coverage.get("release"),
            }
            result["steps"].append(
                {
                    "step": "rules",
                    "status": "ok",
                    "detail": "covered by upstream: " + ", ".join(names),
                }
            )
        else:
            try:
                rules = gh_rules.generate_and_validate(
                    sample, sha, row.get("family", ""), work / "rules.yar"
                )
            except StepError:
                raise
            except Exception as e:  # yara-python or I/O failure is a step failure, not a crash
                raise StepError("rules", f"{type(e).__name__}: {e}") from e
            rules_text = (work / "rules.yar").read_bytes()
            result["rules"] = {k: v for k, v in rules.items() if k != "text"}
            result["steps"].append(
                {"step": "rules", "status": "ok", "detail": ", ".join(rules["methods"])}
            )
            if coverage.get("covered") is False:
                # Checked against the active set and not covered: the strings
                # rule also goes to apiary/custom, through the same gate.
                benign = gh_rules.benign_candidates(
                    rules["kind"], gh_rules.BENIGN_ROOTS.get(rules["kind"], [])
                )
                result["rules"]["custom"] = gh_rules.save_custom(
                    rules_text.decode("utf-8", "replace"), sha, sample, benign
                )
            with lib.repo_lock():
                lib.sync_clone()
                target = lib.CLONE / rules_rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(rules_text)
                try:
                    lib.commit_and_push(
                        f"rules: {sha} ({row.get('family') or 'unknown'})", [rules_rel]
                    )
                except Exception as e:
                    raise StepError("rules commit", str(e)[-200:]) from e
            result["steps"].append({"step": "rules commit", "status": "ok", "detail": rules_rel})
    result["yara_auto_rules"] = [] if covered else [rules_rel]

    with lib.repo_lock():
        lib.sync_clone()
        fields, rows = lib.read_index(lib.CLONE / lib.INDEX_REL)
        entry = rows.get(sha, {})
        archive_rel = entry.get("archive") or pending.get("archive", "")
        entry.update({"status": lib.STATUS_DONE, "verdict": result["verdict"]["level"]})
        rows[sha] = entry
        lib.write_index(lib.CLONE / lib.INDEX_REL, fields, rows)
        try:
            lib.git(["rm", "--quiet", "--", archive_rel])
            lib.commit_and_push(f"payloads: remove archive after analysis {sha}", [lib.INDEX_REL])
        except Exception as e:
            raise StepError("archive removal", str(e)[-200:]) from e
    result["steps"].append({"step": "archive removal", "status": "ok", "detail": archive_rel})


def process(pending_path: Path) -> None:
    pending = json.loads(pending_path.read_text())
    sha = pending["sha256"]
    result = None
    try:
        run = find_run(pending["commit"])
        if run is None:
            if _age_seconds(pending["requested_at"]) > MAX_WAIT:
                raise StepError("scan", "no static-scan run was scheduled for the pushed commit")
            return  # not yet scheduled; poll again next time
        if run.get("status") != "completed":
            if _age_seconds(pending["requested_at"]) > MAX_WAIT:
                raise StepError("scan", "static-scan run did not finish within the wait limit")
            return
        result = result_base(pending, run)
        report = find_report(run, sha)
        if report is None:
            raise StepError(
                "scan", f"run {run['id']} ({run.get('conclusion')}) produced no report for {sha}"
            )
        scanners, static = scanners_from(report, run)
        result["scanners"] = scanners
        result["static"] = static
        malicious = sum(s["positives"] for s in scanners if s["ok"])
        result["verdict"] = {
            "malicious": malicious,
            "suspicious": 0,
            "total": sum(1 for s in scanners if s["ok"]),
            "level": lib.verdict_level(malicious),
        }
        result["steps"].append({"step": "scan", "status": "ok", "detail": f"run {run['id']}"})
        failure = scan_failure(report)
        if failure:
            raise StepError("scan", failure)
        row = lib.store_row(sha)  # store row: family and layout for the rules path
        finish_ok(pending, row, result, report)
        result["exit_status"] = "ok"
        result["completed_at"] = lib.now()
        lib.write_result(sha, result)
        pending_path.unlink(missing_ok=True)
        log(f"{sha}: ok (run {run['id']})")
    except StepError as e:
        if (
            e.step == "github-api"
        ):  # transient API trouble: retry on the next timer run, never a failure
            log(f"{sha}: GitHub API unavailable, retrying later: {e.reason}")
            return
        step = e.step
        reason = e.reason
        log(f"{sha}: failed: {step}: {reason}")
        out = result or result_base(pending, None)
        out.setdefault("steps", []).append({"step": step, "status": "failed", "detail": reason})
        out.update(
            {
                "exit_status": "failed",
                "failed_step": step,
                "failure_reason": reason,
                "completed_at": lib.now(),
            }
        )
        try:
            set_status(sha, f"failed: {step}")
        except Exception as status_err:  # the archive stays; the result still tells the dashboard
            out["steps"].append(
                {"step": "index status", "status": "failed", "detail": str(status_err)[-200:]}
            )
        lib.write_result(sha, out)
        pending_path.unlink(missing_ok=True)


def main() -> int:
    lib.PENDING_DIR.mkdir(parents=True, exist_ok=True)
    for pending in sorted(lib.PENDING_DIR.glob("*.pending")):
        try:
            process(pending)
        except StepError as e:
            log(f"{pending.name}: {e.step}: {e.reason}")
        except Exception as e:  # keep draining the queue; the pending is retried next run
            log(f"{pending.name}: {type(e).__name__}: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
