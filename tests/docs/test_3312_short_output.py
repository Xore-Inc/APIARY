#!/usr/bin/env python3
"""The Diagnostics run publishes counts per category and a verdict; the full
text stays on the host it is about.

Two things have to hold at once, so every case checks both. A made-up failure
of each kind still turns a scheduled run red under the same category, and
nothing the step read from the host reaches the run's log or summary. The
steps are the workflow's own text, run in a real bash against stubbed commands.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_3312_signal_categories import LIB, WORKFLOW, _step_run_body  # noqa: E402

HOME = "Inspect the home Compose stack"
AUDIT = "Isolation invariants"
EDGE = "Inspect the VPS edge"
CERT = "Traefik origin certificate expiry"
OIDC = "OIDC discovery is reachable"

# Everything a stub prints carries this, so one search finds any line that got out.
MARK = "made-up-name"

# The only lines a run may publish.
PUBLIC = re.compile(
    r"|".join(
        (
            r"",
            r"::(error|warning) title=([a-z -]+(?: \((?:noted, )?not fatal\))?)"
            r"::\2\. The full text is on the host \(docs/CI-CD\.md, Diagnostics\)\.",
            r"counts: [0-9]+ check\(s\) measured and in agreement, [0-9]+ fault\(s\), "
            r"[0-9]+ runner-config gap\(s\), [0-9]+ unmeasured, [0-9]+ expected absence\(s\)\.",
            r"Verdict: (every check that could run agreed, and nothing was left unmeasured|"
            r"something needs a look\. A runner-config gap is an operator command; "
            r"a fault is an incident)\.",
            r"isolation-audit: categories -- [0-9]+ unmeasured, [0-9]+ expected-by-declaration, "
            r"[0-9]+ triaged gap\(s\), [0-9]+ fault\(s\)",
            r"isolation-audit: VERDICT (PASS|FAIL)",
        )
    )
)

STUBS = {
    "docker": f'case "$1" in exec) echo "{MARK} cluster" ;; *) echo "{MARK} $1" ;; esac',
    "git": "exit 1",
    "mountpoint": '[ -z "${MOUNT_GONE:-}" ]',
    "curl": 'case "$*" in *-w*) printf 200 ;; *) [ -z "${HEALTHZ_DOWN:-}" ] ;; esac',
    "sudo": '[ "$2" = -l ] && { [ -z "${NOT_GRANTED:-}" ]; exit; }\nshift; exec "$@"',
    "ssh": f"""echo "{MARK} ssh warning" >&2
[ -z "${{SSH_DOWN:-}}" ] || exit 255
case "${{!#}}" in
  *openssl*) [ -z "${{NO_CERT:-}}" ] || exit 1; echo "notAfter=$NOT_AFTER" ;;
  *grep*honeypot*) [ -n "${{PLACEHOLDER:-}}" ] ;;
  *curl*) printf '%s' "${{OIDC_STATUS:-200}}" ;;
  *) printf '%s\\n' "{MARK} service" "${{RULES:-Age: 10s}}" "${{END:---- end of vps report ---}}" ;;
esac""",
}


def _host(tmp_path):
    """A workspace, a deployed stack and a PATH of stubs."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in STUBS.items():
        path = bindir / name
        path.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
    scripts = tmp_path / "workspace" / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(LIB, scripts / LIB.name)
    audit = scripts / "isolation-audit.sh"
    audit.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "FAIL {MARK} network"\n'
        'echo "isolation-audit: categories -- ${UNMEASURED:-0} unmeasured, '
        '0 expected-by-declaration, 3 triaged gap(s), ${FAULTS:-0} fault(s)"\n'
        f'echo "isolation-audit: VERDICT ${{VERDICT:-PASS}} -- {MARK}"\n'
        '[ "${VERDICT:-PASS}" = PASS ]\n',
        encoding="utf-8",
    )
    audit.chmod(0o755)
    eve = tmp_path / "stack" / "logs" / "suricata" / f"eve-{MARK}.json"
    eve.parent.mkdir(parents=True)
    eve.write_text("{}\n", encoding="utf-8")
    helper = tmp_path / "helpers" / "dashboard-source-health.sh"
    helper.parent.mkdir()
    helper.write_text(
        '#!/bin/sh\n[ -z "$HELPER_BROKEN" ] || { echo nonsense; exit 0; }\n'
        f'echo \'{{"sensors":[{{"sensor":"{MARK}"}}],"pipeline":{{}}}}\'\n',
        encoding="utf-8",
    )
    helper.chmod(0o755)
    (tmp_path / "runtmp").mkdir()
    return eve


def _step(tmp_path, name, knobs=None, schedule="true"):
    body = (
        _step_run_body(name, schedule)
        .replace("/opt/stacks/apiary", str(tmp_path / "stack"))
        .replace("/opt/github-ci-runner-helpers", str(tmp_path / "helpers"))
    )
    env = dict(
        os.environ,
        HOME=str(tmp_path / "home"),
        GITHUB_WORKSPACE=str(tmp_path / "workspace"),
        RUNNER_TEMP=str(tmp_path / "runtmp"),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"),
        GITHUB_RUN_ID="42",
        PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        VPS_HOST="vps.invalid",
        DOMAIN="domain.invalid",
        NOT_AFTER="Jan  1 00:00:00 2099 GMT",
    )
    env.pop("XDG_STATE_HOME", None)
    env.update(knobs or {})
    # The way the runner starts a `shell: bash` step.
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
        env=env,
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=60,
    )


def _published(tmp_path, *procs):
    text = "".join(p.stdout + p.stderr for p in procs)
    summary = tmp_path / "summary.md"
    return text + (summary.read_text(encoding="utf-8") if summary.exists() else "")


def _assert_only_counts(published):
    for line in published.splitlines():
        assert PUBLIC.fullmatch(line), f"published more than counts and a verdict: {line!r}"


FAILURES = [
    pytest.param(HOME, {"HEALTHZ_DOWN": "1"}, "fault", id="dashboard-down"),
    pytest.param(HOME, {"NOT_GRANTED": "1"}, "runner-config", id="helper-not-granted"),
    pytest.param(HOME, {"HELPER_BROKEN": "1"}, "fault", id="no-pipeline-metrics"),
    pytest.param(HOME, {"MOUNT_GONE": "1"}, "fault", id="mount-gone"),
    pytest.param(HOME, {"OLD_FEED": "1"}, "fault", id="feed-stale"),
    pytest.param(AUDIT, {"VERDICT": "FAIL", "FAULTS": "1"}, "fault", id="audit-fault"),
    pytest.param(
        AUDIT, {"VERDICT": "FAIL", "UNMEASURED": "2"}, "unmeasured", id="audit-unmeasured"
    ),
    pytest.param(
        EDGE, {"RULES": "No compiled suricata.rules found"}, "fault", id="ruleset-missing"
    ),
    pytest.param(EDGE, {"RULES": "over twelve hours old"}, "fault", id="ruleset-old"),
    pytest.param(EDGE, {"SSH_DOWN": "1"}, "unmeasured", id="vps-unreachable"),
    pytest.param(EDGE, {"END": "cut off"}, "unmeasured", id="vps-report-cut-off"),
    pytest.param(CERT, {"NO_CERT": "1"}, "fault", id="certificate-unreadable"),
    pytest.param(CERT, {"NOT_AFTER": "Jan  1 00:00:00 2020 GMT"}, "fault", id="certificate-ends"),
    pytest.param(OIDC, {"PLACEHOLDER": "1"}, "fault", id="placeholder-domain"),
    pytest.param(OIDC, {"OIDC_STATUS": "404"}, "fault", id="sign-in-broken"),
    pytest.param(OIDC, {"OIDC_STATUS": "000"}, "unmeasured", id="sign-in-unreachable"),
]


@pytest.mark.parametrize("step,knobs,category", FAILURES)
def test_a_failure_still_alarms_and_names_only_its_category(tmp_path, step, knobs, category):
    eve = _host(tmp_path)
    if "OLD_FEED" in knobs:
        os.utime(eve, (time.time() - 3600,) * 2)
    proc = _step(tmp_path, step, knobs)
    titles = re.findall(r"^::error title=(.*?)::", proc.stdout, re.MULTILINE)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert titles == [category]
    ledger = _step(tmp_path, "Category ledger")
    published = _published(tmp_path, proc, ledger)
    _assert_only_counts(published)
    word = {"fault": "fault(s)", "runner-config": "runner-config gap(s)"}.get(category, category)
    assert f" 1 {word}" in published
    assert "Verdict: something needs a look." in published


@pytest.mark.parametrize("step,checks", [(HOME, 3), (AUDIT, 1), (EDGE, 1), (CERT, 1), (OIDC, 1)])
def test_a_healthy_step_is_green_and_counts_what_it_measured(tmp_path, step, checks):
    _host(tmp_path)
    proc = _step(tmp_path, step)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "::" not in proc.stdout
    ledger = _step(tmp_path, "Category ledger")
    published = _published(tmp_path, proc, ledger)
    _assert_only_counts(published)
    assert f"counts: {checks} check(s) measured and in agreement, 0 fault(s)" in published
    assert "Verdict: every check that could run agreed" in published


def test_a_lane_without_its_setting_is_a_warning_and_not_a_pass(tmp_path):
    _host(tmp_path)
    proc = _step(tmp_path, OIDC, {"DOMAIN": ""})
    assert proc.returncode == 0
    assert "::warning title=runner-config (noted, not fatal)::" in proc.stdout
    published = _published(tmp_path, proc, _step(tmp_path, "Category ledger"))
    _assert_only_counts(published)
    assert "1 runner-config gap(s)" in published


def test_a_missing_stack_is_expected_and_quiet(tmp_path):
    _host(tmp_path)
    shutil.rmtree(tmp_path / "stack")
    proc = _step(tmp_path, HOME)
    assert proc.returncode == 0
    published = _published(tmp_path, proc, _step(tmp_path, "Category ledger"))
    _assert_only_counts(published)
    assert "1 expected absence(s)" in published


def test_the_home_run_keeps_its_full_text_for_its_own_account(tmp_path):
    _host(tmp_path)
    kept = tmp_path / "home" / ".local" / "state" / "apiary" / "diagnostics"
    kept.mkdir(parents=True)
    for day in range(1, 16):
        (kept / f"diagnostics-202001{day:02}T000000Z-run1-1.txt").write_text("old")
    (kept / "something-else.txt").write_text("not ours")
    _step(tmp_path, HOME, {"HEALTHZ_DOWN": "1"})
    assert _step(tmp_path, "Category ledger").returncode == 0
    ours = sorted(kept.glob("diagnostics-*"))
    assert len(ours) == 14
    assert ours[0].name.startswith("diagnostics-20200103"), "the oldest go first"
    assert "-run42-" in ours[-1].name
    text = ours[-1].read_text(encoding="utf-8")
    assert f"{MARK} service" in text and f"{MARK} logs" in text
    assert "| fault | dashboard healthz |" in text
    assert stat.S_IMODE(ours[-1].stat().st_mode) == 0o600
    assert stat.S_IMODE(kept.stat().st_mode) == 0o700
    assert (kept / "something-else.txt").exists()
    assert not (tmp_path / "runtmp" / "diagnostics-full.txt").exists()


def test_the_vps_run_keeps_its_full_text_on_the_vps(tmp_path):
    _host(tmp_path)
    _step(tmp_path, EDGE)
    kept = tmp_path / "vps"
    ssh = tmp_path / "bin" / "ssh"
    ssh.write_text(
        f'#!/usr/bin/env bash\nsh -c "${{!#//\\/var\\/lib\\/apiary-diagnostics/{kept}}}"\n',
        encoding="utf-8",
    )
    # The VPS job's ledger is the second step of that name.
    workflow = WORKFLOW.read_text(encoding="utf-8")
    vps_ledger = workflow.rindex("- name: Category ledger")
    assert "diag_keep_over ssh" in workflow[vps_ledger:]
    body = (
        '. "$GITHUB_WORKSPACE/scripts/diagnostics-lib.sh"\n'
        + workflow[workflow.index("diag_ledger_report", vps_ledger) :]
    )
    proc = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", body],
        env=dict(
            os.environ,
            GITHUB_WORKSPACE=str(tmp_path / "workspace"),
            RUNNER_TEMP=str(tmp_path / "runtmp"),
            GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"),
            PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
            VPS_HOST="vps.invalid",
        ),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    _assert_only_counts(_published(tmp_path, proc))
    (full,) = kept.iterdir()
    assert f"{MARK} service" in full.read_text(encoding="utf-8")
    assert stat.S_IMODE(full.stat().st_mode) == 0o600


def test_a_text_that_could_not_be_kept_is_said_out_loud(tmp_path):
    _host(tmp_path)
    (tmp_path / "home").write_text("a file where the directory should be")
    _step(tmp_path, HOME)
    ledger = _step(tmp_path, "Category ledger")
    assert ledger.returncode == 0
    assert "The full text could not be kept." in ledger.stdout
    assert "::warning title=full text not kept::" in ledger.stdout


def test_public_is_the_only_way_into_the_log():
    """A step that writes to the summary or the saved log itself would bypass
    the library, and nothing at run time would notice."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    code = "\n".join(line for line in workflow.splitlines() if not line.strip().startswith("#"))
    assert "GITHUB_STEP_SUMMARY" not in code
    assert "&3" not in code
    assert "DIAG_SUMMARY" not in code
    # The one line a step publishes itself is held to an exact shape.
    assert re.findall(r"^ *public .*$", code, re.MULTILINE) == [
        line
        for line in code.splitlines()
        if "public " in line and "isolation-audit: VERDICT" in line
    ]
    # Every step that inspects something sources the library before it prints.
    for step in (HOME, AUDIT, EDGE, CERT, OIDC, "Category ledger"):
        before = _step_run_body(step).split("diagnostics-lib.sh", 1)[0]
        assert not re.search(r"^\s*(echo|printf|ssh|docker)\b", before, re.MULTILINE), step


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
