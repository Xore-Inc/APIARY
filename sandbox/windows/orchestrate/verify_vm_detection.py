#!/usr/bin/env python3
"""
verify_vm_detection.py — post-build pafish/al-khaser verification pass (#298)

docs/sandbox/windows_kimi/RESEARCH.md #1.2 makes the point that everything
win11-kvm.xml and packer/scripts/01-hardening.ps1 do (SMBIOS/CPUID/disk-serial/
NIC spoofing, Defender/telemetry/UAC disables) is reasoned-through hardening
against *known* checks. The only way to find out what's actually still
detectable is to run real detection tools inside the built guest: pafish
(https://github.com/a0rtega/pafish) and al-khaser
(https://github.com/LordNoteworthy/al-khaser).

Residual tells worth checking for even after everything currently in
win11-kvm.xml is applied (per RESEARCH.md #1.2):
  - rdtsc-forced VM-exit timing (no reliable KVM fix — the hardest one)
  - remaining virtio driver names anywhere in the guest
  - screen resolution (should read as 1920x1080, not a default headless size)
  - system uptime at analysis time

BLOCKED on the golden image existing (#47 and its sub-issues, same as most
of Phases 1-3) — there is nothing to boot and verify against yet. This
script is ready to run the moment win11-sandbox exists; it is not itself
blocked on anything else.

Usage:
  1. Download pafish.exe and al-khaser.exe (or build them) on the analysis
     host — they never touch the internet from inside the guest.
  2. Boot a fresh clone of the golden image with virsh, same as
     run_sample.py's revert_to_golden() (see #358 for why this is a cold
     boot from a fresh CoW clone rather than a snapshot resume).
  3. python3 verify_vm_detection.py --pafish /path/to/pafish.exe \
       --al-khaser /path/to/al-khaser.exe

Writes a timestamped Markdown report to
docs/sandbox/windows/vm-detection-results/, matching the pattern
04-tools.ps1 already uses for C:\\golden_image_provenance.txt: a durable,
checked-in record of what was verified and when, not just a claim in a
comment. Re-run after every golden-image rebuild (#86's scheduled-rebuild
issue) since a later provisioner change could silently reintroduce a tell
one earlier script fixed.

Env vars (shared with run_sample.py):
  VM_HOST, VM_USER, VM_PASS, LIBVIRT_URI, VM_DOMAIN, GOLDEN_IMAGE, VM_DISK
"""

import argparse
import base64
import logging
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

try:
    import winrm
except ImportError:
    winrm = None

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

VM_HOST = os.environ.get("VM_HOST", "10.10.10.2")
VM_USER = os.environ.get("VM_USER", "analyst")
# Must match winrm_pass's actual default in packer/win11-analysis.pkr.hcl --
# same drift as run_sample.py's VM_PASS, fixed there in #358.
VM_PASS = os.environ.get("VM_PASS", "malware123!")
# #956: 'Samples' -> 'Inbox' -- see run_sample.py's own SAMPLE_SHARE
# comment for the full reasoning (pafish's gensandbox_path() flags any
# module path containing "\SAMPLE"; confirmed live in this exact script's
# own pafish run, C:\Samples\pafish.exe read traced!).
SAMPLE_SHARE = f"\\\\{VM_HOST}\\Inbox"
LOGS_SHARE = f"\\\\{VM_HOST}\\Logs"
RESULTS_DIR = (
    Path(__file__).resolve().parents[3] / "docs" / "sandbox" / "windows" / "vm-detection-results"
)


def winrm_run(ps_command: str, timeout: int = 300) -> dict:
    """Run a PowerShell command over WinRM, bounded by `timeout` wall-clock
    seconds.

    session.run_ps() alone does not bound this: WinRM's Receive operation is
    a long-poll the client keeps re-issuing for as long as the remote shell
    command hasn't exited, so a hung remote process (confirmed live: pafish
    waits on a keypress at the end that WinRM never provides, and hung with
    0% CPU for 20+ minutes) blocks here indefinitely no matter what
    read_timeout_sec/operation_timeout_sec are set to -- those only bound a
    single poll round-trip, not the overall loop. run_ps() itself has no
    timeout parameter, so the only way to actually bound it is to run it in
    a thread and give up waiting on that thread.
    """
    if winrm is None:
        raise RuntimeError("pywinrm not installed. Run: pip install pywinrm")
    session = winrm.Session(
        VM_HOST,
        auth=(VM_USER, VM_PASS),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=30,
        operation_timeout_sec=20,
    )
    import concurrent.futures

    # Deliberately not `with ThreadPoolExecutor(...) as pool:` -- confirmed
    # live: that form's __exit__ calls shutdown(wait=True), which blocks
    # synchronously until the abandoned thread finishes before the
    # TimeoutError below can even propagate, silently defeating the timeout
    # exactly the way this function exists to prevent. No shutdown() call at
    # all here is deliberate: the pool and its one thread are simply dropped
    # on timeout, since there is no way to forcibly kill a thread blocked
    # inside pywinrm's HTTP call anyway.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(session.run_ps, ps_command)
    try:
        result = future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise TimeoutError(
            f"WinRM command did not return within {timeout}s -- likely hung "
            f"on the guest (e.g. waiting on stdin). The underlying thread is "
            f"abandoned, not killed; the guest-side process may still be "
            f"running and should be checked/killed separately."
        ) from None
    return {
        "stdout": result.std_out.decode("utf-8", errors="replace"),
        "stderr": result.std_err.decode("utf-8", errors="replace"),
        "status_code": result.status_code,
    }


def push_tool(local_path: Path, remote_name: str):
    subprocess.run(
        [
            "smbclient",
            SAMPLE_SHARE,
            "-U",
            f"{VM_USER}%{VM_PASS}",
            "-c",
            f"put {local_path} {remote_name}",
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    log.info(f"Pushed {local_path} -> C:\\Inbox\\{remote_name}")


def run_tool(remote_name: str, log_name: str, args: str = "", timeout: int = 300) -> dict:
    """Run a tool on the guest and return its exit code plus captured output.

    Uses Start-Process -PassThru -Wait rather than plain redirection so a
    hard failure (e.g. STATUS_DLL_NOT_FOUND, confirmed live for al-khaser
    before #368's VC++ Redistributable fix) is reported as a real,
    non-zero/negative exit code instead of silently looking identical to
    "ran fine and printed nothing."

    pafish (confirmed live) also waits on a keypress after finishing its
    checks; WinRM gives a launched process no interactive stdin, so without
    feeding it something it would finish its real work, write the log, and
    then hang forever at 0% CPU waiting for input that will never come.
    "echo." pipes a single blank line in via -RedirectStandardInput to
    satisfy that read and let the process actually exit.

    al-khaser is NOT actually a hang case, even though it looks identical to
    one from the outside (0% CPU, WinRM timeout) -- confirmed live via
    Get-Process...Threads: WaitReason was ExecutionDelay, i.e. genuinely
    inside a Sleep() call, not stuck. Its own source
    (al-khaser/Al-khaser.cpp) explains why: the default `--sleep`/`--delay`
    is 600 seconds, applied across 9 different timing-check mechanisms run
    sequentially (NtDelayExecution, a sleep loop, SetTimer, timeSetEvent,
    WaitForSingleObject, WaitForMultipleObjects, IcmpSendEcho,
    CreateWaitableTimer, CreateTimerQueueTimer) -- up to 90 minutes for that
    one check category alone, by design (it's testing whether a sandbox's
    sleep-skipping actually accelerates every one of those APIs, not just
    the obvious one). The tool's own --help gives the fix: pass a shorter
    explicit `--sleep N`, matching its own documented example usage.

    #368 (2026-08-04 re-verification): pafish's -ArgumentList was always
    built as `-ArgumentList "{args}"` even when args=='' (pafish's own
    default call site never passes any), which PowerShell's Start-Process
    rejects outright -- "Cannot validate argument on parameter
    'ArgumentList'. The argument is null or empty." $p was never assigned,
    so the trailing `$p.ExitCode` silently evaluated against $null and
    returned nothing. render_section() then treated that empty string as
    "code not in ('0','') is False" i.e. success, so a report that actually
    contained zero pafish output (Start-Process never ran, no log file ever
    created) rendered as a clean, contentless "no tells found" section
    instead of a failure -- every prior #368 run reporting pafish results
    was reporting nothing at all, not a real check. Fixed by only appending
    -ArgumentList when args is non-empty, and by treating an empty exit
    code as a failure rather than success (a genuinely-successful
    Start-Process -PassThru always yields a real $p.ExitCode, even 0).
    """
    log.info(f"Running C:\\Inbox\\{remote_name} {args} ...")
    stdin_path = f"C:\\Logs\\{log_name}.stdin"
    arg_clause = f'-ArgumentList "{args}" ' if args else ""
    out = winrm_run(
        f'"`n" | Out-File -Encoding ascii -NoNewline {stdin_path}; '
        f"$p = Start-Process -FilePath C:\\Inbox\\{remote_name} {arg_clause}-PassThru -Wait "
        f"-WindowStyle Hidden -RedirectStandardInput {stdin_path} "
        f"-RedirectStandardOutput C:\\Logs\\{log_name} "
        f"-RedirectStandardError C:\\Logs\\{log_name}.stderr; "
        f'"EXITCODE=$($p.ExitCode)"',
        timeout=timeout,
    )
    m = re.search(r"EXITCODE=(-?\d*)", out["stdout"])
    exit_code = m.group(1) if m and m.group(1) != "" else "NONE"
    body = winrm_run(
        f'Get-Content C:\\Logs\\{log_name} -Raw; "---STDERR---"; '
        f"Get-Content C:\\Logs\\{log_name}.stderr -Raw"
    )
    return {"exit_code": exit_code, "stdout": body["stdout"]}


def run_tool_insession(
    remote_name: str, log_name: str, args: str = "", timeout: int = 300, poll_interval: int = 3
) -> dict:
    """Same shape as run_tool() above, but launches the tool via a one-shot
    Interactive-logon scheduled task instead of directly over WinRM (#696).

    WinRM-invoked processes land in Session 0, never the interactive desktop
    (Session 1) where the autologon'd analyst session and the living-persona
    daemon (#290) actually run. pafish's "generic reverse turing test"
    checks call session-scoped APIs like GetLastInputInfo() -- from Session
    0 those always read as "traced!" regardless of what is really happening
    on the real desktop, confirmed live during #368's re-verification (see
    that issue's own writeup: two `virsh screenshot` captures 25s apart
    showed a taskbar tooltip that only renders on genuine cursor hover,
    proving Session 1's real input state, while GetLastInputInfo() over
    WinRM in the same window showed idle time tracking wall-clock elapsed
    time almost exactly).

    Same -LogonType Interactive / -RunLevel Highest scheduled-task
    mechanism packer/scripts/07-living-persona.ps1 already validated works
    for exactly this reason: LogonType Interactive runs the task inside the
    named user's *existing* interactive session rather than starting a new
    one, which is what actually lands it in Session 1 here (autologon keeps
    `analyst` perpetually logged into that session -- see run_sample.py's
    own autologon flow).

    The task's own action wraps a small PowerShell script file (written via
    a base64-encoded WriteAllText call, not embedded inline -- avoiding the
    nested-quoting problem of putting Start-Process's own quoted
    -RedirectStandard* arguments inside a scheduled task's single
    -Argument string) rather than the tool binary directly, so the same
    stdin-feed/output-redirection trick run_tool() uses still applies --
    Register-ScheduledTaskAction has no I/O redirection of its own.
    """
    log.info(f"Running C:\\Inbox\\{remote_name} {args} in-session (scheduled task) ...")
    # A per-invocation-unique name, not just per-tool -- confirmed live
    # (2026-08-06 full-pipeline run) that reusing a fixed name across two
    # invocations in quick succession can silently no-op the second
    # Start-ScheduledTask call: Task Scheduler's default MultipleInstances
    # policy (IgnoreNew) is keyed by task path, and a rapid
    # unregister-then-reregister-then-start sequence against the same path
    # raced the scheduler service's own bookkeeping of the first task's
    # "instance running" state -- the second run's wrapper script and
    # exitcode file were never written at all, with no error surfaced
    # anywhere (render_section()'s "FAILED to run -- exit code NONE" is
    # what actually caught it). A fresh name per call sidesteps whatever
    # the exact internal mechanism is, rather than relying on
    # Unregister-ScheduledTask having fully settled before the next call.
    task_name = f"verify-insession-{log_name.replace('.', '-')}-{int(time.time() * 1000)}"
    script_path = f"C:\\Logs\\{task_name}.ps1"
    stdin_path = f"C:\\Logs\\{log_name}.stdin"
    exit_path = f"C:\\Logs\\{log_name}.exitcode"
    arg_clause = f"-ArgumentList '{args}' " if args else ""
    script_body = (
        f"'`n' | Out-File -Encoding ascii -NoNewline '{stdin_path}'\n"
        f"$p = Start-Process -FilePath 'C:\\Inbox\\{remote_name}' {arg_clause}-PassThru -Wait "
        f"-WindowStyle Hidden -RedirectStandardInput '{stdin_path}' "
        f"-RedirectStandardOutput 'C:\\Logs\\{log_name}' "
        f"-RedirectStandardError 'C:\\Logs\\{log_name}.stderr'\n"
        f"\"$($p.ExitCode)\" | Out-File -Encoding ascii -NoNewline '{exit_path}'\n"
    )
    b64 = base64.b64encode(script_body.encode("utf-8")).decode("ascii")
    winrm_run(
        f"[IO.File]::WriteAllText('{script_path}', "
        f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))"
    )

    register_cmd = (
        f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' "
        f"-Argument '-NoProfile -ExecutionPolicy Bypass -File \"{script_path}\"'; "
        f"$principal = New-ScheduledTaskPrincipal -UserId 'analyst' -LogonType Interactive -RunLevel Highest; "
        f"$settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries "
        f"-DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromSeconds({timeout})); "
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $action -Principal $principal "
        f"-Settings $settings -Force | Out-Null; "
        f"Start-ScheduledTask -TaskName '{task_name}'"
    )
    winrm_run(register_cmd, timeout=60)

    deadline = time.time() + timeout
    state = "Running"
    try:
        while time.time() < deadline:
            st = winrm_run(f"(Get-ScheduledTask -TaskName '{task_name}').State", timeout=30)
            state = st["stdout"].strip()
            if state != "Running":
                break
            time.sleep(poll_interval)
    finally:
        # Best-effort cleanup regardless of outcome -- a leftover task from
        # a timed-out run must not confuse the next run_tool_insession call
        # (or a human) using the same task_name.
        try:
            winrm_run(
                f"Unregister-ScheduledTask -TaskName '{task_name}' -Confirm:$false", timeout=30
            )
        except Exception:
            pass

    if state == "Running":
        raise TimeoutError(
            f"{remote_name} did not finish within {timeout}s running in-session "
            f"(scheduled task {task_name} still Running) -- likely hung on the "
            f"guest. The task was unregistered but the guest-side process may "
            f"still be running and should be checked/killed separately."
        )

    exit_out = winrm_run(f"Get-Content '{exit_path}' -ErrorAction SilentlyContinue")
    exit_code = exit_out["stdout"].strip() or "NONE"
    body = winrm_run(
        f"Get-Content 'C:\\Logs\\{log_name}' -Raw; \"---STDERR---\"; "
        f"Get-Content 'C:\\Logs\\{log_name}.stderr' -Raw"
    )
    return {"exit_code": exit_code, "stdout": body["stdout"]}


def run_snippet_insession(
    ps_snippet: str, log_name: str, timeout: int = 60, poll_interval: int = 2
) -> str:
    """Same in-session scheduled-task mechanism as run_tool_insession() (#696),
    for a raw PowerShell snippet instead of a C:\\Inbox\\ binary (#368).

    check_residual_tells()'s screen-resolution read was still going through
    plain winrm_run() -- Session 0, never the interactive desktop (Session 1)
    -- exactly the bug #696/#788 already root-caused and fixed for pafish
    itself, just never carried over to this check. Confirmed live during
    #368's re-verification: a `virsh screenshot` of the actual running
    console showed a full 1920x1080 desktop (matching win11-kvm.xml's
    <video><resolution> hint, itself already verified live to hold from the
    OVMF boot screen onward), while [System.Windows.Forms.Screen]::
    PrimaryScreen.Bounds over plain WinRM reported 1024x768 in the same
    window -- a session-scoped API read from the wrong session, the same
    failure mode GetLastInputInfo() had, not a real residual tell.
    """
    task_name = f"verify-snippet-{log_name.replace('.', '-')}-{int(time.time() * 1000)}"
    script_path = f"C:\\Logs\\{task_name}.ps1"
    out_path = f"C:\\Logs\\{log_name}"
    # $(...) (the subexpression operator), not bare (...) -- confirmed live:
    # PowerShell's plain grouping operator only accepts a single pipeline
    # expression, not a semicolon-separated statement list. Wrapping
    # ps_snippet's Add-Type/$s=.../"..." three-statement sequence in bare
    # parens threw "Missing closing ')' in expression" and silently left
    # out_path never written (Get-Content -ErrorAction SilentlyContinue then
    # returns nothing), which is exactly what happened the first time this
    # ran -- an empty screen_resolution result, not a real one.
    script_body = f"$({ps_snippet}) | Out-File -Encoding utf8 -NoNewline '{out_path}'\n"
    b64 = base64.b64encode(script_body.encode("utf-8")).decode("ascii")
    winrm_run(
        f"[IO.File]::WriteAllText('{script_path}', "
        f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))"
    )

    register_cmd = (
        f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' "
        f"-Argument '-NoProfile -ExecutionPolicy Bypass -File \"{script_path}\"'; "
        f"$principal = New-ScheduledTaskPrincipal -UserId 'analyst' -LogonType Interactive -RunLevel Highest; "
        f"$settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries "
        f"-DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromSeconds({timeout})); "
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $action -Principal $principal "
        f"-Settings $settings -Force | Out-Null; "
        f"Start-ScheduledTask -TaskName '{task_name}'"
    )
    winrm_run(register_cmd, timeout=60)

    deadline = time.time() + timeout
    state = "Running"
    try:
        while time.time() < deadline:
            st = winrm_run(f"(Get-ScheduledTask -TaskName '{task_name}').State", timeout=30)
            state = st["stdout"].strip()
            if state != "Running":
                break
            time.sleep(poll_interval)
    finally:
        try:
            winrm_run(
                f"Unregister-ScheduledTask -TaskName '{task_name}' -Confirm:$false", timeout=30
            )
        except Exception:
            pass

    if state == "Running":
        raise TimeoutError(
            f"in-session snippet ({log_name}) did not finish within {timeout}s "
            f"(scheduled task {task_name} still Running)."
        )

    body = winrm_run(f"Get-Content '{out_path}' -Raw -ErrorAction SilentlyContinue")
    return body["stdout"].strip()


def check_residual_tells() -> dict:
    """The specific checks RESEARCH.md #1.2 calls out beyond what pafish/
    al-khaser cover generically: screen resolution and system uptime.

    Screen resolution is read in-session (see run_snippet_insession's own
    docstring for why plain WinRM gave a false reading here). Uptime and the
    virtio-device scan are not session-scoped APIs -- LastBootUpTime and PnP
    device enumeration reflect real machine-wide state regardless of which
    session queries them -- so those stay on plain winrm_run().
    """
    resolution = run_snippet_insession(
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$s = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; "
        '"$($s.Width)x$($s.Height)"',
        "screen_resolution.txt",
    )
    uptime = winrm_run(
        "(Get-Date) - (gcim Win32_OperatingSystem).LastBootUpTime "
        "| Select-Object -ExpandProperty TotalMinutes"
    )
    virtio = winrm_run(
        "Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'virtio' } "
        "| Select-Object -ExpandProperty Name"
    )
    return {
        "screen_resolution": resolution,
        "uptime_minutes": uptime["stdout"].strip(),
        "virtio_devices": virtio["stdout"].strip() or "(none found)",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pafish", type=Path, help="Path to pafish.exe on the analysis host")
    parser.add_argument("--al-khaser", type=Path, help="Path to al-khaser.exe on the analysis host")
    args = parser.parse_args()

    if not args.pafish and not args.al_khaser:
        parser.error("at least one of --pafish / --al-khaser is required")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    report_path = RESULTS_DIR / f"{ts}.md"

    sections = [f"# VM detection verification — {ts}\n"]

    def render_section(name: str, out: dict) -> str:
        code = out["exit_code"]
        if code not in ("0", ""):
            return (
                f"## {name}\n\n**FAILED to run — exit code {code}.** Not a "
                f'"no tells found" result; this tool did not actually execute. '
                f"Check the exit code against Windows NTSTATUS values (e.g. "
                f"-1073741515 / 0xC0000135 = STATUS_DLL_NOT_FOUND) before "
                f"trusting anything else in this report.\n\n```\n{out['stdout']}\n```\n"
            )
        return f"## {name}\n\n```\n{out['stdout']}\n```\n"

    if args.pafish:
        push_tool(args.pafish, "pafish.exe")
        # #696: pafish's reverse-turing checks are session-scoped and can
        # never pass from WinRM's Session 0 -- run in-session instead so
        # this report reflects the real desktop's (Session 1) input state.
        out = run_tool_insession("pafish.exe", "pafish_out.txt")
        sections.append(render_section("pafish", out))

    if args.al_khaser:
        push_tool(args.al_khaser, "al-khaser.exe")
        # Default --sleep/--delay is 600s x 9 timing mechanisms (up to 90min) --
        # see run_tool()'s docstring. 30s per mechanism (its own documented
        # example) still exercises every timing-evasion check, just without
        # the multi-hour wall-clock cost of the tool's own default.
        out = run_tool("al-khaser.exe", "al_khaser_out.txt", args="--sleep 30", timeout=600)
        sections.append(render_section("al-khaser", out))

    tells = check_residual_tells()
    sections.append(
        "## Residual tells (RESEARCH.md #1.2)\n\n"
        f"- Screen resolution: `{tells['screen_resolution']}` (expected 1920x1080)\n"
        f"- System uptime: `{tells['uptime_minutes']}` minutes\n"
        f"- virtio-named devices: `{tells['virtio_devices']}`\n"
        "- rdtsc-forced VM-exit timing: not automatable from PowerShell — "
        "check pafish/al-khaser timing-check output above; no reliable KVM "
        "fix exists for this one per RESEARCH.md.\n"
    )

    report_path.write_text("\n".join(sections))
    log.info(f"Report written: {report_path}")


if __name__ == "__main__":
    sys.exit(main())
