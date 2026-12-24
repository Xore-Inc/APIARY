#!/usr/bin/env python3
"""CI guard: a test that touches a live path or the live job queue fails (#4172).

Some CI runners are accounts on machines that also run the stack. A test that
leaves a spool, queue or results path at its default works against production.

`install` puts an audit hook into the current interpreter's site-packages, so
every Python process of that interpreter loads it: test runners, scripts and
their children, with `-I` too. A touch raises, and is written to a log, so that
code which swallows the error, or a child whose exit status nobody reads, still
fails the job in `check`.

Not covered: what a shell, Go or Rust test does in its own process.

    live_path_guard.py install   # once per job, right after the venv exists
    live_path_guard.py check     # last step of the job

With `install --report-only` a touch is logged and goes on, and `check` warns in
the job summary without failing. quality.yml uses that until every kind of
runner has run the guarded jobs without a report (#4172).
"""

from __future__ import annotations

import atexit
import functools
import os
import re
import shutil
import sys
import sysconfig
import traceback
from collections import Counter
from pathlib import Path

# The same pattern is in every worker that refuses to start on a live path
# under CI; scripts/tests/test_4172_live_paths.py keeps them equal.
LIVE_PATH = re.compile(
    r"^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))"
)
# What the stack installs on its hosts. Code that finds a helper there takes
# another way than on a machine without it, so a test must name its own.
INSTALLED_PATH = re.compile(
    r"^(/usr/local/(libexec|sbin|bin|lib)/(apiary|honeypot)|/opt/(apiary-|honeypot-|CAPEv2)"
    r"|/etc/(default|systemd/system)/(apiary|honeypot))"
)
# The networks a host-side tool joins to reach the live store and job queue.
LIVE_NETWORKS = {"apiary-es", "honeynet"}

# The calls that only look raise no audit event. Without a wrapper, exists(),
# is_dir() and is_file() on a live path would pass wherever the path is absent,
# and a test would fail only on a machine that happens to have it.
_LOOKING = ("stat", "lstat", "access", "statvfs", "readlink")

# Audit event -> positions of its path arguments.
_PATH_EVENTS = {
    "open": (0,),
    "os.chdir": (0,),
    "os.getxattr": (0,),
    "os.listxattr": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.link": (0, 1),
    "os.listdir": (0,),
    "os.mkdir": (0,),
    "os.remove": (0,),
    "os.rename": (0, 1),
    "os.rmdir": (0,),
    "os.scandir": (0,),
    "os.setxattr": (0,),
    "os.symlink": (0, 1),
    "os.truncate": (0,),
    "os.utime": (0,),
    "shutil.rmtree": (0,),
    "sqlite3.connect": (0,),
}


class LivePathTouched(BaseException):
    """Not an Exception: `except Exception` in the code under test lets it through."""


def is_live(path: object) -> bool:
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    elif isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    path = os.path.normpath(path)
    return bool(LIVE_PATH.match(path) or INSTALLED_PATH.match(path))


def _live_argument(argv: object) -> str:
    """The first argument of a child process that names a live path or network."""
    if not isinstance(argv, (list, tuple)):
        return ""
    words = [os.fsdecode(a) if isinstance(a, (bytes, os.PathLike)) else str(a) for a in argv]
    for before, word in zip(["", *words], words, strict=False):
        if before == "--network" and word in LIVE_NETWORKS:
            return f"--network {word}"
        # A path by itself, "--flag=/path", or the source of a mount.
        if is_live(word.split("=", 1)[-1].split(":", 1)[0]):
            return word
    return ""


def _log() -> Path:
    return Path(__file__).resolve().with_name("apiary_live_path_guard.log")


_touched: list[str] = []
_report_only = False


def _report(event: str, what: str) -> None:
    where = "".join(traceback.format_stack(limit=12)[:-2])
    line = f"live path touched in a test run (#4172): {event} {what}"
    _touched.append(line)
    try:
        # os.open raises no "open" event for this path: it is not a live one.
        fd = os.open(_log(), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, f"{line}\n  argv: {sys.argv}\n{where}".encode(errors="replace"))
        finally:
            os.close(fd)
    except OSError:
        pass  # the raise below and the exit status still report it
    if not _report_only:
        raise LivePathTouched(line)


def _hook(event: str, args: tuple) -> None:
    if event in _PATH_EVENTS:
        for index in _PATH_EVENTS[event]:
            if index < len(args) and is_live(args[index]):
                _report(event, str(args[index]))
    elif event == "subprocess.Popen" and len(args) > 1:
        found = _live_argument(args[1])
        if found:
            _report(event, found)


def _watch(name: str) -> None:
    real = getattr(os, name)

    @functools.wraps(real)
    def watched(path, *args, **kwargs):
        if is_live(path):
            _report(f"os.{name}", str(path))
        return real(path, *args, **kwargs)

    # shutil and others ask these sets what the function they hold can do.
    for supported in (
        os.supports_dir_fd,
        os.supports_effective_ids,
        os.supports_fd,
        os.supports_follow_symlinks,
    ):
        if real in supported:
            supported.add(watched)
    setattr(os, name, watched)


def _fail_at_exit() -> None:
    if _touched:
        sys.stdout.flush()
        print("\n".join(_touched), file=sys.stderr, flush=True)
        os._exit(70)


def activate(report_only: bool = False) -> None:
    global _report_only
    _report_only = report_only
    if not report_only:
        atexit.register(_fail_at_exit)
    sys.addaudithook(_hook)
    for name in _LOOKING:
        _watch(name)


_REPORT_ONLY_CALL = "activate(report_only=True)"


def install(site_packages: Path, report_only: bool = False) -> None:
    shutil.copyfile(__file__, site_packages / "apiary_live_path_guard.py")
    call = _REPORT_ONLY_CALL if report_only else "activate()"
    (site_packages / "apiary_live_path_guard.pth").write_text(
        f"import apiary_live_path_guard; apiary_live_path_guard.{call}\n", encoding="utf-8"
    )
    (site_packages / "apiary_live_path_guard.log").unlink(missing_ok=True)


def check(site_packages: Path) -> int:
    pth = site_packages / "apiary_live_path_guard.pth"
    if not pth.is_file():
        print("the live path guard is not installed in this interpreter", file=sys.stderr)
        return 2
    log = site_packages / "apiary_live_path_guard.log"
    if not log.is_file():
        print("no test touched a live path")
        return 0
    text = log.read_text(encoding="utf-8", errors="replace")
    print(text, file=sys.stderr)
    if _REPORT_ONLY_CALL not in pth.read_text(encoding="utf-8"):
        return 1
    _warn(text)
    return 0


def _warn(text: str) -> None:
    """A report that does not fail the job still has to be seen."""
    touched = Counter(
        line.partition("(#4172): ")[2]
        for line in text.splitlines()
        if line.startswith("live path touched")
    )
    print(
        f"::warning title=Live path guard (report only)::{len(touched)} live path(s) "
        "touched by this job's tests (#4172)"
    )
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    with open(summary, "a", encoding="utf-8") as handle:
        handle.write(
            "### Warning: tests touched live paths (#4172)\n\n"
            "The guard only reports for now; this does not fail the job.\n\n"
            + "".join(f"- `{what}` ({count}x)\n" for what, count in sorted(touched.items()))
        )


def main(argv: list[str]) -> int:
    site_packages = Path(sysconfig.get_paths()["purelib"])
    if argv in (["install"], ["install", "--report-only"]):
        install(site_packages, report_only=len(argv) == 2)
        print(f"live path guard installed in {site_packages}")
        return 0
    if argv == ["check"]:
        return check(site_packages)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
