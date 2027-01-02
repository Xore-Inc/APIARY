"""Network recordings are copied whole or not at all (#5543, #5599), and the
copier and both watches agree on what a recording is (#5544).

The copier under test is the file the elk_pcap-sync service runs. PCAP_TEST_SH
runs it with another shell, e.g. "busybox sh"."""

from __future__ import annotations

import ctypes
import importlib.util
import os
import shlex
import shutil
import struct
import subprocess
import time
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
STACK = yaml.safe_load((ROOT / "swarm/stacks/elk/stack.yml").read_text())
COPIER = ROOT / "swarm/stacks/elk/configs/pcap-sync.sh"
RULE = ROOT / "swarm/stacks/elk/configs/pcap-recording.ere"
WATCHDOG = ROOT / "scripts/pcap-sync-watchdog.sh"
SH = shlex.split(os.environ.get("PCAP_TEST_SH", "sh"))

spec = importlib.util.spec_from_file_location("pfw", ROOT / "scripts/pcap-flow-watch.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

RECORDINGS = (
    "log.pcap.1700000000",
    "log.pcap.1700000000.5",
    "log.pcap.1700000000.123456",
)
OTHERS = (
    "notes.txt",
    "log.pcap",
    "log.pcap.",
    "log.pcap.1700000000.",
    "log.pcap.1700000000.1234567",
    "log.pcap.1700000000.tmp",
    "log.pcap.1700000000~",
    "xlog.pcap.1700000000",
    ".part.1700000000",
    ".pending.1700000000",
    ".log.pcap.1700000000.part",
    "log-pcap.1700000000",
)


def put(path: Path, data: bytes = b"x" * 100, age: float = 100) -> None:
    path.write_bytes(data)
    os.utime(path, (time.time() - age,) * 2)


def names(folder: Path) -> list[str]:
    return sorted(os.listdir(folder))


class Copier:
    def __init__(self, tmp_path: Path):
        self.src, self.dst, self.work = (tmp_path / n for n in ("src", "dst", "work"))
        for folder in (self.src, self.dst, self.work):
            folder.mkdir()
        self.bin = tmp_path / "bin"
        self.bin.mkdir()

    def env(self) -> dict:
        return dict(
            os.environ,
            PATH=f"{self.bin}:{os.environ['PATH']}",
            PCAP_SYNC_SRC=str(self.src),
            PCAP_SYNC_DST=str(self.dst),
            PCAP_SYNC_TMP=str(self.work),
            PCAP_SYNC_RULE=str(RULE),
        )

    def run(self, passes: int = 2, between: str = "") -> str:
        """So many passes; `between` runs in the pause after the first one."""
        pause = (
            "passes=0\nsleep() { passes=$((passes + 1)); "
            f"[ $passes -lt {passes} ] || exit 0; [ $passes -ne 1 ] || {{ {between or 'true'}; }}; }}\n"
        )
        done = subprocess.run(
            [*SH, "-c", pause + f". {shlex.quote(str(COPIER))}"],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert done.returncode == 0, done.stderr
        return done.stderr

    def stand_in(self, name: str, script: str) -> None:
        tool = self.bin / name
        tool.write_text("#!/bin/sh\n" + script)
        tool.chmod(0o755)

    def health(self) -> int:
        return subprocess.run([*SH, str(COPIER), "health"], env=self.env(), timeout=60).returncode


@pytest.fixture
def copier(tmp_path):
    return Copier(tmp_path)


def test_only_a_finished_recording_is_copied(copier):
    put(copier.src / "log.pcap.100", b"a" * 300, age=50)
    put(copier.src / "log.pcap.200", b"b" * 100, age=50)
    put(copier.src / "newer.txt", age=0)
    copier.run(passes=3)
    assert names(copier.dst) == ["log.pcap.100"]
    # The next file appears: the second one is finished and comes over whole.
    with (copier.src / "log.pcap.200").open("ab") as f:
        f.write(b"b" * 100)
    put(copier.src / "log.pcap.300", age=0)
    copier.run()
    assert names(copier.dst) == ["log.pcap.100", "log.pcap.200"]
    assert (copier.dst / "log.pcap.200").read_bytes() == b"b" * 200


def test_the_time_in_the_name_orders_the_recordings(copier):
    # Equal time stamps, and microseconds that sort differently as text.
    stamp = time.time() - 60
    for name in ("log.pcap.100.9", "log.pcap.100.10", "log.pcap.99.999999"):
        (copier.src / name).write_bytes(b"x")
        os.utime(copier.src / name, (stamp, stamp))
    copier.run()
    assert names(copier.dst) == ["log.pcap.100.9", "log.pcap.99.999999"]


def test_a_recording_that_still_grows_waits(copier):
    put(copier.src / "log.pcap.1", b"a" * 100)
    put(copier.src / "log.pcap.2")
    grow = f"printf more >>{shlex.quote(str(copier.src / 'log.pcap.1'))}"
    copier.run(passes=2, between=grow)
    assert names(copier.dst) == []
    copier.run()
    assert (copier.dst / "log.pcap.1").read_bytes() == b"a" * 100 + b"more"


def test_a_copy_that_breaks_off_is_done_again(copier):
    put(copier.src / "log.pcap.1", b"a" * 5000)
    put(copier.src / "log.pcap.2")
    # The first copy writes half and fails, as on a full disk.
    real = shutil.which("cp")
    flag = copier.bin / "broke"
    copier.stand_in(
        "cp",
        f'[ -e {flag} ] && exec {real} "$@"\n: >{flag}\nshift\nhead -c 2000 "$1" >"$2"\nexit 1\n',
    )
    copier.run(passes=2)
    assert flag.exists()
    assert names(copier.dst) == []
    copier.run(passes=2)
    assert names(copier.dst) == ["log.pcap.1"]
    assert (copier.dst / "log.pcap.1").read_bytes() == b"a" * 5000
    before = (copier.dst / "log.pcap.1").stat()
    copier.run(passes=3)
    after = (copier.dst / "log.pcap.1").stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_a_copy_that_reports_success_but_is_short_is_not_published(copier):
    put(copier.src / "log.pcap.1", b"a" * 5000)
    put(copier.src / "log.pcap.2")
    copier.stand_in("cp", 'shift\nhead -c 2000 "$1" >"$2"\n')
    assert "broke off" in copier.run()
    assert names(copier.dst) == []


def test_what_a_stopped_pass_left_is_removed(copier):
    put(copier.dst / ".part.1", b"half")
    copier.run(passes=1)
    assert names(copier.dst) == []


class Inotify:
    """The events arkime-capture could see in one folder (Linux)."""

    CLOSE_WRITE, MOVED_TO = 0x8, 0x80

    def __init__(self, folder: Path):
        libc = ctypes.CDLL(None, use_errno=True)
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        assert self.fd >= 0
        mask = self.CLOSE_WRITE | self.MOVED_TO
        assert libc.inotify_add_watch(self.fd, os.fsencode(folder), mask) >= 0

    def events(self) -> list[tuple[str, str]]:
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            data = b""
        os.close(self.fd)
        seen = []
        while data:
            _, mask, _, length = struct.unpack_from("iIII", data)
            name = data[16 : 16 + length].rstrip(b"\0").decode()
            seen.append(("close" if mask & self.CLOSE_WRITE else "moved", name))
            data = data[16 + length :]
        return seen


def test_the_final_name_is_announced_once_by_a_close_after_writing(copier):
    """arkime-capture notices a close after writing, not the rename."""
    put(copier.src / "log.pcap.1")
    put(copier.src / "log.pcap.2")
    watch = Inotify(copier.dst)
    copier.run(passes=4)
    seen = [e for e in watch.events() if "log.pcap." in e[1]]
    assert seen == [("moved", "log.pcap.1"), ("close", "log.pcap.1")]


def test_a_rename_that_was_never_announced_is_announced_later(copier):
    put(copier.dst / "log.pcap.1")
    put(copier.dst / ".pending.1", b"")
    copier.run(passes=1)
    assert names(copier.dst) == ["log.pcap.1"]
    assert (copier.dst / "log.pcap.1").read_bytes() == b"x" * 100


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write any file")
def test_an_announcement_that_fails_is_kept_and_does_not_end_the_loop(copier):
    put(copier.dst / "log.pcap.1")
    (copier.dst / "log.pcap.1").chmod(0o444)
    put(copier.dst / ".pending.1", b"")
    put(copier.src / "log.pcap.5")
    put(copier.src / "log.pcap.6")
    assert "cannot announce" in copier.run()
    assert names(copier.dst) == [".pending.1", "log.pcap.1", "log.pcap.5"]


def test_an_empty_recording_still_arrives(copier):
    put(copier.src / "log.pcap.1", b"")
    put(copier.src / "log.pcap.2")
    copier.run()
    assert names(copier.dst) == ["log.pcap.1"]


def test_an_unreadable_source_stops_the_heartbeat(copier):
    copier.src.rmdir()
    copier.run()
    beat = copier.work / ".pcap-sync-heartbeat"
    os.utime(beat, (1000, 1000))
    # Seeded once at the start; no pass renews it.
    assert "cannot be read" in copier.run()
    assert copier.health() != 0


def test_the_healthcheck_counts_recordings_only(copier):
    (copier.work / ".pcap-sync-heartbeat").touch()
    put(copier.src / "log.pcap.1", age=3600)
    put(copier.src / "fresh.txt", age=0)
    assert copier.health() != 0
    put(copier.src / "log.pcap.2", age=5)
    assert copier.health() == 0


def test_the_healthcheck_of_the_stack_runs_the_copier():
    service = STACK["services"]["pcap-sync"]
    assert service["healthcheck"]["test"] == ["CMD", "sh", "/etc/pcap-sync/pcap-sync.sh", "health"]
    targets = {c["source"]: c["target"] for c in service["configs"]}
    assert targets == {
        "pcap_sync_script": "/etc/pcap-sync/pcap-sync.sh",
        "pcap_recording_rule": "/etc/pcap-sync/pcap-recording.ere",
    }


# The same names through all three readers of the rule.


@pytest.mark.parametrize("name", RECORDINGS + OTHERS)
def test_the_copier_takes_recordings_only(name, copier):
    put(copier.src / name)
    put(copier.src / "log.pcap.1800000000")
    copier.run()
    assert (name in names(copier.dst)) is (name in RECORDINGS)


@pytest.mark.parametrize("name", RECORDINGS + OTHERS)
def test_the_flow_watch_counts_recordings_only(name, tmp_path):
    put(tmp_path / name)
    read = flow.newest_recording(str(tmp_path), flow.re.compile(RULE.read_text().strip()))[0]
    assert read == ("ok" if name in RECORDINGS else "empty")


@pytest.mark.parametrize("name", RECORDINGS + OTHERS)
def test_the_watchdog_counts_recordings_only(name, tmp_path):
    only = tmp_path / "only"
    only.mkdir()
    put(only / name)
    out = watchdog(tmp_path, src=only, dst=only)[1]
    assert ("no recording" not in out) is (name in RECORDINGS)


# The watch over arkime-raw.


def assess(src: Path, dst: Path) -> dict:
    return flow.assess_pcap(flow.dt.datetime.now(flow.dt.UTC), str(src), str(dst), 60)


def folders(tmp_path: Path) -> tuple[Path, Path]:
    src, dst = tmp_path / "s", tmp_path / "d"
    src.mkdir()
    dst.mkdir()
    return src, dst


def test_a_new_text_file_does_not_hide_a_standstill(tmp_path):
    src, dst = folders(tmp_path)
    put(dst / "log.pcap.1", age=7200)
    put(dst / "new.txt", age=0)
    put(src / "new.txt", age=0)
    assert assess(src, dst)["state"] == "stale"
    put(dst / "log.pcap.2", age=5)
    assert assess(src, dst)["state"] == "fresh"


def test_empty_and_unreadable_are_two_results(tmp_path):
    src, dst = folders(tmp_path)
    assert assess(src, dst)["dest"] == "empty"
    gone = assess(src, tmp_path / "gone")
    assert gone["dest"] == "unreadable" and gone["state"] == "stale"
    assert "cannot be read" in gone["reason"]
    put(dst / "log.pcap.1", age=5)
    blind = assess(tmp_path / "gone", dst)
    assert blind["source"] == "unreadable" and blind["state"] == "stale"


def test_a_listing_that_fails_part_way_is_unreadable(tmp_path, monkeypatch):
    src, dst = folders(tmp_path)
    put(dst / "log.pcap.1", age=5)
    real = os.scandir

    class Broken:
        def __init__(self, path):
            self.it = real(path)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.it.close()

        def __iter__(self):
            yield from self.it
            raise OSError("I/O error")

    monkeypatch.setattr(flow.os, "scandir", Broken)
    assert assess(src, dst)["dest"] == "unreadable"


def test_the_states_open_different_alarms(tmp_path):
    src, dst = folders(tmp_path)
    keys = set()
    for s, d in ((src, dst), (src, tmp_path / "gone"), (tmp_path / "gone", dst)):
        keys.add(assess(s, d)["reason"][:20])
    put(src / "log.pcap.1", age=5)
    keys.add(assess(src, dst)["reason"][:20])
    assert len(keys) == 4


# The watchdog.


def watchdog(
    tmp_path: Path, *, src: Path, dst: Path, find_fails: str = ""
) -> tuple[int, str, bool]:
    bin_ = tmp_path / "wbin"
    bin_.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.write_text("")
    (bin_ / "docker").write_text(f'#!/bin/sh\necho "$*" >>{calls}\n')
    if find_fails:
        real = shutil.which("find")
        (bin_ / "find").write_text(
            f'#!/bin/sh\n[ "$1" = {shlex.quote(find_fails)} ] && exit 1\nexec {real} "$@"\n'
        )
    for tool in bin_.iterdir():
        tool.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{bin_}:{os.environ['PATH']}",
        PCAP_SRC=str(src),
        PCAP_DST=str(dst),
    )
    done = subprocess.run(["bash", str(WATCHDOG)], env=env, capture_output=True, text=True)
    (bin_ / "find").unlink(missing_ok=True)
    return done.returncode, done.stdout, "service update" in calls.read_text()


def test_only_a_text_file_on_the_source_restarts_nothing(tmp_path):
    src, dst = folders(tmp_path)
    put(src / "new.txt", age=0)
    put(dst / "log.pcap.1", age=7200)
    code, _, restarted = watchdog(tmp_path, src=src, dst=dst)
    assert (code, restarted) == (0, False)


def test_a_new_text_file_at_the_destination_does_not_hide_a_standstill(tmp_path):
    src, dst = folders(tmp_path)
    put(src / "log.pcap.2", age=5)
    put(dst / "log.pcap.1", age=7200)
    put(dst / "new.txt", age=0)
    assert watchdog(tmp_path, src=src, dst=dst)[2]


@pytest.mark.parametrize("which,code", [("dst", 1), ("src", 0)])
def test_a_folder_that_cannot_be_listed_restarts_nothing(tmp_path, which, code):
    src, dst = folders(tmp_path)
    put(src / "log.pcap.2", age=5)
    failing = dst if which == "dst" else src
    rc, out, restarted = watchdog(tmp_path, src=src, dst=dst, find_fails=str(failing))
    assert (rc, restarted) == (code, False)
    assert "cannot be read" in out


def test_an_installed_watchdog_reads_the_rule_beside_it():
    installer = (ROOT / "scripts/install-pcap-sync-watchdog.sh").read_text()
    assert "/usr/local/libexec/apiary-pcap-recording.ere" in installer
    assert "apiary-pcap-recording.ere" in WATCHDOG.read_text()
