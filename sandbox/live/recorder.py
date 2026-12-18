#!/usr/bin/env python3
"""Guest screen recording for a sandbox run (#4220).

Takes `virsh screenshot` of the run's libvirt domain at a fixed rate and pipes
the frames into ffmpeg, which runs in a pinned container with no network, no
capabilities, a read-only root and an unprivileged user, and writes one WebM
(VP9) file. The frames never touch the disk.

Bounds: the file stops growing at max_bytes (ffmpeg -fs, so the file is still a
valid, playable WebM); recording stops at max_seconds; a run's recording is an
artifact file in the route's export directory, served by streaming, never put
into a result JSON (#4209). A sidecar <job>.screen.meta (JSON, but never *.json: the importer and the
Workbench reconcile read every *.json in an export directory as a result) carries the facts the
report shows and the expiry the purge timer acts on (recordings-purge.py).

Used by the runners as a module (Recorder) and by run-linux-sample.sh as a CLI:
    recorder.py run --domain D --out FILE.webm --max-seconds S [--fps 1]
                    [--max-bytes N] [--expires-at RFC3339]
which records until SIGTERM, the domain is gone, or a bound is hit.
Stdlib only.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

VIRSH = os.environ.get("VIRSH_PATH", "/usr/bin/virsh")
LIBVIRT_URI = os.environ.get("LIBVIRT_URI", "qemu:///system")
FFMPEG_IMAGE = os.environ.get(
    "SANDBOX_RECORDING_FFMPEG_IMAGE",
    "mwader/static-ffmpeg:9.1@sha256:dd09509d8c2152bfa601c8c20e3dd166bde906d37951b9f7e8bbd922267f5ac9",
)
DEFAULT_MAX_BYTES = int(os.environ.get("SANDBOX_RECORDING_MAX_BYTES", str(64 * 1024 * 1024)))
# The ceiling no configuration can raise: the same as a stored pcap's (256 MiB).
HARD_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_RETENTION_DAYS = 30
WORK_ROOT = Path(
    os.environ.get("SANDBOX_RECORDING_WORK", "/var/lib/honeypot-sandbox/recordings-work")
)
MAX_FPS = 4
OUT_W, OUT_H = 1280, 720


def clamp_bytes(value: int) -> int:
    return max(1024 * 1024, min(int(value), HARD_MAX_BYTES))


def default_expiry(now: datetime | None = None) -> str:
    when = (now or datetime.now(UTC)) + timedelta(days=DEFAULT_RETENTION_DAYS)
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ffmpeg_argv(
    out_dir: Path, name: str, fps: float, max_bytes: int, image: str = FFMPEG_IMAGE
) -> list[str]:
    """The ffmpeg container: stdin frames in, /out/<name> out, nothing else."""
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--pids-limit",
        "256",
        "--memory",
        "768m",
        "--cpus",
        "1.5",
        "-v",
        f"{out_dir}:/out:rw",
        image,
        # Bounded threads: on a many-core host ffmpeg sizes its pools by the
        # core count, and each filter rebuild after a display size change
        # spawned more, until libvpx could not start its tile threads under
        # the pids limit ("Tile encoder thread creation failed").
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-filter_threads",
        "2",
        "-threads",
        "4",
        "-f",
        "image2pipe",
        "-framerate",
        f"{fps:g}",
        "-i",
        "-",
        # One fixed output size, letterboxed, and pinned colour properties: the
        # guest's display changes size (firmware 640x480, then the desktop),
        # and without setparams ffmpeg 9.1 failed to rebuild its scaler after
        # that change and dropped every later frame (a 300-frame run kept 20).
        "-vf",
        f"scale={OUT_W}:{OUT_H}:force_original_aspect_ratio=decrease:flags=bilinear,"
        f"pad={OUT_W}:{OUT_H}:(ow-iw)/2:(oh-ih)/2,setsar=1,format=yuv420p,"
        "setparams=range=tv:colorspace=bt709:color_primaries=bt709:color_trc=bt709",
        "-c:v",
        "libvpx-vp9",
        "-deadline",
        "realtime",
        "-cpu-used",
        "8",
        "-row-mt",
        "1",
        "-b:v",
        "0",
        "-crf",
        "40",
        "-g",
        str(max(1, int(fps * 10))),
        "-fs",
        str(max_bytes),
        "-an",
        f"/out/{name}",
    ]


class Recorder:
    """Records one domain's screen until stop() (or a bound). Never raises into
    the runner: a failed recording leaves `error` set and the run goes on."""

    def __init__(
        self,
        domain: str,
        out_file: Path,
        *,
        fps: float = 1.0,
        max_seconds: int = 900,
        max_bytes: int = DEFAULT_MAX_BYTES,
        expires_at: str = "",
        job: str = "",
        run_id: str = "",
        frame_argv: list[str] | None = None,
    ):
        self.domain = domain
        # #4568: a guest that is not a libvirt domain (the Android emulator) hands
        # its frames over a command that writes one PNG to stdout per call.
        self.frame_argv = list(frame_argv) if frame_argv else None
        self.out_file = Path(out_file)
        self.fps = max(0.2, min(float(fps), MAX_FPS))
        self.max_seconds = max(10, int(max_seconds))
        self.max_bytes = clamp_bytes(max_bytes)
        self.expires_at = expires_at or default_expiry()
        self.job, self.run_id = job, run_id
        self.frames = 0
        self.failed_shots = 0
        self.error = ""
        self.last_shot_error = ""
        self.stopped_by = ""
        self.started = 0.0
        self.ended = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc: subprocess.Popen | None = None
        # Not /tmp: the runners' units can have a private /tmp the Docker daemon
        # does not see.
        WORK_ROOT.mkdir(mode=0o711, parents=True, exist_ok=True)
        self._work = Path(tempfile.mkdtemp(prefix="rec-", dir=WORK_ROOT))
        # mkdtemp's 0700, owned by the ffmpeg container's user; virsh writes
        # the frames here as root.
        if os.geteuid() == 0:
            os.chown(self._work, 65534, 65534)
        self._shot = self._work / "frame"

    # -- lifecycle --
    def start(self) -> "Recorder":
        try:
            self._proc = subprocess.Popen(
                ffmpeg_argv(self._work, "screen.webm", self.fps, self.max_bytes),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=open(self._work / "ffmpeg.log", "wb"),
            )
        except OSError as exc:
            self.error = f"ffmpeg did not start: {exc}"
            return self
        self.started = time.time()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        period = 1.0 / self.fps
        last: bytes | None = None
        tick = time.monotonic()
        while not self._stop.is_set():
            if time.time() - self.started >= self.max_seconds:
                self.stopped_by = "max-seconds"
                break
            frame = self._screenshot()
            if frame is None:
                self.failed_shots += 1
                if self.failed_shots >= 10 and self.frames == 0:
                    self.stopped_by = "no-display"
                    self.error = self.error or f"screenshot failed: {self.last_shot_error}"
                    break
                if not self._domain_running():
                    self.stopped_by = "domain-stopped"
                    break
                frame = last
            if frame is not None:
                # Late frames are filled with the previous one, so the video's
                # timeline stays wall-clock true at the nominal rate.
                behind = max(1, int((time.monotonic() - tick) / period))
                for _ in range(min(behind, 8)):
                    if not self._write(frame):
                        self.stopped_by = self.stopped_by or "encoder-closed"
                        self._stop.set()
                        break
                    self.frames += 1
                    tick += period
                last = frame
            sleep = tick - time.monotonic()
            if sleep > 0:
                self._stop.wait(sleep)
            else:
                tick = time.monotonic()

    def _screenshot(self) -> bytes | None:
        if self.frame_argv:
            return self._command_frame()
        try:
            # virsh creates the file exclusively: a failed attempt can leave an
            # empty one behind (CAPE's guest is caught mid-start), and every
            # later screenshot then failed with "cannot create file".
            self._shot.unlink(missing_ok=True)
            done = subprocess.run(
                [VIRSH, "-c", LIBVIRT_URI, "screenshot", self.domain, "--file", str(self._shot)],
                capture_output=True,
                timeout=20,
            )
            if done.returncode != 0 or not self._shot.exists():
                self.last_shot_error = (done.stderr or b"").decode(errors="replace").strip()[-200:]
                return None
            data = self._shot.read_bytes()
            self._shot.unlink(missing_ok=True)
            return data or None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _command_frame(self) -> bytes | None:
        try:
            done = subprocess.run(self.frame_argv, capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_shot_error = str(exc)[-200:]
            return None
        frame = done.stdout
        # A PNG only, bounded (a 1080x2400 screen is a few MiB at most).
        if (
            done.returncode != 0
            or not frame.startswith(b"\x89PNG\r\n\x1a\n")
            or len(frame) > 32 * 1024 * 1024
        ):
            self.last_shot_error = (done.stderr or b"").decode(errors="replace").strip()[
                -200:
            ] or "no PNG"
            return None
        return frame

    def _domain_running(self) -> bool:
        if self.frame_argv:
            # The runner that started a command-fed recording stops it (SIGTERM).
            return True
        try:
            done = subprocess.run(
                [VIRSH, "-c", LIBVIRT_URI, "domstate", self.domain],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return done.returncode == 0 and done.stdout.strip() == "running"
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _write(self, frame: bytes) -> bool:
        try:
            self._proc.stdin.write(frame)
            self._proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def stop(self) -> dict:
        """Finish the file, move it into place, write the sidecar; the facts."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=60)
        self.stopped_by = self.stopped_by or "run-ended"
        self.ended = time.time()
        if self._proc:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
            try:
                code = self._proc.wait(timeout=180)
                if code != 0:
                    tail = (
                        (self._work / "ffmpeg.log").read_text(errors="replace")[-300:]
                        if (self._work / "ffmpeg.log").exists()
                        else ""
                    )
                    self.error = self.error or f"ffmpeg exited {code}: {tail}".strip()
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self.error = self.error or "ffmpeg did not finish in time"
        produced = self._work / "screen.webm"
        facts = self.facts()
        try:
            if produced.exists() and produced.stat().st_size > 0 and self.frames > 0:
                self.out_file.parent.mkdir(parents=True, exist_ok=True)
                # No chmod: the export directories' default ACL gives the
                # backend (uid 65534) read on what is created in them, and the
                # Linux worker re-installs the file with its own mode and ACL.
                shutil.copyfile(produced, self.out_file)
                facts["file"] = self.out_file.name
                facts["bytes"] = self.out_file.stat().st_size
                facts["truncated"] = facts["bytes"] >= self.max_bytes - 64 * 1024
                self.sidecar().write_text(json.dumps(facts, indent=1))
            else:
                log_tail = (
                    (self._work / "ffmpeg.log").read_text(errors="replace")[-300:]
                    if (self._work / "ffmpeg.log").exists()
                    else ""
                )
                self.error = (
                    self.error or f"no video produced ({self.frames} frames) {log_tail}".strip()
                )
                facts["error"] = self.error
        finally:
            shutil.rmtree(self._work, ignore_errors=True)
        return facts

    def sidecar(self) -> Path:
        return self.out_file.with_name(self.out_file.name.removesuffix(".webm") + ".meta")

    def facts(self) -> dict:
        seconds = round(self.frames / self.fps, 1) if self.fps else 0
        return {
            "version": 1,
            "kind": "screen-recording",
            "job": self.job,
            "run_id": self.run_id,
            "domain": self.domain,
            "file": "",
            "bytes": 0,
            "frames": self.frames,
            "fps": self.fps,
            "seconds": seconds,
            "max_bytes": self.max_bytes,
            "truncated": False,
            "stopped_by": self.stopped_by,
            "content_type": "video/webm",
            "expires_at": self.expires_at,
            "started_at": datetime.fromtimestamp(self.started or time.time(), UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "error": self.error,
        }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--domain", required=True)
    run.add_argument("--out", required=True)
    run.add_argument("--fps", type=float, default=1.0)
    run.add_argument("--max-seconds", type=int, default=900)
    run.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    run.add_argument("--expires-at", default="")
    run.add_argument("--job", default="")
    run.add_argument("--run-id", default="")
    run.add_argument(
        "--frame-cmd-json",
        default="",
        help="#4568: a JSON list, the command that prints one PNG frame (instead of virsh screenshot)",
    )
    args = parser.parse_args(argv)
    frame_argv = None
    if args.frame_cmd_json:
        frame_argv = json.loads(args.frame_cmd_json)
        if (
            not isinstance(frame_argv, list)
            or not frame_argv
            or not all(isinstance(a, str) and a for a in frame_argv)
            or not frame_argv[0].startswith("/")
        ):
            parser.error(
                "--frame-cmd-json must be a JSON list of strings with an absolute program path"
            )
    rec = Recorder(
        args.domain,
        Path(args.out),
        fps=args.fps,
        max_seconds=args.max_seconds,
        max_bytes=args.max_bytes,
        expires_at=args.expires_at,
        job=args.job,
        run_id=args.run_id,
        frame_argv=frame_argv,
    )
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    rec.start()
    while not done.is_set() and rec._thread and rec._thread.is_alive():
        done.wait(1.0)
    facts = rec.stop()
    print(json.dumps(facts))
    return 0 if facts.get("file") else 1


if __name__ == "__main__":
    sys.exit(main())
