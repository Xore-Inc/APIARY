#!/usr/bin/env python3
"""Exercise cape-worker.py's status.json discipline (#319 follow-up).

No CAPE service involved -- write_status() only ever globs REQUEST_DIR and
RESULTS_DIR, and drain()'s empty-queue path returns before it ever
constructs a CapeClient, so both are testable without stubbing CAPE's API at
all. That is deliberately as far as this file goes: the submit/poll/report
round trip already has its own live acceptance test (--selftest
--round-trip, #318, documented in the worker's own module docstring) rather
than a mocked one here, the same division ghidra-worker.py's own test suite
draws between its stubbed spool-discipline tests and full_capabilities.py's
against-the-real-tree checks.

Usage: sandbox/cape/worker/tests/test_cape_worker.py
"""

import importlib.util
import json
import os
import tempfile
from pathlib import Path

WORKER = str(Path(__file__).resolve().parent.parent / "cape-worker.py")

# The worker's defaults are the sandbox host's own spools, run data, helpers and
# services (#4172). Each is replaced before the module reads them: a helper that
# happens to be installed must not change what a test does.
ROOT = tempfile.mkdtemp(prefix="cape-test-root-")
for name, leaf in {
    "CAPE_REQUEST_DIR": "requests",
    "CAPE_RESULTS_DIR": "results",
    "CAPE_SAMPLES_DIR": "samples",
    "CAPE_COWRIE_DOWNLOADS_DIR": "cowrie-downloads",
    "CAPE_UPLOAD_DIR": "uploads",
    "CAPE_LOCK": "cape-worker.lock",
    "CAPE_KVM_SHARED_LOCK": "kvm.lock",
    "CAPE_NETGW": "netgw.py",
    "CAPE_NETGW_RUNS": "netgw-runs",
    "CAPE_LIVE_SESSION": "live_session.py",
    "CAPE_ANALYSES_DIR": "analyses",
    "CAPE_IDS_PY": "sbx_ids.py",
    "CAPE_ISOLATION_GATE": "bridge-isolation.sh",
}.items():
    os.environ[name] = os.path.join(ROOT, leaf)
os.environ["CAPE_DIONAEA_VOLUME"] = "apiary-test-no-such-volume-dionaea"
os.environ["CAPE_DASHBOARD_STATE_VOLUME"] = "apiary-test-no-such-volume-state"
os.environ["CAPE_API_BASE"] = "http://127.0.0.1:1"

fails = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


def load_worker(request_dir: Path, results_dir: Path):
    spec = importlib.util.spec_from_file_location("cape_worker", WORKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.REQUEST_DIR = request_dir
    mod.RESULTS_DIR = results_dir
    return mod


def test_write_status_counts_match_ghidra_worker_shape():
    """Same field names/glob patterns as ghidra-worker.py's write_status(),
    so a future loadCapeStatus() can reuse loadGhidraStatus()'s staleness and
    live-recheck logic almost verbatim (see write_status()'s own docstring).
    """
    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        req.mkdir()
        res.mkdir()
        worker = load_worker(req, res)

        for name in [
            "1" * 64 + ".request",
            "2" * 64 + ".request.running",
            "3" * 64 + ".request.failed",
        ]:
            (req / name).write_text("")
        (res / ("4" * 64 + "_cape.json")).write_text("{}")
        (res / ("5" * 64 + "_cape.json")).write_text("{}")

        worker.write_status()
        status = json.loads((res / "status.json").read_text())

        check(status["queued"] == 1, f"queued counts *.request only: {status}")
        check(status["running"] == 1, f"running counts *.request.running: {status}")
        check(status["failed"] == 1, f"failed counts *.request.failed: {status}")
        check(status["done"] == 2, f"done counts *_cape.json in RESULTS_DIR: {status}")
        check(
            status["version"] == worker.RESULT_VERSION, f"version matches RESULT_VERSION: {status}"
        )
        check("updated_at" in status and status["updated_at"], f"updated_at is set: {status}")


def test_write_status_is_atomic():
    """Written via a temp file + os.replace, same discipline write_result()
    itself already holds to -- a reader must never see a half-written file.
    """
    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        req.mkdir()
        res.mkdir()
        worker = load_worker(req, res)
        worker.write_status()
        check(not (res / ".status.json.tmp").exists(), "temp file is not left behind")
        check((res / "status.json").exists(), "status.json was written")


def test_drain_and_write_result_keep_the_backend_grant():
    """#4049: chmod 0700 recomputes the ACL mask and silently removes the
    dashboard backend's grant, so every chmod is followed by a setfacl."""
    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        worker = load_worker(req, res)
        calls = []

        class Done:
            returncode = 0

        worker.subprocess.run = lambda cmd, **kw: calls.append(cmd) or Done()
        worker.drain()
        targets = {c[-1]: c[2] for c in calls if c[0] == "setfacl"}
        check(
            targets.get(str(req), "").startswith("u:65534:rwx,mask::rwx"),
            f"requests spool: backend rwx re-granted after chmod: {targets}",
        )
        check(
            targets.get(str(res), "").startswith("u:65534:rx,mask::rx"),
            f"results spool: backend rx re-granted after chmod: {targets}",
        )
        calls.clear()
        worker.write_result("a" * 64, {"exit_status": "ok"})
        check(
            any(
                c[0] == "setfacl" and c[-1].endswith("_cape.json") and "u:65534:r," in c[2]
                for c in calls
            ),
            f"result file: backend read re-granted after chmod 0600: {calls}",
        )


def test_result_score_is_cape_malscore():
    """#4049: CAPE reports the score as top-level `malscore`; `info` has none,
    so every result carried score null before."""
    with tempfile.TemporaryDirectory() as td:
        worker = load_worker(Path(td) / "req", Path(td) / "res")
        worker.acquire_kvm_lock = lambda: None
        worker.fresh_inetsim = lambda: None

        class Client:
            def __init__(self, report):
                self._report = report

            def submit(self, sample):
                return 7

            def wait(self, task_id):
                return "reported"

            def report(self, task_id):
                return self._report

        sha = "b" * 64
        got = worker.analyse_one(
            Client(
                {
                    "malscore": 9.0,
                    "info": {},
                    "signatures": [{"name": "x"}],
                    "target": {"category": "file"},
                }
            ),
            sha,
            Path("/x"),
            "t",
        )
        check(got["score"] == 9.0, f"score is malscore: {got['score']}")
        check(got["signatures"][0]["name"] == "x", "signatures carried")
        got = worker.analyse_one(Client({"info": {"score": 4.0}}), sha, Path("/x"), "t")
        check(got["score"] == 4.0, f"falls back to info.score: {got['score']}")
        got = worker.analyse_one(Client({}), sha, Path("/x"), "t")
        check(got["score"] is None, f"no score stays null: {got['score']}")


def test_drain_empty_queue_still_writes_status():
    """An empty spool must not skip status.json -- otherwise a quiet
    honeypot (zero submissions) is indistinguishable from a dead worker,
    exactly the case ghidra-worker.py's own drain() comment calls out.
    """
    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        worker = load_worker(req, res)
        rc = worker.drain()
        check(rc == 0, f"drain() on an empty queue returns 0, got {rc}")
        check((res / "status.json").exists(), "drain() wrote status.json for an empty queue")
        status = json.loads((res / "status.json").read_text())
        counts = {k: status[k] for k in ("queued", "running", "failed", "done")}
        check(
            counts == {"queued": 0, "running": 0, "failed": 0, "done": 0},
            f"empty queue reports all-zero counts: {status}",
        )


def test_drain_sweeps_stale_running_claims():
    """#2246: a .request.running whose owner died -- old mtime past
    STALE_RUNNING_SECS -- is converted to .failed plus an interrupted-error
    result on the next drain start, and status.json's running count returns
    to 0 without anyone rm'ing the file by hand. A fresh claim (recent
    mtime) must be left strictly alone.
    """
    import os
    import time as time_mod

    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        req.mkdir()
        res.mkdir()
        worker = load_worker(req, res)
        worker.STALE_RUNNING_SECS = 1000

        stale_sha = "a" * 64
        fresh_sha = "b" * 64
        stale = req / (stale_sha + ".request.running")
        fresh = req / (fresh_sha + ".request.running")
        stale.write_text("")
        fresh.write_text("")
        old = time_mod.time() - 5000
        os.utime(stale, (old, old))

        rc = worker.drain()

        check(rc == 0, f"drain() still returns 0 when it only swept: {rc}")
        check(not stale.exists(), "stale claim no longer sits in the spool")
        check((req / (stale_sha + ".request.failed")).exists(), "stale claim converted to .failed")
        fresh_ok = fresh.exists()
        check(fresh_ok, "recent claim is NOT swept (age below threshold)")

        result = json.loads((res / (stale_sha + "_cape.json")).read_text())
        check(
            result["exit_status"] == "error",
            f"swept claim produces an error result: {result['exit_status']}",
        )
        check(
            "#2246" in result["error"],
            f"error text records the sweep reason: {result['error'][:80]}",
        )

        status = json.loads((res / "status.json").read_text())
        check(
            status["running"] == (1 if fresh_ok else 0),
            f"running count reflects only unswept claims: {status}",
        )
        check(status["failed"] == 1, f"swept claim counted failed: {status}")


def test_unexpected_exception_records_failure_and_continues():
    """#2246: a non-CapeError exception mid-drain (json.JSONDecodeError from
    a proxy error page, MemoryError on a huge report, ...) must not kill the
    process or strand its claim -- the sample gets the same error-result
    envelope a CapeError would, its claim becomes .failed, and queued
    siblings behind it still complete.
    """
    sha_bad = "c" * 64
    sha_good = "d" * 64

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def ready(self):
            return True

    def fake_analyse_one(client, sha, sample, requested_at):
        if sha == sha_bad:
            raise RuntimeError("boom - injected non-domain failure")
        return {
            "version": 1,
            "sha256": sha,
            "requested_at": requested_at,
            "started_at": "",
            "completed_at": "",
            "exit_status": "ok",
            "task_id": 1,
            "cape_status": "reported",
            "route": "drop",
            "score": 0,
            "category": "",
            "signatures": [],
            "report": {},
        }

    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        req.mkdir()
        res.mkdir()
        samples = Path(td) / "samples"
        samples.mkdir()
        worker = load_worker(req, res)
        worker.SAMPLES_DIR = samples
        worker.CapeClient = FakeClient
        worker.analyse_one = fake_analyse_one
        worker.isolation_problem = lambda: None

        for sha in (sha_bad, sha_good):
            (req / (sha + ".request")).write_text("")
            (samples / sha).write_bytes(b"MZ")

        rc = worker.drain()

        check(rc == 0, f"a caught unexpected exception does not fail drain(): {rc}")
        bad_result = json.loads((res / (sha_bad + "_cape.json")).read_text())
        check(
            bad_result["exit_status"] == "error" and "RuntimeError" in bad_result["error"],
            f"unexpected failure recorded in the error envelope: {bad_result['error'][:80]}",
        )
        good_result = json.loads((res / (sha_good + "_cape.json")).read_text())
        check(
            good_result["exit_status"] == "ok",
            f"sample queued behind the failure still completed: {good_result['exit_status']}",
        )
        leftovers = sorted(p.name for p in req.iterdir())
        check(
            leftovers == [sha_bad + ".request.failed"],
            f"no stranded claims anywhere in the spool: {leftovers}",
        )

        status = json.loads((res / "status.json").read_text())
        check(
            status["running"] == 0, f"running count back to 0 without manual intervention: {status}"
        )
        check(status["done"] == 2, f"both results counted done: {status}")


def test_drain_refuses_to_submit_when_isolation_fails():
    """#4049: virbr-cape not isolated means nothing is handed to CAPE and the
    spool stays exactly as it was, the same contract as an unready CAPE."""
    sha = "e" * 64
    submitted = []

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def ready(self):
            return True

    with tempfile.TemporaryDirectory() as td:
        req, res = Path(td) / "req", Path(td) / "res"
        req.mkdir()
        res.mkdir()
        worker = load_worker(req, res)
        worker.CapeClient = FakeClient
        worker.analyse_one = lambda *args: submitted.append(args)
        worker.isolation_problem = lambda: "FAIL: virbr-cape is in firewalld zone drop"
        (req / (sha + ".request")).write_text("")

        rc = worker.drain()

        check(rc == 1, f"drain() reports the refusal: {rc}")
        check(submitted == [], "nothing was submitted to CAPE")
        check(
            sorted(p.name for p in req.iterdir()) == [sha + ".request"],
            "the request is left untouched",
        )


def test_missing_gate_is_a_problem_not_a_pass():
    with tempfile.TemporaryDirectory() as td:
        worker = load_worker(Path(td), Path(td))
        worker.ISOLATION_GATE = str(Path(td) / "no-such-gate.sh")
        problem = worker.isolation_problem()
        check(
            problem is not None and "did not run" in problem,
            f"missing gate fails closed: {problem}",
        )


def test_resolve_sample_from_capture_roots_verifies_content():
    """#4049: a request is resolved against the capture roots when nothing is
    staged in SAMPLES_DIR; only content that hashes to the request counts."""
    import hashlib

    with tempfile.TemporaryDirectory() as td:
        worker = load_worker(Path(td), Path(td))
        worker.SAMPLES_DIR = Path(td) / "samples"
        worker.SAMPLES_DIR.mkdir()
        captures = Path(td) / "captures"
        captures.mkdir()
        worker._payload_roots = lambda: [captures]
        body = b"MZ sample bytes"
        sha = hashlib.sha256(body).hexdigest()
        (captures / "395e5fb381b50a61445ae4dcc8d33f53").write_bytes(body)
        found = worker.resolve_sample(sha)
        check(
            found == captures / "395e5fb381b50a61445ae4dcc8d33f53",
            f"MD5-named capture resolved by content: {found}",
        )
        (captures / sha).write_bytes(body)
        check(worker.resolve_sample(sha) == captures / sha, "hash-named capture preferred")
        liar = "e" * 64
        (captures / liar).write_bytes(body)
        check(
            worker.resolve_sample(liar) is None, "a file merely named after a hash is not trusted"
        )
        (worker.SAMPLES_DIR / liar).write_bytes(b"staged")
        check(
            worker.resolve_sample(liar) == worker.SAMPLES_DIR / liar,
            "a staged sample in SAMPLES_DIR wins",
        )


def test_fresh_inetsim_restarts_the_unit_and_fails_closed():
    """#4057: INetSim is restarted before every analysis; a failed restart
    stops the analysis instead of running it without a fake internet."""
    import subprocess as sp

    with tempfile.TemporaryDirectory() as td:
        worker = load_worker(Path(td), Path(td))
        calls = []

        class Done:
            def __init__(self, rc):
                self.returncode, self.stdout, self.stderr = rc, "", "unit failed"

        worker.subprocess.run = lambda argv, **kw: calls.append(argv) or Done(0)
        worker.INETSIM_UNIT = "honeypot-cape-inetsim.service"
        worker.fresh_inetsim()
        check(
            calls == [["systemctl", "restart", "honeypot-cape-inetsim.service"]],
            f"restart issued: {calls}",
        )
        worker.subprocess.run = lambda argv, **kw: Done(1)
        try:
            worker.fresh_inetsim()
            check(False, "a failed restart raises")
        except worker.CapeError as error:
            check("did not restart" in str(error), f"a failed restart raises CapeError: {error}")
        worker.INETSIM_UNIT = ""
        worker.subprocess.run = lambda argv, **kw: check(False, "no restart when disabled")
        worker.fresh_inetsim()
        worker.subprocess.run = sp.run


def test_network_mode_options_are_validated_and_start_the_gateway():
    """#4102 phase 3: an unknown mode is refused, never defaulted; a real
    mode starts its gateway through netgw.py and tears it down."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        worker = load_worker(td, td)
        sample = td / "s.bin"
        sample.write_bytes(b"MZ" + b"\0" * 100)
        plan = worker.RunPlan({"network_mode": "tor", "tor_exit_country": "DE"}, sample)
        check(
            plan.network_mode == "tor" and plan.tor_exit_country == "de",
            "tor mode and country are read",
        )
        check(
            plan.describe()["applied"]["network_mode"] == "tor", "the record shows the applied mode"
        )
        check(worker.RunPlan({}, sample).network_mode == "isolated", "no mode means isolated")
        for bad in (
            {"network_mode": "open"},
            {"network_mode": "tor", "tor_exit_country": "de}\nX"},
            {"network_mode": "tor", "tls_intercept": True},
        ):
            try:
                worker.RunPlan(bad, sample)
                check(False, f"refused {bad}")
            except worker.CapeError:
                check(True, f"refused {bad}")
        calls = []

        class Done:
            returncode, stdout, stderr = 0, "", ""

        worker.NETGW_RUNS = td / "runs"
        worker.subprocess.run = lambda argv, **kw: calls.append(argv) or Done()
        worker.netgw_up(plan, "ab" * 32, "cape-job", td / "runs" / "cape-job")
        up = calls[-1]
        check(
            "up" in up
            and "cape" in up
            and "--mode" in up
            and "tor" in up
            and "--tor-country" in up
            and "de" in up,
            f"up call: {up[-12:]}",
        )
        check(
            "--pipe" not in up and "--wait" in up,
            "systemd-run is called without --pipe (it fails inside the worker's sandbox)",
        )
        cap = int(up[up.index("--cap-seconds") + 1])
        check(cap == plan.timeout + 300, f"cap is the task timeout plus 300 s: {cap}")
        worker.netgw_down("cape-job", td / "runs" / "cape-job")
        check("down" in calls[-1], "down call issued")

        class Failed:
            returncode, stdout, stderr = 1, "", "gate failed"

        worker.subprocess.run = lambda argv, **kw: Failed()
        try:
            worker.netgw_up(plan, "ab" * 32, "cape-job", td / "runs" / "x")
            check(False, "a gateway that does not start stops the analysis")
        except worker.CapeError as error:
            check(
                "did not start" in str(error),
                f"a gateway that does not start stops the analysis: {error}",
            )


def test_a_huge_report_is_bounded_before_it_is_stored():
    """#4196: a long call trace made one stored result 87 MB and OOM-killed the backend reading it."""
    with tempfile.TemporaryDirectory() as td:
        worker = load_worker(Path(td), Path(td))
        small = {
            "signatures": [1],
            "behavior": {"processes": [{"pid": 1, "calls": [{"api": "x"}] * 5}]},
        }
        check(
            worker.bound_report(small) is small and "report_truncated" not in small,
            "a small report is stored as it is",
        )
        big = {
            "signatures": [1],
            "info": {"id": 7},
            "behavior": {
                "processes": [
                    {
                        "pid": n,
                        "process_name": f"p{n}.exe",
                        "calls": [
                            {"api": "NtWriteFile", "arguments": ["x" * 200]} for _ in range(4000)
                        ],
                    }
                    for n in range(4)
                ]
            },
        }
        out = worker.bound_report(big, limit=200_000)
        check(
            len(json.dumps(out)) <= 200_000,
            f"the bounded report fits the limit ({len(json.dumps(out))} bytes)",
        )
        procs = out["behavior"]["processes"]
        check(
            all(
                p["pid"] == n and p["calls_truncated"] and p["calls_total"] == 4000
                for n, p in enumerate(procs)
            ),
            "every process is kept and says how many calls it had",
        )
        check(
            out["report_truncated"]["original_bytes"] > 200_000
            and out["signatures"] == [1]
            and out["info"] == {"id": 7},
            "the rest of the report is untouched and the cut is recorded",
        )


def test_live_video_options_and_marker_meta():
    """#4220: live interactivity needs live video and turns the human module off;
    the run id and recording expiry come from the marker, validated."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        worker = load_worker(td, td)
        sample = td / "s.bin"
        sample.write_bytes(b"MZ" + b"\0" * 100)
        plan = worker.RunPlan({"live_video": True, "interactivity": "live"}, sample)
        check(
            plan.live_video and plan.live_interactive and "nohuman=1" in plan.options,
            "live control: live video on, human module off",
        )
        check(
            plan.describe()["applied"]["analyst_control"] is True,
            "the record shows analyst control",
        )
        check(not worker.RunPlan({}, sample).live_video, "live video is off by default")
        try:
            worker.RunPlan({"interactivity": "live"}, sample)
            check(False, "live interactivity without live video is refused")
        except worker.CapeError:
            check(True, "live interactivity without live video is refused")
        request = td / "x.request"
        request.write_text(
            json.dumps(
                {
                    "version": 1,
                    "options": {"live_video": True},
                    "run_id": "run_0123abcd",
                    "recording_expires_at": "2027-01-01T00:00:00Z",
                }
            )
        )
        plan = worker.RunPlan.from_request(request, sample)
        check(
            plan.run_id == "run_0123abcd" and plan.recording_expires_at == "2027-01-01T00:00:00Z",
            "marker meta is read",
        )
        request.write_text(
            json.dumps(
                {"version": 1, "options": {}, "run_id": "../x", "recording_expires_at": "soon"}
            )
        )
        plan = worker.RunPlan.from_request(request, sample)
        check(plan.run_id == "" and plan.recording_expires_at == "", "bad marker meta is dropped")
        check(
            worker.live_unit_name("cape-abc/../x y") == "apiary-live-cape-abc----x-y",
            "unit name is sanitised",
        )


def test_control_modes_live_feeds_and_the_live_suricata_pass():
    """#4370: manual/hybrid hand the guest between the analyst and CAPE's human
    module (apiary_control, no nohuman); the live unit gets the task's feeds and
    the control session; Suricata follows the capture and is stopped after."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        worker = load_worker(td, td)
        sample = td / "s.bin"
        sample.write_bytes(b"MZ" + b"\0" * 100)
        live = {"live_video": True, "interactivity": "live"}
        hybrid = worker.RunPlan({**live, "control_mode": "hybrid"}, sample)
        check(
            "apiary_control=hybrid" in hybrid.options and "nohuman=1" not in hybrid.options,
            f"hybrid options: {hybrid.options}",
        )
        manual = worker.RunPlan(
            {**live, "control_mode": "manual", "idle_fallback_seconds": 45}, sample
        )
        applied = manual.describe()["applied"]
        check(
            applied["control_mode"] == "manual"
            and applied["idle_fallback_seconds"] == 45
            and "45 s" in applied["who_drives"],
            f"manual record: {applied['who_drives']}",
        )
        check(
            applied["human_module"] is True,
            "manual keeps CAPE's human module (paused until the fallback)",
        )
        auto = worker.RunPlan(live, sample)
        check(
            auto.control_mode == "automatic"
            and "nohuman=1" in auto.options
            and "analyst for the whole run" in auto.who_drives(),
            "automatic with interactivity live keeps CAPE's behaviour (human module off)",
        )
        for bad in (
            {"control_mode": "hybrid"},
            {**live, "control_mode": "remote"},
            {**live, "control_mode": "manual", "idle_fallback_seconds": 3},
        ):
            try:
                worker.RunPlan(bad, sample)
                check(False, f"refused {bad}")
            except worker.CapeError:
                check(True, f"refused {bad}")
        profile = worker.RunPlan({"automation_profile": "auto"}, sample).describe()["applied"][
            "automation_profile"
        ]
        check(
            profile.startswith("not applied"),
            "an automation profile is recorded as not applied on CAPE",
        )

        worker.NETGW_RUNS = td / "runs"
        worker.CAPE_ANALYSES = td / "analyses"
        feeds = worker.live_feeds(31, td / "runs" / "job", "/x/eve.json")
        check(
            feeds["pcap"].endswith("/31/dump.pcap")
            and feeds["cape_logs"].endswith("/31/logs")
            and feeds["cape_files"].endswith("/31/files.json"),
            "the feeds are the task's own files",
        )
        check(
            feeds["guest_net"] == "10.40.50."
            and feeds["eve"] == "/x/eve.json"
            and feeds["actions"].endswith("job/actions.jsonl"),
            f"feeds: {feeds}",
        )
        calls = []

        class Done:
            returncode, stdout, stderr = 0, "", ""

        worker.subprocess.run = lambda argv, **kw: calls.append(argv) or Done()
        manual.run_id = "run_0123abcd"
        unit = worker.live_start(
            manual, "ab" * 32, "cape-job", 31, td / "runs" / "cape-job", "/x/eve.json"
        )
        argv = calls[-1]
        check(
            unit == "apiary-live-cape-job" and "--feeds-json" in argv and "--control-mode" in argv,
            "the live unit gets feeds and control",
        )
        sent = json.loads(argv[argv.index("--feeds-json") + 1])
        check(
            sent["cape_logs"].endswith("/31/logs")
            and argv[argv.index("--idle-fallback") + 1] == "45",
            "feeds and idle fallback passed",
        )
        ids_py = td / "sbx_ids.py"
        ids_py.write_text("")
        worker.IDS_PY = str(ids_py)
        eve = worker.ids_follow_start(31, "cape-job", 120)
        follow = calls[-1]
        check(
            eve.endswith("cape-job/ids/eve.json")
            and "follow" in follow
            and "--unit=apiary-ids-cape-job" in follow,
            f"follow: {follow[:6]}",
        )
        check(
            follow[follow.index("--pcap") + 1].endswith("/31/dump.pcap") and "--wait" not in follow,
            "follow reads CAPE's capture and runs beside the task",
        )
        (td / "runs" / "cape-job" / "ids").mkdir(parents=True)
        (td / "runs" / "cape-job" / "ids" / "summary.json").write_text(
            json.dumps({"status": "ok", "mode": "live", "alerts_total": 2})
        )
        record = worker.ids_follow_finish(31, "cape-job")
        check(
            calls[-1][:2] == ["systemctl", "stop"] and record["mode"] == "live",
            "finish stops the unit and reads the record",
        )
        actions = td / "a.jsonl"
        actions.write_text(
            '{"seq":1,"t":1.5,"actor":"system","by":"system","action":"session","detail":{"drives":"automation"},"x":1}\nnot json\n'
        )
        got = worker.read_actions(actions)
        check(
            got
            == [
                {
                    "seq": 1,
                    "t": 1.5,
                    "actor": "system",
                    "by": "system",
                    "action": "session",
                    "detail": {"drives": "automation"},
                }
            ],
            f"actions: {got}",
        )


def test_clicker_labels_and_cursor_path():
    """#4182: the CAPE guest's clicker answers the same buttons as the Windows
    guests' watcher and moves the cursor in small steps, never a jump."""
    import sys
    import types

    abstracts = types.ModuleType("lib.common.abstracts")
    abstracts.Auxiliary = type("Auxiliary", (), {"__init__": lambda self, o=None, c=None: None})
    for name in ("lib", "lib.common"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["lib.common.abstracts"] = abstracts
    path = (
        Path(__file__).resolve().parents[2]
        / "capev2-overrides/analyzer/windows/modules/auxiliary/apiary_clicker.py"
    )
    spec = importlib.util.spec_from_file_location("apiary_clicker", path)
    clicker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(clicker)
    check(
        clicker.wanted("&OK") and clicker.wanted(" Yes ") and clicker.wanted("Next >"),
        "clicker answers OK/Yes/Next",
    )
    check(
        not clicker.wanted("Cancel") and not clicker.wanted("No"), "clicker never presses Cancel/No"
    )
    steps = clicker.path((0, 0), (600, 300), 8, lambda a, b: 0)
    check(len(steps) == 8 and steps[-1] == (600, 300), "the cursor path ends on the button")
    check(
        all(abs(b[0] - a[0]) <= 80 for a, b in zip([(0, 0), *steps[:-1]], steps, strict=True)),
        "the cursor never jumps",
    )
    check(
        not clicker.ApiaryClicker({"nohuman": "1"}).enabled,
        "clicker is off when nobody drives (nohuman)",
    )
    check(
        not clicker.ApiaryClicker({"apiary_clicker": "0"}).enabled,
        "clicker is off with apiary_clicker=0",
    )
    check(clicker.ApiaryClicker({}).enabled, "clicker is on by default")
    hostkeys = types.ModuleType(clicker.HOSTKEYS)
    import threading

    hostkeys.PAUSED = threading.Event()
    sys.modules[clicker.HOSTKEYS] = hostkeys
    check(not clicker.analyst_drives(), "the clicker runs while the automation drives")
    hostkeys.PAUSED.set()
    check(clicker.analyst_drives(), "the clicker holds still while the analyst drives")
    del sys.modules[clicker.HOSTKEYS]


def test_collect_replay_grants_the_backend_and_returns_the_facts():
    """#4429: the live unit's replay files become readable by the backend and
    their facts go into the result; the meta file is consumed."""
    with tempfile.TemporaryDirectory() as tmp:
        req, res = Path(tmp) / "req", Path(tmp) / "res"
        req.mkdir()
        res.mkdir()
        mod = load_worker(req, res)
        granted = []
        mod.grant_backend = lambda path, spec: granted.append(path.name)
        job = "cape-20261213T000000Z-abc"
        (res / f"{job}.feed.jsonl").write_text("{}\n")
        (res / f"{job}.stream-tcp-1.jsonl").write_text("{}\n")
        (res / f"{job}.replay.meta").write_text(json.dumps({"recorded": True, "events": 3}))
        facts = mod.collect_replay(job)
        check(facts == {"recorded": True, "events": 3}, "collect_replay returns the recorded facts")
        check(
            sorted(granted) == sorted([f"{job}.feed.jsonl", f"{job}.stream-tcp-1.jsonl"]),
            "collect_replay grants the backend the feed and every stream",
        )
        check(not (res / f"{job}.replay.meta").exists(), "collect_replay consumes the meta file")
        check(mod.collect_replay(job) is None, "collect_replay without a recorded replay is None")


def main():
    test_drain_refuses_to_submit_when_isolation_fails()
    test_missing_gate_is_a_problem_not_a_pass()
    test_write_status_counts_match_ghidra_worker_shape()
    test_write_status_is_atomic()
    test_drain_and_write_result_keep_the_backend_grant()
    test_result_score_is_cape_malscore()
    test_drain_empty_queue_still_writes_status()
    test_drain_sweeps_stale_running_claims()
    test_unexpected_exception_records_failure_and_continues()
    test_resolve_sample_from_capture_roots_verifies_content()
    test_fresh_inetsim_restarts_the_unit_and_fails_closed()
    test_network_mode_options_are_validated_and_start_the_gateway()
    test_a_huge_report_is_bounded_before_it_is_stored()
    test_live_video_options_and_marker_meta()
    test_control_modes_live_feeds_and_the_live_suricata_pass()
    test_clicker_labels_and_cursor_path()
    test_collect_replay_grants_the_backend_and_returns_the_facts()
    if fails:
        print(f"\n{len(fails)} FAILURE(S):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
