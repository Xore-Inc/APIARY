#!/usr/bin/env python3
"""Swarm stacks under Arcane GitOps (#3590, epic #3587).

Runs on the admin workstation, like swarm-membership.sh: it needs the Arcane API
key (~/.config/apiary/arcane-api-key, never printed) and SSH to `homeserver`.
Every call goes through the Arcane API of the manager environment, so Arcane
stays the single deploy path; nothing here runs `docker stack deploy`.

  list                       repo stacks, their syncs, and what runs in the swarm
  ensure [STACK...]          one GitOps sync per swarm/stacks/<name>/stack.yml and
                             per stack of the module repositories (modules/),
                             created or corrected idempotently. Creating a sync
                             makes Arcane deploy it at once, so ensure then waits
                             for convergence like deploy does.
  deploy STACK               run the stack's sync, then wait until every service
                             update is `completed` (exit 0), was rolled back by
                             swarm (exit 3), or failed or timed out (exit 1).
                             deploy and ensure also put back the generic
                             resource reservations Arcane drops (#4988);
                             ensure does so even when the sync already matches
  status STACK               services, replicas, update state; exit 1 when a
                             generic resource reservation is missing
  rollback STACK [-s SVC]    swarm rollback to each service's previous spec.
                             Git still holds the bad commit: revert it and deploy,
                             or the next sync re-applies it.
  pause STACK...             scale the stacks to 0 (#3135). Default deny: every
                             service needs apiary.pause=safe|unit. The sync's
                             autoSync is the gate (a sync redeploys the file's
                             replicas), switched off first and restored last.
  resume                     scale back in reverse order; verifies replicas and
                             the optional apiary.probe
  pause-status               what is recorded as paused
  configs STACK [--branch B] create the stack's external configs (`x-apiary-file:`)
                             from the commit the sync will deploy; deploy and
                             ensure run this first
  prune STACK [--keep 2]     remove the stack's config versions older than the
                             newest N (the previous one stays for rollback)
  secret create NAME_vN      read a value from stdin and create an immutable
                             swarm secret; refuses an existing name
  secret ls | secret rm NAME
  remove STACK --yes         delete the stack's sync and the stack (both; deleting
                             a sync alone leaves the stack running)

Arcane: --arcane-url or ARCANE_URL. Without either, an SSH forward to the
manager (homeserver -> 10.8.0.2:3552) is opened for the duration of the run.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import module_pins  # noqa: E402  # beside this file

REPO_ROOT = Path(__file__).resolve().parents[2]
STACKS_DIR = "swarm/stacks"
STACK_FILES = ("stack.yml", "stack.yaml")
# This repository's name among Arcane's git repositories. A module repository is
# registered there under its own name, e.g. apiary-sensors.
HOME = "apiary"
KEY_FILE = Path(
    os.environ.get("ARCANE_API_KEY_FILE", "~/.config/apiary/arcane-api-key")
).expanduser()
STATE_DIR = Path(
    os.environ.get("APIARY_SWARM_STATE", "~/.local/state/apiary/swarm-pause")
).expanduser()
TUNNEL_HOST = os.environ.get("ARCANE_TUNNEL_HOST", "homeserver")
TUNNEL_TARGET = os.environ.get("ARCANE_TUNNEL_TARGET", "10.8.0.2:3552")
# Same patterns as scripts/honeypot-pause.sh: the cold-run protocol owns the
# homeserver while one of these runs.
COLD_RUN_PATTERNS = (
    "sweep_extra.sh",
    "record_baseline.py",
    "round7_sweep.sh",
    "coldrun.sh",
    "round7_coldrun.sh",
)

DONE_STATES = {"completed"}
ROLLED_BACK_STATES = {"rollback_completed"}
STUCK_STATES = {"paused", "rollback_paused"}

EXIT_OK, EXIT_FAIL, EXIT_ROLLED_BACK = 0, 1, 3


class Abort(Exception):
    pass


class NotFound(Abort):
    pass


def log(msg: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


# ---------------------------------------------------------------------------
# Arcane API
# ---------------------------------------------------------------------------


class Arcane:
    def __init__(self, base: str, key: str, env: str = "0", opener: Callable | None = None):
        self.base = base.rstrip("/")
        self.key = key
        self.env = env
        self._open = opener or urllib.request.urlopen

    def call(self, method: str, path: str, body=None, timeout: int = 600):
        url = self.base + path.replace("{env}", self.env)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("X-API-Key", self.key)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._open(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:400]
            if exc.code == 401:
                raise Abort(
                    "Arcane answered 401: the API key is not accepted. Get a fresh key; do not debug the header."
                ) from exc
            if exc.code == 404:
                raise NotFound(f"{method} {path} -> 404: {detail}") from exc
            raise Abort(f"{method} {path} -> HTTP {exc.code}: {detail}") from exc
        return json.loads(raw) if raw else {}

    def paged(self, path: str) -> list[dict]:
        out: list[dict] = []
        start = 0
        while True:
            sep = "&" if "?" in path else "?"
            page = self.call("GET", f"{path}{sep}limit=100&start={start}&includeTotal=true")
            rows = page.get("data") or []
            out += rows
            pagination = page.get("pagination") or {}
            total = pagination.get("totalItems")
            start += len(rows)
            # Arcane v3 sends hasNextPage; totalItems is -1 on some lists
            # unless includeTotal=true is passed (sent above).
            if "hasNextPage" in pagination:
                if not rows or not pagination["hasNextPage"]:
                    return out
            elif not rows or total is None or total < 0 or start >= total:
                return out

    # -- gitops --------------------------------------------------------------
    def syncs(self) -> list[dict]:
        return self.paged("/agents/{env}/gitops/syncs")

    def repositories(self) -> list[dict]:
        return self.paged("/gitops/repositories")

    # -- swarm ---------------------------------------------------------------
    def stack_services(self, stack: str) -> list[dict]:
        try:
            return self.paged(f"/agents/{{env}}/swarm/stacks/{urllib.parse.quote(stack)}/services")
        except NotFound:
            return []  # the stack does not exist (yet)

    def service(self, sid: str) -> dict:
        return self.call("GET", f"/agents/{{env}}/swarm/services/{sid}").get("data") or {}

    def stacks(self) -> list[dict]:
        return self.paged("/agents/{env}/swarm/stacks")


def find_sync(api: Arcane, stack: str, syncs: list[dict] | None = None) -> dict | None:
    matches = [
        s
        for s in (syncs if syncs is not None else api.syncs())
        if s.get("targetType") == "swarm_stack" and s.get("projectName") == stack
    ]
    if len(matches) > 1:
        raise Abort(
            f"{len(matches)} swarm_stack syncs deploy {stack!r}; delete the extra ones first: "
            + ", ".join(s["id"] for s in matches)
        )
    return matches[0] if matches else None


# ---------------------------------------------------------------------------
# repo layout
# ---------------------------------------------------------------------------


def repo_stacks(root: Path = REPO_ROOT) -> dict[str, str]:
    """stack name -> repo-relative compose path, from swarm/stacks/<name>/stack.yml."""
    out: dict[str, str] = {}
    base = root / STACKS_DIR
    if not base.is_dir():
        return out
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        for fname in STACK_FILES:
            if (d / fname).is_file():
                out[d.name] = f"{STACKS_DIR}/{d.name}/{fname}"
                break
    return out


def checkout(repository: str) -> Path:
    """The git directory that holds a repository's commits."""
    return REPO_ROOT if repository == HOME else module_pins.clone(repository)


def sync_checkout(api: Arcane, sync: dict) -> Path:
    """The git directory behind the repository an existing sync deploys from."""
    for row in api.repositories():
        if row.get("id") == sync.get("repositoryId"):
            return checkout(row["name"])
    raise Abort(f"sync {sync.get('name')}: Arcane has no git repository {sync.get('repositoryId')}")


def stack_homes(
    names: list[str], syncs: list[dict], repositories: list[dict], wanted: str | None = None
) -> dict[str, dict[str, str]]:
    """{repository: {stack: path}} for these stacks, or for every stack.

    While a stack moves it exists in both repositories. Its sync then stays where it is,
    unless `wanted` names the repository to move it to.
    """
    ids = {r.get("id"): r.get("name") for r in repositories}
    offers: dict[str, dict[str, str]] = {n: {HOME: p} for n, p in repo_stacks().items()}
    for stack, (repo, path) in module_pins.stacks(REPO_ROOT).items():
        offers.setdefault(stack, {})[repo] = path
    if missing := [n for n in names if n not in offers]:
        raise Abort(f"no stack file here or in modules/ for: {', '.join(missing)}")
    homes: dict[str, dict[str, str]] = {}
    for stack in names or sorted(offers):
        offer = offers[stack]
        current = next(
            (
                ids.get(s.get("repositoryId"))
                for s in syncs
                if s.get("targetType") == "swarm_stack" and s.get("projectName") == stack
            ),
            None,
        )
        if wanted:
            if wanted not in offer:
                if names:
                    raise Abort(f"{stack} is not in {wanted}, only in {', '.join(offer)}")
                continue
            repo = wanted
        else:
            repo = current if current in offer else next(iter(offer))
        homes.setdefault(repo, {})[stack] = offer[repo]
    return homes


@dataclass
class SyncPlan:
    stack: str
    action: str  # create | update | ok
    body: dict
    sync_id: str | None = None


def desired_sync(stack: str, compose_path: str, repository_id: str, branch: str) -> dict:
    # Manual by default, like every other Arcane sync in this fleet: merging to
    # main does not deploy; `deploy` does. autoSync also gates `pause`.
    return {
        "name": f"swarm-{stack}",
        "projectName": stack,
        "targetType": "swarm_stack",
        "mode": "deploy",
        "repositoryId": repository_id,
        "branch": branch,
        "composePath": compose_path,
        "autoSync": False,
        "syncInterval": 60,
        # Directory mode, like every other sync here. Required, not cosmetic: in
        # single-file mode Arcane v2.15.1 resolves `file:` configs against its
        # relative clone dir (GIT_WORK_DIR defaults to data/git) and compounds
        # the path. Directory mode deploys from the absolute stack-source copy
        # under /app/data/swarm/sources, which also shows the files in the UI.
        "syncDirectory": True,
    }


def plan_syncs(
    stacks: dict[str, str], existing: list[dict], repository_id: str, branch: str
) -> list[SyncPlan]:
    plans = []
    for stack, path in stacks.items():
        want = desired_sync(stack, path, repository_id, branch)
        have = [
            s
            for s in existing
            if s.get("targetType") == "swarm_stack" and s.get("projectName") == stack
        ]
        if len(have) > 1:
            raise Abort(
                f"{len(have)} swarm_stack syncs deploy {stack!r}; delete the extra ones first"
            )
        if not have:
            plans.append(SyncPlan(stack, "create", want))
            continue
        cur = have[0]
        # autoSync is left alone on an existing sync: pause may hold it off.
        diff = {
            k: v
            for k, v in want.items()
            if k not in ("autoSync", "syncInterval", "mode") and cur.get(k) != v
        }
        plans.append(SyncPlan(stack, "update" if diff else "ok", diff, cur["id"]))
    return plans


def resolve_repository(api: Arcane, name: str) -> str:
    repos = api.repositories()
    hits = [r for r in repos if r.get("name") == name]
    if len(hits) != 1:
        raise Abort(
            f"Arcane git repository {name!r}: {len(hits)} match(es) among {[r.get('name') for r in repos]}"
        )
    return hits[0]["id"]


# ---------------------------------------------------------------------------
# configs: external, versioned, created from git, never pruned by a deploy
# ---------------------------------------------------------------------------
#
# Arcane prunes the configs it manages (`file:` configs) as soon as a deploy
# no longer references them. The previous spec then points at a config that is
# gone, so any rollback that has to start a fresh task fails with "config ...
# not found" (proved on the #3590 probe: a manual rollback ended
# rollback_paused). Stop-first services (host-mode ports) hit the same thing on
# their AUTOMATIC rollback. So configs are external like secrets: stackctl
# creates <base>_vN from the file at the exact commit being deployed, labels it
# with its sha256, and only `prune` removes old versions.

VERSIONED_NAME = re.compile(r"^([a-z0-9][a-z0-9_.-]*)_v([0-9]+)$")


def git(*args: str, root: Path = REPO_ROOT) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout


def fetch_ref(branch: str, root: Path = REPO_ROOT) -> str:
    """Fetch the branch the sync tracks; return the commit Arcane will clone."""
    git("fetch", "-q", "origin", branch, root=root)
    return git("rev-parse", "FETCH_HEAD", root=root).strip()


def show(commit: str, path: str, root: Path = REPO_ROOT) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), "show", f"{commit}:{path}"], check=True, capture_output=True
    ).stdout


def has_file(commit: str, path: str, root: Path = REPO_ROOT) -> bool:
    command = ["git", "-C", str(root), "cat-file", "-e", f"{commit}:{path}"]
    return subprocess.run(command, capture_output=True).returncode == 0


def reader_of(root: Path) -> Callable[[str, str], bytes]:
    return lambda commit, path: show(commit, path, root)


def stack_configs(
    compose_path: str, commit: str, reader: Callable[[str, str], bytes] = show
) -> list[dict]:
    """External configs with an x-apiary-file in the stack file at `commit`."""
    import yaml  # the workstation has PyYAML; only this path needs it

    doc = yaml.safe_load(reader(commit, compose_path)) or {}
    stack_dir = Path(compose_path).parent
    out = []
    for key, cfg in (doc.get("configs") or {}).items():
        cfg = cfg or {}
        src = cfg.get("x-apiary-file")
        if not cfg.get("external") or not src:
            continue
        m = VERSIONED_NAME.match(str(cfg.get("name", "")))
        if not m:
            raise Abort(f"config {key}: name {cfg.get('name')!r} is not <base>_vN")
        rel = os.path.normpath(stack_dir / src)
        if not rel.startswith(str(stack_dir) + os.sep):
            raise Abort(f"config {key}: {src!r} leaves the stack directory")
        data = reader(commit, rel)
        out.append(
            {
                "key": key,
                "name": cfg["name"],
                "base": m.group(1),
                "version": m.group(2),
                "path": rel,
                "data": data,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return out


def config_list(api: Arcane) -> list[dict]:
    # Paged: the list answers 20 rows by default, so an unpaged call missed
    # every config past the 20th and push_configs tried to create one that
    # already existed (409 on vps-suricata_threshold_config_v1, #4921).
    return api.paged("/agents/{env}/swarm/configs")


def push_configs(
    api: Arcane,
    stack: str,
    compose_path: str,
    commit: str,
    reader: Callable[[str, str], bytes] = show,
) -> list[str]:
    wanted = stack_configs(compose_path, commit, reader)
    existing = {(c.get("spec") or {}).get("Name"): c for c in config_list(api)}
    done = []
    for c in wanted:
        have = existing.get(c["name"])
        if have:
            label = ((have.get("spec") or {}).get("Labels") or {}).get("apiary.config.sha256")
            if label != c["sha256"]:
                raise Abort(
                    f"config {c['name']} exists with different content (sha256 {str(label)[:12]} != "
                    f"{c['sha256'][:12]} of {c['path']} at {commit[:8]}). Configs are immutable: "
                    f"bump the name to {c['base']}_v{int(c['version']) + 1}."
                )
            done.append(f"{c['name']} (exists)")
            continue
        spec = {
            "Name": c["name"],
            "Data": base64.b64encode(c["data"]).decode(),
            "Labels": {
                "apiary.stack": stack,
                "apiary.config.base": c["base"],
                "apiary.config.version": c["version"],
                "apiary.config.sha256": c["sha256"],
                "apiary.config.commit": commit,
            },
        }
        api.call("POST", "/agents/{env}/swarm/configs", {"spec": spec})
        done.append(f"{c['name']} (created from {c['path']}@{commit[:8]})")
    return done


def prune_plan(configs: list[dict], stack: str, keep: int, in_use: set[str]) -> list[dict]:
    """Config versions of `stack` that no rollback can need any more.

    Per base: keep the version the running spec uses, the `keep - 1` versions
    below it (rollback targets), and everything newer (a rolled-back version
    may be redeployed once fixed). A base nothing uses keeps its newest `keep`.
    """
    by_base: dict[str, list[dict]] = {}
    for c in configs:
        labels = (c.get("spec") or {}).get("Labels") or {}
        if labels.get("apiary.stack") != stack or "apiary.config.base" not in labels:
            continue
        by_base.setdefault(labels["apiary.config.base"], []).append(c)

    def version(c: dict) -> int:
        return int(c["spec"]["Labels"].get("apiary.config.version", 0))

    doomed = []
    for items in by_base.values():
        items.sort(key=version, reverse=True)
        used = [version(c) for c in items if c["spec"]["Name"] in in_use]
        if used:
            floor = min(used)
            below = [c for c in items if version(c) < floor]
            doomed += below[keep - 1 :]
        else:
            doomed += items[keep:]
    return doomed


# ---------------------------------------------------------------------------
# waiting for a rollout
# ---------------------------------------------------------------------------


def snapshot(api: Arcane, stack: str) -> dict[str, dict]:
    out = {}
    for s in api.stack_services(stack):
        detail = api.service(s["id"])
        out[s["id"]] = {
            "name": s.get("name"),
            "replicas": s.get("replicas"),
            "running": s.get("runningReplicas"),
            "mode": s.get("mode"),
            "version": ((detail.get("version") or {}).get("Index")),
            "update": detail.get("updateStatus") or {},
        }
    return out


def wait_rollout(
    api: Arcane,
    stack: str,
    before: dict[str, dict],
    timeout: int = 900,
    poll: float = 5,
    grace: float = 20,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Wait until every service settled. Returns EXIT_OK / EXIT_ROLLED_BACK / EXIT_FAIL.

    A service whose spec version did not change is settled once its replicas
    run. A changed one is settled when swarm reports a terminal UpdateStatus
    for an update that started after `before`, or, for a spec change that
    starts no rolling update (labels only), after `grace` seconds with all
    replicas running.
    """
    t0 = clock()
    last = ""
    while True:
        now = snapshot(api, stack)
        verdicts = {}
        for sid, cur in now.items():
            prev = before.get(sid)
            upd = cur["update"]
            state = upd.get("State") or ""
            fresh = prev is None or upd.get("StartedAt") != prev["update"].get("StartedAt")
            replicas_ok = cur["mode"] != "replicated" or cur["running"] == cur["replicas"]
            if prev is None:  # created by this deploy: no rolling update yet
                if state in ROLLED_BACK_STATES:
                    verdicts[cur["name"]] = "rolled_back"
                elif state in STUCK_STATES:
                    verdicts[cur["name"]] = f"stuck:{state}:{upd.get('Message', '')}"
                elif state in DONE_STATES or not state:
                    verdicts[cur["name"]] = "ok" if replicas_ok else "converging"
                else:
                    verdicts[cur["name"]] = f"updating:{state}"
            elif cur["version"] == prev["version"]:
                verdicts[cur["name"]] = "ok" if replicas_ok else "converging"
            elif fresh and state in ROLLED_BACK_STATES:
                verdicts[cur["name"]] = "rolled_back"
            elif fresh and state in STUCK_STATES:
                verdicts[cur["name"]] = f"stuck:{state}:{upd.get('Message', '')}"
            elif fresh and state in DONE_STATES:
                verdicts[cur["name"]] = "ok" if replicas_ok else "converging"
            elif (not fresh or not state) and replicas_ok and clock() - t0 >= grace:
                # A spec change that needs no task change (labels, or a revert to
                # what already runs) starts no rolling update; swarm leaves the
                # old status or clears it.
                verdicts[cur["name"]] = "ok"
            else:
                verdicts[cur["name"]] = f"updating:{state or 'pending'}"
        line = ", ".join(f"{k}={v}" for k, v in sorted(verdicts.items()))
        if line != last:
            log(f"{stack}: {line}")
            last = line
        if verdicts and all(
            v in ("ok", "rolled_back") or v.startswith("stuck") for v in verdicts.values()
        ):
            if any(v.startswith("stuck") for v in verdicts.values()):
                return EXIT_FAIL
            return EXIT_ROLLED_BACK if "rolled_back" in verdicts.values() else EXIT_OK
        if clock() - t0 > timeout:
            log(f"{stack}: timed out after {timeout}s")
            return EXIT_FAIL
        sleep(poll)


# ---------------------------------------------------------------------------
# generic resources (#4988)
# ---------------------------------------------------------------------------
#
# Arcane up to and including v3.4.2 copies only CPU and memory reservations
# into the service spec and silently drops `generic_resources`
# (getarcaneapp/arcane#5730, fixed on its main branch after v3.4.2). Without
# the NVIDIA-GPU reservation the scheduler starts a second GPU task next to
# the first. So after a rollout stackctl compares the reservations with the
# stack file, puts back what is missing through Arcane's service update, and
# fails if they still differ. With a fixed Arcane there is nothing to put
# back and only the check is left.


def stack_reservations(
    stack: str, compose_path: str, commit: str, reader: Callable[[str, str], bytes] | None = None
) -> dict[str, dict[str, int]]:
    """{service name in the swarm: {kind: value}} from the stack file at `commit`."""
    import yaml  # as in stack_configs

    doc = yaml.safe_load((reader or show)(commit, compose_path)) or {}
    out = {}
    for name, svc in (doc.get("services") or {}).items():
        resources = ((svc or {}).get("deploy") or {}).get("resources") or {}
        wanted = {}
        for item in (resources.get("reservations") or {}).get("generic_resources") or []:
            spec = item.get("discrete_resource_spec") or {}
            wanted[str(spec["kind"])] = int(spec["value"])
        out[f"{stack}_{name}"] = wanted
    return out


def spec_reservations(spec: dict) -> dict[str, int]:
    resources = (spec.get("TaskTemplate") or {}).get("Resources") or {}
    out = {}
    for item in (resources.get("Reservations") or {}).get("GenericResources") or []:
        discrete = item.get("DiscreteResourceSpec") or {}
        out[str(discrete.get("Kind"))] = int(discrete.get("Value") or 0)
    return out


def reservation_drift(
    api: Arcane, stack: str, wanted: dict[str, dict[str, int]]
) -> list[tuple[dict, dict, dict[str, int]]]:
    """(service row, service detail, wanted) for every service that differs."""
    drift = []
    for row in api.stack_services(stack):
        want = wanted.get(row["name"])
        if want is None:  # not in the stack file; nothing to compare with
            continue
        detail = api.service(row["id"])
        if spec_reservations(detail.get("spec") or {}) != want:
            drift.append((row, detail, want))
    return drift


def repair_reservations(
    api: Arcane, stack: str, wanted: dict[str, dict[str, int]], timeout: int = 900
) -> int:
    """Put back the generic resources Arcane dropped, then verify them.

    Runs after the sync's own rollout has settled, so the spec swarm falls
    back to if this update fails is the one that just proved healthy.
    """
    drift = reservation_drift(api, stack, wanted)
    if not drift:
        return EXIT_OK
    before = snapshot(api, stack)
    for row, detail, want in drift:
        # Arcane <= v3.4.2 blanks the mode of a global service in its answer;
        # writing that spec back would change the mode.
        if row.get("mode") != "replicated":
            raise Abort(f"{row['name']}: generic resources on a {row.get('mode')} service")
        spec = detail["spec"]
        resources = spec["TaskTemplate"].setdefault("Resources", {})
        reservations = resources.get("Reservations") or {}
        reservations["GenericResources"] = [
            {"DiscreteResourceSpec": {"Kind": kind, "Value": value}} for kind, value in want.items()
        ]
        resources["Reservations"] = reservations
        api.call(
            "PUT",
            f"/agents/{{env}}/swarm/services/{row['id']}",
            {"version": detail["version"]["Index"], "spec": spec},
        )
        log(f"{row['name']}: Arcane dropped the reservation {want}; put back (#4988)")
    rc = wait_rollout(api, stack, before, timeout=timeout)
    if left := reservation_drift(api, stack, wanted):
        log(f"{stack}: reservation still missing on {', '.join(r['name'] for r, _, _ in left)}")
        return EXIT_FAIL
    return rc


def ensure_reservations(api: Arcane, sync: dict, args, root: Path = REPO_ROOT) -> int:
    """The check for a stack whose sync already matches the repo.

    A sync run from the Arcane UI drops the reservation again without touching
    the sync row, so a matching row proves nothing about it. Stacks without
    generic resources cost one `git show` and no API call per service.
    `sync` is the stack's row; its branch must have been fetched into `root`.
    """
    if not sync.get("lastSyncCommit"):
        return EXIT_OK
    stack = sync["projectName"]
    commit = sync["lastSyncCommit"]
    try:
        wanted = stack_reservations(stack, sync["composePath"], commit, reader_of(root))
    except subprocess.CalledProcessError:
        if has_file(commit, sync["composePath"], root):
            raise
        # The source moved (#5388): report only, a repair would restart tasks.
        return report_reservations(api, stack)
    if not any(wanted.values()):
        return EXIT_OK
    if args.dry_run:
        return report_reservations(api, stack)
    return repair_reservations(api, stack, wanted, args.timeout)


def run_sync(api: Arcane, sync_id: str) -> None:
    res = api.call("POST", f"/agents/{{env}}/gitops/syncs/{sync_id}?action=sync").get("data") or {}
    if not res.get("success"):
        raise Abort(f"sync failed: {res.get('message')} {res.get('error') or ''}".strip())
    log(f"sync: {res.get('message')}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_list(api: Arcane, args) -> int:
    stacks = set(repo_stacks()) | set(module_pins.stacks(REPO_ROOT))
    syncs = [s for s in api.syncs() if s.get("targetType") == "swarm_stack"]
    live = {s.get("name"): s.get("services") for s in api.stacks()}
    # A sync row without projectName or a live stack without a name has no
    # stack to list under; None would also break sorted() and the f-string.
    candidates = stacks | {s.get("projectName") for s in syncs} | set(live)
    names = sorted(n for n in candidates if n)
    print(f"{'stack':24} {'repo':5} {'sync':40} {'last':8} {'commit':9} services")
    for n in names:
        s = next((x for x in syncs if x.get("projectName") == n), None)
        print(
            f"{n:24} {'yes' if n in stacks else 'NO':5} "
            f"{(s or {}).get('id', '-'):40} {(s or {}).get('lastSyncStatus') or '-':8} "
            f"{((s or {}).get('lastSyncCommit') or '-')[:8]:9} {live.get(n, '-')}"
        )
    return 0


def cmd_ensure(api: Arcane, args) -> int:
    syncs = api.syncs()
    homes = stack_homes(args.stacks, syncs, api.repositories(), args.repository)
    if not homes:
        log("no stacks to ensure")
    rc = EXIT_OK
    for repository, stacks in homes.items():
        rc = max(rc, ensure_from(api, args, repository, stacks, syncs))
    return rc


def ensure_from(
    api: Arcane, args, repository: str, stacks: dict[str, str], syncs: list[dict]
) -> int:
    repo_id = resolve_repository(api, repository)
    root = checkout(repository)
    rc = EXIT_OK
    plans = plan_syncs(stacks, syncs, repo_id, args.branch)
    if any(plan.action == "ok" for plan in plans):
        fetch_ref(args.branch, root)  # the deployed commits may be newer than this checkout
    for plan in plans:
        if plan.action == "ok":
            log(f"{plan.stack}: sync {plan.sync_id} already matches")
            sync = find_sync(api, plan.stack, syncs) or {}
            rc = max(rc, ensure_reservations(api, sync, args, root))
            continue
        if args.dry_run:
            log(f"{plan.stack}: would {plan.action} {json.dumps(plan.body, sort_keys=True)}")
            continue
        if plan.action == "update":
            api.call("PATCH", f"/agents/{{env}}/gitops/syncs/{plan.sync_id}", plan.body)
            log(
                f"{plan.stack}: sync {plan.sync_id} updated {sorted(plan.body)}; run `deploy {plan.stack}` to apply"
            )
            continue
        commit = fetch_ref(args.branch, root)
        for line in push_configs(api, plan.stack, stacks[plan.stack], commit, reader_of(root)):
            log(f"{plan.stack}: config {line}")
        log(f"{plan.stack}: creating sync (Arcane deploys it immediately)")
        created = api.call("POST", "/agents/{env}/gitops/syncs", plan.body).get("data") or {}
        log(f"{plan.stack}: sync {created.get('id')} status={created.get('lastSyncStatus')}")
        if created.get("lastSyncStatus") == "failed":
            log(f"{plan.stack}: initial deploy failed: {created.get('lastSyncError')}")
            rc = EXIT_FAIL
            continue
        deployed = (find_sync(api, plan.stack) or {}).get("lastSyncCommit")
        if deployed != commit:
            log(
                f"{plan.stack}: Arcane deployed {str(deployed)[:8]}, configs came from {commit[:8]}; retry ensure/deploy"
            )
            rc = EXIT_FAIL
        waited = wait_rollout(api, plan.stack, {}, timeout=args.timeout)
        if waited == EXIT_OK:
            wanted = stack_reservations(
                plan.stack, stacks[plan.stack], deployed or commit, reader_of(root)
            )
            waited = repair_reservations(api, plan.stack, wanted, args.timeout)
        rc = max(rc, waited)
    return rc


def cmd_deploy(api: Arcane, args) -> int:
    sync = find_sync(api, args.stack)
    if not sync:
        raise Abort(f"no swarm_stack sync for {args.stack!r}; run `ensure {args.stack}` first")
    if args.stack in {e["stack"] for e in read_inventory()}:
        raise Abort(
            f"{args.stack} is recorded as paused; a deploy would restore its replicas. `resume` first."
        )
    root = sync_checkout(api, sync)
    commit = fetch_ref(sync["branch"], root)
    for line in push_configs(api, args.stack, sync["composePath"], commit, reader_of(root)):
        log(f"config {line}")
    before = snapshot(api, args.stack)
    run_sync(api, sync["id"])
    deployed = (find_sync(api, args.stack) or {}).get("lastSyncCommit") or ""
    mismatch = deployed != commit
    if mismatch:
        log(
            f"Arcane deployed {deployed[:8]}, configs were prepared from {commit[:8]} "
            "(a push landed in between). Run deploy again."
        )
    wanted = stack_reservations(args.stack, sync["composePath"], commit, reader_of(root))
    if args.no_wait:
        if any(wanted.values()):
            log(
                f"{args.stack}: generic resource reservations NOT checked; `status` shows them (#4988)"
            )
        return EXIT_FAIL if mismatch else EXIT_OK
    rc = wait_rollout(api, args.stack, before, timeout=args.timeout)
    if rc == EXIT_OK and not mismatch:
        rc = repair_reservations(api, args.stack, wanted, args.timeout)
    if rc == EXIT_ROLLED_BACK:
        log(
            f"{args.stack}: swarm ROLLED BACK the update (failure_action: rollback). "
            "The previous spec is running; fix or revert the commit before the next deploy."
        )
    return EXIT_FAIL if mismatch else rc


def cmd_status(api: Arcane, args) -> int:
    snap = snapshot(api, args.stack)
    if not snap:
        log(f"{args.stack}: no services in the swarm")
        return EXIT_FAIL
    for _sid, s in sorted(snap.items(), key=lambda kv: kv[1]["name"]):
        u = s["update"]
        print(
            f"{s['name']:40} {s['mode']:10} {s['running']}/{s['replicas']} v{s['version']} "
            f"update={u.get('State') or '-'} {u.get('Message') or ''}"
        )
    return report_reservations(api, args.stack)


def report_reservations(api: Arcane, stack: str) -> int:
    """Compare the running reservations with the stack file the sync deployed."""
    sync = find_sync(api, stack) or {}
    if not sync.get("lastSyncCommit"):
        return EXIT_OK
    root = sync_checkout(api, sync)
    head = fetch_ref(sync["branch"], root)  # the deployed commit may be newer than this checkout
    commit = sync["lastSyncCommit"]
    try:
        wanted = stack_reservations(stack, sync["composePath"], commit, reader_of(root))
    except subprocess.CalledProcessError:
        if has_file(commit, sync["composePath"], root):
            raise
        log(
            f"{stack}: source moved, not deployed from there yet (no {sync['composePath']} at "
            f"commit {commit[:8]}); the running services are compared with its branch head"
        )
        wanted = stack_reservations(stack, sync["composePath"], head, reader_of(root))
    drift = reservation_drift(api, stack, wanted)
    for row, detail, want in drift:
        have = spec_reservations(detail.get("spec") or {})
        log(f"{row['name']}: reserves {have or 'nothing'}, the stack file says {want} (#4988)")
    return EXIT_FAIL if drift else EXIT_OK


def cmd_rollback(api: Arcane, args) -> int:
    before = snapshot(api, args.stack)
    targets = [sid for sid, s in before.items() if not args.service or s["name"] in args.service]
    if not targets:
        raise Abort("no matching service")
    for sid in targets:
        api.call("POST", f"/agents/{{env}}/swarm/services/{sid}?action=rollback")
        log(f"rollback requested: {before[sid]['name']}")
    rc = wait_rollout(api, args.stack, before, timeout=args.timeout)
    log("Git still holds the rolled-back change. Revert it on main, then `deploy`.")
    if report_reservations(api, args.stack) != EXIT_OK:
        # The previous spec was the one before the repair: same version, no
        # reservation.
        log(f"{args.stack}: the rollback only undid the reservation. Revert on main and `deploy`.")
        return EXIT_FAIL
    # A manual rollback is a ServiceUpdate to PreviousSpec, so swarm reports it
    # as rollback_completed; for this command that is success.
    return EXIT_OK if rc in (EXIT_OK, EXIT_ROLLED_BACK) else rc


# -- pause / resume (#3135) ----------------------------------------------------

INVENTORY = "inventory.json"


def read_inventory() -> list[dict]:
    path = STATE_DIR / INVENTORY
    if not path.is_file():
        return []
    return json.loads(path.read_text()).get("entries", [])


def write_inventory(entries: list[dict]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_DIR / (INVENTORY + ".tmp")
    tmp.write_text(json.dumps({"issue": "#3135", "entries": entries}, indent=2) + "\n")
    tmp.replace(STATE_DIR / INVENTORY)


def append_record(line: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with (STATE_DIR / "record.log").open("a") as fh:
        fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {line}\n")


def ssh_run(host: str, script: str) -> subprocess.CompletedProcess:
    return subprocess.run(["ssh", host, script], capture_output=True, text=True, timeout=60)


def cold_run_active(runner: Callable = ssh_run) -> str | None:
    pattern = "|".join(COLD_RUN_PATTERNS)
    res = runner("homeserver", f"pgrep -af -- '{pattern}' | grep -v pgrep || true")
    out = res.stdout.strip()
    return out.splitlines()[0] if out else None


def pause_plan(services: list[dict]) -> list[dict]:
    """Default deny. Returns services in pause order, or raises."""
    if not services:
        raise Abort("stack has no services in the swarm")
    plan = []
    for s in services:
        labels = s.get("labels") or {}
        verdict = labels.get("apiary.pause")
        if verdict not in ("safe", "unit"):
            raise Abort(
                f"service {s.get('name')}: apiary.pause={verdict!r}; only safe/unit may be paused "
                f"({labels.get('apiary.pause.reason', 'no reason given')})"
            )
        if s.get("mode") != "replicated":
            raise Abort(f"service {s.get('name')}: mode {s.get('mode')} cannot be scaled to 0")
        plan.append(s)
    return sorted(
        plan,
        key=lambda s: (int((s.get("labels") or {}).get("apiary.pause.order", 0)), s.get("name")),
    )


def wait_replicas(
    api: Arcane,
    stack: str,
    sid: str,
    want: int,
    timeout: int = 300,
    poll: float = 3,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> bool:
    t0 = clock()
    while clock() - t0 <= timeout:
        for s in api.stack_services(stack):
            if s["id"] == sid and s.get("runningReplicas") == want:
                return True
        sleep(poll)
    return False


def settle_paused(
    api: Arcane,
    entries: list[dict],
    quiet: float = 45,
    timeout: float = 300,
    poll: float = 3,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Hold every paused service at 0 for `quiet` seconds in a row.

    Switching the gate off does not stop a sync that is already running, and
    switching autoSync ON makes Arcane kick one at once. Its deploy restores
    the stack file's replicas, possibly after our scale to 0 (seen live in
    #3590). So re-assert 0 until nothing has touched the services for longer
    than one sync takes.
    """
    services = [e for e in entries if e["kind"] == "service"]
    t0 = clock()
    calm_since = clock()
    while True:
        by_stack: dict[str, dict[str, dict]] = {}
        for e in services:
            if e["stack"] not in by_stack:
                by_stack[e["stack"]] = {s["id"]: s for s in api.stack_services(e["stack"])}
        disturbed = False
        for e in services:
            cur = by_stack[e["stack"]].get(e["id"])
            if not cur:
                raise Abort(f"{e['name']} disappeared while pausing; inventory kept for recovery")
            if cur.get("replicas") != 0:
                log(
                    f"  {e['name']}: a sync set replicas back to {cur.get('replicas')}; scaling to 0 again"
                )
                api.call("PATCH", f"/agents/{{env}}/swarm/services/{e['id']}", {"replicas": 0})
                disturbed = True
            elif cur.get("runningReplicas"):
                disturbed = True
        if disturbed:
            calm_since = clock()
        elif clock() - calm_since >= quiet:
            return
        if clock() - t0 > timeout:
            raise Abort(
                "services did not stay at 0; the inventory is kept, run `resume` to restore"
            )
        sleep(poll)


def probe(spec: str, host: str, via: str, runner: Callable = ssh_run) -> tuple[bool, str]:
    if spec.startswith("tcp:"):
        port = int(spec[4:])
        res = runner(via, f"timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}'")
        return (
            res.returncode == 0,
            f"tcp/{port} {'connected' if res.returncode == 0 else 'refused'}",
        )
    port, _, path = spec[5:].partition("/")
    res = runner(
        via, f"curl -s -o /dev/null -m 8 -w '%{{http_code}}' http://{host}:{int(port)}/{path}"
    )
    code = res.stdout.strip()
    return code == "200", f"http/{port}/{path} -> {code or 'no answer'}"


def cmd_pause(api: Arcane, args, runner: Callable = ssh_run) -> int:
    if read_inventory():
        raise Abort(f"a pause is already recorded in {STATE_DIR / INVENTORY}; `resume` it first")
    if cold := cold_run_active(runner):
        raise Abort(
            f"cold-run protocol is active on homeserver ({cold}); it owns STOP_WORKERS. Wait for it."
        )
    plans = {stack: pause_plan(api.stack_services(stack)) for stack in args.stacks}
    syncs = api.syncs()
    entries: list[dict] = []
    log("=== PAUSE (swarm, #3135): scale to 0; frees CPU and RAM (the tasks stop) ===")
    for stack in args.stacks:
        sync = find_sync(api, stack, syncs)
        gate = {
            "stack": stack,
            "kind": "gate",
            "sync": sync["id"] if sync else None,
            "autoSync": bool(sync and sync.get("autoSync")),
        }
        if sync and gate["autoSync"]:
            api.call("PATCH", f"/agents/{{env}}/gitops/syncs/{sync['id']}", {"autoSync": False})
            log(f"GATE: autoSync off for {sync['name']} (an auto-sync would redeploy the replicas)")
        entries.append(gate)
        write_inventory(entries)
        for s in plans[stack]:
            entry = {
                "stack": stack,
                "kind": "service",
                "id": s["id"],
                "name": s["name"],
                "replicas": s.get("replicas"),
                "probe": (s.get("labels") or {}).get("apiary.probe"),
            }
            api.call("PATCH", f"/agents/{{env}}/swarm/services/{s['id']}", {"replicas": 0})
            entries.append(entry)
            write_inventory(entries)
            ok = wait_replicas(api, stack, s["id"], 0)
            log(
                f"  {s['name']}: {s.get('replicas')} -> 0 {'(stopped)' if ok else '(NOT confirmed stopped)'}"
            )
    settle_paused(api, entries)
    log("held at 0 through the quiet window; no sync is restoring replicas")
    append_record(f"pause stacks={','.join(args.stacks)} entries={len(entries)}")
    log(f"recorded {STATE_DIR / INVENTORY}; resume with: stackctl.py resume")
    return EXIT_OK


def cmd_resume(api: Arcane, args, runner: Callable = ssh_run) -> int:
    entries = read_inventory()
    if not entries:
        log("nothing recorded")
        return EXIT_OK
    problems = 0
    log("=== RESUME (swarm, #3135): reverse order ===")
    for e in reversed(entries):
        if e["kind"] == "gate":
            if e.get("autoSync") and e.get("sync"):
                api.call("PATCH", f"/agents/{{env}}/gitops/syncs/{e['sync']}", {"autoSync": True})
                log(f"GATE: autoSync restored for {e['stack']}")
            continue
        api.call("PATCH", f"/agents/{{env}}/swarm/services/{e['id']}", {"replicas": e["replicas"]})
        if not wait_replicas(api, e["stack"], e["id"], e["replicas"], timeout=args.timeout):
            log(f"  {e['name']}: replicas did not reach {e['replicas']}")
            problems += 1
            continue
        line = f"  {e['name']}: 0 -> {e['replicas']} running"
        if e.get("probe"):
            ok, detail = probe(e["probe"], args.probe_host, args.probe_via, runner)
            line += f", probe {detail}"
            problems += 0 if ok else 1
        log(line)
    append_record(f"resume entries={len(entries)} problems={problems}")
    if problems:
        log(f"{problems} problem(s); inventory kept for a retry")
        return EXIT_FAIL
    (STATE_DIR / INVENTORY).unlink()
    log("all verified; inventory cleared")
    return EXIT_OK


def cmd_pause_status(api: Arcane, args) -> int:
    entries = read_inventory()
    if not entries:
        log("no pause recorded")
        return 0
    for e in entries:
        print(json.dumps(e, sort_keys=True))
    return 0


# -- configs --------------------------------------------------------------------


def cmd_configs(api: Arcane, args) -> int:
    sync = find_sync(api, args.stack)
    if sync:
        root, path = sync_checkout(api, sync), sync["composePath"]
    else:
        homes = stack_homes([args.stack], [], [])
        ((repository, stacks),) = homes.items()
        root, path = checkout(repository), stacks[args.stack]
    commit = fetch_ref(args.branch or (sync or {}).get("branch") or "main", root)
    for line in push_configs(api, args.stack, path, commit, reader_of(root)):
        log(f"config {line}")
    return 0


def cmd_prune(api: Arcane, args, runner: Callable = ssh_run) -> int:
    if args.keep < 2:
        raise Abort("--keep below 2 would delete the version a rollback needs")
    in_use = set()
    for svc in api.stack_services(args.stack):
        # Arcane's service-inspect response omits PreviousSpec; Docker exposes it.
        previous = runner(
            "homeserver",
            "sudo -n docker service inspect --format '{{json .PreviousSpec}}' "
            + shlex.quote(svc["id"]),
        )
        if previous.returncode:
            raise Abort(
                f"cannot inspect {svc['name']} rollback target: {previous.stderr.strip()[:200]}"
            )
        try:
            prior_spec = json.loads(previous.stdout) or {}
        except json.JSONDecodeError as exc:
            raise Abort(f"cannot parse {svc['name']} rollback target: {exc}") from exc
        if not isinstance(prior_spec, dict):
            raise Abort(f"cannot parse {svc['name']} rollback target: expected an object")
        for spec in (api.service(svc["id"]).get("spec") or {}, prior_spec):
            for ref in ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get(
                "Configs"
            ) or []:
                in_use.add(ref.get("ConfigName"))
    doomed = prune_plan(config_list(api), args.stack, args.keep, in_use)
    if not doomed:
        log(
            f"{args.stack}: nothing to prune (keeping the in-use version, {args.keep - 1} below it, and newer ones)"
        )
    for c in doomed:
        name = c["spec"]["Name"]
        try:
            api.call("DELETE", f"/agents/{{env}}/swarm/configs/{c['id']}")
            log(f"removed config {name}")
        except Abort as exc:  # still referenced by a service: swarm refuses, which is right
            log(f"kept config {name}: {exc}")
    return 0


# -- secrets -------------------------------------------------------------------


def list_swarm_entries(api: Arcane) -> list[dict]:
    # Paged for the same reason as config_list.
    return api.paged("/agents/{env}/swarm/secrets")


def cmd_secret(api: Arcane, args, stdin=None) -> int:
    if args.action == "ls":
        for s in list_swarm_entries(api):
            spec = s.get("spec") or {}
            # Metadata only: the list API never returns the payload, and only the
            # apiary.* bookkeeping labels are shown.
            labels = {
                k: v for k, v in (spec.get("Labels") or {}).items() if str(k).startswith("apiary.")
            }
            print(
                f"{spec.get('Name')!s:40} {s.get('createdAt')} {json.dumps(labels, sort_keys=True)}"
            )
        return 0
    if not args.name:
        raise Abort("secret NAME is required")
    m = VERSIONED_NAME.match(args.name)
    if not m:
        raise Abort("secret name must be <base>_vN")
    existing = {(s.get("spec") or {}).get("Name"): s for s in list_swarm_entries(api)}
    if args.action == "rm":
        if args.name not in existing:
            raise Abort(f"no secret {args.name}")
        api.call("DELETE", f"/agents/{{env}}/swarm/secrets/{existing[args.name]['id']}")
        log(f"removed {args.name}")
        return 0
    if args.name in existing:
        raise Abort(
            f"{args.name} exists; secrets are immutable. Create {m.group(1)}_v{int(m.group(2)) + 1} instead."
        )
    stdin = stdin or sys.stdin
    if stdin.isatty():
        value = getpass.getpass(f"value for {args.name}: ").encode()
    else:
        value = stdin.buffer.read() if hasattr(stdin, "buffer") else stdin.read().encode()
    if not value:
        raise Abort("empty secret value")
    spec = {
        "Name": args.name,
        "Data": base64.b64encode(value).decode(),
        "Labels": {"apiary.secret.base": m.group(1), "apiary.secret.version": m.group(2)},
    }
    api.call("POST", "/agents/{env}/swarm/secrets", {"spec": spec})
    log(f"created {args.name} ({len(value)} bytes); the value was not printed")
    return 0


def stop_stack(api: Arcane, stack: str, timeout: float, sleep: Callable, clock: Callable) -> None:
    """Scale the stack's services to 0 and wait until their tasks have exited.

    Arcane deletes a stack within about 30 s and answers 500 when a task is
    still in its stop grace period; the stack's overlays then stay behind
    (#3884). A global service has no replicas to scale and stops with the stack.
    """
    t0 = clock()
    while busy := [
        s
        for s in api.stack_services(stack)
        if s.get("mode") == "replicated" and (s.get("replicas") or s.get("runningReplicas"))
    ]:
        for s in busy:
            if s.get("replicas"):
                api.call("PATCH", f"/agents/{{env}}/swarm/services/{s['id']}", {"replicas": 0})
                log(f"  {s['name']}: {s['replicas']} -> 0")
        if clock() - t0 > timeout:
            raise Abort(
                f"{', '.join(s['name'] for s in busy)} still running after {timeout:.0f} s; "
                "nothing was deleted except the sync, run `remove` again"
            )
        sleep(3)


def cmd_remove(api: Arcane, args) -> int:
    if not args.yes:
        raise Abort("remove deletes the stack's sync AND its services; pass --yes")
    sync = find_sync(api, args.stack)
    if sync:
        api.call("DELETE", f"/agents/{{env}}/gitops/syncs/{sync['id']}")
        log(f"deleted sync {sync['id']}")
    # A sync run already in flight is not cancelled by deleting its record and
    # can deploy the stack again seconds later (seen live in #3590). Keep
    # removing until the stack has stayed gone for longer than one sync takes.
    clock, sleep = getattr(args, "clock", time.monotonic), getattr(args, "sleep", time.sleep)
    t0 = calm = clock()
    while True:
        if any(s.get("name") == args.stack for s in api.stacks()):
            stopping = clock()
            stop_stack(api, args.stack, getattr(args, "grace", 300), sleep, clock)
            t0 += clock() - stopping  # a long stop is not a stack that comes back
            try:
                api.call("DELETE", f"/agents/{{env}}/swarm/stacks/{urllib.parse.quote(args.stack)}")
                log(f"removed stack {args.stack}")
            except NotFound:
                pass
            calm = clock()
        elif clock() - calm >= getattr(args, "quiet", 45):
            break
        if clock() - t0 > 300:
            raise Abort(f"{args.stack} keeps coming back; check for another sync deploying it")
        sleep(3)
    # An overlay that survives keeps its subnet, and the next `ensure` would
    # reuse it or fail on it. Swarm refuses one that is still in use.
    for n in api.paged("/agents/{env}/networks"):
        if (n.get("labels") or {}).get("com.docker.stack.namespace") == args.stack:
            try:
                api.call("DELETE", f"/agents/{{env}}/networks/{n['id']}")
                log(f"removed leftover network {n['name']}")
            except Abort as exc:
                log(f"kept network {n['name']}: {exc}")
    # External configs carry apiary.stack (stackctl created them); remove them
    # once the services are gone. Swarm refuses one that is still in use.
    for c in config_list(api):
        spec = c.get("spec") or {}
        if (spec.get("Labels") or {}).get("apiary.stack") == args.stack:
            try:
                api.call("DELETE", f"/agents/{{env}}/swarm/configs/{c['id']}")
                log(f"removed config {spec.get('Name')}")
            except Abort as exc:
                log(f"kept config {spec.get('Name')}: {exc}")
    log(
        "secrets are not stack-owned; remove the stack's ones with `secret rm NAME` once nothing else uses them"
    )
    return 0


# ---------------------------------------------------------------------------
# plumbing
# ---------------------------------------------------------------------------


def open_tunnel() -> tuple[str, subprocess.Popen]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [
            "ssh",
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "-L",
            f"127.0.0.1:{port}:{TUNNEL_TARGET}",
            TUNNEL_HOST,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    for _ in range(100):
        if proc.poll() is not None:
            err = proc.stderr.read().decode()[:300] if proc.stderr else ""
            raise Abort(f"ssh forward to {TUNNEL_HOST} failed: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return f"http://127.0.0.1:{port}/api", proc
        except OSError:
            time.sleep(0.1)
    proc.terminate()
    raise Abort("ssh forward did not come up")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--arcane-url", default=os.environ.get("ARCANE_URL"))
    ap.add_argument(
        "--env",
        default=os.environ.get("ARCANE_ENV", "0"),
        help="Arcane environment of a swarm manager",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    p = sub.add_parser("ensure")
    p.add_argument("stacks", nargs="*")
    p.add_argument("--branch", default="main")
    p.add_argument(
        "--repository",
        help="move the syncs to this repository; without it a stack stays where its sync is",
    )
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--timeout", type=int, default=900)
    p = sub.add_parser("deploy")
    p.add_argument("stack")
    p.add_argument("--no-wait", action="store_true")
    p.add_argument("--timeout", type=int, default=900)
    p = sub.add_parser("status")
    p.add_argument("stack")
    p = sub.add_parser("rollback")
    p.add_argument("stack")
    p.add_argument("-s", "--service", action="append")
    p.add_argument("--timeout", type=int, default=600)
    p = sub.add_parser("pause")
    p.add_argument("stacks", nargs="+")
    p = sub.add_parser("resume")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--probe-host", default="10.8.0.2")
    p.add_argument("--probe-via", default="homeserver", help="SSH alias the probe runs from")
    sub.add_parser("pause-status")
    p = sub.add_parser("configs")
    p.add_argument("stack")
    p.add_argument("--branch")
    p = sub.add_parser("prune")
    p.add_argument("stack")
    p.add_argument("--keep", type=int, default=2)
    p = sub.add_parser("secret")
    p.add_argument("action", choices=["create", "ls", "rm"])
    p.add_argument("name", nargs="?")
    p = sub.add_parser("remove")
    p.add_argument("stack")
    p.add_argument("--yes", action="store_true")
    return ap


COMMANDS = {
    "list": cmd_list,
    "ensure": cmd_ensure,
    "deploy": cmd_deploy,
    "status": cmd_status,
    "rollback": cmd_rollback,
    "pause": cmd_pause,
    "resume": cmd_resume,
    "pause-status": cmd_pause_status,
    "secret": cmd_secret,
    "remove": cmd_remove,
    "configs": cmd_configs,
    "prune": cmd_prune,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    tunnel = None
    try:
        if not KEY_FILE.is_file():
            raise Abort(f"Arcane API key file {KEY_FILE} is missing")
        key = KEY_FILE.read_text().strip()
        url = args.arcane_url
        if not url:
            url, tunnel = open_tunnel()
        return COMMANDS[args.cmd](Arcane(url, key, args.env), args)
    except Abort as exc:
        log(f"ABORT: {exc}")
        return EXIT_FAIL
    finally:
        if tunnel:
            tunnel.terminate()


if __name__ == "__main__":
    sys.exit(main())
