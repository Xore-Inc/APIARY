"""What stackctl knows about a deployment: one record per run, kept in the swarm itself.

A record is an immutable swarm config `apiary-deploy.<stack>.<number>` that no service uses. So it
is where the stack is: every admin machine and the backend read the same ones, and a lost
workstation takes no way back with it. A record holds only what git publishes anyway, plus
names and digests. It never holds an environment value, a secret, or a hash of one.

A missing or unreadable record means "not known", never "fine".
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import posixpath
import re
from collections.abc import Callable, Iterable

SCHEMA = 1
LABEL = (
    "apiary.deploy-record"  # value: the stack. Not apiary.stack: `remove` and `prune` go by that
)
NAME = re.compile(r"apiary-deploy\.([a-z0-9][a-z0-9_-]*)\.([0-9]+)")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"apiary(-[a-z0-9-]+)?")
KEEP = 10  # newest records per stack
KEEP_WAYS_BACK = 3  # and at least this many that a rollback can use


def name_of(stack: str, number: int) -> str:
    name = f"apiary-deploy.{stack}.{number}"
    if not NAME.fullmatch(name) or len(name) > 64:
        raise ValueError(f"{name}: not a name the swarm takes for a config")
    return name


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- reading -------------------------------------------------------------------


def parse(config: dict) -> dict | None:
    """The record in a swarm config; None for a config that is no record.

    One that can't be used has `unreadable` with the reason.
    """
    spec = config.get("spec") or {}
    if LABEL not in (spec.get("Labels") or {}) or not (m := NAME.fullmatch(spec.get("Name", ""))):
        return None
    stack, number = m[1], int(m[2])
    row = {"stack": stack, "number": number, "id": config.get("id"), "restorable": False}
    try:
        doc = json.loads(base64.b64decode(spec.get("Data") or ""))
    except ValueError:
        return {**row, "unreadable": "it is not JSON"}
    if not isinstance(doc, dict):
        return {**row, "unreadable": "it is not a record"}
    if doc.get("schema") != SCHEMA:
        return {
            **row,
            "unreadable": f"its format is {doc.get('schema')!r}, this one reads {SCHEMA}",
        }
    if problem := malformed(doc, stack):
        return {**row, "unreadable": problem}
    return {**doc, **row, "restorable": bool(doc.get("restorable"))}


def malformed(doc: dict, stack: str) -> str | None:
    """A rollback reads git and writes to the swarm with these values, so they are checked."""
    if doc.get("stack") != stack:
        return f"it is about {str(doc.get('stack'))[:60]!r}"
    if not doc.get("restorable"):
        return None
    path = str(doc.get("path"))
    if not REPOSITORY.fullmatch(str(doc.get("repository"))):
        return "its repository is not one of ours"
    if path != posixpath.normpath(path) or path.startswith(("/", "../", "-")) or ":" in path:
        return "its stack file is not a path inside a repository"
    if not COMMIT.fullmatch(str(doc.get("observed"))):
        return "it names no full commit"
    if not all(isinstance(doc.get(k), dict) for k in ("configs", "services")) or not isinstance(
        doc.get("manifest_sha256"), str
    ):
        return "parts of it are missing"
    return None


def of_stack(configs: Iterable[dict], stack: str) -> list[dict]:
    """The stack's records, oldest first."""
    found = [r for r in map(parse, configs) if r and r["stack"] == stack]
    return sorted(found, key=lambda r: r["number"])


def version(record: dict) -> tuple:
    """Two records with the same version would put back the same thing."""
    images = sorted((name, s.get("image")) for name, s in record["services"].items())
    return record["manifest_sha256"], sorted(record["configs"].items()), images


def last_good(records: list[dict]) -> dict | None:
    return next((r for r in reversed(records) if r.get("restorable")), None)


class NoWayBack(Exception):
    pass


def way_back(records: list[dict], running: Callable[[dict], bool]) -> dict:
    """The record a rollback goes to: the newest good version before the one that runs.

    After a rollback the next one goes further back, not forward again to what it just left.
    `running(record)` says whether the services are what that record describes.
    """
    for r in reversed(records):
        if r.get("unreadable"):
            raise NoWayBack(f"record {r['number']} cannot be read: {r['unreadable']}")
        if r.get("restorable"):
            break
    good = [r for r in records if r.get("restorable")]
    if not good:
        raise NoWayBack("there is no record of a good version")
    last, newest = good[-1], records[-1]
    if not running(last):
        if newest["action"] == "rollback":
            raise NoWayBack(
                f"record {newest['number']} is a rollback ({newest.get('why') or newest['result']}), "
                "and what runs since then is no recorded version. Name the record to go to with --to"
            )
        return last  # what runs is a failed, half-done or unrecorded version
    if newest is not last:
        raise NoWayBack(
            f"the last run (record {newest['number']}: {newest.get('result')}) already left the "
            f"version of record {last['number']} running. For an older one name its record with --to"
        )
    number = last["number"]
    seen = set()
    while (r := next((x for x in good if x["number"] == number), None)) and r.get("restores"):
        if number in seen:
            break
        seen.add(number)
        number = r["restores"]
    older = [r for r in good if r["number"] < number and version(r) != version(last)]
    if not older:
        raise NoWayBack(
            f"record {last['number']} is what runs, and no older good version is recorded"
        )
    return older[-1]


# -- what a stack file asks for, and what runs -----------------------------------


def _refs(rows: list | None, top: dict, stack: str) -> list[str]:
    out = []
    for row in rows or []:
        key = row if isinstance(row, str) else row.get("source")
        entry = top.get(key) or {}
        out.append(entry.get("name") or (key if entry.get("external") else f"{stack}_{key}"))
    return sorted(out)


def _env(value: dict | list | None) -> dict[str, str]:
    if isinstance(value, dict):
        pairs = [(str(k), v) for k, v in value.items()]
    else:
        pairs = [
            (k, v if sep else None) for k, sep, v in (str(e).partition("=") for e in value or [])
        ]
    text = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in pairs if v is not None}
    return {k: v.replace("$$", "$") for k, v in text.items()}


def wanted_services(doc: dict, stack: str) -> dict[str, dict]:
    """{service name in the swarm: image, configs, secrets, env} from a stack file."""
    return {
        f"{stack}_{key}": {
            "image": (svc or {}).get("image"),
            "configs": _refs((svc or {}).get("configs"), doc.get("configs") or {}, stack),
            "secrets": _refs((svc or {}).get("secrets"), doc.get("secrets") or {}, stack),
            "env": _env((svc or {}).get("environment")),
        }
        for key, svc in (doc.get("services") or {}).items()
    }


def running_service(spec: dict) -> dict:
    container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    return {
        "image": container.get("Image"),
        "configs": sorted(c["ConfigName"] for c in container.get("Configs") or []),
        "secrets": sorted(s["SecretName"] for s in container.get("Secrets") or []),
        "env": {k: v for k, _, v in (e.partition("=") for e in container.get("Env") or [])},
    }


def same_image(wanted: str | None, running: str | None) -> bool:
    """The swarm adds the digest to an image that was named by tag only."""
    if wanted == running:
        return True
    return "@" not in (wanted or "@") and (running or "").partition("@")[0] == wanted


def differences(wanted: dict[str, dict], running: dict[str, dict]) -> list[str]:
    """Every way in which the services are not what was asked for. Names only, no values."""
    out = []
    for name, want in sorted(wanted.items()):
        if (have := running.get(name)) is None:
            out.append(f"service {name} is missing")
            continue
        if not same_image(want["image"], have["image"]):
            out.append(f"{name} has the image {have['image']}, not {want['image']}")
        for kind in ("configs", "secrets"):
            for what, rows in (
                ("lacks", set(want[kind]) - set(have[kind])),
                ("has in addition", set(have[kind]) - set(want[kind])),
            ):
                out += [f"{name} {what} the {kind[:-1]} {r}" for r in sorted(rows)]
        if "env" in want:
            keys = sorted(
                k for k in {*want["env"], *have["env"]} if want["env"].get(k) != have["env"].get(k)
            )
            if keys:
                out.append(f"{name} has other values for {', '.join(keys)}")
    return out + [f"service {n} runs and is not asked for" for n in sorted({*running} - {*wanted})]


def without_env(services: dict[str, dict]) -> dict[str, dict]:
    return {n: {k: v for k, v in s.items() if k != "env"} for n, s in sorted(services.items())}


# Docker writes what was left open into a service's current spec, but not into the earlier one.
STEPS = {
    "Parallelism": 1,
    "FailureAction": "pause",
    "Monitor": 5_000_000_000,
    "MaxFailureRatio": 0,
    "Order": "stop-first",
}
RESTART = {"Condition": "any", "Delay": 5_000_000_000, "MaxAttempts": 0}


def compared_spec(spec: dict) -> dict:
    """A service spec without what an update changes by itself: Docker's defaults, the restart
    counter, the replicas (pause, resume) and the reservation that is put back after a deploy."""
    out = copy.deepcopy(spec)
    for key in ("UpdateConfig", "RollbackConfig"):
        out[key] = STEPS | (out.get(key) or {})
    task = out.setdefault("TaskTemplate", {})
    task["RestartPolicy"] = RESTART | (task.get("RestartPolicy") or {})
    container = task.setdefault("ContainerSpec", {})
    container.setdefault("StopGracePeriod", 10_000_000_000)
    if not container.get("DNSConfig"):
        container.pop("DNSConfig", None)
    task.pop("ForceUpdate", None)
    resources = task.get("Resources") or {}
    reserved = resources.get("Reservations") or {}
    reserved.pop("GenericResources", None)
    if not reserved:
        resources.pop("Reservations", None)
    if not resources:
        task.pop("Resources", None)
    ((out.get("Mode") or {}).get("Replicated") or {}).pop("Replicas", None)
    return out


def fingerprint(spec: dict) -> str:
    """A hash of a service's definition: command, limits, mounts, labels and the rest.

    Without the values of its environment, which could be secret, and without what has a
    comparison of its own (image) or changes when the same thing is created again (ids).
    """
    out = compared_spec(spec)
    task = out.get("TaskTemplate") or {}
    (task.get("Placement") or {}).pop("Platforms", None)
    for network in task.get("Networks") or []:
        network.pop("Target", None)
    container = task.get("ContainerSpec") or {}
    container.pop("Image", None)
    container["Env"] = sorted(e.partition("=")[0] for e in container.get("Env") or [])
    for kind in ("Config", "Secret"):
        for row in container.get(f"{kind}s") or []:
            row.pop(f"{kind}ID", None)
    return sha256(json.dumps(out, sort_keys=True).encode())


def replicas(spec: dict) -> int | None:
    return ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas")


# -- writing -------------------------------------------------------------------


def config_spec(record: dict) -> dict:
    """The body of the swarm config for a record."""
    data = json.dumps({"schema": SCHEMA, **record}, sort_keys=True, separators=(",", ":")).encode()
    return {
        "Name": name_of(record["stack"], record["number"]),
        "Data": base64.b64encode(data).decode(),
        "Labels": {LABEL: record["stack"]},
    }


def outdated(records: list[dict]) -> list[dict]:
    """Records to delete. The ones a rollback can use are kept apart, so that a row of
    failed deploys doesn't push the last good version out."""
    keep = {r["number"] for r in records[-KEEP:]}
    versions: list[tuple] = []
    for r in reversed([r for r in records if r.get("restorable")]):
        if version(r) not in versions:
            versions.append(version(r))
            keep.add(r["number"])
        if len(versions) == KEEP_WAYS_BACK:
            break
    return [r for r in records if r["number"] not in keep]
