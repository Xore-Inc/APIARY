#!/usr/bin/env python3
"""APIARY#4693: what each Elasticsearch account may really do, measured.

The static test (scripts/tests/test_3981_es_security.py) compares names. This
one starts the Elasticsearch the live stack names, provisions it with
scripts/es-security-provision.py, asks it for every account's privileges and
compares the answers with role_expectations.json: what is listed there must be
granted and everything else refused. It also reads the event data stream as
the reading accounts before and after a rollover.

Only counts and revisions are printed. APIARY_PRIVILEGE_DETAIL=<file> writes
the differences there instead (keep that file to yourself). A measurement that
could not be taken is "unmeasured", never a pass.

Exit: 0 all as expected, 1 a difference, 2 something unmeasured. Needs docker.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTATIONS = Path(__file__).with_name("role_expectations.json")
SECURITY = ROOT / "ops/elasticsearch/security.json"
STACK = ROOT / "swarm/stacks/elasticsearch/stack.yml"
PROVISIONER = ROOT / "scripts/es-security-provision.py"

INDEX_PRIVILEGES = [
    "read", "view_index_metadata", "monitor", "create_doc", "index", "delete",
    "create_index", "delete_index", "manage", "maintenance",
]  # fmt: skip
CLUSTER_PRIVILEGES = [
    "monitor", "manage", "manage_security", "manage_ilm", "read_ilm", "manage_slm",
    "manage_index_templates", "manage_pipeline", "read_pipeline", "create_snapshot",
    "manage_enrich",
]  # fmt: skip


def names(entry: list[str], table: dict) -> set[str]:
    """Resource names, with @set and @all expanded."""
    out: set[str] = set()
    for item in entry:
        if item == "@all":
            out |= set(table["resources"])
        elif item.startswith("@"):
            out |= names(table["sets"][item[1:]], table)
        else:
            table["resources"][item]  # an unknown name is a mistake in the table
            out.add(item)
    return out


def expected(table: dict, user: str) -> set[tuple[str, str]]:
    job = table["jobs"][user]
    grants = {("cluster", privilege) for privilege in job.get("cluster", [])}
    for operation, entry in job.items():
        if operation != "cluster":
            for resource in names(entry, table):
                grants |= {(resource, p) for p in table["operations"][operation]}
    return grants


def measured(es, table: dict, auth: str) -> set[tuple[str, str]] | None:
    """What the account holds, or None when that could not be asked."""
    resources = table["resources"]
    body = {
        "cluster": CLUSTER_PRIVILEGES,
        "index": [{"names": [n], "privileges": INDEX_PRIVILEGES} for n in resources.values()],
    }
    try:
        status, doc = es.call("POST", "/_security/user/_has_privileges", body, auth=auth)
        if status != 200:
            return None
        held = {("cluster", p) for p, yes in doc["cluster"].items() if yes}
        for resource, name in resources.items():
            held |= {(resource, p) for p, yes in doc["index"][name].items() if yes}
        return held
    except (OSError, KeyError):
        return None


def image() -> str:
    found = re.search(r"image:\s*(\S*elasticsearch\S*@sha256:\w+)", STACK.read_text())
    if not found:
        raise SystemExit(f"no pinned Elasticsearch image in {STACK}")
    return found.group(1)


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def unmeasured(reason: str) -> int:
    print(f"unmeasured: {reason}")
    return 2


class Unmeasured(Exception):
    """Something the measurement needs could not be had."""


def provisioned(work: Path, container: str, *extra: str) -> tuple:
    """Starts the stack's Elasticsearch with the roles and accounts of the
    repository. Returns its client and what makes an account's credentials."""
    users = work / "users"
    users.mkdir(mode=0o700)
    bootstrap = secrets.token_urlsafe(24)
    (users / "elastic.pass").touch(mode=0o600)
    (users / "elastic.pass").write_text(bootstrap)
    env_file = work / "es.env"
    env_file.touch(mode=0o600)
    env_file.write_text(
        f"ELASTIC_PASSWORD={bootstrap}\ndiscovery.type=single-node\n"
        "ES_JAVA_OPTS=-Xms768m -Xmx768m\ncluster.routing.allocation.disk.threshold_enabled=false\n"
    )
    try:
        # The host name is the one the provisioner verifies in the certificate.
        docker("run", "-d", "--name", container, "--hostname", "elasticsearch", *extra,
               "--env-file", str(env_file), "-p", "127.0.0.1::9200", image())  # fmt: skip
        port = int(docker("port", container, "9200/tcp").rsplit(":", 1)[1])
    except subprocess.CalledProcessError as error:
        raise Unmeasured(f"Elasticsearch did not start: {error.stderr[-200:]}") from error

    ca = work / "ca.crt"
    os.environ.update(
        ES_CA_CERT=str(ca), ES_SECURITY_USERS_DIR=str(users),
        ES_CLIENTS_DIR=str(work / "clients"), ES_PROVISION_ADDR=f"127.0.0.1:{port}",
    )  # fmt: skip
    loaded = importlib.util.spec_from_file_location("provision", PROVISIONER)
    provision = importlib.util.module_from_spec(loaded)
    for _ in range(120):
        copied = subprocess.run(
            [
                "docker",
                "cp",
                f"{container}:/usr/share/elasticsearch/config/certs/http_ca.crt",
                str(ca),
            ],
            capture_output=True,
        )
        if not copied.returncode:
            break
        time.sleep(2)
    else:
        raise Unmeasured("no certificate from Elasticsearch")
    loaded.loader.exec_module(provision)
    elastic = provision.basic("elastic", bootstrap)
    es = provision.Es(("127.0.0.1", port), elastic)
    for _ in range(120):
        try:
            if es.call("GET", "/_cluster/health?wait_for_status=yellow&timeout=1s")[0] == 200:
                break
        except OSError:
            pass
        time.sleep(2)
    else:
        raise Unmeasured("Elasticsearch never answered")
    run = subprocess.run(
        [sys.executable, "-I", str(PROVISIONER), "--bootstrap-elastic"],
        capture_output=True,
        text=True,
    )
    if run.returncode:
        raise Unmeasured("provisioning failed: " + run.stdout[-400:])

    def as_user(user: str) -> str:
        return provision.basic(user, (users / f"{user}.pass").read_text().strip())

    return es, as_user


def main() -> int:
    table = json.loads(EXPECTATIONS.read_text())
    spec = json.loads(SECURITY.read_text())
    lock = json.loads((ROOT / "modules/lock.json").read_text())
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()[:16]  # noqa: E731
    used = image()
    print(
        f"elasticsearch {used.split('@')[0].rsplit(':', 1)[1]}"
        f" roles sha256:{sha(SECURITY)} expectations sha256:{sha(EXPECTATIONS)}"
        f" apiary-backend {lock['apiary-backend']['commit'][:12]}"
    )
    # Superuser is the break-glass account: it holds everything by design.
    accounts = [u for u, e in spec["users"].items() if "superuser" not in e["roles"]]
    missing = sorted(set(accounts) - set(table["jobs"]))
    stale = sorted(set(table["jobs"]) - set(accounts))
    if missing or stale:
        print(
            f"accounts without an expectation: {len(missing)}, expectations without an account: {len(stale)}"
        )
        return 1
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        return unmeasured("no container engine")

    work = Path(tempfile.mkdtemp(prefix="es-privileges-"))
    container = f"es-privileges-test-{os.getpid()}"
    try:
        es, as_user = provisioned(work, container)
        failed, lost, decisions, detail = 0, 0, 0, {}
        universe = len(CLUSTER_PRIVILEGES) + len(INDEX_PRIVILEGES) * len(table["resources"])
        for user in accounts:
            held = measured(es, table, as_user(user))
            if held is None:
                lost += 1
                continue
            want = expected(table, user)
            decisions += universe
            failed += len(held ^ want)
            if held != want:
                detail[user] = {
                    "not_expected": sorted(held - want),
                    "not_granted": sorted(want - held),
                }
        print(
            f"privileges: accounts {len(accounts)}, decisions {decisions}, differences {failed}, unmeasured accounts {lost}"
        )

        # The event data stream as each reading account sees it, before and
        # after a rollover.
        stream = "honeypot-v2-fixture"
        template = {"index_patterns": ["honeypot-v2-*"], "data_stream": {}, "priority": 500,
                    "template": {"settings": {"number_of_replicas": 0}}}  # fmt: skip
        document = {"@timestamp": "2026-01-01T00:00:00Z"}
        for method, path, body in (
            ("PUT", "/_index_template/privilege-fixture", template),
            ("POST", f"/{stream}/_doc?refresh=true", document),
        ):
            if es.call(method, path, body)[0] not in (200, 201):
                return unmeasured("the event data stream could not be seeded")

        def visible(user: str) -> int | None:
            status, doc = es.call("GET", "/honeypot-v2-*/_count", auth=as_user(user))
            return doc.get("count") if status == 200 else None

        readers = table["reads_events_across_rollover"]
        before = {user: visible(user) for user in readers}
        if (
            es.call("POST", f"/{stream}/_rollover")[0] != 200
            or es.call("POST", f"/{stream}/_doc?refresh=true", document)[0] != 201
        ):
            return unmeasured("the rollover did not happen")
        after = {user: visible(user) for user in readers}
        short = [u for u in readers if before[u] != 1 or after[u] != 2]
        if short:
            detail["rollover"] = {u: [before[u], after[u]] for u in short}
        print(
            f"rollover: accounts {len(readers)}, seeing every record before and after {len(readers) - len(short)}"
        )

        # The measurement has to notice a widened grant, a removed one and an
        # account it cannot ask.
        sample = "apiary-auth-events"
        role = spec["users"][sample]["roles"][0]
        noticed = []
        for change in (["read", "create_doc"], None):
            altered = json.loads(json.dumps(spec["roles"][role]))
            if change:
                altered["indices"].append({"names": ["unrelated-*"], "privileges": change})
            else:
                altered["indices"] = []
            if es.call("PUT", f"/_security/role/{role}", altered)[0] != 200:
                return unmeasured("the role could not be changed")
            held = measured(es, table, as_user(sample))
            noticed.append(held is not None and held != expected(table, sample))
        es.call("PUT", f"/_security/role/{role}", spec["roles"][role])
        noticed.append(measured(es, table, "Basic-not-a-credential") is None)
        noticed.append(
            measured(es, table, base64.b64encode(f"{sample}:wrong".encode()).decode()) is None
        )
        print(
            f"self-check: {sum(noticed)} of {len(noticed)} (widened grant, removed grant, two unanswerable)"
        )

        if os.environ.get("APIARY_PRIVILEGE_DETAIL") and detail:
            out = Path(os.environ["APIARY_PRIVILEGE_DETAIL"])
            out.touch(mode=0o600)
            out.write_text(json.dumps(detail, indent=1, sort_keys=True) + "\n")
        if lost:
            return 2
        return 1 if failed or short or not all(noticed) else 0
    except Unmeasured as reason:
        return unmeasured(str(reason))
    finally:
        subprocess.run(["docker", "rm", "-fv", container], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
