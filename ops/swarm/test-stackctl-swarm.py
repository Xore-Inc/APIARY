#!/usr/bin/env python3
"""stackctl against a real Arcane and a real swarm, both thrown away afterwards.

Run by hand before a change to stackctl.py is merged; CI runs the tests with stand-ins
(scripts/tests/test_3590_swarm_stacks.py). Needs docker, git, python3 with PyYAML, and a
host where a privileged container is fine. The docker of this host gets no swarm: a
docker-in-docker container does, with Arcane, a git server and a registry inside it. Nothing is
published; the container is removed by its exact name at the end, also after an error.

  ops/swarm/test-stackctl-swarm.py [--keep] [--arcane IMAGE]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIND = "docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c"
# The manager that docker-compose.arcane.yml runs.
ARCANE = (
    "ghcr.io/getarcaneapp/manager:v3.4.1"
    "@sha256:8904b5ec1cb0d4721a9d6043ee21fad418434219649f995c055006b6c41448a5"
)
REGISTRY = "registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586"
BUSYBOX = "busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"


def sh(*args: str, check: bool = True, **kw) -> str:
    done = subprocess.run(args, capture_output=True, text=True, **kw)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(args)[:200]}: {(done.stdout + done.stderr)[-800:]}")
    return done.stdout.strip()


class Rig:
    def __init__(self, arcane: str):
        self.name = f"stackctl-test-{secrets.token_hex(4)}"
        self.arcane = arcane
        self.key = "arc_" + secrets.token_hex(24)
        self.tmp = Path(tempfile.mkdtemp(prefix="stackctl-test-"))

    def inside(self, script: str, check: bool = True) -> str:
        return sh("docker", "exec", self.name, "sh", "-ec", script, check=check)

    def wait(self, what: str, ready, seconds: int = 120) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                if ready():
                    return
            except (RuntimeError, OSError, ValueError):
                pass
            time.sleep(1)
        raise RuntimeError(f"{what} did not become ready in {seconds} s")

    def up(self) -> None:
        sh(
            *("docker", "run", "-d", "--privileged", "--name", self.name),
            *("--cpus", "4", "--memory", "6g", "--pids-limit", "4096"),
            *("-e", "DOCKER_TLS_CERTDIR=", DIND, "--host=unix:///var/run/docker.sock"),
            "--node-generic-resource=NVIDIA-GPU=test0",
        )
        self.wait("docker", lambda: self.inside("docker info -f '{{.ServerVersion}}'"))
        self.ip = sh(
            *("docker", "inspect", "-f"),
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            self.name,
        )
        self.inside(
            f"docker swarm init --advertise-addr {self.ip} >/dev/null; apk add -q git git-daemon"
        )
        # stackctl asks the manager for a service's previous spec as `sudo -n docker ...`.
        self.inside(
            "printf '#!/bin/sh\\nshift\\nexec \"$@\"\\n' > /usr/local/bin/sudo; chmod +x /usr/local/bin/sudo"
        )
        self.inside(
            "mkdir -p /srv/git && nohup git daemon --base-path=/srv/git --export-all --enable=receive-pack --reuseaddr /srv/git >/dev/null 2>&1 &"
        )
        self.inside(
            f"docker run -d --restart always -p 127.0.0.1:5000:5000 --name registry {REGISTRY} >/dev/null"
        )
        env = {
            "ARCANE_APP_URL": f"http://{self.ip}:3552",
            "ARCANE_PORT": "3552",
            "ARCANE_ENCRYPTION_KEY": secrets.token_hex(32),
            "ARCANE_ADMIN_STATIC_API_KEY": self.key,
            "ARCANE_ANALYTICS_ENABLED": "false",
            "PUID": "0",
            "PGID": "0",
        }
        flags = " ".join(f"-e {k}={v}" for k, v in env.items())
        self.inside(
            f"docker run -d --name arcane --network host --cgroupns host {flags} "
            f"-v /var/run/docker.sock:/var/run/docker.sock -v arcane-data:/app/data {self.arcane} >/dev/null"
        )
        self.url = f"http://{self.ip}:3552/api"
        self.wait(
            "Arcane", lambda: self.api("GET", "/gitops/repositories").get("success") is not None
        )

    def down(self) -> None:
        sh("docker", "rm", "-f", "-v", self.name, check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def api(self, method: str, path: str, body=None) -> dict:
        req = urllib.request.Request(
            self.url + path, None if body is None else json.dumps(body).encode(), method=method
        )
        req.add_header("X-API-Key", self.key)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return {"http": exc.code, "body": exc.read().decode(errors="replace")[:400]}


def web(image: str, page: int, *, mode: str = "x", token: int = 1, relay: bool = False) -> str:
    doc = {
        "services": {
            "web": {
                "image": image,
                "command": ["httpd", "-f", "-p", "8080", "-h", "/www"],
                "environment": {"MODE": mode},
                "configs": [{"source": "page", "target": "/www/index.html"}],
                "secrets": ["token"],
                "networks": ["inner"],
                "healthcheck": {
                    "test": ["CMD", "wget", "-qO", "/dev/null", "http://127.0.0.1:8080/"],
                    "interval": "2s",
                    "retries": 2,
                },
                "deploy": {
                    "replicas": 2,
                    "resources": {"limits": {"memory": "64M"}},
                    "update_config": {
                        "failure_action": "rollback",
                        "monitor": "5s",
                        "order": "start-first",
                    },
                },
            }
        },
        "networks": {"inner": {"driver": "overlay"}},
        "configs": {
            "page": {
                "external": True,
                "name": f"probe_page_v{page}",
                "x-apiary-file": "./configs/page.txt",
            }
        },
        "secrets": {"token": {"external": True, "name": f"probe_token_v{token}"}},
    }
    if relay:
        doc["services"]["relay"] = {"image": BUSYBOX, "command": ["sleep", "100000"]}
    return json.dumps(doc, indent=1)


def gpu(mode: str) -> str:
    one = {"discrete_resource_spec": {"kind": "NVIDIA-GPU", "value": 1}}
    service = {
        "image": BUSYBOX,
        "command": ["sleep", "100000"],
        "environment": {"MODE": mode},
        "stop_grace_period": "1s",
        "deploy": {
            "resources": {"reservations": {"generic_resources": [one]}},
            "update_config": {"order": "stop-first", "monitor": "3s"},
        },
    }
    return json.dumps({"services": {"model": service}}, indent=1)


class Story:
    """An admin machine with a checkout of its own, and the steps of the test."""

    def __init__(self, rig: Rig):
        self.rig, self.root = rig, rig.tmp / "checkout"
        tools = self.root / "ops/swarm"
        tools.mkdir(parents=True)
        for name in ("stackctl.py", "deploy_records.py", "module_pins.py"):
            shutil.copy(HERE / name, tools / name)
        (self.root / ".gitignore").write_text("__pycache__\n")
        bin_dir = rig.tmp / "bin"
        bin_dir.mkdir()
        ssh = bin_dir / "ssh"  # `ssh homeserver SCRIPT` runs on the manager
        ssh.write_text(f'#!/bin/sh\nshift\nexec docker exec {rig.name} sh -c "$1"\n')
        ssh.chmod(0o755)
        (rig.tmp / "key").write_text(rig.key)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "ARCANE_URL": rig.url,
            "ARCANE_API_KEY_FILE": str(rig.tmp / "key"),
            "APIARY_SWARM_STATE": str(rig.tmp / "state"),
            "XDG_CACHE_HOME": str(rig.tmp / "cache"),
        }
        rig.inside("git init -q --bare -b main /srv/git/apiary.git")
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", f"git://{rig.ip}/apiary.git")
        body = {"name": "apiary", "url": f"git://{rig.ip}/apiary.git", "authType": "none"}
        rig.api("POST", "/gitops/repositories", {**body, "enabled": True})

    def git(self, *args: str) -> str:
        who = ["-c", "user.name=test", "-c", "user.email=test@localhost"]
        return sh("git", "-C", str(self.root), *who, *args)

    def commit(self, text: str, page: str = "", stack: str = "probe") -> str:
        folder = self.root / "swarm/stacks" / stack
        (folder / "configs").mkdir(parents=True, exist_ok=True)
        (folder / "stack.yml").write_text(text)
        (folder / "configs/page.txt").write_text(page)
        self.git("add", ".")
        self.git("commit", "-q", "-m", "change")
        self.git("push", "-q", "origin", "main")
        return self.git("rev-parse", "HEAD")

    def ctl(self, want: int, *args: str) -> str:
        """Run stackctl as an admin does; the exit code has to be `want`."""
        command = [sys.executable, "-I", str(self.root / "ops/swarm/stackctl.py"), *args]
        done = subprocess.run(command, capture_output=True, text=True, env=self.env)
        text = done.stdout + done.stderr
        print(f"$ stackctl {' '.join(args)}   (exit {done.returncode})")
        print("".join(f"    {line}\n" for line in text.splitlines()), end="", flush=True)
        check(done.returncode == want, f"exit {done.returncode}, expected {want}")
        check("Traceback" not in text, "no traceback")
        return text

    def specs(self, stack: str = "probe") -> dict[str, dict]:
        """What Docker itself says, without Arcane in between."""
        ask = f"docker service ls -q --filter label=com.docker.stack.namespace={stack}"
        ids = self.rig.inside(ask).split()
        rows = json.loads(self.rig.inside(f"docker service inspect {' '.join(ids)}"))
        return {row["Spec"]["Name"]: row["Spec"] for row in rows}

    def served(self) -> str:
        task = "docker ps -q --filter name=probe_web. | head -1"
        return self.rig.inside(f"docker exec $({task}) cat /www/index.html /build")


def check(ok: bool, what: str) -> None:
    if not ok:
        raise RuntimeError(f"NOT TRUE: {what}")
    print(f"  ok: {what}", flush=True)


def images(rig: Rig) -> tuple[str, str, str]:
    """Two builds by digest, and one that never gets healthy."""
    rig.inside(
        f"""mkdir -p /b && cd /b
        for i in 1 2 3; do
          printf 'FROM {BUSYBOX}\\nRUN echo build'$i' > /build\\n' > Dockerfile
          [ $i != 3 ] || echo 'RUN rm /bin/wget' >> Dockerfile
          docker build -q -t localhost:5000/web:b$i . && docker push -q localhost:5000/web:b$i
          docker inspect -f '{{{{index .RepoDigests 0}}}}' localhost:5000/web:b$i > d$i
        done >/dev/null"""
    )
    one, two, bad = (rig.inside(f"cat /b/d{i}") for i in (1, 2, 3))
    return one, two, bad


def same_but_ids(one: dict, two: dict) -> bool:
    def plain(specs: dict) -> str:
        text = json.dumps(specs, sort_keys=True)
        return re.sub(r'"(ConfigID|SecretID|Target)": "[a-z0-9]{25}"', "", text)

    return plain(one) == plain(two)


def story(rig: Rig) -> None:
    s = Story(rig)
    build1, build2, bad = images(rig)
    for n in (1, 2):
        rig.inside(f"printf secret{n} | docker secret create probe_token_v{n} -")

    print("\n== two versions, and back: digest, configs, environment, services")
    first = s.commit(web(build1, 1, relay=True), "one")
    s.ctl(0, "ensure", "probe", "--follow", "newest")
    before = s.specs()
    s.commit(web(build2, 2, mode="y"), "two")
    s.ctl(0, "deploy", "probe")
    check(s.served() == "twobuild2", "the second version runs")
    check(set(s.specs()) == {"probe_web"}, "its relay is gone")
    s.ctl(0, "rollback", "probe", "--dry-run")
    s.ctl(0, "rollback", "probe")
    check(s.served() == "onebuild1", "page and build of the first version are served")
    check(same_but_ids(s.specs(), before), "Docker's own definitions equal the first ones")
    check(first[:12] in s.ctl(0, "status", "probe"), "status names the commit that runs")

    # Arcane answers with 20 entries unless asked for all; a real swarm has far more configs.
    rig.inside(
        "for i in $(seq 230); do echo $i | docker config create filler_$i - >/dev/null; done"
    )
    print("\n== the same image with another config, whose old version was deleted since")
    s.commit(web(build1, 3, relay=True), "three")
    s.ctl(0, "deploy", "probe")
    rig.inside("docker config rm probe_page_v1")
    check(s.served() == "threebuild1", "same build, third page")
    s.ctl(0, "rollback", "probe")
    check(s.served() == "onebuild1", "the first page came back from git")
    check(same_but_ids(s.specs(), before), "Docker's own definitions equal the first ones")

    print("\n== a version the swarm takes back by itself")
    s.commit(web(bad, 4, relay=True), "four")
    s.ctl(3, "deploy", "probe")
    check(s.served() == "onebuild1", "the version before it runs")
    check("already left" in s.ctl(1, "rollback", "probe"), "a rollback doesn't guess")

    print("\n== a secret the old version needs is gone")
    s.commit(web(build2, 5, token=2), "five")
    s.ctl(0, "deploy", "probe")
    rig.inside("docker secret rm probe_token_v1")
    now = s.specs()
    said = s.ctl(1, "rollback", "probe")
    check("the secret probe_token_v1 is gone" in said, "it is named")
    check(s.specs() == now, "and nothing was changed")

    print("\n== single services, to the one earlier version the swarm keeps")
    s.commit(web(build1, 5, token=2), "five")
    s.ctl(0, "deploy", "probe")
    now = s.specs()
    said = s.ctl(1, "rollback", "probe", "-s", "probe_web", "-s", "probe_gone")
    check("no service probe_gone" in said and s.specs() == now, "a missing name stops all of it")
    s.ctl(0, "rollback", "probe", "-s", "probe_web", "-s", "probe_web")
    check(s.served() == "fivebuild2", "the service is back")
    s.ctl(0, "deploy", "probe")
    s.ctl(0, "deploy", "probe")
    said = s.ctl(1, "rollback", "probe", "-s", "probe_web")
    check("the same as now" in said, "after a second deploy there is nothing to go back to")

    print("\n== what was deployed before there were records")
    rig.inside("docker config ls -q --filter label=apiary.deploy-record | xargs docker config rm")
    s.commit(web(build2, 6, token=2), "six")
    s.ctl(0, "deploy", "probe")
    s.ctl(0, "history", "probe")
    s.ctl(0, "rollback", "probe")
    check(s.served() == "fivebuild1", "the version found before the deploy is back")
    rig.inside("docker config ls -q --filter label=apiary.deploy-record | xargs docker config rm")
    said = s.ctl(0, "rollback", "probe")
    check("no deployment is recorded" in said, "without a record it says so")
    check(s.served() == "sixbuild2", "and goes to the version the swarm keeps")

    print("\n== a generic reservation that Arcane drops")
    s.commit(gpu("one"), stack="gpu")
    s.ctl(0, "ensure", "gpu")
    before = s.specs("gpu")
    s.commit(gpu("two"), stack="gpu")
    s.ctl(0, "deploy", "gpu")
    s.ctl(0, "rollback", "gpu")
    check(s.specs("gpu") == before, "the first definition with its reservation")

    print("\n== the approved commit, by its mark")
    approved = s.commit(web(build1, 6, token=2).replace("probe_page", "fixed_page"), "six", "fixed")
    s.git("push", "-q", "origin", f"{approved}:refs/heads/approved/{approved}")
    s.ctl(0, "ensure", "fixed", "--follow", "approved")
    s.git("checkout", "-q", "-b", "ahead")
    newer = s.commit(web(build2, 7, token=2).replace("probe_page", "fixed_page"), "seven", "fixed")
    s.git("push", "-q", "origin", "HEAD:main")
    s.git("checkout", "-q", "-B", "main")
    s.ctl(0, "deploy", "fixed")
    image = s.specs("fixed")["fixed_web"]["TaskTemplate"]["ContainerSpec"]["Image"]
    check(image == build1, "main moved on, the approved version stays")
    s.git("push", "-q", "-f", "origin", f"{newer}:refs/heads/approved/{approved}")
    check("was moved" in s.ctl(1, "deploy", "fixed"), "a moved mark is refused")

    print("\n== git's own message, and a rollback without git's server")
    s.commit(web(build1, 7, token=2), "seven")
    s.ctl(0, "deploy", "probe")
    s.git("remote", "set-url", "origin", f"git://user:hidden@{rig.ip}/gone.git")
    said = s.ctl(1, "deploy", "probe")
    check("ABORT: APIARY: cannot ask for branch main" in said and "hidden" not in said, "one line")
    check(s.served() == "sevenbuild1", "nothing was deployed")
    s.ctl(0, "rollback", "probe")
    check(s.served() == "sixbuild2", "a rollback needs no origin")
    log = (rig.tmp / "state/record.log").read_text()
    print("".join(f"    {line}\n" for line in log.splitlines()[-4:]), end="")
    check("action=deploy target=probe account=" in log, "every action is logged with its account")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--keep", action="store_true", help="leave the container for a look")
    parser.add_argument("--arcane", default=ARCANE, help="another Arcane image")
    args = parser.parse_args()
    rig = Rig(args.arcane)
    try:
        rig.up()
        story(rig)
    finally:
        if args.keep:
            print(f"kept: container {rig.name}, files {rig.tmp}")
        else:
            rig.down()
    print("\nall of it holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
