#!/usr/bin/env python3
"""The realm's sign-in rules, proven on a disposable Keycloak.

Boots the pinned Keycloak with realm/apiary-realm.json and signs people in over
HTTP, once with the realm as the file has it and once around
provision-apiary-realm.sh on a realm that still has the settings from before:

  - an account without a one-time code has to set one up, one with a code signs
    in with password and code, and a password alone signs nobody in;
  - no client takes a user name and password at the token address, and there is
    no "Forgot password";
  - every client finds its own roles in the tokens (id token, access token and
    userinfo) and no others, and the real sign-in gateways, started with the
    settings of their stack files, let the right people in;
  - only administrators open Kibana: a viewer, an account without roles and an
    administrator whose role was taken away are refused, a session that was
    already open included;
  - wrong passwords and wrong codes lock an account;
  - a dashboard administrator has no rights over the realm; the events poller
    and the scripts' own client keep theirs;
  - the script shows before it changes, changes nothing the second time, and
    going back restores every setting of the realm.

Needs docker and PyYAML. Everything it creates is removed at the end; nothing
here is a real account, secret or address.

  KEYCLOAK_IMAGE     another image than the stack's
  KEYCLOAK_OLD_REALM a realm file to import for the second half, instead of
                     setting the earlier values with --restore
  KEYCLOAK_THEMES    a themes directory to run with (the apiary login theme)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
KEYCLOAK_DIR = ROOT / "arcane/home/honeypot-keycloak/keycloak"
BEFORE = ROOT / "scripts/tests/fixtures/realm-rules-before.json"
GATEWAYS = {
    "kibana": ("edge-kibana", "oidc"),
    "evebox": ("edge-evebox", "oidc"),
    "arkime": ("edge-arkime", "oidc"),
    "tanner": ("edge-tanner", "oidc"),
    "traefik-dashboard": ("vps-edge", "oidc-traefik"),
}
WEB_CLIENTS = ["apiary-dashboard-rewrite", "arcane", *GATEWAYS]
REALM = "apiary"
RIGHTS = "realm-management"
OPS_CLIENT = "test-ops-admin"
NAME = f"kcrules-{os.getpid()}"

failures = 0


def check(ok: bool, what: str, detail: object = "") -> None:
    global failures
    print(
        f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok or detail == "" else f"  [{detail}]"),
        flush=True,
    )
    failures += not ok


def docker(*args: str, quiet: bool = False, env: dict | None = None) -> str:
    """`env`: settings for a new container, handed over in the environment, so
    that no value is written to disk or shown in the process list."""
    names = [f"-e={name}" for name in env or {}]
    done = subprocess.run(
        ["docker", args[0], *names, *args[1:]],
        env=os.environ | (env or {}),
        capture_output=True,
        text=True,
        timeout=600,
    )
    if done.returncode and not quiet:
        raise RuntimeError(f"docker {args[0]}: {done.stderr[-600:]}")
    return done.stdout.strip()


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def gateway_settings(name: str) -> dict:
    stack, service = GATEWAYS[name]
    text = (ROOT / f"swarm/stacks/{stack}/stack.yml").read_text()
    return yaml.safe_load(text)["services"][service]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: object) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Answer:
    def __init__(self, status: int, headers: object, body: bytes, url: str) -> None:
        self.status, self.headers, self.url = status, headers, url
        self.text = body.decode("utf-8", "replace")

    def json(self) -> dict:
        return json.loads(self.text)


def http(
    method: str,
    url: str,
    form: dict | None = None,
    headers: dict | None = None,
    body: object = None,
) -> Answer:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    headers = dict(headers or {})
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    request = urllib.request.Request(url, data, headers, method=method)
    try:
        with OPENER.open(request, timeout=60) as answer:
            return Answer(answer.status, answer.headers, answer.read(), url)
    except urllib.error.HTTPError as error:
        return Answer(error.code, error.headers, error.read(), url)


class Browser:
    """Cookies and forms, enough for the sign-in pages. One jar per host name:
    the pages are asked at 127.0.0.1 for the names in the realm file."""

    def __init__(self) -> None:
        self.cookies: dict[str, dict[str, str]] = {}

    def ask(self, method: str, url: str, form: dict | None = None, host: str = "") -> Answer:
        jar = self.cookies.setdefault(host, {})
        headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
        if host:
            headers |= {"Host": host, "X-Forwarded-Proto": "https", "X-Forwarded-Host": host}
        answer = http(method, url, form, headers)
        for line in answer.headers.get_all("Set-Cookie") or []:
            name, _, value = line.split(";")[0].partition("=")
            if re.search(r"max-age=0|expires=\w+, 01.jan.1970", line, re.I) or not value:
                jar.pop(name, None)
            else:
                jar[name] = value
        return answer


class Person:
    def __init__(self, name: str) -> None:
        self.name, self.password = name, "Aa1!" + secrets.token_urlsafe(18)
        self.key: bytes | None = None
        self.last = 0
        self.id = ""

    def code(self) -> str:
        """The realm's kind of code (HmacSHA256, 6 digits, 30 s), never one twice."""
        while (step := int(time.time()) // 30) <= self.last or time.time() % 30 > 27:
            time.sleep(0.5)
        self.last = step
        mac = hmac.new(self.key, step.to_bytes(8, "big"), hashlib.sha256).digest()
        at = mac[-1] & 15
        return str((int.from_bytes(mac[at : at + 4], "big") & 0x7FFFFFFF) % 1_000_000).zfill(6)


def field(page: str, name: str) -> str | None:
    """The value of an input, "" without one, None when it is not on the page."""
    tag = re.search(rf'<input[^>]*\bname="{name}"[^>]*>', page)
    if not tag:
        return None
    value = re.search(r'\bvalue="([^"]*)"', tag.group(0))
    return html.unescape(value.group(1)) if value else ""


def walk(browser: Browser, start: str, who: Person, stop_at: str = "") -> tuple[list[str], str]:
    """Goes through the pages the realm shows. Returns their kinds and the
    address it sent the browser to in the end ("" when it did not)."""
    seen: list[str] = []
    page = browser.ask("GET", start)
    for _ in range(12):
        if page.status in (302, 303):
            target = urllib.parse.urljoin(page.url, page.headers["Location"])
            if not target.startswith(kc.base):
                return seen, target
            query = urllib.parse.parse_qs(urllib.parse.urlparse(target).query)
            if "code" in query or "error" in query:
                return seen, target
            page = browser.ask("GET", target)
            continue
        form = re.search(r'<form[^>]*\baction="([^"]+)"', page.text)
        if page.status != 200 or not form:
            return [*seen, f"HTTP {page.status}"], ""
        if field(page.text, "totpSecret") is not None:
            kind = "set up a code"
        elif field(page.text, "otp") is not None:
            kind = "code"
        elif field(page.text, "password") is not None:
            kind = "password"
        else:
            return [*seen, "unknown page"], ""
        if kind in seen:
            return [*seen, "refused"], ""
        seen.append(kind)
        if kind == stop_at:
            return seen, ""
        if kind == "set up a code":
            secret = field(page.text, "totpSecret")
            who.key = secret.encode()
            data = {"totp": who.code(), "totpSecret": secret, "userLabel": "test"}
        elif kind == "code":
            data = {"otp": who.code()}
        else:
            data = {"username": who.name, "password": who.password, "credentialId": ""}
        page = browser.ask("POST", html.unescape(form.group(1)), data)
    return [*seen, "no end"], ""


def claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


class Keycloak:
    def __init__(self, label: str, realm: str) -> None:
        self.container, self.work = f"{NAME}-{label}", Path(tempfile.mkdtemp(prefix=f"{NAME}-"))
        self.port, self.gateway_ports = free_port(), {}
        while len(set(self.gateway_ports.values()) | {self.port}) <= len(GATEWAYS):
            self.gateway_ports = {name: free_port() for name in GATEWAYS}
        self.base = f"http://127.0.0.1:{self.port}"
        self.secret = secrets.token_urlsafe(24)
        self.started: list[str] = []
        (self.work / "import").mkdir()
        (self.work / "import/realm.json").write_text(realm)
        (self.work / "secrets").mkdir(mode=0o700)
        # The script reads the secret from a file; this one exists in memory only.
        self.memory = os.memfd_create("admin-client-secret")
        os.write(self.memory, self.secret.encode())
        (self.work / "secrets/admin-client-secret").symlink_to(
            f"/proc/{os.getpid()}/fd/{self.memory}"
        )
        # The gateways share this container's network: one address for everybody.
        ports = [f"-p=127.0.0.1:{p}:{p}" for p in (self.port, *self.gateway_ports.values())]
        docker(
            "create", f"--name={self.container}", *ports,
            f"-e=KC_HOSTNAME={self.base}", "-e=KC_HTTP_ENABLED=true",
            "--entrypoint=/opt/keycloak/bin/kc.sh", IMAGE,
            "start-dev", f"--http-port={self.port}", "--import-realm",
            env={"KC_BOOTSTRAP_ADMIN_CLIENT_ID": OPS_CLIENT, "KC_BOOTSTRAP_ADMIN_CLIENT_SECRET": self.secret},
        )  # fmt: skip
        self.started.append(self.container)
        (self.work / "import").chmod(0o755)
        (self.work / "import/realm.json").chmod(0o644)
        docker("cp", f"{self.work}/import", f"{self.container}:/opt/keycloak/data/")
        if themes := os.environ.get("KEYCLOAK_THEMES"):
            docker("cp", f"{themes}/.", f"{self.container}:/opt/keycloak/themes/")
        docker("start", self.container)
        for _ in range(150):
            try:
                if (
                    http(
                        "GET", f"{self.base}/realms/{REALM}/.well-known/openid-configuration"
                    ).status
                    == 200
                ):
                    return
            except OSError:
                pass
            time.sleep(2)
        raise RuntimeError(
            "Keycloak did not start:\n" + docker("logs", "--tail=40", self.container)
        )

    def stop(self) -> None:
        for container in reversed(self.started):
            docker("rm", "-fv", container, quiet=True)
        os.close(self.memory)
        subprocess.run(["rm", "-rf", "--", str(self.work)], check=False)

    def ops_token(self) -> str:
        answer = http(
            "POST",
            f"{self.base}/realms/master/protocol/openid-connect/token",
            {
                "grant_type": "client_credentials",
                "client_id": OPS_CLIENT,
                "client_secret": self.secret,
            },
        )
        return answer.json()["access_token"]

    def admin(self, method: str, path: str, body: object = None, realm: str = REALM) -> object:
        headers = {"Authorization": f"Bearer {self.ops_token()}"}
        answer = http(method, f"{self.base}/admin/realms/{realm}{path}", headers=headers, body=body)
        if answer.status >= 300:
            raise RuntimeError(f"{method} {path}: {answer.status} {answer.text[:200]}")
        return json.loads(answer.text) if answer.text else None

    def client(self, name: str) -> dict:
        return self.admin("GET", f"/clients?clientId={name}")[0]

    def rights(self, *names: str) -> tuple[str, list[dict]]:
        uuid = self.client(RIGHTS)["id"]
        return uuid, [self.admin("GET", f"/clients/{uuid}/roles/{n}") for n in names]

    def person(
        self, name: str, realm_roles: tuple = (), groups: tuple = (), rights: tuple = ()
    ) -> Person:
        who = Person(name)
        self.admin("POST", "/users", {
            "username": name, "enabled": True, "emailVerified": True, "firstName": "Test", "lastName": "Account",
            "email": f"{name}@example.test", "groups": list(groups),
            "credentials": [{"type": "password", "value": who.password, "temporary": False}],
        })  # fmt: skip
        who.id = self.admin("GET", f"/users?username={name}&exact=true")[0]["id"]
        # As on an account an operator excused from setting up a code.
        self.admin("PUT", f"/users/{who.id}", {"requiredActions": []})
        if realm_roles:
            roles = [self.admin("GET", f"/roles/{r}") for r in realm_roles]
            self.admin("POST", f"/users/{who.id}/role-mappings/realm", roles)
        if rights:
            uuid, roles = self.rights(*rights)
            self.admin("POST", f"/users/{who.id}/role-mappings/clients/{uuid}", roles)
        return who

    def rules(self, *args: str) -> tuple[int, str]:
        env = {
            "PATH": os.environ["PATH"],
            "KEYCLOAK_STACK_DIR": str(self.work),
            "KEYCLOAK_ADMIN_URL": self.base,
            "KEYCLOAK_SECRETS_DIR": str(self.work / "secrets"),
            "KEYCLOAK_ADMIN_CLIENT_ID": OPS_CLIENT,
            "KEYCLOAK_RULES_STATE_DIR": str(self.work / "saved"),
        }
        script = KEYCLOAK_DIR / "provision-apiary-realm.sh"
        done = subprocess.run([script, *args], env=env, capture_output=True, text=True, timeout=300)
        print(
            "".join(f"      | {line}\n" for line in (done.stdout + done.stderr).splitlines()),
            end="",
            flush=True,
        )
        return done.returncode, done.stdout + done.stderr

    def everything(self) -> dict:
        """The whole realm as the admin API exports it, people's rights included."""
        realm = self.admin("POST", "/partial-export?exportClients=true&exportGroupsAndRoles=true")
        realm["people"] = {
            u["username"]: self.admin("GET", f"/users/{u['id']}/role-mappings")
            for u in self.admin("GET", "/users")
        }
        return realm

    # ---- signing in ----

    def sign_in(
        self, client: str, who: Person, browser: Browser, stop_at: str = ""
    ) -> tuple[list[str], dict]:
        """Code flow with PKCE as the client does it. Returns the pages and the
        roles in each token: {"id": {...}, "access": {...}, "userinfo": {...}}."""
        known = self.client(client)
        redirect = known["redirectUris"][0]
        if client == "security-admin-console":
            redirect = f"{self.base}/admin/{REALM}/console/"
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        query = {
            "client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": redirect,
            "state": "s", "nonce": "n", "code_challenge": challenge, "code_challenge_method": "S256",
        }  # fmt: skip
        oidc = f"{self.base}/realms/{REALM}/protocol/openid-connect"
        pages, end = walk(browser, f"{oidc}/auth?{urllib.parse.urlencode(query)}", who, stop_at)
        code = urllib.parse.parse_qs(urllib.parse.urlparse(end).query).get("code")
        if not code:
            return pages, {}
        form = {
            "grant_type": "authorization_code", "code": code[0], "redirect_uri": redirect,
            "client_id": client, "code_verifier": verifier,
        }  # fmt: skip
        if not known["publicClient"]:
            form["client_secret"] = self.admin("GET", f"/clients/{known['id']}/client-secret")[
                "value"
            ]
        tokens = http("POST", f"{oidc}/token", form).json()
        bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
        return pages, {
            "id": claims(tokens["id_token"]),
            "access": claims(tokens["access_token"]),
            "userinfo": json.loads(http("GET", f"{oidc}/userinfo", headers=bearer).text or "{}"),
            "bearer": bearer,
        }

    def start_gateways(self) -> None:
        for name in GATEWAYS:
            known, told = self.client(name), gateway_settings(name)
            env = {
                k: v for k, v in told["environment"].items() if not k.endswith("_SECRET_FILE")
            } | {
                "OAUTH2_PROXY_HTTP_ADDRESS": f"0.0.0.0:{self.gateway_ports[name]}",
                "OAUTH2_PROXY_OIDC_ISSUER_URL": f"{self.base}/realms/{REALM}",
                "OAUTH2_PROXY_REDIRECT_URL": known["redirectUris"][0],
                "OAUTH2_PROXY_UPSTREAMS": "static://200",
                "OAUTH2_PROXY_CLIENT_SECRET": self.admin(
                    "GET", f"/clients/{known['id']}/client-secret"
                )["value"],
                "OAUTH2_PROXY_COOKIE_SECRET": secrets.token_hex(16),
            }
            container = f"{self.container}-{name}"
            docker("run", "-d", f"--name={container}", f"--network=container:{self.container}",
                   told["image"], env=env)  # fmt: skip
            self.started.append(container)
        for port in self.gateway_ports.values():
            for _ in range(30):
                try:
                    if http("GET", f"http://127.0.0.1:{port}/__apiary_ping").status == 200:
                        break
                except OSError:
                    pass
                time.sleep(1)

    def through_gateway(self, name: str, who: Person, browser: Browser) -> int:
        """What the application behind the gateway answers after the sign-in."""
        host = urllib.parse.urlparse(self.client(name)["redirectUris"][0]).hostname
        address = f"http://127.0.0.1:{self.gateway_ports[name]}"
        start = browser.ask("GET", f"{address}/", host=host)
        _pages, end = walk(browser, start.headers["Location"], who)
        back = urllib.parse.urlparse(end)
        callback = browser.ask("GET", f"{address}{back.path}?{back.query}", host=host)
        if callback.status != 302:
            return callback.status
        return browser.ask("GET", f"{address}/", host=host).status


def roles_in(token: dict) -> dict[str, list[str]]:
    found = {c: sorted(v["roles"]) for c, v in token.get("resource_access", {}).items()}
    if realm := token.get("realm_access"):
        found["(realm)"] = sorted(realm["roles"])
    return found


VIEWER = {c: ["access"] for c in ("apiary-dashboard-rewrite", "evebox", "arkime", "tanner")}
ADMIN = VIEWER | {
    "apiary-dashboard-rewrite": ["access", "admin"],
    "kibana": ["access"],
    "traefik-dashboard": ["admin"],
}
OPERATOR = ADMIN | {"arcane": ["admin"]}


def behaviour(ruled: bool, label: str) -> None:
    """Signs people in and compares with what the rules ask (or, for a realm
    from before them, with what that realm did)."""
    print(f"-- {label}", flush=True)
    tag = secrets.token_hex(3)
    people = {
        "viewer": (
            kc.person(f"viewer-{tag}", ("apiary-user",), ("/users",)),
            VIEWER if ruled else VIEWER | {"kibana": ["access"]},
        ),
        "administrator": (kc.person(f"admin-{tag}", ("apiary-admin",)), ADMIN),
        "operator": (
            kc.person(f"operator-{tag}", ("apiary-admin",), ("/administrators", "/users")),
            OPERATOR,
        ),
        "account without roles": (kc.person(f"nobody-{tag}"), {}),
    }
    token = f"{kc.base}/realms/{REALM}/protocol/openid-connect/token"

    # The password grant, for an account with a password only.
    who = people["viewer"][0]
    grant = http(
        "POST",
        token,
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": who.name,
            "password": who.password,
        },
    )
    if ruled:
        check(
            grant.status in (400, 401) and grant.json()["error"] == "unauthorized_client",
            "a user name and password at the token address are refused",
            f"{grant.status} {grant.text[:120]}",
        )
    else:
        check(grant.status == 200, "before: the token address answered a password", grant.status)

    # "Forgot password".
    page = Browser().ask(
        "GET", f"{kc.base}/realms/{REALM}/login-actions/reset-credentials?client_id=account-console"
    )
    offered = page.status == 200 and field(page.text, "username") is not None
    check(
        offered is not ruled,
        f"the reset page is {'closed' if ruled else 'open, as before'}",
        page.status,
    )

    for kind, (who, expected) in people.items():
        browser = Browser()
        pages, tokens = kc.sign_in("apiary-dashboard-rewrite", who, browser)
        if ruled:
            check(
                pages == ["password", "set up a code"] and tokens != {},
                f"{kind}: without a code the sign-in leads to setting one up, then in",
                pages,
            )
        else:
            check(
                pages == ["password"] and tokens != {},
                f"before: {kind} came in with the password alone",
                pages,
            )
        for client in WEB_CLIENTS:
            _, tokens = kc.sign_in(client, who, browser)
            own = {client: expected[client]} if client in expected else {}
            got = {where: roles_in(tokens[where]) for where in ("id", "access", "userinfo")}
            if ruled:
                check(
                    all(g == own for g in got.values()),
                    f"{kind}: {client} gets {own.get(client, 'no role')} and nothing else",
                    got,
                )
            else:
                check(
                    all(g.get(client, []) == own.get(client, []) for g in got.values()),
                    f"before: {kind}: {client}",
                    got,
                )
        for name in GATEWAYS:
            status = kc.through_gateway(name, who, browser)
            allowed = name in expected
            check(
                status == (200 if allowed else 403),
                f"{kind}: the {name} gateway {'lets in' if allowed else 'refuses'}",
                status,
            )

    # An account with a code: password and code, as before.
    who = people["operator"][0]
    if not ruled:
        kc.admin("PUT", f"/users/{who.id}", {"requiredActions": ["CONFIGURE_TOTP"]})
        kc.sign_in("apiary-dashboard-rewrite", who, Browser())
    pages, tokens = kc.sign_in("apiary-dashboard-rewrite", who, Browser())
    check(
        pages == ["password", "code"] and tokens != {},
        "an account with a code signs in with password and code",
        pages,
    )
    half = Browser()
    kc.sign_in("apiary-dashboard-rewrite", who, half, stop_at="code")
    pages, tokens = kc.sign_in("apiary-dashboard-rewrite", who, half, stop_at="code")
    check(tokens == {}, "the password without the code signs nobody in", pages)

    # Rights over the realm, through the console's client, which may use them.
    _, tokens = kc.sign_in("security-admin-console", people["administrator"][0], Browser())
    status = http("GET", f"{kc.base}/admin/realms/{REALM}/users", headers=tokens["bearer"]).status
    check(
        status == (403 if ruled else 200),
        f"a dashboard administrator asks for the accounts: {status}",
    )


def still_open(people: dict[str, tuple[Person, Browser]], refused: set[str]) -> None:
    """Sessions that were open at the Kibana gateway: who of them gets on once
    the gateway has asked Keycloak again (it does so every two minutes)."""
    host = urllib.parse.urlparse(kc.client("kibana")["redirectUris"][0]).hostname
    address, begin = f"http://127.0.0.1:{kc.gateway_ports['kibana']}/", time.monotonic()
    status: dict[str, int] = {}
    while time.monotonic() - begin < 180:
        status = {
            name: browser.ask("GET", address, host=host).status
            for name, (_, browser) in people.items()
        }
        if all(status[name] != 200 for name in refused):
            break
        time.sleep(5)
    print(
        f"      open Kibana sessions after {time.monotonic() - begin:.0f} s: {status}", flush=True
    )
    for name in people:
        check(
            (status[name] != 200) if name in refused else status[name] == 200,
            f"open Kibana session: {name} {'is refused' if name in refused else 'goes on'}",
            status[name],
        )


def lockout() -> None:
    """Five wrong passwords, or five wrong codes, lock the account."""
    for step in ("password", "code"):
        who = kc.person(f"locked-{step}", ("apiary-user",))
        kc.sign_in("evebox", who, Browser())
        right_password, right_key = who.password, who.key
        for _ in range(5):
            time.sleep(1.2)  # slower than the realm's "quick sign-in" window: the count is tested
            if step == "password":
                who.password = "Wrong-" + secrets.token_hex(8)
            else:
                who.key, who.last = secrets.token_bytes(20), 0
            kc.sign_in("evebox", who, Browser())
        who.password, who.key = right_password, right_key
        state = kc.admin("GET", f"/attack-detection/brute-force/users/{who.id}")
        _, tokens = kc.sign_in("evebox", who, Browser())
        check(
            tokens == {} and state["disabled"], f"five times a wrong {step} lock the account", state
        )


def poller(label: str) -> None:
    known = kc.client("auth-events-poller")
    form = {
        "grant_type": "client_credentials", "client_id": "auth-events-poller",
        "client_secret": kc.admin("GET", f"/clients/{known['id']}/client-secret")["value"],
    }  # fmt: skip
    answer = http("POST", f"{kc.base}/realms/{REALM}/protocol/openid-connect/token", form).json()
    bearer = {"Authorization": f"Bearer {answer['access_token']}"}
    events = http(
        "GET", f"{kc.base}/admin/realms/{REALM}/events?type=LOGIN_ERROR&max=5", headers=bearer
    ).status
    check(events == 200, f"{label}: the events poller reads the events", events)
    people = http("GET", f"{kc.base}/admin/realms/{REALM}/users", headers=bearer).status
    check(people == 403, f"{label}: and nothing else of the realm", people)


def ready_poller() -> None:
    """What provision-events-poller.sh grants (it writes a root-owned secret too)."""
    known = kc.client("auth-events-poller")
    account = kc.admin("GET", f"/clients/{known['id']}/service-account-user")
    uuid, roles = kc.rights("view-events")
    kc.admin("POST", f"/users/{account['id']}/role-mappings/clients/{uuid}", roles)
    scope = next(s["id"] for s in kc.admin("GET", "/client-scopes") if s["name"] == "kc-admin-api")
    kc.admin("PUT", f"/clients/{known['id']}/default-client-scopes/{scope}")


def master_person() -> None:
    """A person in master with the role admin and a one-time code."""
    kc.admin("POST", "/users", {
        "username": "test-master", "enabled": True,
        "credentials": [{
            "type": "otp", "userLabel": "test", "secretData": json.dumps({"value": secrets.token_hex(10)}),
            "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"}),
        }],
    }, "master")  # fmt: skip
    found = kc.admin("GET", "/users?username=test-master&exact=true", realm="master")[0]["id"]
    kc.admin(
        "POST",
        f"/users/{found}/role-mappings/realm",
        [kc.admin("GET", "/roles/admin", realm="master")],
        "master",
    )


def fresh_realm() -> None:
    """A new installation: the realm file, then the script for what it cannot say."""
    code, out = kc.rules("--check")
    changing = re.findall(r"^([a-z-]+): \d+ to change", out, re.M)
    check(
        code == 1 and changing == ["password-grant"],
        "fresh: the realm file leaves only the built-in client",
        changing,
    )
    code, _ = kc.rules("--apply")
    check(code == 0 and kc.rules("--check")[0] == 0, "fresh: applied")
    ready_poller()
    poller("ruled")
    kc.start_gateways()
    behaviour(True, "fresh realm")
    lockout()


def realm_in_use() -> None:
    if not os.environ.get("KEYCLOAK_OLD_REALM"):
        code, _ = kc.rules("--restore", str(BEFORE), "--apply")
        check(code == 0, "in use: the settings from before are set")
    ready_poller()
    kc.start_gateways()
    owner = kc.person("owner", ("apiary-admin",), ("/administrators", "/users"), ("realm-admin",))
    behaviour(False, "realm as it was")
    poller("before")
    before = kc.everything()

    code, out = kc.rules()
    check(
        code == 0 and "nothing changed" in out and kc.everything() == before,
        "in use: showing changes nothing",
    )
    code, out = kc.rules("--apply")
    check(code == 2 and "nothing changed" in out and kc.everything() == before,
          "in use: refused without an administrator in master")  # fmt: skip
    master_person()

    early, open_since = kc.person("early", ("apiary-user",)), Browser()
    kc.sign_in("evebox", early, open_since)

    # Dashboard administrators without the platform's role would lose Kibana.
    lone = kc.person("lone")
    uuid = kc.client("apiary-dashboard-rewrite")["id"]
    kc.admin(
        "POST",
        f"/users/{lone.id}/role-mappings/clients/{uuid}",
        [kc.admin("GET", f"/clients/{uuid}/roles/admin")],
    )
    alone = kc.everything()
    code, out = kc.rules("--only", "kibana-access", "--apply")
    check(
        code == 2 and "lone" in out and kc.everything() == alone,
        "in use: refused while an administrator would lose Kibana",
    )
    kc.admin("DELETE", f"/users/{lone.id}")
    watched = {
        "viewer": (kc.person("watched-viewer", ("apiary-user",), ("/users",)), Browser()),
        # Real accounts hold their roles through a group and not themselves.
        "viewer by group": (kc.person("group-viewer", groups=("/users",)), Browser()),
        "administrator by group": (
            kc.person("group-admin", groups=("/administrators",)),
            Browser(),
        ),
        "administrator": (kc.person("watched-admin", ("apiary-admin",)), Browser()),
        "former administrator": (kc.person("watched-former", ("apiary-admin",)), Browser()),
    }

    # As on the live realm: part by part, each with its own saved file.
    saved = []
    for part in (
        "token-roles,admin-role",
        "password-grant",
        "second-factor",
        "password-reset",
        "accounts",
        "kibana-access",
    ):
        if part == "kibana-access":
            for name, (who, browser) in watched.items():
                # As on the live realm, an administrator opened it before the
                # change because every user could.
                check(
                    kc.through_gateway("kibana", who, browser) == 200, f"before: {name} in Kibana"
                )
        code, out = kc.rules("--only", part, "--apply")
        saved += re.findall(r"^saved the settings as they were: (.*)$", out, re.M)
        check(code == 0, f"in use: applied {part}")
    check(
        len(saved) == 6 and all(Path(s).stat().st_mode & 0o777 == 0o600 for s in saved),
        "in use: six saved files, 0600",
    )
    now, then = (
        set(re.search(rf"accounts that open Kibana {when}: +(.*)", out)[1].split(", "))
        for when in ("now", "then")
    )
    administrators = {"owner", "watched-admin", "watched-former", "group-admin"}
    check(
        administrators <= then < now and now - then >= {"early", "watched-viewer", "group-viewer"},
        "in use: it shows who opens Kibana before and after, and no administrator loses it",
        f"{sorted(now)} -> {sorted(then)}",
    )
    former = watched["former administrator"][0]
    roles = [kc.admin("GET", "/roles/apiary-admin")]
    kc.admin("DELETE", f"/users/{former.id}/role-mappings/realm", roles)
    still_open(watched, {"viewer", "viewer by group", "former administrator"})
    code, out = kc.rules("--apply")
    check(code == 0 and "nothing to change" in out, "in use: a second run changes nothing")
    pages, tokens = kc.sign_in("evebox", early, open_since)
    check(pages == [] and roles_in(tokens["access"]) == {"evebox": ["access"]},
          "in use: a session from before goes on, with the smaller tokens", pages)  # fmt: skip
    rights = kc.admin("GET", f"/users/{owner.id}/role-mappings").get("clientMappings", {})
    check(RIGHTS not in rights, "in use: the everyday account no longer administers the realm")
    poller("ruled")
    behaviour(True, "realm after the script")

    for file in reversed(saved):
        check(kc.rules("--restore", file, "--apply")[0] == 0, "in use: went back one step")
    after = kc.everything()
    for realm in (before, after):  # the people `behaviour` made since
        realm["people"] = {k: v for k, v in realm["people"].items() if k == "owner"}
    differs = [k for k in before if before[k] != after.get(k)]
    check(
        ordered(before) == ordered(after),
        "in use: after going back every setting of the realm is as it was",
        differs,
    )
    behaviour(False, "realm after going back")


def ordered(value: object) -> object:
    """Lists the API returns in any order, made comparable."""
    if isinstance(value, dict):
        return {k: ordered(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted((ordered(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    return value


stack = yaml.safe_load((ROOT / "swarm/stacks/keycloak/stack.yml").read_text())
IMAGE = os.environ.get("KEYCLOAK_IMAGE") or stack["services"]["keycloak"]["image"]
kc: Keycloak

if __name__ == "__main__":
    print(f"image {IMAGE}")
    for image in {IMAGE, *(gateway_settings(name)["image"] for name in GATEWAYS)}:
        if not docker("image", "inspect", "-f", "{{.Id}}", image, quiet=True):
            subprocess.run(
                [ROOT / "scripts/ci-retry.sh", "--", "docker", "pull", "-q", image], check=True
            )
    new = (KEYCLOAK_DIR / "realm/apiary-realm.json").read_text()
    old = os.environ.get("KEYCLOAK_OLD_REALM")
    for part, name, text in (
        (fresh_realm, "fresh", new),
        (realm_in_use, "used", Path(old).read_text() if old else new),
    ):
        try:
            kc = Keycloak(name, text)
            part()
        finally:
            if "kc" in globals():
                kc.stop()
    print(f"\n{'FAIL' if failures else 'PASS'}: {failures} failed")
    sys.exit(1 if failures else 0)
