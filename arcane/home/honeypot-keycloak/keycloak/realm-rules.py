#!/usr/bin/env python3
"""Compare a Keycloak realm with the platform's sign-in rules and apply them.

Started by provision-apiary-realm.sh, which describes the parts and options.
Every part is read into plain data, compared with the data wanted, and changed
towards it. Going back is the same with the data of a saved file.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PARTS = (
    "token-roles",
    "admin-role",
    "password-grant",
    "second-factor",
    "password-reset",
    "accounts",
    "kibana-access",
)

# Clients the platform declares, with the roles of OTHER clients their tokens
# need. A client's own roles are always in its scope and are not listed.
TOKEN_ROLES: dict[str, list[str]] = {
    "apiary-dashboard-rewrite": [],
    "arcane": [],
    "arkime": [],
    "auth-events-poller": ["realm-management:view-events"],
    "evebox": [],
    "kibana": [],
    "tanner": [],
    "traefik-dashboard": [],
}
ADMIN_ROLE = "apiary-admin"
ADMIN_GROUP = "group /administrators"
DASHBOARD_ADMIN = "apiary-dashboard-rewrite:admin"
KIBANA_ROLE = "kibana:access"
REALM_RIGHTS = "realm-management"
TWO_FACTOR = "Browser - Conditional 2FA"
# In the order that never leaves a gap: the code form before the conditions, or
# a sign-in in between would skip the second factor. Going back is the reverse.
SECOND_FACTOR = (
    ("auth-otp-form", "REQUIRED"),
    (TWO_FACTOR, "REQUIRED"),
    ("webauthn-authenticator", "DISABLED"),
    ("conditional-user-configured", "DISABLED"),
    ("conditional-credential", "DISABLED"),
)


class Stop(Exception):
    """A reason to change nothing (more)."""


class Admin:
    """The admin REST API, with a token that is renewed when it runs out."""

    def __init__(self, url: str, realm: str, client_id: str, secret_file: Path) -> None:
        if not url.startswith(("http://", "https://")):
            raise Stop(f"not an address: {url!r}")
        self.url, self.realm, self.client_id, self.secret_file = (
            url.rstrip("/"),
            realm,
            client_id,
            secret_file,
        )
        self.uuids: dict[str, str] = {}
        self.login()

    def login(self) -> None:
        form = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.secret_file.read_text(),
        }
        request = urllib.request.Request(  # noqa: S310
            f"{self.url}/realms/master/protocol/openid-connect/token",
            urllib.parse.urlencode(form).encode(),
        )
        with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310
            self.token = json.load(answer)["access_token"]

    def call(self, method: str, path: str, body: object = None, realm: str | None = None) -> object:
        """`path` below /admin/realms/<realm>."""
        address = f"{self.url}/admin/realms/{realm or self.realm}{path}"
        data = None if body is None else json.dumps(body).encode()
        for attempt in (1, 2):
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            request = urllib.request.Request(address, data, headers, method=method)  # noqa: S310
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310
                    text = answer.read()
                    return json.loads(text) if text else None
            except urllib.error.HTTPError as error:
                if error.code == 401 and attempt == 1:
                    self.login()
                    continue
                raise Stop(f"{method} {path}: HTTP {error.code}") from error
        return None

    def get(self, path: str, realm: str | None = None):  # noqa: ANN201
        return self.call("GET", path, realm=realm)

    def uuid(self, client: str) -> str:
        if client not in self.uuids:
            self.uuids = {c["clientId"]: c["id"] for c in self.get("/clients")}
        if client not in self.uuids:
            raise Stop(f"no client {client} in realm {self.realm}")
        return self.uuids[client]

    def roles(self, names: list[str]) -> dict[str, list[dict]]:
        """`client:role` names as role representations, by the client's uuid."""
        found: dict[str, list[dict]] = {}
        for name in names:
            client, role = name.split(":", 1)
            uuid = self.uuid(client)
            quoted = urllib.parse.quote(role, safe="")
            found.setdefault(uuid, []).append(self.get(f"/clients/{uuid}/roles/{quoted}"))
        return found

    def users(self, realm: str | None = None) -> list[dict]:
        """People's accounts; service accounts are not in this list."""
        users: list[dict] = []
        while page := self.get(f"/users?first={len(users)}&max=100", realm):
            users += page
        return users

    def groups(self) -> list[dict]:
        def walk(groups: list[dict]) -> list[dict]:
            found = []
            for group in groups:
                found.append(group)
                if group.get("subGroupCount"):
                    found += walk(self.get(f"/groups/{group['id']}/children?max=1000"))
            return found

        return walk(self.get("/groups?max=1000"))


def client_mappings(mappings: dict) -> list[str]:
    """`client:role` names out of a role-mappings or scope-mappings answer."""
    return sorted(
        f"{c}:{r['name']}"
        for c, m in mappings.get("clientMappings", {}).items()
        for r in m["mappings"]
    )


# ---- each part: read it, say what is wanted, change it ----------------------


def read_token_roles(kc: Admin) -> dict:
    state = {}
    for client in kc.get("/clients"):
        if client["clientId"] in TOKEN_ROLES:
            mappings = kc.get(f"/clients/{client['id']}/scope-mappings")
            other = [f"realm:{r['name']}" for r in mappings.get("realmMappings", [])]
            state[client["clientId"]] = {
                "every role of the account": client["fullScopeAllowed"],
                "roles of other clients": sorted(other + client_mappings(mappings)),
            }
    return state


def want_token_roles(now: dict) -> dict:
    if missing := sorted(set(TOKEN_ROLES) - set(now)):
        raise Stop(f"clients missing in the realm: {', '.join(missing)}")
    return {
        client: {"every role of the account": False, "roles of other clients": roles}
        for client, roles in TOKEN_ROLES.items()
    }


def set_token_roles(kc: Admin, client: str, now: dict, want: dict) -> None:
    uuid = kc.uuid(client)

    def mappings() -> None:
        have, need = set(now["roles of other clients"]), set(want["roles of other clients"])
        for method, names in (("POST", need - have), ("DELETE", have - need)):
            realm_roles = [
                kc.get(f"/roles/{urllib.parse.quote(n[6:])}")
                for n in names
                if n.startswith("realm:")
            ]
            if realm_roles:
                kc.call(method, f"/clients/{uuid}/scope-mappings/realm", realm_roles)
            for owner, roles in kc.roles([n for n in names if not n.startswith("realm:")]).items():
                kc.call(method, f"/clients/{uuid}/scope-mappings/clients/{owner}", roles)

    def full_scope() -> None:
        kc.call("PUT", f"/clients/{uuid}", kc.get(f"/clients/{uuid}") | {"fullScopeAllowed": full})

    # The roles a client needs are mapped before the rest is taken away.
    full = want["every role of the account"]
    for step in (full_scope, mappings) if full else (mappings, full_scope):
        step()


def read_admin_role(kc: Admin) -> dict:
    roles = kc.get(f"/roles/{ADMIN_ROLE}/composites/clients/{kc.uuid(REALM_RIGHTS)}")
    return {ADMIN_ROLE: sorted(f"{REALM_RIGHTS}:{r['name']}" for r in roles)}


def set_admin_role(kc: Admin, role: str, now: list, want: list) -> None:
    for method, names in (("POST", set(want) - set(now)), ("DELETE", set(now) - set(want))):
        for roles in kc.roles(sorted(names)).values():
            kc.call(method, f"/roles/{role}/composites", roles)


def read_password_grant(kc: Admin) -> dict:
    return {c["clientId"]: c["directAccessGrantsEnabled"] for c in kc.get("/clients")}


def set_password_grant(kc: Admin, client: str, _now: bool, want: bool) -> None:
    path = f"/clients/{kc.uuid(client)}"
    kc.call("PUT", path, kc.get(path) | {"directAccessGrantsEnabled": want})


def second_factor_steps(kc: Admin) -> dict[str, dict]:
    if (flow := kc.get("").get("browserFlow")) != "browser":
        raise Stop(
            f"the realm signs in with the flow {flow!r}, not with 'browser': look at it by hand"
        )
    if own := [
        c["clientId"] for c in kc.get("/clients") if c.get("authenticationFlowBindingOverrides")
    ]:
        raise Stop(
            f"clients with a sign-in flow of their own: {', '.join(own)}: look at them by hand"
        )
    steps = kc.get("/authentication/flows/browser/executions")
    start = [i for i, e in enumerate(steps) if e["displayName"] == TWO_FACTOR]
    if len(start) != 1:
        raise Stop(f"the browser flow has no single {TWO_FACTOR!r} step")
    found = {TWO_FACTOR: steps[start[0]]}
    for step in steps[start[0] + 1 :]:
        if step["level"] <= steps[start[0]]["level"]:
            break
        found[step.get("providerId") or step["displayName"]] = step
    if missing := [name for name, _ in SECOND_FACTOR if name not in found]:
        raise Stop(f"steps missing in the browser flow: {', '.join(missing)}")
    known = {name for name, _ in SECOND_FACTOR}
    if more := [n for n, e in found.items() if n not in known and e["requirement"] != "DISABLED"]:
        raise Stop(
            f"steps in {TWO_FACTOR!r} nobody expects: {', '.join(more)}: look at them by hand"
        )
    return found


def read_second_factor(kc: Admin) -> dict:
    steps = second_factor_steps(kc)
    action = kc.get("/authentication/required-actions/CONFIGURE_TOTP")
    return {name: steps[name]["requirement"] for name, _ in SECOND_FACTOR} | {
        "new accounts set up a code": action["enabled"] and action["defaultAction"]
    }


def set_second_factor(kc: Admin, name: str, _now: object, want: object) -> None:
    if name == "new accounts set up a code":
        path = "/authentication/required-actions/CONFIGURE_TOTP"
        kc.call("PUT", path, kc.get(path) | {"enabled": True, "defaultAction": want})
        return
    step = second_factor_steps(kc)[name]
    kc.call("PUT", "/authentication/flows/browser/executions", step | {"requirement": want})


def read_password_reset(kc: Admin) -> dict:
    return {"Forgot password": kc.get("")["resetPasswordAllowed"]}


def set_password_reset(kc: Admin, _name: str, _now: bool, want: bool) -> None:
    kc.call("PUT", "", {"resetPasswordAllowed": want})


def holders(kc: Admin) -> dict[str, str]:
    """Every account and group by its name here, with its path in the API."""
    return {f"account {u['username']}": f"/users/{u['id']}" for u in kc.users()} | {
        f"group {g['path']}": f"/groups/{g['id']}" for g in kc.groups()
    }


def read_accounts(kc: Admin) -> dict:
    return {
        name: [
            r
            for r in client_mappings(kc.get(f"{path}/role-mappings"))
            if r.startswith(f"{REALM_RIGHTS}:")
        ]
        for name, path in holders(kc).items()
    }


def set_accounts(kc: Admin, name: str, now: list, want: list) -> None:
    path = holders(kc)[name]
    for method, names in (("POST", set(want) - set(now)), ("DELETE", set(now) - set(want))):
        for owner, roles in kc.roles(sorted(names)).items():
            kc.call(method, f"{path}/role-mappings/clients/{owner}", roles)


def kibana_holders(kc: Admin) -> dict[str, str]:
    """Everything that can carry a client's role, by its name here, with the
    path its roles of another client are read from and written to."""
    roles = {
        f"role {r['name']}": f"/roles/{urllib.parse.quote(r['name'], safe='')}/composites"
        for r in kc.get("/roles?max=1000")
    }
    return roles | {name: f"{path}/role-mappings" for name, path in holders(kc).items()}


def read_kibana_access(kc: Admin) -> dict:
    uuid = kc.uuid("kibana")
    return {
        name: sorted(f"kibana:{r['name']}" for r in kc.get(f"{path}/clients/{uuid}"))
        for name, path in kibana_holders(kc).items()
    }


def want_kibana_access(now: dict) -> dict:
    role = f"role {ADMIN_ROLE}"
    if role not in now:
        raise Stop(f"no role {ADMIN_ROLE} in the realm")
    # First the administrators' role gets it, then the others lose it.
    return {role: [KIBANA_ROLE]} | {
        name: roles if name == ADMIN_GROUP else [] for name, roles in now.items() if name != role
    }


def set_kibana_access(kc: Admin, name: str, now: list, want: list) -> None:
    path = kibana_holders(kc)[name]
    for method, names in (("POST", set(want) - set(now)), ("DELETE", set(now) - set(want))):
        for owner, roles in kc.roles(sorted(names)).items():
            kc.call(method, path if name.startswith("role ") else f"{path}/clients/{owner}", roles)


def kibana_accounts(kc: Admin) -> tuple[set[str], set[str], set[str]]:
    """The accounts that open Kibana, those that hold the administrators' role
    and those that administer the dashboard, groups and composites included."""
    opens, role, dashboard = set(), set(), set()
    client, name = DASHBOARD_ADMIN.split(":")
    for user in kc.users():
        path = f"/users/{user['id']}/role-mappings"

        def holds(where: str, role_name: str, path: str = path) -> bool:
            return any(r["name"] == role_name for r in kc.get(f"{path}/{where}/composite"))

        for found, yes in (
            (opens, holds(f"clients/{kc.uuid('kibana')}", KIBANA_ROLE.split(":")[1])),
            (role, holds("realm", ADMIN_ROLE)),
            (dashboard, holds(f"clients/{kc.uuid(client)}", name)),
        ):
            if yes:
                found.add(user["username"])
    return opens, role, dashboard


def master_administrators(kc: Admin) -> list[str]:
    """People who can still administer everything: enabled, in master, with the
    role admin and a one-time code."""
    found = []
    for user in kc.users("master"):
        roles = kc.get(f"/users/{user['id']}/role-mappings/realm/composite", "master")
        codes = [
            c for c in kc.get(f"/users/{user['id']}/credentials", "master") if c["type"] == "otp"
        ]
        if user["enabled"] and codes and any(r["name"] == "admin" for r in roles):
            found.append(user["username"])
    return found


READ = {
    "token-roles": read_token_roles,
    "admin-role": read_admin_role,
    "password-grant": read_password_grant,
    "second-factor": read_second_factor,
    "password-reset": read_password_reset,
    "accounts": read_accounts,
    "kibana-access": read_kibana_access,
}
WANT = {
    "token-roles": want_token_roles,
    "admin-role": lambda now: dict.fromkeys(now, []),
    "password-grant": lambda now: dict.fromkeys(now, False),
    "second-factor": lambda _now: dict(SECOND_FACTOR) | {"new accounts set up a code": True},
    "password-reset": lambda now: dict.fromkeys(now, False),
    "accounts": lambda now: dict.fromkeys(now, []),
    "kibana-access": want_kibana_access,
}
SET = {
    "token-roles": set_token_roles,
    "admin-role": set_admin_role,
    "password-grant": set_password_grant,
    "second-factor": set_second_factor,
    "password-reset": set_password_reset,
    "accounts": set_accounts,
    "kibana-access": set_kibana_access,
}


# ---- the run ----------------------------------------------------------------


def differences(now: dict, want: dict) -> list[tuple[str, object, object]]:
    return [
        (name, now[name], value)
        for name, value in want.items()
        if name in now and now[name] != value
    ]


def in_words(value: object) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, dict):
        return "; ".join(f"{k}: {in_words(v)}" for k, v in value.items())
    if isinstance(value, list):
        return ", ".join(value) or "none"
    return str(value)


def show(kc: Admin, part: str, changes: list, want: dict, now: dict) -> None:
    print(f"{part}: " + ("as asked" if not changes else f"{len(changes)} to change"))
    for name, old, new in changes:
        print(f"  {name}\n    now:  {in_words(old)}\n    then: {in_words(new)}")
    for name in sorted(set(want) - set(now)):
        print(f"  {name}: is in the saved file but no longer in the realm, left out")
    if part == "second-factor":
        for user in kc.users():
            if not any(c["type"] == "otp" for c in kc.get(f"/users/{user['id']}/credentials")):
                print(
                    f"  note: {user['username']} has no one-time code and sets one up at the next sign-in"
                )


def save(state: dict, kc: Admin, directory: Path) -> Path:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    path = directory / f"{kc.realm}-{stamp}.json"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        json.dump({"realm": kc.realm, "saved": stamp, "parts": state}, out, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    return path


def parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--realm", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--secret-file", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--only", default=",".join(PARTS), help=f"some of: {','.join(PARTS)}")
    parser.add_argument("--restore", type=Path, metavar="FILE", help="go back to a saved file")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true", help="change the realm")
    action.add_argument("--check", action="store_true", help="exit 1 when something differs")
    args = parser.parse_args(argv)
    args.parts = [p for p in PARTS if p in args.only.split(",")]
    if unknown := set(args.only.split(",")) - set(PARTS):
        parser.error(f"unknown part: {', '.join(sorted(unknown))}")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse(argv)
    kc = Admin(args.url, args.realm, args.client_id, args.secret_file)
    saved = json.loads(args.restore.read_text()) if args.restore else None
    if saved and saved["realm"] != args.realm:
        raise Stop(f"the saved file is of realm {saved['realm']}")

    state = {part: READ[part](kc) for part in args.parts}
    want = {
        part: saved["parts"].get(part, {}) if saved else WANT[part](state[part])
        for part in args.parts
    }
    changes = {part: differences(state[part], want[part]) for part in args.parts}
    for part in args.parts:
        show(kc, part, changes[part], want[part], state[part])
    if "kibana-access" in args.parts:
        opens, administrators, dashboard = kibana_accounts(kc)
        print(f"  accounts that open Kibana now:  {in_words(sorted(opens))}")
        if not saved:
            print(f"  accounts that open Kibana then: {in_words(sorted(administrators))}")
            if lost := sorted(dashboard - administrators):
                raise Stop(
                    f"administrators without the role {ADMIN_ROLE}, who would lose Kibana: "
                    f"{', '.join(lost)}: give them the role first; nothing changed"
                )

    if not any(changes.values()):
        print("nothing to change")
        return 0
    if not args.apply:
        print("nothing changed (use --apply)")
        return 1 if args.check else 0
    if changes.get("accounts") and not saved:
        people = master_administrators(kc)
        if not people:
            raise Stop(
                "the master realm has no person who is an administrator with a one-time code: nothing changed"
            )
        print(f"administrators of the master realm with a one-time code: {', '.join(people)}")

    print(f"saved the settings as they were: {save(state, kc, args.state_dir)}")
    for part in reversed(args.parts) if saved else args.parts:
        todo = changes[part]
        # The steps of the sign-in flow have an order; back is the reverse.
        for name, old, new in reversed(todo) if saved else todo:
            SET[part](kc, name, old, new)
    left = {part: differences(READ[part](kc), want[part]) for part in args.parts}
    if any(left.values()):
        for part in args.parts:
            if left[part]:
                show(kc, part, left[part], {}, {})
        raise Stop("the realm is not as asked after the change")
    if "kibana-access" in args.parts and not saved:
        opens, administrators, _ = kibana_accounts(kc)
        if opens != administrators:
            raise Stop(
                "Kibana is not open to exactly the administrators after the change: "
                f"{', '.join(sorted(opens ^ administrators))}; go back with the saved file"
            )
    print("changed and read back: " + ", ".join(p for p in args.parts if changes[p]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Stop, OSError) as problem:
        print(f"stopped: {problem}", file=sys.stderr)
        sys.exit(2)
