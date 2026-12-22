# Keycloak deployment and operations

This is the canonical runbook for APIARY identity. It describes a hard cutover:
there is no legacy auth runtime, user import, dual-write period, or fallback.
All example hostnames are reserved placeholders. Keep production domains,
addresses, passwords, client secrets, cookies, and realm users out of Git.

## Resulting topology

- Since swarm phase 9 (#3596) Keycloak and PostgreSQL run as the swarm stack
  `swarm/stacks/keycloak` (Arcane `swarm_stack` sync, pinned to the
  homeserver). The `honeypot-keycloak` Compose project keeps both services
  under `profiles: [legacy]` as the rollback and as a fresh install's
  bootstrap, and its directory stays the source of the secrets, realm and
  theme the stack binds read-only. Cutover and rollback:
  `swarm/stacks/keycloak/README.md`.
- Both images are derived base images (docs/CI-CD.md, "Derived base images"):
  the upstream release plus its distribution's package updates, pinned by version tag
  *and* digest. `base-postgres:18.7-bookworm` (18.7 since the 2026-11-17 maintenance window) and
  `base-keycloak:26.8.4` (#3824; 26.8.4 since 2026-12-21, #4840). Keycloak used to name
  `:latest` (with a digest underneath it since #3501), on the theory that the
  identity provider should always be current -- it was on 26.7.1 when
  CVE-2026-18963 (unauthenticated account takeover via reset-credentials,
  CVSS 9.1) landed. The digest already froze it, so `:latest@sha256` only hid
  which release was running. A Keycloak security release is applied by moving
  the tag and digest together (§7); the base-image gate measures the new
  digest against the old one on that PR (docs/CI-CD.md, base-image gate).
- PostgreSQL is reachable only on the internal `keycloak-data` network (the
  stack's internal `data` overlay).
- Keycloak publishes HTTP only on the homeserver WireGuard address. As a swarm
  host-mode port it binds every address; `home-swarm-host-guard` drops every
  flow except the VPS on `wg0` and local containers to that address.
- VPS Traefik terminates TLS and forwards the issuer and administrator hosts
  through `socat-hp-keycloak` over WireGuard.
- The administrator host uses Keycloak realm-admin login and mandatory TOTP.
  Do not add HTTP Basic: the admin SPA needs the `Authorization` header for its
  Bearer API calls.
- Each VPS-fronted application has its own Keycloak client, oauth2-proxy
  cookie, client secret, Docker network, and upstream bridge -- five gateways
  total (§3). The dashboard's client, `apiary-dashboard-rewrite`, is the
  exception: the dashboard does native OIDC itself (#1026), so its secret
  goes straight to the dashboard's secrets file instead of a VPS gateway.
- Two more confidential clients, `arcane` and `auth-events-poller`, live
  entirely on the homeserver side and never touch the VPS at all. Realm
  total: eight confidential clients across three surfaces (§3).
- `Xore/auth-backend` supplies only the read-only `themes/apiary` directory.

## Files and host paths

| Item | Repository source | Runtime location |
|---|---|---|
| Arcane Compose file | `arcane/home/honeypot-keycloak/compose.yml` | `/var/dockge/stacks/honeypot-keycloak/compose.yml` |
| Arcane environment | `arcane/home/honeypot-keycloak/.env.example` | `/var/dockge/stacks/honeypot-keycloak/.env` |
| Realm template | `arcane/home/honeypot-keycloak/keycloak/realm/apiary-realm.json` | `/var/dockge/stacks/honeypot-keycloak/keycloak/realm/` |
| Theme | `Xore/auth-backend:themes/apiary` | `/var/dockge/stacks/honeypot-keycloak/theme/apiary` |
| Keycloak secrets | none | `/var/dockge/stacks/honeypot-keycloak/secrets` (the stack also reads `public-domain` there) |
| Swarm stack | `swarm/stacks/keycloak/stack.yml` | Arcane sync `swarm-keycloak` |
| VPS Compose | `vps/docker-compose.yml` | existing VPS stack directory |
| VPS OIDC secrets | none | `vps/secrets/oidc/<client>/` on the VPS |

Arcane must own the homeserver stack directory. Do not create a second
standalone Compose project for Keycloak.

## 1. Prepare the homeserver stack

Synchronize the Compose file, `keycloak/` directory, and reviewed theme into
the paths above. The production home deployment workflow performs this copy.
For a manual installation, create the directories first:

```bash
sudo install -d -m 755 /var/dockge/stacks/honeypot-keycloak
sudo install -d -m 750 /var/dockge/stacks/honeypot-keycloak/secrets
sudo install -d -m 755 /var/dockge/stacks/honeypot-keycloak/theme
```

Copy `arcane/home/honeypot-keycloak/.env.example` to `.env` and set host-local values:

```dotenv
HP_BIND=<homeserver-wireguard-address>
KEYCLOAK_PORT=18080
KEYCLOAK_URL=https://auth.honeypot.example
KEYCLOAK_PUBLIC_DOMAIN=honeypot.example
KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin
KEYCLOAK_THEME_DIR=/var/dockge/stacks/honeypot-keycloak/theme/apiary
KEYCLOAK_SECRETS_DIR=/var/dockge/stacks/honeypot-keycloak/secrets
RESTIC_REPOSITORY=/mnt-2/apiary-keycloak
RESTIC_PASSWORD_FILE=/var/dockge/stacks/honeypot-keycloak/secrets/restic-password
```

Protect the environment and generate independent secrets locally:

```bash
sudo chmod 600 /var/dockge/stacks/honeypot-keycloak/.env
sudo sh -c 'umask 027; openssl rand -base64 48 > /var/dockge/stacks/honeypot-keycloak/secrets/postgres-password'
sudo sh -c 'umask 027; openssl rand -base64 48 | tr -d "\n" > /var/dockge/stacks/honeypot-keycloak/secrets/bootstrap-admin-client-secret'
sudo sh -c 'umask 027; openssl rand -base64 48 > /var/dockge/stacks/honeypot-keycloak/secrets/restic-password'
sudo chown root:root /var/dockge/stacks/honeypot-keycloak/secrets/*
sudo chmod 440 /var/dockge/stacks/honeypot-keycloak/secrets/*
```

The realm file contains only `example.invalid`. At container start it is
rendered into tmpfs using `KEYCLOAK_PUBLIC_DOMAIN`, then imported with
`--import-realm`. Client secrets are generated by Keycloak and are never stored
in the realm template.

Validate before starting:

```bash
./arcane/home/honeypot-keycloak/keycloak/realm/validate.sh
docker compose --env-file arcane/home/honeypot-keycloak/.env.example \
  -f arcane/home/honeypot-keycloak/compose.yml config --quiet
```

Start from Arcane, or from the stack directory:

```bash
cd /var/dockge/stacks/honeypot-keycloak
sudo docker compose --env-file .env -f compose.yml up -d
sudo docker compose --env-file .env -f compose.yml ps
```

Wait for both containers to become healthy. A first start performs Keycloak's
Quarkus augmentation and database migration, so it is slower than later starts.
The upstream image needs a writable disposable container layer for this step;
do not set `read_only: true` unless a separately reviewed optimized image is
built first.

## 2. Administrator access

#3824: a fresh database starts with no human account at all. While
`secrets/bootstrap-admin-client-secret` exists, the compose entrypoint exports
`KC_BOOTSTRAP_ADMIN_CLIENT_ID`/`_SECRET` and Keycloak creates a *temporary
admin service-account client* in `master` (not a bootstrap user with a
password). The older `bootstrap-admin-password` path still works if that file
is present, but the rebuild procedure no longer uses it.

Once Keycloak is healthy, swap the temporary client for the permanent one and
apply the master-realm settings (both idempotent, run on the homeserver as
root):

```bash
sudo /var/dockge/stacks/honeypot-keycloak/keycloak/provision-admin-client.sh
sudo /var/dockge/stacks/honeypot-keycloak/keycloak/provision-master-realm.sh
```

`provision-admin-client.sh` creates the confidential client `apiary-ops-admin`
in `master` (service account only, no browser/password/implicit flow), grants
it the master `admin` realm role and Keycloak 26.8's `kc-admin-api` scope
(without that scope a client created over REST gets a token and then `401` on
every admin call), writes its secret to `secrets/admin-client-secret`
(`root:root 0440`), proves it can list the realms, deletes the temporary
bootstrap client (only if Keycloak marked it `is_temporary_admin`) and removes
`bootstrap-admin-client-secret`. Every other provisioner authenticates with
that client through `keycloak/lib-admin.sh`, which reads secrets from files and
keeps the access token in a `0600` header file -- no password or secret is
ever on a command line.

`provision-master-realm.sh` applies `realm/master-realm-settings.json`: the
master settings that are not Keycloak defaults (APIARY login/account theme,
WebAuthn/passkey policy) plus `webauthn-authenticator` = `ALTERNATIVE` in
`Browser - Conditional 2FA`. `--import-realm` cannot carry these: master
exists before the import runs and the import skips existing realms.

Human accounts are created by an operator with that client (or in the admin
console once one exists): a named human in the `apiary` realm with a verified
operator-owned email, a temporary policy-compliant password, and required
actions `UPDATE_PASSWORD` and `CONFIGURE_TOTP`, in `/administrators` (and
`/users`) with the `realm-management` client role `realm-admin`. Do not add
`recovery-authn-codes-config`: the pinned runtime does not provide that
required action factory. Recovery is an administrator-driven credential reset.

The public realm has self-registration disabled. Administrators create every
human account, and TOTP is a default required action for all humans.

## 3. Provision VPS OIDC gateways

Set these host-local values in the existing VPS stack `.env`:

```dotenv
OIDC_ISSUER_URL=https://auth.honeypot.example/realms/apiary
OIDC_PUBLIC_DOMAIN=honeypot.example
OIDC_SECRETS_DIR=./secrets/oidc
```

For each client below, create its own directory and files. This is five of
the realm's eight confidential clients -- the ones with a VPS oauth2-proxy
gateway; see "Non-gateway confidential clients" below for the other three:

| Directory/client | Public consumer |
|---|---|
| `kibana` | Kibana |
| `evebox` | EveBox |
| `arkime` | Arkime |
| `tanner` | TANNER |
| `traefik-dashboard` | Traefik dashboard |

`client-secret` is the value returned by Keycloak for that confidential client.
`cookie-secret` is 32 independent random bytes:

```bash
sudo install -d -m 750 ./secrets/oidc/<client>
sudo sh -c 'openssl rand 32 > ./secrets/oidc/<client>/cookie-secret'
sudo chown -R root:65532 ./secrets/oidc/<client>
sudo chmod 750 ./secrets/oidc/<client>
sudo chmod 440 ./secrets/oidc/<client>/*
```

The gateways run as swarm services (`swarm/stacks/edge-*`, and `vps-edge`'s
`oidc-traefik`, #3595). Each one mounts its directory read-only and also reads
`gateway.cfg` there: the issuer, logout and redirect URLs, which name the
public domain. Write it from the VPS `.env` after creating the directories,
and again whenever `OIDC_ISSUER_URL` or `OIDC_PUBLIC_DOMAIN` changes:

```bash
sudo /root/vps/oidc-gateway-config.sh
```

`client-secret` is different: since `apiary-realm.json` pins no client
`secret`, Keycloak generates a fresh random one for all 8 confidential
clients on every `--import-realm` (including a clean rebuild, #787). Use
[`keycloak/sync-client-secrets.sh`](../arcane/home/honeypot-keycloak/keycloak/sync-client-secrets.sh) to
fetch and install these 5 gateway secrets in one pass instead of the manual
per-client procedure below -- run from the homeserver with SSH access to the
VPS:

```bash
sudo /var/dockge/stacks/honeypot-keycloak/keycloak/sync-client-secrets.sh
```

(as root on the homeserver: root's SSH config carries the `vps` alias, and the
script authenticates with `secrets/admin-client-secret`, §2).

It writes each secret from a `0600` file in a private temp dir straight into
SSH's stdin (never a command-line argument, never printed), fixes
ownership/permissions to match the manual steps above, and restarts each of the
5 gateways so the new secret takes effect immediately. Manual fallback for one
client, with the same helpers (as root on the homeserver; `kc_write_secret`
writes exact bytes without a newline):

```bash
source /var/dockge/stacks/honeypot-keycloak/keycloak/lib-admin.sh
kc_login apiary-ops-admin "$KEYCLOAK_SECRETS_DIR/admin-client-secret"
kc_write_secret apiary "$(kc_client_uuid apiary <client>)" /root/<client>.secret root:root 600
ssh vps 'cat > /root/vps/secrets/oidc/<client>/client-secret' < /root/<client>.secret
rm -f /root/<client>.secret
```

Transfer only the returned `value` into the matching VPS `client-secret` file
over an encrypted administrative channel. Do not print it into CI logs, store it
in `.env`, reuse it between clients, or commit it. A clean realm rebuild creates
new client secrets; rotate all five VPS files and restart all five gateways
(on the VPS: `docker service update --force edge-<app>_oidc`, or
`vps-edge_oidc-traefik` for `traefik-dashboard`).

### Non-gateway confidential clients

The realm's other three confidential clients have no VPS oauth2-proxy
gateway, so `sync-client-secrets.sh` and the manual procedure above do not
cover them. Each is rotated by its own idempotent provisioner script, run on
the homeserver alongside (not instead of) the gateway rotation -- see §7 for
the full clean-rebuild sequence:

| Client | Surface | Provisioner |
|---|---|---|
| `apiary-dashboard-rewrite` | homeserver -- the dashboard (Xore-Inc/apiary-dashboard, `apiary-dashboard` Arcane project), native OIDC; the script's defaults (`DASHBOARD_CLIENT_ID=apiary-dashboard-rewrite`, `DASHBOARD_SECRETS_DIR=/var/dockge/stacks/apiary-dashboard/secrets`) target it | [`keycloak/provision-dashboard-oidc-secret.sh`](../arcane/home/honeypot-keycloak/keycloak/provision-dashboard-oidc-secret.sh) |
| `arcane` | homeserver -- Arcane's own OIDC login | [`keycloak/provision-arcane-oidc-secret.sh`](../arcane/home/honeypot-keycloak/keycloak/provision-arcane-oidc-secret.sh) |
| `auth-events-poller` | homeserver -- service-account only, no login | [`keycloak/provision-events-poller.sh`](../arcane/home/honeypot-keycloak/keycloak/provision-events-poller.sh) |

`apiary-dashboard-rewrite` (#3578) is in the realm export with PKCE S256, the
production callback and post-logout origin (templated like every other host in
the file), a self-audience mapper, and the `access`/`admin` client roles,
carried by `apiary-user`, `apiary-admin` and the two groups. A fresh import creates it with a random secret; run the
provisioner above once to write that secret where the rewrite reads it. An
existing realm that already has the client (it was created by hand on
2026-10-08) is not changed by this file: `--import-realm` skips a realm that
exists, so compare the live client with the export before relying on either.

History: the legacy client `apiary-dashboard` served the retired in-repo
dashboards (first behind a VPS gateway, `oidc-dashboard`, retired by #1026's
follow-up, then natively). It was disabled and deleted from the live realm and
removed from the export in #3834 (2026-11-16), together with the rewrite
client's `beta.` soak redirect URI, web origin and post-logout URI.

Deploy `vps/traefik/traefik.yml` and a production-rendered
`vps/traefik/dynamic.yml` (written in place) into `/root/vps/traefik`. Traefik
and the gateways run as swarm stacks since #3595 (`vps-traefik`, `vps-edge`,
`edge-*`); `vps/docker-compose.yml` only holds their stopped rollback copies.
After a `traefik.yml` change, restart the task on the VPS:

```bash
docker service update --force vps-traefik_traefik
```

## 4. DNS, TLS, and Traefik behavior

Create public DNS/TLS coverage for the issuer/administrator hostname (they are
the same host, #1028) and the protected application hostnames. Traefik must
preserve the original Host and forwarded HTTPS scheme. Only the Keycloak
application port crosses WireGuard; PostgreSQL and Keycloak port 9000 remain
private.

The Keycloak administrator SPA embeds two issuer endpoints from itself for
session/cookie checks. Because they're the same origin, this only needs a
same-origin framing exception, not a cross-host CSP allowlist:

- `/realms/apiary/protocol/openid-connect/3p-cookies/`
- `/realms/apiary/protocol/openid-connect/login-status-iframe.html`

The dedicated `keycloak-embedded-frames` router sets `X-Frame-Options:
SAMEORIGIN` and `frame-ancestors 'self'` only for those paths. Every ordinary
Keycloak page retains `X-Frame-Options: DENY`. A separate
`keycloak-admin-console` router (`PathPrefix(/admin)` on the same host) exists
only to give the admin SPA's asset burst a larger rate limit than login/token
endpoints get.

Do not put Traefik BasicAuth in front of the admin path. The admin SPA calls
`/admin/serverinfo`, `/admin/realms/`, and related endpoints using
`Authorization: Bearer`; BasicAuth would consume the same header and cause an
endless browser credential prompt. Keycloak realm-admin authorization and TOTP
are the protection boundary.

The admin route permits a browser-sized burst because the SPA loads many
modules, fonts, and localization resources concurrently. A very small burst
returns `429` for assets and looks like a broken console.

## 5. Acceptance tests

Run all tests after first deployment, realm rebuild, secret rotation, or image
upgrade:

1. Both homeserver containers are healthy.
2. VPS-to-homeserver realm discovery returns `200` over WireGuard.
3. Discovery advertises exactly the public issuer.
4. Login HTML references the APIARY theme.
5. Every protected application redirects an anonymous request to the APIARY
   authorization endpoint.
6. A wrong-role user is denied.
7. The admin console loads without HTTP Basic and requires Keycloak login.
8. First login requires a password replacement and TOTP.
9. `/realms/apiary/protocol/openid-connect/login-status-iframe.html/init`
   **and** `/realms/master/...` (any realm, not just `apiary`) both return
   `204` and `X-Frame-Options: SAMEORIGIN` (not `DENY`) -- #1028 found the
   `master`-realm case broken (bootstrap-admin session) after only testing
   `apiary`.
10. Ordinary login/account pages still return X-Frame-Options `DENY`.
11. Log into the admin console fully (not just the initial page load) and
    confirm no `429` in the browser console -- specifically load a page with
    many asset chunks (e.g. Clients or a Dashboard widget) and open the
    Account Console's Device Activity tab. #1028 found both
    `/resources/<fingerprint>/admin/...` assets and `/realms/<realm>/
    account/...` API calls independently falling through to the tighter
    login/token rate limit.
12. Each oauth2-proxy container is healthy and has no configuration error.
13. Direct access to each protected upstream is unreachable from other public
    routers and Docker networks.

Useful checks:

```bash
docker compose --env-file vps/.env.example \
  -f vps/docker-compose.yml config --quiet
python3 scripts/check-public-leaks.py
python3 scripts/validate-oidc-redirects.py
./keycloak/realm/validate.sh
```

## 6. Backup and restore

This backup covers the active Keycloak PostgreSQL state, not the removed legacy
auth backend. Install Restic on the homeserver, initialize the configured
repository on the off-VPS storage mount, and keep the repository and password
file host-local:

```bash
sudo restic -r /mnt-2/apiary-keycloak \
  --password-file /var/dockge/stacks/honeypot-keycloak/secrets/restic-password \
  init
sudo /var/dockge/stacks/honeypot-keycloak/keycloak/backup.sh
```

`backup.sh` streams a PostgreSQL custom dump into Restic, applies daily/weekly
retention, prunes, and checks a configured data subset. Schedule it with a
root-owned systemd timer or equivalent. Test restores against a disposable
stack before relying on them:

```bash
sudo KEYCLOAK_RESTORE_CONFIRM=restore-keycloak-database \
  /var/dockge/stacks/honeypot-keycloak/keycloak/restore.sh latest
```

## 7. Upgrade and rebuild procedure

1. Review Keycloak and PostgreSQL release notes.
2. Update tag and digest together for each image in
   `arcane/home/honeypot-keycloak/compose.yml` (resolve the digest from the
   registry, e.g. quay.io's tag API, not from a local pull). For Keycloak also
   move the same pin in the four `scripts/test-*` fixtures that boot it and
   re-measure the image with the base-image scan's trivy command. The new
   digest must not regress against the old one (docs/CI-CD.md).
3. Re-test the theme against the pinned Keycloak parent theme.
4. Validate Compose and the realm template.
5. Deploy to a disposable stack and exercise the acceptance tests.
6. For a deliberate clean rebuild (#3824 is the worked example):
   - back up first: `pg_dump -Fc`, plus an offline full export with users
     (`kc.sh export --users realm_file` from a one-off container of the
     running image on `keycloak-data`), and prove the dump restores into a
     throwaway postgres;
   - stop Keycloak, drop and recreate the `keycloak` database (or remove the
     volume), write a fresh random `secrets/bootstrap-admin-client-secret`,
     move any old `bootstrap-admin-password` away, and start: master is
     created with only the temporary admin client, and `apiary` imports from
     the template;
   - `keycloak/provision-admin-client.sh`, then
     `keycloak/provision-master-realm.sh` and
     `keycloak/provision-account-console-scopes.sh` (§2);
   - rotate all eight confidential clients' secrets in two steps -- both
     required, either order:
     - `keycloak/sync-client-secrets.sh` (§3): the five VPS gateway secrets,
       restarting every gateway.
     - `keycloak/provision-dashboard-oidc-secret.sh` (once per dashboard
       client: `apiary-dashboard` and `apiary-dashboard-rewrite`),
       `keycloak/provision-arcane-oidc-secret.sh`, and
       `keycloak/provision-events-poller.sh` (§3 "Non-gateway confidential
       clients"): the four homeserver-side clients. The dashboards and the
       events worker read their secret at startup or per request; recreate
       the containers to be sure.
   - create the human accounts (§2): a rebuilt realm has none.

   Then repeat the full acceptance suite.
7. Never reuse a stale client-secret file after a clean realm rebuild.

## Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| Admin console assets return `429` while the console shell itself loads | The admin theme's JS bundle loads from `/resources/<build-fingerprint>/admin/keycloak.v2/assets/...`, not `/admin` itself -- `/admin` is only the SPA shell. A rate-limit router scoped to `PathPrefix(/admin)` alone misses it and it falls through to the tighter login/token limit. Caught live (#1028). | `keycloak-admin-console`'s rule must also match `PathRegexp(^/resources/[^/]+/admin/)`, not just `/admin`. |
| Account Console (Device Activity, Sessions, etc.) returns `429` | `/realms/<realm>/account/...` REST calls are authenticated interactive SPA traffic, same as the admin console, but aren't covered by the admin-only rate-limit router. Caught live (#1028). | Route `PathRegexp(^/realms/[^/]+/account)` through the same looser rate limit (`keycloak-account-console` router). |
| Browser reports X-Frame-Options `DENY` (or "Timeout when waiting for 3rd party check iframe message") anywhere in Keycloak's own UI | `keycloak-embedded-frames`'s path rule is scoped to a single realm | Match `/realms/[^/]+/protocol/openid-connect/...` (any realm) via `PathRegexp`, not a hardcoded realm name -- the admin console's 3rd-party cookie check runs against whichever realm the current session is in, including `master` while still on the bootstrap-admin login (before a named realm admin exists). Caught live (#1028): the original rule only matched the `apiary` realm and never covered `master`. |
| Endless HTTP password prompts | BasicAuth conflicts with Keycloak Bearer calls | Remove BasicAuth and its htpasswd mount; use Keycloak login + MFA. |
| Password update returns internal error | Unsupported recovery-code required action was imported | Rebuild from the validated realm without that action; do not patch database state. |
| All gateways restart with secret read errors | UID 65532 cannot traverse/read host secret paths | Use `root:65532`, directory `0750`, files `0440`. |
| Gateways redirect but callback fails after rebuild | VPS client secrets belong to the old realm | Run `keycloak/sync-client-secrets.sh` to rotate all 5 gateway client-secret files and restart every gateway in one pass. |
| Dashboard, Arcane login, or the events poller fail after rebuild with the gateways otherwise fine | Their homeserver-side client secrets belong to the old realm -- `sync-client-secrets.sh` never touches them (§3) | Run `keycloak/provision-dashboard-oidc-secret.sh`, `keycloak/provision-arcane-oidc-secret.sh`, and/or `keycloak/provision-events-poller.sh` as applicable. |
| A provisioner gets a token but every admin call returns `401` | Keycloak 26.8 only accepts admin REST calls whose token carries the admin-API audience, added by its built-in `kc-admin-api` client scope; a client created over REST does not get that scope (#3824) | `provision-admin-client.sh` assigns it, and `provision-events-poller.sh` does the same for `auth-events-poller` (its worker logs `Cycle failed: 401` otherwise). For any other tooling client, add `kc-admin-api` as a default client scope. |
| WireGuard port is absent | Keycloak is attached only to an internal Docker network | Attach Keycloak to `keycloak-data` and `keycloak-egress`; PostgreSQL uses only `keycloak-data`. |
| Keycloak fails on a read-only filesystem | Upstream image needs first-start augmentation | Allow its disposable layer to be writable or build a separately reviewed optimized image. |
| A theme file edit + `docker compose restart keycloak` doesn't reach real browsers, even though `curl` (no compression) and internal checks show the fix is live | Keycloak/Quarkus caches a gzip-compressed copy of every theme resource under `/opt/keycloak/data/tmp/kc-gzip-cache/`, which lives in the container's own writable layer -- it is not bind-mounted or a named volume, so it survives `docker restart` and is never invalidated when the source file on disk changes. Every real browser sends `Accept-Encoding: gzip` by default, so it keeps getting served the stale compiled variant indefinitely. Caught live (#108/#1027): repeated Cloudflare cache purges appeared not to fix a login theme bug because the *origin itself* was still serving the old file under gzip. | After any theme file change, before (or instead of) blaming CDN cache: `docker exec hp-keycloak rm -rf /opt/keycloak/data/tmp/kc-gzip-cache` -- no restart needed, Keycloak regenerates it lazily on the next request. Only a full container recreate (not `restart`) would otherwise clear it. Verify with `curl -H 'Accept-Encoding: gzip' --compressed ...` specifically, not a plain `curl`/`wget` that skips compression -- those two can disagree. |
