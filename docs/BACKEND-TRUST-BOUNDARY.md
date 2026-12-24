# Backend trust boundary: credentials, actor assertions, rotation (#3577)

Who may call the Rust backend (`backend-service`, `backend-service-mounted`),
whose operator identity it believes, and how its secrets are installed,
rotated, revoked and rolled back. Code: `backend-service/src/trust.rs`
(decisions) and `lib.rs::require_service_token` (the one place they are
applied).

## Transport

Decision (Xore, 2026-12-18, #3870, superseding the overlay plan): a dashboard
on another host reaches the backend over **TLS with our private CA, mutual
authentication**. Both API listeners get a second, TLS-only listener that
requires a client certificate from that CA; only those are published, on one
homeserver address, and a `DOCKER-USER` guard admits only the listed dashboard
hosts. Runbook: [BACKEND-TLS.md](BACKEND-TLS.md). The co-located dashboard on
the homeserver keeps the plain listener on the `honeynet` bridge (never
published) until it is switched.

The credentials below are needed on top of the transport, not instead of
it: mTLS decides who can complete a connection, the credentials decide what
a request may do.

## Credentials

| Credential | Header | Reaches | Held by |
|---|---|---|---|
| `SERVICE_TOKEN` | `x-service-token` | every `/api/v1` route | the BFF (dashboard) only |
| `EXPORT_TOKEN` (retired, #4424) | `x-export-token` | nothing: a plain 401; a backend with it set refuses to boot | nobody: the VPS pulls the export through the dashboard, which reads it with its service identity |
| actor assertion key | `x-actor-assertion` | proves the operator behind a BFF request | private half: the BFF; public half: the backend |
| `DEV_SERVICE_TOKEN` + `DEV_ACTOR_ASSERTION_PUBLIC_KEY` (optional, #3866) | `x-service-token` + `x-actor-assertion` | what a BFF reaches, bound to its own key and marked `dev` | a local dev dashboard on a workstation |
| service identity (#4422, #4424) | `x-service-assertion` | its caller's allow-list in code (`trust::Caller`, method and route), never an admin-only read, no actor, answer redacted as a viewer's; 403 everywhere else | private key: the caller's host (root 0600), plus a read-only copy in the dashboard's secrets mount for the `dashboard` identity, which signs inside that container; public key: the backend's `SERVICE_IDENTITIES_FILE` |
| `DIAGNOSTICS_TOKEN` (#4235, deprecated by #4422) | `x-service-token` | `GET /api/v1/source-health` only; refused under `IDENTITY_MODE=enforce` | nobody: the helper signs with the diagnostics service identity instead |
| none (#4235) | none | nothing: `BACKEND_ROLE=worker` serves no `/api/v1` | the loop-only workers (`hp-apiary-worker`, `-importer`, `-enrichment`, `-payload-inventory`) |
| `HOST_GATEWAY_TOKEN` | `x-host-gateway-token` | the host gateway's `/host/v1` only, never `/api/v1` (#3582) | the gateway and the two HTTP services, once they run off the sensor host |

- No accepted credential is a 401, as before #3577.
- Since #4424 (`IDENTITY_MODE=strict`) the BFF token is never enough on its
  own: every request on it carries a verified user assertion, and the BFF's
  calls with no operator behind them carry its own service identity instead
  (see "Strict identities" below).
- The export credential is retired (#4424). An `x-export-token` header is no
  credential, and `EXPORT_TOKEN`, `EXPORT_TOKEN_FILE`, `EXPORT_TOKEN_PREVIOUS`
  (`_FILE`, `_UNTIL`) set to anything refuses the boot with
  `[E-TRUST-CONFIG]`, so a leftover value cannot look as if it did something.
- The dev pair (below) must differ from every other token: the backend also
  refuses to boot if `DEV_SERVICE_TOKEN` equals `SERVICE_TOKEN` or its
  `_PREVIOUS`.
- Every secret can be given as `NAME` or `NAME_FILE` (the swarm secret
  convention from #3590: the variable names a file under `/run/secrets/`).
  Setting both refuses to boot. Either form has surrounding whitespace
  removed, and a blank value is unset (a client's header value is stripped
  of whitespace on the wire, so a padded value could never match). Values never enter git, issues or PRs.
- `HOST_GATEWAY_TOKEN[_FILE]` (#3582) must differ from `SERVICE_TOKEN` and
  `EXPORT_TOKEN`; both the gateway and its clients refuse to boot otherwise.
  `DEV_SERVICE_TOKEN` is checked the same way on both sides (#3866): the
  clients (the API listeners that use the gateway) compare it with the
  gateway token they hold, and the gateway compares its own token with
  `SERVICE_TOKEN`, `EXPORT_TOKEN` and `DEV_SERVICE_TOKEN` if its environment
  has them (an unset one is nothing to compare). The comparison is
  current values only, as it is for the other two.
  See [BACKEND-HOST-GATEWAY.md](BACKEND-HOST-GATEWAY.md).
- `HONEYPOT_SELF_IPS[_FILE]` (#3790) is not a credential, but it is the
  fleet's real public addresses, so the swarm stacks pass it as a secret too.
  Same rules, checked at boot by the API listeners and the workers alike:
  setting both, or naming an unreadable or empty file, refuses to boot. The
  file holds the list separated by commas or one address per line.
- `HONEYFS_IMPLANT_TOKEN[_FILE]` (#3680) follows the same convention but is
  read when the honeyfs-implant client is used, not at boot: setting both, or
  naming an unreadable or empty file, disables that client and logs
  `[E-HONEYFS-IMPLANT-TOKEN]` instead of sending requests without a token.

The VPS blocklist job signs its pull of the dashboard's
`/export/portbridge-manual-blackhole.txt` with its own `vps-export` service
identity (`X-Export-Assertion`, #4432, "The VPS export pull's identity"
below); the unsigned `X-Export-Token` (#3578, Xore-Inc/apiary-dashboard#246)
is retired, and the dashboard never accepts `SERVICE_TOKEN` on that route.
The dashboard then reads `GET /api/v1/ip-block-export` with its `dashboard`
service identity (#4424). The backend's own export bearer, meant for a job
that pulled the backend directly, was never used and is retired. The VPS
never holds `DASHBOARD_SERVICE_TOKEN`.

## Machine callers and the worker role (#4235)

Until #4235 the four loop-only worker containers carried the dashboard's
`SERVICE_TOKEN`, only because the #2183 boot gate refused any role without
it (#2299). None of their loops calls the API: the token was the credential
their own, unused `/api/v1` listener accepted, and in their environment a
compromised worker could present it to the real backend and make anonymous
reads that are not redacted. Xore's decision on #3577 (2026-11-27): workers
do not hold the BFF token.

- **Worker role.** `BACKEND_ROLE=worker` runs the `WORKER_LOOPS` it names and
  serves only `/livez`, `/healthz`, `/readyz` and `/metrics` (the image
  healthcheck probes `/livez`). No `/api/v1` route exists on its listener, so
  it needs no credential, and it refuses to boot with `[E-WORKER-ROLE]` if
  any API credential is set (`SERVICE_TOKEN`, `DEV_SERVICE_TOKEN`,
  `DIAGNOSTICS_TOKEN`, their `_PREVIOUS` and `_FILE`
  forms) or `WORKER_LOOPS` is empty. `BACKEND_ROLE` unset or `api` is the
  serving role, unchanged. `scripts/check-backend-boot-contract.py` fails CI
  if a `BACKEND_ROLE=worker` service forwards any of them.
- **Scoped machine callers.** A machine that does need the API gets its own
  token, never the BFF's. The callers, their env var and their routes are a
  table in code (`trust::Caller`), so configuration can issue or revoke a
  caller token but never widen it. A caller token:
  - reaches only its routes, as GET or HEAD; every other route and every
    mutation is a 403 before a handler runs;
  - carries no actor: an `x-actor-assertion` or `x-actor-*` header with it
    is a 403, and a handler that binds an actor from its input refuses it;
  - is never an admin read: admin-only reads and secret pivots are refused
    even if listed, and its answers are redacted as a viewer's
    (`credential_view`);
  - must be at least 32 characters and differ from every other credential
    (BFF, dev, other callers, and their `_PREVIOUS`); the backend
    refuses to boot otherwise, and refuses a caller token on an instance
    without `SERVICE_TOKEN`;
  - rotates on its own `_PREVIOUS`/`_PREVIOUS_UNTIL` slot.

| Caller | Credential | Reaches |
|---|---|---|
| dashboard BFF, for an operator | `DASHBOARD_SERVICE_TOKEN` + the operator's actor assertion | every route, as the asserted operator; admin-only reads only as a verified admin (#4422) |
| dashboard BFF, no operator behind the call | service identity `dashboard` (#4424) | `GET /api/v1/live`, `GET /api/v1/ip-block-export`, `POST /api/v1/workbench/runs/{id}/shares/{share_id}/open` and `POST /api/v1/workbench/shares/open` (a code holder's open, naming no viewer; the second by the link's token, which the backend checks, apiary-dashboard#578) |
| diagnostics workflow and `analysis/verify-stack.py` | service identity `diagnostics` (#4422; was `BACKEND_DIAGNOSTICS_TOKEN`) | `GET /api/v1/source-health` |
| VPS blocklist pull | none on the backend: it pulls the dashboard's export route | nothing (the export bearer is retired, #4424) |
| loop-only workers | none | nothing |

A new caller is a new `trust::Caller` variant with its routes, reviewed next
to that table, plus a unit test of what it may and may not reach.

## Verified identities and service identities (#4422)

Decided by Xore on 2026-12-06 (APIARY#4422, after Xore-Inc/apiary-dashboard#546):
admin-only reads need a verified identity, internal callers included, and
neither service identities nor user assertions may be forgeable. Code:
`service_identity.rs`, applied in `lib.rs::require_service_token`.

### What changed

- **Admin-only reads need a verified admin.** `ADMIN_READ_ROUTES`,
  `ADMIN_READ_STORES` and the secret-indicator pivots no longer pass on the
  bearer alone. No assertion gets a 401 and a verified viewer gets a 403
  (unchanged). A service identity never reaches them.
- **User assertions carry `iss`, `nbf` and `jti`.** The dashboard mints
  `iss=apiary-dashboard`, `nbf=iat` and a random 128-bit `jti`. The backend
  accepts a `jti` once per signing key until `exp` plus skew (per process;
  each backend instance keeps its own cache, bounded at 200,000 entries,
  failing closed with a 503 when full, pruned at most once a second). The checks that already held stay as
  they were: `alg` pinned to `EdDSA`, Ed25519 public key only, `aud`,
  lifetime at most 300 s, 30 s skew, and `htm`/`htu`.
- **Service identities.** A machine caller signs its own short-lived JWS
  (`x-service-assertion`):
  - header `{"alg":"EdDSA","typ":"JWT","kid":...}`;
  - claims, exactly these: `iss` (the caller), `sub=service:<caller>`,
    `aud` (the instance's `IDENTITY_AUDIENCE` since #4424, else
    `apiary-backend`), `iat`, `nbf`, `exp` (lifetime at most 300 s; the
    minter uses 60), `jti`, `htm`, `htu`, and `htq` where the request has a
    query (see "Actor assertions").

  The backend verifies in this order: `alg`, then that the `kid` is
  registered and not denylisted, then the signature against *that* key only,
  then the claim set, `iss`/`sub` against the kid's caller, `aud`, time,
  request binding and replay. These are refused, so a service identity never
  acts as a user or an admin:
  - any other claim (`role`, `username`, ...);
  - an operator header or user assertion alongside it (403);
  - a bearer alongside it (401).

  What it may reach is `trust::Caller::routes` in code; the registry only
  binds a key id to an existing caller. Its answers are redacted as a
  viewer's.
- **Revocation without a redeploy.** `IDENTITY_DENYLIST_FILE` lists key ids
  and key fingerprints (`ed25519:` plus 22 base64url characters of SHA-256
  over the raw key). A listed key verifies nothing, in every mode. That
  includes the user assertion keys: their fingerprints are in the boot log
  (`assertion_key_fingerprints=[...]`). Both files are re-read within two
  seconds of a change (compared by content). If the registry stops parsing, it empties, so every
  service identity is refused until it is fixed; if the denylist stops
  parsing, the last good copy is kept.
- **Every refusal is logged** as `[E-IDENTITY] refused: <reason>`, with:
  - the method and route;
  - the credential class (`none`, `bff`, `dev`, `service:<caller>`,
    or the scoped caller's name);
  - the request id from the span.

  The reasons are fixed texts: no token, claim value or header value is ever
  logged or echoed back.
- **No trust from the network or headers.** There is no IP allow-list and
  no trusted `X-Forwarded-*`/`X-User`/"internal" header. The dashboard strips
  incoming identity headers from every browser request before any handler
  runs (Xore-Inc/apiary-dashboard `src/server/stripIdentityHeaders.ts`).

### `IDENTITY_MODE`

Four kinds of request predate #4422: an admin-only read on the bearer alone,
an assertion without `iss`/`nbf`/`jti`, a replayed `jti`, and an unsigned
scoped bearer.

| Mode | What happens to them |
|---|---|
| `observe` | let through and logged as `[E-IDENTITY] observe mode: enforce would refuse this request: <reason>` |
| `enforce` | refused with 401 |
| `strict` (default, #4424) | refused with 401, and so are a bearer-only request and an assertion for the generic audience (see "Strict identities") |

Not set (or blank), the mode is `strict`, which needs `IDENTITY_AUDIENCE`: a
backend without one says so and does not start. Beside an explicit
`ACTOR_ASSERTION_MODE=log` or `off`, and on a local instance without
`SERVICE_TOKEN`, it is `observe`, since there is no verified operator to
require.

`enforce` and `strict` need `ACTOR_ASSERTION_MODE=enforce`, or the backend
refuses to boot. Service assertions and the denylist work the same in both modes, since
no older caller depends on them.

The backend also refuses to boot when:
- a configured registry or denylist file is missing or does not parse;
- a registry is configured on an instance without `SERVICE_TOKEN`;
- a service key equals a user assertion key or the dev key (a registry line
  added later with such a key verifies nothing).

### Files (homeserver)

| Path | Holds | Mode |
|---|---|---|
| `/etc/apiary/backend-identities/registry` (`SERVICE_IDENTITIES_FILE`) | `kid caller public-key` lines | root 0644, mounted read-only into both backends |
| `/etc/apiary/backend-identities/denylist` (`IDENTITY_DENYLIST_FILE`) | revoked kids and fingerprints | root 0644, mounted read-only into both backends |
| `/etc/apiary/service-identities/<kid>.key` | a caller's private key | root 0600, never mounted anywhere |
| `/etc/apiary/service-identities/<caller>.kid` | the caller's current kid | root 0600 |

### Issue, rotate, revoke

- **Issue:** on the caller's host, as root, run
  `scripts/service-identity/issue-service-identity.sh <caller> --registry /etc/apiary/backend-identities/registry`.
  It generates the key pair and prints only the kid, the fingerprint and the
  registry line. The backend picks the line up within seconds. When the
  registry lives on another host, leave out `--registry`: register the
  printed line there, then run `issue-service-identity.sh <caller> --activate <kid>`,
  so the caller never signs with a key the backend does not know yet. A new caller
  needs a new `trust::Caller` variant with its routes and tests first, as
  for #4235.
- **Mint:** `scripts/service-identity/mint-service-assertion.sh <caller> <METHOD> <PATH> --aud <IDENTITY_AUDIENCE>`
  prints one assertion for one request. Hand it to curl through its stdin
  config (`-K -`), never `-H`.
- **Rotate:** issue a new identity. The old kid keeps working until you act
  on it. Once the caller uses the new kid (`<caller>.kid` already points at
  it), denylist or remove the old line and delete the old key.
- **Revoke:** add the kid (or fingerprint) to the denylist; it takes effect
  within seconds. For a leaked user assertion key:
  1. Denylist its fingerprint. Every assertion it signed is a 401 at once.
  2. Rotate the key as in "Actor assertion key" below.
  3. Remove the denylist line once the old key is gone.

### Rollout and rollback

1. Ship the backend with `IDENTITY_MODE=observe`, and set
   `SERVICE_IDENTITIES_FILE` and `IDENTITY_DENYLIST_FILE` in both backend
   project envs (create the two files first; the registry may be empty).
   Nothing changes, and the log shows what `enforce` would refuse. Observe
   lines need `ACTOR_ASSERTION_MODE` `log` or `enforce`: under `off` nothing is
   verified, so nothing is reported. A file variable is read at boot, so set
   it before this redeploy; after that, edits to the files need none.
2. Ship the dashboard that mints `iss`/`nbf`/`jti` and strips identity
   headers.
3. Issue the diagnostics identity with `--registry` (so it is registered
   before the minter uses it), install the helper and minter
   (`install-deploy-runner.sh --helpers-only`), and unset
   `BACKEND_DIAGNOSTICS_TOKEN`.
4. Watch `[E-IDENTITY] observe mode` until a full cycle of every periodic job
   and the live checks shows none from a legitimate caller.
5. Set `IDENTITY_MODE=enforce` in both backend project envs and redeploy the
   backends.

To roll back, set `IDENTITY_MODE=observe` (or redeploy the previous image) and
redeploy the backends. Do this before rolling the dashboard back to a build
that does not mint `iss`/`nbf`/`jti`.

Known limit until #4424: each backend instance keeps its own replay cache, so
an assertion captured on its way to one backend could be replayed once
against the *other* instance, on the same method and path, inside its
60-second lifetime. #4424 closes that with a per-instance audience (next
section).

## Strict identities (#4424)

What #4422 left open: the BFF token alone still reached the non-admin reads,
the export bearer was still an unsigned credential, `analysis/verify-stack.py`
held the BFF token, and an assertion could be replayed once at the other
backend instance. Code: `service_identity.rs` (`IdentityMode::Strict`,
`AudienceMatch`), `trust::Caller::Dashboard`, `lib.rs::gate`.

### The dashboard's service identity

The BFF signs its calls with no operator behind them with its own Ed25519
key, the `dashboard` caller:

- `GET /api/v1/live`: the live event stream, when it is opened outside a
  request scope;
- `GET /api/v1/ip-block-export`: the blocklist export the VPS pulls through
  the dashboard;
- `POST /api/v1/workbench/runs/{id}/shares/{share_id}/open` and
  `POST /api/v1/workbench/shares/open` (the same open by the link's token,
  apiary-dashboard#578): a code holder's share-link open. These are the only
  POSTs any service identity may make. A
  service identity that names a `viewer` in the body is refused with 403,
  since that would be the service acting as a user. A signed-in user's open
  carries that user's own assertion instead, and the backend takes the viewer
  from it, not from the body; a verified viewer may make this one POST.

The allow-list is `trust::Caller::Dashboard` (method and route template); the
dashboard keeps a mirror (`src/server/serviceAssertion.ts`) only to decide
what to sign. A call with an operator always carries the operator's
assertion. A call off the list keeps the bearer, which `strict` refuses.

Keys:

- The key is separate from the user-assertion key. The dashboard refuses to
  boot when the two are the same (`[E-SERVICE-ASSERTION-KEY]`), and the
  backend refuses a registry line whose key equals a user or dev key.
- The master copy is root 0600 in `/etc/apiary/service-identities/<kid>.key`
  (`issue-service-identity.sh dashboard --registry
  /etc/apiary/backend-identities/registry`).
- The dashboard is the signer, so it holds the only other copy: a read-only
  file in its secrets mount, `/var/dockge/stacks/apiary-dashboard/secrets/service-assertion.key`.
  It is `0440 root:deploy-runner`, the same as the actor key next to it,
  inside the `0750 root:deploy-runner` directory, and the container reads it
  through its `group_add`. A literal 0400 would need the container's uid
  1000, which on the homeserver is an interactive login.
- It is named by `SERVICE_ASSERTION_PRIVATE_KEY_FILE=/run/dashboard-secrets/service-assertion.key`,
  with `SERVICE_ASSERTION_KID=<kid>` in the dashboard's `.env`.

Rotate: issue a new kid with `--registry`, copy the new key into the secrets
mount under the same name, set the new `SERVICE_ASSERTION_KID`, and redeploy
the dashboard. Then denylist the old kid and delete its key.

Revoke: denylist the kid; the dashboard's no-operator calls then fail
(live stream, code holders' share links, the VPS export pull, which keeps its
last good list).

### Per-instance audience

Each backend instance has its own `IDENTITY_AUDIENCE`: `apiary-backend:api`
for `backend-service` (`honeypot-dashboard-backend`) and
`apiary-backend:mounted` for `backend-service-mounted` (`honeypot-dashboard`).

- The dashboard mints `aud` for the instance a call goes to:
  `BACKEND_AUDIENCE` for `BACKEND_URL`, and `BACKEND_MOUNTED_AUDIENCE` for
  `BACKEND_MOUNTED_URL`. A mounted call that falls back to `BACKEND_URL`
  takes the regular one. Two different URLs with the same audience refuse
  the dashboard's boot (`[E-BACKEND-AUDIENCE]`).
- The diagnostics minter takes `--aud`. The helper and `verify-stack.py` read
  it from the container they ask (`printenv IDENTITY_AUDIENCE`).
- An assertion for another instance is refused in every mode (`aud does not
  name this instance`).
- The generic `apiary-backend` is accepted on an instance with its own
  audience only below `strict`, where it is logged.
- An instance without `IDENTITY_AUDIENCE` accepts only the generic audience,
  as before. `strict` requires the variable, or the backend refuses to boot.

The replay cache stays per process, which is enough with one process per
audience. Running two replicas of one instance, as a swarm service could,
needs a shared replay store first.

### `IDENTITY_MODE=strict`

Under `observe` and `enforce`, these are logged as
`[E-IDENTITY] <mode> mode: strict would refuse this request: <reason>`.
`strict` refuses them with 401:

- **a bearer-only request:** the BFF or dev token with no verified user
  assertion, whatever the route;
- **an assertion for the generic audience** on an instance with its own,
  whether a user assertion or a service assertion.

`strict` needs `ACTOR_ASSERTION_MODE=enforce` and `IDENTITY_AUDIENCE`.

A local dev dashboard (the dev pair) has no service identity, so its calls
with no operator are refused under `strict`. Calls made as the signed-in
developer keep working.

### Rollout and rollback (#4424)

1. Ship the backend, with `IDENTITY_AUDIENCE` set in both backend project
   envs and `IDENTITY_MODE` left at `enforce`. Nothing new is refused. The
   log shows `enforce mode: strict would refuse` for every bearer-only call
   and every generic-audience assertion.
2. Issue the `dashboard` identity, place the signer's copy, and set
   `SERVICE_ASSERTION_PRIVATE_KEY_FILE`, `SERVICE_ASSERTION_KID`,
   `BACKEND_AUDIENCE` and `BACKEND_MOUNTED_AUDIENCE` in the dashboard's env.
   Then ship and redeploy the dashboard that signs them.
3. Install the minter and helper that pass `--aud`
   (`install-deploy-runner.sh --helpers-only`).
4. Watch `strict would refuse` across a full cycle of every periodic caller:
   the VPS export pull every 5 minutes, the live stream, share links, the
   diagnostics workflow, workers, the drainer, feeds and the live checks. The
   window ends when no legitimate caller has logged one.
5. Set `IDENTITY_MODE=strict` in both backend project envs and redeploy the
   backends.

Rollback: set `IDENTITY_MODE=enforce` and redeploy the backends. Do this
before rolling the dashboard back to a build that does not sign as a service
or mint per-instance audiences.

## The VPS export pull's identity (#4432)

The VPS pulls the manual blocklist from the **dashboard's** export route
(`GET /export/portbridge-manual-blackhole.txt`), and the dashboard reads it
from the backend with its own service identity (above). The VPS-to-dashboard
hop used the dashboard's `EXPORT_TOKEN`, an unsigned shared bearer. It now
follows the same rules as a backend service identity, but the dashboard is
the verifier (Xore-Inc/apiary-dashboard `src/server/exportIdentity.ts`):

- **Caller** `vps-export`, its own Ed25519 key, issued on the VPS with
  `issue-service-identity.sh vps-export` (no `--registry`: the registry is on
  the homeserver). The private key is root 0600 in
  `/etc/apiary/service-identities/` on the VPS and is never mounted into a
  container, written to an env file, put on a command line or logged.
- **Assertion** `X-Export-Assertion`, minted per pull by
  `mint-service-assertion.sh vps-export GET /export/portbridge-manual-blackhole.txt --aud apiary-dashboard:export`
  and handed to curl through its stdin config:
  - header `{"alg":"EdDSA","typ":"JWT","kid":...}`;
  - claims, exactly these: `iss=vps-export`, `sub=service:vps-export`,
    `aud=apiary-dashboard:export`, `iat`, `nbf`, `exp` (60 s), `jti`,
    `htm=GET`, `htu=/export/portbridge-manual-blackhole.txt`.
- **Verification**, in this order: `alg` (EdDSA only; `none`, HS/RS/ES and
  `jwk`/`jku`/`x5u`/`crit` headers refused), kid registered and not
  denylisted, the signature against that kid's key, the exact claim set,
  `iss`/`sub` against the kid's caller, `aud`, time (lifetime at most 300 s,
  30 s skew, `nbf`), `htm`/`htu` against the request, the allow-list in code
  (`EXPORT_CALLERS`: `vps-export` → that one route), and a one-time `jti`
  (per process; the dashboard is one container; bounded, fails closed). An
  assertion sent with `X-Export-Token` is refused. No other route reads the
  header. There is no IP allow-list.
- **Files (homeserver, dashboard secrets mount, read-only in the container):**
  `/var/dockge/stacks/apiary-dashboard/secrets/export-identities`
  (`EXPORT_IDENTITIES_FILE`, `kid caller public-key`) and
  `.../export-identity-denylist` (`EXPORT_IDENTITY_DENYLIST_FILE`, kids or
  `ed25519:` fingerprints), both `0440 root:deploy-runner` like the keys next
  to them. Re-read within two seconds of a change.
- **Logs:** `export_identity_ok` (kid), `export_identity_refused` and
  `export_identity_would_refuse` (fixed reason), as dashboard named events.
  No token value is ever logged.
- **Where it runs on the VPS:** `apiary-manual-blackhole-pull.timer` (every
  5 minutes) starts `apiary-manual-blackhole-pull.service`, which runs
  `vps/portbridge-manual-blackhole-refresh.sh` once with `EXPORT_SIGNER` set.
  The script keeps all its checks (HTTP 200, non-empty, `text/plain`, every
  line an address) and writes `manual.txt` into the `portbridge-blackhole`
  volume atomically. Install it with `vps/install-manual-blackhole-pull.sh`.
  The `portbridge-manual-blackhole-refresh` sidecar is retired.

**Rotate:** issue a new kid on the VPS (`issue-service-identity.sh vps-export`),
add its printed line to `export-identities`, run
`issue-service-identity.sh vps-export --activate <kid>`, check one good pull
(`export_identity_ok` with the new kid), then denylist or remove the old line
and delete the old key.

**Revoke:** add the kid or fingerprint to `export-identity-denylist`. The next
pull is a 401 and the VPS keeps its last good list.

**`EXPORT_IDENTITY_MODE`** (dashboard): `observe` (default) still lets the
retired bearer through and logs `export_identity_would_refuse`; `enforce`
refuses it with 401. Rollout: dashboard in `observe` with the two files, then
issue and register the identity, install the timer and stop the sidecar in the
same step, watch several real pulls with zero `would_refuse` and zero
refusals, then set `enforce` and unset `EXPORT_TOKEN` on the dashboard and
`BLACKHOLE_EXPORT_TOKEN` on the VPS.

**Rollback:** set `EXPORT_IDENTITY_MODE=observe` and restore `EXPORT_TOKEN` from
the dashboard `.env` backup, redeploy the dashboard; on the VPS disable the
timer, restore the compose and `.env` backups and bring the sidecar back with
`docker compose --profile blackhole up -d portbridge-manual-blackhole-refresh`.

## Dev credential pair

A dashboard running on a workstation (`bun run dev` through the
`dev-backend-tunnel.sh` script in apiary-dashboard) reaches the homeserver
backend with its own credentials, so the production token and signing key
never leave the homeserver (#3866). Two optional variables, set on the
backend that serves it. A dev dashboard uses both (the tunnel's 8081 and
8082), so set them on both: `honeypot-dashboard-backend` (`backend-service`)
**and** `honeypot-dashboard` (`backend-service-mounted`, the write path). Each
compose project reads its own Arcane project env, nothing is shared, so the
same two values go into each project's `.env`:

| Variable | Holds |
|---|---|
| `DEV_SERVICE_TOKEN[_FILE]` | the dev dashboard's bearer token, sent as `x-service-token` |
| `DEV_ACTOR_ASSERTION_PUBLIC_KEY[_FILE]` | the public half of the dev dashboard's own Ed25519 key, same PEM or one-line base64 as `ACTOR_ASSERTION_PUBLIC_KEY` |

- **Both or neither.** Either one alone refuses to boot with
  `[E-TRUST-CONFIG]`. So does a dev token equal to `SERVICE_TOKEN`, its
  `_PREVIOUS`, or (when
  `HOST_GATEWAY_URL` or `SERVICES_ADAPTER_URL` is set, which is the only
  time the host-gateway client check runs) `HOST_GATEWAY_TOKEN`; a dev token
  shorter than 32 characters; a dev key equal to an `ACTOR_ASSERTION_PUBLIC_KEY`
  value; a private key; and a dev pair on an instance with no `SERVICE_TOKEN`.
  Blank counts as unset, so the compose passthrough
  (`${DEV_SERVICE_TOKEN:-}`) is harmless.
- **Only under `enforce`.** With `ACTOR_ASSERTION_MODE` anything else, `off`
  or `log`, the dev pair refuses to boot. Under those modes the actor of a
  request is whatever the client names and nothing is rewritten, so the
  dev token would be a plain bearer credential and its writes would be
  attributed without the `dev:` marker, which is what the pair exists to
  prevent. A dev dashboard therefore only talks to a backend that runs
  `enforce`, as production does.
- **Bound pair.** An assertion that comes with the dev token is verified
  against the dev key only, and one that comes with the production token
  against the production key only. Dev token with a production-signed
  assertion, or production token with a dev-signed one, is a 401 like any
  assertion that does not verify.
- **Parity with production without an assertion.** A dev token with no
  assertion behaves exactly like the production token with none under
  `enforce`: a plain read passes (with no actor, so no
  attribution; the request log still says `credential: dev`), a mutation or
  a request that claims an actor is a 401. A local dev instance therefore
  behaves like production (machine reads such as the live stream work the
  same), and a test against it is not misleading. Because that read needs no
  assertion, a leaked dev token alone opens what a leaked production token
  alone would: the dev pair limits the blast radius to what you register,
  revoked by unsetting it, and keeps production's token and key off the
  workstation, it does not make the token a weaker secret.
- **No rotation slots.** The dev pair never uses `_PREVIOUS`/`_UNTIL`, and
  does not occupy the production ones, so the next real rotation is
  unaffected. To rotate, replace both values; to revoke, unset both and
  redeploy. Unsetting the pair changes nothing for production.
- **Same rules otherwise.** The role comes from the signed assertion, so a
  dev viewer is read-only (#3857) and a dev admin may write. An assertion
  signed with a production key may not carry a `sub` or `username` that
  starts with `dev:` (a 401), so a production operator can never look like a
  dev actor in the audit trail; a dev caller whose own username starts with
  `dev:` is recorded as `dev:dev:<name>`.
- **Marked as dev.** A request authenticated by the dev token is logged with
  `credential: dev` in the durable request log
  (`dashboard-backend-v1-*`; a production line has no such field) and on
  the request's `tracing` span, whatever the outcome (a refused dev
  request is marked too). Under `enforce`, the verified subject and
  username are recorded as `dev:<sub>` and `dev:<username>` everywhere the
  verified actor is recorded: the audit trail (`GET /api/v1/audit`), config
  history, preferences, and `created_by`, `BlockedBy`, `AckedBy` and the other
  stamped attribution fields. Dev writes can therefore be found, and they
  never touch a production operator's preferences. A request on a bare dev
  token (a read with no assertion) has no actor, so only its request log
  line is marked.

The matching workstation side is the `dev-credentials.sh` script in
apiary-dashboard, which generates the token and key pair into 0600 files
and prints only the public key to register here.

## Actor assertions

A BFF request that acts for an operator carries `x-actor-assertion`: a
compact JWS (a JWT) signed with Ed25519.

- Header: `{"alg":"EdDSA","typ":"JWT"}`. Any other `alg` (including `none`)
  is refused.
- Claims, all required except `htq` for now:

  | Claim | Value |
  |---|---|
  | `sub` | the operator's OIDC subject |
  | `username` | the operator identity the backend records and scopes by (Workbench run ownership, audit entries) |
  | `role` | `admin` or `viewer` |
  | `aud` | `apiary-backend` |
  | `iat`, `exp` | Unix seconds; `exp - iat` between 1 and 300 |
  | `htm` | the request method, e.g. `POST` |
  | `htu` | the request path without the query, exactly as sent, e.g. `/api/v1/services/cowrie/restart` |
  | `htq` | the request's query: base64url (no padding) of the SHA-256 of the query string, see below |
  | `iss` (#4422) | `apiary-dashboard` |
  | `nbf` (#4422) | Unix seconds; the BFF sets it to `iat` |
  | `jti` (#4422) | 16 to 128 printable characters, random per call; accepted once |

  The three #4422 claims are required under `IDENTITY_MODE=enforce` and
  logged when missing under `observe`.

- **`htq`** is taken over the query string exactly as sent: without the `?`,
  still percent-encoded, in the order sent. No query (or an empty one) is the
  digest of the empty string. In Node:
  `createHash('sha256').update(url.search.slice(1)).digest('base64url')`, with
  `url` the URL handed to `fetch`.
  - An `htq` for another query is a 401 ("minted for a different query").
  - An assertion without `htq` is accepted for one release. Where the request
    has a query, `/metrics` counts it as
    `apiary_backend_assertions_without_query_total`.
  - Order: this backend first, then the dashboard that sends the claim. When
    the counter stands still for a day, the next backend release refuses a
    missing `htq` under `IDENTITY_MODE=strict`.
  - `x-service-assertion` takes the same claim under the same rules. A
    backend from before `htq` refuses a service assertion that carries it, so
    a rollback of the backend past this release needs the dashboard rolled
    back first.
- The BFF mints one per call with `exp = iat + 60`. The backend allows 30
  seconds of clock skew. `htm`/`htu` bind the assertion to one request, so
  a captured one cannot be replayed against another route.
- The backend holds only the public key. A stolen bearer token, the
  backend's environment, or the export credential cannot mint an identity.
  A signature made with `SERVICE_TOKEN` would not have this property: its
  holder can sign anything.

Signing in Node (no dependency; the dashboard's BFF seam is
`src/data/api.ts` `request`/`raw`):

```ts
import { createHash, createPrivateKey, sign } from 'node:crypto'
const key = createPrivateKey(pem) // ACTOR_ASSERTION_PRIVATE_KEY(_FILE)
const b64 = (v: string | Buffer) => Buffer.from(v).toString('base64url')
const iat = Math.floor(Date.now() / 1000)
const htq = createHash('sha256').update(query).digest('base64url') // the query as sent, no '?'
const input = `${b64('{"alg":"EdDSA","typ":"JWT"}')}.${b64(JSON.stringify({ sub, username, role, aud: 'apiary-backend', iat, exp: iat + 60, htm: method, htu: path, htq }))}`
const assertion = `${input}.${b64(sign(null, Buffer.from(input), key))}`
```

### What the backend does with it (`ACTOR_ASSERTION_MODE`)

| Mode | Behaviour |
|---|---|
| `off` | The pre-#3577 behaviour. Nothing is verified; plain `x-actor-*` headers and `actor_*` fields are believed as before. |
| `log` | Every BFF request is evaluated as `enforce` would, and each one `enforce` would refuse is logged as `[E-ACTOR-ASSERTION] log mode: enforce would refuse this request: <reason>`, with method, route and status. Nothing else changes. |
| `enforce` (default) | Refuses what `log` reports. See below. |

Not set (or blank), the mode is `enforce`, and a backend without
`ACTOR_ASSERTION_PUBLIC_KEY` says so and does not start; `log` and `off` have
to be written out. Only a local instance without `SERVICE_TOKEN`
(`APIARY_ALLOW_UNAUTH_DEV=1`) starts as `off`: it has no credential to verify
behind.

Under `enforce`, for requests on the BFF credential:

- An assertion that does not verify (signature, key, `alg`, `aud`, expiry,
  lifetime, `htm`/`htu`/`htq`, role) is a 401.
- A mutation (anything but GET/HEAD/OPTIONS) without an assertion is a 401. One exception: `POST /api/v1/workbench/runs/{id}/shares/{share_id}/open` (opening a share link, #4102) passed on the service token alone until #4424. It is a POST only because it records the attempt on the link and decides access itself (a signed-in operator, or the link's access code; five wrong codes lock the link). Since #4424 a signed-in operator's open carries their own assertion (a verified viewer may make this one POST, and the viewer is taken from the assertion, not the body), a code holder's open carries the dashboard's service identity, and the bearer alone is refused under `IDENTITY_MODE=strict`.
  So is any request that claims an actor through plain `x-actor-username`
  or `x-actor-role` without one.
- A plain read with no actor claim passes on the bearer token alone
  under `enforce`; `IDENTITY_MODE=strict` (#4424) refuses it, and machine
  reads sign their own service identity instead.
- A verified `viewer` is strictly read-only (#3857): every mutation needs
  `admin`, 403 to a viewer whatever `x-actor-role` says. There is no
  per-route allow-list for viewers; a new mutation is admin-only by
  default. Alert ack and reopen, canarytoken create, config validate,
  preferences save and reset, problem-report submit and report preview,
  which viewers could make until #3857, are no exception. The dashboard's
  own policy (`src/server/authorize.ts`) refuses the same requests first.
- A verified `viewer` gets analytics only (#3976, decided 2026-11-27). These
  reads are admin-only and a 403 to a viewer: the sandbox VNC bridge, the
  overview credential pairs, `/api/v1/credentials` (implants and bait
  passwords), `/api/v1/cred-reuse`, `/api/v1/gpu-queue` (every job with its
  result; the table's `/page` carries none and stays open), raw EML
  (`/api/v1/mail/{id}`), run artifacts (`/api/v1/artifacts/...`),
  `/api/v1/config/history`, the canarytokens (`/api/v1/canarytokens`,
  `/{id}/download`, `/self-tests`), and the `dead-letters`, `problem-reports`
  and `canarytokens` stores. `/api/v1/canarytokens/types` stays a plain read,
  and so does `/api/v1/canarytokens/page`: a viewer's answer has the types,
  no tokens and no firings (`tokensRestricted` and `triggersRestricted`
  true). The list is `ADMIN_READ_ROUTES`
  and `ADMIN_READ_STORES` in `trust.rs`. Since #4422 a read with no
  assertion is refused there too (401 under `IDENTITY_MODE=enforce`), and no
  service identity reaches them.
- Every other read a viewer keeps carries **accounts, never passwords**
  (`credential_view.rs`). Indicator reads that name a password in their path
  or query are a 403 too: `/api/v1/ioc/{credential|password}/{value}`, an
  entity `ioc:`/`cluster:` id of those kinds, and
  `/api/v1/investigate/cluster?kind=credential|password`. The rest are
  redacted in two layers: the request runs in `credential_view::scope`, so
  `secrets_boundary::scrub_event`/`scrub_source` strip every sensor's
  password (event rows and summaries, session tallies, the events CSV, the
  live feed's viewer rows); and the JSON (and Server-Sent Event) response is
  walked on the way out, dropping password-named fields at any depth
  (`password`, `canonical_pass`, ECS `user.password`, ...), credential and
  password indicator entries, the password half of `user / pass` pairs
  (`user / [redacted]`) and of cowrie's `login attempt [user/pass]`. A
  viewer's 5xx text no longer quotes Elasticsearch. A canarytoken's firing
  stays readable as an event (its time, source and sensor) and nothing of the
  token (`strip_canary_ids`). A share-link open gets
  the same treatment. Usernames stay: they are the analytics.
- **A viewer reads nothing that names a canarytoken** (`canary_values.rs`),
  whatever source holds it: the reverse proxy log, the network sensors, DNS,
  command lines, payload text, recordings. The canarytokens page answers a
  viewer with the token types and that the rest is for administrators. A hit
  on a decoy stays an event with its time, source and sensor, without its
  note, type, names or links.
  - The values are the ids of the minted and of the fired tokens, and every
    name under the zone of the DNS tokens. The minted tokens are read for
    every viewer request (requests that wait together share a read), the
    firings once a minute. A read that is not whole (a missing index, a
    failed or slow shard, more records than one read takes) is not used, and
    what was known stays. With nothing known a viewer gets 502.
  - On the way out they are blanked in every answer that can be read as
    text: JSON and Server-Sent Events (`[redacted]`, base64 fields
    included), and text and byte downloads (overwritten with `x`, so they
    keep their length). The whole run of letters and digits around a value
    goes, also where only a part of it stands there or where it is written
    in base64 or hex. Pictures, video and packed files are sent as they
    are; a content type the backend does not know is not sent to a viewer.
    A value the request itself carries whole stays, so that the answer to a
    guess does not say whether the guess is a token.
    Answers over 32 KiB are read outside the threads that answer requests,
    two at once in each backend process and one for each account. An
    account that has more than 32 MiB of them waiting gets a 503 that says
    so.
  - The read of the tokens has its own limit of 3 seconds; after that the
    values already known are used.
  - A generated report says when it is made whether it names a token. One
    that does, or that was made before reports were marked, is for
    administrators (403 on its PDF).
  - What is done with the tokens is in the audit log with the account, and
    is shown to administrators only. A token's id is not written into the
    request log.
- **A list counted by Elasticsearch follows the role where it is built.** A
  list over a password field is part of an administrator's answer only:
  `GET /api/v1/sensors/{sensor}/overview` (and the sensor page) asks for it
  for an administrator, and names it in `admin_only_lists` otherwise. An
  administrator's answer has no such member.
- **A stored event is redacted on the way out, on every route**
  (`credential_view::strip_secrets`). Wherever an answer to a viewer holds a
  whole stored event, its `honeypot` record goes through the decoys' rule
  (`secrets_boundary::scrub_record`: credentials in headers, bodies and form
  fields), and a password field reads `[redacted]`. A route that returns
  stored documents has nothing to call. A route that builds its own rows from
  them reads the record through `scrub_event`.
  `stored_documents_router_tests.rs` walks every GET operation of
  `openapi.json` as a viewer over planted documents, which also make the
  buckets of its aggregations, so a new route or list is covered as soon as
  it is in the contract. An administrator's raw documents
  are as stored.
- **A viewer's search reads what a viewer reads** (`viewer_search.rs`). The
  text of `q` on the event list, its facets and exports, and on the store
  lists runs over the fields and values that a viewer's answers carry; the
  query language is the same. An administrator's text goes to Elasticsearch
  as typed.
  - **It is for whole words and whole values.** What matches a part of a word
    (`*`, `?`, a regular expression, a fuzzy word, a comparison of texts) is
    a 403 that says so, on every route that takes a search text. Lists and
    the search box, which look for parts of a value for an administrator,
    look for the whole value or its whole words for a viewer. Numbers, dates
    and addresses can be compared (`destination.port:[1 TO 1024]`,
    `source.ip:"192.0.2.0/24"`), and `_exists_` works.
  - One check stands before every search that is sent
    (`viewer_search::Places::ready`): for a viewer, a clause that matches a part of
    a value is an error, not a search. A clause with a pattern of the
    backend's own is marked with `decides_nothing`, which that check takes
    off. A new route that forgets the rule therefore fails for viewers
    instead of answering. The rule rests on the standard analyser, which
    keeps a run of letters and digits in one piece: a field with an n-gram,
    edge n-gram or path analyser must not be searchable for viewers.
  - **It cannot fill Elasticsearch.** A search with a viewer's text has 10
    seconds and then is ended in Elasticsearch too; two of them run at once
    in each backend process, one for each account, each on two shards at a
    time. Whoever gets no answer reads why (503: "this search takes too long
    ..." or "too many searches are running ..."). Administrators' searches
    and searches without a typed text do not count and do not wait.
  - A field that only an administrator reads is refused by name: 403
    `administrator role required to search in <field>`. A field pattern
    (`user.\*:x`) covers the fields a viewer is shown.
  - A value that a viewer reads changed is found by its shown part where that
    is an account (`user / [redacted]`), a login message or a canarytoken
    firing's text without the token's id. A request body with a replaced part
    is not found by its text.
  - `cred=user / password` filters a viewer's list by the account.
  - The `flattened` records (`honeypot`, `zeek`, ...) are one field to
    Elasticsearch. A match in them counts when the document holds only shown
    values, when a key that is always shown matches, or when one of the
    document's shown values matches, read from its source at search time.
    Which kind of document it is, is asked once for a search; the parts of a
    text share one search-time field for each record or key. The check costs
    about 40 microseconds per document that matched, so a new sensor works
    without being listed; listing it in `FIXED_KEY_SENSORS` makes its
    documents faster, and is right only when no key name in its records is
    the visitor's and every password key it writes is in `TELLING_KEYS`.
  - After a change to `credential_view.rs`, `secrets_boundary.rs` or
    `viewer_search.rs`, and before an Elasticsearch upgrade, run the
    rehearsal. It plants documents in an empty cluster of its own and checks
    that every value is found exactly where a viewer reads it:

    ```sh
    docker run -d --rm --name search-rehearsal -m 2g -p 127.0.0.1:19296:9200 -e discovery.type=single-node \
      -e xpack.security.enabled=false -e ES_JAVA_OPTS="-Xms1g -Xmx1g" docker.elastic.co/elasticsearch/elasticsearch:9.6.0
    VIEWER_SEARCH_TEST_ES=http://127.0.0.1:19296 cargo test --lib a_value_is_found -- --ignored
    docker stop search-rehearsal
    ```
- The client's `x-actor-username`/`x-actor-role` are dropped and rewritten
  from the verified assertion, and the verified actor is attached to the
  request, so handlers never see a client-supplied identity. Service
  actions audit the verified actor, not the `actor_*` query labels.
- Actor fields in request bodies and queries are bound the same way (next
  section).

### Actor fields in bodies and queries

Several routes also take an operator from their own input. Each such field
goes through one helper (`trust::ActorBinding::bind`, attached by the
middleware to every BFF request):

| Mode | A client-named actor field |
|---|---|
| `off` | taken as sent, as before #3577 |
| `log` | taken as sent; `[E-ACTOR-ASSERTION] log mode: <field> differs from the asserted actor; enforce will use the assertion's` when it differs from a verified assertion, or `... enforce would refuse this request: <field> names an actor without an actor assertion` when there is none. Field names and route only, never values. Nothing extra when the middleware already reported the request. |
| `enforce` | **overridden** with the verified actor, whatever the client sent (an empty field is filled in). A field that names an actor on a request with no verified assertion (possible only on a plain read) is a 401. An override is logged as `[E-ACTOR-ASSERTION] <field> differs from the asserted actor; the assertion's was used`. |

Override, not refusal, for every field: under `enforce` the client value can
then never matter, and a BFF that still sends a display name somewhere keeps
working while `log` points at it. Admins are bound too: nothing in the
dashboard writes another operator's preferences or attributes an action to
someone else.

| Route | Field | Bound to |
|---|---|---|
| `GET /api/v1/preferences` | `subject`, `username`, `role` (query) | `sub`, `username`, `role` |
| `PUT /api/v1/preferences`, `POST /api/v1/preferences/reset` | `subject`, `username` (body) | `sub`, `username` |
| `PUT /api/v1/config/presentation`, `PUT /api/v1/config/{section}` | `actor_subject`, `actor_username` (query) | `sub`, `username` |
| `POST /api/v1/config/rollback` | `actor_subject`, `actor_username` (body) | `sub`, `username` |
| `POST /api/v1/credentials`, `.../{id}/rotate`, `.../{id}/link-token` | `actor_subject`, `actor_username` (body; also `created_by`/`rotated_by`) | `sub`, `username` |
| `POST /api/v1/services/{name}/{action}` | `actor_subject`, `actor_username` (query) | `sub`, `username` |
| `POST /api/v1/problem-reports` | `actor_subject`, `actor_username` (query) | `sub`, `username` |
| `POST /api/v1/problem-reports` | `actor_display_name` (query) | dropped (an assertion has no display name; the record falls back to the username) |
| `POST /api/v1/github-analysis/submit` | `actor_subject`, `actor_username` (body) | `sub`, `username` |
| `POST /api/v1/ml-anomalies/ack`, `/ack-all`, `/disposition` | `actor` (body: `AckedBy`, `disposition_by`) | `username` |
| `POST /api/v1/ip-block` | `actor` (body: `BlockedBy`) | `username` |
| `POST /api/v1/canarytokens` | `created_by` (body) | `username` |

Not bound, on purpose: the Workbench's `owner` comes from `x-actor-username`
(already rewritten by the middleware) and is never read from a body; report
`branding.author` is free text printed on a PDF, not an identity; the bait
credential's `username` is the decoy's login, not the operator.

Before `enforce`, check the `log` output for these lines too. The current
dashboard sends the OIDC display name, not the username, as canarytoken
`created_by`, so every canarytoken creation logs one until the dashboard
sends the username (under `enforce` it is simply overridden).

`log` and `enforce` need `ACTOR_ASSERTION_PUBLIC_KEY`; the backend refuses to
boot without it, on an unknown mode, or on a private key.

### Rollout order

The backend and the dashboard deploy independently, so each step has to work
with whatever the other side currently runs.

1. **Ship this backend with no new configuration.** Mode `off`: identical
   behaviour, nothing for the dashboard to do.
2. **Generate the key pair** (below), give the backend the public key and
   `ACTOR_ASSERTION_MODE=log`, redeploy the backend. The current dashboard
   keeps working; the log now shows `[E-ACTOR-ASSERTION]` for every
   mutation and every actor-scoped read, which is expected while nothing
   signs.
3. **Ship the dashboard that signs** (Xore-Inc/apiary-dashboard#249), with
   the private key. Every other BFF that calls the backend with
   `SERVICE_TOKEN` must sign too or be retired first. The legacy
   `dashboard-next`, which did not sign, was retired in #3749.
4. **Watch the log** until `[E-ACTOR-ASSERTION]` stays silent through a
   representative period: an admin and a viewer session, every admin action
   the team uses, a Workbench run.
5. **Set `ACTOR_ASSERTION_MODE=enforce`** and redeploy the backend only.

Production state: both backends (`honeypot-dashboard-backend` and the
mounted one in `honeypot-dashboard`) have run `enforce` since 2026-11-09
(#3749), after the legacy `dashboard-next` stopped. Verified then:
actor-scoped reads from the dashboard answer 200, an assertion signed with
the deployed key passed what was then a viewer mutation, the same call
unsigned is a 401, and a viewer on an admin route is a 403. Since #3857
there are no viewer mutations; a viewer's mutation is a 403 on every route. Dashboard mutations through the
browser were not exercised end to end at that point, because of
Xore-Inc/apiary-dashboard#291 (refused by the dashboard's own CSRF guard
before they reach the backend).

Rollback, in this order:

- Something refused under `enforce`: set the backend back to `log` (or
  `off`) and redeploy the backend. No dashboard change is needed; a
  dashboard that signs works in every mode.
- Rolling the dashboard back to a version that does not sign: first put the
  backend in `log` or `off`, then roll back the dashboard. Doing it the other
  way round turns every mutation into a 401 in between.

## Workbench ownership migration (display names to usernames)

Until the dashboard signs (Xore-Inc/apiary-dashboard#249), `owner` in
`dashboard-workbench-runs-v1` and `dashboard-workbench-recipes-v1` is what
the BFF sent as `x-actor-username`: the operator's **display name**. The
signing dashboard sends the OIDC **username** in both the plain header and the
assertion's `username` claim (Xore's decision on #249: stable and unique,
where a display name is neither), and the backend scopes by it. A document
still owned by a display name is invisible to its operator from then on.

`scripts/workbench-owner-migration.py` rewrites `owner` in both indices. It
changes nothing else: run ids (which hash the old owner) and recipe ids stay,
so links and children keep working; a new submission of an identical payload by
the same operator makes a fresh run instead of reusing the migrated one.

**When.** After the signing dashboard is live (rollout step 3), and before the
flip to `enforce` (step 5). Not before step 3: until then the dashboard still
sends display names. The signing dashboard sends the username in the plain
header too (a different value would make `log` mode warn on every request, and
step 4 needs the log silent), so operators stop seeing their old runs and
recipes as soon as it deploys, in `off` and `log` mode alike, until the
migration has run. Run it right after that deploy.

**The mapping** is supplied, never guessed. From Keycloak, with the
already-authenticated `kcadm` of `docs/KEYCLOAK-OPERATIONS.md` (read-only; the
script itself logs in to nothing):

```bash
sudo docker exec hp-keycloak /opt/keycloak/bin/kcadm.sh get users -r apiary \
  --fields username,firstName,lastName -q max=1000 --config /tmp/kcadm.config > users.json
```

or a file of `display name<TAB>username` lines / a JSON object. Keep the file
out of git. The display name is first plus last name, as Keycloak's `name`
claim is; add a `--mapping` file for names that came from elsewhere.

**Run** from a throwaway container on the honeynet network (Elasticsearch
publishes no port):

```bash
docker run --rm --network honeynet -v "$PWD/scripts:/s:ro" -v "$PWD/map:/m:ro" \
  python:3-alpine python /s/workbench-owner-migration.py --keycloak-users /m/users.json          # dry run
docker run ... python /s/workbench-owner-migration.py --keycloak-users /m/users.json --apply
```

The dry run is the default and prints, per index, what would move and what is
skipped. Read it before applying. Skipped, and never rewritten:

- **ambiguous**: two users share the display name;
- **collision**: the display name is also another user's username, so the
  documents may already be theirs;
- **unmapped**: an owner in the index that names nobody in the mapping.

Resolve these by hand (add a mapping line once you know whose they are) and
re-run. Re-running is safe: a second run changes nothing.

**Write path.** One `_update_by_query` per name and index with
`pipeline=_none`, because an index's `default_pipeline` re-runs on
`_update_by_query`. Neither index has one (no `index.default_pipeline` in
`elasticsearch-setup.sh`); the script checks anyway, bypasses a default
pipeline, and refuses `--apply` on an index with a `final_pipeline`, which
cannot be bypassed.

**Roll back** (the dashboard goes back to display names, or the migration was
wrong): run the same command with `--reverse` and the same mapping, which moves
usernames back to display names for the unambiguous pairs. If the dashboard is
being rolled back to a non-signing build, put the backend in `log` or `off`
first (see above), then `--reverse`. Documents created after the flip under a
username are moved too, which is what the rolled-back dashboard expects.

## Health and metrics exposure

`/healthz`, `/livez`, `/readyz` and `/metrics` need no service token or
assertion, in every mode. Where they are reachable without anything else:

- On the **plain** listener (honeynet, never published): the container
  healthcheck, the deploy verifier and the co-located dashboard call them.
  Authenticating them would put a credential into every probe for no gain on
  a bridge whose members are all fleet infrastructure.
- On the **TLS** listener (the only published one, #3577): every route,
  these included, needs a client certificate from our CA. A host outside the
  guard's peer list cannot open the port at all.
- What they disclose: build time and git revision (also on the image
  label), Elasticsearch cluster colour and the names of write-blocked
  indices, and per-route-family request counts and latency. No event data,
  no identities, no secrets.
- The condition: the plain listener is never published (no `ports:` for
  8081/8082).

## Generating secrets

On the host that owns the secret, never in git or a ticket:

```bash
# bearer credentials (SERVICE_TOKEN, DEV_SERVICE_TOKEN, DIAGNOSTICS_TOKEN): 256 bits, URL-safe
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > token-value

# actor assertion key pair
openssl genpkey -algorithm ed25519 -out actor-assertion.key   # the BFF only
openssl pkey -in actor-assertion.key -pubout                  # PEM for the backend
openssl pkey -in actor-assertion.key -pubout -outform DER | base64 -w0   # same, one line for .env
```

The public key is not secret, but keep it with the stack's configuration so
a rotation changes it in one place. The private key goes to the dashboard
host only.

## Install, rotate, revoke, roll back

Rotation has an overlap window: the predecessor value is set as
`<NAME>_PREVIOUS` with `<NAME>_PREVIOUS_UNTIL` (RFC 3339). It is accepted
strictly before that instant and refused from then on, even if nobody
removes it. `_PREVIOUS` without `_UNTIL` refuses to boot. This applies to
`SERVICE_TOKEN`, `DIAGNOSTICS_TOKEN` and `ACTOR_ASSERTION_PUBLIC_KEY`.

Where the values go:

- **Compose stacks (today):** `honeypot-dashboard-backend` (`backend-service`,
  all variables) and `honeypot-dashboard` (`backend-service-mounted`),
  through the Arcane project env. Edit the live env
  surgically; never overwrite it from `.env.example`. Variable names are in
  both stacks' `.env.example` (`DASHBOARD_SERVICE_TOKEN[_PREVIOUS[_UNTIL]]`,
  `ACTOR_ASSERTION_*`, `IDENTITY_*`).
- **Swarm stacks (#3592):** one external secret per value, versioned
  `<base>_vN` (`ops/swarm/stackctl.py secret create`), mounted under
  `/run/secrets/` and named by `SERVICE_TOKEN_FILE`,
  `SERVICE_TOKEN_PREVIOUS_FILE`,
  `ACTOR_ASSERTION_PUBLIC_KEY_FILE`, `HONEYFS_IMPLANT_TOKEN_FILE`,
  `HONEYPOT_SELF_IPS_FILE` and so on. The `_UNTIL` instants and the
  mode are plain environment. Follow `ops/swarm/README.md` for secret
  versions and keep the old secret through the next version so a rollback
  can still start.

### Service token

- **Install:** generate, set it on the backend (both instances) and on the
  dashboard, deploy the backend, then the dashboard.
- **Rotate:** on the backend set `SERVICE_TOKEN=<new>`,
  `SERVICE_TOKEN_PREVIOUS=<old>`, `SERVICE_TOKEN_PREVIOUS_UNTIL=<now + 24h>`
  and redeploy the backend: it now accepts both. Then give every BFF the new
  value and redeploy it. After the window remove the two `_PREVIOUS`
  variables at the next backend deploy (they already stopped working).
- **Revoke (suspected leak):** set the new value with no `_PREVIOUS` on the
  backend and every BFF and deploy them together. Requests in between fail
  with 401; that is the point.
- **Roll back a rotation inside the window:** swap the values
  (`SERVICE_TOKEN=<old>`, `_PREVIOUS=<new>`) on the backend and redeploy;
  BFFs on either value keep working.
- **In the stacks (#3592, #4963):** the backend reads the Swarm secret
  `backend-api_service_token_vN` (both `api` and `mounted`), and the dashboard
  reads `service-token` in its secrets directory
  (`/var/dockge/stacks/apiary-dashboard/secrets`, 0440 root:deploy-runner).
  To revoke:
  1. Generate the value as root into a 0700 directory
     (`openssl rand -hex 32`, no newline).
  2. `docker secret create backend-api_service_token_v<N+1> <that file>`.
  3. Bump the name in `swarm/stacks/backend-api/stack.yml`, merge, and run
     `stackctl deploy backend-api`.
  4. Replace the dashboard's file in place and run
     `docker service update --force dashboard_dashboard`.
  5. Put the same value into the Compose rollback `.env` files
     (`DASHBOARD_SERVICE_TOKEN` in honeypot-dashboard-backend and
     honeypot-dashboard, `SERVICE_TOKEN` in apiary-dashboard).
  6. Prove the old value gets 401 and the new one 200 with a valid actor
     assertion. A bare token is 401 either way under `strict`.
  7. Remove the old secret version.

### Export token (retired, #4424)

There is none. Leave `BACKEND_EXPORT_TOKEN` unset: the backend refuses to boot
with any `EXPORT_TOKEN*` variable set. The VPS pull goes through the
dashboard's export route and the dashboard's service identity (above). Since #4432 the VPS signs that pull with its own
identity too ("The VPS export pull's identity").

### Diagnostics token (#4235, deprecated by #4422)

Since #4422 the helper signs with the diagnostics service identity (see
"Verified identities and service identities" above), and the backend refuses
this bearer under `IDENTITY_MODE=enforce`. Leave `BACKEND_DIAGNOSTICS_TOKEN`
empty. The text below is kept for the rollback window.

- **Install:** generate (`openssl rand -hex 32`, written straight into the
  file, never printed), set `BACKEND_DIAGNOSTICS_TOKEN` in
  `honeypot-dashboard-backend`'s `.env` only, redeploy that backend, then
  reinstall the helper (`install-deploy-runner.sh --helpers-only`). Check:
  `sudo -n /opt/github-ci-runner-helpers/dashboard-source-health.sh` prints
  the JSON, and the same token on any other route is 403.
- **Rotate:** as the service token, with `BACKEND_DIAGNOSTICS_TOKEN_PREVIOUS`
  and `_UNTIL`. The helper reads the current value on every run, so it
  switches as soon as the `.env` line changes.
- **Revoke:** unset it and redeploy; the diagnostics lane then reports the
  401 as a fault, nothing else is affected.

### Dev credential pair

- **Install:** on the workstation run `dev-credentials.sh`
  (apiary-dashboard); it keeps the token and private key in 0600 files and
  prints the public key. Set `DEV_ACTOR_ASSERTION_PUBLIC_KEY` to that key and
  `DEV_SERVICE_TOKEN` to the token (the one value that has to travel, to the
  backends' env only; never to git, an issue or a log) in **both** project
  envs, `honeypot-dashboard-backend` and `honeypot-dashboard`, and redeploy
  both backends (the mounted one is `backend-service-mounted`).
  Check: with the pair, a read answers 200 and its request log line carries
  `credential: dev`; with the dev token and a production-signed assertion it
  answers 401, and a write with no assertion is a 401 as for production;
  production traffic is unchanged.
- **Rotate:** generate a new pair on the workstation (`--force`), replace both
  values on the backend, redeploy.
- **Revoke:** unset both (empty is unset) and redeploy the backend. The
  production credentials are not touched.

### Actor assertion key

- **Install:** see the rollout order above.
- **Rotate:** generate a new pair. On the backend set
  `ACTOR_ASSERTION_PUBLIC_KEY=<new public>`,
  `ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS=<old public>`, `_PREVIOUS_UNTIL=<now + 24h>`
  and redeploy the backend. Then give the dashboard the new private key and
  redeploy it. Remove the `_PREVIOUS` variables after the window. Destroy
  the old private key.
- **Revoke (private key leaked):** new pair, no `_PREVIOUS`; deploy the
  backend and the dashboard together. Under `enforce`, mutations fail with
  401 until both are on the new pair; switch to `log` first if that window
  is not acceptable.
- **Roll back:** inside the window, swap current and previous on the
  backend.

## OpenAPI

`openapi.json` documents the three headers as security schemes:
`serviceToken` (`X-Service-Token`), `exportToken` (`X-Export-Token`, listed
only on `GET /api/v1/ip-block-export`) and `actorAssertion`
(`X-Actor-Assertion`). Every BFF operation accepts `serviceToken` alone or
`serviceToken` plus `actorAssertion`: an alternative rather than a second
requirement, because the default mode does not ask for an assertion; the
scheme's description says when `enforce` does. The dev pair (#3866) travels in
the same two headers, so it adds no scheme; the descriptions of
`serviceToken` and `actorAssertion` mention it. `info.x-api-version` stays 1:
the additions are additive.
