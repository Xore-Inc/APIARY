# Backend mutual TLS: private CA, certificates, reachability (#3577)

How a dashboard on another host reaches the Rust backend (`backend-service`
and `backend-service-mounted`). Decision (Xore, 2026-12-18, #3870):

- TLS with our own private CA, with mutual authentication.
- The backend stays on the homeserver.
- A wrong host, an expired certificate or a missing chain fails closed.
- Certificate verification is never disabled.

The credentials in [BACKEND-TRUST-BOUNDARY.md](BACKEND-TRUST-BOUNDARY.md)
(service token, actor assertions, service identities) apply on top of this:
mTLS decides who can complete a connection, and the credentials decide what a
request may do.

Code: `backend-service/src/backend_tls.rs`. Scripts:
`ops/backend-tls/backend-tls-ca.sh` and
`ops/firewall/home-backend-tls-guard.{sh,service}`.

## Topology

| Listener | Plain (unchanged) | TLS (new) | Published |
|---|---|---|---|
| `backend-service` | `LISTEN_ADDR` on `honeynet`, port 8081 | `0.0.0.0:8443` in the container | `BACKEND_TLS_BIND:BACKEND_TLS_PORT` (18481) |
| `backend-service-mounted` | `LISTEN_ADDR`, port 8082 | `0.0.0.0:8444` in the container | `BACKEND_TLS_BIND:BACKEND_MOUNTED_TLS_PORT` (18482) |

- **Plain listener.** It stays for the in-container healthcheck and the
  co-located dashboard on the homeserver's `honeynet` bridge. It is never
  published. It remains the default for that dashboard until Xore decides to
  switch it to mTLS.
  - Once every dashboard dials the TLS listener, `LISTEN_ADDR: 127.0.0.1:<port>`
    takes the plain one off the networks. The callers that run inside the
    container keep it: the healthcheck, `dashboard-source-health.sh`,
    `analysis/verify-stack.py` and `task-forward.py`.
- **TLS listener.** It is off unless `TLS_LISTEN_ADDR` is set. It accepts
  TLS 1.3 only, and every connection must present a client certificate that
  chains to our CA and carries the clientAuth EKU. There is no server-only
  mode and no switch that turns verification off.
  - That applies to every route on it, `/healthz`, `/readyz` and `/metrics`
    included. The unauthenticated health routes exist only on the
    unpublished plain listener.
- **Since #3592 (2026-12-21) the TLS listeners are not published.** The
  backend runs as the swarm stack `backend-api`, and a swarm host-mode port
  binds every address of the node, where Compose bound only the link address.
  Decision (Xore, 2026-12-21): 18481/18482 stay unpublished. The listeners
  still run inside the tasks (8443/8444) and answer on the encrypted overlay
  `backend-api_bff`. A dashboard on another host reaches them over that
  overlay, see [A dashboard on precision](#a-dashboard-on-precision). The
  publishing and guard text below describes the Compose deploy before that
  date, which is also the rollback.
- **Publishing.** Only the TLS port is published, on one host address
  (`BACKEND_TLS_BIND`): the homeserver's end of the link the dashboard host
  uses, never `0.0.0.0`. Unset binds to loopback, which no other host can
  reach.
- **Guard.** Published ports are DNATed and filtered in FORWARD, so firewalld
  INPUT zones never see them (#3593). The control is `DOCKER-USER`.
  `home-backend-tls-guard.sh` admits a NEW flow to those ports only from a
  listed source on a listed interface. Every other NEW flow is logged as
  `apiary-backend-tls:` (rate-limited) and dropped.
  - Host-local callers on the homeserver do not pass FORWARD, so they are not
    affected.
  - Applying or removing the guard never reloads firewalld.

### Boot and log contract

- **Refuses to start** (`[E-BACKEND-TLS]`):
  - any `TLS_*` set without `TLS_LISTEN_ADDR`, or `TLS_LISTEN_ADDR` without
    all of the cert, key and CA files;
  - an unreadable or empty file;
  - an expired or not-yet-valid server certificate, or a key that does not
    match it;
  - `TLS_*` set on `BACKEND_ROLE=worker`.
- **Boot line:** `apiary-backend tls listening` with the listen address,
  counts, the certificate fingerprint (first 16 hex digits of its SHA-256) and
  its expiry. It warns when fewer than 30 days are left.
- **Per connection:**
  - `backend tls peer accepted`, with the peer address and the client
    certificate fingerprint;
  - `[E-BACKEND-TLS] handshake refused`, with the peer address and the rustls
    reason (`UnknownIssuer`, `Expired`, `Revoked`, `peer sent no
    certificates`, ...).
  - No key, certificate body or token is ever logged.

## The CA

- **Location:** the homeserver, `/etc/apiary/backend-tls-ca/` (root, 0700).
  The key is `ca.key` (root 0600).
- **Who reads the key:** only `backend-tls-ca.sh`, run as root. The key is
  never mounted into a container, copied to another host, put in an
  environment file or committed.
- **Backup:** `scripts/backup-essentials.sh` includes the directory in the
  encrypted essentials archive.
- **Key type and lifetimes:** ECDSA P-256 throughout. The CA lasts 5 years;
  server and client certificates last 90 days. Renew when 30 days are left.
- **Inventory:** `index.txt`, plus `backend-tls-ca.sh status`, which shows
  each serial, subject and the days left, and flags `RENEW`.

```bash
sudo install -m 0755 ops/backend-tls/backend-tls-ca.sh /usr/local/libexec/apiary-backend-tls-ca
sudo /usr/local/libexec/apiary-backend-tls-ca init
```

## Issue

**Server certificates**, one per listener. The SANs are exactly the
addresses and names the dashboards dial. The key is 0400, owned by the
container user (65534).

```bash
sudo /usr/local/libexec/apiary-backend-tls-ca server backend-api     IP:<link address> DNS:backend-api.apiary.internal
sudo /usr/local/libexec/apiary-backend-tls-ca server backend-mounted IP:<link address> DNS:backend-mounted.apiary.internal
sudo /usr/local/libexec/apiary-backend-tls-ca crl     # writes client-ca.crl (empty at first)
```

Both commands write `/etc/apiary/backend-tls/{backend-api,backend-mounted}.{crt,key}`,
`client-ca.crt` and `client-ca.crl`. That directory is mounted read-only into
both containers.

**A client certificate**, one per dashboard deploy (CN `dashboard:<deploy>`):

```bash
sudo /usr/local/libexec/apiary-backend-tls-ca client precision-test
```

It writes `/etc/apiary/backend-tls-ca/issued/precision-test/{client.crt,client.key,ca.crt}`
(0600). Move the three files to the dashboard host over SSH stdin, then
delete `client.key` on the homeserver. The key is never printed and never
travels on a command line.

```bash
for f in client.crt client.key ca.crt; do
  sudo cat /etc/apiary/backend-tls-ca/issued/precision-test/$f |
    ssh <dashboard host> "umask 077; cat > <secrets dir>/backend-$f"
done
sudo rm /etc/apiary/backend-tls-ca/issued/precision-test/client.key
```

On the dashboard host the files belong in that deploy's secrets directory
(mode 0440, the dashboard's group). The dashboard reads them through
`BACKEND_CA_FILE`, `BACKEND_CLIENT_CERT_FILE` and `BACKEND_CLIENT_KEY_FILE`
(the environment runbook in Xore-Inc/apiary-dashboard). Its trust is
pinned to `ca.crt`, not the system store.

## Enable on the homeserver

1. **Stack `.env` edits.** Surgical edits to both stack `.env` files
   (`honeypot-dashboard-backend`, `honeypot-dashboard`), each with a
   timestamped backup:
   - `BACKEND_TLS_LISTEN_ADDR=0.0.0.0:8443` and
     `BACKEND_MOUNTED_TLS_LISTEN_ADDR=0.0.0.0:8444`;
   - the `*_TLS_CERT_FILE`, `*_TLS_KEY_FILE`, `*_TLS_CLIENT_CA_FILE` and
     `*_TLS_CLIENT_CRL_FILE` paths above;
   - `BACKEND_TLS_BIND=<link address>`.
2. **Guard, before the ports are published:**

   ```bash
   sudo iptables-save > /var/backups/iptables-before-backend-tls-$(date -u +%Y%m%dT%H%M%SZ).rules
   sudo install -m 0755 ops/firewall/home-backend-tls-guard.sh /usr/local/libexec/apiary-home-backend-tls-guard
   sudo install -m 0644 <peers file> /etc/apiary/backend-tls-peers.txt   # see ops/firewall/hosts/homeserver-backend-tls-peers.example
   sudo install -m 0644 ops/firewall/home-backend-tls-guard.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now home-backend-tls-guard.service
   sudo /usr/local/libexec/apiary-home-backend-tls-guard status
   ```

   The unit re-applies the chain after every dockerd start (`PartOf=docker`).
3. **Deploy** through the normal Arcane chain: sync `honeypot-dashboard`,
   build and redeploy `-backend`, then redeploy `honeypot-dashboard`.
4. **Check** both boot lines, then the [synthetic checks](#verify) below.

## A dashboard on precision

Since #3592 the listeners are unpublished (Xore, 2026-12-21), so a dashboard
that moves to precision does not dial the link address. It runs as a swarm
task on precision and joins `backend-api_bff`. That overlay is encrypted, so
traffic between the nodes is IPsec-protected, and the dashboard keeps mTLS
on top.

1. **Placement.** In `swarm/stacks/dashboard/stack.yml`, pin the service to
   precision instead of the homeserver. It already joins `backend-api_bff` and
   `dashboard-sessions_store`; move the session store with it or accept the
   cross-node hop. The live-view socket, the secrets directory and the BFF log
   are homeserver binds, so each needs a precision equivalent first (#3582).
2. **Names the certificates carry.** The server certificates name
   `backend-api.apiary.internal` and `backend-mounted.apiary.internal` (and the
   link address). Add those two names as aliases of `api` and `mounted` on
   `bff` in `swarm/stacks/backend-api/stack.yml`, or reissue the server
   certificates with the overlay names. Verification stays on: never dial a
   name the certificate does not carry.
3. **Dashboard settings.** `BACKEND_URL=https://backend-api.apiary.internal:8443`,
   `BACKEND_MOUNTED_URL=https://backend-mounted.apiary.internal:8444`, plus
   `BACKEND_CA_FILE`, `BACKEND_CLIENT_CERT_FILE` and `BACKEND_CLIENT_KEY_FILE`
   for a client certificate issued for that deploy ([Issue](#issue)).
4. **No host publish and no peer list.** The overlay is the only path, so
   `home-backend-tls-guard` and `backend-tls-peers.txt` are not involved.
   Never add 18481/18482 to a stack's `ports:`.
5. **Verify** as in [Verify](#verify), from inside the dashboard task (for
   example, `docker exec` into it on precision): `/readyz` 200 with both
   listeners `ok`, and a request without a client certificate refused.

## Renew

A renewed leaf chains to the same CA, so the old and new certificates are
valid side by side and no overlap window is needed.

- **Server:**
  1. `backend-tls-ca server <name> <same SANs>`. The files are replaced
     atomically.
  2. `docker service update --force backend-api_api` (or `backend-api_mounted`).
     Only that service restarts.
  3. Check that the boot line shows the new fingerprint and expiry.
- **Client:**
  1. `backend-tls-ca client <deploy>`, then move the files as above,
     replacing the old ones.
  2. Restart that dashboard container.
  3. Check that the backend logs `backend tls peer accepted` with the new
     fingerprint.

## CA rotation

Both trust files take a bundle.

1. Create the new CA in a new directory (`CA_DIR=/etc/apiary/backend-tls-ca-<year> backend-tls-ca init`).
2. Append its `ca.crt` to `client-ca.crt` on the backend and to each
   dashboard's `backend-ca.crt`, then restart them.
3. Re-issue every server and client certificate from the new CA and restart
   again.
4. Remove the old CA from both bundles and restart once more.
5. Keep the old CA directory, read-only, until its last certificate has
   expired.

## Revoke

- **A client certificate** (a dashboard host lost, a key leaked):
  `backend-tls-ca revoke <serial>`. This rewrites `client-ca.crl`. Then
  force both `backend-api` services as under Renew; the next handshake with that certificate
  is refused (`reason=... Revoked`).
- **A server key leak:** rotate the CA. The dashboard has no CRL check, and
  the server keys never leave the homeserver.
- **A dashboard host that should lose access at once:** also remove its
  `peer` row from `/etc/apiary/backend-tls-peers.txt`, then run `rollback`
  and `apply` on the guard.

## Roll back

1. Empty `BACKEND_TLS_LISTEN_ADDR` and `BACKEND_MOUNTED_TLS_LISTEN_ADDR`
   (restore the `.env` backups), then redeploy. The TLS listeners are gone,
   and the plain co-located path is unchanged.
2. `systemctl disable --now home-backend-tls-guard.service`. Its `ExecStop`
   removes the chain.

A remote dashboard then fails closed: `/readyz` reports the backend as
unreachable.

## Verify

Run these from the homeserver host. Host-local traffic is not subject to the
guard, so this isolates the mTLS checks. The client files are the ones
issued for the test.

```bash
B=https://<link address>:18481
C="--cacert /etc/apiary/backend-tls/client-ca.crt"
curl -s -o /dev/null -w '%{http_code}\n' $C --cert client.crt --key client.key $B/healthz   # 200
curl -s -o /dev/null -w '%{http_code}\n' $C $B/healthz                                       # 000: certificate required
curl -s -o /dev/null -w '%{http_code}\n' $C --cert other-ca.crt --key other-ca.key $B/healthz # 000: unknown CA
curl -s -o /dev/null -w '%{http_code}\n' $C --cert expired.crt --key expired.key $B/healthz   # 000: expired
curl -s --resolve wrong.example:18481:<link address> $C --cert client.crt --key client.key https://wrong.example:18481/healthz  # rc 60: name mismatch
```

- **Unlisted hosts:** from a host that is not in the peers file, the port
  must time out, and the guard logs `apiary-backend-tls:`.
- **Logs:** check that `docker service logs backend-api_api` holds only
  fingerprints and reasons, and no PEM blocks or tokens.
