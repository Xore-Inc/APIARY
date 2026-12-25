# Admin UIs on the LAN

Arcane, the Keycloak admin console and Keycloak's `master` realm have no public
route. They publish on the homeserver's WireGuard address, which a LAN machine
has no route to. This opens them to LAN browsers:

```bash
sudo ops/lan-access/install.sh LAN_ADDR LAN_NET [SOURCE...]
# e.g. 192.0.2.10 192.0.2.0/24 198.51.100.7/32
```

| | Address |
|---|---|
| Arcane | `http://LAN_ADDR:3552` |
| Keycloak admin console | `http://LAN_ADDR:18090/admin/master/console/` |

A systemd socket listens on the LAN address and forwards to the WireGuard one. It
takes connections from `LAN_NET`, the WireGuard net and each `SOURCE` only
(`IPAddressAllow=` and a firewalld rule per source and port). Use `SOURCE` for a
machine in another routed net, as a `/32` where possible, and name all of them on
every run. A router between the two nets has to pass the ports as well. Do
not publish these ports on the LAN address with Docker instead: Docker does not
filter by source.

Each service has to know the address people use:

- Arcane: `ARCANE_URL` in its `.env`, then `provision-arcane-oidc-secret.sh`, which
  gives the address to the `arcane` client and recreates Arcane.
- Keycloak: `KEYCLOAK_MASTER_URL` in its `.env`, then `provision-master-realm.sh`.

Check from a LAN machine: both addresses answer.

## HTTPS

`apiary-admin-tls.service` puts Traefik in front of both, with one publicly trusted
wildcard certificate that it renews by itself (DNS-01 through Cloudflare):

| | Address |
|---|---|
| Arcane | `https://arcane.DOMAIN:9443` |
| Keycloak admin console | `https://keycloak.DOMAIN:9443/admin/master/console/` |

`DOMAIN` is an internal name below our public zone, for example `int.example.org`.

1. In the LAN's own DNS, make a zone `DOMAIN` with the two names pointing at
   `LAN_ADDR`. Never put them in the public zone: the only public trace is the
   certificate for `*.DOMAIN`.
2. On the homeserver, as root and with mode 0600: `/etc/apiary/admin-tls.env` with
   `ADMIN_TLS_DOMAIN=DOMAIN`, and `/etc/apiary/cloudflare-acme-token` with a token
   that may edit that zone's DNS. The essentials backup holds both.
3. `sudo ops/lan-access/install-admin-tls.sh`, then `install.sh` as above. It opens
   port 9443 on the LAN and the WireGuard address for the same sources.
4. Give both services their new address (the list above) and sign in once at each.
5. Add `ADMIN_TLS_REDIRECT=yes` to `/etc/apiary/admin-tls.env` and run `install.sh`
   again: the two plain LAN addresses now redirect. Scripts and agents keep the
   WireGuard addresses without TLS.

`apiary-admin-tls-check.timer` opens an alarm issue when the certificate has less than
20 days left or a page does not answer. A browser with its own encrypted DNS does not
know the names; switch that off for `DOMAIN`.

Way back: remove `ADMIN_TLS_REDIRECT`, run `install.sh`, and set the plain addresses in
both services again.

## The certificate of the DNS token names

DNS tokens have names like `<token>.t.DOMAIN`. For HTTPS on them the VPS needs a
certificate for `*.t.DOMAIN`, and only a DNS challenge gives a wildcard. The DNS
credential must not be on the VPS, so this host's Traefik gets and renews the
certificate, and `apiary-token-tls.timer` copies it and its key to
`/root/vps/secrets/token-edge/` on the VPS (0600, over root's own SSH access).

The token zone is answered by the token server, not by Cloudflare. It answers
`_acme-challenge.t.DOMAIN` with a CNAME to `_acme-challenge.t-acme.DOMAIN`, and
Traefik writes the challenge there.

Switch it on with `TOKEN_TLS_ZONE=t.DOMAIN` in `/etc/apiary/admin-tls.env` and
`install-admin-tls.sh`. The timer also checks what the VPS serves, and a failure
opens an alarm issue.
