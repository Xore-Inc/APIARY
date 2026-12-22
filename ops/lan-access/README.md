# Admin UIs on the LAN

Arcane, the Keycloak admin console and Keycloak's `master` realm have no public
route. They publish on the homeserver's WireGuard address, which a LAN machine
has no route to. This opens them to LAN browsers:

```bash
sudo ops/lan-access/install.sh LAN_ADDR LAN_NET     # e.g. 192.0.2.10 192.0.2.0/24
```

| | Address |
|---|---|
| Arcane | `http://LAN_ADDR:3552` |
| Keycloak admin console | `http://LAN_ADDR:18090/admin/master/console/` |

A systemd socket listens on the LAN address and forwards to the WireGuard one. It
takes connections from `LAN_NET` and the WireGuard net only (`IPAddressAllow=`). Do
not publish these ports on the LAN address with Docker instead: Docker does not
filter by source.

Each service has to know the address people use:

- Arcane: `ARCANE_URL` in its `.env`, then `provision-arcane-oidc-secret.sh`, which
  gives the address to the `arcane` client and recreates Arcane.
- Keycloak: `KEYCLOAK_MASTER_URL` in its `.env`, then `provision-master-realm.sh`.

Check from a LAN machine: both addresses answer.
