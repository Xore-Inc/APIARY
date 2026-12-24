# SSH on our hosts

One policy for every host, written by a script, with addresses and accounts in a
private file.

| File | Does |
|---|---|
| `apply-ssh-policy.sh` | writes `/etc/ssh/sshd_config.d/00-apiary-policy.conf` and arms an automatic way back |
| `install-guard.sh` | fail2ban for the port sshd listens on; on a public port also a connection limit and the watch for unexpected sign-ins |
| `apiary-ssh-guard` | knows our own addresses, also after the home connection got a new one |
| `hosts/ssh-policy.env.example` | the settings; the real file is `/etc/apiary/ssh-policy.env` (0600) |

Keys only, root never with a password, no X11 or agent forwarding, port
forwarding for named accounts only. One account may also use its password from
one range (`PASSWORD_USER`, `PASSWORD_FROM`).

## Change the policy of a host

```bash
sudo install -m 0600 my-host.env /etc/apiary/ssh-policy.env
sudo ops/ssh/apply-ssh-policy.sh render      # look first
sudo ops/ssh/apply-ssh-policy.sh apply 15    # the old state returns after 15 minutes
# keep this session open; test a NEW connection for every key path
sudo /usr/local/libexec/apiary-ssh-policy confirm
sudo ops/ssh/install-guard.sh
```

Without `confirm` the host goes back by itself. By hand: `apiary-ssh-policy
rollback`, or remove the file and `systemctl reload sshd`.

## Lift a ban

```bash
sudo fail2ban-client status sshd
sudo fail2ban-client set sshd unbanip ADDRESS     # everything: unban --all
sudo faillock --user NAME --reset                 # the account's own pause
```

On an inner host a ban is a short pause that does not grow. On a public port the
bans grow, and our own addresses are never banned: those in `TRUSTED` and the
current endpoint of every tunnel peer. The way back in, whatever happens to the
public address, is the tunnel.

fail2ban and the connection limit have nftables tables of their own on the input
hook. firewalld and Docker keep their rules, nothing is reloaded, and other ports
are not affected.

## Unexpected sign-in

`apiary-ssh-signins.service` fails and stays failed when a key signs in from a
place it is not expected from (`SIGNIN_KEYS`, `SIGNIN_KEYS_ANYWHERE`), and the
alarm opens an issue. The details stay on the host:

```bash
sudo cat /var/lib/apiary-ssh-guard/signins.json
sudo apiary-ssh-guard ack      # in /usr/local/libexec; after looking at them
```

If it was none of us: [`docs/INCIDENT-PLAN.md`](../../docs/INCIDENT-PLAN.md).
