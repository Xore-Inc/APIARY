# Signing in to the public server

There are two ways in, and each must keep working without the other:

| Way | From | Use it |
|---|---|---|
| Direct | The admin workstation | Normally |
| Through the home server | The home server, over the tunnel | When the direct way fails |

Each way has its own key. Changing one doesn't change the other. No script writes to `/root/.ssh/authorized_keys` on the public server: you add and remove keys by hand. Keep the list of keys and their owners in your private runbook, not in this repository. Remove a key that has no known owner.

## Check both ways

```bash
ssh vps hostname
ssh homeserver "sudo ssh -p <admin-port> -i <key> root@<tunnel-address> hostname"
```

Both must print the public server's name, without asking for a passphrase.

## If the direct way fails

1. See which key your computer offers: `ssh -vvv vps hostname 2>&1 | grep -i offering`.
2. On the public server, compare it with the allowed keys: `ssh-keygen -lf /root/.ssh/authorized_keys`.
3. Check that the admin service listens where you expect it: `sshd -T | grep '^port'`.

The admin service must not listen on port 22. That port belongs to the SSH decoy, and the port relay can't start if something else holds it:

```bash
ss -ltnp | grep ':22 '    # must show portbridge
```

## After a reinstall

A new system starts with an empty list of keys, and its admin service listens on port 22 again.

1. Add the workstation's public key first. Without it, nobody can get in if the home server is being rebuilt too.
2. Move the admin service to its own port.
3. Add the home server's public key.
4. Check both ways as shown above.

When you rotate a key, add the new one, check it, and only then remove the old one.
