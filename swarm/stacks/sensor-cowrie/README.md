# sensor-cowrie (#3593, phase 6)

> `stack.yml` is generated from `addons/cowrie/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The decoy `hp-cowrie` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host ports 19022/tcp (SSH, container 2222) and 19023/tcp (Telnet, container 2223) in `mode: host`.
The image is the GHCR build of `arcane/home/honeypot-cowrie/cowrie`, pinned by digest from the
`image-digests` manifest of Containers run 42486586288 (`main` 55615661).

Privilege gate (#3593 audit, 2026-11-08): the image keeps Debian's stock
setuid/setgid tools (`su`, `passwd`, `mount`, `chfn`, ...) and has no file
capability (`getcap -r` on the exported image). The running service never
execs them: the service runs with
`no-new-privileges`, which makes them inert, and works. The stack sets
`security_opt: [no-new-privileges:true]` per service (Arcane's stack deploy
carries it into the service spec), with `cap_drop: ALL`, `read_only` and the
image's non-root user.

`cowrie.cfg` and `userdb.txt` come from the image (byte-identical to the
repository files). The DMI identity files are
swarm configs: `configs/dmi_*` are copies of
`arcane/home/honeypot-cowrie/cowrie/fakefs/sys/class/dmi/id/*`; when those
change, update the copies and bump the `_vN` names. `hp-honeyfs-implant`
(its own stack) writes the shared honeyfs and marker
paths; an implant marker fails the healthcheck and swarm replaces the task,
which re-merges honeyfs on start (the job autoheal did under Compose).

Logins: `auth_class = AccountList` accepts one password per account from
`/opt/stacks/apiary/logs/cowrie/lib-cowrie/accounts.txt` (`user:password` lines, mode 0600, uid
2000). A missing file is generated once at random; an edit applies to the next login without a
restart. The file is private to the installation, never commit it.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
