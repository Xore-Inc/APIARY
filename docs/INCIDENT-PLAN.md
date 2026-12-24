# Incident plan

[← back to README](../README.md)

For anything that looks like somebody else on one of our hosts, in the sign-in
service, in a repository or in a backup. Attackers inside the decoys are normal
operation and not an incident, unless something leaves a decoy.

**Who decides:** the owner of the platform (Xore). When he can't be reached,
whoever notices may isolate a host (step 2) and nothing beyond that.

**Whom to tell:** the owner first, by a direct message, never in a public issue.
Then, when it applies: the provider of the public server, GitHub support, the
people whose accounts are affected. If personal data of others is affected, the
data protection authority within 72 hours; the owner does that.

**Where it is written down:** a private security advisory in the repository
(Security › Advisories › New draft). No addresses, names or findings in an issue,
a pull request or a commit.

## Steps

1. **Note** the time, the host, what you saw and how. Change nothing yet and do
   not restart: memory and open connections are evidence.
2. **Isolate** when it is still going on. Public server: close the tunnel on the
   homeserver (`wg set`, remove the peer), so it can't reach the inner hosts.
   Inner host: take it off the network, leave it running.
3. **Keep evidence** in a private folder, not on the affected host: `last`,
   `journalctl` and the audit log since the day before, `ss -tnp`, `ps auxf`, the
   findings of `apiary-host-guard show`, the image digests of the running
   services.
4. **Lock out:** remove unknown keys and sessions, then replace what the host
   could read: SSH keys, service identities, tokens, tunnel keys, the sign-in
   service's client secrets. Assume it was read.
5. **Rebuild** instead of cleaning: reinstall the host and restore from the last
   backup before the incident ([`BACKUP-ESSENTIALS.md`](BACKUP-ESSENTIALS.md),
   [`RECOVERY.md`](RECOVERY.md)).
6. **Check** before it goes back: file integrity baseline, sign-ins, services,
   sensors writing again.
7. **Close:** in the advisory, what happened, how it was noticed, what was lost,
   and what changes. Each change becomes an issue in neutral words.

Go through this page once a year and after every incident.
