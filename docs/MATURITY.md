# Component maturity

[← back to README](../README.md)

The labels in the README's piece table. A label states what a component is meant
for. It is not a health statement: a `supported` component with a failing check
is still broken, and must not get new exposure until the check passes.

| Label | May it be internet-exposed? | Is it backed up? | Is it on the deploy path? | Who maintains it? |
|---|---|---|---|---|
| `supported` | Yes, where it is a sensor or an authenticated UI behind the VPS | Rebuildable from this repository plus the essentials archive. Captured data is not backed up | Yes | The repository owner |
| `experimental` | Only behind its guard (the model broker) or not at all | As `supported` | Yes | The repository owner; model output and scores are unverified leads |
| `rollback-only` | No | No | No: kept under the `legacy` Compose profile | Nobody; removed once the replacement has proved itself |
| `research-only` | No | No | No: started by hand | Nobody; may stop working between uses |

Components that no longer exist have no label: the `unsloth` training stack (#3092) was removed in #4072 (2026-12-05), and its sync and gateway went with it (see [ARCANE-GIT-SYNC.md](ARCANE-GIT-SYNC.md)). The Compose copies of the Python and Go workers, kept for rollback while the backend's worker loops and the analysis stacks replaced them, are gone too (#4006, #5115): no component is labelled `rollback-only` today.

"Backed up" means what [BACKUP-ESSENTIALS.md](BACKUP-ESSENTIALS.md) covers:
secrets, keys, the identity database and operator-authored documents. Events,
sensor logs, packet captures, malware samples and model weights are left out on
purpose, so no component keeps its captured data through a disk loss.
