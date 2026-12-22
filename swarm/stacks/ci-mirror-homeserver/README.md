# ci-mirror-homeserver, ci-mirror-precision: the CI pull-through cache

Part of epic #3587. The two stacks replace the systemd unit
`ci-registry-mirror.service` (#2819) on the two CI runner hosts. This page
covers both; the stack files differ only in the node they are pinned to and in
the overlay subnet.

| Stack | Node | Address BuildKit uses |
|---|---|---|
| `ci-mirror-homeserver` | supermicro | `172.16.0.1:15555` (docker0 gateway) |
| `ci-mirror-precision` | precision | `172.16.0.1:15555` (dummy interface `ci-mirror0`, #3664) |

- CI finds the mirror through the repo variable `CI_REGISTRY_MIRROR`
  (`172.16.0.1:15555`). `containers.yml` probes `/v2/` on the executor and
  leaves the mirror out if it does not answer, so a stopped mirror slows CI
  down but never fails it.
- Port 15555, not the old 5555: multipot uses 5555.
- **Reachability.** A swarm port binds every address of the node. 15555 is on
  the host guard's builder-only list
  (`ops/firewall/hosts/<host>-swarm-builder-ports.txt`): a container on
  `docker0` may open it at 172.16.0.1, and so may host processes. The LAN, the
  tunnels, other bridges, swarm tasks and IPv6 are dropped. **Install the guard
  before the stack** ([runbook](../../../ops/swarm/README.md#sensor-and-edge-stacks-what-replaces-per-service-hardening-3593-3595)).
- **Secrets.** `ci-mirror_hub_username_v1` and `ci-mirror_hub_token_v1`, a
  Docker Hub account with a public read-only token, shared by both stacks.
- **Empty blobs (#4497).** `ci-mirror-watch.timer` on each host reads the
  task's access log every 3 minutes and stops the task when the mirror serves
  a blob with an empty body. Swarm then starts a fresh one; the cache stays.

## Deploy

```sh
ops/swarm/stackctl.py secret create ci-mirror_hub_username_v1 < file
ops/swarm/stackctl.py secret create ci-mirror_hub_token_v1 < file
ops/swarm/stackctl.py ensure ci-mirror-homeserver ci-mirror-precision
```

The watch, on each host:

```sh
sudo install -D -m 0755 scripts/github-ci-runner/registry-mirror-watch.sh /usr/local/libexec/apiary-ci/registry-mirror-watch.sh
sudo install -m 0644 scripts/github-ci-runner/ci-mirror-watch.service scripts/github-ci-runner/ci-mirror-watch.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now ci-mirror-watch.timer
```

## Rollback

The old unit is stopped and disabled on both hosts, with its env file and its
cache `/var/ci-registry-mirror` in place (listed on #3956).

1. `sudo systemctl enable --now ci-registry-mirror.service ci-registry-mirror-watch.timer` on both hosts.
2. Set the repo variable `CI_REGISTRY_MIRROR` back to `172.16.0.1:5555`.
