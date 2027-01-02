# Deploying the Rust backend (since #3592, 2026-12-21)

The backend API (`backend-api` stack: `api` and `mounted`) and the backend
workers (`backend-workers` stack: `worker`, `importer`, `enrichment`,
`payload-inventory`, `cowrie-download-readable`, `services-adapter`) are swarm
stacks pinned to the homeserver. They all run CI-built images from GHCR, pinned
by digest in git. There is no local build and no `apiary-backend:latest` any
more.

## The chain

1. **Merge to `main` of [apiary-backend](https://github.com/Xore-Inc/apiary-backend).**
   That repository builds, tests and publishes both images, as
   `ghcr.io/xore-inc/honeypot-backend-service:sha-<commit>` and
   `honeypot-services-adapter:sha-<commit>`. It builds an image only when its
   sources changed.
2. **Pin the digest there.** CI pushes a branch `bump/images-<run>` with the new
   digests in all stack files. `tools/bump-pr.sh Xore-Inc/apiary-backend` in
   apiary-build opens the pull request; the tests refuse different builds for the
   API and the workers. Releases are batched (no release per fix).
3. **Raise the pin here** only when ports, subnets or stack names changed, or when a
   check in this repository should read the newer files:
   `scripts/apiary_modules.py update apiary-backend` ([MODULES.md](MODULES.md)).
4. **Deploy after the merge**, API first, then the workers:

   ```bash
   ops/swarm/stackctl.py deploy backend-api
   ops/swarm/stackctl.py deploy backend-workers
   ```

   Each waits until every service update is `completed`, was rolled back by
   swarm (exit 3: the previous spec runs again; fix or revert the commit), or
   failed. Updates are `stop-first`: one writer per audit file, index and
   spool, so each service is briefly down while its task is replaced.
5. **Verify the running code, not the machinery.**
   - `docker service inspect backend-api_api --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}'`
     shows the new digest, and the task was created after the merge.
   - `/livez` reports the commit the image was built from as `revision`
     (#3315), and the boot log line carries it too: the apiary-backend commit
     that was merged, or an earlier one when the merge did not touch the backend.
   - `/readyz` and `/healthz` answer 200 on `backend-service:8081` from
     `backend-api_bff`. The dashboard's `/readyz` and `/healthz` answer 200
     and `/` answers 307 on `10.8.0.2:19092`.
   - For worker changes, query the index the changed loop writes, on
     documents indexed after the deploy.

## The dashboard (since #3592 group 6)

The dashboard (Xore-Inc/apiary-dashboard) is the `dashboard` stack, pinned to
the homeserver like the backend. Its image comes from the dashboard repo's own
release workflow, and the digest is pinned in
`swarm/stacks/dashboard/stack.yml` here, not in the `apiary-dashboard`
project's `.env` any more.

1. **Release in the dashboard repo** (batched, not per fix): the annotated tag
   `vX.Y.Z` builds and pushes `ghcr.io/xore-inc/apiary-dashboard:vX.Y.Z`.
   Interim deploys may use a `sha-` build the same way.
2. **Read the digest:** `docker buildx imagetools inspect
   ghcr.io/xore-inc/apiary-dashboard:vX.Y.Z --format '{{.Manifest.Digest}}'`.
3. **Re-pin in a PR** here: `image: ghcr.io/xore-inc/apiary-dashboard:vX.Y.Z@sha256:…`.
4. **Deploy after the merge:** `ops/swarm/stackctl.py deploy dashboard`. The
   update is `stop-first` (19092 is a host-mode port on one node), so the
   dashboard is down for the few seconds the task takes to start. Sessions
   live in the `dashboard-sessions` stack and survive the redeploy.
5. **Verify:** the task runs the new digest and was created after the merge;
   `/readyz` and `/healthz` answer 200 and `/` answers 307 on
   `10.8.0.2:19092`; the public `/healthz` answers 200; the Playwright checks.

The `apiary-dashboard` Arcane project holds only the stopped `legacy`
rollback copies (`hp-apiary-dashboard` and its session relay). Do not
redeploy it.

## What it replaces

Until 2026-12-21 the API was a local build: sync `honeypot-dashboard` first
(its directory held the Rust source), build and redeploy
`honeypot-dashboard-backend` (the only project that built
`apiary-backend:latest`), then redeploy `honeypot-dashboard`. The workers ran
the GHCR image pinned in `honeypot-backend-workers/.env`. Those three Arcane
projects run nothing any more. Do not build or redeploy them.

## Rollback

`stackctl` records every deployment ([ops/swarm/README.md](../ops/swarm/README.md)), and a
rollback puts a recorded version back whole: stack file, configs and image digests.

```bash
ops/swarm/stackctl.py history backend-api            # what was deployed, when and by whom
ops/swarm/stackctl.py rollback backend-api --dry-run # where it would go
ops/swarm/stackctl.py rollback backend-api
ops/swarm/stackctl.py rollback backend-workers
```

It needs no commit and no GitHub, as long as the commit is in this machine's clone. It changes
nothing when a config or secret of the old version is gone, and says which. `--to N` goes to
an older record. For a version from before the records, put its digest into the stack
files of apiary-backend in a PR and deploy both stacks after the merge.

A single service goes back with `-s backend-workers_worker`, to the one earlier version the
swarm keeps of it. A second deploy or a restart uses that up; the command then says so.

Then revert the re-pin commit on `main`: until that is merged, the next `deploy` or sync
applies the new digest again.

Going forward again is a normal `ops/swarm/stackctl.py deploy <stack>`. The
API and the workers have to run the same backend build, so roll both stacks
back unless the fault is in `services-adapter` alone. The same commands work
for every other stack, Filebeat (`elk`) included.

The swarm's own way back (`-s`) was last proven on 2026-12-22 with `canary`: one image version back and forth again
with `stackctl rollback`, 45 seconds, both replicas up the whole time.
