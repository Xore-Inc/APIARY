# Deploying the Rust backend (since #3592, 2026-12-21)

The backend API (`backend-api` stack: `api` and `mounted`) and the backend
workers (`backend-workers` stack: `worker`, `importer`, `enrichment`,
`payload-inventory`, `cowrie-download-readable`, `services-adapter`) are swarm
stacks pinned to the homeserver. They all run CI-built images from GHCR, pinned
by digest in git. There is no local build and no `apiary-backend:latest` any
more.

## The chain

1. **Merge to `main`.** `.github/workflows/containers.yml` publishes
   `ghcr.io/xore-inc/honeypot-backend-service:sha-<short>` (and
   `honeypot-services-adapter:sha-<short>`) for every main commit. It builds an
   image only when its sources changed; otherwise the new tag points at the
   digest that was there before, and there is nothing to deploy.
2. **Read the digest.** Take it from the table in the summary of that Containers
   run (job `Image digest manifest`), or from its artifact:
   `gh run download <run-id> -n image-digests`, then
   `jq -r '.images["backend-service"].digest' image-digests.json`.
   With GHCR credentials, `docker buildx imagetools inspect
   ghcr.io/xore-inc/honeypot-backend-service:sha-<short> --format
   '{{.Manifest.Digest}}'` gives the same value.
3. **Re-pin in a PR.** Replace the digest in **both**
   `swarm/stacks/backend-api/stack.yml` and
   `swarm/stacks/backend-workers/stack.yml`; the adapter digest only when the
   adapter changed. `scripts/tests/test_3592_worker_stacks.py` fails when the
   API and the workers would run different backend builds. Interim deploys
   use the `sha-` build of the merged commit; releases are batched
   (no release per fix).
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
     (#3315), and the boot log line carries it too. That is `source_commit` in
     the digest manifest: the merged commit, or an earlier one when the merge
     did not touch the backend.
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

The way back is the previous image digest. The Compose copies of the backend,
the workers and Filebeat are gone (#5006): they could no longer reach
Elasticsearch and held an old service credential.

1. **Fast, no commit:** swarm keeps the spec from before the last update.
   Check that it holds the digest you want. A second deploy of the stack, a
   restart from the services page or `docker service update --force` also
   counts as an update, for every service it touches, and leaves the same
   digest in both; then only step 2 goes back:

   ```bash
   # on the homeserver
   docker service inspect backend-workers_worker --format \
     '{{.Spec.TaskTemplate.ContainerSpec.Image}} <- {{with .PreviousSpec}}{{.TaskTemplate.ContainerSpec.Image}}{{end}}'
   # on the workstation, one service or (without -s) the whole stack
   ops/swarm/stackctl.py rollback backend-workers -s backend-workers_worker
   ```

   Then revert the re-pin commit on `main`: until that is merged, the next
   `deploy` or sync applies the new digest again.
2. **Any older digest:** put it into `swarm/stacks/backend-api/stack.yml` and
   `swarm/stacks/backend-workers/stack.yml` in a PR (the digests are in the
   files' git history, and GHCR keeps the images), then `stackctl deploy` both
   stacks after the merge.

Going forward again is a normal `ops/swarm/stackctl.py deploy <stack>`. The
API and the workers have to run the same backend build, so roll both stacks
back unless the fault is in `services-adapter` alone. The same two steps work
for every other stack, Filebeat (`elk`) included.

Last proven on 2026-12-22 with `canary`: one image version back and forth again
with `stackctl rollback`, 45 seconds, both replicas up the whole time.
