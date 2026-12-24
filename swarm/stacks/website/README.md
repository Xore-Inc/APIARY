# website (#5167)

The project's front page at `apiary.<domain>`: one container with plain files,
pinned to the edge node beside Traefik. The page, its image and its checks are
in Xore-Inc/apiary-website (private).

## A new version

1. Merge in apiary-website. The summary of the run on `main` shows the pin
   (`ghcr.io/xore-inc/apiary-website:sha-<commit>@sha256:...`).
2. Put it into `stack.yml` here, in a pull request.
3. After the merge: `ops/swarm/stackctl.py deploy website`.

Browsers and the delivery network ask for the page itself on every visit and
keep only files named after their content, so nothing has to be purged.

## Check

From outside, with a clone of apiary-website:

```bash
SITE_URL=https://apiary.<domain>/ bun test test/page.test.ts
```

## Way back

`ops/swarm/stackctl.py rollback website` for the version before. To take the
page offline, remove the router `website` from the live `dynamic.yml` (written
in place, `../vps-traefik/README.md`): the name then belongs to the decoys'
catch-all again, as before.
