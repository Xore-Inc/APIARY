## Summary

<!-- What changed and why. Link the evidence, not just the conclusion. -->

## Issues

<!-- `Closes #N` only if merging finishes it (it only fires on merge into main);
     `Refs #N` for partial work or anything that still needs a deploy/verification. -->

## Merge checklist

- [ ] The PR's checks are green on the commit that merges, and **Main is green** (or this PR fixes `main`, label `fixes-main`).
- [ ] Every review thread, PR comment and code-scanning alert is answered and resolved.

## Security impact

- [ ] No real credentials, private addresses, payloads, PCAPs, keys, or `.env` files were added.
- [ ] Sandbox/network-isolation implications were reviewed.
- [ ] Publicly exposed ports and routes are unchanged, or documented below.

## Validation

<!-- Commands actually run and their result (paste the line that matters),
     tests added or changed, and live checks on deployed data if any. -->

**Not validated:** <!-- what was not run or not checked, and why; "nothing" is a valid answer -->

## Rollout

<!-- Deploy/sync steps needed after merge (merging does not deploy), or "none". -->
