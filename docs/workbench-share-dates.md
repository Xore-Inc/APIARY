# Workbench share dates (#4402)

The run writer omits unset dates in Elasticsearch and keeps the dashboard's
string fields. Missing, null and empty revocations mean unrevoked. Expiration
still applies. Every nonempty revocation denies access, including whitespace.
Elasticsearch keeps malformed dates in `_source` and lists the rejected field
in `_ignored`. Never grant access based on a date query or a missing indexed
value. Use the share record and the backend liveness check.

The access index holds the lockout state, counts and log separately. Unset
`locked_at` and `last_access_at` are omitted. Populated values and `entries.at`
are dates. No code hash or log entry belongs in a migration report.

## Rehearsal

From the repository root run the following command on a Docker host.

```sh
TEST_SHARE_DATES_DOCKER=1 python3 -m pytest scripts/tests/test_workbench_share_dates.py
```

The test creates a disposable cluster, takes a snapshot, exercises a late
revocation, checks rejection of a stale copy, repeats the copy, switches both
names together and verifies reads and writes through the aliases.

## Existing concrete v1 indices

Use a maintenance window. The host command reads the admin curl configuration
through the same local Docker transport as `scripts/es-field-inventory.py`.
The two v1 names must be concrete indices. On a new cluster only the updated
templates and backend are needed.

1. Deploy the compatible backend to **all** readers and writers first. Check
   that a legacy run opens and a revoked link stays denied. Install both
   templates from `arcane/home/honeypot-init/analysis/elasticsearch-setup.sh`.
   Confirm the snapshot repository is available, restore-tested and has room
   for both indices. Reserve space for two additional index copies.
2. Pause workbench traffic including opens and revocations, stop writers
   including retention and reconciliation, and drain in-flight requests.
   Keep the maintenance gate closed until verification finishes. Add a write
   block with `PUT /dashboard-workbench-runs-v1,dashboard-run-share-access-v1/_block/write`.
   Confirm both indices acknowledged the block. This drains writes accepted
   just before maintenance. Avoid retrying old CAS requests against new indices.
3. Pick a fresh lowercase tag. The example uses an existing repository.
   The first invocation requires both blocks, waits for a successful snapshot
   named `pre-share-dates-dec17a`, precreates destinations with the installed
   mappings and settings, copies with create-only writes, then blocks the
   destinations. The second invocation verifies again without making a copy.

   ```sh
   python3 -I scripts/workbench-share-dates.py --repository honeypot-fs --tag dec17a --stage
   python3 -I scripts/workbench-share-dates.py --repository honeypot-fs --tag dec17a
   ```

   Each check compares document IDs, normalized whole-document hashes and
   individual link decisions at one fixed clock. Investigate quarantined
   documents with a term query on `_ignored` for `shares.revoked_at`, restricting
   output to authorized operators. Do not clear malformed values. If a block
   lapsed, a writer returned or any comparison failed, **abort the switch**.
   Restore the blocks and repeat with a fresh snapshot and tag.
4. Verify the snapshot and comparisons before executing this destructive
   operation. It removes both original concrete indices and assigns their names
   to the checked replacements in one cluster-state update. Substitute the
   actual tag throughout. Check for action errors and confirm both aliases
   resolve to exactly the expected write indices before proceeding.

   ```json
   {
     "actions": [
       {"remove_index": {"index": "dashboard-workbench-runs-v1"}},
       {"add": {"alias": "dashboard-workbench-runs-v1", "index": "dashboard-workbench-runs-v1-dates-dec17a", "is_write_index": true}},
       {"remove_index": {"index": "dashboard-run-share-access-v1"}},
       {"add": {"alias": "dashboard-run-share-access-v1", "index": "dashboard-run-share-access-v1-dates-dec17a", "is_write_index": true}}
     ]
   }
   ```

   Submit the body to `POST /_aliases`. Remove the blocks through
   `PUT /dashboard-workbench-runs-v1,dashboard-run-share-access-v1/_settings`
   with `{"index.blocks.write":false}`. Check a new link, expiry, revocation
   and a logged open before resuming the workers and reopening traffic.

## Recovery

Before the switch, leave the original indices authoritative. Remove their
write blocks and resume only once their mappings and access checks pass.
Keep unverified copies isolated.

After a switch keep the compatible readers. If any writes have resumed,
pause traffic again, drain and block both current write indices, then snapshot
them. A pre-switch restore alone can resurrect revoked or deleted links and
lose lockouts. Restore the earlier snapshot under **unused** names for its
mappings. Create empty recovery indices with those mappings and copy the
entire current fenced data set into them, including access records. Compare
whole documents and per-link decisions at the same instant before moving both
aliases together. If current data cannot be reconciled, keep share access
disabled until the revocations and lockouts have been recovered.
