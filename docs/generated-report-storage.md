# Generated report storage (#4690)

Keep the existing single-document layout. Check the exact 24 MiB serialized
limit using the escaped metadata with an empty payload and the padded base64
length. Move the encoded string into the document. This preserves report IDs,
scheduled create conflicts, the authenticated download route and the existing
100-report retention policy. The report owns its bytes and deletion remains
one operation. No backfill or new credentials are needed.

## Reproduce

From `arcane/home/honeypot-dashboard/backend-service` on Linux with GNU time,
Docker, Python 3.10+ and requests installed, run the following commands.

```bash
cargo build --locked --example report_rss
for run in 1 2 3; do
  for mode in legacy inline split; do
    /usr/bin/time -f "$mode %M KiB" "${CARGO_TARGET_DIR:-target}/debug/examples/report_rss" "$mode"
  done
done
python3 examples/report_storage.py
```

The Rust example isolates save allocations through request serialization
in fresh processes. It excludes rendering, HTTP, other worker tasks and
the service baseline. Median peak RSS for a 12 MiB input was 63,520 KiB
before, 34,808 KiB with the inline change and 34,724 KiB with a separate
payload. The new inline path saves about 45% in this model.

The disposable ES 9.5.7 node uses a 1,280 MiB heap and default indexing
pressure limits. At 768 MiB the first write hit HTTP 429 (about 80 MiB of
coordinating and primary operations against a 76.8 MiB limit). The application
cap alone cannot guarantee acceptance. No independent backed-up report
artifact store was identified in the service configuration.

Four deterministic high-entropy 12 MiB byte streams stand in for compressed
PDFs. Each layout uses the same IDs and binary mapping. After refresh and
flush, the test snapshots each layout in its own repository and restores
under new names. The split totals include both indices. Timings below are
from one local run. List and download figures are medians of nine warm
requests with the search request cache disabled.

| Measure | Inline | Separate payload |
| --- | ---: | ---: |
| Primary store bytes | 67,411,777 | 67,441,671 |
| Snapshot directory bytes | 67,418,791 | 67,454,311 |
| Restore ms (single sample) | 3,002 | 2,364 |
| Retention search ES took ms | 43 | 1 |
| Local download ms | 710 | 740 |

Download includes Python HTTP, JSON, base64 decoding, length verification
and, for split documents, SHA-256 verification. It excludes authentication
and browser transfer. The restore timings include local filesystem effects
and do not establish a speed advantage. Separate metadata makes listing
cheaper. It adds a second read, gives no storage savings and complicates
recovery. Revisit only if production retention latency warrants it.

## Recovery experiment

The prototype runs only inside the fixture. The payload index uses immutable
create by report ID with default request translog durability. Publish metadata
only after successful payload acknowledgement. A split read requires both
the digest and length to match. Legacy reads retain inline bytes. Reports
with identical contents own separate copies, so deleting one cannot remove
another report's data.

Remove metadata first. With writers paused, sweep payloads by stable ID in
pages of two (at most five pages in this fixture). Check the current metadata
by ID before deletion. This covers a crash before metadata publication and
a crash after metadata removal. A live implementation would need a persisted
cursor and coordination with publishers before enabling garbage collection.

Restore both indices from the same quiescent snapshot, verify all references
before switching readers and retain the prior index. The test mixes inline
and split rows, rehydrates each verified payload under its original ID,
compares the entire document to the legacy snapshot and reads it back through
the inline path. Production rollback of the size check alone needs only the
previous binary.
