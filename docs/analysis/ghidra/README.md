# Ghidra analysis host

Static reverse engineering for captured payloads: headless Ghidra behind a REST
service, a host-side worker that drains a spool, and a local language model that
produces a first-pass triage opinion.

Design and phase history live in
[`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (the Ghidra pipeline) and
[`DASHBOARD_INTEGRATION_PLAN.md`](DASHBOARD_INTEGRATION_PLAN.md) (how it reaches
the dashboard). This file is the operator's copy: how to install it, how to
configure it, and how to read what it produces. The AI-triage workflow itself
— local-only enforcement, the context-window pitfall, prompt injection — is
split out into [`AI_TRIAGE.md`](AI_TRIAGE.md) (#142).

## Contents

- [What runs where](#what-runs-where)
- [The statictools sidecar contract](#the-statictools-sidecar-contract)
- [Install](#install)
- [Configuration](#configuration)
- [AI triage](#ai-triage) (moved to [`AI_TRIAGE.md`](AI_TRIAGE.md))
- Embedded payloads and Rev·Deck profiles (#4338 part C): [`embedded-payloads-and-profiles.md`](embedded-payloads-and-profiles.md)
- [Reading the result](#reading-the-result)
- [Operations](#operations)
- [Tests](#tests)

---

## What runs where

```mermaid
flowchart LR
  subgraph dashboardBox["dashboard container (backend-service)"]
    direction TB
    submit["POST /api/v1/ghidra/submit"]
    poll["GET /api/v1/ghidra/{sha}"]
    revdeckSubmit["workbench: select Rev·Deck"]
    revdeckPoll["GET /api/v1/revdeck/{sha}"]
  end

  subgraph hostBox["host (root)"]
    direction TB
    spool[("{sha256}.request<br/>spool marker")]
    pathunit["honeypot-ghidra-worker<br/>.path / .service"]
    worker["ghidra-worker.py"]
    result[("{sha256}_ghidra.json<br/>+ HTML/PDF report")]
    revdeckSpool[("standalone spool (#78)<br/>{sha256}.request")]
    revdeckResult[("{sha256}_revdeck.json")]
    samples[("SAMPLES_DIR, else the raw<br/>capture roots (#1114)")]
  end

  subgraph containers["containers (127.0.0.1 only)"]
    direction TB
    ghidra["ghidra<br/>headless REST :9090"]
    ollama["ollama<br/>local model :11434"]
    statictools["statictools<br/>ssdeep/tlsh/lief/capa/floss :9091"]
    revdeck["revdeck<br/>:5000 (loopback)"]
  end

  submit -->|writes| spool
  spool --> pathunit --> worker
  worker -->|"resolve_sample(): reads"| samples
  worker -->|writes| result
  result --> poll

  revdeckSubmit -->|writes| revdeckSpool
  revdeckSpool --> pathunit
  worker -->|drain_revdeck writes| revdeckResult
  revdeckResult --> revdeckPoll

  worker -->|HTTP| ghidra
  worker -.->|HTTP, optional| ollama
  worker -.->|HTTP, optional| statictools
  worker -.->|HTTP, optional| revdeck
```

The same `.path`/`.service` pair also drains a second, independent spool for
a standalone Rev·Deck request (#78) — one submission path that never touches
the Ghidra REST service at all, distinct from the `revdeck` field the
embedded call above writes onto a full Ghidra analysis. See
[Rev·Deck](#revdeck) further down.

The dashboard never talks to any of the four containers, or to Docker. It
writes a `{sha256}.request` marker into one directory and reads
`{sha256}_ghidra.json` out of another — the same spool pattern the KVM
sandbox already uses. Every container port is reachable on `127.0.0.1` only
(since #4974 through the host guard's loopback list, see
[`swarm/stacks/ghidra`](../../../swarm/stacks/ghidra/README.md)):
between them they hold captured malware and every string, fuzzy hash and
structural fact extracted from it.

**Where the actual sample bytes come from (#1114):** the dashboard never
writes them — only a marker naming the hash, by the same trust-boundary
design as everything else on this page. `resolve_sample()` (in
`ghidra-worker.py`) checks `GHIDRA_SAMPLES_DIR` first, then falls back to
searching the raw capture roots directly (Cowrie's download directory, the
`dionaea-lib` Docker volume's `binaries/`, the `dashboard-state` volume's
`script-payloads/`) — first by exact filename match, then by hashing
candidates, the same two-phase search `sandbox/submit-capture.sh` uses for
the Linux-sandbox flow. Nothing pre-populates `GHIDRA_SAMPLES_DIR` for
Ghidra/Rev-Deck submissions specifically; resolution happens live, on
request, which is why there is no separate population step or spool for it
in the diagram above.

The worker is **stdlib-only Python 3** on purpose. A worker that needs
`pip install` before it can drain a queue is a worker that will be broken after
the next OS upgrade.

### The full request lifecycle

The diagram above is what exists; this is what happens, in order, for one
sample (#145 — the previous version of this diagram showed only which
containers exist, not the request path through them):

```mermaid
sequenceDiagram
  autonumber
  participant Dashboard as dashboard container
  participant Spool as request/results spool
  participant Worker as ghidra-worker.py
  participant Ghidra as ghidra (headless REST)
  participant Static as statictools
  participant Ollama as ollama
  participant Queue as gpu-job-queue + drainer
  participant RevDeck as revdeck (optional)

  Dashboard->>Spool: write {sha256}.request marker
  Spool->>Worker: path unit wakes the worker
  Worker->>Ghidra: POST /analyze (sample bytes)
  Ghidra-->>Worker: job id
  loop poll until done
    Worker->>Ghidra: GET /status/{job}
  end
  Worker->>Ghidra: GET /results/{job}/functions,strings,imports,graph
  Worker->>Static: POST /v1/fuzzy-hash, /v1/lief-parse, /v1/capa, /v1/floss
  Static-->>Worker: data, {"unsupported": reason}, or fail-soft null
  opt GHIDRA_TRIAGE_API_BASE configured and local
    Worker->>Ollama: POST /v1/chat/completions (program_triage, suspicious_behavior)
    Ollama-->>Worker: answer, or discarded if the prompt was truncated
  end
  Worker->>Spool: write {sha256}_ghidra.json + HTML/PDF report
  opt REVDECK_API_BASE configured and local
    Worker->>Queue: enqueue a revdeck job (GPU queue)
    Queue->>RevDeck: the drainer runs it alone: POST /upload, GET /status/{job}, POST /chat (SSE)
    RevDeck-->>Spool: the drainer patches the revdeck fields and re-renders the report
  end
  Dashboard->>Spool: GET /api/v1/ghidra/{sha} reads the result
```

With the GPU queue on (the default) Rev·Deck is never called from inside the
worker: its work is a queued `revdeck` job the drain timer runs one at a time,
and Ghidra triage yields to a busy queue, so the two never fight over the card
(#4078, [the queue](../gpu-queue/README.md)).

Every sidecar call in that diagram is independently fail-soft: a down or
disabled statictools, model, or Rev·Deck leaves its own field null and never
fails the analysis (see [Reading the result](#reading-the-result)).

---

## The statictools sidecar contract

`analysis/ghidra/statictools/` is the worker's only path to ssdeep/tlsh/lief/
capa/floss — see [`server.py`](../../../analysis/ghidra/statictools/server.py)'s own module docstring
for why they're a sidecar and not a host `pip install`. One caller (the
worker), so raw bytes in, JSON out — no multipart:

| Endpoint | Request | 200 response | 422 response |
|---|---|---|---|
| `GET /v1/health` | — | `{"status": "ok"}` | — |
| `POST /v1/fuzzy-hash` | raw sample bytes | `{"ssdeep": ..., "ssdeep_error": ..., "tlsh": ..., "tlsh_error": ...}` (per-algorithm null+error, never a 422) | — |
| `POST /v1/lief-parse` | raw sample bytes | structural metadata (format, entrypoint, sections, ...) | `{"error": "..."}` if lief did not recognise the format |
| `POST /v1/capa` | raw sample bytes | capability/ATT&CK/MBC tags | `{"error": "...", "unsupported": "..."}` if capa's default (vivisect) backend can't handle this architecture/format/OS (#195) |
| `POST /v1/floss` | raw sample bytes | decoded/stack/tight/static strings | `{"error": "...", "unsupported": "..."}` if floss's decoding/stack-string analysis doesn't cover this format — PE and raw shellcode only (#207) |

The worker treats every non-`unsupported` failure (connection refused,
timeout, malformed JSON) identically to the sidecar being switched off: the
corresponding result field is left `null` and the rest of the analysis
proceeds.

---

### Coverage and refresh

Next to `lief`, `fuzzy_hashes`, `capa` and `floss`, a result carries
`static_stages`: for each of them what it established (`findings`, `empty`,
`unsupported`, `transient_failure`, `permanent_failure`, `disabled`), when, and
with which engine and rules (#4667). `static_coverage` sums it up as
`complete`, `partial` or `none`; a result without records has unknown coverage.

A new Static tools request runs only the stages that need it: the engine, its
packages, rules or options changed, or the last try failed (three tries at
most). A reused value keeps its original time. If a refresh fails, the earlier
value stays and the failure is noted beside it. To see what would run, without
running it:

```sh
sudo sh -c 'set -a; . /etc/default/honeypot-ghidra; python3 /opt/honeypot-ghidra/worker/ghidra-worker.py --statictools-plan'
```

Files nested in a sample (`embedded`) are recorded per place they were found,
each with its storage, analysis and search outcome, and `coverage` says whether
anything was left out (#4672). PE files list their embedded Authenticode
signatures with the certificate's SHA-256 and whether the signature still
covers the file; trust, revocation and timestamps are not checked (#4668).

### What Ghidra runs, in order

Every analysis takes the same steps ([`service/`](../../../analysis/ghidra/service), #4631):

1. `enable_analyzers.py` switches on the parameter recovery Ghidra leaves off
   for ELF and large PE files.
2. Ghidra's own analysis. Function ID names library code; the image adds
   uClibc databases for ARM and MIPS to the Visual Studio ones Ghidra brings
   (`fid/build.sh` rebuilds them).
3. `go_symbols.py` names the functions of a Go program from the table Go
   itself writes, because Ghidra refuses Go releases newer than it knows.
4. `export_json.py` writes the evidence. Recognised library code carries
   `library_match` and comes last wherever a limit applies, for decompilation
   and for the language model.
5. `BSimLocal.java` compares the program's own functions with every program
   analysed before (`related_programs` in the result) and then adds it to the
   database in `bsim/` on the `ghidra_projects` volume. Shared functions mean
   shared code, not the same family. Deleting the database only forgets.

`ghidra_analyzers` in the result says which analyzers applied to the program,
which ran and for how long. The statictools `embedded` stage unpacks UPX
without running the sample, also when its markers were overwritten, which is
what the captured MIPS programs do; `unpacking` records it.

The Containers workflow runs these steps once in every new image
(`tests/image_check.py`).

### Upgrading an analyzer

The Containers workflow runs every new `ghidra-statictools` image once, without
a network, on harmless files generated by
[`regression/fixtures.py`](../../../analysis/ghidra/statictools/regression/fixtures.py),
and compares the result with `regression/baseline.json` (#4740). The build
fails when evidence is lost or changed, when "unsupported", "empty", "absent"
and "failed" swap places, when the summary disagrees with the engine output it
was made from, or when an engine takes over three times as long. The report is
in the run's summary, with every package, rule set and signature set that
differs from the baseline.

If the change is intended, review the report, then record a new baseline with
the reason and commit it:

```sh
docker run --rm --network none --read-only --tmpfs /tmp -e HOME=/tmp \
  -v "$PWD/analysis/ghidra/statictools/regression:/regression:ro,z" \
  --entrypoint python3 IMAGE /regression/evidence_check.py \
  --new-baseline "capa 9.5: new registry rules" > /tmp/baseline.json
mv /tmp/baseline.json analysis/ghidra/statictools/regression/baseline.json
```

## Install

```bash
git clone https://github.com/Xore/APIARY.git
sudo APIARY/analysis/ghidra/install-analysis-host.sh
```

Since #4974 the containers are the swarm stack `ghidra`
([`swarm/stacks/ghidra`](../../../swarm/stacks/ghidra/README.md)): ghidra,
statictools, revdeck and the Ollama relay on `127.0.0.1:11434`, images from
GHCR by digest, deployed by Arcane (`ops/swarm/stackctl.py deploy ghidra` from
the admin workstation). The script no longer builds or starts containers. It
checks that the stack answers on its four loopback ports and that the triage
model is in the `llm` stack's Ollama, then installs the worker half:

```bash
analysis/ghidra/install-analysis-host.sh --containers-only   # only the stack check, no root needed
sudo analysis/ghidra/install-analysis-host.sh                # stack check + worker half
```

| Flag | Effect |
|---|---|
| `--containers-only` | Check that the ghidra stack answers, then stop |
| `--host-files-only` | Skip the stack check; install only the worker and units |
| `--model NAME` | Model to expect. Defaults to `GHIDRA_TRIAGE_MODEL` from `/etc/default/honeypot-ghidra` if that file exists, else `qwen3:14b`. Models live in the `llm` stack; nothing is pulled |
| `--no-gpu`, `--skip-pull`, `--stack-dir PATH` | Accepted and ignored (they configured the Compose containers) |

The script is idempotent — safe to re-run after an image bump, a model change,
or a reboot — and an existing `/etc/default/honeypot-ghidra` is never
overwritten.

One optional host package, deliberately not installed by the script because
package managers are the one thing that differs on every host:

```bash
sudo apt install graphviz
```

Without `dot` the call graph is still recovered and written as DOT; only the
rendered SVG is missing, and the worker says so (`[.] graphviz 'dot' not
installed`) rather than failing.

### Where the stack lives

The `ghidra` swarm stack (#4974) keeps the Compose project's volumes by name
(`ghidra_ghidra_projects`, `ghidra_revdeck2_data`, `ghidra_revdeck2_logs`).
Its ports are loopback-only through the host guard's loopback list; the stack
README explains how.

`docker-compose.ghidra.yml` is the legacy rollback: every service is behind the
`legacy` profile, and the stopped Compose containers `ghidra-*-1` (restart=no,
#3956) are what a rollback starts. `/var/dockge/stacks/ghidra` (Arcane project
`ghidra`, no GitOps sync) holds the deployed copy those containers were
created from. Before #4974, that directory was refreshed by this script's stack
step.

`ghidra_ollama_models` (the legacy Ollama's weights, shared with the #3706
benchmark) is not used by any stack and must not be touched.

**The worker half** installs `ghidra-worker.py` to `/opt/honeypot-ghidra/`,
creates the spools `0700 root:root`, installs and enables
`honeypot-ghidra-worker.path`, and finishes by running `--selftest` against the
stack's services — a real binary through `/analyze`, plus a report on
whether the model endpoint is reachable, local, and serving the configured
model.

### Where a sample is analysed from

A request is a marker named by the sample's hash, a SHA-256 or a Dionaea MD5
(#4078). `resolve_key()` finds the bytes in `GHIDRA_SAMPLES_DIR`, then the
capture roots (Cowrie downloads, the Dionaea volume's `binaries`, the
dashboard's `script-payloads`), then, when no file is left anywhere, the
dashboard's Elasticsearch bytes mirror (`dashboard-payload-bytes-v1`). The
SHA-256 of whatever it finds must equal the key (or the MD5, for an MD5 key);
anything else is refused. The result, the claim and every record are keyed by
the SHA-256 of the bytes, whatever the request was named.

**Every analysed sample is analysed from a store the payload inventory
indexes.** A file already under a capture root is that store. Anything else
(a file in the samples directory, bytes restored from the mirror) is first
placed, SHA-256 verified, in `script-payloads/submitted/<sha256>` of the
dashboard-state volume (`GHIDRA_SAMPLE_STORE_DIR` overrides it); the inventory
worker walks that root recursively, so the sample is listed and its payload
page exists. A request for a sample that cannot be placed is refused
(`.request.missing-sample`), not analysed from somewhere nothing indexes
(`GHIDRA_SAMPLE_STORE_REQUIRED=false` is the escape for hosts with no store).

Why: a sample once reached Ghidra from a hand-staged directory the inventory
does not read, was removed afterwards, and left an analysis with no payload
record, so its page answered "no captured payload has this hash". The backend
now serves such a payload as an analysis-only view too (`sample_in_store:
false`, the file's own facts absent), but the rule above is what keeps a new
one from appearing. `GHIDRA_SAMPLES_DIR` is a sandbox inbox, not an inventory
root, and is never an analysis source by itself.

### GPU

Auto-detected from `docker info` and opted into with a compose overlay:

```bash
docker compose -f analysis/ghidra/docker-compose.ghidra.yml \
  -f analysis/ghidra/docker-compose.ghidra.gpu.yml up -d ollama
```

The overlay is separate because a device reservation the host cannot satisfy is
a hard `could not select device driver` on `up`. The base file works everywhere;
on CPU the model is slower and the worker cannot tell the difference.

### The dashboard side

`deploy.yml` excludes `.env` by design, so this part is yours:

```
GHIDRA_REQUEST_DIR=/ghidra-requests
GHIDRA_RESULTS_DIR=/ghidra-results
```

Those are the in-container paths; `docker-compose.yml` mounts the host spools
onto them. Without both, the dashboard hides the Ghidra queue entirely.

---

## Configuration

Everything lives in `/etc/default/honeypot-ghidra`, installed from
[`worker/honeypot-ghidra.default.example`](../../../analysis/ghidra/worker/honeypot-ghidra.default.example),
which documents each setting inline. The ones worth knowing:

| Variable | Default | Notes |
|---|---|---|
| `GHIDRA_API_BASE` | `http://127.0.0.1:9090` | The headless REST service |
| `GHIDRA_SERVICE_TOKEN_FILE` | `/etc/apiary/ghidra-service-token` | The worker's token for that service, see [Service tokens](../../../swarm/stacks/ghidra/README.md#service-tokens). Missing or refused: the queue stays intact |
| `GHIDRA_ANALYSIS_TIMEOUT` | `4200` | Per binary. Deliberately longer than the container's own `ANALYSIS_TIMEOUT` |
| `GHIDRA_TRIAGE_API_BASE` | `http://127.0.0.1:11434/v1` | Empty switches triage off |
| `GHIDRA_TRIAGE_MODEL` | `qwen3:14b` | Recorded in every result. `qwen3:14b` for all three slots (ghidra/sessions/revdeck) since the #568 re-evaluation — see the [model evaluation](../../local-llm-model-evaluation.md) |
| `GHIDRA_TRIAGE_TIMEOUT` | `300` | Per workflow call; two calls run per sample |
| `GHIDRA_TRIAGE_MAX_STRINGS` / `_IMPORTS` / `_FUNCTIONS` | `200` / `150` / `100` | How much of the binary the model is shown. Around 8000 tokens together — see [the context window](AI_TRIAGE.md#the-context-window-is-part-of-the-configuration) before raising them |
| `STATICTOOLS_API_BASE` | `http://127.0.0.1:9091` | ssdeep/tlsh/lief/capa/floss sidecar, see [its contract above](#the-statictools-sidecar-contract). Empty switches it off |
| `REVDECK_API_BASE` | `http://127.0.0.1:19500` | Empty switches Rev·Deck automation off. Same `endpoint_is_local()` rule as `GHIDRA_TRIAGE_API_BASE`. Gates both the embedded call inside a Ghidra analysis and the standalone spool below |
| `GHIDRA_SAMPLE_STORE_DIR` / `GHIDRA_SAMPLE_STORE_REQUIRED` | *(dashboard-state `script-payloads/submitted`)* / `true` | Where a sample from outside the capture roots is placed before analysis, and whether a request that cannot be placed is refused. See [Where a sample is analysed from](#where-a-sample-is-analysed-from) |
| `GHIDRA_REVDECK_ESTIMATED_VRAM_MIB` / `GPU_QUEUE_UNLOAD_WAIT` | `14500` / `90` | A queued Rev·Deck job's VRAM claim, and how long the drainer waits for the card to show the room after unloading the resident model |
| `REVDECK_WORKFLOW` | `program_triage` | Which Rev·Deck workflow the worker drives; `suspicious_behavior` is swappable, not run alongside it |
| `REVDECK_REQUEST_DIR` / `REVDECK_RESULTS_DIR` | *(unset)* | A second, independent spool (#78) so a dashboard operator can ask for just Rev·Deck's opinion without paying for a full Ghidra analysis alongside it — see [Rev·Deck](#revdeck) below. `REVDECK_API_BASE` above still gates whether a request here can succeed |

Spool paths are also set here, and must agree with `ReadWritePaths=` in
`honeypot-ghidra-worker.service`: systemd cannot expand these values, so moving
a spool means editing both files.

Alerting is configured on the **dashboard** side, not here:
`GHIDRA_ALERT_RISK_LEVELS` (default `high,critical`) and
`GHIDRA_ALERT_ON_CRYPTO` (default `false`).

Rather than hand-editing `/etc/default/honeypot-ghidra` from the table above,
[`full_capabilities.py`](../../../analysis/ghidra/full_capabilities.py) (#800)
inventories every env var this pipeline actually reads straight from source,
reports which optional features are currently on/off, and can apply a
preset:

```bash
analysis/ghidra/full_capabilities.py                     # show current state
analysis/ghidra/full_capabilities.py --preset all-on      # turn on every optional feature
analysis/ghidra/full_capabilities.py --preset minimal     # turn every optional feature off
analysis/ghidra/full_capabilities.py --set REVDECK_API_BASE=http://127.0.0.1:19500
```

Restart `honeypot-ghidra-worker.service` after any change for it to take effect.

---

## AI triage

After collection the worker runs two workflows against the local model —
`program_triage` and `suspicious_behavior` — and writes the answer to
`ai_triage` on the result. It fails soft in every direction: no endpoint
configured, one that's refused or unreachable, a model error, an unparseable
answer, or a truncated prompt all leave `ai_triage` null with the rest of the
analysis complete.

**Local only, enforced in code, no override flag** — the prompt carries
strings/imports/function names lifted straight out of a captured sample, so a
hosted endpoint would be a data-exfiltration path, not a smaller version of
the feature. See [`AI_TRIAGE.md`](AI_TRIAGE.md) for the local-only rule's
exact syntactic test, the context-window truncation pitfall (measured, not
theoretical — a too-small window silently changes the answer rather than
erroring), the full data-flow diagram, and the prompt-injection posture.

---

## Reading the result

Every result is `{sha256}_ghidra.json`. The fields below the always-present
core (`sha256`, `exit_status`, `functions`, `strings`, `imports`, ...) come
from optional sidecars, and each one distinguishes three states — this table
is the single place that distinction lived only in prose and per-file
docstrings before (#142):

| Field | `null` means | `{"unsupported": reason}` means | present means |
|---|---|---|---|
| `fuzzy_hashes` | statictools unreachable or switched off | *(no unsupported state — ssdeep/tlsh each report their own `_error` instead)* | `{ssdeep, ssdeep_error, tlsh, tlsh_error}`, each hash independently nullable |
| `lief` | statictools unreachable/off, **or** lief did not recognise the format | *(collapses to `null` — lief has no distinct decline signal, unlike capa/floss below)* | structural metadata: format, entrypoint, sections, libraries, ... |
| `capa` | statictools unreachable/off | capa's default (vivisect) backend can't handle this architecture/format/OS — a real decline, not an outage ([#195](https://github.com/Xore/APIARY/issues/195)) | capability/ATT&CK/MBC tags |
| `floss` | statictools unreachable/off | floss's decoding/stack-string analysis only covers PE/raw shellcode — this honeypot's dominant ELF catch lands here on every run ([#207](https://github.com/Xore/APIARY/issues/207)); also a file without any printable string, where floss stops early | decoded/stack/tight/static strings |
| `revdeck` | `REVDECK_API_BASE` empty, endpoint refused/unreachable, or no usable answer | *(no unsupported state)* | workflow/status/answer/tool_calls/citations |
| `ai_triage` | no endpoint configured, refused, unreachable, model error, unparseable answer, or the prompt was truncated | *(no unsupported state)* | family_guess/risk_level/behaviors/model/evidence_shown — see [`AI_TRIAGE.md`](AI_TRIAGE.md) |

The `null`-vs-`unsupported` distinction matters operationally: an operator
reading "not observed" for capa/floss on an ELF/MIPS sample would otherwise
have to wonder whether the sidecar was even up. `lief` and `fuzzy_hashes`
predate that pattern and still collapse every failure to one state — nothing
today depends on separating them further.

`findcrypt` results are deliberately kept out of every model prompt. Crypto
constants carry their own caveat — presence does not show malicious use — and
feeding them to a model invites exactly the over-reading the dashboard warns
about.

---

## Operations

```bash
# Is any of this working?
python3 /opt/honeypot-ghidra/worker/ghidra-worker.py --selftest
```

It prints the endpoints, whether the spools exist, a `TRIAGE` line (disabled /
refused / unreachable / model not pulled / OK), and runs a real binary through
`/analyze` end to end:

```
API_BASE      : http://127.0.0.1:9090
/v1/health    : OK
REQUEST_DIR   : /var/lib/honeypot-ghidra/requests/pending (exists=True)
RESULTS_DIR   : /var/lib/honeypot-ghidra/results (exists=True)
SAMPLES_DIR   : /var/lib/honeypot-sandbox/inbox/samples (exists=True)
TRIAGE        : http://127.0.0.1:11434/v1 OK, model qwen3:14b available, context fits a full evidence block (7972 tokens read)
STATICTOOLS   : http://127.0.0.1:9091 OK
REVDECK       : disabled (REVDECK_API_BASE is empty)

round trip on /bin/true ...
  job            : 4761e1f6b74841db9f744c552cc94240
  analyzer       : ghidra-11.3.2 (artifacts 2.1)
  functions      : 96
  strings        : 180
  imports        : 38
  fuzzy_hashes   : {'ssdeep': '3:...', 'ssdeep_error': None, 'tlsh': None, 'tlsh_error': 'input too small or too uniform to hash (TNULL)'}
  lief           : ok, format=ELF
  capa           : ok, capabilities=2
  floss          : declined - unsupported format for string decoding -- floss's decoding/stack-string analysis covers PE and raw shellcode only

contract OK
```

```bash
# Worker logs
journalctl -u honeypot-ghidra-worker.service -f
```

```bash
# Swap the model
analysis/ghidra/install-analysis-host.sh --containers-only --model qwen3:14b
```

Then set `GHIDRA_TRIAGE_MODEL` to match and
`systemctl restart honeypot-ghidra-worker.path`. Pulling a model the worker is
not configured for leaves several GB on disk and triage still not working.

```bash
# What is loaded, what is on disk
docker compose -f /opt/stacks/ghidra/compose.yml exec ollama ollama ps
docker compose -f /opt/stacks/ghidra/compose.yml exec ollama ollama list
```

`ollama ps` has a `CONTEXT` column and a `PROCESSOR` column. Those are the two
that decide whether triage works and how long it takes:

```
NAME       ID            SIZE     PROCESSOR    CONTEXT
qwen3:14b  bdbd181c33f2  8.6 GB   12%/88% CPU/GPU  32768
```

`4096` there means the window setting is not reaching the container. A mixed
CPU/GPU value is expected and allowed on this host; use measured latency and
system-RAM capacity to operate it, not `100% GPU` as a correctness gate.

### Rev·Deck

The `revdeck` service is on by default (#4078). Its build context is the
upstream source at a pinned commit, placed by `install-analysis-host.sh`.
`REVDECK_API_BASE` defaults to the loopback port (subject to the same
`endpoint_is_local()` rule as `GHIDRA_TRIAGE_API_BASE`), and the
worker automates it too — `revdeck_triage()` drives a verified
upload/poll/chat contract, writing a `revdeck` field distinct from the
worker's own `ai_triage`, a second and independent AI aid rather than a
replacement for it. Set `REVDECK_API_BASE` empty to turn it off. See
[`revdeck/README.md`](revdeck/README.md).

Two ways to get that automation, both gated by `REVDECK_API_BASE` and, with the
GPU queue on (the default), both **queued** (#4078): the worker enqueues a
`revdeck` job and `gpu-queue-drain.py` runs it, one at a time, writing the
answer where the worker used to.

- **Embedded** — every Ghidra analysis queues it after its own result is
  written, and the drainer fills the `revdeck` field on `{sha256}_ghidra.json`
  (and re-renders the report) when it has run.
- **Standalone** (#78) — set `REVDECK_REQUEST_DIR`/`REVDECK_RESULTS_DIR` and
  select "Rev·Deck / GhidrAssist" on its own in the dashboard's analysis
  workbench, without also running a full Ghidra analysis. `drain_revdeck()`
  drains this second spool independently: `revdeck_triage()` only ever needed
  the sample bytes, never the Ghidra REST job's own artifacts, so nothing
  about running it alone duplicates work. Writes `{sha256}_revdeck.json`,
  read back at `/revdeck/{sha256}`. Because Rev·Deck's answer *is* the whole
  point of a standalone request, a null answer here is written as this
  result's own `exit_status: "error"` (with a reason — endpoint not
  configured, refused, unreachable, or an empty answer) rather than the quiet
  `"revdeck": null` the embedded path leaves among many other fields. The
  request's `.request.running` claim stays in the spool while its job is
  queued, and the drainer settles it.

**Access: loopback only.** The container publishes on `127.0.0.1:19500` and
nothing else; the worker, the drainer and an operator on the host reach it
there. It is not published on the WireGuard address and it is not routed
publicly. See [`revdeck/README.md`](revdeck/README.md#access-loopback-only)
for what the VPS `rev.<domain>` route was and why it no longer has an
upstream.

---

## Tests

```bash
python3 analysis/ghidra/worker/tests/test_ghidra_worker.py
```

Stdlib only, both sides stubbed, runs in seconds, and runs in CI on every
change. It covers spool discipline, the endpoint contract, risk normalisation,
the evidence budget, explicit non-thinking mode, defensive `<think>` stripping
— and that a non-local endpoint is refused, which is a rule worth only as much
as the thing that checks it.
