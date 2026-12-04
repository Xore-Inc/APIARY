# Aikido local scans (git hooks)

Every commit and every push is scanned by Aikido **on the machine that makes it**. There is no GitHub CI job and no
GitHub secret involved (#4190). The same hook files ship in `Xore-Inc/APIARY`, `Xore-Inc/apiary-dashboard` and
`Xore/Honeypot`.

## What runs

| Hook | When | What it scans | Blocks on |
|---|---|---|---|
| `pre-commit` | `git commit` | the **staged** files (the index content, so partial staging is respected): SAST, secrets, IaC; changed dependency manifests | new findings with score >= 70 |
| `pre-push` | `git push` | the full diff against the merge base with the remote default branch: same scanners, plus a base-versus-head comparison | new findings with score >= 70; always writes the PR-body line |
| `post-commit` | after `git commit` | nothing; it only logs a commit that skipped `pre-commit` (`--no-verify`) | never |

Only **new** findings count. Both hooks compare the changed files against their base (HEAD for a commit, the merge base for
a push) by file plus the text of the flagged line, so an old finding on a file you touch never blocks you, and a finding you
remove shows up as "cleared". Scores are Aikido's 0-100 severity score (critical 90-100, high 70-89, medium 40-69, low below 40);
the threshold is `min_score` in `.aikido-hook.json` (default 70, override with `AIKIDO_HOOK_MIN_SCORE`).

## Tooling and credentials

The hooks use the scanners Aikido's own MCP server (`@aikidosec/mcp`) downloads into `~/.cache/aikido-mcp`. That is the
only source; nothing else is installed.

| Scan | Binary | Credential |
|---|---|---|
| SAST | `opengrep` with Aikido's rule pack (`opengrep_rules`) | none |
| Secrets | `aikido-local-scanner pre-commit-scan` | none |
| IaC (`Dockerfile*`, `*.tf`, `*.yml`/`*.yaml`) | `checkov` | none |
| Dependencies (`package.json`, lockfiles, `Cargo.*`, `go.*`, `requirements*.txt`, ...) | `aikido-local-scanner ephemeral-scan` | the Aikido token the MCP already uses |
| Severity and triage confirmation | the MCP server's `aikido_scan_paths` (stdio) | the same token |

The token is read from, in order, `AIKIDO_API_KEY`, the `env` block of `~/.claude/settings.json` (where the MCP login already
keeps it), then `~/.config/aikido/api-key`. It is never printed or copied. SAST, secrets and IaC need no token at all.

When the fast scan finds something that would block, the hook asks the MCP server (`aikido_scan_paths`) to confirm. That gives
the final severity and honours findings already triaged or ignored in Aikido. The confirmation costs about 6 seconds and
only happens on a would-be block.

Deliberate choices: opengrep runs with `--disable-nosem`, so a `nosem` comment in code does not hide a finding, and the
scanner's own `AIKIDO_SKIP_PRE_COMMIT` variable is stripped, so it is not a silent bypass.

## Install

One line per clone, from the repository root:

```bash
scripts/install-aikido-hooks.sh
```

It copies the hooks to `~/.local/share/aikido-git-hooks` and sets `core.hooksPath` in the repository's own config. Because
`git worktree` checkouts share that config, **every worktree of the clone uses the hooks automatically**, including a
worktree that is on an old branch without the `.githooks/` directory, from its next commit on. Re-run the script after
`git pull` to pick up a newer hook version (an older checkout never downgrades the installed copy).

```bash
scripts/install-aikido-hooks.sh --status   # tooling + install state
scripts/install-aikido-hooks.sh --remove   # unset core.hooksPath for this clone
python3 ~/.local/share/aikido-git-hooks/aikido_hook.py prime   # (re)download the scanners through the MCP server
```

Prerequisites: `python3`, `git`, and the Aikido MCP once logged in on that machine (`/aikido:setup`). `prime` runs one small
scan through the MCP server, which downloads the scanner binaries; the MCP keeps them current afterwards.

The installer refuses to override a `core.hooksPath` that points somewhere else.

## Scanner unavailable: fail-open, loudly

If a scanner is missing, crashes, times out, or the token is absent, the commit or push is **not** blocked. The hook prints a
multi-line `aikido-hook: WARNING: ... did NOT fully run (fail-open)` block naming each tool and reason, and appends an
`UNAVAILABLE` line to the event log. Reason: commits come from several parallel agents, and a vendor or cache problem must not
stop all work; the per-leg `aikido_scan_paths` / `aikido_oss_dependency_scan` runs before each push and CI remain the backstop.

To fail closed instead, set `AIKIDO_HOOK_STRICT=1` or `git config aikido.strict true`.

A would-be block whose MCP confirmation is unavailable still blocks on the local severities.

### The IaC scan that hung (fixed in hook 1.1.0, #3923)

Symptom: a commit or push with many Dockerfile/compose/workflow files waited forever. Cause, measured on hermes: the
hook's own checkov run was fine (a 250-file scan takes 7 s), but the **MCP confirmation** (`aikido_scan_paths`, run when
the fast scan finds something that would block) starts checkov inside the MCP server with its stdout on a socket the
server does not read until checkov exits. Checkov prints about six times the SARIF size there, so once a scan has many
IaC files or many IaC findings (15 files answer in 6 s, 40 hang) the socket buffer (about 200 KB) fills, checkov blocks
in `write()` in state `sock_wait_for_wmem`, and the call never returns. The hook then waited on a blocking `readline`,
so its 90 s deadline never fired. It is not tied to one check, file pattern or the new Dockerfiles; the new base-image
re-pin and workflow commits were simply big enough. The same stall leaves orphaned checkov processes under the MCP
server of any session that scans many IaC files.

What the hook does now: the confirmation sends at most 10 files per call; replies are read by a thread and the main
thread waits with a timeout (`TOOL_TIMEOUT["mcp"]`, 45 s per call, 240 s in total); on a stall the MCP server and its
checkov children (one process group) are killed, the batch is split in halves down to single files, and whatever still
stalls is named in the usual loud `UNAVAILABLE (fail-open)` warning. Every local scanner now runs in its own session and
is killed as a group on timeout (`subprocess.run(timeout=)` killed only checkov's PyInstaller bootloader and then waited
on the pipe its python child still held). Nothing that blocked before blocks less: a would-be block still waits for the
MCP confirmation, and when it is unavailable the existing fallback (block on the local severities) applies.
Tests: `python3 -m unittest discover -s scripts/aikido/tests`.

## No suppression, one emergency bypass

Findings are triaged, not ignored. Do not silence a finding with a comment or a config exclusion. Ignoring or snoozing in
Aikido needs Xore's OK.

The one bypass is `git commit --no-verify` (or `git push --no-verify`), for emergencies. Every `--no-verify` commit is detected
by `post-commit` and written to the event log as `BYPASS` with the repository, branch, short sha and user. Rebase, cherry-pick,
revert and merge commits do not run `pre-commit` by design and are not logged as bypasses. `--no-verify` on a push cannot be
detected by git; it is covered by the per-leg scans.

Event log: `~/.local/state/aikido-hooks/events.log`, one line per event: `PASS`, `BLOCK`, `UNAVAILABLE`, `BYPASS`.

## PR-body line

`pre-push` prints, and writes to `$(git rev-parse --git-path aikido-pr-summary)`, one line per pushed branch:

```
feat/x -> Aikido: 2 new / 1 cleared
```

Paste it into the PR body. "new" counts every new finding on the changed files (all severities); "cleared" counts base
findings that are gone, including findings removed by deleting a file. A line ending in `(INCOMPLETE: ...)` means a scanner
did not run.

## Per-repository config

`.aikido-hook.json` at the repository root:

```json
{ "repository_name": "APIARY", "min_score": 70, "exclude": [] }
```

`exclude` takes `fnmatch` globs for paths that must not be scanned at all (for example data directories that hold captured
malware). Built-in excludes already skip `node_modules`, `dist`, `vendor`, `target`, lockfiles (the dependency scan reads
those), minified files and binaries. Files over 1 MB and diffs beyond 1500 files are skipped with a note.

## Measured

Acceptance on hermes (evidence in `evidence/aikido-hook-*` of the rebuild workspace):

| Case | Result | Time |
|---|---|---|
| clean one-file commit | pass | ~0.8 s |
| commit with a fake AWS secret and a shell-injection snippet | blocked, 2 findings | ~6.7 s (includes the MCP confirmation) |
| new requirements pin with known CVEs | blocked | ~7 s |
| pre-push of a branch that removes a vulnerable file | pass, `0 new / 3 cleared` | ~0.8 s |

## Troubleshooting

* `aikido-hook: WARNING ... MISSING` for a tool: run the `prime` command above, or `/aikido:setup` for the login.
* Nothing runs at all: `git config core.hooksPath` must point at `~/.local/share/aikido-git-hooks`; re-run the installer.
* A hook bug never blocks work (it warns and logs `UNAVAILABLE`); file an issue with the warning text.
* Other hosts (homeserver, VPS): the hooks need the same `~/.cache/aikido-mcp`, which only exists where the MCP has run.
  Install the hooks only on machines where commits are made.
