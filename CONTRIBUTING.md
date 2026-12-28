# Contributing

Only the team opens pull requests. Everyone else is welcome with issues: read [how to open an issue](https://github.com/Xore-Inc/.github/blob/main/HOW-TO-OPEN-AN-ISSUE.md). Why, and the rules for every repository: [the shared guide](https://github.com/Xore-Inc/.github/blob/main/CONTRIBUTING.md). The rules below are for the team.

## Merge rule

Merge only when the PR's checks are green **and `main` is green**, or when the
PR is the one that fixes `main` (label `fixes-main`). The PR's own checks run on
different runners and measure a smaller scope than `main`'s, so a green PR says
nothing about `main`. The required check **Main is green** enforces this; the
reasons, the procedure and the flake rule (re-run once, red twice is a defect)
are in [docs/CI-CD.md](docs/CI-CD.md#merge-rule-4308).

Before merging, answer and resolve every review thread, PR comment and
code-scanning alert, and update the branch (`gh pr update-branch <n>`) so the
checks ran on the commit that merges. Merge with `--match-head-commit`.

## Never weaken CI to get green

A failing test is fixed, not skipped, xfailed, deleted or retried until it
passes. A failing base-image scan is fixed by re-pinning or rebuilding the
image, not by an exemption, ignore file or skip list.

## Python style

Python is linted and formatted with ruff; CI runs `ruff check` and
`ruff format --check` on every PR. Run both before pushing; the config and
how to install the pinned version are in
[docs/CI-CD.md](docs/CI-CD.md#python-lint-and-format-ruff-4460).

## Shell style

Shell scripts are formatted with shfmt (`-i 2 -ci`); CI runs
`scripts/shell-format.sh` on every PR and fails on drift. Run
`scripts/shell-format.sh --write` before pushing; details in
[docs/CI-CD.md](docs/CI-CD.md#shell-format-shfmt-4460).
