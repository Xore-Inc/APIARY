"""What the watches share: the three results of a run, and reading back what an
alarm issue already says.

A run ends as one of:

OK          everything it should look at was looked at, and it was right
FINDING     something is wrong
INCOMPLETE  nothing wrong was seen, but not everything could be looked at

Only OK may say "all clear" or close an alarm, and only a run without gaps may
replace the last good state. FINDING wins over INCOMPLETE; the gaps are still
named beside it.

A report counts as delivered only once it is on the alarm issue, so one that was
not accepted is sent again. The repositories are public: only texts of our own
accounts are read back.

Shipped beside each watch that imports it (the installers and container mounts
copy it); the watches load it by path because they run with `python3 -I`.
"""

import json

OK = "ok"
FINDING = "finding"
INCOMPLETE = "incomplete"

# Same set as scripts/main-health-watch.py.
TRUSTED_LOGINS = frozenset({"xore", "xore-agent", "github-actions"})


def outcome(findings: list, gaps: list) -> str:
    """`findings`: what is wrong. `gaps`: what could not be, or was not, looked at."""
    if findings:
        return FINDING
    return INCOMPLETE if gaps else OK


def is_ours(item: dict) -> bool:
    """True for an issue or comment written by one of TRUSTED_LOGINS. gh spells
    the bot `github-actions`, `app/github-actions` or `github-actions[bot]`."""
    login = (item.get("author") or {}).get("login") or ""
    return login.lower().removeprefix("app/").removesuffix("[bot]") in TRUSTED_LOGINS


def own_texts(gh, repo: str, issue: dict) -> list[str]:
    """The body and every comment we wrote on `issue` (as `gh issue list --json
    number,author,body,createdAt` gives it), oldest first. `gh(*args)` runs the
    GitHub CLI and returns its output."""
    lines = gh(
        "api",
        "--paginate",
        f"repos/{repo}/issues/{issue['number']}/comments?per_page=100",
        "--jq",
        ".[] | {body, createdAt: .created_at, author: {login: .user.login}} | @json",
    ).splitlines()
    entries = [issue] + [json.loads(line) for line in lines if line.strip()]
    ours = [entry for entry in entries if is_ours(entry)]
    return [e.get("body") or "" for e in sorted(ours, key=lambda e: e.get("createdAt") or "")]
