"""What each static-tools stage established about a sample, and which stages
need to run again (#4667).

A null capa field used to mean "sidecar down", "timed out" or "nothing
recorded", and a sample with only a LIEF result still read as analysed with
zero capabilities. Every stage now has a record beside its value:

    state        findings | empty | unsupported | transient_failure |
                 permanent_failure | disabled
    reason       why, for everything but findings and empty
    observed_at  when the value was established; kept when it is reused
    identity     digest of the engine, its dependencies, rules and options
                 (GET /v1/stages); None from an older sidecar
    tool         engine and version, to show
    attempts     failed tries in a row under this identity
    refresh_failure
                 a later try that failed; the earlier value stays

No I/O here: ghidra-worker.py does the calls.
"""

SCHEMA = 1
STAGES = ("lief", "fuzzy_hashes", "capa", "floss", "dotnet")
ANSWERED = ("findings", "empty", "unsupported")
MAX_ATTEMPTS = 3
STRING_TOTALS = tuple(f"{k}_strings_total" for k in ("static", "stack", "tight", "decoded"))


def outcome(stage: str, value: dict) -> str:
    """findings or empty, for a stage that ran to its end."""
    found = {
        "lief": value.get("format"),
        "fuzzy_hashes": value.get("ssdeep") or value.get("tlsh"),
        "capa": value.get("capabilities"),
        "floss": any(value.get(k) for k in STRING_TOTALS),
        "dotnet": value.get("types") or value.get("source"),
    }[stage]
    return "findings" if found else "empty"


def plan(previous: dict, identities: dict, force: bool = False) -> dict:
    """{stage: why it has to run, or None}. Reads only."""
    out = {}
    for stage in STAGES:
        record = previous.get(stage) or {}
        identity = (identities.get(stage) or {}).get("identity")
        last = record.get("refresh_failure") or record
        if force:
            why = "forced"
        elif record.get("schema") != SCHEMA:
            why = "no earlier result in this format"
        elif identity is None:
            why = "the sidecar does not say what it runs"
        elif last.get("identity") != identity:
            why = "engine, rules or options changed"
        elif last.get("state") == "transient_failure" and last["attempts"] < MAX_ATTEMPTS:
            why = "the last try failed"
        else:
            # Answered, declined, failed for good, or out of tries: the same
            # inputs give the same answer.
            why = None
        out[stage] = why
    return out


def settle(
    previous: dict | None, state: str, reason: str, tool: dict, at: str
) -> tuple[dict, bool]:
    """(record, keep the earlier value) after one try."""
    record = {
        "schema": SCHEMA,
        "state": state,
        "observed_at": at,
        "identity": tool.get("identity"),
        "tool": tool.get("tool"),
    }
    if reason:
        record["reason"] = reason[:300]
    if state in ANSWERED:
        return record, False
    last = (previous or {}).get("refresh_failure") or previous or {}
    again = last.get("state") == state and last.get("identity") == record["identity"]
    record["attempts"] = (last.get("attempts", 0) if again else 0) + 1
    if (previous or {}).get("state") in ANSWERED:
        return {**previous, "refresh_failure": record}, True
    return record, False


def coverage(records: dict | None) -> str:
    """complete | partial | none, or unknown for a result without records.
    Unsupported is an answer: another try would not change it."""
    if not records:
        return "unknown"
    states = [records.get(stage) or {} for stage in STAGES]
    answered = [r.get("state") in ANSWERED for r in states]
    if all(answered) and not any(r.get("refresh_failure") for r in states):
        return "complete"
    return "partial" if any(answered) else "none"


def counts(values: dict, records: dict) -> dict:
    """Totals for a summary line; None where the stage gave no answer."""

    def established(stage: str) -> dict | None:
        ran = (records.get(stage) or {}).get("state") in ("findings", "empty")
        return (values.get(stage) or {}) if ran else None

    capa, floss = established("capa"), established("floss")
    return {
        "capa_capabilities": None if capa is None else len(capa.get("capabilities") or []),
        # The engine's totals: the lists themselves are cut at 200 each.
        "floss_strings": None if floss is None else sum(floss.get(k) or 0 for k in STRING_TOTALS),
    }
