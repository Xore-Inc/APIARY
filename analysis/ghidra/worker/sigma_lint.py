"""Sigma linter for model-written rules (#4146), run inside the apiary-sigma
image (analysis/sigma/Dockerfile: pySigma 2.2 with the Elasticsearch backend),
started by report_llm.lint() with no network and a read-only root.

stdin:  {"yaml": "<rules as YAML documents>", "model": "...", "run": "...", "max_rules": 5,
         "checks": {"own": {<category>: [event, ...]}, "baseline": {...}, "baseline_runs": 30,
                    "host_tokens": ["DESKTOP-ABC", "user"]}}   (checks is optional, #4417)
stdout: {"linter": {...}, "rules": [{"title", "ok", "errors", "warnings", "rule", "query", ...}]}

Per rule, the checks `sigma check` makes, and one more:
  1. the YAML document parses and is one rule (title, logsource, detection);
  2. id, date, author and status are set here (a fresh UUID, today, the model
     as author, experimental), so a rule never carries a made-up identity;
  3. pySigma parses it with every error collected (bad modifiers, a condition
     naming a missing selection, a malformed logsource, ...);
  4. every validator pySigma has installed runs over it (sigma-cli's `check`:
     dangling detections, wildcards instead of modifiers, tag formats, field
     names that do not belong to the log source, ...). A low-severity finding
     is reported as a warning; medium or high rejects the rule;
  5. it converts to an Elasticsearch Lucene query;
  6. (#4417, when the request carries the run's events) per-host values are
     generalised first (user SIDs, profile folders, computer and user names become
     the stable tail of the value under |endswith or |contains), then the rule must
     fire on its own run's events and on none of the baseline runs' events.
A rule that fails any of these is "ok": false with the reasons.

A rule that passes all of it is also written to apiary/custom (DIR/custom-sigma/<id>.yml,
with its provenance) when the request names the rules root (`checks.custom_root`, mounted
with custom-sigma writable): sigma_feeds.write_custom_sigma is the feed's gate (no upstream
SigmaHQ rule already fires on the run's events, the rule fires on its own run and on no
baseline run). The rule's result carries `custom` ({created, reason | path, rule_id}); a
rule that upstream covers is still offered, just not written.

ATT&CK tags are checked against the host's own copy of the MITRE ATT&CK
release (the knowledge sync's upstream/mitre-attack/current, mounted at
/opt/attack): the image has no network, and pySigma would otherwise download
it. Without that copy the attacktag check is skipped and the result says so.
D3FEND has no local copy, so its validator is left out and a rule with a
d3fend tag is rejected rather than passed unchecked.
"""

from __future__ import annotations

import datetime as dt
import glob
import itertools
import json
import re
import sys
import uuid

ATTACK_DIR = "/opt/attack"
# scripts/sigma_feeds.py (rule_fires), bind-mounted next to this file by report_llm.lint().
FEEDS_DIR = "/opt"

SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")
# A user profile folder: C:\Users\<name>, /Users/<name>, /home/<name>.
PROFILE_RE = re.compile(r"(?i)(?:[A-Z]:)?[\\/](?:users|home)[\\/]([^\\/*?]+)(?=[\\/*]|$)")
SHARED_PROFILES = {"public", "default", "default user", "all users", "administrator", "shared"}
MIN_STABLE_TAIL = 6
VALUE_MODS = ("contains", "startswith", "endswith")


def split_documents(text: str) -> list[str]:
    docs = re.split(r"(?m)^---[ \t]*$", text or "")
    return [d.strip() for d in docs if d.strip() and not d.strip().startswith("...")]


def stamp(doc: dict, model: str) -> dict:
    """The identity fields, set here and never taken from the model."""
    out = {"title": doc.get("title"), "id": str(uuid.uuid4()), "status": "experimental"}
    for key, value in doc.items():
        if key in ("id", "date", "modified", "author", "status", "title"):
            continue
        out[key] = value
    out["author"] = f"APIARY local model ({model})" if model else "APIARY local model"
    out["date"] = dt.date.today().isoformat()
    return out


# --- generalising per-host values (#4417) ----------------------------------------------


def _per_host_end(value: str, tokens: list[str]) -> int:
    """Index just past the last per-host token in `value` (0 when there is none)."""
    end = 0
    for m in SID_RE.finditer(value):
        end = max(end, m.end())
    for m in PROFILE_RE.finditer(value):
        if m.group(1).lower() not in SHARED_PROFILES:
            end = max(end, m.end(1))
    for tok in tokens:
        for m in re.finditer(r"(?<![\w.-])" + re.escape(tok) + r"(?![\w-])", value, re.I):
            end = max(end, m.end())
    return end


def generalise_value(value: str, mods: list[str], tokens: list[str]):
    """(new_mods, new_value) for one value, or None when only per-host material is left.
    Unchanged (mods, value) when the value carries nothing per-host."""
    end = _per_host_end(value, tokens)
    if not end:
        return mods, value
    if "re" in mods:
        return mods, value  # not rewritten; the baseline gate still sees it
    tail = value[end:]
    if len(re.sub(r"[\\/*?\"' ]", "", tail)) < MIN_STABLE_TAIL:
        return None
    keep = [m for m in mods if m not in VALUE_MODS]
    primary = "contains" if ("contains" in mods or "startswith" in mods) else "endswith"
    return keep + [primary], tail


def generalise_detection(detection: dict, tokens: list[str]) -> tuple[dict, list[dict], list[str]]:
    """The detection with per-host values rewritten. Returns (detection, changes, errors).
    A map is an AND of keys; a list of values is an OR. When one key's values end up under
    different modifiers the map becomes a list of maps (an OR) so the meaning is kept."""
    changes: list[dict] = []
    errors: list[str] = []

    def one_map(m: dict) -> list[dict]:
        per_key = []
        for key, val in m.items():
            field, *mods = str(key).split("|")
            values = val if isinstance(val, list) else [val]
            groups: dict[tuple, list] = {}
            dropped = 0
            for v in values:
                if not isinstance(v, str):
                    groups.setdefault(tuple(mods), []).append(v)
                    continue
                res = generalise_value(v, mods, tokens)
                if res is None:
                    dropped += 1
                    changes.append({"field": field, "from": v[:200], "to": None})
                    continue
                new_mods, new_v = res
                if new_v != v or list(new_mods) != mods:
                    changes.append(
                        {
                            "field": field,
                            "from": v[:200],
                            "to": "|".join([field, *new_mods]) + ": " + new_v[:200],
                        }
                    )
                groups.setdefault(tuple(new_mods), []).append(new_v)
            if not groups:
                errors.append(f"{field}: every value is specific to this one guest")
                continue
            per_key.append(
                [("|".join([field, *g]), vs[0] if len(vs) == 1 else vs) for g, vs in groups.items()]
            )
        if not per_key:
            return []
        return [dict(combo) for combo in itertools.product(*per_key)]

    out: dict = {}
    for name, sel in detection.items():
        if name in ("condition", "timeframe"):
            out[name] = sel
            continue
        if isinstance(sel, dict):
            maps = one_map(sel)
        elif isinstance(sel, list) and sel and all(isinstance(i, dict) for i in sel):
            maps = [mm for i in sel for mm in one_map(i)]
        else:
            out[name] = sel
            continue
        if not maps:
            errors.append(f"selection {name}: nothing but per-host values")
            out[name] = sel
        else:
            out[name] = maps[0] if len(maps) == 1 else maps
    return out, changes, errors


# --- the gate: fires on its own run, on no baseline run (#4417) ------------------------


def _events_for(rule, by_category: dict) -> list[dict]:
    cat = (rule.logsource.category or "").lower()
    if cat:
        return list(by_category.get(cat) or [])
    return [e for evs in by_category.values() for e in evs]


def gate(rule, checks: dict) -> dict:
    """{"errors": [...], "own": n, "baseline": n} for one parsed rule."""
    sys.path.insert(0, FEEDS_DIR)
    import sigma_feeds

    result: dict = {
        "errors": [],
        "own": 0,
        "baseline": 0,
        "baseline_runs": checks.get("baseline_runs", 0),
    }
    own = _events_for(rule, checks.get("own") or {})
    if not own:
        result["errors"].append(
            f"the run recorded no {rule.logsource.category or 'matching'} events to check the rule against"
        )
        return result
    try:
        result["own"] = len(sigma_feeds.rule_fires(rule, own))
        result["baseline"] = len(
            sigma_feeds.rule_fires(rule, _events_for(rule, checks.get("baseline") or {}))
        )
    except Exception as e:  # noqa: BLE001 -- an evaluator crash is a failed check, never a pass
        result["errors"].append(f"the rule could not be evaluated against the events: {e}"[:300])
        return result
    if not result["own"]:
        result["errors"].append("does not fire on its own run's events")
    if result["baseline"]:
        result["errors"].append(
            f"fires on {result['baseline']} event(s) of the {result['baseline_runs']} baseline run(s)"
        )
    return result


def write_custom(rule, rule_yaml: str, checks: dict, model: str, run: str) -> dict:
    """The rule into apiary/custom through the feed's gate (#4417); never raises."""
    sys.path.insert(0, FEEDS_DIR)
    try:
        import sigma_feeds

        return sigma_feeds.write_custom_sigma(
            str(checks["custom_root"]),
            rule_yaml,
            {"generated_by": model, "run": run},
            _events_for(rule, checks.get("own") or {}),
            _events_for(rule, checks.get("baseline") or {}),
        )
    except Exception as e:  # noqa: BLE001 -- the rule is still offered; the result says why it was not written
        return {"created": False, "reason": f"custom gate failed: {e}"[:300]}


def lint_one(
    text: str, model: str, validators, backend, checks: dict | None = None, run: str = ""
) -> dict:
    import yaml
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.validators.base import SigmaValidationIssueSeverity

    result = {
        "title": "",
        "ok": False,
        "errors": [],
        "warnings": [],
        "rule": "",
        "query": [],
        "level": "",
        "logsource": {},
        "tags": [],
    }
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        result["errors"].append(f"not valid YAML: {str(e).splitlines()[0]}"[:300])
        return result
    if not isinstance(doc, dict):
        result["errors"].append("not a Sigma rule (the document is not a mapping)")
        return result
    result["title"] = str(doc.get("title") or "")[:200]
    missing = [k for k in ("title", "logsource", "detection") if not doc.get(k)]
    if missing:
        result["errors"].append(f"missing {', '.join(missing)}")
        return result
    if checks and isinstance(doc.get("detection"), dict):
        detection, changes, gen_errors = generalise_detection(
            doc["detection"], list(checks.get("host_tokens") or [])
        )
        doc["detection"] = detection
        result["generalised"] = changes
        if gen_errors:
            result["errors"].extend(gen_errors)
            return result
    rule_yaml = yaml.safe_dump(stamp(doc, model), sort_keys=False, allow_unicode=True, width=1000)
    result["rule"] = rule_yaml
    try:
        collection = SigmaCollection.from_yaml(rule_yaml, collect_errors=True)
    except (SigmaError, ValueError, TypeError) as e:
        result["errors"].append(f"pySigma refused it: {e}"[:300])
        return result
    errors = [str(e) for e in collection.errors]
    rules = list(collection.rules)
    for r in rules:
        errors.extend(str(e) for e in getattr(r, "errors", []) or [])
    if len(rules) != 1:
        errors.append(f"expected one rule, got {len(rules)}")
    if errors:
        result["errors"] = [e[:300] for e in errors]
        return result
    rule = rules[0]
    result["level"] = rule.level.name.lower() if rule.level else ""
    result["logsource"] = {
        k: v
        for k, v in (
            ("product", rule.logsource.product),
            ("category", rule.logsource.category),
            ("service", rule.logsource.service),
        )
        if v
    }
    result["tags"] = [str(t) for t in rule.tags]
    if any(t.lower().startswith("d3fend.") for t in result["tags"]):
        result["errors"].append("d3fend tags cannot be checked on this host (no local D3FEND data)")
    try:
        issues = validators.validate_rules(collection)
    except Exception as e:  # noqa: BLE001 -- a validator crashing on the rule is a failed check
        issues = []
        result["errors"].append(f"validator failed: {e}"[:300])
    for issue in issues:
        line = f"{type(issue).__name__}: {issue.description}"[:300]
        if issue.severity in (
            SigmaValidationIssueSeverity.MEDIUM,
            SigmaValidationIssueSeverity.HIGH,
        ):
            result["errors"].append(line)
        else:
            result["warnings"].append(line)
    try:
        result["query"] = [str(q) for q in backend.convert_rule(rule)]
    except Exception as e:  # noqa: BLE001 -- pySigma raises many types; any is a failed conversion
        result["errors"].append(f"does not convert to an Elasticsearch query: {e}"[:300])
    if not result["query"] and not any(e.startswith("does not convert") for e in result["errors"]):
        result["errors"].append("converts to no query")
    if checks and not result["errors"]:
        result["gate"] = gate(rule, checks)
        result["errors"].extend(result["gate"].pop("errors"))
    if checks and checks.get("custom_root") and not result["errors"]:
        result["custom"] = write_custom(rule, rule_yaml, checks, model, run)
    result["ok"] = not result["errors"]
    return result


def main() -> int:
    import importlib.metadata as md

    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.validation import SigmaValidator

    request = json.loads(sys.stdin.read() or "{}")
    plugins = InstalledSigmaPlugins.autodiscover()
    skipped = {"d3_fendtag": "no local D3FEND data (d3fend tags are rejected instead)"}
    attack = sorted(glob.glob(f"{ATTACK_DIR}/enterprise-attack*.json"))
    if attack:
        from sigma.data import mitre_attack

        mitre_attack.set_cache_dir("/tmp/pysigma-attack")  # noqa: S108 - the worker unit runs with PrivateTmp=true
        mitre_attack.set_url(attack[-1])
    else:
        skipped["attacktag"] = "no local MITRE ATT&CK release mounted"
    used = {k: v for k, v in plugins.validators.items() if k not in skipped}
    validators = SigmaValidator(used.values())
    backend = LuceneBackend()
    docs = split_documents(request.get("yaml") or "")
    limit = int(request.get("max_rules") or 5)
    rules = [
        lint_one(
            d,
            str(request.get("model") or ""),
            validators,
            backend,
            request.get("checks"),
            str(request.get("run") or ""),
        )
        for d in docs[:limit]
    ]
    for _extra in docs[limit:]:
        rules.append(
            {
                "title": "",
                "ok": False,
                "errors": [f"more than {limit} rules; the rest are not checked"],
                "warnings": [],
                "rule": "",
            }
        )
    print(
        json.dumps(
            {
                "linter": {
                    "tool": "pySigma (sigma check validators + Lucene conversion)",
                    "pysigma": md.version("pysigma"),
                    "validators": sorted(used),
                    "skipped": skipped,
                    "attack_data": attack[-1].rsplit("/", 1)[-1] if attack else "",
                    "fail_on": "any parse error, medium/high validator issue, failed conversion"
                    + (
                        ", a rule that does not fire on its own run or fires on a baseline run"
                        if request.get("checks")
                        else ""
                    ),
                },
                "rules": rules,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
