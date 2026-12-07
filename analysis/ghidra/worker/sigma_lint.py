"""Sigma linter for model-written rules (#4146), run inside the apiary-sigma
image (analysis/sigma/Dockerfile: pySigma 2.2 with the Elasticsearch backend),
started by report_llm.lint() with no network and a read-only root.

stdin:  {"yaml": "<rules as YAML documents>", "model": "...", "run": "...", "max_rules": 5}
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
  5. it converts to an Elasticsearch Lucene query.
A rule that fails any of these is "ok": false with the reasons.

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
import json
import re
import sys
import uuid

ATTACK_DIR = "/opt/attack"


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


def lint_one(text: str, model: str, validators, backend) -> dict:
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
        lint_one(d, str(request.get("model") or ""), validators, backend) for d in docs[:limit]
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
                    "fail_on": "any parse error, medium/high validator issue, failed conversion",
                },
                "rules": rules,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
