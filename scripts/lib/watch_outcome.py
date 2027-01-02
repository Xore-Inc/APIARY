"""The three results of a watch run, one rule for every watch.

A run ends as one of:

OK          everything it should look at was looked at, and it was right
FINDING     something is wrong
INCOMPLETE  nothing wrong was seen, but not everything could be looked at

Only OK may say "all clear" or close an alarm, and only a run without gaps may
replace the last good state. FINDING wins over INCOMPLETE; the gaps are still
named beside it.

Shipped beside each watch that imports it (the installers and container mounts
copy it); the watches load it by path because they run with `python3 -I`.
"""

OK = "ok"
FINDING = "finding"
INCOMPLETE = "incomplete"


def outcome(findings: list, gaps: list) -> str:
    """`findings`: what is wrong. `gaps`: what could not be, or was not, looked at."""
    if findings:
        return FINDING
    return INCOMPLETE if gaps else OK
