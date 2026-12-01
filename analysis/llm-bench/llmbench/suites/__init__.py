"""One module per APIARY use case: build() turns real captured data into a
local suite file, run_case() asks a model one case exactly the way
production does, score() grades the answer against the case's labels."""

SEVERITY_ORDER = ("low", "medium", "high", "critical")


def severity_rank(value: str) -> int:
    try:
        return SEVERITY_ORDER.index(value)
    except ValueError:
        return -1


def prf(predicted: set, expected: set) -> tuple[float, float, float]:
    """Precision, recall, F1; two empty sets agree perfectly."""
    if not predicted and not expected:
        return 1.0, 1.0, 1.0
    tp = len(predicted & expected)
    p = tp / len(predicted) if predicted else 0.0
    r = tp / len(expected) if expected else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return round(p, 3), round(r, 3), round(f, 3)
