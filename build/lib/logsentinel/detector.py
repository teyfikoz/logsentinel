"""Rule-based fallback log anomaly detector."""
import re
from .schemas import LogEntry, AnomalyResult

LEVEL_WEIGHTS = {"CRITICAL": 1.0, "ERROR": 0.85, "WARNING": 0.4, "INFO": 0.05, "DEBUG": 0.02}
ANOMALY_PATTERNS = [
    (re.compile(r"exception|traceback|stack trace", re.I), 0.7, "Exception detected"),
    (re.compile(r"connection refused|timed? ?out|unreachable", re.I), 0.65, "Connectivity issue"),
    (re.compile(r"out of memory|oom|heap|gc overhead", re.I), 0.8, "Memory pressure"),
    (re.compile(r"disk full|no space left|quota exceeded", re.I), 0.9, "Disk issue"),
    (re.compile(r"authentication failed|unauthorized|403|401", re.I), 0.6, "Auth failure"),
    (re.compile(r"segfault|core dump|signal \d+", re.I), 0.95, "Process crash"),
]


def rule_based_analyze(entry: LogEntry) -> AnomalyResult:
    base = LEVEL_WEIGHTS.get(entry.level.upper(), 0.05)
    hint = ""
    for pattern, weight, description in ANOMALY_PATTERNS:
        if pattern.search(entry.message):
            if weight > base:
                base = weight
                hint = description

    anomaly = base >= 0.5
    if base >= 0.8:
        confidence = "high"
    elif base >= 0.5:
        confidence = "medium"
    else:
        confidence = "low"

    if not hint:
        hint = "Elevated log level" if anomaly else "Normal operation"

    return AnomalyResult(
        anomaly=anomaly,
        score=round(base, 3),
        confidence=confidence,
        root_cause_hint=hint,
        level=entry.level,
    )
