"""Rule-based fallback log anomaly detector."""
import re
from .schemas import LogEntry, AnomalyResult

# WARN and FATAL added alongside existing aliases
LEVEL_WEIGHTS = {
    "CRITICAL": 1.0, "FATAL": 0.9,
    "ERROR": 0.85,
    "WARNING": 0.4, "WARN": 0.3,
    "INFO": 0.05, "DEBUG": 0.02,
}
# DB patterns listed first so they take priority over generic "connection refused"
ANOMALY_PATTERNS = [
    (re.compile(r"postgresql|mysql|sqlite|mongodb|redis|port 5432|port 3306|db connection|query failed|database error", re.I), 0.75, "db"),
    (re.compile(r"exception|traceback|stack trace", re.I), 0.7, "Exception detected"),
    (re.compile(r"connection refused|timed? ?out|unreachable|ECONNREFUSED|ETIMEDOUT|connection reset", re.I), 0.65, "Connectivity issue"),
    (re.compile(r"out of memory|oom|oom killer|heap|gc overhead|killed", re.I), 0.8, "Memory pressure"),
    (re.compile(r"disk full|no space left|quota exceeded|no space on device|ENOSPC|i/o error", re.I), 0.9, "Disk issue"),
    (re.compile(r"authentication failed|unauthorized|403|401|permission denied|access denied", re.I), 0.6, "Auth failure"),
    (re.compile(r"segfault|segmentation fault|core dump|signal \d+|panic|fatal error", re.I), 0.95, "Process crash"),
]


def rule_based_analyze(entry: LogEntry) -> AnomalyResult:
    base = LEVEL_WEIGHTS.get(entry.level.upper(), 0.05)
    hint = ""
    best_pattern_weight = 0.0
    for pattern, weight, description in ANOMALY_PATTERNS:
        if pattern.search(entry.message):
            # Update base score if pattern weight is higher
            if weight > base:
                base = weight
            # Pick the highest-weight pattern as the hint (first DB pattern wins ties)
            if weight > best_pattern_weight:
                best_pattern_weight = weight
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
