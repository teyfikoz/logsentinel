"""LogSentinel — Log anomaly detection & root cause engine."""
from .version import __version__
from .schemas import LogEntry, AnomalyResult
from .detector import rule_based_analyze
from .ml_model import AnomalyModelLoader

__all__ = ["__version__", "LogSentinel", "AnomalyDetector", "LogEntry", "AnomalyResult"]


class AnomalyDetector:
    """Hybrid rule + ML anomaly detector."""

    def __init__(self, use_ml: bool = True):
        self._use_ml = use_ml
        self._loader = AnomalyModelLoader() if use_ml else None

    def detect(self, message: str, level: str = "INFO", component: str = "app") -> AnomalyResult:
        if self._use_ml and self._loader is not None:
            result = self._loader.predict(message, level, component)
            return AnomalyResult(
                anomaly=result["anomaly"],
                score=result["score"],
                confidence=result["confidence"],
                root_cause_hint=result["root_cause_hint"],
                level=level,
            )
        return rule_based_analyze(LogEntry(message=message, level=level, component=component))


class RootCauseEngine:
    """Suggests probable root cause categories from anomaly patterns."""

    CATEGORIES = {
        "db": ["connection refused", "deadlock", "timeout", "query failed", "postgres", "mysql"],
        "network": ["unreachable", "dns", "ssl", "certificate", "refused", "reset"],
        "memory": ["oom", "out of memory", "heap", "gc"],
        "auth": ["unauthorized", "forbidden", "token", "credential"],
        "disk": ["no space", "disk full", "quota"],
    }

    def analyze(self, message: str) -> dict:
        msg = message.lower()
        for category, keywords in self.CATEGORIES.items():
            if any(kw in msg for kw in keywords):
                return {"category": category, "confidence": "medium"}
        return {"category": "unknown", "confidence": "low"}


class LogSentinel:
    """Main interface: analyze log messages for anomalies and root cause."""

    def __init__(self, use_ml: bool = True):
        self._detector = AnomalyDetector(use_ml=use_ml)
        self._rce = RootCauseEngine()

    def analyze(self, message: str, level: str = "INFO", component: str = "app") -> dict:
        entry = LogEntry(message=message, level=level, component=component)
        result = self._detector.detect(message, level, component)
        root = self._rce.analyze(message)
        # Use ml root_cause_hint when available; fall back to RootCauseEngine only when empty
        hint = result.root_cause_hint if result.root_cause_hint else root.get("category", "unknown")
        return {
            "anomaly": result.anomaly,
            "score": result.score,
            "confidence": result.confidence,
            "root_cause_hint": hint,
            "level": level,
            "component": component,
        }

    def analyze_batch(self, messages: list) -> list:
        results = []
        for m in messages:
            if isinstance(m, str):
                results.append(self.analyze(m))
            elif isinstance(m, dict):
                results.append(self.analyze(**m))
            else:
                raise TypeError(f"analyze_batch expects str or dict items, got {type(m).__name__}")
        return results
