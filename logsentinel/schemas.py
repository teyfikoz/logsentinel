from dataclasses import dataclass, field
from typing import Optional


@dataclass
class LogEntry:
    message: str
    level: str = "INFO"
    component: str = "app"
    timestamp: Optional[str] = None


@dataclass
class AnomalyResult:
    anomaly: bool
    score: float
    confidence: str
    root_cause_hint: str
    level: str = "INFO"
    features: dict = field(default_factory=dict)
