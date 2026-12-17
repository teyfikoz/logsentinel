# LogSentinel

**Log anomaly detection & root cause engine** — hybrid rule-based + ML (ONNX) detector that analyzes log messages for anomalies, assigns confidence scores, and suggests probable root causes. No server required. MCP-ready for AI agents.

[![PyPI version](https://badge.fury.io/py/tey-logsentinel.svg)](https://pypi.org/project/tey-logsentinel/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Installation

```bash
pip install tey-logsentinel
```

The PyPI distribution is `tey-logsentinel`; the import name is `logsentinel`.
(`pip install logsentinel` installs an unrelated package by another author.)

## Quick Start

```python
from logsentinel import LogSentinel

ls = LogSentinel()

# Analyze a single log message
result = ls.analyze("ERROR Connection refused at 192.168.1.1:5432", level="ERROR")
print(result["anomaly"])        # True
print(result["score"])          # 1.0
print(result["root_cause_hint"])  # Exception or error keyword in log

# Batch analysis — the level is not parsed from the message text,
# so pass dicts with an explicit level (plain strings are analyzed as INFO)
messages = [
    {"message": "Server started on port 8080", "level": "INFO"},
    {"message": "OOM killer invoked, process killed", "level": "ERROR"},
    {"message": "Cache hit for key user:1234", "level": "DEBUG"},
    {"message": "Disk full, unable to write logs", "level": "CRITICAL"},
]
results = ls.analyze_batch(messages)
for r in results:
    if r["anomaly"]:
        print(f"ANOMALY: {r['root_cause_hint']} (score={r['score']})")
```

## Features

| Feature | Description |
|---------|-------------|
| **Anomaly Detection** | Hybrid rule + GBM ONNX model, <5ms per log |
| **Root Cause Hints** | Short hint per result (e.g. error keyword, timeout, connection failure); `RootCauseEngine` maps messages to 5 categories: db, network, memory, auth, disk |
| **Batch Processing** | Analyze thousands of logs at once |
| **MCP Tool** | Ready for AI agent integration |
| **Zero Config** | ONNX model lazy-loaded from HuggingFace Hub |
| **Offline Fallback** | Rule-based fallback if model unavailable |

## 🤖 ML Anomaly Model (v1.0 — GBM + ONNX)

GradientBoostingClassifier trained on 50K realistic synthetic system log entries.

```python
from logsentinel.ml_model import AnomalyModelLoader

loader = AnomalyModelLoader()
result = loader.predict("CRITICAL segfault in nginx worker", level="CRITICAL", component="gateway")
# {'anomaly': True, 'score': 1.0, 'confidence': 'high',
#  'root_cause_hint': 'Elevated log level (score=1.00)', 'model': 'onnx_v1.0'}
```

**Model details:**
- Training: 50K synthetic log entries with realistic ERROR/CRITICAL/WARNING distribution
- Features: level_enc, component_enc, word_count, exception/timeout/connection/error_code keywords
- Architecture: GradientBoostingClassifier → ONNX (skl2onnx)
- Model: [`teyfikoz/logsentinel-anomaly-model`](https://huggingface.co/teyfikoz/logsentinel-anomaly-model)
- Lazy-loaded on first call → cached at `~/.cache/logsentinel/`

## AnomalyDetector (Low-Level API)

<!-- readme-test: skip -->
```python
from logsentinel import AnomalyDetector, AnomalyResult

detector = AnomalyDetector(use_ml=True)
result = detector.detect("WARN High memory usage: 92%", level="WARNING", component="worker")
print(result.anomaly)       # False (warning level, no critical keywords)
print(result.score)         # 0.0
print(result.confidence)    # high
```

`score` is the anomaly probability; `confidence` is how far it is from the 0.5
decision boundary, so a score of 0.0 means a high-confidence *normal* verdict.
The values above come from the ONNX model; if it cannot be downloaded, a
keyword/level heuristic is used instead and scores differ (here 0.25, `medium`).
`AnomalyDetector(use_ml=False)` uses the rule-based detector.

## MCP Usage

```bash
pip install "tey-logsentinel[mcp]"
# Add to your MCP config:
# {"command": "python", "args": ["-m", "logsentinel.mcp_server"]}
```

## License

MIT — [Teyfik Öz](https://github.com/teyfikoz)
