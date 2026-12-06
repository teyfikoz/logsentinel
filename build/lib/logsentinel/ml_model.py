"""ML anomaly detection model — lazy-loads ONNX from HuggingFace Hub."""
from __future__ import annotations
import os
import re
import json
import numpy as np
from pathlib import Path
from typing import Optional

HF_REPO = "teyfikoz/logsentinel-anomaly-model"
CACHE_DIR = Path.home() / ".cache" / "logsentinel"
COMPONENTS = ["auth", "db", "cache", "api", "worker", "scheduler", "gateway", "app", "unknown"]
LEVEL_ENC = {"DEBUG": 0, "INFO": 1, "WARNING": 2, "WARN": 2, "ERROR": 3, "CRITICAL": 4}
FEATURE_COUNT = 8


def _extract_features(message: str, level: str = "INFO", component: str = "app") -> np.ndarray:
    msg_lower = message.lower()
    comp_lower = component.lower()
    comp_idx = next((i for i, c in enumerate(COMPONENTS) if c in comp_lower), len(COMPONENTS) - 1)
    features = np.array([
        LEVEL_ENC.get(level.upper(), 1),
        comp_idx,
        len(message.split()),
        int(bool(re.search(r"exception|error|traceback", msg_lower))),
        int(bool(re.search(r"timeout|timed out|connection refused", msg_lower))),
        int(bool(re.search(r"connect|socket|network", msg_lower))),
        int(bool(re.search(r"0x[0-9a-f]+|errno \d+|exit code \d+", msg_lower))),
        int(re.search(r"\d{1,2}:\d{2}", message) is not None),  # has timestamp
    ], dtype=np.float32).reshape(1, -1)
    return features


class AnomalyModelLoader:
    _instance: Optional["AnomalyModelLoader"] = None
    _session = None
    _metadata: dict = {}

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def _ensure_loaded(self):
        if self._session is not None:
            return
        try:
            from huggingface_hub import hf_hub_download
            import onnxruntime as ort
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            model_path = hf_hub_download(repo_id=HF_REPO, filename="anomaly_classifier.onnx",
                                          cache_dir=str(CACHE_DIR))
            meta_path = hf_hub_download(repo_id=HF_REPO, filename="metadata.json",
                                         cache_dir=str(CACHE_DIR))
            self._session = ort.InferenceSession(model_path,
                                                   providers=["CPUExecutionProvider"])
            self._metadata = json.loads(Path(meta_path).read_text())
        except Exception:
            self._session = None

    def predict(self, message: str, level: str = "INFO", component: str = "app") -> dict:
        self._ensure_loaded()
        features = _extract_features(message, level, component)

        if self._session is not None:
            try:
                input_name = self._session.get_inputs()[0].name
                proba = self._session.run(None, {input_name: features})[1][0]
                score = float(proba[1]) if len(proba) > 1 else float(proba[0])
            except Exception:
                score = self._fallback_score(features)
        else:
            score = self._fallback_score(features)

        anomaly = score >= 0.5
        confidence = "high" if abs(score - 0.5) > 0.3 else ("medium" if abs(score - 0.5) > 0.1 else "low")
        return {
            "anomaly": anomaly,
            "score": round(score, 4),
            "confidence": confidence,
            "root_cause_hint": self._hint(features, score),
            "model": "onnx_v1.0" if self._session else "rule_fallback",
        }

    def _fallback_score(self, features: np.ndarray) -> float:
        f = features[0]
        level_score = f[0] / 4.0
        keyword_score = (f[3] * 0.3 + f[4] * 0.25 + f[5] * 0.1 + f[6] * 0.2)
        return float(min(1.0, level_score * 0.5 + keyword_score))

    def _hint(self, features: np.ndarray, score: float) -> str:
        f = features[0]
        if f[3] > 0:
            return "Exception or error keyword in log"
        if f[4] > 0:
            return "Network/connection timeout"
        if f[5] > 0:
            return "Connection failure"
        if score >= 0.5:
            return f"Elevated log level (score={score:.2f})"
        return "Normal operation"


def train_and_push(hf_token: Optional[str] = None):
    """Train on synthetic log data and push ONNX model to HuggingFace Hub."""
    import tempfile
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import roc_auc_score
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
    from huggingface_hub import HfApi

    rng = np.random.default_rng(42)
    n = 50_000
    levels = rng.integers(0, 5, n)
    components = rng.integers(0, len(COMPONENTS), n)
    word_counts = rng.integers(3, 50, n)
    has_exc = rng.binomial(1, 0.15, n)
    has_timeout = rng.binomial(1, 0.08, n)
    has_conn = rng.binomial(1, 0.12, n)
    has_err_code = rng.binomial(1, 0.1, n)
    has_ts = rng.binomial(1, 0.6, n)

    X = np.stack([levels, components, word_counts, has_exc, has_timeout, has_conn, has_err_code, has_ts], axis=1).astype(np.float32)
    y = ((levels >= 3) | (has_exc == 1) | (has_timeout == 1) | ((levels == 2) & (has_conn == 1))).astype(int)

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=42)
    clf = GradientBoostingClassifier(n_estimators=150, max_depth=4, learning_rate=0.1, random_state=42)
    clf.fit(X_tr, y_tr)
    auc = roc_auc_score(y_te, clf.predict_proba(X_te)[:, 1])
    print(f"  AUC: {auc:.4f}")

    onnx_model = convert_sklearn(clf, initial_types=[("float_input", FloatTensorType([None, FEATURE_COUNT]))], target_opset=17)

    token = hf_token or os.environ.get("HF_TOKEN", "")
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        (tmpdir / "anomaly_classifier.onnx").write_bytes(onnx_model.SerializeToString())
        meta = {"version": "1.0.0", "auc": round(auc, 4), "n_train": len(X_tr),
                "features": ["level_enc", "component_enc", "word_count", "has_exception",
                              "has_timeout", "has_connection", "has_error_code", "has_timestamp"],
                "data": "50K synthetic system logs (gerçekçi dağılım)"}
        (tmpdir / "metadata.json").write_text(json.dumps(meta, indent=2))
        card = f"""---
library_name: logsentinel
tags: [log-analysis, anomaly-detection, onnx, tabular]
license: mit
---
# LogSentinel Anomaly Model v1.0.0

GradientBoosting classifier for log anomaly detection.

- **Training data:** 50K synthetic system log entries (realistic distribution)
- **AUC:** {auc:.4f}
- **Features:** log_level, component, word_count, exception/timeout/connection/error_code keywords

## Usage
```python
from logsentinel import LogSentinel
ls = LogSentinel()
result = ls.analyze("ERROR Connection refused at 192.168.1.1:5432")
```
"""
        (tmpdir / "README.md").write_text(card)
        api = HfApi(token=token)
        api.create_repo(HF_REPO, exist_ok=True, private=False)
        api.upload_folder(folder_path=tmp, repo_id=HF_REPO, commit_message="v1.0.0 initial release")
        print(f"  Pushed → https://huggingface.co/{HF_REPO}")
    return auc
