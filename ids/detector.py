import os
import joblib
import numpy as np
import pandas as pd

MODEL_PATH = os.path.join("models", "ids_model.pkl")
FEATURES = ["src_port", "dst_port", "bytes", "packets", "duration"]


class AnomalyDetector:
    def __init__(self, model_path: str = MODEL_PATH):
        self.model_path = model_path
        self.model = None
        self.load_model()

    def load_model(self):
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
            except Exception:
                self.model = None

    def detect(self, conn: dict) -> dict:
        if self.model is not None:
            row = pd.DataFrame([{
                "src_port": float(conn.get("src_port", 0)),
                "dst_port": float(conn.get("dst_port", 0)),
                "bytes": float(conn.get("bytes", 0)),
                "packets": float(conn.get("packets", 0)),
                "duration": float(conn.get("duration", 0)),
            }])[FEATURES]
            pred = int(self.model.predict(row)[0])  # -1 = anomaly, 1 = normal
            score = float(-self.model.decision_function(row)[0])
            return {
                "anomaly": pred == -1,
                "label": "Anomaly" if pred == -1 else "Normal",
                "score": round(max(0.0, min(1.0, score + 0.5)), 3),
            }

        # Fallback heuristic rule if model not trained yet
        high_bytes = float(conn.get("bytes", 0)) > 50000
        high_packets = float(conn.get("packets", 0)) > 250
        risky_port = int(conn.get("dst_port", 0)) in (22, 23, 3389, 4444) and high_bytes
        is_anomaly = high_bytes or high_packets or risky_port
        return {
            "anomaly": is_anomaly,
            "label": "Anomaly" if is_anomaly else "Normal",
            "score": 0.91 if is_anomaly else 0.14,
        }
