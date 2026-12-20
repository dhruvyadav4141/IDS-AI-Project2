import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "ids_model.pkl")


def generate_synthetic_data(n_normal: int = 1000, n_anomaly: int = 80, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame({
        "src_port": rng.integers(40000, 65000, n_normal),
        "dst_port": rng.choice([80, 443, 53, 8080, 587], n_normal),
        "bytes": rng.normal(4500, 2200, n_normal).clip(200, 20000),
        "packets": rng.normal(35, 18, n_normal).clip(2, 120),
        "duration": rng.normal(4.0, 2.5, n_normal).clip(0.1, 20.0),
    })

    anomalies = pd.DataFrame({
        "src_port": rng.integers(1024, 65000, n_anomaly),
        "dst_port": rng.choice([22, 23, 3389, 4444, 443], n_anomaly),
        "bytes": rng.normal(120000, 45000, n_anomaly).clip(50000, 300000),
        "packets": rng.normal(700, 250, n_anomaly).clip(250, 2000),
        "duration": rng.normal(55.0, 20.0, n_anomaly).clip(18.0, 150.0),
    })

    return pd.concat([normal, anomalies], ignore_index=True)


def train_and_save(contamination: float = 0.08):
    os.makedirs(MODEL_DIR, exist_ok=True)
    df = generate_synthetic_data()
    features = ["src_port", "dst_port", "bytes", "packets", "duration"]

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=42,
    )
    model.fit(df[features])
    joblib.dump(model, MODEL_PATH)

    preds = model.predict(df[features])
    n_flagged = int((preds == -1).sum())
    return {
        "model_path": MODEL_PATH,
        "samples": len(df),
        "flagged_anomalies": n_flagged,
        "contamination": contamination,
    }


if __name__ == "__main__":
    info = train_and_save()
    print(f"Model saved to {info['model_path']} | Samples: {info['samples']} | Flagged: {info['flagged_anomalies']}")
