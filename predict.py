from ids.detector import AnomalyDetector

_detector = AnomalyDetector()


def predict_activity(data: dict) -> dict:
    """Predict whether a single network activity dict is Normal or Anomaly."""
    _detector.load_model()
    return _detector.detect(data)


if __name__ == "__main__":
    sample = {"src_port": 51234, "dst_port": 22, "bytes": 145000, "packets": 850, "duration": 62.5}
    print("Prediction:", predict_activity(sample))
