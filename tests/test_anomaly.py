import random
from src.anomaly import AnomalyModel


def test_unfitted_model_returns_default():
    m = AnomalyModel()
    assert m.score({"bytes":100}) == 0.0
    assert m.is_anomalous({"bytes":100}) is False


def test_fitted_model_marks_outlier_lower_score():
    rng = random.Random(0)
    baseline = [{"bytes": rng.randint(80, 120), "packets": 1, "dport": 80, "sport": rng.randint(1024, 5000)} for _ in range(200)]
    m = AnomalyModel(contamination=0.05).fit(baseline)
    inlier_score = m.score({"bytes": 100, "packets": 1, "dport": 80, "sport": 1234})
    outlier_score = m.score({"bytes": 5_000_000, "packets": 1, "dport": 31337, "sport": 1234})
    assert outlier_score < inlier_score
