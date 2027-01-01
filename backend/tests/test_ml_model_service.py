import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml import model_service


class MockRandomForest:
    def __init__(self, malware_probability=0.25, classes=(0, 1)):
        self.n_features_in_ = model_service.EXPECTED_FEATURE_COUNT
        self.classes_ = model_service.np.asarray(classes)
        self.malware_probability = malware_probability

    def predict_proba(self, features):
        benign_probability = 1.0 - self.malware_probability
        return model_service.np.asarray([[benign_probability, self.malware_probability]])


def valid_pe_bytes():
    data = bytearray(416)
    data[0:2] = b"MZ"
    data[60:64] = (128).to_bytes(4, "little")
    data[128:132] = b"PE\x00\x00"
    data[134:136] = (1).to_bytes(2, "little")
    data[148:150] = (224).to_bytes(2, "little")
    data[152:154] = (0x10B).to_bytes(2, "little")
    return bytes(data)


def test_missing_model_returns_explicit_status(monkeypatch, tmp_path):
    monkeypatch.setattr(model_service, "MODEL_PATH", tmp_path / "missing.pkl")

    result = model_service.predict(model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT))

    assert result["status"] == "model_not_available"
    assert result["classification"] == "Unknown"
    assert result["confidence"] == 0.0


def test_corrupted_model_returns_explicit_status(monkeypatch, tmp_path):
    corrupted_model = tmp_path / "corrupted.pkl"
    corrupted_model.write_bytes(b"not a joblib model")
    monkeypatch.setattr(model_service, "MODEL_PATH", corrupted_model)

    result = model_service.predict(model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT))

    assert result["status"] == "model_load_error"
    assert result["classification"] == "Unknown"
    assert result["confidence"] == 0.0


def test_direct_predict_handles_load_model_exception(monkeypatch):
    monkeypatch.setattr(model_service, "model_exists", lambda: True)
    monkeypatch.setattr(
        model_service,
        "load_model",
        lambda: (_ for _ in ()).throw(RuntimeError("private internal detail")),
    )

    result = model_service.predict(model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT))

    assert result["status"] == "model_load_error"
    assert "private" not in str(result)


@pytest.mark.parametrize(
    "features",
    [
        model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT - 1),
        model_service.np.zeros((1, model_service.EXPECTED_FEATURE_COUNT)),
        model_service.np.full(model_service.EXPECTED_FEATURE_COUNT, model_service.np.nan),
        model_service.np.full(model_service.EXPECTED_FEATURE_COUNT, model_service.np.inf),
        ["not-numeric"] * model_service.EXPECTED_FEATURE_COUNT,
    ],
)
def test_predict_rejects_malformed_feature_vectors(monkeypatch, features):
    monkeypatch.setattr(model_service, "load_model", lambda: MockRandomForest())

    result = model_service.predict(features)

    assert result["status"] == "feature_error"
    assert result["classification"] == "Unknown"
    assert result["confidence"] == 0.0


def test_predict_accepts_float32_vector_and_returns_consistent_result(monkeypatch):
    monkeypatch.setattr(
        model_service,
        "load_model",
        lambda: MockRandomForest(malware_probability=0.75),
    )

    result = model_service.predict(
        model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT, dtype=model_service.np.float32)
    )

    assert result["status"] == "success"
    assert result["classification"] == "Malware"
    assert result["confidence"] == 75.0
    assert result["malware_probability"] == 75.0


@pytest.mark.parametrize(
    ("malware_probability", "classification"),
    [
        (0.80, "Malware"),
        (0.50, "Suspicious"),
        (0.20, "Benign"),
    ],
)
def test_prediction_threshold_consistency(
    monkeypatch,
    malware_probability,
    classification,
):
    monkeypatch.setattr(
        model_service,
        "load_model",
        lambda: MockRandomForest(malware_probability=malware_probability),
    )

    result = model_service.predict(
        model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT, dtype=model_service.np.float32)
    )

    assert result["classification"] == classification
    assert 0.0 <= result["confidence"] <= 100.0
    assert 0.0 <= result["malware_probability"] <= 100.0


def test_model_inference_failure_returns_prediction_error(monkeypatch):
    model = MockRandomForest()
    model.predict_proba = Mock(side_effect=RuntimeError("private internal detail"))
    monkeypatch.setattr(model_service, "load_model", lambda: model)

    result = model_service.predict(
        model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT, dtype=model_service.np.float32)
    )

    assert result["status"] == "prediction_error"
    assert result["classification"] == "Unknown"
    assert "private" not in str(result)


def test_invalid_probability_output_returns_prediction_error(monkeypatch):
    model = MockRandomForest()
    model.predict_proba = Mock(
        return_value=model_service.np.asarray([[model_service.np.nan, model_service.np.nan]])
    )
    monkeypatch.setattr(model_service, "load_model", lambda: model)

    result = model_service.predict(
        model_service.np.zeros(model_service.EXPECTED_FEATURE_COUNT, dtype=model_service.np.float32)
    )

    assert result["status"] == "prediction_error"
    assert result["classification"] == "Unknown"


def test_empty_file_is_rejected(tmp_path):
    file_path = tmp_path / "empty.bin"
    file_path.write_bytes(b"")

    assert model_service.validate_pe_file(file_path) is False
    result = model_service.predict_file(file_path)
    assert result["status"] == "prediction_error"
    assert result["classification"] == "Unknown"


@pytest.mark.parametrize(
    "content",
    [
        b"plain text",
        b"MZ" + b"\x00" * 62,
        b"MZ" + b"\x00" * 58 + b"\x40\x00\x00\x00" + b"BAD!",
    ],
)
def test_malformed_pe_is_rejected(tmp_path, content):
    file_path = tmp_path / "malformed.bin"
    file_path.write_bytes(content)

    assert model_service.validate_pe_file(file_path) is False
    result = model_service.predict_file(file_path)
    assert result["status"] == "prediction_error"
    assert result["classification"] == "Unknown"


def test_truncated_valid_pe_header_is_rejected(tmp_path):
    pe = valid_pe_bytes()[:200]
    file_path = tmp_path / "truncated.exe"
    file_path.write_bytes(pe)

    assert model_service.validate_pe_file(file_path) is False
    result = model_service.predict_file(file_path)
    assert result["status"] == "prediction_error"


def test_valid_pe_reaches_mock_extractor_and_prediction(tmp_path, monkeypatch):
    file_path = tmp_path / "safe-fixture.exe"
    file_path.write_bytes(valid_pe_bytes())

    fake_extractor = SimpleNamespace(
        dim=model_service.EXPECTED_FEATURE_COUNT,
        feature_vector=lambda _bytez: model_service.np.zeros(
            model_service.EXPECTED_FEATURE_COUNT,
            dtype=model_service.np.float32,
        ),
    )
    monkeypatch.setattr(model_service, "extractor", fake_extractor)
    monkeypatch.setattr(
        model_service,
        "predict",
        lambda features: {
            "status": "success",
            "classification": "Benign",
            "confidence": 80.0,
            "malware_probability": 20.0,
        },
    )

    assert model_service.validate_pe_file(file_path) is True
    result = model_service.predict_file(file_path)

    assert result["status"] == "success"
    assert result["classification"] == "Benign"
    assert result["confidence"] == 80.0
    assert result["feature_count"] == model_service.EXPECTED_FEATURE_COUNT
