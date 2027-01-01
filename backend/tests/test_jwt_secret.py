import sys
from types import ModuleType
from unittest.mock import patch

import pytest

model_service_stub = ModuleType("ml.model_service")
model_service_stub.predict_file = lambda _file_path: None
with patch.dict(sys.modules, {"ml.model_service": model_service_stub}):
    import main


def test_missing_jwt_secret_fails_configuration():
    with pytest.raises(RuntimeError, match="THREATLENS_JWT_SECRET"):
        main.load_jwt_secret({"THREATLENS_ENV": "production"})


def test_empty_jwt_secret_fails_configuration():
    with pytest.raises(RuntimeError, match="THREATLENS_JWT_SECRET"):
        main.load_jwt_secret({
            "THREATLENS_ENV": "production",
            "THREATLENS_JWT_SECRET": "  ",
        })


def test_development_accepts_explicit_secret():
    secret = "explicit-local-development-secret"
    assert main.load_jwt_secret({
        "THREATLENS_ENV": "development",
        "THREATLENS_JWT_SECRET": secret,
    }) == secret


def test_production_rejects_known_development_secret():
    with pytest.raises(RuntimeError, match="development default"):
        main.load_jwt_secret({
            "THREATLENS_ENV": "production",
            "THREATLENS_JWT_SECRET": main.DEVELOPMENT_JWT_SECRET,
        })


def test_production_accepts_explicit_secret():
    secret = "explicit-production-secret"
    assert main.load_jwt_secret({
        "THREATLENS_ENV": "production",
        "THREATLENS_JWT_SECRET": secret,
    }) == secret
