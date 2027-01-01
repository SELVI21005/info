import builtins
import json
from pathlib import Path
import sys
from types import ModuleType
from unittest.mock import patch

import pytest

# Database tests do not need Ember's model runtime dependencies.
model_service_stub = ModuleType("ml.model_service")
model_service_stub.predict_file = lambda _file_path: None
with patch.dict(sys.modules, {"ml.model_service": model_service_stub}):
    import main


BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture
def isolated_database(monkeypatch, tmp_path):
    storage_dir = tmp_path / "storage"
    upload_dir = tmp_path / "uploads"
    storage_dir.mkdir()
    upload_dir.mkdir()
    database_path = storage_dir / "db.json"

    assert database_path != BACKEND_DIR / "storage" / "db.json"
    assert upload_dir != BACKEND_DIR / "uploads"

    monkeypatch.setattr(main, "STORAGE_DIR", storage_dir)
    monkeypatch.setattr(main, "UPLOAD_DIR", upload_dir)
    monkeypatch.setattr(main, "DB_FILE", database_path)
    monkeypatch.delenv("THREATLENS_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("THREATLENS_ADMIN_PASSWORD", raising=False)
    return database_path


def test_load_db_missing_file_returns_defaults_and_initializes_admin(
    isolated_database, monkeypatch
):
    monkeypatch.setenv("THREATLENS_ADMIN_EMAIL", "admin@example.test")
    monkeypatch.setenv("THREATLENS_ADMIN_PASSWORD", "test-password")

    database = main.load_db()

    assert database["detections"] == []
    assert database["alerts"] == []
    assert database["security_policies"]["max_upload_size_mb"] == 100
    assert database["users"][0]["email"] == "admin@example.test"
    assert database["users"][0]["role"] == "administrator"
    assert not isolated_database.exists()


def test_load_db_valid_json_preserves_values_and_adds_defaults(isolated_database):
    persisted_data = {
        "users": [{"email": "analyst@example.test"}],
        "custom_setting": "preserved",
        "security_policies": {"max_upload_size_mb": 12},
    }
    isolated_database.write_text(json.dumps(persisted_data), encoding="utf-8")

    database = main.load_db()

    assert database["custom_setting"] == "preserved"
    assert database["users"] == persisted_data["users"]
    assert database["security_policies"]["max_upload_size_mb"] == 12
    assert database["security_policies"]["notifications_enabled"] is True
    assert database["detections"] == []


def test_load_db_malformed_json_raises_and_preserves_file(isolated_database):
    original_data = b'{"detections": ['
    isolated_database.write_bytes(original_data)

    with pytest.raises(json.JSONDecodeError):
        main.load_db()

    assert isolated_database.read_bytes() == original_data


@pytest.mark.parametrize("json_value", ["[]", "null", '"not a database"'])
def test_load_db_non_dictionary_json_raises_and_preserves_file(
    isolated_database, json_value
):
    original_data = json_value.encode("utf-8")
    isolated_database.write_bytes(original_data)

    with pytest.raises(ValueError, match="JSON object"):
        main.load_db()

    assert isolated_database.read_bytes() == original_data


@pytest.mark.parametrize("error_type", [PermissionError, OSError])
def test_load_db_read_failure_propagates_and_preserves_file(
    isolated_database, monkeypatch, error_type
):
    original_data = b'{"detections": []}'
    isolated_database.write_bytes(original_data)
    original_open = builtins.open

    def failing_open(path, *args, **kwargs):
        if Path(path) == isolated_database:
            raise error_type("simulated database read failure")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", failing_open)

    with pytest.raises(error_type, match="simulated database read failure"):
        main.load_db()

    assert isolated_database.read_bytes() == original_data


def test_save_db_writes_json_and_leaves_no_temporary_file(isolated_database):
    database = {"detections": [{"id": "test-detection"}]}

    main.save_db(database)

    assert json.loads(isolated_database.read_text(encoding="utf-8")) == database
    assert list(isolated_database.parent.iterdir()) == [isolated_database]


def test_save_db_write_failure_keeps_original_and_cleans_temporary_file(
    isolated_database, monkeypatch
):
    original_data = b'{"existing": "data"}'
    isolated_database.write_bytes(original_data)

    def partially_write_then_fail(database, file, **kwargs):
        file.write('{"partial":')
        raise OSError("simulated database write failure")

    monkeypatch.setattr(main.json, "dump", partially_write_then_fail)

    with pytest.raises(OSError, match="simulated database write failure"):
        main.save_db({"replacement": "data"})

    assert isolated_database.read_bytes() == original_data
    assert list(isolated_database.parent.iterdir()) == [isolated_database]


def test_save_db_replace_failure_keeps_original_and_cleans_temporary_file(
    isolated_database, monkeypatch
):
    original_data = b'{"existing": "data"}'
    isolated_database.write_bytes(original_data)

    def fail_replace(source, destination):
        raise OSError("simulated database replacement failure")

    monkeypatch.setattr(main.os, "replace", fail_replace)

    with pytest.raises(OSError, match="simulated database replacement failure"):
        main.save_db({"replacement": "data"})

    assert isolated_database.read_bytes() == original_data
    assert list(isolated_database.parent.iterdir()) == [isolated_database]
