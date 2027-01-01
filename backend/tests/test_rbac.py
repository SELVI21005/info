import json
import sys
import base64
import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

model_service_stub = ModuleType("ml.model_service")
model_service_stub.predict_file = lambda _file_path: None
with patch.dict(sys.modules, {"ml.model_service": model_service_stub}):
    import main
from rbac import (
    ROLE_PERMISSIONS,
    DEFAULT_ROLE,
    ensure_user_permissions,
    get_role_permissions,
    has_permission,
    normalize_role,
)


ROLES = (
    "security_analyst",
    "soc_member",
    "administrator",
    "researcher",
)
MISSING_ROLE = object()


def _token(email, *, role=DEFAULT_ROLE, expires_at=None):
    payload = {
        "sub": email,
        "exp": expires_at or int((datetime.now() + timedelta(hours=1)).timestamp()),
    }
    if role is not MISSING_ROLE:
        payload["role"] = role
    return main.encode_jwt(payload)


def _signed_token_with_header(header, payload):
    def encode_part(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")

    header_part = encode_part(header)
    payload_part = encode_part(payload)
    signing_input = f"{header_part}.{payload_part}".encode("ascii")
    signature = hmac.new(
        main.JWT_SECRET.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()
    signature_part = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{header_part}.{payload_part}.{signature_part}"


@pytest.fixture
def api(monkeypatch, tmp_path):
    storage_dir = tmp_path / "storage"
    upload_dir = tmp_path / "uploads"
    storage_dir.mkdir()
    upload_dir.mkdir()
    monkeypatch.setattr(main, "DB_FILE", storage_dir / "db.json")
    monkeypatch.setattr(main, "UPLOAD_DIR", upload_dir)
    monkeypatch.setattr(main, "JWT_SECRET", "test-only-jwt-secret")
    monkeypatch.delenv("THREATLENS_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("THREATLENS_ADMIN_PASSWORD", raising=False)

    database = main.load_db()
    users = {}
    for role in ROLES:
        user = {
            "id": f"user-{role}",
            "name": role.replace("_", " ").title(),
            "email": f"{role}@example.test",
            "password_hash": "test-only-password-hash",
            "role": role,
            "permissions": sorted(ROLE_PERMISSIONS[role]),
        }
        users[role] = user
        database["users"].append(user)
    database["security_policies"]["analysis_mode"] = "static_only"
    main.save_db(database)

    monkeypatch.setattr(
        main,
        "test_integration_connection",
        lambda _integration: (_ for _ in ()).throw(
            AssertionError("External integration must not be called by RBAC tests")
        ),
    )
    with TestClient(main.app) as client:
        yield client, users


@pytest.fixture
def mocked_analysis(monkeypatch):
    monkeypatch.setattr(main, "analyze_file", lambda _path: {
        "static_risk_score": 0,
        "static_classification": "Benign",
        "sha256": "test-hash",
        "pe_analysis": {"is_pe": False},
        "yara_analysis": {"matched": False},
    })
    monkeypatch.setattr(main, "calculate_risk_score", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(main, "get_risk_level", lambda _score: "Low")
    monkeypatch.setattr(main, "get_risk_explanation", lambda *_args: {})
    monkeypatch.setattr(main, "should_create_alert", lambda *_args: False)
    monkeypatch.setattr(main, "identify_malware_family", lambda _analysis: {})
    monkeypatch.setattr(main, "generate_report", lambda *_args: {"summary": "test"})


@pytest.mark.parametrize(
    ("role", "expected_permissions"),
    [
        (
            "security_analyst",
            {
                "upload_file": True,
                "review_alerts": True,
                "manage_incidents": True,
                "manage_users": False,
                "manage_roles": False,
            },
        ),
        (
            "soc_member",
            {
                "upload_file": False,
                "review_alerts": True,
                "manage_incidents": True,
                "manage_users": False,
                "manage_roles": False,
            },
        ),
        (
            "administrator",
            {
                "upload_file": True,
                "review_alerts": True,
                "manage_incidents": True,
                "manage_users": True,
                "manage_roles": True,
            },
        ),
        (
            "researcher",
            {
                "upload_file": True,
                "review_alerts": False,
                "manage_incidents": False,
                "manage_users": False,
                "manage_roles": False,
            },
        ),
    ],
)
def test_role_permissions_are_enforced_at_api_routes(
    api, mocked_analysis, role, expected_permissions
):
    client, users = api
    token = _token(users[role]["email"], role=role)
    headers = {"Authorization": f"Bearer {token}"}

    assert main.get_role_permissions(role) == ROLE_PERMISSIONS[role]
    assert client.get("/api/auth/me", headers=headers).json()["permissions"] == sorted(
        ROLE_PERMISSIONS[role]
    )

    alert_response = client.get("/api/alerts", headers=headers)
    assert alert_response.status_code == (
        200 if expected_permissions["review_alerts"] else 403
    )

    incident_response = client.get("/api/incidents", headers=headers)
    assert incident_response.status_code == (
        200 if expected_permissions["manage_incidents"] else 403
    )

    user_response = client.get("/api/users", headers=headers)
    assert user_response.status_code == (
        200 if expected_permissions["manage_users"] else 403
    )

    upload_response = client.post(
        "/api/analyze",
        headers=headers,
        files={"file": ("sample.txt", b"test sample", "text/plain")},
    )
    assert upload_response.status_code == (
        200 if expected_permissions["upload_file"] else 403
    )
    assert list(main.UPLOAD_DIR.iterdir()) == []


def test_static_analysis_error_is_generic_and_removes_uploaded_file(api, monkeypatch):
    client, users = api
    monkeypatch.setattr(
        main,
        "analyze_file",
        lambda _path: (_ for _ in ()).throw(
            RuntimeError("parser failed at C:/private/internal/path")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    response = client.post(
        "/api/analyze",
        headers=headers,
        files={"file": ("sample.exe", b"sample", "application/octet-stream")},
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Static analysis failed"
    assert "C:/private/internal/path" not in response.text
    assert list(main.UPLOAD_DIR.iterdir()) == []
    stored_database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    assert stored_database["detections"] == []


def test_unexpected_analysis_failure_removes_partial_upload(api, mocked_analysis, monkeypatch):
    _client, users = api
    monkeypatch.setattr(
        main,
        "calculate_risk_score",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            RuntimeError("sensitive analysis detail")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    with TestClient(main.app, raise_server_exceptions=False) as client:
        response = client.post(
            "/api/analyze",
            headers=headers,
            files={"file": ("sample.exe", b"sample", "application/octet-stream")},
        )

    assert response.status_code == 500
    assert "sensitive analysis detail" not in response.text
    assert list(main.UPLOAD_DIR.iterdir()) == []
    stored_database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    assert stored_database["detections"] == []


@pytest.mark.parametrize(
    ("role", "expected_role"),
    [
        ("Security Analyst", "security_analyst"),
        (" SECURITY ANALYST ", "security_analyst"),
        ("SOC Team Member", "soc_member"),
        ("soc_team_member", "soc_member"),
        ("Administrator", "administrator"),
        ("Researcher", "researcher"),
        (None, None),
        ("unknown-role", None),
        ("-", None),
        ("", None),
        (42, None),
        (["administrator"], None),
    ],
)
def test_role_normalization_rejects_invalid_roles(role, expected_role):
    assert normalize_role(role) == expected_role
    assert get_role_permissions(role) == (
        ROLE_PERMISSIONS[expected_role] if expected_role else set()
    )


def test_user_permissions_are_derived_from_normalized_role_not_saved_permissions():
    user = {
        "role": "researcher",
        "permissions": ["manage_users", "manage_roles"],
        "role_label": "Administrator",
    }

    assert ensure_user_permissions(user) is user
    assert user["role"] == "researcher"
    assert user["role_label"] == "Researcher"
    assert user["permissions"] == sorted(ROLE_PERMISSIONS["researcher"])


@pytest.mark.parametrize(
    "role",
    [MISSING_ROLE, None, "unknown-role", "-", 42, ["administrator"]],
)
def test_invalid_or_missing_user_roles_have_no_permissions(role):
    user = {"permissions": ["manage_users"]}
    if role is not MISSING_ROLE:
        user["role"] = role

    ensure_user_permissions(user)

    assert user["permissions"] == []
    assert user["role_label"] == "Invalid role"
    assert not has_permission(user, "upload_file")
    assert not has_permission(user, "manage_users")


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("get", "/api/auth/me", None),
        ("get", "/api/alerts", None),
        ("get", "/api/detections", None),
        ("get", "/api/dashboard", None),
        ("get", "/api/users", None),
        ("patch", "/api/users/user-researcher/role", {"role": "administrator"}),
        ("get", "/api/admin/platform-settings", None),
        (
            "put",
            "/api/admin/security-policies",
            {
                "max_upload_size_mb": 20,
                "allowed_file_extensions": [".exe"],
                "alert_risk_threshold": 60,
                "notifications_enabled": True,
                "analysis_mode": "static_only",
            },
        ),
    ],
)
def test_protected_routes_reject_unauthenticated_requests(api, method, path, body):
    client, _users = api
    response = getattr(client, method)(path, json=body) if body else getattr(
        client, method
    )(path)
    assert response.status_code == 401


@pytest.mark.parametrize(
    ("method", "openapi_path", "path", "body"),
    [
        ("patch", "/api/users/{user_id}/role", "/api/users/user-researcher/role", {"role": "researcher"}),
        ("get", "/api/admin/platform-settings", "/api/admin/platform-settings", None),
        (
            "put",
            "/api/admin/security-policies",
            "/api/admin/security-policies",
            {
                "max_upload_size_mb": 20,
                "allowed_file_extensions": [".exe"],
                "alert_risk_threshold": 60,
                "notifications_enabled": True,
                "analysis_mode": "static_only",
            },
        ),
        ("get", "/api/admin/integrations", "/api/admin/integrations", None),
        (
            "post",
            "/api/admin/integrations",
            "/api/admin/integrations",
            {"name": "Test", "endpoint": "https://example.test"},
        ),
        (
            "patch",
            "/api/admin/integrations/{integration_id}",
            "/api/admin/integrations/test-integration",
            {},
        ),
        (
            "delete",
            "/api/admin/integrations/{integration_id}",
            "/api/admin/integrations/test-integration",
            None,
        ),
        (
            "post",
            "/api/admin/integrations/{integration_id}/test",
            "/api/admin/integrations/test-integration/test",
            None,
        ),
        ("get", "/api/admin/audit-log", "/api/admin/audit-log", None),
        ("get", "/api/reports", "/api/reports", None),
    ],
)
def test_manual_authorization_routes_use_bearer_security(
    api, method, openapi_path, path, body
):
    client, users = api
    operation = client.get("/openapi.json").json()["paths"][openapi_path][method]
    assert operation["security"] == [{"HTTPBearer": []}]

    request = getattr(client, method)
    response = request(path, json=body) if body is not None else request(path)
    assert response.status_code == 401

    researcher_headers = {
        "Authorization": (
            f"Bearer {_token(users['researcher']['email'], role='researcher')}"
        )
    }
    response = (
        request(path, headers=researcher_headers, json=body)
        if body is not None
        else request(path, headers=researcher_headers)
    )
    assert response.status_code == (200 if path == "/api/reports" else 403)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("get", "/api/users", None),
        ("patch", "/api/users/user-researcher/role", {"role": "administrator"}),
        ("get", "/api/admin/platform-settings", None),
        (
            "put",
            "/api/admin/security-policies",
            {
                "max_upload_size_mb": 20,
                "allowed_file_extensions": [".exe"],
                "alert_risk_threshold": 60,
                "notifications_enabled": True,
                "analysis_mode": "static_only",
            },
        ),
    ],
)
@pytest.mark.parametrize(
    "role", ["security_analyst", "soc_member", "researcher"]
)
def test_non_administrators_cannot_manage_users_roles_or_security_policy(
    api, method, path, body, role
):
    client, users = api
    headers = {
        "Authorization": f"Bearer {_token(users[role]['email'], role=role)}"
    }
    response = getattr(client, method)(path, headers=headers, json=body) if body else (
        getattr(client, method)(path, headers=headers)
    )
    assert response.status_code == 403


def test_admin_can_manage_roles_and_security_policies_without_exposing_secrets(api):
    client, users = api
    headers = {
        "Authorization": f"Bearer {_token(users['administrator']['email'], role='administrator')}"
    }

    listed_users = client.get("/api/users", headers=headers)
    assert listed_users.status_code == 200
    response_users = listed_users.json()["users"]
    assert len(response_users) == len(ROLES)
    assert all(
        "password_hash" not in user
        and "password_reset_token_hash" not in user
        and "password_reset_expires_at" not in user
        for user in response_users
    )

    role_response = client.patch(
        "/api/users/user-researcher/role",
        headers=headers,
        json={"role": "  SOC Team Member "},
    )
    assert role_response.status_code == 200
    assert role_response.json()["user"]["role"] == "soc_member"

    settings_response = client.get("/api/admin/platform-settings", headers=headers)
    assert settings_response.status_code == 200

    policy_response = client.put(
        "/api/admin/security-policies",
        headers=headers,
        json={
            "max_upload_size_mb": 24,
            "allowed_file_extensions": [".exe", ".dll"],
            "alert_risk_threshold": 65,
            "notifications_enabled": False,
            "analysis_mode": "static_only",
        },
    )
    assert policy_response.status_code == 200
    assert policy_response.json()["security_policies"]["max_upload_size_mb"] == 24


def test_security_policy_cannot_raise_upload_limit_above_hard_cap(api):
    client, users = api
    headers = {
        "Authorization": (
            f"Bearer {_token(users['administrator']['email'], role='administrator')}"
        )
    }

    response = client.put(
        "/api/admin/security-policies",
        headers=headers,
        json={
            "max_upload_size_mb": main.MAX_UPLOAD_SIZE_MB + 1,
            "allowed_file_extensions": [],
            "alert_risk_threshold": 70,
            "notifications_enabled": True,
            "analysis_mode": "static_only",
        },
    )

    assert response.status_code == 400


def test_upload_limit_clamps_legacy_database_value(api, monkeypatch):
    client, users = api
    monkeypatch.setattr(main, "MAX_UPLOAD_SIZE_MB", 1)
    database = main.load_db()
    database["security_policies"]["max_upload_size_mb"] = 10
    main.save_db(database)
    monkeypatch.setattr(
        main,
        "analyze_file",
        lambda _path: (_ for _ in ()).throw(
            AssertionError("Oversized sample must not reach static analysis")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    response = client.post(
        "/api/analyze",
        headers=headers,
        files={
            "file": (
                "oversized.exe",
                b"x" * (1024 * 1024 + 1),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 413
    assert list(main.UPLOAD_DIR.iterdir()) == []


@pytest.mark.parametrize(
    ("invalid_role", "expected_status"),
    [
        ("administrator-root", 400),
        ("-", 400),
        (None, 422),
        (42, 422),
        ([], 422),
    ],
)
def test_invalid_role_assignment_is_rejected_without_mutating_user(
    api, invalid_role, expected_status
):
    client, users = api
    headers = {
        "Authorization": f"Bearer {_token(users['administrator']['email'], role='administrator')}"
    }

    response = client.patch(
        "/api/users/user-researcher/role",
        headers=headers,
        json={"role": invalid_role},
    )

    assert response.status_code == expected_status
    stored_database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    target_user = next(
        user for user in stored_database["users"]
        if user["id"] == "user-researcher"
    )
    assert target_user["role"] == "researcher"


def test_signup_ignores_privilege_escalation_fields_and_user_cannot_promote_self(api):
    client, _users = api
    signup_response = client.post(
        "/api/auth/signup",
        json={
            "name": "New User",
            "email": "new-user@example.test",
            "password": "StrongPass!123",
            "permissions": ["manage_users", "manage_roles"],
        },
    )
    assert signup_response.status_code == 201
    assert signup_response.json()["user"]["role"] == DEFAULT_ROLE
    assert "manage_users" not in signup_response.json()["user"]["permissions"]

    signin_response = client.post(
        "/api/auth/signin",
        json={
            "email": "new-user@example.test",
            "password": "StrongPass!123",
            "role": "security_analyst",
        },
    )
    assert signin_response.status_code == 200
    token = signin_response.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    profile_response = client.get("/api/auth/me", headers=headers)
    assert profile_response.status_code == 200
    assert profile_response.json()["role"] == "security_analyst"

    profile_update_response = client.patch(
        "/api/auth/me",
        headers=headers,
        json={"role": "administrator", "permissions": ["manage_users"]},
    )
    assert profile_update_response.status_code == 405

    promotion_response = client.patch(
        "/api/users/user-security_analyst/role",
        headers=headers,
        json={"role": "administrator"},
    )
    assert promotion_response.status_code == 403
    assert client.get("/api/users", headers=headers).status_code == 403


def test_signup_assigns_unique_identity_and_rejects_case_insensitive_duplicate_email(api):
    client, users = api
    existing_ids = {user["id"] for user in users.values()}

    signup_response = client.post(
        "/api/auth/signup",
        json={
            "name": "Account Holder",
            "email": "New.User@example.test",
            "password": "StrongPass!123",
        },
    )

    assert signup_response.status_code == 201
    created_user = signup_response.json()["user"]
    assert created_user["id"]
    assert created_user["id"] not in existing_ids
    assert created_user["email"] == "new.user@example.test"
    assert created_user["role"] == DEFAULT_ROLE

    duplicate_response = client.post(
        "/api/auth/signup",
        json={
            "name": "Duplicate Email",
            "email": "NEW.USER@EXAMPLE.TEST",
            "password": "StrongPass!123",
        },
    )

    assert duplicate_response.status_code == 400


@pytest.mark.parametrize(
    "role",
    ["security_analyst", "soc_member", "researcher"],
)
def test_signup_always_assigns_default_role(api, role):
    client, _users = api
    signup_response = client.post(
        "/api/auth/signup",
        json={
            "name": "Role User",
            "email": f"{role}@signup.example.test",
            "password": "StrongPass!123",
            "role": role,
            "permissions": ["manage_users", "manage_roles"],
        },
    )

    assert signup_response.status_code == 201
    created_user = signup_response.json()["user"]
    assert created_user["role"] == DEFAULT_ROLE
    assert created_user["permissions"] == sorted(ROLE_PERMISSIONS[DEFAULT_ROLE])
    assert "manage_users" not in created_user["permissions"]

    signin_response = client.post(
        "/api/auth/signin",
        json={
            "email": created_user["email"],
            "password": "StrongPass!123",
            "role": DEFAULT_ROLE,
        },
    )
    assert signin_response.status_code == 200
    assert signin_response.json()["user"]["role"] == DEFAULT_ROLE


def test_concurrent_signup_requests_do_not_lose_database_updates(api, monkeypatch):
    client, _users = api
    monkeypatch.setattr(main, "hash_password", lambda _password: "test-hash")

    def signup(index):
        return client.post(
            "/api/auth/signup",
            json={
                "name": f"Concurrent User {index}",
                "email": f"concurrent-{index}@example.test",
                "password": "StrongPass!123",
            },
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        responses = list(executor.map(signup, range(16)))

    assert all(response.status_code == 201 for response in responses)
    stored_users = json.loads(main.DB_FILE.read_text(encoding="utf-8"))["users"]
    created_users = [
        user for user in stored_users
        if user["email"].startswith("concurrent-")
    ]
    assert len(created_users) == 16
    assert len({user["email"] for user in created_users}) == 16


def test_concurrent_signup_for_same_email_creates_only_one_user(api, monkeypatch):
    client, _users = api
    monkeypatch.setattr(main, "hash_password", lambda _password: "test-hash")

    def signup(_index):
        return client.post(
            "/api/auth/signup",
            json={
                "name": "Duplicate Request",
                "email": "same-user@example.test",
                "password": "StrongPass!123",
            },
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(signup, range(2)))

    assert sorted(response.status_code for response in responses) == [201, 400]
    stored_users = json.loads(main.DB_FILE.read_text(encoding="utf-8"))["users"]
    assert sum(
        user["email"] == "same-user@example.test"
        for user in stored_users
    ) == 1


@pytest.mark.parametrize("role", ROLES)
def test_signin_and_current_user_return_the_assigned_identity_and_role(api, role):
    client, users = api
    database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    stored_user = next(
        user for user in database["users"] if user["id"] == users[role]["id"]
    )
    stored_user["password_hash"] = main.hash_password("StrongPass!123")
    main.DB_FILE.write_text(json.dumps(database), encoding="utf-8")

    signin_response = client.post(
        "/api/auth/signin",
        json={
            "email": users[role]["email"],
            "password": "StrongPass!123",
            "role": role,
        },
    )

    assert signin_response.status_code == 200
    signed_in = signin_response.json()["user"]
    assert signed_in["id"] == users[role]["id"]
    assert signed_in["email"] == users[role]["email"]
    assert signed_in["role"] == role

    profile_response = client.get(
        "/api/auth/me",
        headers={
            "Authorization": f"Bearer {signin_response.json()['access_token']}"
        },
    )

    assert profile_response.status_code == 200
    assert {
        "id": profile_response.json()["id"],
        "email": profile_response.json()["email"],
        "role": profile_response.json()["role"],
    } == {
        "id": users[role]["id"],
        "email": users[role]["email"],
        "role": role,
    }


@pytest.mark.parametrize(
    ("account_role", "selected_role"),
    [
        ("security_analyst", "soc_member"),
        ("soc_member", "researcher"),
        ("administrator", "security_analyst"),
        ("researcher", "administrator"),
    ],
)
def test_signin_rejects_selected_role_mismatch_without_creating_session(
    api, account_role, selected_role
):
    client, users = api
    database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    stored_user = next(
        user for user in database["users"] if user["id"] == users[account_role]["id"]
    )
    stored_user["password_hash"] = main.hash_password("StrongPass!123")
    main.DB_FILE.write_text(json.dumps(database), encoding="utf-8")

    response = client.post(
        "/api/auth/signin",
        json={
            "email": users[account_role]["email"],
            "password": "StrongPass!123",
            "role": selected_role,
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "The selected role does not match your account."
    assert "access_token" not in response.json()
    assert client.get(
        "/api/users",
        headers={"Authorization": "Bearer invalid-or-missing-token"},
    ).status_code == 401


@pytest.mark.parametrize("duplicate_field", ["id", "email"])
def test_duplicate_stored_identity_cannot_authenticate(api, duplicate_field):
    client, users = api
    database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    original_user = next(
        user for user in database["users"]
        if user["id"] == users["security_analyst"]["id"]
    )
    duplicate_user = {
        **original_user,
        "id": "duplicate-user-id",
        "email": "duplicate@example.test",
    }
    if duplicate_field == "id":
        duplicate_user["id"] = original_user["id"]
        duplicate_user["email"] = "different@example.test"
    else:
        duplicate_user["id"] = "different-user-id"
        duplicate_user["email"] = original_user["email"].upper()
    database["users"].append(duplicate_user)
    main.DB_FILE.write_text(json.dumps(database), encoding="utf-8")

    token = _token(
        users["security_analyst"]["email"], role="security_analyst"
    )
    response = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_signup_rejects_requested_privileged_role(api):
    client, _users = api
    response = client.post(
        "/api/auth/signup",
        json={
            "name": "Privilege Request",
            "email": "privilege-request@example.test",
            "password": "StrongPass!123",
            "role": "administrator",
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Administrator role can only be assigned by an administrator"
    )


@pytest.mark.parametrize(
    ("invalid_role", "expected_status"),
    [
        ("unknown-role", 400),
        ("-", 400),
        (None, 400),
        (42, 422),
        ([], 422),
    ],
)
def test_signup_rejects_invalid_role_fields(api, invalid_role, expected_status):
    client, _users = api
    response = client.post(
        "/api/auth/signup",
        json={
            "name": "Invalid Role User",
            "email": f"invalid-role-{str(invalid_role)}@example.test",
            "password": "StrongPass!123",
            "role": invalid_role,
        },
    )

    assert response.status_code == expected_status
    if expected_status == 400:
        assert response.json()["detail"] == "Invalid role"


@pytest.mark.parametrize(
    "authorization",
    [
        "Basic invalid",
        "Bearer invalid-token",
        "Bearer ",
    ],
)
def test_malformed_or_non_bearer_tokens_are_rejected(api, authorization):
    client, _users = api
    response = client.get("/api/auth/me", headers={"Authorization": authorization})
    assert response.status_code == 401


def test_expired_token_is_rejected(api):
    client, users = api
    token = _token(
        users["administrator"]["email"],
        role="administrator",
        expires_at=int((datetime.now() - timedelta(minutes=1)).timestamp()),
    )

    response = client.get(
        "/api/admin/platform-settings",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401


def test_token_with_invalid_signature_is_rejected(api):
    client, users = api
    token = _token(users["administrator"]["email"], role="administrator")
    header, payload, signature = token.split(".")
    replacement = "A" if signature[-1] != "A" else "B"
    tampered_token = f"{header}.{payload}.{signature[:-1]}{replacement}"

    response = client.get(
        "/api/admin/platform-settings",
        headers={"Authorization": f"Bearer {tampered_token}"},
    )

    assert response.status_code == 401


def test_jwt_header_algorithm_and_type_are_validated(api):
    payload = {
        "sub": "administrator@example.test",
        "exp": int((datetime.now() + timedelta(hours=1)).timestamp()),
        "role": "administrator",
    }

    wrong_algorithm = _signed_token_with_header(
        {"alg": "HS384", "typ": "JWT"},
        payload,
    )
    wrong_type = _signed_token_with_header(
        {"alg": "HS256", "typ": "NOT-JWT"},
        payload,
    )

    assert main.decode_jwt(wrong_algorithm) is None
    assert main.decode_jwt(wrong_type) is None


@pytest.mark.parametrize("token", ["", "a.b.c.d", "not-a-jwt", "eyJhbGciOiJub25lIn0.e30."])
def test_malformed_jwt_tokens_return_none(api, token):
    assert main.decode_jwt(token) is None


def test_jwt_with_non_object_payload_is_rejected(api):
    token = _signed_token_with_header(
        {"alg": "HS256", "typ": "JWT"},
        ["not", "a", "claims", "object"],
    )
    assert main.decode_jwt(token) is None


def test_behavioral_error_response_omits_exception_details(api, mocked_analysis, monkeypatch):
    client, users = api
    database = main.load_db()
    database["security_policies"]["analysis_mode"] = "static_ml_behavioral"
    main.save_db(database)
    monkeypatch.setattr(
        main,
        "analyze_behavior",
        lambda _path: (_ for _ in ()).throw(
            RuntimeError("internal path C:/private/behavioral")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    response = client.post(
        "/api/analyze",
        headers=headers,
        files={"file": ("sample.exe", b"sample", "application/octet-stream")},
    )

    assert response.status_code == 200
    assert response.json()["detection"]["behavioral_analysis"]["error"] == (
        "Behavioral analysis failed"
    )
    assert "C:/private/behavioral" not in response.text
    assert list(main.UPLOAD_DIR.iterdir()) == []


def test_ml_prediction_error_response_omits_exception_details(api, mocked_analysis, monkeypatch):
    client, users = api
    database = main.load_db()
    database["security_policies"]["analysis_mode"] = "static_and_ml"
    main.save_db(database)
    monkeypatch.setattr(main, "analyze_file", lambda _path: {
        "static_risk_score": 0,
        "static_classification": "Likely Benign",
        "sha256": "test-hash",
        "pe_analysis": {"is_pe": True},
        "yara_analysis": {"matched": False},
    })
    monkeypatch.setattr(
        main,
        "predict_file",
        lambda _path: (_ for _ in ()).throw(
            RuntimeError("internal model path C:/private/model")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    response = client.post(
        "/api/analyze",
        headers=headers,
        files={"file": ("sample.exe", b"sample", "application/octet-stream")},
    )

    assert response.status_code == 200
    assert response.json()["detection"]["ml_analysis"]["error"] == (
        "Machine-learning prediction failed"
    )
    assert "C:/private/model" not in response.text
    assert list(main.UPLOAD_DIR.iterdir()) == []


def test_report_generation_error_is_logged_without_returning_exception(api, mocked_analysis, monkeypatch):
    client, users = api
    monkeypatch.setattr(
        main,
        "generate_report",
        lambda *_args: (_ for _ in ()).throw(
            RuntimeError("internal report path C:/private/report")
        ),
    )
    headers = {
        "Authorization": (
            f"Bearer {_token(users['security_analyst']['email'], role='security_analyst')}"
        )
    }

    response = client.post(
        "/api/analyze",
        headers=headers,
        files={"file": ("sample.exe", b"sample", "application/octet-stream")},
    )

    assert response.status_code == 200
    assert response.json()["report"] is None
    assert "C:/private/report" not in response.text
    assert list(main.UPLOAD_DIR.iterdir()) == []


def test_jwt_role_claim_cannot_elevate_a_researcher(api):
    client, users = api
    token = _token(users["researcher"]["email"], role="administrator")

    response = client.get(
        "/api/users",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "stored_role",
    [MISSING_ROLE, None, "unknown-role", "-", 42, ["administrator"]],
)
def test_invalid_stored_roles_cannot_access_protected_routes(api, stored_role):
    client, users = api
    database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    stored_user = next(
        user for user in database["users"]
        if user["id"] == users["security_analyst"]["id"]
    )
    if stored_role is MISSING_ROLE:
        stored_user.pop("role", None)
    else:
        stored_user["role"] = stored_role
    main.DB_FILE.write_text(json.dumps(database), encoding="utf-8")

    token = _token(users["security_analyst"]["email"], role="security_analyst")
    response = client.get(
        "/api/alerts",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "token_role",
    [MISSING_ROLE, None, "unknown-role", "-", 42, ["administrator"]],
)
def test_invalid_or_missing_jwt_role_claims_are_rejected(api, token_role):
    client, users = api
    token = _token(users["administrator"]["email"], role=token_role)

    response = client.get(
        "/api/admin/platform-settings",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "stored_role",
    [MISSING_ROLE, None, "unknown-role", "-", 42, ["administrator"]],
)
def test_signin_does_not_issue_tokens_for_invalid_stored_roles(api, stored_role):
    client, users = api
    database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    stored_user = next(
        user for user in database["users"]
        if user["id"] == users["security_analyst"]["id"]
    )
    stored_user["password_hash"] = main.hash_password("StrongPass!123")
    if stored_role is MISSING_ROLE:
        stored_user.pop("role", None)
    else:
        stored_user["role"] = stored_role
    main.DB_FILE.write_text(json.dumps(database), encoding="utf-8")

    response = client.post(
        "/api/auth/signin",
        json={
            "email": users["security_analyst"]["email"],
            "password": "StrongPass!123",
            "role": "security_analyst",
        },
    )

    assert response.status_code == 401
    assert "access_token" not in response.json()


def test_analysis_history_and_reports_are_user_scoped_with_admin_cross_user_access(
    api, mocked_analysis
):
    client, users = api
    tokens = {
        role: _token(users[role]["email"], role=role)
        for role in ("security_analyst", "researcher", "administrator")
    }
    headers = {
        role: {"Authorization": f"Bearer {token}"}
        for role, token in tokens.items()
    }

    detection_ids = {}
    for role in ("security_analyst", "researcher"):
        response = client.post(
            "/api/analyze",
            headers=headers[role],
            files={"file": (f"{role}.txt", b"test sample", "text/plain")},
        )
        assert response.status_code == 200
        detection_ids[role] = response.json()["detection"]["id"]
        assert response.json()["detection"]["owner_user_id"] == users[role]["id"]

    stored_database = json.loads(main.DB_FILE.read_text(encoding="utf-8"))
    assert {
        detection["owner_user_id"]
        for detection in stored_database["detections"]
    } == {users["security_analyst"]["id"], users["researcher"]["id"]}
    assert {
        report["owner_user_id"]
        for report in stored_database["reports"]
    } == {users["security_analyst"]["id"], users["researcher"]["id"]}

    analyst_history = client.get(
        "/api/detections", headers=headers["security_analyst"]
    ).json()["detections"]
    researcher_history = client.get(
        "/api/detections", headers=headers["researcher"]
    ).json()["detections"]
    assert [item["id"] for item in analyst_history] == [
        detection_ids["security_analyst"]
    ]
    assert [item["id"] for item in researcher_history] == [
        detection_ids["researcher"]
    ]

    inaccessible = client.get(
        f"/api/analyze/{detection_ids['researcher']}",
        headers=headers["security_analyst"],
    )
    assert inaccessible.status_code == 404

    analyst_reports = client.get(
        "/api/reports", headers=headers["security_analyst"]
    ).json()["reports"]
    researcher_reports = client.get(
        "/api/reports", headers=headers["researcher"]
    ).json()["reports"]
    assert len(analyst_reports) == 1
    assert len(researcher_reports) == 1

    cross_user_report = client.get(
        f"/api/reports/{researcher_reports[0]['id']}",
        headers=headers["security_analyst"],
    )
    assert cross_user_report.status_code == 404
    for suffix in ("", "/json", "/stix", "/pdf", "/excel"):
        response = client.get(
            f"/api/reports/{researcher_reports[0]['id']}{suffix}",
            headers=headers["security_analyst"],
        )
        assert response.status_code == 404

    admin_history = client.get("/api/detections", headers=headers["administrator"])
    admin_reports = client.get("/api/reports", headers=headers["administrator"])
    assert admin_history.status_code == 200
    assert len(admin_history.json()["detections"]) == 2
    assert admin_reports.status_code == 200
    assert len(admin_reports.json()["reports"]) == 2

    analyst_dashboard = client.get(
        "/api/dashboard", headers=headers["security_analyst"]
    ).json()["dashboard"]
    researcher_dashboard = client.get(
        "/api/dashboard", headers=headers["researcher"]
    ).json()["dashboard"]
    assert analyst_dashboard["total_files"] == 1
    assert researcher_dashboard["total_files"] == 1
