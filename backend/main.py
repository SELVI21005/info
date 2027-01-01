from fastapi import FastAPI, UploadFile, File, HTTPException, Header, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps
import asyncio
import base64
import hashlib
import hmac
import inspect
import logging
import threading
import uuid
import json
import os
import secrets
import smtplib
import tempfile
from email.message import EmailMessage
from rbac import (
    DEFAULT_ROLE,
    ROLE_LABELS,
    ensure_user_permissions,
    get_role_permissions,
    normalize_role,
)
from services.audit_service import log_activity
from services.behavioral_analysis import analyze_behavior
from services.family_identification import identify_malware_family
from services.integration_service import (
    encrypt_credential,
    integration_configuration_fingerprint,
    public_integration,
    test_integration_connection,
    validate_integration_endpoint,
)
from services.stix_service import build_stix_bundle
from services.threat_prediction import predict_threat

from services.static_analysis import analyze_file
from services.risk_service import (
    calculate_risk_score,
    get_risk_level,
    should_create_alert,
    get_risk_explanation
)
from services.report_service import (
    build_excel_report,
    build_pdf_report,
    generate_report,
)

# IMPORTANT:
# Real ML prediction using EMBER + Random Forest
from ml.model_service import predict_file

logger = logging.getLogger(__name__)
# JSON updates are serialized within this backend process.
_DATABASE_WRITE_LOCK = threading.Lock()


def synchronized_database_write(handler):
    if inspect.iscoroutinefunction(handler):
        @wraps(handler)
        async def async_wrapper(*args, **kwargs):
            await asyncio.to_thread(_DATABASE_WRITE_LOCK.acquire)
            try:
                return await handler(*args, **kwargs)
            finally:
                _DATABASE_WRITE_LOCK.release()

        return async_wrapper

    @wraps(handler)
    def sync_wrapper(*args, **kwargs):
        with _DATABASE_WRITE_LOCK:
            return handler(*args, **kwargs)

    return sync_wrapper


def cleanup_failed_upload(handler):
    @wraps(handler)
    async def wrapper(*args, **kwargs):
        request = inspect.signature(handler).bind_partial(
            *args, **kwargs
        ).arguments.get("request")
        try:
            return await handler(*args, **kwargs)
        finally:
            upload_path = getattr(
                getattr(request, "state", None),
                "threatlens_upload_path",
                None,
            )
            if upload_path is not None:
                try:
                    Path(upload_path).unlink(missing_ok=True)
                except OSError:
                    logger.exception("Failed to remove incomplete uploaded sample")

    return wrapper


class UnauthorizedHTTPBearer(HTTPBearer):
    async def __call__(self, request: Request) -> HTTPAuthorizationCredentials:
        credentials = await super().__call__(request)
        if credentials is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return credentials


security = UnauthorizedHTTPBearer(auto_error=False, scheme_name="HTTPBearer")


# ============================================================
# APPLICATION
# ============================================================

app = FastAPI(
    title="ThreatLens AI Backend",
    description="Malware Classification and Threat Detection System",
    version="1.0.0",
    openapi_tags=[
        {
            "name": "Authentication",
            "description": "User registration and authentication APIs"
        },
        {
            "name": "File Analysis",
            "description": "Malware file analysis and detection APIs"
        },
        {
            "name": "Detection",
            "description": "Detection history and classification APIs"
        },
        {
            "name": "Threat Monitoring",
            "description": "Threat monitoring, risk and alert APIs"
        },
        {
            "name": "Reports",
            "description": "Malware analysis reporting APIs"
        }
    ]
)


# ============================================================
# CORS
# ============================================================

def get_allowed_origins():
    configured_origins = os.environ.get(
        "THREATLENS_CORS_ORIGINS", ""
    )

    default_origins = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    if not configured_origins.strip():
        return default_origins

    return [
        origin.strip().rstrip("/")
        for origin in configured_origins.split(",")
        if origin.strip()
    ]


app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# ============================================================
# DIRECTORIES
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

UPLOAD_DIR = BASE_DIR / "uploads"
STORAGE_DIR = BASE_DIR / "storage"

UPLOAD_DIR.mkdir(exist_ok=True)
STORAGE_DIR.mkdir(exist_ok=True)


# ============================================================
# DATABASE FILE
# ============================================================

DB_FILE = STORAGE_DIR / "db.json"
MAX_UPLOAD_SIZE_MB = 100
DEVELOPMENT_JWT_SECRET = "threatlens-local-development-secret-change-me"


def load_jwt_secret(environment_variables=None):
    if environment_variables is None:
        environment_variables = os.environ
    environment = environment_variables.get("THREATLENS_ENV", "production")
    environment = environment.strip().lower()
    if environment not in {"development", "production"}:
        raise RuntimeError(
            "THREATLENS_ENV must be either 'development' or 'production'"
        )

    secret = environment_variables.get("THREATLENS_JWT_SECRET", "")
    if not secret.strip():
        raise RuntimeError("THREATLENS_JWT_SECRET must be configured")

    secret = secret.strip()
    if environment == "production" and secret == DEVELOPMENT_JWT_SECRET:
        raise RuntimeError(
            "THREATLENS_JWT_SECRET must not use the development default in production"
        )

    return secret


JWT_SECRET = load_jwt_secret()
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_SECONDS = 60 * 60 * 24


class SignUpRequest(BaseModel):
    name: str
    email: str
    password: str
    role: str | None = None


class SignInRequest(BaseModel):
    email: str
    password: str
    role: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    password: str


class UserRoleUpdateRequest(BaseModel):
    role: str


class SecurityPolicyUpdateRequest(BaseModel):
    max_upload_size_mb: int
    allowed_file_extensions: list[str]
    alert_risk_threshold: int
    notifications_enabled: bool
    analysis_mode: str


class IntegrationCreateRequest(BaseModel):
    name: str
    endpoint: str
    integration_type: str = "REST API"
    credential: str = ""


class IntegrationUpdateRequest(BaseModel):
    name: str = None
    endpoint: str = None
    integration_type: str = None
    credential: str = None
    enabled: bool = None


class IncidentUpdateRequest(BaseModel):
    status: str = None
    assignee: str = None
    note: str = None
    severity: str = None


class IncidentCreateRequest(BaseModel):
    detection_id: str = ""
    alert_id: str = ""
    title: str = ""
    severity: str = ""
    assignee: str = ""
    note: str = ""


def ensure_default_admin_user(db=None):
    db = db or load_db()
    admin_email = os.environ.get("THREATLENS_ADMIN_EMAIL", "").strip().lower()
    admin_password = os.environ.get("THREATLENS_ADMIN_PASSWORD", "")

    if not admin_email or not admin_password:
        return db

    users = db.setdefault("users", [])
    existing = next((user for user in users if user.get("email") == admin_email), None)
    if existing:
        ensure_user_permissions(existing)
        existing["role"] = "administrator"
        existing["role_label"] = "Administrator"
        existing["permissions"] = sorted(get_role_permissions("administrator"))
        return db

    users.append({
        "id": str(uuid.uuid4()),
        "name": "System Administrator",
        "email": admin_email,
        "password_hash": hash_password(admin_password),
        "role": "administrator",
        "role_label": "Administrator",
        "permissions": sorted(get_role_permissions("administrator")),
    })
    return db


def load_db():

    default_db = {
        "users": [],
        "detections": [],
        "alerts": [],
        "reports": [],
        "notifications": [],
        "audit_logs": [],
        "incidents": [],
        "integrations": [],
        "platform_settings": {
            "platform_name": "ThreatLens AI",
            "security_mode": "Monitoring",
            "retention_days": 90,
            "alert_threshold": 70,
            "allow_external_integrations": True,
            "auto_notification": True,
        },
        "security_policies": {
            "require_mfa": False,
            "default_role": "security_analyst",
            "retention_policy_days": 90,
            "max_upload_size_mb": MAX_UPLOAD_SIZE_MB,
            "allowed_file_extensions": [],
            "alert_risk_threshold": 70,
            "notifications_enabled": True,
            "analysis_mode": "static_ml_behavioral",
        }
    }

    try:
        file = open(
            DB_FILE,
            "r",
            encoding="utf-8"
        )
    except FileNotFoundError:
        db = default_db.copy()
        return ensure_default_admin_user(db)

    with file:
        loaded_db = json.load(file)

    if not isinstance(loaded_db, dict):
        raise ValueError(f"Database file must contain a JSON object: {DB_FILE}")

    for key, value in default_db.items():
        loaded_db.setdefault(key, value)

    policies = loaded_db.setdefault("security_policies", {})
    for key, value in default_db["security_policies"].items():
        policies.setdefault(key, value)
    loaded_db.setdefault("integrations", [])
    loaded_db.setdefault("incidents", [])

    return ensure_default_admin_user(loaded_db)


def save_db(db):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=DB_FILE.parent,
            prefix=f".{DB_FILE.name}.",
            suffix=".tmp",
            delete=False
        ) as file:
            temporary_path = Path(file.name)
            json.dump(
                db,
                file,
                indent=2,
                default=str
            )
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_path, DB_FILE)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def build_notification(alert, detection):
    if not alert:
        return None

    detection_id = detection.get("id") or alert.get("detection_id")
    filename = detection.get("filename") or alert.get("filename")
    timestamp = detection.get("timestamp") or alert.get("timestamp") or datetime.now().isoformat()
    severity = str(alert.get("risk_level") or "High").capitalize()

    return {
        "id": str(uuid.uuid4()),
        "owner_user_id": detection.get("owner_user_id"),
        "title": "High-risk threat detected",
        "message": alert.get("message") or f"High-risk file detected: {filename or 'unknown file'}",
        "severity": severity,
        "detection_id": detection_id,
        "related_detection_id": detection_id,
        "related_file": filename,
        "filename": filename,
        "alert_id": alert.get("id"),
        "timestamp": timestamp,
        "read": False,
        "status": "Unread"
    }


def find_notification(notification_id, db=None):
    db = db or load_db()
    notifications = db.get("notifications", [])

    return next(
        (
            notification for notification in notifications
            if notification.get("id") == notification_id
        ),
        None
    )


def get_user_by_email(email):
    db = load_db()
    for stored_user in db.get("users", []):
        if stored_user.get("email") == email:
            ensure_user_permissions(stored_user)
            return stored_user
    return None


def has_unique_user_identity(user, users):
    user_id = user.get("id")
    email = user.get("email")
    if (
        not isinstance(user_id, str)
        or not user_id.strip()
        or not isinstance(email, str)
        or not email.strip()
    ):
        return False

    normalized_email = email.strip().casefold()
    return (
        sum(1 for item in users if item.get("id") == user_id) == 1
        and sum(
            1
            for item in users
            if isinstance(item.get("email"), str)
            and item["email"].strip().casefold() == normalized_email
        ) == 1
    )


def hash_password(password):

    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1
    )

    return "scrypt$16384$8$1${}${}".format(
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii")
    )


def verify_password(password, stored_hash):

    try:
        algorithm, n_value, r_value, p_value, encoded_salt, encoded_digest = (
            stored_hash.split("$", 5)
        )

        if algorithm != "scrypt":
            return False

        salt = base64.urlsafe_b64decode(encoded_salt.encode("ascii"))
        expected_digest = base64.urlsafe_b64decode(encoded_digest.encode("ascii"))
        actual_digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_value),
            r=int(r_value),
            p=int(p_value)
        )

        return hmac.compare_digest(actual_digest, expected_digest)
    except (ValueError, TypeError):
        return False


def encode_jwt(payload):

    header = {"alg": JWT_ALGORITHM, "typ": "JWT"}

    def encode_part(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")

    header_part = encode_part(header)
    payload_part = encode_part(payload)
    signing_input = f"{header_part}.{payload_part}".encode("ascii")
    signature = hmac.new(
        JWT_SECRET.encode("utf-8"),
        signing_input,
        hashlib.sha256
    ).digest()

    return f"{header_part}.{payload_part}." + base64.urlsafe_b64encode(
        signature
    ).rstrip(b"=").decode("ascii")


def decode_jwt(token):

    try:
        header_part, payload_part, signature_part = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(
            (header_part + "=" * (-len(header_part) % 4)).encode("ascii")
        ))
        if (
            not isinstance(header, dict)
            or header.get("alg") != JWT_ALGORITHM
            or header.get("typ") != "JWT"
        ):
            return None

        signing_input = f"{header_part}.{payload_part}".encode("ascii")
        expected_signature = hmac.new(
            JWT_SECRET.encode("utf-8"),
            signing_input,
            hashlib.sha256
        ).digest()
        actual_signature = base64.urlsafe_b64decode(
            (signature_part + "=" * (-len(signature_part) % 4)).encode("ascii")
        )

        if not hmac.compare_digest(actual_signature, expected_signature):
            return None

        payload = json.loads(base64.urlsafe_b64decode(
            (payload_part + "=" * (-len(payload_part) % 4)).encode("ascii")
        ))

        if not isinstance(payload, dict):
            return None

        if payload.get("exp", 0) < datetime.now().timestamp():
            return None

        return payload
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ):
        return None


def get_authenticated_user(authorization: str = Header(default="")):

    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")

    payload = decode_jwt(authorization[7:].strip())
    if not payload or not payload.get("sub"):
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    users = load_db().get("users", [])
    matching_users = [
        stored_user for stored_user in users
        if isinstance(stored_user.get("email"), str)
        and stored_user["email"].strip().casefold()
        == str(payload["sub"]).strip().casefold()
    ]

    if len(matching_users) != 1:
        raise HTTPException(status_code=401, detail="User not found")

    user = matching_users[0]
    if not has_unique_user_identity(user, users):
        raise HTTPException(status_code=401, detail="Invalid account identity")

    stored_role = normalize_role(user.get("role"))
    token_role = normalize_role(payload.get("role"))
    if stored_role is None or token_role is None or token_role != stored_role:
        raise HTTPException(status_code=401, detail="Invalid account role")

    ensure_user_permissions(user)
    return user


def require_administrator(user):
    if normalize_role((user or {}).get("role")) != "administrator":
        raise HTTPException(status_code=403, detail="Administrator access required")


def require_access(user, permission: str, permission_name: str = "Access denied"):
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")

    ensure_user_permissions(user)

    permissions = set(user.get("permissions") or [])
    if not permissions:
        raise HTTPException(status_code=403, detail=permission_name)

    if permission not in permissions and normalize_role(user.get("role")) != "administrator":
        raise HTTPException(status_code=403, detail=permission_name)

    return True


def user_can_access_detection(user, detection):
    if normalize_role((user or {}).get("role")) == "administrator":
        return True
    return bool(
        user
        and detection
        and user.get("id")
        and detection.get("owner_user_id") == user.get("id")
    )


def accessible_detection_ids(db, user):
    return {
        detection.get("id")
        for detection in db.get("detections", [])
        if detection.get("id") and user_can_access_detection(user, detection)
    }


def require_accessible_detection(db, user, detection_id):
    detection = next(
        (
            item for item in db.get("detections", [])
            if item.get("id") == detection_id
        ),
        None,
    )
    if not detection or not user_can_access_detection(user, detection):
        raise HTTPException(status_code=404, detail="Detection not found")
    return detection


def accessible_reports(db, user):
    detection_ids = accessible_detection_ids(db, user)
    return [
        report for report in db.get("reports", [])
        if report.get("detection_id") in detection_ids
    ]


def require_accessible_report(db, user, report_id):
    report = next(
        (
            item for item in db.get("reports", [])
            if item.get("id") == report_id
        ),
        None,
    )
    if not report or report not in accessible_reports(db, user):
        raise HTTPException(status_code=404, detail="Report not found")
    return report


def get_system_users():
    db = load_db()
    return [
        ensure_user_permissions(user)
        for user in db.get("users", [])
    ]


def send_password_reset_email(email, token):

    smtp_host = os.environ.get("THREATLENS_SMTP_HOST")
    smtp_user = os.environ.get("THREATLENS_SMTP_USER")
    smtp_password = os.environ.get("THREATLENS_SMTP_PASSWORD")
    smtp_from = os.environ.get("THREATLENS_SMTP_FROM", smtp_user)
    frontend_url = os.environ.get(
        "THREATLENS_FRONTEND_URL",
        "http://127.0.0.1:5173"
    )

    if not smtp_host or not smtp_from:
        raise RuntimeError("SMTP password-reset delivery is not configured")

    message = EmailMessage()
    message["Subject"] = "ThreatLens AI password reset"
    message["From"] = smtp_from
    message["To"] = email
    message.set_content(
        "Use this link to reset your ThreatLens AI password:\n\n"
        f"{frontend_url}/reset-password?token={token}\n\n"
        "This link expires in 30 minutes."
    )

    smtp_port = int(os.environ.get("THREATLENS_SMTP_PORT", "587"))
    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.starttls()
        if smtp_user and smtp_password:
            server.login(smtp_user, smtp_password)
        server.send_message(message)


# ============================================================
# ROOT
# ============================================================

@app.get(
    "/",
    tags=["Threat Monitoring"],
    summary="Get service status",
    description="Return the ThreatLens AI backend service status."
)
def root():

    return {
        "message": "ThreatLens AI Backend is running",
        "status": "success",
        "version": "1.0.0"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get(
    "/health",
    tags=["Threat Monitoring"],
    summary="Check backend health",
    description="Return the backend health status."
)
def health():

    return {
        "status": "healthy",
        "service": "ThreatLens AI Backend"
    }


# ============================================================
# AUTHENTICATION
# ============================================================

@app.post(
    "/api/auth/signup",
    status_code=201,
    tags=["Authentication"],
    summary="Register a user",
    description="Create a ThreatLens AI user account."
)
@synchronized_database_write
def signup(request: SignUpRequest):

    requested_role = DEFAULT_ROLE
    if "role" in request.model_fields_set:
        selected_role = normalize_role(request.role)
        if selected_role is None:
            raise HTTPException(status_code=400, detail="Invalid role")
        if selected_role == "administrator":
            raise HTTPException(
                status_code=400,
                detail="Administrator role can only be assigned by an administrator",
            )

    name = request.name.strip()
    email = request.email.strip().lower()

    if (
        not name
        or email.count("@") != 1
        or not email.split("@", 1)[0]
        or "." not in email.split("@", 1)[1]
        or email.endswith(".")
        or not request.password
        or len(request.password) < 8
    ):
        raise HTTPException(
            status_code=400,
            detail="Name, email, and password are required"
        )

    if (
        len(request.password) < 8
        or not any(character.isalpha() for character in request.password)
        or not any(character.isdigit() for character in request.password)
        or not any(not character.isalnum() for character in request.password)
    ):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters and include letters, numbers, and symbols"
        )

    db = load_db()
    users = db.setdefault("users", [])

    if any(
        str(user.get("email", "")).strip().casefold() == email.casefold()
        for user in users
    ):
        raise HTTPException(
            status_code=400,
            detail="An account with this email already exists"
        )

    existing_user_ids = {
        user.get("id")
        for user in users
        if isinstance(user.get("id"), str)
    }
    user_id = str(uuid.uuid4())
    while user_id in existing_user_ids:
        user_id = str(uuid.uuid4())

    user = {
        "id": user_id,
        "name": name,
        "email": email,
        "password_hash": hash_password(request.password),
        "role": requested_role,
        "role_label": ROLE_LABELS[requested_role],
        "permissions": sorted(get_role_permissions(requested_role)),
    }
    users.append(user)
    save_db(db)

    log_activity(db, user, "user_signup", {"email": email})
    save_db(db)

    return {
        "message": "User registered successfully",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "role": user["role"],
            "role_label": user["role_label"],
            "permissions": user["permissions"],
        }
    }


@app.post(
    "/api/auth/signin",
    tags=["Authentication"],
    summary="Sign in a user",
    description="Verify credentials and issue a bearer access token."
)
@synchronized_database_write
def signin(request: SignInRequest):

    email = request.email.strip().lower()
    db = load_db()
    users = db.get("users", [])
    matching_users = [
        stored_user for stored_user in users
        if isinstance(stored_user.get("email"), str)
        and stored_user["email"].strip().casefold() == email.casefold()
    ]
    user = matching_users[0] if len(matching_users) == 1 else None

    if not user or not verify_password(
        request.password,
        user.get("password_hash", "")
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    if not has_unique_user_identity(user, users):
        raise HTTPException(status_code=401, detail="Invalid account identity")

    role = normalize_role(user.get("role"))
    if role is None:
        raise HTTPException(status_code=401, detail="Invalid account role")

    selected_role = normalize_role(request.role)
    if selected_role is None:
        raise HTTPException(status_code=400, detail="Invalid selected role")
    if selected_role != role:
        raise HTTPException(
            status_code=401,
            detail="The selected role does not match your account.",
        )

    ensure_user_permissions(user)
    now = int(datetime.now().timestamp())
    access_token = encode_jwt({
        "sub": user["email"],
        "iat": now,
        "exp": now + JWT_EXPIRY_SECONDS,
        "role": role,
    })

    log_activity(db, user, "user_login", {"email": email})
    save_db(db)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": user.get("id"),
            "name": user["name"],
            "email": user["email"],
            "role": role,
            "role_label": user["role_label"],
            "permissions": user.get("permissions", []),
        }
    }


@app.get(
    "/api/auth/me",
    tags=["Authentication"],
    summary="Get the current user",
    description="Return the authenticated user's identity from a bearer token."
)
def current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    authenticated_user = get_authenticated_user(authorization)

    return {
        "id": authenticated_user.get("id"),
        "name": authenticated_user["name"],
        "email": authenticated_user["email"],
        "role": authenticated_user["role"],
        "role_label": authenticated_user["role_label"],
        "permissions": authenticated_user.get("permissions", []),
    }


# ============================================================
# ANALYZE FILE
# ============================================================

@app.post(
    "/api/analyze",
    tags=["File Analysis"],
    summary="Analyze a malware sample",
    description="Run static analysis and ML classification for an uploaded file."
)
@cleanup_failed_upload
@synchronized_database_write
async def analyze_uploaded_file(
    request: Request,
    file: UploadFile = File(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_access(user, "upload_file", "You do not have permission to upload and analyze files")

    if not file.filename:

        raise HTTPException(
            status_code=400,
            detail="No filename provided"
        )

    db = load_db()
    security_policies = db.get("security_policies", {})
    try:
        configured_limit_mb = int(
            security_policies.get("max_upload_size_mb", MAX_UPLOAD_SIZE_MB)
        )
        max_upload_bytes = min(
            configured_limit_mb,
            MAX_UPLOAD_SIZE_MB,
        ) * 1024 * 1024
    except (TypeError, ValueError):
        max_upload_bytes = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    allowed_extensions = security_policies.get("allowed_file_extensions") or []
    file_extension = Path(file.filename).suffix.lower()
    if allowed_extensions and "*" not in allowed_extensions and file_extension not in allowed_extensions:
        raise HTTPException(status_code=415, detail="This file extension is not allowed by security policy")

    # --------------------------------------------------------
    # Generate unique ID
    # --------------------------------------------------------

    detection_id = str(uuid.uuid4())

    timestamp = datetime.now().isoformat()

    safe_filename = Path(
        file.filename
    ).name

    upload_path = (
        UPLOAD_DIR /
        f"{detection_id}_{safe_filename}"
    )
    request.state.threatlens_upload_path = upload_path

    # --------------------------------------------------------
    # Save uploaded file
    # --------------------------------------------------------

    try:
        uploaded_bytes = 0
        with open(upload_path, "wb") as buffer:
            while chunk := await file.read(1024 * 1024):
                uploaded_bytes += len(chunk)
                if uploaded_bytes > max_upload_bytes:
                    break
                buffer.write(chunk)
        if uploaded_bytes > max_upload_bytes:
            upload_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds the {max_upload_bytes // (1024 * 1024)} MB upload limit",
            )
    except HTTPException:
        raise
    except OSError as error:
        upload_path.unlink(missing_ok=True)
        logger.exception("Failed to save uploaded sample")
        raise HTTPException(
            status_code=500,
            detail="Failed to save uploaded file"
        ) from error

    analysis_mode = security_policies.get(
        "analysis_mode",
        "static_ml_behavioral",
    )

    # --------------------------------------------------------
    # BEHAVIORAL ANALYSIS - MILESTONE 3
    # --------------------------------------------------------

    if analysis_mode == "static_ml_behavioral":
        try:
            behavioral_result = analyze_behavior(str(upload_path))
        except Exception:
            logger.exception("Behavioral analysis failed")
            behavioral_result = {
                "status": "error",
                "behavioral_score": 0,
                "behavioral_risk_level": "Unknown",
                "error": "Behavioral analysis failed"
            }
    else:
        behavioral_result = {
            "status": "disabled_by_policy",
            "behavioral_score": 0,
            "behavioral_risk_level": "Unknown",
        }

    # --------------------------------------------------------
    # STATIC ANALYSIS
    # --------------------------------------------------------

    try:

        static_result = analyze_file(
            str(upload_path)
        )

    except Exception as error:
        logger.exception("Static analysis failed")
        upload_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=500,
            detail="Static analysis failed"
        ) from error

    # --------------------------------------------------------
    # ML ANALYSIS
    # EMBER + RANDOM FOREST
    # --------------------------------------------------------

    ml_result = {
        "status": "not_available",
        "classification": "Unknown",
        "confidence": 0.0
    }

    if analysis_mode == "static_only":
        ml_result = {
            "status": "disabled_by_policy",
            "classification": "Unknown",
            "confidence": 0.0,
        }
    else:
        try:
            # Only perform EMBER prediction for PE/EXE files
            is_pe = static_result.get(
                "pe_analysis",
                {}
            ).get(
                "is_pe",
                False
            )

            if is_pe:
                ml_result = predict_file(str(upload_path))
            else:
                ml_result = {
                    "status": "not_applicable",
                    "classification": "Unknown",
                    "confidence": 0.0,
                    "message": (
                        "EMBER ML prediction is "
                        "available for PE executable files."
                    )
                }
        except Exception:
            logger.exception("Machine-learning prediction failed")
            ml_result = {
                "status": "prediction_error",
                "classification": "Unknown",
                "confidence": 0.0,
                "error": "Machine-learning prediction failed"
            }

    # --------------------------------------------------------
    # STATIC RISK SCORE
    # --------------------------------------------------------

    static_score = float(
        static_result.get(
            "static_risk_score",
            0
        )
    )

    ml_classification = ml_result.get(
        "classification",
        "Unknown"
    )

    static_classification = static_result.get(
        "static_classification",
        "Unknown"
    )

    # --------------------------------------------------------
    # THREAT PREDICTION
    # --------------------------------------------------------

    threat_prediction = predict_threat(
        static_score,
        ml_result,
        behavioral_result
    )

    # --------------------------------------------------------
    # FINAL RISK SCORE
    # --------------------------------------------------------

    yara_analysis = static_result.get(
        "yara_analysis",
        {}
    )

    threat_name = str(
        threat_prediction.get("threat_prediction", "")
    ).lower()

    suspicious_signal = (
        str(static_classification).lower() in {"suspicious", "malicious"}
        or bool(yara_analysis.get("matched"))
        or threat_name in {"suspicious", "malicious"}
    )

    final_score = calculate_risk_score(
        static_score,
        ml_result,
        suspicious_signal=suspicious_signal,
        threat_prediction=threat_prediction,
    )

    risk_level = get_risk_level(
        final_score
    )

    malware_family = identify_malware_family(
        static_result.get("yara_analysis", {})
    )

    # --------------------------------------------------------
    # FINAL CLASSIFICATION
    # --------------------------------------------------------

    if ml_classification == "Malware":
        classification = "Malware"
    elif static_classification.lower() == "malicious" or threat_name == "malicious":
        classification = "Malware"
    elif suspicious_signal:
        classification = "Suspicious"
    elif ml_classification == "Benign":
        classification = "Benign"
    else:
        classification = static_classification

    # --------------------------------------------------------
    # RISK EXPLANATION
    # --------------------------------------------------------

    risk_explanation = get_risk_explanation(
        static_score,
        ml_result,
        final_score
    )

    # --------------------------------------------------------
    # FILE HASH
    # --------------------------------------------------------

    sha256 = static_result.get(
        "sha256",
        ""
    )

    # --------------------------------------------------------
    # FILE SIZE
    # --------------------------------------------------------

    try:

        file_size = upload_path.stat().st_size

    except Exception:

        file_size = 0

    # --------------------------------------------------------
    # DETECTION RECORD
    # --------------------------------------------------------

    detection = {

        "id": detection_id,
        "owner_user_id": user["id"],

        "timestamp": timestamp,

        "filename": safe_filename,

        "file_size": file_size,

        "sha256": sha256,

        "classification": classification,

        "risk_score": final_score,

        "risk_level": risk_level,

        "threat_prediction": threat_prediction,

        "malware_family": malware_family,

        "risk_explanation": risk_explanation,

        "static_analysis": static_result,
        "ml_analysis": ml_result,
        "behavioral_analysis": behavioral_result

    }

    # --------------------------------------------------------
    # LOAD DATABASE
    # --------------------------------------------------------

    # --------------------------------------------------------
    # SAVE DETECTION
    # --------------------------------------------------------

    db.setdefault(
        "detections",
        []
    ).append(
        detection
    )

    # --------------------------------------------------------
    # ALERT GENERATION
    # --------------------------------------------------------

    generated_alert = None

    alert_threshold = int(
        security_policies.get("alert_risk_threshold", 70)
    )
    if should_create_alert(final_score, classification, alert_threshold):

        alert = {

            "id": str(uuid.uuid4()),
            "owner_user_id": user["id"],

            "detection_id": detection_id,

            "timestamp": timestamp,

            "filename": safe_filename,

            "classification": classification,

            "risk_score": final_score,

            "risk_level": risk_level,

            "message": (
                f"High-risk file detected: "
                f"{safe_filename}"
            ),

            "status": "Active"
        }

        db.setdefault(
            "alerts",
            []
        ).append(
            alert
        )

        notification = build_notification(alert, detection)
        if notification and security_policies.get("notifications_enabled", True):
            db.setdefault("notifications", []).append(notification)
            alert["notification_id"] = notification["id"]
            alert["notification_status"] = "Unread"

        incident = {
            "id": str(uuid.uuid4()),
            "owner_user_id": user["id"],
            "detection_id": detection_id,
            "alert_id": alert["id"],
            "title": f"Investigation: {safe_filename}",
            "severity": risk_level,
            "risk_score": final_score,
            "status": "Open",
            "assignee": "",
            "created_at": timestamp,
            "updated_at": timestamp,
            "notes": [],
            "timeline": [{
                "timestamp": timestamp,
                "action": "Incident created from automated threat alert",
                "actor": "system",
            }],
        }
        db.setdefault("incidents", []).append(incident)
        alert["incident_id"] = incident["id"]
        generated_alert = alert

    # --------------------------------------------------------
    # REPORT GENERATION
    # --------------------------------------------------------

    report = None

    try:

        report = generate_report(
            detection,
            generated_alert
        )

        report["id"] = str(
            uuid.uuid4()
        )
        report["owner_user_id"] = user["id"]

        report["detection_id"] = (
            detection_id
        )

        db.setdefault(
            "reports",
            []
        ).append(
            report
        )

    except Exception:
        logger.exception("Report generation failed")

    # --------------------------------------------------------
    # SAVE DATABASE
    # --------------------------------------------------------

    save_db(db)

    # --------------------------------------------------------
    # RESPONSE
    # --------------------------------------------------------

    return {
        "success": True,
        "message": "File analyzed successfully",

        "detection": detection,

        "report_id": report.get("id") if report else None,

        "report": report
    }



@app.get(
    "/api/users",
    tags=["Authentication"],
    summary="List users",
    description="Return registered users and roles for authorized administrators."
)
def get_users(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "manage_users", "You do not have permission to manage users")

    db = load_db()
    users = [ensure_user_permissions(stored_user) for stored_user in db.get("users", [])]

    public_users = [
        {
            "id": stored_user.get("id"),
            "name": stored_user.get("name"),
            "email": stored_user.get("email"),
            "role": stored_user.get("role"),
            "role_label": stored_user.get("role_label"),
            "permissions": stored_user.get("permissions", []),
        }
        for stored_user in users
    ]

    return {
        "success": True,
        "count": len(public_users),
        "users": public_users,
    }


@app.patch(
    "/api/users/{user_id}/role",
    tags=["Authentication"],
    summary="Update a user role",
    description="Assign a new role to a user when authorized."
)
@synchronized_database_write
def update_user_role(
    user_id: str,
    request: UserRoleUpdateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    current_user = get_authenticated_user(authorization)
    require_access(current_user, "manage_roles", "You do not have permission to manage roles")

    db = load_db()
    users = db.get("users", [])
    target_user = next((entry for entry in users if entry.get("id") == user_id), None)

    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    normalized_role = normalize_role(request.role)
    if normalized_role is None:
        raise HTTPException(status_code=400, detail="Invalid role")

    target_user["role"] = normalized_role
    target_user["role_label"] = ROLE_LABELS[normalized_role]
    target_user["permissions"] = sorted(get_role_permissions(normalized_role))
    save_db(db)

    return {
        "success": True,
        "message": "User role updated successfully",
        "user": ensure_user_permissions(target_user),
    }


@app.get(
    "/api/admin/platform-settings",
    tags=["Authentication"],
    summary="Get platform settings",
    description="Return system-level platform settings for administrator review."
)
def get_platform_settings(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)

    db = load_db()
    return {
        "success": True,
        "settings": db.get("platform_settings", {}),
        "security_policies": db.get("security_policies", {}),
    }


@app.put(
    "/api/admin/security-policies",
    tags=["Authentication"],
    summary="Update security policies",
    description="Validate and persist upload, alert, notification, and analysis policies."
)
@synchronized_database_write
def update_security_policies(
    request: SecurityPolicyUpdateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)

    if not 1 <= request.max_upload_size_mb <= MAX_UPLOAD_SIZE_MB:
        raise HTTPException(
            status_code=400,
            detail=f"Maximum upload size must be between 1 and {MAX_UPLOAD_SIZE_MB} MB",
        )
    if not 0 <= request.alert_risk_threshold <= 100:
        raise HTTPException(status_code=400, detail="Alert threshold must be between 0 and 100")

    extensions = []
    for extension in request.allowed_file_extensions:
        normalized = str(extension).strip().lower()
        if normalized == "*":
            extensions = ["*"]
            break
        if not normalized.startswith(".") or len(normalized) < 2 or any(
            character not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for character in normalized[1:]
        ):
            raise HTTPException(status_code=400, detail=f"Invalid file extension: {extension}")
        extensions.append(normalized)

    if request.analysis_mode not in {
        "static_only",
        "static_and_ml",
        "static_ml_behavioral",
    }:
        raise HTTPException(status_code=400, detail="Unsupported analysis mode")

    db = load_db()
    policies = db.setdefault("security_policies", {})
    policies.update({
        "max_upload_size_mb": request.max_upload_size_mb,
        "allowed_file_extensions": list(dict.fromkeys(extensions)),
        "alert_risk_threshold": request.alert_risk_threshold,
        "notifications_enabled": request.notifications_enabled,
        "analysis_mode": request.analysis_mode,
    })
    log_activity(db, user, "security_policies_updated", {
        "changed_fields": [
            "max_upload_size_mb",
            "allowed_file_extensions",
            "alert_risk_threshold",
            "notifications_enabled",
            "analysis_mode",
        ],
    })
    save_db(db)
    return {"success": True, "security_policies": policies}


@app.get(
    "/api/admin/integrations",
    tags=["Authentication"],
    summary="List API integrations",
    description="List configured external API integrations without exposing credentials."
)
def get_integrations(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)
    integrations = load_db().get("integrations", [])
    return {
        "success": True,
        "integrations": [public_integration(item) for item in integrations],
    }


@app.post(
    "/api/admin/integrations",
    status_code=201,
    tags=["Authentication"],
    summary="Create an API integration",
    description="Persist an HTTPS API endpoint and an encrypted optional credential."
)
@synchronized_database_write
def create_integration(
    request: IntegrationCreateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)
    name = request.name.strip()
    endpoint = request.endpoint.strip()
    if not name or len(name) > 120:
        raise HTTPException(status_code=400, detail="Integration name must be 1-120 characters")
    try:
        validate_integration_endpoint(endpoint)
        encrypted_credential = encrypt_credential(request.credential) if request.credential else ""
    except (ValueError, RuntimeError) as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    db = load_db()
    integration = {
        "id": str(uuid.uuid4()),
        "name": name,
        "integration_type": request.integration_type.strip() or "REST API",
        "endpoint": endpoint,
        "enabled": True,
        "credential_ciphertext": encrypted_credential,
        "created_at": datetime.now().astimezone().isoformat(),
        "updated_at": datetime.now().astimezone().isoformat(),
        "last_test": None,
    }
    db.setdefault("integrations", []).append(integration)
    log_activity(db, user, "integration_created", {"integration_id": integration["id"]})
    save_db(db)
    return {"success": True, "integration": public_integration(integration)}


@app.patch(
    "/api/admin/integrations/{integration_id}",
    tags=["Authentication"],
    summary="Update an API integration",
    description="Update an endpoint, credential, type, name, or enabled state."
)
@synchronized_database_write
def update_integration(
    integration_id: str,
    request: IntegrationUpdateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)
    db = load_db()
    integration = next(
        (item for item in db.get("integrations", []) if item.get("id") == integration_id),
        None,
    )
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    updates = request.model_dump(exclude_unset=True)
    if "name" in updates:
        name = (updates["name"] or "").strip()
        if not name or len(name) > 120:
            raise HTTPException(status_code=400, detail="Integration name must be 1-120 characters")
        integration["name"] = name
    if "endpoint" in updates:
        endpoint = (updates["endpoint"] or "").strip()
        try:
            validate_integration_endpoint(endpoint)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        integration["endpoint"] = endpoint
        integration["last_test"] = None
    if "integration_type" in updates:
        integration["integration_type"] = (updates["integration_type"] or "").strip() or "REST API"
    if "credential" in updates:
        try:
            integration["credential_ciphertext"] = (
                encrypt_credential(updates["credential"])
                if updates["credential"]
                else ""
            )
        except RuntimeError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        integration["last_test"] = None
    if "enabled" in updates:
        integration["enabled"] = bool(updates["enabled"])
    integration["updated_at"] = datetime.now().astimezone().isoformat()
    log_activity(db, user, "integration_updated", {"integration_id": integration_id})
    save_db(db)
    return {"success": True, "integration": public_integration(integration)}


@app.delete(
    "/api/admin/integrations/{integration_id}",
    tags=["Authentication"],
    summary="Delete an API integration",
    description="Remove an integration and its encrypted credential."
)
@synchronized_database_write
def delete_integration(
    integration_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)
    db = load_db()
    integrations = db.get("integrations", [])
    integration = next(
        (item for item in integrations if item.get("id") == integration_id),
        None,
    )
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")
    integrations.remove(integration)
    log_activity(db, user, "integration_deleted", {"integration_id": integration_id})
    save_db(db)
    return {"success": True, "message": "Integration deleted"}


@app.post(
    "/api/admin/integrations/{integration_id}/test",
    tags=["Authentication"],
    summary="Test an API integration",
    description="Make a guarded HTTPS GET request to the configured endpoint."
)
@synchronized_database_write
def test_integration(
    integration_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_administrator(user)
    db = load_db()
    integration = next(
        (item for item in db.get("integrations", []) if item.get("id") == integration_id),
        None,
    )
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")
    if not integration.get("enabled", True):
        raise HTTPException(status_code=409, detail="Enable the integration before testing it")
    try:
        result = test_integration_connection(integration)
    except (ValueError, RuntimeError) as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    integration["last_test"] = {
        **result,
        "tested_at": datetime.now().astimezone().isoformat(),
        "configuration_fingerprint": integration_configuration_fingerprint(integration),
    }
    log_activity(db, user, "integration_tested", {
        "integration_id": integration_id,
        "success": result["success"],
        "status_code": result["status_code"],
    })
    save_db(db)
    return {"success": True, "result": integration["last_test"]}


@app.get(
    "/api/admin/audit-log",
    tags=["Authentication"],
    summary="Get audit log",
    description="Return security audit events for administrators."
)
def get_audit_log(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_access(user, "monitor_platform_activities", "You do not have permission to review audit logs")

    db = load_db()
    return {
        "success": True,
        "count": len(db.get("audit_logs", [])),
        "audit_logs": db.get("audit_logs", []),
    }


# ============================================================
# GET ALL DETECTIONS
# ============================================================
@app.get(
    "/api/detections",
    tags=["Detection"],
    summary="List detections",
    description="Return detection history and classification results."
)
def get_detections(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "view_detection_history",
        "You do not have permission to view detections"
    )

    db = load_db()

    detections = [
        detection for detection in db.get("detections", [])
        if user_can_access_detection(user, detection)
    ]

    return {
        "success": True,
        "count": len(detections),
        "detections": detections
    }


# ============================================================
# GET SINGLE DETECTION
# ============================================================


@app.get(
    "/api/analyze/{detection_id}",
    tags=["File Analysis"],
    summary="Get a detection analysis",
    description="Return the stored analysis for a detection ID."
)
def get_detection(
    detection_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "view_detection_history",
        "You do not have permission to view detections"
    )

    db = load_db()

    detection = require_accessible_detection(db, user, detection_id)

    return {
        "success": True,
        "detection": detection
    }



# ============================================================
# GET ALERTS
# ============================================================


@app.get(
    "/api/alerts",
    tags=["Threat Monitoring"],
    summary="List threat alerts",
    description="Return alerts generated from analyzed files."
)
def get_alerts(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "review_alerts",
        "You do not have permission to view alerts"
    )

    db = load_db()

    detection_ids = accessible_detection_ids(db, user)
    alerts = [
        alert for alert in db.get("alerts", [])
        if alert.get("detection_id") in detection_ids
    ]

    return {
        "success": True,
        "count": len(alerts),
        "alerts": alerts
    }



@app.get(
    "/api/incidents",
    tags=["Threat Monitoring"],
    summary="List malware incidents",
    description="List investigation records created from threat alerts."
)
def get_incidents(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "manage_incidents",
        "You do not have permission to review incidents"
    )

    db = load_db()
    detection_ids = accessible_detection_ids(db, user)

    incidents = [
        incident for incident in db.get("incidents", [])
        if incident.get("detection_id") in detection_ids
    ]

    return {
        "success": True,
        "count": len(incidents),
        "incidents": sorted(
            incidents,
            key=lambda item: item.get("updated_at") or "",
            reverse=True,
        ),
    }


@app.post(
    "/api/incidents",
    status_code=201,
    tags=["Threat Monitoring"],
    summary="Create a malware incident",
    description="Create a persistent incident linked to a stored detection or alert."
)
@synchronized_database_write
def create_incident(
    request: IncidentCreateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "manage_incidents", "You do not have permission to create incidents")
    db = load_db()
    detection_id = request.detection_id.strip()
    alert_id = request.alert_id.strip()
    alert = next(
        (
            item for item in db.get("alerts", [])
            if item.get("id") == alert_id
            and item.get("detection_id") in accessible_detection_ids(db, user)
        ),
        None,
    ) if alert_id else None
    if alert_id and not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert:
        alert_detection_id = alert.get("detection_id")
        if detection_id and detection_id != alert_detection_id:
            raise HTTPException(status_code=400, detail="Alert does not belong to the selected detection")
        detection_id = alert_detection_id
    detection = next(
        (
            item for item in db.get("detections", [])
            if item.get("id") == detection_id
            and user_can_access_detection(user, item)
        ),
        None,
    ) if detection_id else None
    if not detection:
        raise HTTPException(status_code=400, detail="Select a valid stored detection or alert")
    if alert_id and alert.get("detection_id") != detection.get("id"):
        raise HTTPException(status_code=400, detail="Alert is not linked to the selected detection")

    allowed_severities = {"Low", "Medium", "High", "Critical"}
    severity = (request.severity or detection.get("risk_level") or "Medium").strip().capitalize()
    if severity not in allowed_severities:
        raise HTTPException(status_code=400, detail="Unsupported incident severity")
    title = request.title.strip() or f"Investigation: {detection.get('filename') or 'Unknown file'}"
    assignee = request.assignee.strip()
    note_text = request.note.strip()
    if len(title) > 200 or len(assignee) > 120 or len(note_text) > 2000:
        raise HTTPException(status_code=400, detail="Incident title, assignee, or note exceeds the allowed length")

    now = datetime.now().astimezone().isoformat()
    incident = {
        "id": str(uuid.uuid4()),
        "owner_user_id": user["id"],
        "detection_id": detection["id"],
        "alert_id": alert_id or None,
        "title": title,
        "severity": severity,
        "risk_score": detection.get("risk_score"),
        "status": "Open",
        "assignee": assignee,
        "created_at": now,
        "updated_at": now,
        "resolved_at": None,
        "closed_at": None,
        "notes": [],
        "timeline": [{
            "timestamp": now,
            "action": "Incident created",
            "actor": user.get("email"),
        }],
    }
    if note_text:
        incident["notes"].append({
            "id": str(uuid.uuid4()),
            "timestamp": now,
            "author": user.get("email"),
            "text": note_text,
        })
    db.setdefault("incidents", []).append(incident)
    if alert:
        alert["incident_id"] = incident["id"]
    log_activity(db, user, "incident_created", {
        "incident_id": incident["id"],
        "detection_id": detection["id"],
        "alert_id": alert_id or None,
    })
    save_db(db)
    return {"success": True, "incident": incident}


@app.patch(
    "/api/incidents/{incident_id}",
    tags=["Threat Monitoring"],
    summary="Update a malware incident",
    description="Update incident status, assignee, and investigation notes."
)

@synchronized_database_write
def update_incident(
    incident_id: str,
    request: IncidentUpdateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "manage_incidents", "You do not have permission to update incidents")
    allowed_statuses = {
        "Open",
        "Investigating",
        "Contained",
        "Resolved",
        "Closed",
    }
    if request.status is not None and request.status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Unsupported incident status")
    allowed_severities = {"Low", "Medium", "High", "Critical"}
    if request.severity is not None and request.severity not in allowed_severities:
        raise HTTPException(status_code=400, detail="Unsupported incident severity")
    if request.assignee is not None and len(request.assignee.strip()) > 120:
        raise HTTPException(status_code=400, detail="Assignee must be at most 120 characters")
    if request.note is not None and len(request.note.strip()) > 2000:
        raise HTTPException(status_code=400, detail="Incident notes must be at most 2000 characters")
    if not any(
        value is not None
        for value in (request.status, request.assignee, request.note, request.severity)
    ):
        raise HTTPException(status_code=400, detail="Provide a status, assignee, or note update")

    db = load_db()
    incident = next(
        (item for item in db.get("incidents", []) if item.get("id") == incident_id),
        None,
    )
    if (
        not incident
        or incident.get("detection_id") not in accessible_detection_ids(db, user)
    ):
        raise HTTPException(status_code=404, detail="Incident not found")

    now = datetime.now().astimezone().isoformat()
    timeline = incident.setdefault("timeline", [])
    if request.status is not None and request.status != incident.get("status"):
        previous_status = incident.get("status")
        incident["status"] = request.status
        if request.status == "Resolved":
            incident["resolved_at"] = now
            incident["closed_at"] = None
        elif request.status == "Closed":
            incident["closed_at"] = now
        else:
            incident["resolved_at"] = None
            incident["closed_at"] = None
        timeline.append({
            "timestamp": now,
            "action": f"Status changed from {previous_status} to {request.status}",
            "actor": user.get("email"),
        })
    if request.assignee is not None:
        previous_assignee = incident.get("assignee", "")
        incident["assignee"] = request.assignee.strip()
        if incident["assignee"] != previous_assignee:
            timeline.append({
                "timestamp": now,
                "action": (
                    f"Assignee changed to {incident['assignee'] or 'Unassigned'}"
                ),
                "actor": user.get("email"),
            })
    if request.note is not None and request.note.strip():
        note = {
            "id": str(uuid.uuid4()),
            "timestamp": now,
            "author": user.get("email"),
            "text": request.note.strip(),
        }
        incident.setdefault("notes", []).append(note)
        timeline.append({
            "timestamp": now,
            "action": "Investigation note added",
            "actor": user.get("email"),
        })
    if request.severity is not None and request.severity != incident.get("severity"):
        previous_severity = incident.get("severity")
        incident["severity"] = request.severity
        timeline.append({
            "timestamp": now,
            "action": f"Severity changed from {previous_severity} to {request.severity}",
            "actor": user.get("email"),
        })
    incident["updated_at"] = now
    log_activity(db, user, "incident_updated", {
        "incident_id": incident_id,
        "status": incident.get("status"),
    })
    save_db(db)
    return {"success": True, "incident": incident}


# ============================================================
# GET NOTIFICATIONS
# ============================================================

@app.get(
    "/api/notifications",
    tags=["Threat Monitoring"],
    summary="List notifications",
    description="Return generated notifications for high-risk detections."
)
def get_notifications(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "review_alerts",
        "You do not have permission to view notifications"
    )

    db = load_db()
    detection_ids = accessible_detection_ids(db, user)

    notifications = [
        notification for notification in db.get("notifications", [])
        if notification.get("detection_id") in detection_ids
    ]

    return {
        "success": True,
        "count": len(notifications),
        "notifications": notifications
    }

@app.get(
    "/api/notifications/unread-count",
    tags=["Threat Monitoring"],
    summary="Get unread notification count",
    description="Return how many notifications are still unread."
)
def get_unread_notifications_count(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "review_alerts", "You do not have permission to view notifications")

    db = load_db()
    detection_ids = accessible_detection_ids(db, user)
    notifications = [
        item for item in db.get("notifications", [])
        if item.get("detection_id") in detection_ids
    ]
    unread_count = sum(
        1 for item in notifications if not item.get("read", False)
    )

    return {
        "success": True,
        "unread_count": unread_count,
        "count": unread_count
    }


@app.patch(
    "/api/notifications/{notification_id}/read",
    tags=["Threat Monitoring"],
    summary="Mark a notification as read",
    description="Mark an existing notification as read."
)
@app.post(
    "/api/notifications/{notification_id}/read",
    tags=["Threat Monitoring"],
    summary="Mark a notification as read",
    description="Mark an existing notification as read."
)

@synchronized_database_write
def mark_notification_read(
    notification_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "review_alerts",
        "You do not have permission to update notifications"
    )

    db = load_db()
    notification = find_notification(notification_id, db)


    if (
        not notification
        or notification.get("detection_id")
        not in accessible_detection_ids(db, user)
    ):
        raise HTTPException(status_code=404, detail="Notification not found")

    notification["read"] = True
    notification["status"] = "Read"
    save_db(db)

    return {
        "success": True,
        "message": "Notification marked as read",
        "notification": notification
    }


# ============================================================
# GET REPORTS
# ============================================================

@app.get(
    "/api/reports",
    tags=["Reports"],
    summary="List analysis reports",
    description="Return generated malware analysis reports."
)
def get_reports(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"
    user = get_authenticated_user(authorization)
    require_access(user, "view_reports", "You do not have permission to view reports")

    db = load_db()

    reports = accessible_reports(db, user)

    return {
        "success": True,
        "count": len(reports),
        "reports": reports
    }


def find_report(report_id, user):
    return require_accessible_report(load_db(), user, report_id)



@app.get(
    "/api/reports",
    tags=["Reports"],
    summary="List analysis reports",
    description="Return generated malware analysis reports."
)
def get_reports(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)

    require_access(
        user,
        "view_reports",
        "You do not have permission to view reports"
    )

    db = load_db()
    reports = accessible_reports(db, user)

    return {
        "success": True,
        "count": len(reports),
        "reports": reports
    }

@app.get(
    "/api/reports/{report_id}/json",
    tags=["Reports"],
    summary="Download a JSON analysis report",
    description="Export stored detection, report, indicators, and linked alerts as JSON."
)
def download_report_json(
    report_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "view_reports", "You do not have permission to download reports")
    db = load_db()
    report = require_accessible_report(db, user, report_id)
    detection = next(
        (
            item for item in db.get("detections", [])
            if item.get("id") == report.get("detection_id")
        ),
        None,
    )
    alerts = [
        item for item in db.get("alerts", [])
        if item.get("detection_id") == report.get("detection_id")
    ]
    detection_static = (detection or {}).get("static_analysis") or {}
    report_static = report.get("static_analysis") or {}
    payload = {
        "schema": "threatlens-analysis-report/v1",
        "exported_at": datetime.now().astimezone().isoformat(),
        "detection_id": report.get("detection_id"),
        "filename": (detection or {}).get("filename") or report.get("filename"),
        "detection": detection,
        "hashes": {
            "md5": detection_static.get("md5"),
            "sha256": (
                (detection or {}).get("sha256")
                or report.get("sha256")
            ),
        },
        "file_metadata": (
            detection_static.get("metadata", {})
        ),
        "static_analysis": detection_static or report_static,
        "indicators": {
            "urls": (detection_static or report_static).get("urls", []),
            "ip_addresses": (detection_static or report_static).get("ips", []),
            "suspicious_keywords": (
                (detection_static or report_static).get("suspicious_keywords", [])
            ),
            "suspicious_imports": (
                (detection_static or report_static).get("suspicious_imports", [])
            ),
        },
        "classification": (detection or {}).get("classification") or report.get("classification"),
        "malware_family": (
            (detection or {}).get("malware_family")
            or report.get("malware_family")
            or {
            "family": "Unknown/Unclassified",
            "confidence": 0,
            "status": "unclassified",
            "evidence": [],
            }
        ),
        "risk_score": (detection or {}).get("risk_score", report.get("risk_score")),
        "risk_level": (detection or {}).get("risk_level", report.get("risk_level")),
        "risk_explanation": (
            (detection or {}).get("risk_explanation")
            or report.get("risk_explanation", [])
        ),
        "behavioral_analysis": (
            (detection or {}).get("behavioral_analysis")
            or report.get("behavioral_analysis")
        ),
        "ai_prediction": (
            (detection or {}).get("threat_prediction")
            or report.get("threat_prediction")
        ),
        "ml_analysis": (detection or {}).get("ml_analysis") or report.get("ml_analysis"),
        "alerts": alerts,
        "timestamp": (
            (detection or {}).get("timestamp")
            or report.get("detection_timestamp")
        ),
        "report": report,
    }
    content = json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")
    return StreamingResponse(
        iter([content]),
        media_type="application/json",
        headers={
            "Content-Disposition": (
                f'attachment; filename="ThreatLens_Report_{report_id}.json"'
            )
        },
    )


@app.get(
    "/api/reports/{report_id}/stix",
    tags=["Reports"],
    summary="Download a STIX 2.1 bundle",
    description="Export available threat information in a validated STIX 2.1 bundle."
)
def download_report_stix(
    report_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "view_reports", "You do not have permission to download reports")
    db = load_db()
    report = require_accessible_report(db, user, report_id)
    detection = next(
        (
            item for item in db.get("detections", [])
            if item.get("id") == report.get("detection_id")
        ),
        None,
    )
    if not detection:
        raise HTTPException(status_code=404, detail="Detection for report not found")
    alerts = [
        item for item in db.get("alerts", [])
        if item.get("detection_id") == detection.get("id")
    ]
    try:
        bundle = build_stix_bundle(report, detection, alerts)
    except (TypeError, ValueError) as error:
        raise HTTPException(status_code=500, detail="Unable to create a valid STIX 2.1 bundle") from error
    content = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
    return StreamingResponse(
        iter([content]),
        media_type="application/vnd.oasis.stix+json; version=2.1",
        headers={
            "Content-Disposition": (
                f'attachment; filename="ThreatLens_Report_{report_id}_stix.json"'
            )
        },
    )

@app.get(
    "/api/reports/{report_id}/pdf",
    tags=["Reports"],
    summary="Download a PDF report",
    description="Generate a formatted PDF from the stored analysis report."
)
def download_report_pdf(
    report_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(
        user,
        "view_reports",
        "You do not have permission to download reports"
    )

    report = find_report(report_id, user)

    try:
        output = build_pdf_report(report)
    except Exception:
        logger.exception("PDF report generation failed")
        raise HTTPException(
            status_code=500,
            detail="Unable to generate PDF report"
        )

    return StreamingResponse(
        output,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="ThreatLens_Report_{report_id}.pdf"'
            )
        }
    )
def download_report_pdf(
    report_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    return StreamingResponse(
        output,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="ThreatLens_Report_{report_id}.pdf"'
            )
        }
    )


@app.get(
    "/api/reports/{report_id}/excel",
    tags=["Reports"],
    summary="Download an Excel report",
    description="Generate a formatted Excel workbook from the stored analysis report."
)
def download_report_excel(
    report_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "view_reports", "You do not have permission to download reports")

    report = find_report(report_id, user)

    try:
        output = build_excel_report(report)
    except Exception:
        logger.exception("Excel report generation failed")
        raise HTTPException(
            status_code=500,
            detail="Unable to generate Excel report"
        )

    return StreamingResponse(
        output,
        media_type=(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ),
        headers={
            "Content-Disposition": (
                f'attachment; filename="ThreatLens_Report_{report_id}.xlsx"'
            )
        }
    )


# ============================================================
# DASHBOARD
# ============================================================

@app.get(
    "/api/dashboard",
    tags=["Threat Monitoring"],
    summary="Get dashboard metrics",
    description="Return threat, risk, detection, and alert summary metrics."
)
def get_dashboard(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    authorization = f"{credentials.scheme} {credentials.credentials}"

    user = get_authenticated_user(authorization)
    require_access(user, "view_dashboard", "You do not have permission to view the dashboard")

    db = load_db()

    detections = [
        detection for detection in db.get("detections", [])
        if user_can_access_detection(user, detection)
    ]
    detection_ids = {detection.get("id") for detection in detections}
    alerts = [
        alert for alert in db.get("alerts", [])
        if alert.get("detection_id") in detection_ids
    ]

    total_files = len(
        detections
    )

    malware_count = sum(
        1
        for d in detections
        if str(d.get("classification", "")).strip().casefold() == "malware"
    )

    benign_count = sum(
        1
        for d in detections
        if str(d.get("classification", "")).strip().casefold()
        in {"benign", "likely benign"}
    )

    suspicious_count = sum(
        1
        for d in detections
        if str(d.get("classification", "")).strip().casefold() == "suspicious"
    )

    high_risk = sum(
        1
        for d in detections
        if d.get("risk_level") == "High"
    )

    medium_risk = sum(
        1
        for d in detections
        if d.get("risk_level") == "Medium"
    )

    low_risk = sum(
        1
        for d in detections
        if d.get("risk_level") == "Low"
    )

    threat_prediction_counts = {
        "Benign": 0,
        "Suspicious": 0,
        "Malicious": 0,
    }
    behavioral_risk_distribution = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Unknown": 0,
    }
    threat_scores = []
    behavioral_scores = []
    recent_detections = []
    timestamp_counts = {}
    malware_family_counts = {}

    for detection in detections:
        family_result = detection.get("malware_family", {})
        if (
            isinstance(family_result, dict)
            and family_result.get("status") == "identified"
            and family_result.get("family")
            and family_result.get("family") != "Unknown/Unclassified"
        ):
            family_name = family_result["family"]
            malware_family_counts[family_name] = (
                malware_family_counts.get(family_name, 0) + 1
            )

        threat_result = detection.get("threat_prediction", {})
        if not isinstance(threat_result, dict):
            threat_result = {}

        static_result = detection.get("static_analysis", {})
        if not isinstance(static_result, dict):
            static_result = {}
        ml_result = detection.get("ml_analysis", {})
        if not isinstance(ml_result, dict):
            ml_result = {}
        behavioral_result = detection.get("behavioral_analysis", {})
        if not isinstance(behavioral_result, dict):
            behavioral_result = {}

        derived_prediction = predict_threat(
            static_result.get("static_risk_score", detection.get("risk_score", 0)),
            ml_result,
            behavioral_result,
        )
        threat_name = (
            threat_result.get("threat_prediction")
            or derived_prediction.get("threat_prediction")
        )
        threat_score = threat_result.get("threat_score")
        if threat_score is None:
            threat_score = derived_prediction.get("threat_score")

        if threat_name in threat_prediction_counts:
            threat_prediction_counts[threat_name] += 1

        if threat_score is None:
            threat_score = detection.get("risk_score")

        try:
            if threat_score is not None:
                threat_scores.append(float(threat_score))
        except (TypeError, ValueError):
            pass

        behavioral_level = behavioral_result.get(
            "behavioral_risk_level", "Unknown"
        )
        behavioral_score = behavioral_result.get("behavioral_score")

        if behavioral_level not in behavioral_risk_distribution:
            behavioral_level = "Unknown"
        behavioral_risk_distribution[behavioral_level] += 1

        try:
            if behavioral_score is not None:
                behavioral_scores.append(float(behavioral_score))
        except (TypeError, ValueError):
            pass

        recent_detections.append({
            "id": detection.get("id"),
            "timestamp": detection.get("timestamp"),
            "filename": detection.get("filename"),
            "classification": detection.get("classification"),
            "threat_prediction": threat_name or "Unknown",
            "threat_score": threat_score,
            "risk_level": detection.get("risk_level", "Unknown"),
            "behavioral_risk_level": behavioral_level,
            "behavioral_score": behavioral_score,
        })

        timestamp = detection.get("timestamp")
        try:
            parsed_timestamp = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            )
            detection_date = parsed_timestamp.date().isoformat()
            timestamp_counts[detection_date] = (
                timestamp_counts.get(detection_date, 0) + 1
            )
        except (TypeError, ValueError):
            pass

    recent_detections.sort(
        key=lambda item: item.get("timestamp") or "",
        reverse=True
    )

    recent_detection_trend = []
    if timestamp_counts:
        latest_date = max(datetime.fromisoformat(day).date() for day in timestamp_counts)
        for day_offset in range(6, -1, -1):
            trend_date = (latest_date - timedelta(days=day_offset)).isoformat()
            recent_detection_trend.append({
                "date": trend_date,
                "count": timestamp_counts.get(trend_date, 0),
            })

    return {

        "success": True,

        "dashboard": {

            "total_files":
                total_files,

            "malware":
                malware_count,

            "benign":
                benign_count,

            "suspicious":
                suspicious_count,

            "high_risk":
                high_risk,

            "medium_risk":
                medium_risk,

            "low_risk":
                low_risk,

            "threat_prediction_counts":
                threat_prediction_counts,

            "malware_family_counts":
                malware_family_counts,

            "risk_distribution": {
                "High": high_risk,
                "Medium": medium_risk,
                "Low": low_risk,
            },

            "behavioral_risk_distribution":
                behavioral_risk_distribution,

            "average_threat_score": round(
                sum(threat_scores) / len(threat_scores), 2
            ) if threat_scores else 0,

            "average_behavioral_score": round(
                sum(behavioral_scores) / len(behavioral_scores), 2
            ) if behavioral_scores else 0,

            "recent_detections": recent_detections[:10],

            "recent_detection_trend": recent_detection_trend,

            "total_alerts":
                len(alerts)
        }
    }


@app.post(
    "/api/auth/forgot-password",
    tags=["Authentication"],
    summary="Request a password reset",
    description="Send a password reset link when SMTP delivery is configured."
)
@synchronized_database_write
def forgot_password(request: ForgotPasswordRequest):

    email = request.email.strip().lower()
    db = load_db()
    user = next(
        (stored_user for stored_user in db.get("users", [])
         if stored_user.get("email") == email),
        None
    )

    if not user:
        return {
            "message": "If an account exists for that email, a reset link has been sent."
        }

    token = secrets.token_urlsafe(32)
    user["password_reset_token_hash"] = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()
    user["password_reset_expires_at"] = datetime.now().timestamp() + (30 * 60)
    save_db(db)

    try:
        send_password_reset_email(email, token)
    except (OSError, ValueError, RuntimeError, smtplib.SMTPException):
        user.pop("password_reset_token_hash", None)
        user.pop("password_reset_expires_at", None)
        save_db(db)
        raise HTTPException(
            status_code=503,
            detail="Password reset email delivery is not configured"
        )

    return {
        "message": "If an account exists for that email, a reset link has been sent."
    }


@app.post(
    "/api/auth/reset-password",
    tags=["Authentication"],
    summary="Reset a password",
    description="Set a new password using a valid one-time reset token."
)
@synchronized_database_write
def reset_password(request: ResetPasswordRequest):

    if (
        len(request.password) < 8
        or not any(character.isalpha() for character in request.password)
        or not any(character.isdigit() for character in request.password)
        or not any(not character.isalnum() for character in request.password)
    ):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters and include letters, numbers, and symbols"
        )

    token_hash = hashlib.sha256(request.token.encode("utf-8")).hexdigest()
    db = load_db()
    user = next(
        (
            stored_user for stored_user in db.get("users", [])
            if hmac.compare_digest(
                stored_user.get("password_reset_token_hash", ""),
                token_hash
            )
        ),
        None
    )

    if (
        not user
        or user.get("password_reset_expires_at", 0) < datetime.now().timestamp()
    ):
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    user["password_hash"] = hash_password(request.password)
    user.pop("password_reset_token_hash", None)
    user.pop("password_reset_expires_at", None)
    save_db(db)
    return {"message": "Password reset successfully"}