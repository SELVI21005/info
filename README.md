# ThreatLens AI

ThreatLens AI is a web application for file-based malware triage and threat monitoring. It combines static file inspection, YARA matching, EMBER-style PE feature extraction, a Random Forest classifier, risk scoring, and authenticated dashboards. It is intended for research, learning, and analyst-assisted investigation—not as a substitute for endpoint protection or a malware sandbox.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Malware analysis workflow](#malware-analysis-workflow)
- [Authentication and roles](#authentication-and-roles)
- [Run locally on Windows](#run-locally-on-windows)
- [Run with Docker Compose](#run-with-docker-compose)
- [Prepare a Render deployment](#prepare-a-render-deployment)
- [API and Swagger](#api-and-swagger)
- [Testing](#testing)
- [Screenshots](#screenshots)
- [Repository safety](#repository-safety)
- [Limitations and security considerations](#limitations-and-security-considerations)
- [Future improvements](#future-improvements)

## Features

- Static inspection of uploaded files, including hashes, metadata, PE headers, strings, URLs, IP addresses, suspicious keywords/imports, and YARA matches.
- PE malware scoring using a Random Forest model and a 2,381-element EMBER feature vector.
- Heuristic behavioral indicators extracted from file contents. The application does not execute uploaded files.
- Per-user detection history, risk scores, alerts, notifications, dashboards, and incident records.
- Analysis report exports in JSON, STIX 2.1, PDF, and Excel formats.
- JWT authentication, permission-based API access, user/role management, security policies, integrations, and administrator audit-log endpoints.
- React web interface with role-aware navigation, dark/light themes, analysis, history, alerts, reports, and administration views.

## Architecture

```mermaid
flowchart LR
    Browser[Browser: React UI]
    Nginx[Nginx frontend and /api proxy]
    API[FastAPI backend]
    Auth[JWT and RBAC]
    Static[Static analysis and YARA]
    Behavior[File indicator heuristics]
    Extract[EMBER PE feature extraction]
    Model[Random Forest model]
    Store[(Local JSON storage)]

    Browser --> Nginx
    Nginx -->|/api/*| API
    API --> Auth
    API --> Static
    API --> Behavior
    API --> Extract
    Extract --> Model
    API --> Store
```

In Docker Compose, only the frontend/Nginx service publishes a host port. Nginx proxies `/api/` requests to the backend over the private Compose network. The backend stores application records in `backend/storage/db.json` and uploaded files under `backend/uploads/`.

## Technology stack

| Area | Technologies used |
| --- | --- |
| Frontend | React 19, React Router, Vite, JavaScript, Lucide icons |
| Backend/API | Python 3.11, FastAPI, Uvicorn, Pydantic |
| ML/data | scikit-learn, NumPy, pandas, EMBER features, joblib |
| File analysis | pefile, LIEF, yara-python |
| Reports | ReportLab, openpyxl, STIX 2.1 bundle generation |
| Deployment | Docker, Docker Compose, Nginx |
| Tests | pytest, FastAPI TestClient, Node.js built-in test runner |

Dependency versions and ranges are defined in [`backend/requirements.txt`](backend/requirements.txt) and [`frontend/package.json`](frontend/package.json). The Docker frontend build uses Node.js 22.

## Malware analysis workflow

1. An authenticated user uploads a file. The configured maximum is capped at 100 MB; administrators can set a lower upload limit and restrict extensions.
2. Static analysis calculates file hashes and extracts metadata, strings, PE information, and YARA results.
3. The ML path validates the PE structure, extracts the expected 2,381 numeric features, and asks the saved Random Forest model for class probabilities. The current provisional thresholds label a malware probability below 30% as `Benign`, 30–70% as `Suspicious`, and at least 70% as `Malware`.
4. File-content indicators contribute a separate heuristic behavioral score. They are indicators only and do not represent observed runtime behavior.
5. The backend combines analysis outputs into a risk result and may create alerts, notifications, and a report. Results are stored in the JSON database for authorized users.

The included model artifact is `backend/ml/malware_rf_model.pkl` (approximately 32 MB). The training script uses EMBER 2018 JSONL training records, samples up to 10,000 records per class, and creates a stratified 80/20 split. The dataset is not included in this repository. No real-world detection accuracy is claimed here; a train/test metric from one dataset is not a guarantee of performance on new malware.

Non-PE files can receive static analysis, but PE-specific ML prediction is not applicable. Model loading, invalid files, or feature errors may produce an explicit unavailable/unknown result.

## Authentication and roles

The API issues HS256-signed bearer JWTs with a 24-hour expiration. Signup creates a Security Analyst account by default; a user cannot assign themselves the Administrator role during signup. An Administrator can manage users and roles.

The backend currently defines **four** role values (the first three are the primary roles):

| Role | Main permissions in the current RBAC configuration |
| --- | --- |
| Administrator | User and role management, platform/security settings, integrations, audit visibility, and broad operational access |
| Security Analyst | Upload and analyze files, view detections/reports, monitor threats and alerts, and manage incidents |
| Researcher | Upload/analyze files, review classifications, access research-oriented permissions, and view detections/reports |
| SOC Team Member (`soc_member`) | Monitor detection logs/active threats, review alerts, manage incidents, and generate operational reports; does not have the file-upload permission |

The UI hides routes that the current user cannot access, and the backend enforces permissions independently. The actual permission set is defined in [`backend/rbac.py`](backend/rbac.py).

## Environment variables

| Variable | Purpose |
| --- | --- |
| `THREATLENS_ENV` | `development` or `production`; the template selects development, while Compose defaults to production if unset |
| `THREATLENS_JWT_SECRET` | Required HS256 signing secret; configure a strong, unique value |
| `THREATLENS_FRONTEND_URL` | Frontend origin used in password-reset links; required by Compose |
| `THREATLENS_FRONTEND_PORT` | Optional host port for the Compose frontend; defaults to `80` |
| `THREATLENS_SMTP_HOST`, `THREATLENS_SMTP_PORT`, `THREATLENS_SMTP_USER`, `THREATLENS_SMTP_PASSWORD`, `THREATLENS_SMTP_FROM` | SMTP delivery configuration for password-reset emails; port defaults to `587` |
| `THREATLENS_ADMIN_EMAIL`, `THREATLENS_ADMIN_PASSWORD` | Optional bootstrap administrator credentials; use unique values |
| `THREATLENS_INTEGRATION_ENCRYPTION_KEY` | Valid Fernet key required when storing encrypted integration credentials |

The tracked `.env.example` contains placeholders only. Copy it to a local `.env`, fill in required values, and keep real values out of Git and screenshots.

## Run locally on Windows

### Prerequisites

- Git
- Python 3.11
- Node.js 22 and npm
- Windows PowerShell

Docker Desktop is an alternative if installing native Python analysis dependencies on Windows is inconvenient.

### Configure the environment

From the repository root:

```powershell
if (-not (Test-Path .env)) {
    Copy-Item .env.example .env
} else {
    Write-Host ".env already exists; leaving it unchanged."
}
notepad .env
```

Set a non-empty `THREATLENS_JWT_SECRET` in `.env`. Generate a value locally with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Treat the generated value as a secret and store it only in the ignored `.env` file or a secret manager. For production, use a unique secret, set `THREATLENS_ENV=production`, and set `THREATLENS_FRONTEND_URL` to the real public frontend origin. Do not use the example domain or a localhost URL in production.

`THREATLENS_ADMIN_EMAIL` and `THREATLENS_ADMIN_PASSWORD` optionally provision an administrator when the database is first initialized. Use unique credentials. SMTP variables are needed for password-reset email delivery. Set `THREATLENS_INTEGRATION_ENCRYPTION_KEY` when using encrypted integration credentials; generate it with:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

The `.env` file is not automatically loaded by Uvicorn. In the same PowerShell window, load the unquoted values from the template into that process:

```powershell
Get-Content .env | ForEach-Object {
    $line = $_.Trim()
    if ($line -and -not $line.StartsWith("#")) {
        $name, $value = $line -split "=", 2
        Set-Item -Path "Env:$($name.Trim())" -Value $value.Trim()
    }
}
```

### Install and start the backend

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
Set-Location backend
python -m uvicorn main:app --reload
```

The API listens on `http://127.0.0.1:8000`. Keep this terminal running.

### Install and start the frontend

Open a second PowerShell window in the repository root:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://127.0.0.1:5173`). The frontend uses `http://127.0.0.1:8000` as its default API base URL in development.

## Run with Docker Compose

Docker Desktop with Docker Compose is required. From the repository root:

```powershell
if (-not (Test-Path .env)) {
    Copy-Item .env.example .env
} else {
    Write-Host ".env already exists; leaving it unchanged."
}
notepad .env
docker compose config --quiet
docker compose build
docker compose up -d --wait
docker compose ps
```

Configure a non-empty JWT secret before starting. Compose requires `THREATLENS_FRONTEND_URL`; the example template is for local development only. The frontend is available at `http://127.0.0.1` by default, or at the port selected by `THREATLENS_FRONTEND_PORT`.

Check the frontend and backend health:

```powershell
curl.exe -I http://127.0.0.1/
docker compose exec backend python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').status)"
docker compose ps
```

The backend port is intentionally not published to the host. Nginx proxies frontend `/api/` calls to it. To stop the stack without deleting persisted data:

```powershell
docker compose down
```

Compose bind-mounts `backend/storage` and `backend/uploads`; `docker compose down` does not remove these files. Do not use `docker compose down --volumes` if you need to retain named volumes from an override.

## Prepare a Render deployment

**Deployment has not been performed.** The following is a preparation checklist for deploying the frontend and backend as separate Render services. No production domain is available yet, and the current public GitHub history contains a database file that must be addressed before connecting a host to the repository.

### Backend web service

Create a Render Web Service using the repository after the repository-safety work is reviewed and published:

| Setting | Value |
| --- | --- |
| Root directory | `backend` |
| Runtime | Python |
| Build command | `pip install -r requirements.txt` |
| Start command | `uvicorn main:app --host 0.0.0.0 --port $PORT` |
| Health-check path | `/health` |

Configure `THREATLENS_ENV=production`, a fresh strong `THREATLENS_JWT_SECRET`, and `THREATLENS_FRONTEND_URL` set to the frontend service's exact public origin (no path or trailing slash). Add `THREATLENS_INTEGRATION_ENCRYPTION_KEY` only if integrations that store credentials are enabled. Configure SMTP only if password-reset email delivery is required. Enter secret values in the provider's secret environment settings; do not add them to a blueprint file or commit them.

The current backend CORS allowlist contains only `http://localhost:5173` and `http://127.0.0.1:5173`. **A separate Render frontend will not be allowed by CORS as currently implemented.** Before using the separate-service layout, make a narrowly scoped backend change to allow only the configured production frontend origin, while retaining the local development origins. Setting `THREATLENS_FRONTEND_URL` alone does not currently configure CORS.

### Frontend static site

Create a Render Static Site from the same repository:

| Setting | Value |
| --- | --- |
| Root directory | `frontend` |
| Build command | `npm ci && npm run build` |
| Publish directory | `dist` |
| Build-time environment | `VITE_API_BASE_URL=https://<backend-service-host>` |

The frontend is a React single-page application. Configure the host's SPA fallback so unknown client routes serve `/index.html`. Replace the illustrative backend host with the actual HTTPS service URL assigned by Render. `VITE_API_BASE_URL` is public frontend configuration, not a secret. After the site receives its public URL, set that exact origin as the backend's `THREATLENS_FRONTEND_URL` and permitted CORS origin. Rebuild the frontend if its API base URL changes.

### Persistent data decision — deployment blocker

The application currently stores user, detection, report, alert, incident, and audit records in `backend/storage/db.json`, and uploaded files in `backend/uploads/`. These are local filesystem paths, not MongoDB or another managed database. A standard ephemeral service filesystem must not be treated as durable storage. A single-instance persistent disk mounted at the backend's storage and upload directories may be a temporary demonstration option if the selected Render service plan supports it; verify current provider limitations and backup/restore behavior. A mounted JSON file is not a safe multi-instance database: writes are serialized only within one backend process. Keep the choice of MongoDB or another database under review; a production migration requires application changes, schema/data migration, backups, and tests. Do not scale backend replicas while relying on the current JSON file.

### Required repository/security gate before connecting Render

1. The public repository currently has `backend/storage/db.json` in its existing Git history. It contains account identifiers, password hashes, and application/audit data. Removing the path from a future commit does not delete old public commits, clones, or forks.
2. Treat the exposed account data and password hashes as compromised: reset affected account passwords and any reused credentials, and review whether the stored records include data that requires notification or retention action.
3. Coordinate a history cleanup with collaborators before any history rewrite. A rewrite and force-push were **not** performed. Making a repository private or deleting the current file does not invalidate copies already made.
4. Review the staged local removal of `backend/storage/db.json` before committing. The local file remains in place and unchanged; `.gitignore` now prevents its future accidental addition. Keep production secrets in Render's secret settings and never in Git history.
5. Only connect Render to a reviewed, sanitized repository revision after the backend CORS origin and durable-storage strategy are resolved.

The Render settings above are a deployment plan, not evidence of a live deployment. Confirm the current Render dashboard options and plan-specific disk behavior before provisioning services.

## API and Swagger

When running the backend directly on Windows, open Swagger UI at [`http://127.0.0.1:8000/docs`](http://127.0.0.1:8000/docs) or the OpenAPI schema at [`http://127.0.0.1:8000/openapi.json`](http://127.0.0.1:8000/openapi.json). In the default Compose setup the backend is private, and `/docs` is not exposed by the Nginx proxy.

Representative authenticated endpoints:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/auth/signup` | Register a non-administrator account |
| `POST` | `/api/auth/signin` | Verify credentials and receive a bearer token |
| `GET` | `/api/auth/me` | Return the current authenticated user |
| `POST` | `/api/analyze` | Analyze a multipart file upload |
| `GET` | `/api/detections` | List detections visible to the caller |
| `GET` | `/api/analyze/{detection_id}` | Retrieve an accessible detection |
| `GET` | `/api/alerts` | List alerts visible to the caller |
| `GET` | `/api/incidents` | List accessible incidents |
| `GET` | `/api/reports` | List accessible reports |
| `GET` | `/api/reports/{report_id}/json` | Export report JSON |
| `GET` | `/api/reports/{report_id}/stix` | Export a STIX 2.1 bundle |
| `GET` | `/api/reports/{report_id}/pdf` | Export a PDF report |
| `GET` | `/api/reports/{report_id}/excel` | Export an Excel report |
| `GET` | `/api/dashboard` | Return dashboard metrics |

Example PowerShell sign-in and identity request (use a test account, not a production password):

```powershell
$signup = @{
    name = "Demo Analyst"
    email = "analyst@example.test"
    password = "ChangeThis123!"
    role = "security_analyst"
} | ConvertTo-Json

Invoke-RestMethod `
    -Method Post `
    -Uri "http://127.0.0.1:8000/api/auth/signup" `
    -ContentType "application/json" `
    -Body $signup

$body = @{
    email = "analyst@example.test"
    password = "ChangeThis123!"
    role = "security_analyst"
} | ConvertTo-Json

$login = Invoke-RestMethod `
    -Method Post `
    -Uri "http://127.0.0.1:8000/api/auth/signin" `
    -ContentType "application/json" `
    -Body $body

$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/api/auth/me" `
    -Headers $headers
```

Upload a known-safe test file using `curl.exe` (replace the path and token with values from your local test session):

```powershell
curl.exe -X POST "http://127.0.0.1:8000/api/analyze" `
    -H "Authorization: Bearer $($login.access_token)" `
    -F "file=@C:\path\to\safe-test-file.txt"
```

The analysis response includes a detection and a `report_id`; use the report endpoints above to retrieve or export it. Do not upload malware to a development instance unless you have an isolated, authorized test environment.

## Testing

Run the backend suite from the repository root:

```powershell
python -m pytest
```

Run the frontend role-routing tests and production build:

```powershell
Set-Location frontend
node --test tests/roleRouting.test.js
npm ci
npm run build
```

The package also defines `npm run lint`. In this documentation pass, **156 backend tests passed**, **3 role-routing tests passed**, the frontend production build passed, and Compose configuration validation passed. Docker image builds and container smoke tests passed in the earlier deployment-hardening verification; they were not rerun for this README update.

## Screenshots

Screenshots were not available during this documentation pass. Add real, current screenshots here when they are captured; no placeholder images are presented as actual application screens.

| View | Screenshot |
| --- | --- |
| Dashboard | Not added |
| File analysis results | Not added |
| Alerts and reports | Not added |
| Administration | Not added |

## Repository safety

- Copy `.env.example` to `.env`; never commit `.env`, tokens, passwords, or generated secrets.
- `backend/storage/db.json` is runtime data and must stay local/ignored. It can contain account identifiers, password hashes, analysis records, and audit events.
- `backend/uploads/`, Python environments/caches, frontend `node_modules`, build outputs, and the EMBER dataset are not application source artifacts.
- The approximately 32 MB model pickle is required for current PE inference and is tracked. Only load trusted model artifacts; joblib/pickle files can execute code when deserialized.
- The database has existed in the public Git repository history. Removing it from a future commit does not erase old public copies; coordinate a history cleanup and rotate/reset affected credentials before treating the repository as sanitized.

## Limitations and security considerations

- Analysis is static. Behavioral indicators are strings/heuristics from file contents, not confirmed behavior from execution; there is no dynamic sandbox or detonation environment.
- The Random Forest is based on EMBER-derived features. The configured probability thresholds are provisional, and this repository does not establish real-world detection accuracy.
- JSON-file persistence is suitable for a small demonstration, not concurrent multi-worker or horizontally scaled production deployments. Use backups and a transactional database before scaling.
- The Compose stack serves HTTP on the published frontend port. Production TLS, domain routing, secret management, backups, monitoring, and resource limits must be provided by the deployment environment.
- Backend CORS currently allows only the local Vite origins. The same-origin Nginx proxy avoids cross-origin browser requests in Compose. A separately hosted frontend/API currently requires a small backend CORS configuration change; `THREATLENS_FRONTEND_URL` alone does not enable that origin.
- SMTP must be configured for password-reset email delivery. Admin bootstrap credentials and signing/encryption keys must be unique, strong, and stored outside source control.
- This project has not received a security certification or live production deployment review. Do not use it as the sole control for protecting systems.

## Future improvements

- Replace JSON-file persistence with a transactional database and migration strategy.
- Add isolated dynamic analysis in a disposable sandbox.
- Add repeatable model evaluation on held-out, recent datasets and document metrics with dataset provenance.
- Add automated frontend component/end-to-end tests and CI checks.
- Provide production TLS/reverse-proxy guidance, centralized secrets, backups, and operational monitoring.
- Capture genuine UI screenshots and publish a sanitized sample dataset.
