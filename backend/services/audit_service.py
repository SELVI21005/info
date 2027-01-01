from __future__ import annotations

import uuid
from datetime import datetime


def log_activity(db, user, action: str, details: dict = None):
    if not isinstance(db, dict):
        return None

    entry = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now().isoformat(),
        "action": action,
        "user_email": (user or {}).get("email"),
        "user_role": (user or {}).get("role"),
        "details": details or {},
    }

    db.setdefault("audit_logs", []).append(entry)
    return entry
