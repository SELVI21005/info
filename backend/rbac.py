from __future__ import annotations

from typing import Iterable

ROLE_LABELS = {
    "security_analyst": "Security Analyst",
    "soc_member": "SOC Team Member",
    "administrator": "Administrator",
    "researcher": "Researcher",
}

ROLE_PERMISSIONS = {
    "security_analyst": {
        "upload_file",
        "run_static_analysis",
        "view_malware_reports",
        "access_threat_monitoring",
        "review_alerts",
        "generate_investigation_reports",
        "manage_incidents",
        "view_dashboard",
        "view_detection_history",
        "view_reports",
    },
    "soc_member": {
        "monitor_detection_logs",
        "view_active_threats",
        "access_security_dashboards",
        "track_malware_incidents",
        "review_alert_history",
        "review_alerts",
        "manage_incidents",
        "generate_operational_reports",
        "view_dashboard",
        "view_detection_history",
        "view_reports",
    },
    "administrator": {
        "manage_users",
        "manage_roles",
        "configure_platform_settings",
        "manage_integrations",
        "access_all_dashboards",
        "monitor_platform_activities",
        "manage_security_policies",
        "view_dashboard",
        "view_detection_history",
        "view_reports",
        "upload_file",
        "run_static_analysis",
        "view_malware_reports",
        "access_threat_monitoring",
        "review_alerts",
        "generate_investigation_reports",
        "monitor_detection_logs",
        "view_active_threats",
        "access_security_dashboards",
        "track_malware_incidents",
        "review_alert_history",
        "generate_operational_reports",
        "manage_incidents",
    },
    "researcher": {
        "upload_malware_samples",
        "access_malware_datasets",
        "analyze_malware_families",
        "review_classification_results",
        "export_research_reports",
        "access_historical_threat_analytics",
        "view_dashboard",
        "view_detection_history",
        "view_reports",
        "upload_file",
        "run_static_analysis",
        "view_malware_reports",
    },
}

DEFAULT_ROLE = "security_analyst"


def normalize_role(role: object) -> str | None:
    if not isinstance(role, str):
        return None

    normalized = role.strip().lower().replace(" ", "_")
    if normalized == "soc_team_member":
        normalized = "soc_member"
    return normalized if normalized in ROLE_LABELS else None


def get_role_permissions(role):
    normalized_role = normalize_role(role)
    if normalized_role is None:
        return set()
    return set(ROLE_PERMISSIONS[normalized_role])


def ensure_user_permissions(user):
    if not isinstance(user, dict):
        return user

    normalized_role = normalize_role(user.get("role"))
    if normalized_role is None:
        user["role_label"] = "Invalid role"
        user["permissions"] = []
        return user

    user["role"] = normalized_role
    user["role_label"] = ROLE_LABELS[normalized_role]
    user["permissions"] = sorted(get_role_permissions(normalized_role))
    return user


def has_permission(user, permission):
    if user is None:
        return False

    normalized_role = normalize_role(user.get("role"))
    return (
        normalized_role is not None
        and permission in ROLE_PERMISSIONS[normalized_role]
    )


def has_any_role(user, roles):
    if user is None:
        return False

    effective_role = normalize_role(user.get("role"))
    if effective_role is None:
        return False

    allowed_roles = {
        normalized_role
        for role in (roles or [])
        if (normalized_role := normalize_role(role)) is not None
    }
    return effective_role in allowed_roles


def require_permission(user, required_permission, *, not_found_message="Access denied"):
    if not user:
        raise PermissionError("Authentication required")

    if required_permission and not has_permission(user, required_permission):
        raise PermissionError(not_found_message)

    return True


def require_roles(user, allowed_roles: Iterable[str], *, not_found_message="Access denied"):
    if not user:
        raise PermissionError("Authentication required")

    if not allowed_roles or not has_any_role(user, allowed_roles):
        raise PermissionError(not_found_message)

    return True
