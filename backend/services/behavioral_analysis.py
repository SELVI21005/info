from pathlib import Path
import re
import logging

logger = logging.getLogger(__name__)

# These are treated as behavioral indicators, not proof of malware.
PROCESS_INDICATORS = [
    "createprocess",
    "createprocessw",
    "winexec",
    "shellexecute",
    "shellexecutew",
    "openprocess",
    "terminateprocess",
]

FILE_INDICATORS = [
    "createfile",
    "writefile",
    "deletefile",
    "movefile",
    "copyfile",
]

REGISTRY_INDICATORS = [
    "regopenkey",
    "regsetvalue",
    "regcreatekey",
    "regdeletekey",
]

NETWORK_INDICATORS = [
    "internetopen",
    "internetconnect",
    "httpopenrequest",
    "httpsendrequest",
    "winhttp",
    "winsock",
    "dnsquery",
]

PERSISTENCE_INDICATORS = [
    "currentversion\\run",
    "schtasks",
    "scheduled task",
    "autorun",
]

PRIVILEGE_INDICATORS = [
    "openprocesstoken",
    "gettokeninformation",
    "adjusttokenprivileges",
    "sedebugprivilege",
    "sebackupprivilege",
]


def _read_file(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(path, "rb") as file:
        return file.read()


def _find_indicators(content, indicators):
    text = content.decode("utf-8", errors="ignore").lower()

    found = []

    for indicator in indicators:
        if indicator.lower() in text:
            found.append(indicator)

    return found


def _extract_network_indicators(content):
    text = content.decode("utf-8", errors="ignore")

    urls = re.findall(
        r"https?://[^\s\"'<>]+",
        text,
        flags=re.IGNORECASE,
    )

    ips = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        text,
    )

    # Ignore obvious version numbers such as 6.0.0.0
    valid_ips = []

    for ip in ips:
        parts = ip.split(".")

        if all(0 <= int(part) <= 255 for part in parts):
            if not (
                ip.startswith("0.")
                or ip.startswith("1.")
                or ip.startswith("6.")
            ):
                valid_ips.append(ip)

    return {
        "urls": list(set(urls)),
        "ip_addresses": list(set(valid_ips)),
    }


def calculate_behavioral_score(
    process_activity,
    file_activity,
    registry_activity,
    network_activity,
    persistence_indicators,
    privilege_indicators,
):
    """
    Calculate a conservative behavioral-indicator score.

    These indicators are extracted from the file and do not represent
    confirmed runtime behavior.
    """

    score = 0

    # Process indicators
    if len(process_activity) >= 3:
        score += 12
    elif len(process_activity) >= 1:
        score += 5

    # File-system indicators
    if len(file_activity) >= 3:
        score += 10
    elif len(file_activity) >= 1:
        score += 4

    # Registry indicators are more significant
    if registry_activity:
        score += min(len(registry_activity) * 8, 20)

    # Network indicators
    if network_activity["urls"]:
        score += min(len(network_activity["urls"]) * 4, 12)

    if network_activity["ip_addresses"]:
        score += min(len(network_activity["ip_addresses"]) * 5, 10)

    # Persistence indicators
    if persistence_indicators:
        score += min(len(persistence_indicators) * 10, 20)

    # Privilege-related indicators
    if privilege_indicators:
        score += min(len(privilege_indicators) * 5, 15)

    # Stronger combination:
    # persistence + registry/privilege evidence
    if persistence_indicators and (
        registry_activity or privilege_indicators
    ):
        score += 10

    return min(score, 100)


def get_behavioral_risk_level(score):
    if score >= 70:
        return "High"

    if score >= 40:
        return "Medium"

    return "Low"


def analyze_behavior(file_path):
    """
    Safe behavioral-indicator analysis.

    The file is read only.
    It is never executed.
    """

    try:
        content = _read_file(file_path)

        process_activity = _find_indicators(
            content,
            PROCESS_INDICATORS,
        )

        file_activity = _find_indicators(
            content,
            FILE_INDICATORS,
        )

        registry_activity = _find_indicators(
            content,
            REGISTRY_INDICATORS,
        )

        network_activity = _extract_network_indicators(
            content
        )

        persistence_indicators = _find_indicators(
            content,
            PERSISTENCE_INDICATORS,
        )

        privilege_indicators = _find_indicators(
            content,
            PRIVILEGE_INDICATORS,
        )

        behavioral_score = calculate_behavioral_score(
            process_activity,
            file_activity,
            registry_activity,
            network_activity,
            persistence_indicators,
            privilege_indicators,
        )

        behavioral_risk_level = get_behavioral_risk_level(
            behavioral_score
        )

        indicators = list(
            set(
                process_activity
                + file_activity
                + registry_activity
                + persistence_indicators
                + privilege_indicators
            )
        )

        explanation = []

        if process_activity:
            explanation.append(
                "Process-related indicators were found."
            )

        if file_activity:
            explanation.append(
                "File-system activity indicators were found."
            )

        if registry_activity:
            explanation.append(
                "Registry-related indicators were found."
            )

        if network_activity["urls"] or network_activity["ip_addresses"]:
            explanation.append(
                "Network-related indicators were found."
            )

        if persistence_indicators:
            explanation.append(
                "Potential persistence indicators were found."
            )

        if privilege_indicators:
            explanation.append(
                "Privilege-related indicators were found."
            )

        if not explanation:
            explanation.append(
                "No significant behavioral indicators were found."
            )

        explanation.append(
            "Behavioral analysis is based on file indicators "
            "and does not confirm actual runtime behavior."
        )

        return {
            "status": "success",
            "behavioral_score": behavioral_score,
            "behavioral_risk_level": behavioral_risk_level,
            "process_activity": process_activity,
            "file_activity": file_activity,
            "registry_activity": registry_activity,
            "network_activity": network_activity,
            "persistence_indicators": persistence_indicators,
            "privilege_indicators": privilege_indicators,
            "indicators": indicators,
            "explanation": explanation,
        }

    except Exception:
        logger.exception("Behavioral analysis failed")
        return {
            "status": "error",
            "behavioral_score": 0,
            "behavioral_risk_level": "Unknown",
            "error": "Behavioral analysis failed",
        }