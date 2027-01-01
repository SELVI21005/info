"""Combine static, ML, and behavioral results into a threat prediction."""


def _bounded_score(value):
    """Return a numeric score constrained to the 0-100 range."""
    try:
        return max(0.0, min(100.0, float(value or 0)))
    except (TypeError, ValueError):
        return 0.0


def _ml_score(ml_result):
    """Convert the ML classification and confidence into a risk score."""
    if not isinstance(ml_result, dict):
        return None

    classification = str(
        ml_result.get("classification", "Unknown")
    ).lower()

    if classification not in {"malware", "benign"}:
        return None

    confidence = _bounded_score(ml_result.get("confidence", 0))

    if classification == "malware":
        return confidence

    # A confident benign result is evidence against a threat.
    return 100.0 - confidence


def predict_threat(static_score, ml_result, behavioral_result):
    """
    Produce a transparent combined threat prediction.

    The normal weights are static analysis 40%, ML 35%, and behavioral
    indicators 25%. If ML is unavailable or Unknown, its weight is removed
    and the available component weights are normalized.
    """
    behavioral_score = None
    if (
        isinstance(behavioral_result, dict)
        and behavioral_result.get("status") != "disabled_by_policy"
    ):
        behavioral_score = _bounded_score(
            behavioral_result.get("behavioral_score", 0)
        )

    scores = {
        "static_score": _bounded_score(static_score),
        "ml_score": _ml_score(ml_result),
        "behavioral_score": behavioral_score,
    }

    weights = {
        "static_score": 0.40,
        "ml_score": 0.35,
        "behavioral_score": 0.25,
    }

    available_scores = {
        name: score
        for name, score in scores.items()
        if score is not None
    }
    available_weight = sum(
        weights[name]
        for name in available_scores
    )

    if available_weight == 0:
        threat_score = 0.0
    else:
        threat_score = sum(
            score * weights[name] / available_weight
            for name, score in available_scores.items()
        )

    threat_score = round(_bounded_score(threat_score), 2)

    if threat_score >= 70:
        threat_prediction = "Malicious"
        threat_level = "High"
    elif threat_score >= 40:
        threat_prediction = "Suspicious"
        threat_level = "Medium"
    else:
        threat_prediction = "Benign"
        threat_level = "Low"

    return {
        "threat_prediction": threat_prediction,
        "threat_level": threat_level,
        "threat_score": threat_score,
        "component_scores": {
            "static_score": round(scores["static_score"], 2),
            "ml_score": (
                round(scores["ml_score"], 2)
                if scores["ml_score"] is not None
                else None
            ),
            "behavioral_score": (
                round(scores["behavioral_score"], 2)
                if scores["behavioral_score"] is not None
                else None
            ),
        },
    }