def calculate_risk_score(
    static_score,
    ml_result,
    suspicious_signal=False,
    threat_prediction=None,
):
    """
    Combines static-analysis risk and ML classification
    into a final risk score from 0 to 100 while preserving
    strong suspicious evidence from static/YARA/threat analysis.
    """

    static_score = float(static_score or 0)

    ml_classification = ml_result.get(
        "classification",
        "Unknown"
    )

    confidence = float(
        ml_result.get("confidence", 0) or 0
    )

    threat_score = 0.0
    if isinstance(threat_prediction, dict):
        try:
            threat_score = float(threat_prediction.get("threat_score", 0) or 0)
        except (TypeError, ValueError):
            threat_score = 0.0

    # When ML is not available, use the static score.
    if ml_classification == "Unknown":
        return round(
            max(0, min(100, static_score)),
            2
        )

    # Malware prediction increases risk.
    if ml_classification == "Malware":

        ml_contribution = confidence * 0.50

        final_score = (
            static_score * 0.50
            + ml_contribution
        )

    # Benign ML is not allowed to silently override strong
    # suspicious evidence from static/YARA/threat analysis.
    elif ml_classification == "Benign":

        if suspicious_signal:
            final_score = max(
                static_score,
                float(threat_score),
                (static_score * 0.80) + (confidence * 0.20),
            )
        else:
            ml_contribution = confidence * 0.30
            final_score = (
                static_score * 0.70
                - ml_contribution
            )

    else:
        final_score = static_score

    return round(
        max(0, min(100, final_score)),
        2
    )


def get_risk_level(score):
    """
    Converts numerical risk score into
    a human-readable risk level.
    """

    score = float(score)

    if score >= 70:
        return "High"

    if score >= 40:
        return "Medium"

    return "Low"


def should_create_alert(score, classification="Unknown", threshold=70):
    """
    Generates an alert for high-risk or clearly suspicious detections.
    """

    score = float(score or 0)

    if score >= float(threshold):
        return True

    classification_name = str(classification or "").lower()

    return classification_name in {"suspicious", "malicious", "malware"}


def get_risk_explanation(
    static_score,
    ml_result,
    final_score
):
    """
    Provides an explanation for the final
    risk decision.
    """

    explanations = []

    if static_score >= 70:
        explanations.append(
            "Strong suspicious indicators detected "
            "during static analysis."
        )

    elif static_score >= 40:
        explanations.append(
            "Multiple suspicious indicators detected "
            "during static analysis."
        )

    elif static_score > 0:
        explanations.append(
            "Some suspicious indicators were detected."
        )

    ml_classification = ml_result.get(
        "classification",
        "Unknown"
    )

    confidence = ml_result.get(
        "confidence",
        0
    )

    if ml_classification == "Malware":

        explanations.append(
            f"Machine learning classified the file "
            f"as malware with {confidence}% confidence."
        )

    elif ml_classification == "Benign":

        explanations.append(
            f"Machine learning classified the file "
            f"as benign with {confidence}% confidence."
        )

    else:

        explanations.append(
            "Machine learning prediction is not "
            "available yet."
        )

    if final_score >= 70:

        explanations.append(
            "High-risk alert generated."
        )

    elif final_score >= 40:

        explanations.append(
            "File requires further investigation."
        )

    else:

        explanations.append(
            "No high-risk alert required."
        )

    return explanations