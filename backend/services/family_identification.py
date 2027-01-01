"""Conservative family attribution from explicitly family-labelled signatures."""

import re


FAMILY_TAG_PREFIX = "family_"


def identify_malware_family(yara_analysis):
    matches = (yara_analysis or {}).get("matches", [])
    evidence_by_family = {}

    for match in matches:
        if not isinstance(match, dict):
            continue

        family_tags = [
            tag[len(FAMILY_TAG_PREFIX):]
            for tag in match.get("tags", [])
            if isinstance(tag, str)
            and tag.lower().startswith(FAMILY_TAG_PREFIX)
        ]
        for family_tag in family_tags:
            if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", family_tag):
                continue
            family = family_tag.replace("_", " ").replace("-", " ").title()
            evidence_by_family.setdefault(family, []).append(
                str(match.get("rule") or "YARA family signature")
            )

    if len(evidence_by_family) != 1:
        return {
            "family": "Unknown/Unclassified",
            "confidence": 0,
            "status": "unclassified",
            "evidence": [],
        }

    family, rule_names = next(iter(evidence_by_family.items()))
    unique_rules = list(dict.fromkeys(rule_names))
    return {
        "family": family,
        "confidence": None,
        "status": "identified",
        "evidence": [
            f"Explicit family-labelled YARA signature matched: {rule}"
            for rule in unique_rules
        ],
    }
