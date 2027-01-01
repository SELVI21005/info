"""Build and validate a minimal STIX 2.1 bundle from stored analysis data."""

from datetime import datetime
import json
import re
import uuid


STIX_SPEC_VERSION = "2.1"
STIX_UUID_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
SHA256_PATTERN = re.compile(r"^[A-Fa-f0-9]{64}$")
MD5_PATTERN = re.compile(r"^[A-Fa-f0-9]{32}$")


def _stix_timestamp(value):
    if not value:
        return datetime.now().astimezone().isoformat(timespec="seconds")
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed.astimezone().isoformat(timespec="seconds")


def _stix_id(object_type):
    return f"{object_type}--{uuid.uuid4()}"


def _file_stix_id(file_object):
    contributing_properties = {
        key: file_object[key]
        for key in ("name", "hashes", "size", "mime_type")
        if key in file_object
    }
    canonical_properties = json.dumps(
        contributing_properties,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return (
        "file--"
        + str(uuid.uuid5(STIX_UUID_NAMESPACE, canonical_properties))
    )


def _escape_pattern_value(value):
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def build_stix_bundle(report, detection, alerts):
    timestamp = _stix_timestamp(
        detection.get("timestamp") or report.get("detection_timestamp")
    )
    modified = _stix_timestamp(report.get("generated_at") or timestamp)
    filename = detection.get("filename") or report.get("filename")
    static = detection.get("static_analysis") or report.get("static_analysis") or {}
    hashes = {}

    sha256 = static.get("sha256") or detection.get("sha256") or report.get("sha256")
    md5 = static.get("md5")
    if isinstance(sha256, str) and SHA256_PATTERN.fullmatch(sha256):
        hashes["SHA-256"] = sha256.lower()
    if isinstance(md5, str) and MD5_PATTERN.fullmatch(md5):
        hashes["MD5"] = md5.lower()

    objects = []
    file_id = None
    if filename or hashes or detection.get("file_size") is not None:
        file_object = {
            "type": "file",
        }
        if filename:
            file_object["name"] = filename
        if hashes:
            file_object["hashes"] = hashes
        if detection.get("file_size") is not None:
            file_object["size"] = int(detection["file_size"])
        identification = static.get("file_identification")
        if isinstance(identification, dict) and identification.get("mime_type"):
            file_object["mime_type"] = identification["mime_type"]
        file_id = _file_stix_id(file_object)
        file_object["id"] = file_id
        objects.append(file_object)

        observed_id = _stix_id("observed-data")
        objects.append({
            "type": "observed-data",
            "spec_version": STIX_SPEC_VERSION,
            "id": observed_id,
            "created": timestamp,
            "modified": modified,
            "first_observed": timestamp,
            "last_observed": timestamp,
            "number_observed": 1,
            "object_refs": [file_id],
        })

    classification = str(
        detection.get("classification") or report.get("classification") or ""
    ).lower()
    indicator_id = None
    if hashes and classification in {"malware", "suspicious"}:
        terms = []
        if "SHA-256" in hashes:
            terms.append(
                "file:hashes.'SHA-256' = "
                f"'{_escape_pattern_value(hashes['SHA-256'])}'"
            )
        if "MD5" in hashes:
            terms.append(
                "file:hashes.MD5 = "
                f"'{_escape_pattern_value(hashes['MD5'])}'"
            )

        indicator_id = _stix_id("indicator")
        indicator = {
            "type": "indicator",
            "spec_version": STIX_SPEC_VERSION,
            "id": indicator_id,
            "created": timestamp,
            "modified": modified,
            "name": f"File hash indicator: {filename}" if filename else "File hash indicator",
            "pattern": "[" + " OR ".join(terms) + "]",
            "pattern_type": "stix",
            "valid_from": timestamp,
            "labels": [
                "malicious-activity"
                if classification == "malware"
                else "anomalous-activity"
                if classification == "suspicious"
                else "benign"
            ],
        }
        objects.append(indicator)

    family_prediction = (
        detection.get("malware_family")
        or report.get("malware_family")
        or {}
    )
    family_name = family_prediction.get("family")
    if (
        indicator_id
        and family_prediction.get("status") == "identified"
        and family_name
        and family_name != "Unknown/Unclassified"
    ):
        malware_id = _stix_id("malware")
        objects.append({
            "type": "malware",
            "spec_version": STIX_SPEC_VERSION,
            "id": malware_id,
            "created": timestamp,
            "modified": modified,
            "name": family_name,
            "is_family": True,
            "labels": ["malware"],
        })
        objects.append({
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("relationship"),
            "created": timestamp,
            "modified": modified,
            "relationship_type": "indicates",
            "source_ref": indicator_id,
            "target_ref": malware_id,
        })

    for alert in alerts or []:
        alert_content = {
            key: alert.get(key)
            for key in ("message", "status", "classification", "risk_score", "risk_level")
            if alert.get(key) is not None
        }
        if not alert_content:
            continue
        note = {
            "type": "note",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("note"),
            "created": _stix_timestamp(alert.get("timestamp") or timestamp),
            "modified": modified,
            "content": json.dumps(alert_content, ensure_ascii=False, sort_keys=True),
        }
        if indicator_id:
            note["object_refs"] = [indicator_id]
        objects.append(note)

    bundle = {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }
    validate_stix_bundle(bundle)
    return bundle


def validate_stix_bundle(bundle):
    if (
        not isinstance(bundle, dict)
        or bundle.get("type") != "bundle"
        or not re.fullmatch(r"bundle--[0-9a-f-]{36}", bundle.get("id", ""))
        or not isinstance(bundle.get("objects"), list)
    ):
        raise ValueError("Invalid STIX 2.1 bundle envelope")

    ids = set()
    references = []
    required_by_type = {
        "file": {"type", "id"},
        "observed-data": {
            "type", "spec_version", "id", "created", "modified",
            "first_observed", "last_observed", "number_observed", "object_refs",
        },
        "indicator": {
            "type", "spec_version", "id", "created", "modified", "name",
            "pattern", "pattern_type", "valid_from", "labels",
        },
        "malware": {
            "type", "spec_version", "id", "created", "modified", "name",
            "is_family", "labels",
        },
        "relationship": {
            "type", "spec_version", "id", "created", "modified",
            "relationship_type", "source_ref", "target_ref",
        },
        "note": {"type", "spec_version", "id", "created", "modified", "content"},
    }

    for item in bundle["objects"]:
        if not isinstance(item, dict):
            raise ValueError("STIX bundle objects must be JSON objects")
        object_type = item.get("type")
        required = required_by_type.get(object_type)
        if not required or not required.issubset(item):
            raise ValueError(f"Invalid or unsupported STIX object: {object_type}")
        if object_type != "file" and item.get("spec_version") != STIX_SPEC_VERSION:
            raise ValueError("STIX object spec_version must be 2.1")
        expected_prefix = f"{object_type}--"
        object_id = item.get("id", "")
        if not object_id.startswith(expected_prefix) or object_id in ids:
            raise ValueError(f"Invalid or duplicate STIX identifier: {object_id}")
        ids.add(object_id)
        if object_type == "file":
            try:
                file_uuid = uuid.UUID(object_id.removeprefix("file--"))
            except ValueError as error:
                raise ValueError("STIX file identifier must contain a UUID") from error
            if file_uuid.version != 5:
                raise ValueError("STIX file observable identifier must use UUIDv5")
            hashes = item.get("hashes", {})
            if not isinstance(hashes, dict) or any(
                algorithm not in {"MD5", "SHA-1", "SHA-256", "SHA-512"}
                or not isinstance(value, str)
                for algorithm, value in hashes.items()
            ):
                raise ValueError("STIX file hashes are invalid")
            if "size" in item and (
                not isinstance(item["size"], int) or item["size"] < 0
            ):
                raise ValueError("STIX file size must be a non-negative integer")
        if object_type == "observed-data":
            if not isinstance(item["object_refs"], list) or not item["object_refs"]:
                raise ValueError("STIX observed-data must reference an observable")
            references.extend(item["object_refs"])
        elif object_type == "relationship":
            references.extend([item["source_ref"], item["target_ref"]])
        elif object_type == "note":
            references.extend(item.get("object_refs", []))
        elif object_type == "indicator":
            if item["pattern_type"] != "stix" or not item["pattern"].startswith("["):
                raise ValueError("STIX indicator pattern is invalid")

    if not set(references).issubset(ids):
        raise ValueError("STIX object contains an unresolved reference")
