
from pathlib import Path
import hashlib
import logging

import joblib
import numpy as np
from sklearn.feature_extraction import FeatureHasher

try:
    import lief
except ImportError:
    lief = None

try:
    import ember.features as ef
except ImportError:
    ef = None

logger = logging.getLogger(__name__)


# =========================================================
# NUMPY COMPATIBILITY
# =========================================================

if not hasattr(np, "int"):
    np.int = int


# =========================================================
# MODEL PATH
# =========================================================

MODEL_PATH = Path(__file__).resolve().parent / "malware_rf_model.pkl"
EXPECTED_FEATURE_COUNT = 2381


# =========================================================
# EMBER SECTION FEATURE COMPATIBILITY
# =========================================================

def compatible_section_features(self, raw_obj):
    sections = raw_obj["sections"]

    general = [
        len(sections),
        sum(1 for s in sections if s["size"] == 0),
        sum(1 for s in sections if s["name"] == ""),
        sum(
            1 for s in sections
            if "MEM_READ" in s["props"]
            and "MEM_EXECUTE" in s["props"]
        ),
        sum(1 for s in sections if "MEM_WRITE" in s["props"])
    ]

    sizes = FeatureHasher(
        50, input_type="pair"
    ).transform([
        [(s["name"], s["size"]) for s in sections]
    ]).toarray()[0]

    entropy = FeatureHasher(
        50, input_type="pair"
    ).transform([
        [(s["name"], s["entropy"]) for s in sections]
    ]).toarray()[0]

    vsize = FeatureHasher(
        50, input_type="pair"
    ).transform([
        [(s["name"], s["vsize"]) for s in sections]
    ]).toarray()[0]

    entry = FeatureHasher(
        50, input_type="string"
    ).transform([
        [raw_obj["entry"]]
    ]).toarray()[0]

    characteristics = [
        p for s in sections
        if s["name"] == raw_obj["entry"]
        for p in s["props"]
    ]

    props = FeatureHasher(
        50, input_type="string"
    ).transform([
        characteristics
    ]).toarray()[0]

    return np.hstack([
        general, sizes, entropy, vsize, entry, props
    ]).astype(np.float32)


# Apply compatibility patch before creating extractor.
if ef is not None:
    ef.SectionInfo.process_raw_features = compatible_section_features


# =========================================================
# LIEF 1.0.0 COMPATIBLE EXTRACTOR
# =========================================================

if ef is not None:
    class CompatibleExtractor(ef.PEFeatureExtractor):

        def raw_features(self, bytez):
            try:
                binary = (
                    lief.PE.parse(list(bytez))
                    if lief is not None
                    else None
                )
            except Exception:
                logger.exception("LIEF parsing failed")
                binary = None

            features = {
                "sha256": hashlib.sha256(bytez).hexdigest()
            }

            features.update({
                feature.name: feature.raw_features(bytez, binary)
                for feature in self.features
            })

            return features


    extractor = CompatibleExtractor(feature_version=2)
else:
    extractor = None


# =========================================================
# MODEL FUNCTIONS
# =========================================================

def model_exists():
    return MODEL_PATH.exists()


def load_model():
    if not model_exists():
        return None

    try:
        model = joblib.load(MODEL_PATH)
        if (
            not hasattr(model, "n_features_in_")
            or not hasattr(model, "classes_")
            or not hasattr(model, "predict_proba")
        ):
            logger.error("Loaded ML model does not expose the required inference API")
            return None
        return model
    except Exception:
        logger.exception("ML model could not be loaded")
        return None


def validate_pe_file(file_path):
    """Perform independent, lightweight PE structure validation."""
    try:
        path = Path(file_path)
        bytez = path.read_bytes()
    except (OSError, TypeError):
        return False

    if not bytez:
        return False

    if len(bytez) < 64 or bytez[:2] != b"MZ":
        return False

    pe_offset = int.from_bytes(bytez[60:64], "little", signed=False)
    if pe_offset < 64 or pe_offset + 24 > len(bytez):
        return False

    if bytez[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return False

    number_of_sections = int.from_bytes(
        bytez[pe_offset + 6:pe_offset + 8],
        "little",
        signed=False,
    )
    optional_header_size = int.from_bytes(
        bytez[pe_offset + 20:pe_offset + 22],
        "little",
        signed=False,
    )
    optional_header_offset = pe_offset + 24

    if number_of_sections == 0:
        return False

    if optional_header_size == 0:
        return False

    if optional_header_offset + optional_header_size > len(bytez):
        return False

    optional_magic = int.from_bytes(
        bytez[optional_header_offset:optional_header_offset + 2],
        "little",
        signed=False,
    )
    if optional_magic not in {0x10B, 0x20B}:
        return False

    section_table_offset = optional_header_offset + optional_header_size
    section_table_size = number_of_sections * 40
    if section_table_offset + section_table_size > len(bytez):
        return False

    return True


def predict(features):
    try:
        model = load_model()
    except Exception:
        logger.exception("Unexpected ML model-loading failure")
        model = None

    if model is None:
        return {
            "status": (
                "model_not_available"
                if not model_exists()
                else "model_load_error"
            ),
            "classification": "Unknown",
            "confidence": 0.0
        }

    try:
        raw_features = np.asarray(features)
    except (TypeError, ValueError):
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Feature vector is malformed"
        }

    if raw_features.dtype.kind not in {"i", "u", "f"}:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Feature vector must contain numeric values"
        }

    features = np.asarray(raw_features, dtype=np.float32)

    if features.ndim != 1:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Expected a one-dimensional feature vector"
        }

    if len(features) != model.n_features_in_:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": (
                f"Model expects {model.n_features_in_} features, "
                f"received {len(features)}"
            )
        }

    if (
        model.n_features_in_ != EXPECTED_FEATURE_COUNT
        or len(features) != EXPECTED_FEATURE_COUNT
    ):
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Model feature schema is incompatible"
        }

    if not np.isfinite(features).all():
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Feature vector contains non-finite values"
        }

    try:
        probabilities = model.predict_proba(
            features.reshape(1, -1)
        )[0]
    except Exception:
        logger.exception("ML model inference failed")
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "ML prediction could not be completed"
        }

    try:
        probabilities = np.asarray(probabilities, dtype=np.float64)
        classes = list(model.classes_)
    except Exception:
        logger.exception("ML model returned an invalid prediction")
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "ML prediction could not be completed"
        }

    if (
        probabilities.ndim != 1
        or len(probabilities) != len(classes)
        or not np.isfinite(probabilities).all()
        or np.any(probabilities < 0.0)
        or np.any(probabilities > 1.0)
        or not np.isclose(probabilities.sum(), 1.0)
    ):
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "ML prediction could not be completed"
        }

    if 1 not in classes or 0 not in classes:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Model must contain both class 0 and class 1"
        }

    malware_probability = float(
        probabilities[classes.index(1)]
    )

    confidence = max(
        malware_probability,
        1.0 - malware_probability
    ) * 100

    # Provisional decision thresholds.
    if malware_probability >= 0.70:
        classification = "Malware"

    elif malware_probability >= 0.30:
        classification = "Suspicious"

    else:
        classification = "Benign"

    return {
        "status": "success",
        "classification": classification,
        "confidence": round(confidence, 2),
        "malware_probability": round(
            malware_probability * 100, 2
        )
    }


# =========================================================
# RAW FILE PREDICTION
# =========================================================

def predict_file(file_path):

    try:
        with open(file_path, "rb") as f:
            bytez = f.read()
    except Exception:
        logger.exception("ML file could not be read")
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Machine-learning prediction failed"
        }

    if not validate_pe_file(file_path):
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Invalid or unsupported PE file"
        }

    if extractor is None:
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "ML feature extractor is unavailable"
        }

    try:
        features = extractor.feature_vector(bytez)
        features = np.asarray(features, dtype=np.float32)
    except Exception:
        logger.exception("ML feature extraction failed")
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Feature extraction failed"
        }

    print(f"EMBER features extracted: {len(features)}")

    if features.ndim != 1:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Feature vector must be one-dimensional"
        }

    if len(features) != EXPECTED_FEATURE_COUNT:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Extracted feature vector has an incompatible length"
        }

    if hasattr(extractor, "dim") and len(features) != extractor.dim:
        return {
            "status": "feature_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Extracted feature vector has an incompatible length"
        }

    try:
        result = predict(features)
    except Exception:
        logger.exception("Unexpected ML prediction failure")
        return {
            "status": "prediction_error",
            "classification": "Unknown",
            "confidence": 0.0,
            "error": "Machine-learning prediction failed"
        }

    result["feature_count"] = len(features)
    return result
