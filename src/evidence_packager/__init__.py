"""Deterministic offline evidence bundles with SHA-256 manifest verification."""

from evidence_packager.packaging import (
    DEFAULT_NORMALIZATION,
    HASH_ALGORITHM_SHA256,
    MAX_JSON_DEPTH,
    NORMALIZATION_CRLF_TO_LF,
    NORMALIZATION_RAW,
    NORMALIZATION_RAW_ALIAS,
    SUPPORTED_NORMALIZATIONS,
    CaseMismatchError,
    ManifestError,
    PathEscapeError,
    VerificationResult,
    generate_manifest,
    normalized_bytes,
    serialize_manifest,
    verify_manifest,
)

__version__ = "0.1.0"

__all__ = [
    "CaseMismatchError",
    "DEFAULT_NORMALIZATION",
    "HASH_ALGORITHM_SHA256",
    "MAX_JSON_DEPTH",
    "ManifestError",
    "NORMALIZATION_CRLF_TO_LF",
    "NORMALIZATION_RAW",
    "NORMALIZATION_RAW_ALIAS",
    "PathEscapeError",
    "SUPPORTED_NORMALIZATIONS",
    "VerificationResult",
    "__version__",
    "generate_manifest",
    "normalized_bytes",
    "serialize_manifest",
    "verify_manifest",
]
