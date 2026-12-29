"""Core SHA-256 manifest generation and verification library (Slices 0-1).

Hardened extraction of the per-paper ``verify_sha256_manifest.py`` pattern from
``Koality-Assured/koality-whitepapers``, extended with schema v1
(``manifest_version: 1``, per-entry ``size``, canonical lexicographic ordering,
and strict key rejection). Performs zero network calls and zero LLM calls.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

HASH_ALGORITHM_SHA256 = "SHA-256"
MANIFEST_SCHEMA_VERSION_V0 = 0
MANIFEST_SCHEMA_VERSION_V1 = 1
DEFAULT_MANIFEST_FILENAME = "evidence-manifest.json"
LEGACY_MANIFEST_FILENAME = "sha256-manifest.json"
NORMALIZATION_RAW = "none"
NORMALIZATION_RAW_ALIAS = "raw"
NORMALIZATION_CRLF_TO_LF = "CRLF and CR line endings normalized to LF before hashing"
DEFAULT_NORMALIZATION = NORMALIZATION_RAW
SUPPORTED_NORMALIZATIONS: frozenset[str] = frozenset(
    {
        NORMALIZATION_RAW,
        NORMALIZATION_RAW_ALIAS,
        NORMALIZATION_CRLF_TO_LF,
    }
)
MAX_JSON_DEPTH = 64

_V0_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"hash_algorithm", "hash_normalization", "files"}
)
_V0_ENTRY_KEYS: frozenset[str] = frozenset({"path", "sha256"})
_V1_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"manifest_version", "hash_algorithm", "hash_normalization", "files"}
)
_V1_ENTRY_KEYS: frozenset[str] = frozenset({"path", "sha256", "size"})

_HEX_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


class ManifestError(ValueError):
    """Raised when a manifest is malformed, invalid, or fails verification."""


class PathEscapeError(ManifestError):
    """Raised when a manifest or input path attempts to escape the bundle root."""


class CaseMismatchError(ManifestError):
    """Raised when an on-disk path matches case-insensitively but differs in case."""


@dataclass(frozen=True)
class VerificationResult:
    """Result returned by :func:`verify_manifest` when all entries verify."""

    manifest_path: Path
    verified: int
    hash_algorithm: str
    hash_normalization: str
    files: tuple[str, ...]
    manifest_version: int = MANIFEST_SCHEMA_VERSION_V0


def normalized_bytes(
    raw_bytes: bytes, normalization: str = DEFAULT_NORMALIZATION
) -> bytes:
    """Return ``raw_bytes`` transformed according to the declared normalization.

    Raw-byte mode (``"none"`` or alias ``"raw"``) is the default and returns
    bytes unmodified. ``NORMALIZATION_CRLF_TO_LF`` normalizes CRLF and bare CR
    line endings to LF for compatibility with existing ``koality-whitepapers``
    manifests.
    """
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"raw_bytes must be bytes, got {type(raw_bytes).__name__}")
    if normalization in (NORMALIZATION_RAW, NORMALIZATION_RAW_ALIAS):
        return raw_bytes
    if normalization == NORMALIZATION_CRLF_TO_LF:
        return raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    raise ValueError(f"Unsupported hash_normalization: {normalization!r}")


def serialize_manifest(manifest: dict[str, Any]) -> str:
    """Serialize a manifest dictionary with 2-space indent, LF, trailing newline."""
    return json.dumps(manifest, indent=2) + "\n"


def _validate_normalization(normalization: Any) -> str:
    if (
        not isinstance(normalization, str)
        or normalization not in SUPPORTED_NORMALIZATIONS
    ):
        raise ManifestError(
            f"Unsupported hash_normalization in manifest: {normalization!r}"
        )
    return normalization


def _validate_schema_version_for_generate(manifest_version: Any) -> int:
    if type(manifest_version) is not int or manifest_version not in (
        MANIFEST_SCHEMA_VERSION_V0,
        MANIFEST_SCHEMA_VERSION_V1,
    ):
        raise ManifestError(
            f"Unsupported manifest_version for generation: {manifest_version!r}"
        )
    return manifest_version


def _check_exact_keys(
    obj: dict[str, Any], expected: frozenset[str], *, context: str
) -> None:
    keys = set(obj.keys())
    extra = sorted(keys - expected)
    if extra:
        formatted = ", ".join(repr(key) for key in extra)
        raise ManifestError(f"Unexpected key(s) in {context}: {formatted}")
    missing = sorted(expected - keys)
    if missing:
        formatted = ", ".join(repr(key) for key in missing)
        raise ManifestError(f"Missing required key(s) in {context}: {formatted}")


def _validate_size(size: Any, rel: str) -> int:
    if type(size) is not int or size < 0:
        raise ManifestError(
            f"Invalid byte size for {rel}: expected non-negative integer, got {size!r}"
        )
    return size


def _validate_root(root: str | Path) -> Path:
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"Bundle root directory does not exist: {root}")
    root_resolved = root_path.resolve(strict=True)
    if not root_resolved.is_dir():
        raise NotADirectoryError(f"Bundle root is not a directory: {root}")
    return root_resolved


def _validate_relative_path_string(rel: Any, *, label: str = "path") -> list[str]:
    """Validate a POSIX-style relative path string and return its segments."""
    if not isinstance(rel, str):
        raise ManifestError(
            f"Manifest {label} must be a string, got {type(rel).__name__}"
        )
    if not rel:
        raise PathEscapeError(f"Empty {label} is not permitted")
    if "\x00" in rel:
        raise PathEscapeError(f"Null byte in {label}: {rel!r}")
    if "\\" in rel:
        raise PathEscapeError(f"Backslash is not permitted in {label}: {rel!r}")
    if rel.startswith("/") or PurePosixPath(rel).is_absolute():
        raise PathEscapeError(f"Absolute {label} is not permitted: {rel!r}")
    if _WINDOWS_DRIVE_RE.match(rel) or PureWindowsPath(rel).drive:
        raise PathEscapeError(f"Windows drive {label} is not permitted: {rel!r}")
    if ":" in rel:
        raise PathEscapeError(f"Colon is not permitted in {label}: {rel!r}")

    segments = rel.split("/")
    for seg in segments:
        if seg == "":
            raise PathEscapeError(f"Empty path segment in {label}: {rel!r}")
        if seg in (".", ".."):
            raise PathEscapeError(
                f"Relative traversal segment {seg!r} in {label}: {rel!r}"
            )
        if seg.endswith((".", " ")):
            raise PathEscapeError(
                f"Trailing dot or space in {label} segment {seg!r}: {rel!r}"
            )
        stem = seg.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathEscapeError(
                f"Reserved Windows device name {seg!r} in {label}: {rel!r}"
            )
    return segments


def _coerce_input_path(path: str | Path) -> str:
    """Convert caller-supplied path items to validated POSIX string form."""
    if isinstance(path, str):
        return path
    if isinstance(path, Path):
        raw = str(path)
        if path.is_absolute() or path.drive or path.root:
            raise PathEscapeError(f"Absolute or drive path is not permitted: {raw!r}")
        if os.sep != "\\" and "\\" in raw:
            raise PathEscapeError(f"Backslash is not permitted in path: {raw!r}")
        return path.as_posix()
    raise ManifestError(f"Input path must be str or Path, got {type(path).__name__}")


def _check_segment_case(parent: Path, segment: str, rel: str) -> None:
    """Verify ``segment`` matches exact on-disk casing inside ``parent``."""
    try:
        entries = os.listdir(parent)
    except OSError as exc:
        raise ManifestError(f"Unable to list directory for {rel!r}: {exc}") from exc

    if segment in entries:
        return

    folded = segment.casefold()
    matches = [entry for entry in entries if entry.casefold() == folded]
    if matches:
        raise CaseMismatchError(
            f"Path case mismatch for {rel!r}: on disk {matches[0]!r}, expected {segment!r}"
        )

    candidate = parent / segment
    if candidate.exists() or candidate.is_symlink():
        raise PathEscapeError(f"Non-canonical path alias is not permitted for {rel!r}")


def _resolve_safe_path(
    root_resolved: Path,
    rel: str,
    *,
    must_exist: bool,
    label: str = "path",
) -> Path:
    """Resolve ``rel`` inside ``root_resolved`` with escape and case checks."""
    segments = _validate_relative_path_string(rel, label=label)
    current = root_resolved

    for idx, segment in enumerate(segments):
        is_leaf = idx == len(segments) - 1
        if current.exists() and current.is_dir():
            _check_segment_case(current, segment, rel)
        elif not must_exist:
            current = current / segment
            continue
        else:
            raise ManifestError(f"Missing manifest file: {rel}")

        current = current / segment
        if current.is_symlink() or current.exists():
            resolved_step = current.resolve(strict=False)
            if not resolved_step.is_relative_to(root_resolved):
                raise PathEscapeError(
                    f"Path escapes bundle root via symlink or junction: {rel!r}"
                )
            if not is_leaf and resolved_step == root_resolved:
                # Internal symlink back to root stays inside root; keep walking.
                pass

    if must_exist:
        if not current.exists():
            raise ManifestError(f"Missing manifest file: {rel}")
        resolved = current.resolve(strict=True)
        if resolved == root_resolved or not resolved.is_relative_to(root_resolved):
            raise PathEscapeError(f"Manifest {label} escapes bundle root: {rel!r}")
        return resolved

    resolved = current.resolve(strict=False)
    if resolved == root_resolved or not resolved.is_relative_to(root_resolved):
        raise PathEscapeError(f"Manifest {label} escapes bundle root: {rel!r}")
    return resolved


def _check_json_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Pre-scan JSON text and reject nesting deeper than ``max_depth``."""
    depth = 0
    in_string = False
    escaped = False

    for ch in raw_text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ManifestError(
                    f"JSON nesting depth exceeds maximum allowed depth ({max_depth})"
                )
        elif ch in ("}", "]"):
            if depth > 0:
                depth -= 1


def _reject_constant(token: str) -> Any:
    raise ManifestError(f"Non-RFC-8259 JSON constant is not permitted: {token}")


def _parse_strict_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ManifestError(f"Non-finite JSON number is not permitted: {token}")
    return value


def _reject_lone_surrogates(value: Any) -> None:
    """Reject lone UTF-16 surrogates (U+D800..U+DFFF) anywhere in parsed JSON."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            for ch in current:
                code = ord(ch)
                if 0xD800 <= code <= 0xDFFF:
                    raise ManifestError(
                        "Lone UTF-16 surrogate is not permitted in JSON manifest"
                    )
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestError(f"Duplicate JSON key in manifest: {key!r}")
        obj[key] = value
    return obj


def _load_strict_json(manifest_path: Path) -> Any:
    """Read and parse a strict RFC 8259 JSON manifest."""
    try:
        raw_bytes = manifest_path.read_bytes()
    except OSError as exc:
        raise ManifestError(
            f"Unable to read manifest file {manifest_path.name}: {exc}"
        ) from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"Manifest is not valid UTF-8: {exc}") from exc

    if raw_text.startswith("\ufeff"):
        raise ManifestError("UTF-8 BOM is not permitted in RFC 8259 JSON manifest")

    _check_json_depth(raw_text, MAX_JSON_DEPTH)

    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_constant,
            parse_float=_parse_strict_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ManifestError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ManifestError(f"Malformed manifest JSON: {exc}") from exc

    _reject_lone_surrogates(parsed)
    return parsed


def _resolve_manifest_input_path(
    root_resolved: Path, manifest_path: str | Path
) -> Path:
    """Resolve a manifest path for verification (relative paths checked strictly)."""
    if isinstance(manifest_path, str):
        candidate_str = manifest_path
        is_abs = (
            candidate_str.startswith("/")
            or PurePosixPath(candidate_str).is_absolute()
            or bool(_WINDOWS_DRIVE_RE.match(candidate_str))
            or bool(PureWindowsPath(candidate_str).drive)
            or candidate_str.startswith("\\")
        )
        if not is_abs:
            resolved = _resolve_safe_path(
                root_resolved, candidate_str, must_exist=True, label="manifest path"
            )
            return resolved
        path_obj = Path(candidate_str)
    elif isinstance(manifest_path, Path):
        if not (
            manifest_path.is_absolute() or manifest_path.drive or manifest_path.root
        ):
            resolved = _resolve_safe_path(
                root_resolved,
                manifest_path.as_posix(),
                must_exist=True,
                label="manifest path",
            )
            return resolved
        path_obj = manifest_path
    else:
        raise ManifestError(
            f"manifest_path must be str or Path, got {type(manifest_path).__name__}"
        )

    if not path_obj.exists():
        raise ManifestError(f"Manifest file not found: {manifest_path}")
    resolved = path_obj.resolve(strict=True)
    if not resolved.is_file():
        raise ManifestError(f"Manifest path is not a regular file: {manifest_path}")
    return resolved


def _resolve_manifest_output_path(
    root_resolved: Path, manifest_path: str | Path
) -> Path:
    """Resolve a manifest path for writing."""
    if isinstance(manifest_path, str):
        is_abs = (
            manifest_path.startswith("/")
            or PurePosixPath(manifest_path).is_absolute()
            or bool(_WINDOWS_DRIVE_RE.match(manifest_path))
            or bool(PureWindowsPath(manifest_path).drive)
            or manifest_path.startswith("\\")
        )
        if not is_abs:
            return _resolve_safe_path(
                root_resolved, manifest_path, must_exist=False, label="manifest path"
            )
        return Path(manifest_path).resolve(strict=False)
    if isinstance(manifest_path, Path):
        if not (
            manifest_path.is_absolute() or manifest_path.drive or manifest_path.root
        ):
            return _resolve_safe_path(
                root_resolved,
                manifest_path.as_posix(),
                must_exist=False,
                label="manifest path",
            )
        return manifest_path.resolve(strict=False)
    raise ManifestError(
        f"manifest_path must be str or Path, got {type(manifest_path).__name__}"
    )


def generate_manifest(
    root: str | Path,
    paths: Sequence[str | Path],
    hash_normalization: str = DEFAULT_NORMALIZATION,
    manifest_path: str | Path | None = None,
    manifest_version: int = MANIFEST_SCHEMA_VERSION_V0,
) -> dict[str, Any]:
    """Generate a SHA-256 manifest dict for explicit relative ``paths`` under ``root``.

    With ``manifest_version=0`` (default for Slice 0 library compatibility),
    preserves caller-supplied ordering of ``paths`` and emits
    ``{hash_algorithm, hash_normalization, files: [{path, sha256}]}``.

    With ``manifest_version=1`` (see also :func:`generate_manifest_v1`), emits
    schema v1 ``{manifest_version: 1, hash_algorithm, hash_normalization,
    files: [{path, sha256, size}]}`` with entries sorted lexicographically by
    normalized POSIX relative path. ``size`` is the byte length of the hashed
    (post-normalization) byte sequence.

    Rejects duplicate entries, path escapes, symlink escapes, and case-only
    mismatches on disk. If ``manifest_path`` is provided, the serialized
    manifest (2-space indent, LF line endings, trailing newline) is written to
    that path.
    """
    if isinstance(paths, (str, bytes)):
        raise TypeError("paths must be a sequence of relative paths, not str or bytes")

    schema_version = _validate_schema_version_for_generate(manifest_version)
    root_resolved = _validate_root(root)
    normalization = _validate_normalization(hash_normalization)

    if not paths:
        raise ManifestError("paths must contain at least one file")

    out_resolved: Path | None = None
    if manifest_path is not None:
        out_resolved = _resolve_manifest_output_path(root_resolved, manifest_path)
        if out_resolved.exists() and out_resolved.is_dir():
            raise ManifestError(f"Manifest output path is a directory: {manifest_path}")

    seen_paths: set[str] = set()
    seen_casefold: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    for raw_item in paths:
        rel = _coerce_input_path(raw_item)
        if rel in seen_paths:
            raise ManifestError(f"Duplicate path in manifest input: {rel!r}")
        folded = rel.casefold()
        if folded in seen_casefold:
            raise CaseMismatchError(
                f"Case-colliding path in manifest input: {rel!r} collides with {seen_casefold[folded]!r}"
            )
        seen_paths.add(rel)
        seen_casefold[folded] = rel

        target = _resolve_safe_path(root_resolved, rel, must_exist=True)
        if out_resolved is not None and target == out_resolved:
            raise PathEscapeError(f"Manifest cannot include itself: {rel!r}")

        st = os.stat(target)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"Tracked artifact is not a regular file: {rel!r}")

        payload_bytes = normalized_bytes(target.read_bytes(), normalization)
        digest = hashlib.sha256(payload_bytes).hexdigest()
        if schema_version == MANIFEST_SCHEMA_VERSION_V1:
            entries.append(
                {
                    "path": rel,
                    "sha256": digest,
                    "size": len(payload_bytes),
                }
            )
        else:
            entries.append({"path": rel, "sha256": digest})

    if schema_version == MANIFEST_SCHEMA_VERSION_V1:
        entries.sort(key=lambda item: item["path"])
        payload: dict[str, Any] = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": normalization,
            "files": entries,
        }
    else:
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": normalization,
            "files": entries,
        }

    if out_resolved is not None:
        out_resolved.parent.mkdir(parents=True, exist_ok=True)
        out_resolved.write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )

    return payload


def generate_manifest_v1(
    root: str | Path,
    paths: Sequence[str | Path],
    hash_normalization: str = DEFAULT_NORMALIZATION,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a canonical schema v1 SHA-256 manifest for ``paths`` under ``root``."""
    return generate_manifest(
        root,
        paths,
        hash_normalization=hash_normalization,
        manifest_path=manifest_path,
        manifest_version=MANIFEST_SCHEMA_VERSION_V1,
    )


def verify_manifest(
    root: str | Path,
    manifest_path: str | Path,
) -> VerificationResult:
    """Verify every file entry in ``manifest_path`` against files under ``root``.

    Supports schema v1 manifests (``manifest_version: 1`` with per-entry
    ``size``) and Slice 0 legacy list-shaped manifests (no ``manifest_version``,
    no ``size``) via explicit compatibility detection. Refuses unknown
    ``manifest_version`` values and unexpected extra keys.

    Raises :class:`ManifestError` (a subclass of ``ValueError``) or one of its
    subclasses (:class:`PathEscapeError`, :class:`CaseMismatchError`) on any
    schema, security, or integrity failure.
    """
    root_resolved = _validate_root(root)
    manifest_resolved = _resolve_manifest_input_path(root_resolved, manifest_path)

    manifest = _load_strict_json(manifest_resolved)
    if not isinstance(manifest, dict):
        raise ManifestError("Manifest root must be a JSON object")

    if "manifest_version" in manifest:
        raw_version = manifest["manifest_version"]
        if type(raw_version) is not int or raw_version != MANIFEST_SCHEMA_VERSION_V1:
            raise ManifestError(
                f"Unsupported manifest_version in manifest: {raw_version!r}"
            )
        schema_version = MANIFEST_SCHEMA_VERSION_V1
        _check_exact_keys(manifest, _V1_TOP_LEVEL_KEYS, context="manifest")
        expected_entry_keys = _V1_ENTRY_KEYS
    else:
        schema_version = MANIFEST_SCHEMA_VERSION_V0
        _check_exact_keys(manifest, _V0_TOP_LEVEL_KEYS, context="manifest")
        expected_entry_keys = _V0_ENTRY_KEYS

    algorithm = manifest.get("hash_algorithm")
    if not isinstance(algorithm, str) or algorithm != HASH_ALGORITHM_SHA256:
        raise ManifestError("Unsupported hash_algorithm in manifest")

    normalization = _validate_normalization(manifest.get("hash_normalization"))

    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise ManifestError("Manifest files list is missing or empty")

    seen_paths: set[str] = set()
    seen_casefold: dict[str, str] = {}
    verified_files: list[str] = []

    for item in entries:
        if not isinstance(item, dict):
            raise ManifestError("Manifest entry must be a JSON object")
        _check_exact_keys(item, expected_entry_keys, context="manifest entry")
        rel = item.get("path")
        if not isinstance(rel, str):
            raise ManifestError("Manifest entry missing string 'path'")
        if rel in seen_paths:
            raise ManifestError(f"Duplicate manifest path entry: {rel!r}")
        folded = rel.casefold()
        if folded in seen_casefold:
            raise CaseMismatchError(
                f"Case-colliding manifest path entry: {rel!r} collides with {seen_casefold[folded]!r}"
            )
        seen_paths.add(rel)
        seen_casefold[folded] = rel

        expected = item.get("sha256")
        expected_size: int | None = None
        if schema_version == MANIFEST_SCHEMA_VERSION_V1:
            _validate_relative_path_string(rel)
            expected_size = _validate_size(item["size"], rel)

        candidate = _resolve_safe_path(root_resolved, rel, must_exist=True)
        if candidate == manifest_resolved:
            raise PathEscapeError(f"Manifest path references manifest itself: {rel!r}")

        st = os.stat(candidate)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"Manifest entry is not a regular file: {rel!r}")

        if not isinstance(expected, str) or not _HEX_SHA256_RE.fullmatch(expected):
            raise ManifestError(f"Invalid SHA-256 hex digest for {rel}")

        payload_bytes = normalized_bytes(candidate.read_bytes(), normalization)
        if expected_size is not None:
            actual_size = len(payload_bytes)
            if actual_size != expected_size:
                raise ManifestError(
                    f"Size mismatch for {rel}: expected {expected_size}, got {actual_size}"
                )

        actual = hashlib.sha256(payload_bytes).hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ManifestError(
                f"SHA-256 mismatch for {rel}: expected {expected}, got {actual}"
            )
        verified_files.append(rel)

    return VerificationResult(
        manifest_path=manifest_resolved,
        verified=len(verified_files),
        hash_algorithm=algorithm,
        hash_normalization=normalization,
        files=tuple(verified_files),
        manifest_version=schema_version,
    )
