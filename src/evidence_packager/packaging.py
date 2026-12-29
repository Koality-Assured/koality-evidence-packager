"""Core SHA-256 manifest generation and verification library (Slices 0, 1, 3).

Hardened extraction of the per-paper ``verify_sha256_manifest.py`` pattern from
``Koality-Assured/koality-whitepapers``, extended with schema v1
(``manifest_version: 1``, per-entry ``size``, canonical lexicographic ordering,
and strict key rejection), multi-failure tamper reports
(:func:`verify_bundle_report`), and GNU coreutils ``sha256sum`` interop.
Performs zero network calls and zero LLM calls.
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
DEFAULT_COREUTILS_FILENAME = "SHA256SUMS"
MANIFEST_FORMAT_JSON = "json"
MANIFEST_FORMAT_COREUTILS = "coreutils"
SUPPORTED_MANIFEST_FORMATS: frozenset[str] = frozenset(
    {MANIFEST_FORMAT_JSON, MANIFEST_FORMAT_COREUTILS}
)
TAMPER_REPORT_VERSION = "1"

EXIT_OK = 0
EXIT_USAGE_ERROR = 1
EXIT_INTEGRITY_FAILURE = 2
EXIT_MALFORMED = 3

FAILURE_KIND_MISSING = "missing"
FAILURE_KIND_MISMATCH = "mismatch"
FAILURE_KIND_UNREADABLE = "unreadable"
FAILURE_KIND_CASE_MISMATCH = "case_mismatch"
FAILURE_KIND_PATH_ESCAPE = "path_escape"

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

_COREUTILS_UNESCAPE_MAP: dict[str, str] = {
    "\\": "\\",
    "n": "\n",
    "r": "\r",
}


class ManifestError(ValueError):
    """Raised when a manifest is malformed, invalid, or fails verification."""


class MalformedManifestError(ManifestError):
    """Raised when manifest content violates syntax, schema, or format rules (exit 3)."""


class PathEscapeError(ManifestError):
    """Raised when a manifest or input path attempts to escape the bundle root."""


class CaseMismatchError(ManifestError):
    """Raised when an on-disk path matches case-insensitively but differs in case."""


class _EntryUnreadableError(ManifestError):
    """Internal error signaling an OS/permission failure reading a bundle entry."""


class _EntryMissingError(ManifestError):
    """Internal error signaling a missing file or parent directory inside the bundle."""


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
    """Serialize a manifest or report dictionary with 2-space indent, LF, trailing newline."""
    return json.dumps(manifest, indent=2) + "\n"


def escape_coreutils_filename(filename: str) -> tuple[str, bool]:
    """Escape a filename per GNU coreutils ``sha256sum`` rules.

    Returns ``(escaped_name, needs_prefix)``. When ``filename`` contains any of
    ``\\``, ``\\n``, or ``\\r``, the line must begin with a leading ``\\`` and
    those characters are escaped as ``\\\\``, ``\\n``, and ``\\r``.
    """
    if not isinstance(filename, str):
        raise TypeError(f"filename must be str, got {type(filename).__name__}")
    if "\\" not in filename and "\n" not in filename and "\r" not in filename:
        return filename, False
    escaped = filename.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return escaped, True


def unescape_coreutils_filename(escaped: str) -> str:
    """Reverse GNU coreutils ``sha256sum`` escaping for a ``\\``-prefixed line."""
    if not isinstance(escaped, str):
        raise TypeError(f"escaped must be str, got {type(escaped).__name__}")
    out: list[str] = []
    idx = 0
    length = len(escaped)
    while idx < length:
        ch = escaped[idx]
        if ch != "\\":
            if ch in ("\r", "\n"):
                raise MalformedManifestError(
                    "Unescaped control character in coreutils filename"
                )
            out.append(ch)
            idx += 1
            continue
        idx += 1
        if idx >= length:
            raise MalformedManifestError(
                "Trailing lone backslash escape in coreutils filename"
            )
        nxt = escaped[idx]
        mapped = _COREUTILS_UNESCAPE_MAP.get(nxt)
        if mapped is None:
            raise MalformedManifestError(
                f"Invalid backslash escape '\\{nxt}' in coreutils filename"
            )
        out.append(mapped)
        idx += 1
    return "".join(out)


def format_coreutils_line(digest: str, filename: str, *, binary: bool = True) -> str:
    """Format a single GNU coreutils ``sha256sum``-compatible line with trailing LF."""
    if not isinstance(digest, str) or not _HEX_SHA256_RE.fullmatch(digest):
        raise ValueError(f"Invalid SHA-256 hex digest: {digest!r}")
    if not isinstance(filename, str) or not filename:
        raise ValueError("filename must be a non-empty string")
    escaped, needs_prefix = escape_coreutils_filename(filename)
    prefix = "\\" if needs_prefix else ""
    mode_flag = "*" if binary else " "
    return f"{prefix}{digest} {mode_flag}{escaped}\n"


def parse_coreutils_manifest(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse GNU coreutils ``sha256sum`` bytes into entry dictionaries.

    Rejects invalid UTF-8, UTF-8 BOM, empty manifests, malformed lines,
    invalid hex digests, invalid mode flags, bad escape sequences, duplicate
    paths, and case-colliding paths with :class:`MalformedManifestError`.
    """
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"raw_bytes must be bytes, got {type(raw_bytes).__name__}")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedManifestError(
            f"Coreutils manifest is not valid UTF-8: {exc}"
        ) from exc

    if raw_text.startswith("\ufeff"):
        raise MalformedManifestError("UTF-8 BOM is not permitted in coreutils manifest")

    if not raw_text:
        raise MalformedManifestError("Coreutils manifest is empty")

    raw_lines = raw_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    if not raw_lines:
        raise MalformedManifestError("Coreutils manifest contains no entries")

    entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    seen_casefold: dict[str, str] = {}

    for line_no, line in enumerate(raw_lines, start=1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            raise MalformedManifestError(
                f"Malformed coreutils manifest line {line_no}: empty line"
            )

        if line.startswith("\\"):
            escaped = True
            body = line[1:]
        else:
            escaped = False
            body = line

        if len(body) < 67:
            raise MalformedManifestError(
                f"Malformed coreutils manifest line {line_no}: line too short"
            )

        digest = body[:64]
        if not _HEX_SHA256_RE.fullmatch(digest):
            raise MalformedManifestError(
                f"Invalid SHA-256 hex digest on coreutils manifest line {line_no}"
            )

        if body[64] != " ":
            raise MalformedManifestError(
                f"Malformed coreutils manifest line {line_no}: missing space separator"
            )

        mode = body[65]
        if mode not in (" ", "*"):
            raise MalformedManifestError(
                f"Malformed coreutils manifest line {line_no}: invalid mode flag {mode!r}"
            )

        raw_name = body[66:]
        if not raw_name:
            raise MalformedManifestError(
                f"Malformed coreutils manifest line {line_no}: empty filename"
            )

        if escaped:
            try:
                rel = unescape_coreutils_filename(raw_name)
            except MalformedManifestError as exc:
                raise MalformedManifestError(
                    f"Malformed coreutils manifest line {line_no}: {exc}"
                ) from exc
        else:
            if "\r" in raw_name or "\n" in raw_name:
                raise MalformedManifestError(
                    f"Malformed coreutils manifest line {line_no}: unescaped control character"
                )
            rel = raw_name

        if rel in seen_paths:
            raise MalformedManifestError(
                f"Duplicate coreutils manifest path entry on line {line_no}: {rel!r}"
            )
        folded = rel.casefold()
        if folded in seen_casefold:
            raise MalformedManifestError(
                f"Case-colliding coreutils manifest path entry on line {line_no}: "
                f"{rel!r} collides with {seen_casefold[folded]!r}"
            )
        seen_paths.add(rel)
        seen_casefold[folded] = rel

        entries.append(
            {
                "path": rel,
                "sha256": digest,
                "binary": mode == "*",
                "size": None,
            }
        )

    return entries


def _validate_normalization(normalization: Any) -> str:
    if (
        not isinstance(normalization, str)
        or normalization not in SUPPORTED_NORMALIZATIONS
    ):
        raise MalformedManifestError(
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
        raise MalformedManifestError(f"Unexpected key(s) in {context}: {formatted}")
    missing = sorted(expected - keys)
    if missing:
        formatted = ", ".join(repr(key) for key in missing)
        raise MalformedManifestError(
            f"Missing required key(s) in {context}: {formatted}"
        )


def _validate_size(size: Any, rel: str) -> int:
    if type(size) is not int or size < 0:
        raise MalformedManifestError(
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
        raise MalformedManifestError(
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
        raise _EntryUnreadableError(
            f"Unable to list directory for {rel!r}: {exc}"
        ) from exc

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
            raise _EntryMissingError(f"Missing manifest file: {rel}")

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
            raise _EntryMissingError(f"Missing manifest file: {rel}")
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
                raise MalformedManifestError(
                    f"JSON nesting depth exceeds maximum allowed depth ({max_depth})"
                )
        elif ch in ("}", "]"):
            if depth > 0:
                depth -= 1


def _reject_constant(token: str) -> Any:
    raise MalformedManifestError(
        f"Non-RFC-8259 JSON constant is not permitted: {token}"
    )


def _parse_strict_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise MalformedManifestError(
            f"Non-finite JSON number is not permitted: {token}"
        )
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
                    raise MalformedManifestError(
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
            raise MalformedManifestError(f"Duplicate JSON key in manifest: {key!r}")
        obj[key] = value
    return obj


def _load_strict_json(manifest_path: Path, *, wrap_io_error: bool = True) -> Any:
    """Read and parse a strict RFC 8259 JSON manifest."""
    try:
        raw_bytes = manifest_path.read_bytes()
    except OSError as exc:
        if wrap_io_error:
            raise ManifestError(
                f"Unable to read manifest file {manifest_path.name}: {exc}"
            ) from exc
        raise

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedManifestError(f"Manifest is not valid UTF-8: {exc}") from exc

    if raw_text.startswith("\ufeff"):
        raise MalformedManifestError(
            "UTF-8 BOM is not permitted in RFC 8259 JSON manifest"
        )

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
        raise MalformedManifestError(f"Malformed manifest JSON: {exc}") from exc

    _reject_lone_surrogates(parsed)
    return parsed


def _parse_and_validate_json_manifest(
    manifest_resolved: Path,
    *,
    wrap_io_error: bool = True,
    case_collision_error: type[ManifestError] = MalformedManifestError,
) -> tuple[int, str, str, list[dict[str, Any]]]:
    """Parse and strictly validate a JSON manifest (v0 or v1) without touching entries."""
    manifest = _load_strict_json(manifest_resolved, wrap_io_error=wrap_io_error)
    if not isinstance(manifest, dict):
        raise MalformedManifestError("Manifest root must be a JSON object")

    if "manifest_version" in manifest:
        raw_version = manifest["manifest_version"]
        if type(raw_version) is not int or raw_version != MANIFEST_SCHEMA_VERSION_V1:
            raise MalformedManifestError(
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
        raise MalformedManifestError("Unsupported hash_algorithm in manifest")

    normalization = _validate_normalization(manifest.get("hash_normalization"))

    raw_entries = manifest.get("files")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise MalformedManifestError("Manifest files list is missing or empty")

    seen_paths: set[str] = set()
    seen_casefold: dict[str, str] = {}
    parsed_entries: list[dict[str, Any]] = []

    for item in raw_entries:
        if not isinstance(item, dict):
            raise MalformedManifestError("Manifest entry must be a JSON object")
        _check_exact_keys(item, expected_entry_keys, context="manifest entry")
        rel = item.get("path")
        if not isinstance(rel, str):
            raise MalformedManifestError("Manifest entry missing string 'path'")
        if rel in seen_paths:
            raise MalformedManifestError(f"Duplicate manifest path entry: {rel!r}")
        folded = rel.casefold()
        if folded in seen_casefold:
            raise case_collision_error(
                f"Case-colliding manifest path entry: {rel!r} collides with {seen_casefold[folded]!r}"
            )
        seen_paths.add(rel)
        seen_casefold[folded] = rel

        expected_size: int | None = None
        if schema_version == MANIFEST_SCHEMA_VERSION_V1:
            expected_size = _validate_size(item["size"], rel)

        expected_sha256 = item.get("sha256")
        parsed_entries.append(
            {
                "path": rel,
                "sha256": expected_sha256,
                "size": expected_size,
            }
        )

    return schema_version, algorithm, normalization, parsed_entries


def _resolve_manifest_input_path(
    root_resolved: Path,
    manifest_path: str | Path,
    *,
    strict_io_errors: bool = False,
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
            try:
                resolved = _resolve_safe_path(
                    root_resolved, candidate_str, must_exist=True, label="manifest path"
                )
            except _EntryMissingError as exc:
                if strict_io_errors:
                    raise FileNotFoundError(
                        f"Manifest file not found: {manifest_path}"
                    ) from exc
                raise
            return resolved
        path_obj = Path(candidate_str)
    elif isinstance(manifest_path, Path):
        if not (
            manifest_path.is_absolute() or manifest_path.drive or manifest_path.root
        ):
            try:
                resolved = _resolve_safe_path(
                    root_resolved,
                    manifest_path.as_posix(),
                    must_exist=True,
                    label="manifest path",
                )
            except _EntryMissingError as exc:
                if strict_io_errors:
                    raise FileNotFoundError(
                        f"Manifest file not found: {manifest_path}"
                    ) from exc
                raise
            return resolved
        path_obj = manifest_path
    else:
        raise ManifestError(
            f"manifest_path must be str or Path, got {type(manifest_path).__name__}"
        )

    if not path_obj.exists():
        if strict_io_errors:
            raise FileNotFoundError(f"Manifest file not found: {manifest_path}")
        raise ManifestError(f"Manifest file not found: {manifest_path}")
    resolved = path_obj.resolve(strict=True)
    if not resolved.is_file():
        if strict_io_errors:
            raise IsADirectoryError(
                f"Manifest path is not a regular file: {manifest_path}"
            )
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


def _format_manifest_display_path(manifest_path: str | Path) -> str:
    """Format a deterministic display string for ``manifest_path`` in reports."""
    if isinstance(manifest_path, Path):
        return manifest_path.as_posix()
    return manifest_path


def _make_failure(
    *,
    path: str,
    kind: str,
    expected_sha256: str | None,
    actual_sha256: str | None,
    expected_size: int | None,
    actual_size: int | None,
    detail: str,
) -> dict[str, Any]:
    return {
        "path": path,
        "kind": kind,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "expected_size": expected_size,
        "actual_size": actual_size,
        "detail": detail,
    }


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
        out_resolved.write_bytes(serialize_manifest(payload).encode("utf-8"))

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


def generate_coreutils_manifest(
    root: str | Path,
    paths: Sequence[str | Path],
    hash_normalization: str = DEFAULT_NORMALIZATION,
    manifest_path: str | Path | None = None,
) -> str:
    """Generate a GNU coreutils ``sha256sum``-compatible manifest string.

    Entries are sorted lexicographically by normalized POSIX relative path and
    always hashed as raw bytes using binary mode (``*``) to match POSIX
    ``sha256sum -c`` and ``verify --format coreutils``. Rejects non-raw
    ``hash_normalization`` modes (such as ``NORMALIZATION_CRLF_TO_LF``) with
    :class:`ManifestError`. Writes raw UTF-8 LF bytes if ``manifest_path`` is
    provided.
    """
    if isinstance(paths, (str, bytes)):
        raise TypeError("paths must be a sequence of relative paths, not str or bytes")

    root_resolved = _validate_root(root)
    normalization = _validate_normalization(hash_normalization)
    if normalization not in (NORMALIZATION_RAW, NORMALIZATION_RAW_ALIAS):
        raise ManifestError(
            "GNU coreutils sha256sum interop is strictly raw-byte SHA-256; "
            f"unsupported hash_normalization for coreutils output: {normalization!r}"
        )
    if not paths:
        raise ManifestError("paths must contain at least one file")

    out_resolved: Path | None = None
    if manifest_path is not None:
        out_resolved = _resolve_manifest_output_path(root_resolved, manifest_path)
        if out_resolved.exists() and out_resolved.is_dir():
            raise ManifestError(f"Manifest output path is a directory: {manifest_path}")

    seen_paths: set[str] = set()
    seen_casefold: dict[str, str] = {}
    records: list[tuple[str, str]] = []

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
        records.append((rel, digest))

    records.sort(key=lambda pair: pair[0])
    content = "".join(
        format_coreutils_line(digest, rel, binary=True) for rel, digest in records
    )

    if out_resolved is not None:
        out_resolved.parent.mkdir(parents=True, exist_ok=True)
        out_resolved.write_bytes(content.encode("utf-8"))

    return content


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
    subclasses (:class:`MalformedManifestError`, :class:`PathEscapeError`,
    :class:`CaseMismatchError`) on any schema, security, or integrity failure.
    """
    root_resolved = _validate_root(root)
    manifest_resolved = _resolve_manifest_input_path(root_resolved, manifest_path)
    schema_version, algorithm, normalization, entries = (
        _parse_and_validate_json_manifest(
            manifest_resolved,
            wrap_io_error=True,
            case_collision_error=CaseMismatchError,
        )
    )

    verified_files: list[str] = []
    for item in entries:
        rel: str = item["path"]
        expected = item["sha256"]
        expected_size: int | None = item["size"]

        if schema_version == MANIFEST_SCHEMA_VERSION_V1:
            _validate_relative_path_string(rel)

        candidate = _resolve_safe_path(root_resolved, rel, must_exist=True)
        if candidate == manifest_resolved:
            raise PathEscapeError(f"Manifest path references manifest itself: {rel!r}")

        st = os.stat(candidate)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"Manifest entry is not a regular file: {rel!r}")

        if not isinstance(expected, str) or not _HEX_SHA256_RE.fullmatch(expected):
            raise MalformedManifestError(f"Invalid SHA-256 hex digest for {rel}")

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


def verify_bundle_report(
    root: str | Path,
    manifest_path: str | Path,
    fmt: str = MANIFEST_FORMAT_JSON,
) -> dict[str, Any]:
    """Verify every entry in ``manifest_path`` and return a complete tamper report.

    Unlike :func:`verify_manifest`, this function never stops at the first
    integrity failure: it evaluates every manifest entry and collects all
    failures sorted deterministically by ``(path, kind)``.

    Failure kinds: ``missing``, ``mismatch`` (with ``size_mismatch`` details
    when schema v1 ``size`` differs), ``unreadable``, ``case_mismatch``, and
    ``path_escape``.

    Raises:
        ValueError: if ``fmt`` is unsupported.
        FileNotFoundError / NotADirectoryError / IsADirectoryError / OSError:
            if ``root`` or ``manifest_path`` cannot be accessed (exit ``1``).
        PathEscapeError / CaseMismatchError:
            if the caller-supplied relative ``manifest_path`` itself escapes
            ``root`` or differs in case (exit ``1``).
        MalformedManifestError:
            if the manifest content violates syntax, schema, version, hex, or
            coreutils line format rules (exit ``3``).
    """
    if fmt not in SUPPORTED_MANIFEST_FORMATS:
        raise ValueError(
            f"Unsupported manifest format {fmt!r}; expected one of "
            f"{sorted(SUPPORTED_MANIFEST_FORMATS)}"
        )

    root_resolved = _validate_root(root)
    manifest_resolved = _resolve_manifest_input_path(
        root_resolved, manifest_path, strict_io_errors=True
    )
    if not manifest_resolved.is_file():
        raise IsADirectoryError(f"Manifest path is not a regular file: {manifest_path}")

    report_manifest_version: int | str
    if fmt == MANIFEST_FORMAT_JSON:
        schema_version, _algorithm, normalization, entries = (
            _parse_and_validate_json_manifest(manifest_resolved, wrap_io_error=False)
        )
        report_manifest_version = schema_version
        # Validate all SHA-256 hex digests up front so malformed digests exit 3
        # rather than being masked as per-entry integrity failures.
        for item in entries:
            expected = item["sha256"]
            if not isinstance(expected, str) or not _HEX_SHA256_RE.fullmatch(expected):
                raise MalformedManifestError(
                    f"Invalid SHA-256 hex digest for {item['path']}"
                )
    else:
        raw_bytes = manifest_resolved.read_bytes()
        entries = parse_coreutils_manifest(raw_bytes)
        normalization = NORMALIZATION_RAW
        report_manifest_version = MANIFEST_FORMAT_COREUTILS

    failures: list[dict[str, Any]] = []
    verified_count = 0

    for item in entries:
        rel: str = item["path"]
        expected: str = item["sha256"]
        expected_size: int | None = item["size"]

        try:
            candidate = _resolve_safe_path(root_resolved, rel, must_exist=True)
            if candidate == manifest_resolved:
                raise PathEscapeError(
                    f"Manifest path references manifest itself: {rel!r}"
                )
        except PathEscapeError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_PATH_ESCAPE,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=str(exc),
                )
            )
            continue
        except CaseMismatchError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_CASE_MISMATCH,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=str(exc),
                )
            )
            continue
        except _EntryUnreadableError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_UNREADABLE,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=str(exc),
                )
            )
            continue
        except _EntryMissingError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_MISSING,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=str(exc),
                )
            )
            continue

        try:
            st = os.stat(candidate)
        except OSError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_UNREADABLE,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=f"Unable to stat file {rel!r}: {exc}",
                )
            )
            continue

        if not stat.S_ISREG(st.st_mode):
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_UNREADABLE,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=f"Manifest entry is not a regular file: {rel!r}",
                )
            )
            continue

        try:
            raw_content = candidate.read_bytes()
        except OSError as exc:
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_UNREADABLE,
                    expected_sha256=expected,
                    actual_sha256=None,
                    expected_size=expected_size,
                    actual_size=None,
                    detail=f"Unable to read file {rel!r}: {exc}",
                )
            )
            continue

        payload_bytes = normalized_bytes(raw_content, normalization)
        actual_size = len(payload_bytes)
        actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()

        size_bad = expected_size is not None and actual_size != expected_size
        hash_bad = not hmac.compare_digest(actual_sha256, expected)

        if size_bad or hash_bad:
            if size_bad and hash_bad:
                detail = (
                    f"SHA-256 mismatch and size_mismatch for {rel}: "
                    f"expected {expected_size} bytes ({expected}), "
                    f"got {actual_size} bytes ({actual_sha256})"
                )
            elif size_bad:
                detail = (
                    f"size_mismatch for {rel}: "
                    f"expected {expected_size} bytes, got {actual_size} bytes"
                )
            else:
                detail = f"SHA-256 mismatch for {rel}: expected {expected}, got {actual_sha256}"
            failures.append(
                _make_failure(
                    path=rel,
                    kind=FAILURE_KIND_MISMATCH,
                    expected_sha256=expected,
                    actual_sha256=actual_sha256,
                    expected_size=expected_size,
                    actual_size=actual_size,
                    detail=detail,
                )
            )
            continue

        verified_count += 1

    failures.sort(key=lambda entry: (entry["path"], entry["kind"]))

    return {
        "report_version": TAMPER_REPORT_VERSION,
        "manifest_path": _format_manifest_display_path(manifest_path),
        "manifest_version": report_manifest_version,
        "status": "verified" if not failures else "failed",
        "total_files": len(entries),
        "verified_count": verified_count,
        "failed_count": len(failures),
        "failures": failures,
    }
