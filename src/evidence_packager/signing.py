"""Detached RFC 8032 Ed25519 signing and verification for evidence manifests (Slice 4).

Produces and verifies raw 64-byte detached Ed25519 signatures over the **exact**
on-disk manifest file bytes (never re-serialized or newline-normalized). Key
files are operator-supplied local PEM files:

- Private key: unencrypted PKCS#8 PEM (``-----BEGIN PRIVATE KEY-----``), strictly
  Ed25519. Encrypted PKCS#8 keys without passphrase support and non-Ed25519 keys
  (RSA, ECDSA, Ed448, X25519, DSA, DH) are rejected cleanly with exit code ``2``.
- Public key: SubjectPublicKeyInfo PEM (``-----BEGIN PUBLIC KEY-----``), strictly
  Ed25519.

Safety invariants:

- Private keys inside the bundle root directory are rejected (prevents
  accidental bundling).
- Symlinks, NTFS junctions / reparse points, and non-regular files are rejected
  using ``lstat`` + ``O_NOFOLLOW`` + ``O_NONBLOCK`` (POSIX) + ``fstat`` on a
  single open file descriptor, with ``(st_dev, st_ino)`` identity matching when
  available.
- Group- or world-readable private key files (``st_mode & 0o077 != 0``) are
  rejected on POSIX. On Windows, Python's ``st_mode`` does not represent NTFS
  ACLs, so the POSIX mode check is skipped there (see ``docs/SIGNING.md`` for
  ``icacls`` guidance).
- Strict size caps prevent oversized key, signature, or manifest reads.
- Non-canonical Ed25519 signatures (``S >= L`` per RFC 8032) are explicitly
  rejected in addition to the ``cryptography`` backend verifier.
- Private key bytes are never persisted, copied, or leaked in error messages.
"""

from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import hmac
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from evidence_packager.packaging import (
    CaseMismatchError,
    ManifestError,
    PathEscapeError,
    _EntryMissingError,
    _format_manifest_display_path,
    _is_symlink_or_junction,
    _resolve_manifest_input_path,
    _resolve_safe_path,
    _validate_root,
)

SIGNATURE_ALGORITHM_ED25519 = "Ed25519"
DEFAULT_SIGNATURE_SUFFIX = ".sig"
ED25519_SIGNATURE_LENGTH = 64
MAX_KEY_FILE_BYTES = 16_384  # 16 KiB (Ed25519 PEM keys are ~113-119 bytes)
MAX_MANIFEST_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB

# Order L of the Ed25519 base point B and field prime p (RFC 8032 Section 5.1).
_ED25519_ORDER_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_FIELD_P = 2**255 - 19

# The 8 small-order torsion points on Curve25519 (order dividing 8, compressed).
_ED25519_SMALL_ORDER_POINTS: frozenset[bytes] = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "0000000000000000000000000000000000000000000000000000000000000080",
    )
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_PRIVATE_KEY_PEM_RE = re.compile(
    rb"\A-----BEGIN PRIVATE KEY-----\n"
    rb"(?:[A-Za-z0-9+/]+={0,2}\n)+"
    rb"-----END PRIVATE KEY-----\n?\Z"
)
_PUBLIC_KEY_PEM_RE = re.compile(
    rb"\A-----BEGIN PUBLIC KEY-----\n"
    rb"(?:[A-Za-z0-9+/]+={0,2}\n)+"
    rb"-----END PUBLIC KEY-----\n?\Z"
)
_ENCRYPTED_PRIVATE_KEY_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
_PUBLIC_KEY_HEADER = b"-----BEGIN PUBLIC KEY-----"
_PRIVATE_KEY_HEADER = b"-----BEGIN PRIVATE KEY-----"

_READ_CHUNK_SIZE = 65_536

SIGNATURE_STATUS_VERIFIED = "verified"
SIGNATURE_STATUS_FAILED = "failed"
SIGNATURE_STATUS_MISSING = "missing"
SIGNATURE_STATUS_UNSIGNED = "unsigned"


class SignatureError(ManifestError):
    """Base error for signing, key validation, or signature verification failures."""


class KeyFileError(SignatureError):
    """Raised when a private or public key file is unsafe, malformed, or unsupported."""


class SignatureVerificationError(SignatureError):
    """Raised when a detached Ed25519 signature is invalid, missing, or fails verification."""


class SignatureMissingError(SignatureVerificationError):
    """Raised when an expected detached Ed25519 signature file does not exist."""


@dataclass(frozen=True)
class SignatureResult:
    """Result returned by :func:`sign_manifest`."""

    manifest_path: Path
    signature_path: Path
    algorithm: str
    manifest_sha256: str
    signature_sha256: str
    signature_size: int


@dataclass(frozen=True)
class SignatureVerificationResult:
    """Result returned by :func:`verify_manifest_signature`."""

    status: str
    algorithm: str
    signature_path: str | None
    public_key_path: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize in deterministic fixed key order for JSON tamper reports."""
        return {
            "status": self.status,
            "algorithm": self.algorithm,
            "signature_path": self.signature_path,
            "public_key_path": self.public_key_path,
            "detail": self.detail,
        }


def _check_path_control_chars(raw: str | Path, *, label: str) -> None:
    """Reject ASCII control characters (including NUL, CR, LF) in path values."""
    text = raw if isinstance(raw, str) else os.fspath(raw)
    if not isinstance(text, str):
        raise ValueError(f"{label} must be str or Path, got {type(raw).__name__}")
    if _CONTROL_CHAR_RE.search(text):
        raise ValueError(f"Control character is not permitted in {label}")


def _is_drive_relative_path(path_arg: str | Path) -> bool:
    """Return True for Windows drive-relative paths like ``C:foo`` or ``D:a/b``."""
    raw = os.fspath(path_arg)
    win = PureWindowsPath(raw)
    return bool(win.drive) and not bool(win.root)


def _reject_drive_relative_path(path_arg: str | Path, *, label: str) -> None:
    if _is_drive_relative_path(path_arg):
        raise SignatureError(f"Drive-relative path is not permitted for {label}")


def _is_absolute_path_input(path_arg: str | Path) -> bool:
    if _is_drive_relative_path(path_arg):
        return False
    if isinstance(path_arg, Path):
        return bool(path_arg.is_absolute() or (path_arg.drive and path_arg.root))
    win = PureWindowsPath(path_arg)
    return (
        path_arg.startswith("/")
        or path_arg.startswith("\\")
        or PurePosixPath(path_arg).is_absolute()
        or (bool(win.drive) and bool(win.root))
    )


def default_signature_path(manifest_path: str | Path) -> str:
    """Return the default sibling detached signature path (``<manifest>.sig``)."""
    _check_path_control_chars(manifest_path, label="manifest path")
    display = _format_manifest_display_path(manifest_path)
    return f"{display}{DEFAULT_SIGNATURE_SUFFIX}"


def _default_signature_fs_path(manifest_resolved: Path) -> Path:
    return manifest_resolved.with_name(
        f"{manifest_resolved.name}{DEFAULT_SIGNATURE_SUFFIX}"
    )


def _open_regular_file_bytes(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    exact_size: int | None = None,
    check_private_mode: bool = False,
    safety_error: type[Exception] = SignatureError,
) -> tuple[bytes, os.stat_result]:
    """Safely open and read a regular file via a single descriptor with ``fstat``.

    Rejects symlinks, NTFS junctions / reparse points, FIFOs/devices/directories,
    oversized (or wrong-length) files, and group/world-readable private keys on
    POSIX. Returns ``(content_bytes, fstat_result)``.
    """
    _check_path_control_chars(path, label=label)

    # Check lstat before opening to catch symlinks and NTFS reparse points / junctions.
    try:
        lstat_res = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise exc

    if _is_unsafe_link_path(path):
        raise safety_error(
            f"Symlink or junction is not permitted for {label}: {path.name!r}"
        )
    if not stat.S_ISREG(lstat_res.st_mode):
        if stat.S_ISDIR(lstat_res.st_mode):
            raise safety_error(f"{label.capitalize()} is a directory: {path.name!r}")
        raise safety_error(f"{label.capitalize()} is not a regular file: {path.name!r}")

    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise safety_error(
                f"Symlink is not permitted for {label}: {path.name!r}"
            ) from exc
        raise

    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise safety_error(
                f"{label.capitalize()} is not a regular file: {path.name!r}"
            )

        # Verify descriptor still refers to the same inode we lstat-checked.
        if (
            lstat_res.st_ino != 0
            and fstat_res.st_ino != 0
            and (
                lstat_res.st_dev != fstat_res.st_dev
                or lstat_res.st_ino != fstat_res.st_ino
            )
        ):
            raise safety_error(
                f"{label.capitalize()} changed while opening (possible symlink race): "
                f"{path.name!r}"
            )

        if check_private_mode and os.name == "posix":
            if (fstat_res.st_mode & 0o077) != 0:
                raise KeyFileError(
                    f"Private key permissions are too open ({oct(stat.S_IMODE(fstat_res.st_mode))}); "
                    "run chmod 600 on the private key file"
                )

        if exact_size is not None:
            if fstat_res.st_size != exact_size:
                raise safety_error(
                    f"Invalid {label} length: expected {exact_size} bytes, "
                    f"got {fstat_res.st_size}"
                )
            read_cap = exact_size + 1
        else:
            if fstat_res.st_size > max_bytes:
                raise safety_error(
                    f"{label.capitalize()} exceeds maximum allowed size ({max_bytes} bytes)"
                )
            read_cap = max_bytes + 1

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = read_cap - total
            if remaining <= 0:
                break
            chunk = os.read(fd, min(_READ_CHUNK_SIZE, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise safety_error(
                    f"{label.capitalize()} exceeds maximum allowed size ({max_bytes} bytes)"
                )

        data = b"".join(chunks)
        if exact_size is not None and len(data) != exact_size:
            raise safety_error(
                f"Invalid {label} length: expected {exact_size} bytes, got {len(data)}"
            )
        return data, fstat_res
    finally:
        os.close(fd)


def _ensure_key_outside_bundle(
    key_path: Path, bundle_root: Path | None, key_stat: os.stat_result | None = None
) -> None:
    """Reject a private key that resides inside (or is the root of) ``bundle_root``."""
    if bundle_root is None:
        return
    root_resolved = bundle_root.resolve(strict=True)
    root_abs = Path(os.path.abspath(bundle_root))
    key_abs = Path(os.path.abspath(key_path))
    key_resolved = key_path.resolve(strict=False)

    if (
        key_abs == root_resolved
        or key_abs.is_relative_to(root_resolved)
        or key_abs == root_abs
        or key_abs.is_relative_to(root_abs)
        or key_resolved == root_resolved
        or key_resolved.is_relative_to(root_resolved)
        or key_resolved == root_abs
        or key_resolved.is_relative_to(root_abs)
    ):
        raise KeyFileError(
            "Refusing to sign with a private key located inside the bundle directory"
        )

    # Also guard against a hardlink placing the same inode inside the bundle root.
    if key_stat is not None and key_stat.st_ino != 0:

        def _on_walk_error(exc: OSError) -> None:
            raise KeyFileError(
                "Unable to inspect bundle directory while checking private key "
                f"isolation: {exc}"
            ) from exc

        for dirpath, _dirnames, filenames in os.walk(
            root_resolved, onerror=_on_walk_error, followlinks=False
        ):
            for filename in filenames:
                candidate = Path(dirpath) / filename
                try:
                    cand_stat = os.lstat(candidate)
                except OSError as exc:
                    raise KeyFileError(
                        "Unable to stat bundle entry while checking private key "
                        f"isolation: {exc}"
                    ) from exc
                if (
                    cand_stat.st_ino == key_stat.st_ino
                    and cand_stat.st_dev == key_stat.st_dev
                ):
                    raise KeyFileError(
                        "Refusing to sign with a private key hardlinked inside the bundle directory"
                    )


def _normalize_pem_bytes(raw_bytes: bytes, *, label: str) -> bytes:
    """Validate pure ASCII single-block PEM line endings without leaking contents."""
    if b"\x00" in raw_bytes:
        raise KeyFileError(f"Invalid {label}: null byte is not permitted")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise KeyFileError(f"Invalid {label}: UTF-8 BOM is not permitted")
    try:
        raw_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise KeyFileError(f"Invalid {label}: must be ASCII PEM format") from exc
    normalized = raw_bytes.replace(b"\r\n", b"\n")
    if b"\r" in normalized:
        raise KeyFileError(f"Invalid {label}: bare CR line ending is not permitted")
    return normalized


def _extract_pem_der_body(pem_bytes: bytes, *, label: str) -> bytes:
    """Decode the base64 body of a validated single-block PEM document."""
    lines = pem_bytes.strip().split(b"\n")
    b64_data = b"".join(lines[1:-1])
    try:
        return base64.b64decode(b64_data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyFileError(f"Invalid {label}: malformed base64 PEM payload") from exc


def _check_canonical_ed25519_public_key(public_key: Ed25519PublicKey) -> None:
    """Reject non-canonical (``y >= p``) or small-order Ed25519 public key points."""
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if len(raw_pub) != 32:
        raise KeyFileError("Invalid Ed25519 public key length")
    y_coord = int.from_bytes(raw_pub, "little") & ((1 << 255) - 1)
    if y_coord >= _ED25519_FIELD_P:
        raise KeyFileError(
            "Non-canonical Ed25519 public key rejected (y >= 2^255 - 19)"
        )
    if raw_pub in _ED25519_SMALL_ORDER_POINTS:
        raise KeyFileError(
            "Small-order Ed25519 public key point rejected (RFC 8032 security check)"
        )


def load_ed25519_private_key(
    key_path: str | Path,
    *,
    bundle_root: str | Path | None = None,
) -> Ed25519PrivateKey:
    """Load and validate an unencrypted PKCS#8 PEM Ed25519 private key.

    Never includes key bytes in exception messages. Rejects encrypted keys
    without passphrase support, non-Ed25519 key types, trailing DER garbage,
    public keys, symlinks, junctions, oversized files, POSIX group/world-readable
    files, and keys located inside ``bundle_root``.
    """
    _check_path_control_chars(key_path, label="private key path")
    _reject_drive_relative_path(key_path, label="private key path")
    path = Path(key_path)

    # Check lexical containment before even opening the key file.
    if bundle_root is not None:
        root_resolved = _validate_root(bundle_root)
        _ensure_key_outside_bundle(path, root_resolved, key_stat=None)
    else:
        root_resolved = None

    raw_bytes, key_stat = _open_regular_file_bytes(
        path,
        label="private key",
        max_bytes=MAX_KEY_FILE_BYTES,
        check_private_mode=True,
        safety_error=KeyFileError,
    )

    if root_resolved is not None:
        _ensure_key_outside_bundle(path, root_resolved, key_stat=key_stat)

    pem_bytes = _normalize_pem_bytes(raw_bytes, label="private key")
    if _ENCRYPTED_PRIVATE_KEY_HEADER in pem_bytes:
        raise KeyFileError(
            "Encrypted PKCS#8 private keys are not supported without a passphrase; "
            "supply an unencrypted Ed25519 PKCS#8 PEM private key"
        )
    if _PUBLIC_KEY_HEADER in pem_bytes and _PRIVATE_KEY_HEADER not in pem_bytes:
        raise KeyFileError(
            "Expected an Ed25519 private key (PKCS#8 PEM), got a public key"
        )
    if not _PRIVATE_KEY_PEM_RE.match(pem_bytes):
        raise KeyFileError(
            "Invalid private key format: expected a single unencrypted PKCS#8 PEM "
            "(BEGIN PRIVATE KEY) Ed25519 key"
        )

    try:
        key_obj = serialization.load_pem_private_key(pem_bytes, password=None)
    except TypeError as exc:
        raise KeyFileError(
            "Encrypted private keys are not supported without a passphrase"
        ) from exc
    except ValueError as exc:
        raise KeyFileError(
            "Unable to parse private key: expected valid unencrypted PKCS#8 PEM"
        ) from exc

    if not isinstance(key_obj, Ed25519PrivateKey):
        raise KeyFileError(
            f"Unsupported private key algorithm ({type(key_obj).__name__}); "
            "only Ed25519 (RFC 8032) keys are permitted"
        )
    decoded_der = _extract_pem_der_body(pem_bytes, label="private key")
    canonical_der = key_obj.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if not hmac.compare_digest(decoded_der, canonical_der):
        raise KeyFileError(
            "Invalid private key: non-canonical PKCS#8 DER or trailing garbage detected"
        )
    return key_obj


def load_ed25519_public_key(key_path: str | Path) -> Ed25519PublicKey:
    """Load and validate a SubjectPublicKeyInfo PEM Ed25519 public key."""
    _check_path_control_chars(key_path, label="public key path")
    _reject_drive_relative_path(key_path, label="public key path")
    path = Path(key_path)

    raw_bytes, _key_stat = _open_regular_file_bytes(
        path,
        label="public key",
        max_bytes=MAX_KEY_FILE_BYTES,
        check_private_mode=False,
        safety_error=KeyFileError,
    )

    pem_bytes = _normalize_pem_bytes(raw_bytes, label="public key")
    if (
        _PRIVATE_KEY_HEADER in pem_bytes or _ENCRYPTED_PRIVATE_KEY_HEADER in pem_bytes
    ) and _PUBLIC_KEY_HEADER not in pem_bytes:
        raise KeyFileError(
            "Expected an Ed25519 public key (SPKI PEM), got a private key"
        )
    if not _PUBLIC_KEY_PEM_RE.match(pem_bytes):
        raise KeyFileError(
            "Invalid public key format: expected a single SubjectPublicKeyInfo PEM "
            "(BEGIN PUBLIC KEY) Ed25519 key"
        )

    try:
        key_obj = serialization.load_pem_public_key(pem_bytes)
    except ValueError as exc:
        raise KeyFileError(
            "Unable to parse public key: expected valid SubjectPublicKeyInfo PEM"
        ) from exc

    if not isinstance(key_obj, Ed25519PublicKey):
        raise KeyFileError(
            f"Unsupported public key algorithm ({type(key_obj).__name__}); "
            "only Ed25519 (RFC 8032) keys are permitted"
        )
    _check_canonical_ed25519_public_key(key_obj)
    return key_obj


def _check_canonical_ed25519_signature(signature: bytes) -> None:
    """Reject wrong-length or non-canonical (``S >= L``) Ed25519 signatures."""
    if not isinstance(signature, bytes):
        raise SignatureVerificationError("Detached signature must be bytes")
    if len(signature) != ED25519_SIGNATURE_LENGTH:
        raise SignatureVerificationError(
            f"Invalid Ed25519 signature length: expected {ED25519_SIGNATURE_LENGTH} bytes, "
            f"got {len(signature)}"
        )
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_ORDER_L:
        raise SignatureVerificationError(
            "Non-canonical Ed25519 signature rejected (S >= L per RFC 8032)"
        )


def read_signature_file(signature_path: str | Path) -> bytes:
    """Safely read a raw 64-byte detached Ed25519 signature file."""
    _check_path_control_chars(signature_path, label="signature path")
    _reject_drive_relative_path(signature_path, label="signature path")
    path = Path(signature_path)
    try:
        raw_bytes, _stat = _open_regular_file_bytes(
            path,
            label="signature file",
            max_bytes=ED25519_SIGNATURE_LENGTH,
            exact_size=ED25519_SIGNATURE_LENGTH,
            check_private_mode=False,
            safety_error=SignatureVerificationError,
        )
    except FileNotFoundError as exc:
        raise SignatureMissingError(
            f"Detached signature file not found: {path.name}"
        ) from exc
    except OSError as exc:
        raise SignatureVerificationError(
            f"Unable to read signature file {path.name!r}: {exc}"
        ) from exc
    _check_canonical_ed25519_signature(raw_bytes)
    return raw_bytes


def verify_signature_bytes(
    message: bytes, signature: bytes, public_key: Ed25519PublicKey
) -> None:
    """Verify a raw 64-byte canonical Ed25519 signature over exact ``message`` bytes."""
    if not isinstance(message, bytes):
        raise TypeError(f"message must be bytes, got {type(message).__name__}")
    if not isinstance(public_key, Ed25519PublicKey):
        raise KeyFileError("public_key must be an Ed25519PublicKey instance")
    _check_canonical_ed25519_public_key(public_key)
    _check_canonical_ed25519_signature(signature)
    try:
        public_key.verify(signature, message)
    except InvalidSignature as exc:
        raise SignatureVerificationError(
            "Ed25519 signature verification failed (manifest modified or wrong public key)"
        ) from exc


def _resolve_manifest_for_signing(
    root_resolved: Path,
    manifest_path: str | Path,
    *,
    error_cls: type[SignatureError],
) -> Path:
    """Resolve ``manifest_path`` while rejecting drive-relative, symlink, and junction paths."""
    _reject_drive_relative_path(manifest_path, label="manifest path")
    if _is_absolute_path_input(manifest_path):
        if _is_unsafe_link_path(Path(manifest_path)):
            raise error_cls(
                "Symlink or junction is not permitted for manifest file: "
                f"{Path(manifest_path).name!r}"
            )
        return _resolve_manifest_input_path(
            root_resolved, manifest_path, strict_io_errors=True
        )

    rel = manifest_path.as_posix() if isinstance(manifest_path, Path) else manifest_path
    try:
        return _resolve_safe_path(
            root_resolved,
            rel,
            must_exist=True,
            reject_symlinks=True,
            label="manifest path",
        )
    except _EntryMissingError as exc:
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}") from exc
    except (PathEscapeError, CaseMismatchError) as exc:
        raise error_cls(f"Unsafe manifest path: {exc}") from exc


def _resolve_signature_output_path(
    root_resolved: Path,
    manifest_resolved: Path,
    signature_path: str | Path | None,
) -> Path:
    if signature_path is None:
        return _default_signature_fs_path(manifest_resolved)

    _check_path_control_chars(signature_path, label="signature path")
    _reject_drive_relative_path(signature_path, label="signature path")
    if _is_absolute_path_input(signature_path):
        sig_obj = Path(signature_path)
        if _is_unsafe_link_path(sig_obj):
            raise SignatureError(
                f"Signature output path cannot be a symlink or junction: {sig_obj.name!r}"
            )
        return sig_obj.resolve(strict=False)

    rel = (
        signature_path.as_posix()
        if isinstance(signature_path, Path)
        else signature_path
    )
    try:
        return _resolve_safe_path(
            root_resolved,
            rel,
            must_exist=False,
            reject_symlinks=True,
            label="signature path",
        )
    except (PathEscapeError, CaseMismatchError) as exc:
        raise SignatureError(f"Unsafe signature output path: {exc}") from exc


def _resolve_signature_input_path(
    root_resolved: Path,
    manifest_resolved: Path,
    manifest_path: str | Path,
    signature_path: str | Path | None,
) -> tuple[Path, str, bool]:
    """Return ``(sig_fs_path, display_path, explicit)`` for verification."""
    if signature_path is None:
        sig_fs = _default_signature_fs_path(manifest_resolved)
        return sig_fs, default_signature_path(manifest_path), False

    _check_path_control_chars(signature_path, label="signature path")
    _reject_drive_relative_path(signature_path, label="signature path")
    display = _format_manifest_display_path(signature_path)
    if _is_absolute_path_input(signature_path):
        return Path(signature_path), display, True

    rel = (
        signature_path.as_posix()
        if isinstance(signature_path, Path)
        else signature_path
    )
    try:
        resolved = _resolve_safe_path(
            root_resolved,
            rel,
            must_exist=False,
            reject_symlinks=True,
            label="signature path",
        )
    except (PathEscapeError, CaseMismatchError) as exc:
        raise SignatureVerificationError(f"Unsafe signature path: {exc}") from exc
    return resolved, display, True


def _check_exact_leaf_case(path: Path, *, label: str) -> None:
    """Reject case-only mismatches on case-insensitive filesystems (Windows/macOS)."""
    try:
        entries = os.listdir(path.parent)
    except OSError as exc:
        raise SignatureVerificationError(
            f"Unable to list directory for {label} {path.name!r}: {exc}"
        ) from exc
    if path.name in entries:
        return
    folded = path.name.casefold()
    matches = [entry for entry in entries if entry.casefold() == folded]
    if matches:
        raise SignatureVerificationError(
            f"Case mismatch for {label}: on disk {matches[0]!r}, expected {path.name!r}"
        )


def _has_junction_ancestor(path: Path) -> bool:
    """Return True if any ancestor directory of ``path`` is an NTFS junction/reparse point."""
    if os.name != "nt":
        return False
    isjunction = getattr(os.path, "isjunction", None)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    current = path.parent
    while True:
        try:
            st = os.lstat(current)
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs and (attrs & reparse_flag):
                return True
            if isjunction is not None and isjunction(current):
                return True
        except OSError:
            pass
        parent = current.parent
        if parent == current:
            return False
        current = parent


def _is_unsafe_link_path(path: Path) -> bool:
    """Return True for a symlink/junction leaf or an NTFS junction ancestor."""
    return _is_symlink_or_junction(path) or _has_junction_ancestor(path)


def _path_entry_present(path: Path) -> bool:
    """Return True if ``path`` exists as ANY entry (including a dangling symlink)."""
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def sign_manifest(
    root: str | Path,
    manifest_path: str | Path,
    private_key_path: str | Path,
    signature_path: str | Path | None = None,
) -> SignatureResult:
    """Sign the exact bytes of ``manifest_path`` with an Ed25519 private key.

    Writes a raw 64-byte detached RFC 8032 Ed25519 signature atomically to
    ``signature_path`` (defaults to ``<manifest>.sig`` sibling). Never modifies
    the manifest and never persists or copies the private key into ``root``.
    """
    _check_path_control_chars(manifest_path, label="manifest path")
    _check_path_control_chars(private_key_path, label="private key path")
    root_resolved = _validate_root(root)
    manifest_resolved = _resolve_manifest_for_signing(
        root_resolved, manifest_path, error_cls=SignatureError
    )

    sig_out = _resolve_signature_output_path(
        root_resolved, manifest_resolved, signature_path
    )
    key_abs = Path(os.path.abspath(Path(private_key_path)))
    key_resolved = Path(private_key_path).resolve(strict=False)

    if _is_unsafe_link_path(sig_out):
        raise SignatureError(
            f"Signature output path cannot be a symlink or junction: {sig_out.name!r}"
        )
    if sig_out.exists() and sig_out.is_dir():
        raise SignatureError(f"Signature output path is a directory: {sig_out.name!r}")
    if sig_out == manifest_resolved:
        raise SignatureError("Signature output path cannot overwrite the manifest file")
    if sig_out == key_resolved or sig_out == key_abs:
        raise KeyFileError(
            "Signature output path cannot overwrite the private key file"
        )

    private_key = load_ed25519_private_key(private_key_path, bundle_root=root_resolved)

    # Check hardlink collision between signature output and private key if sig exists.
    if sig_out.exists():
        try:
            key_stat = os.lstat(Path(private_key_path))
            sig_stat = os.lstat(sig_out)
            if (
                key_stat.st_ino != 0
                and sig_stat.st_ino == key_stat.st_ino
                and sig_stat.st_dev == key_stat.st_dev
            ):
                raise KeyFileError(
                    "Signature output path cannot overwrite the private key file"
                )
        except OSError:
            pass

    manifest_bytes, _manifest_stat = _open_regular_file_bytes(
        manifest_resolved,
        label="manifest file",
        max_bytes=MAX_MANIFEST_FILE_BYTES,
        check_private_mode=False,
        safety_error=SignatureError,
    )

    signature = private_key.sign(manifest_bytes)
    _check_canonical_ed25519_signature(signature)

    sig_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=sig_out.parent,
            prefix=".tmp-koality-sig-",
            suffix=".sig",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(signature)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, sig_out)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return SignatureResult(
        manifest_path=manifest_resolved,
        signature_path=sig_out,
        algorithm=SIGNATURE_ALGORITHM_ED25519,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        signature_sha256=hashlib.sha256(signature).hexdigest(),
        signature_size=len(signature),
    )


def _verify_manifest_signature_with_bytes(
    root: str | Path,
    manifest_path: str | Path,
    public_key_path: str | Path | None = None,
    signature_path: str | Path | None = None,
    *,
    require_signature: bool = False,
) -> tuple[SignatureVerificationResult, bytes | None]:
    """Verify detached signature and return ``(result, authenticated_manifest_bytes)``.

    Returns ``(result, None)`` when unsigned; returns ``(result, manifest_bytes)``
    when verified so callers parse the exact authenticated byte sequence without
    re-reading the manifest from disk (preventing TOCTOU swaps).
    """
    _check_path_control_chars(manifest_path, label="manifest path")
    root_resolved = _validate_root(root)
    manifest_resolved = _resolve_manifest_for_signing(
        root_resolved, manifest_path, error_cls=SignatureVerificationError
    )
    if public_key_path is not None:
        _check_path_control_chars(public_key_path, label="public key path")
        _reject_drive_relative_path(public_key_path, label="public key path")
    pub_display = (
        _format_manifest_display_path(public_key_path)
        if public_key_path is not None
        else None
    )

    sig_fs_path, sig_display, explicit_sig = _resolve_signature_input_path(
        root_resolved, manifest_resolved, manifest_path, signature_path
    )
    sig_present = _path_entry_present(sig_fs_path)

    if not sig_present:
        if require_signature or explicit_sig or public_key_path is not None:
            raise SignatureMissingError(
                f"Detached signature file not found: {sig_display}"
            )
        return (
            SignatureVerificationResult(
                status=SIGNATURE_STATUS_UNSIGNED,
                algorithm=SIGNATURE_ALGORITHM_ED25519,
                signature_path=None,
                public_key_path=None,
                detail="No detached signature present (optional signing not used)",
            ),
            None,
        )

    if not explicit_sig:
        _check_exact_leaf_case(sig_fs_path, label="signature file")

    if public_key_path is None:
        raise SignatureVerificationError(
            f"Signature file {sig_display!r} is present but no --public-key was provided "
            "(failing closed)"
        )

    signature = read_signature_file(sig_fs_path)
    try:
        public_key = load_ed25519_public_key(public_key_path)
    except FileNotFoundError as exc:
        raise KeyFileError(f"Public key file not found: {pub_display}") from exc
    except OSError as exc:
        raise KeyFileError(
            f"Unable to read public key file {pub_display}: {exc}"
        ) from exc

    manifest_bytes, _manifest_stat = _open_regular_file_bytes(
        manifest_resolved,
        label="manifest file",
        max_bytes=MAX_MANIFEST_FILE_BYTES,
        check_private_mode=False,
        safety_error=SignatureVerificationError,
    )

    verify_signature_bytes(manifest_bytes, signature, public_key)
    return (
        SignatureVerificationResult(
            status=SIGNATURE_STATUS_VERIFIED,
            algorithm=SIGNATURE_ALGORITHM_ED25519,
            signature_path=sig_display,
            public_key_path=pub_display,
            detail="Detached Ed25519 signature verified over exact manifest bytes",
        ),
        manifest_bytes,
    )


def verify_manifest_signature(
    root: str | Path,
    manifest_path: str | Path,
    public_key_path: str | Path | None = None,
    signature_path: str | Path | None = None,
    *,
    require_signature: bool = False,
) -> SignatureVerificationResult:
    """Validate the detached Ed25519 signature over ``manifest_path``.

    Returns a :class:`SignatureVerificationResult` with ``status`` in:

    - ``"unsigned"``: no signature file present, and neither ``signature_path``,
      ``public_key_path``, nor ``require_signature`` was supplied.
    - ``"verified"``: valid canonical 64-byte Ed25519 signature verified over
      exact manifest bytes with the supplied Ed25519 public key.
    - Raises :class:`SignatureVerificationError` or :class:`KeyFileError` (fail
      closed, exit ``2``) if:
      - ``require_signature`` is True, ``signature_path`` is explicitly supplied,
        or ``public_key_path`` is supplied, and the signature file is missing;
      - a signature file is present (including a dangling symlink) and
        ``public_key_path`` is omitted;
      - the signature file is a symlink/junction/non-regular file, wrong length,
        unreadable, case-mismatched, or non-canonical (``S >= L``);
      - the public key file is missing, unsafe, malformed, small-order,
        non-canonical, or non-Ed25519; or
      - the signature does not match the exact manifest bytes or public key.
    """
    result, _manifest_bytes = _verify_manifest_signature_with_bytes(
        root,
        manifest_path,
        public_key_path=public_key_path,
        signature_path=signature_path,
        require_signature=require_signature,
    )
    return result
