"""CLI wrapper for SHA-256 manifest generation, packing, signing, and verification.

Supports the Slice 2 ``pack`` subcommand (byte-deterministic zip archive with
canonical schema v1 manifest), the Slice 3 ``verify`` subcommand
(multi-error JSON tamper report, GNU coreutils ``sha256sum`` interop, and
stable exit codes ``0/1/2/3``), and the Slice 4 ``sign`` subcommand
(detached RFC 8032 Ed25519 signature over exact manifest bytes) while
preserving Slice 0-1 flag-based invocation
(``--root``/``--manifest``/``--write``).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn, TextIO

from evidence_packager.packaging import (
    DEFAULT_COREUTILS_FILENAME,
    DEFAULT_MANIFEST_FILENAME,
    DEFAULT_NORMALIZATION,
    EXIT_INTEGRITY_FAILURE,
    EXIT_MALFORMED,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    LEGACY_MANIFEST_FILENAME,
    MANIFEST_FORMAT_COREUTILS,
    MANIFEST_FORMAT_JSON,
    MANIFEST_SCHEMA_VERSION_V0,
    MANIFEST_SCHEMA_VERSION_V1,
    MalformedManifestError,
    ManifestError,
    generate_coreutils_manifest,
    generate_manifest,
    pack_bundle,
    serialize_manifest,
    verify_bundle_report,
    verify_manifest,
)
from evidence_packager.signing import SignatureError, sign_manifest

DEFAULT_MANIFEST = DEFAULT_MANIFEST_FILENAME
DEFAULT_MANIFEST_V0 = LEGACY_MANIFEST_FILENAME
DEFAULT_COREUTILS = DEFAULT_COREUTILS_FILENAME


class _CliUsageError(Exception):
    """Raised on argparse errors so Slice 3 ``verify`` exits ``1``, not ``2``."""


class _VerifyArgumentParser(argparse.ArgumentParser):
    """ArgumentParser variant that maps usage errors to exit code ``1``."""

    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message)


def _write_utf8_lf(stream: TextIO, text: str) -> None:
    """Write UTF-8 text with LF endings, falling back when ``.buffer`` is absent."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        buffer.write(normalized.encode("utf-8"))
        buffer.flush()
    else:
        stream.write(normalized)
        stream.flush()


def _write_report_file(report_out: Path, report_text: str) -> None:
    """Write a JSON tamper report as raw UTF-8 LF bytes."""
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_bytes(report_text.encode("utf-8"))


def _run_verify_subcommand(argv: Sequence[str]) -> int:
    parser = _VerifyArgumentParser(
        prog="koality-evidence-packager verify",
        description=(
            "Verify every manifest entry and emit a machine-readable JSON tamper "
            "report (exit 0 verified, 1 usage/env error, 2 integrity failure, "
            "3 malformed manifest)."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        help="Bundle root directory (default: current directory).",
    )
    parser.add_argument(
        "--manifest",
        type=str,
        default=None,
        help=(
            "Manifest path relative to --root or absolute "
            f"(default: {DEFAULT_MANIFEST} for --format json, "
            f"{DEFAULT_COREUTILS} for --format coreutils)."
        ),
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=(MANIFEST_FORMAT_JSON, MANIFEST_FORMAT_COREUTILS),
        default=MANIFEST_FORMAT_JSON,
        help="Manifest format to verify (default: json).",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help=(
            "Optional file path to write the JSON tamper report as raw UTF-8 LF "
            "bytes. When omitted, the report JSON is written to stdout."
        ),
    )
    parser.add_argument(
        "--signature",
        type=str,
        default=None,
        help=(
            "Optional detached Ed25519 signature path (default: auto-check "
            "sibling '<manifest>.sig')."
        ),
    )
    parser.add_argument(
        "--public-key",
        type=str,
        default=None,
        help=(
            "Operator-supplied Ed25519 public key (SPKI PEM). Required when a "
            "signature file is present; passing --public-key also fails closed "
            "if the signature file is missing."
        ),
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed (exit 2) if no detached Ed25519 signature file is present.",
    )

    try:
        args = parser.parse_args(argv)
    except _CliUsageError as exc:
        _write_utf8_lf(sys.stderr, f"Usage error: {exc}\n")
        return EXIT_USAGE_ERROR

    manifest_arg = (
        args.manifest
        if args.manifest is not None
        else (
            DEFAULT_MANIFEST if args.fmt == MANIFEST_FORMAT_JSON else DEFAULT_COREUTILS
        )
    )

    try:
        report = verify_bundle_report(
            args.root,
            manifest_arg,
            fmt=args.fmt,
            signature_path=args.signature,
            public_key_path=args.public_key,
            require_signature=args.require_signature,
        )
    except MalformedManifestError as exc:
        _write_utf8_lf(sys.stderr, f"Malformed manifest error: {exc}\n")
        return EXIT_MALFORMED
    except (OSError, UnicodeError, ManifestError, ValueError) as exc:
        _write_utf8_lf(sys.stderr, f"SHA-256 manifest error: {exc}\n")
        return EXIT_USAGE_ERROR

    report_text = serialize_manifest(report)
    if args.report_out is not None:
        try:
            _write_report_file(args.report_out, report_text)
        except OSError as exc:
            _write_utf8_lf(
                sys.stderr, f"Unable to write tamper report {args.report_out}: {exc}\n"
            )
            return EXIT_USAGE_ERROR
    else:
        _write_utf8_lf(sys.stdout, report_text)

    if report["status"] == "verified":
        return EXIT_OK
    return EXIT_INTEGRITY_FAILURE


def _run_pack_subcommand(argv: Sequence[str]) -> int:
    parser = _VerifyArgumentParser(
        prog="koality-evidence-packager pack",
        description=(
            "Pack bundle files and a canonical schema v1 manifest into a "
            "byte-deterministic zip archive (fixed timestamp 1980-01-01, "
            "Unix create_system=3, normalized mode 0644, sorted POSIX order)."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        help="Bundle root directory (default: current directory).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output .zip archive path (must not reside inside --root).",
    )
    parser.add_argument(
        "--manifest",
        type=str,
        default=DEFAULT_MANIFEST,
        help=(
            "Relative POSIX manifest path inside the archive "
            f"(default: {DEFAULT_MANIFEST})."
        ),
    )
    parser.add_argument(
        "--normalization",
        type=str,
        default=DEFAULT_NORMALIZATION,
        help=(
            "Declared hash normalization mode for the archive manifest "
            f"(default: {DEFAULT_NORMALIZATION!r})."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help=(
            "Optional relative POSIX file paths to include. When omitted, "
            "--root is walked deterministically."
        ),
    )

    try:
        args = parser.parse_args(argv)
    except _CliUsageError as exc:
        _write_utf8_lf(sys.stderr, f"Usage error: {exc}\n")
        return EXIT_USAGE_ERROR

    try:
        result = pack_bundle(
            args.root,
            args.out,
            args.paths if args.paths else None,
            manifest_path=args.manifest,
            hash_normalization=args.normalization,
        )
    except (OSError, UnicodeError, ManifestError, ValueError, TypeError) as exc:
        _write_utf8_lf(sys.stderr, f"Pack error: {exc}\n")
        return EXIT_USAGE_ERROR

    _write_utf8_lf(
        sys.stdout,
        f"Packed {result.file_count} files (+ {result.manifest_path}) into "
        f"{result.archive_path} (sha256={result.archive_sha256}, "
        f"bytes={result.archive_size}, normalization={result.hash_normalization!r}).\n",
    )
    return EXIT_OK


def _run_sign_subcommand(argv: Sequence[str]) -> int:
    parser = _VerifyArgumentParser(
        prog="koality-evidence-packager sign",
        description=(
            "Produce a raw 64-byte detached Ed25519 signature (RFC 8032) over "
            "the exact bytes of a manifest file (exit 0 signed, 1 usage/env "
            "error, 2 key safety or cryptographic rejection)."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        help="Bundle root directory (default: current directory).",
    )
    parser.add_argument(
        "--manifest",
        type=str,
        default=DEFAULT_MANIFEST,
        help=(
            "Manifest path relative to --root or absolute "
            f"(default: {DEFAULT_MANIFEST})."
        ),
    )
    parser.add_argument(
        "--private-key",
        type=str,
        required=True,
        help=(
            "Path to operator-supplied unencrypted Ed25519 PKCS#8 PEM private "
            "key (must reside outside --root)."
        ),
    )
    parser.add_argument(
        "--signature",
        type=str,
        default=None,
        help=(
            "Optional detached signature output path "
            "(default: sibling '<manifest>.sig')."
        ),
    )

    try:
        args = parser.parse_args(argv)
    except _CliUsageError as exc:
        _write_utf8_lf(sys.stderr, f"Usage error: {exc}\n")
        return EXIT_USAGE_ERROR

    try:
        result = sign_manifest(
            args.root,
            args.manifest,
            args.private_key,
            signature_path=args.signature,
        )
    except SignatureError as exc:
        _write_utf8_lf(sys.stderr, f"Signing error: {exc}\n")
        return EXIT_INTEGRITY_FAILURE
    except (OSError, UnicodeError, ManifestError, ValueError, TypeError) as exc:
        _write_utf8_lf(sys.stderr, f"Signing error: {exc}\n")
        return EXIT_USAGE_ERROR

    _write_utf8_lf(
        sys.stdout,
        f"Signed {result.manifest_path.name} with {result.algorithm} "
        f"(manifest_sha256={result.manifest_sha256}, "
        f"sig_sha256={result.signature_sha256}, "
        f"bytes={result.signature_size}) -> {result.signature_path}.\n",
    )
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "verify":
        return _run_verify_subcommand(raw_argv[1:])
    if raw_argv and raw_argv[0] == "pack":
        return _run_pack_subcommand(raw_argv[1:])
    if raw_argv and raw_argv[0] == "sign":
        return _run_sign_subcommand(raw_argv[1:])

    parser = argparse.ArgumentParser(
        prog="koality-evidence-packager",
        description=(
            "Generate, pack, sign, or verify deterministic SHA-256 evidence bundles "
            "(Slices 0-4). Use 'pack' for deterministic zip archives, 'sign' for "
            "detached Ed25519 signatures, and 'verify' for multi-error tamper reports "
            "and exit codes 0/1/2/3."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        help="Bundle root directory (default: current directory).",
    )
    parser.add_argument(
        "--manifest",
        type=str,
        default=None,
        help=(
            "Manifest path relative to --root or absolute "
            f"(default: {DEFAULT_MANIFEST} for schema v1 / verify, "
            f"{DEFAULT_MANIFEST_V0} for --write --schema-version 0, "
            f"{DEFAULT_COREUTILS} for --write --format coreutils)."
        ),
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Generate and write the manifest from the provided relative paths.",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=(MANIFEST_FORMAT_JSON, MANIFEST_FORMAT_COREUTILS),
        default=MANIFEST_FORMAT_JSON,
        help="Manifest format when using --write (default: json).",
    )
    parser.add_argument(
        "--schema-version",
        type=int,
        choices=(MANIFEST_SCHEMA_VERSION_V0, MANIFEST_SCHEMA_VERSION_V1),
        default=None,
        help=(
            "Manifest schema version when using --write --format json (default: 1). "
            "Verification auto-detects schema v1 and Slice 0 legacy manifests."
        ),
    )
    parser.add_argument(
        "--normalization",
        type=str,
        default=DEFAULT_NORMALIZATION,
        help=(
            "Declared hash normalization mode when writing "
            f"(default: {DEFAULT_NORMALIZATION!r})."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Relative POSIX file paths to include when using --write.",
    )
    args = parser.parse_args(raw_argv)

    try:
        if args.write:
            if not args.paths:
                raise ValueError("--write requires at least one relative file path")

            if args.fmt == MANIFEST_FORMAT_COREUTILS:
                if args.schema_version is not None:
                    raise ValueError(
                        "--schema-version is only valid with --format json"
                    )
                manifest_arg = (
                    args.manifest if args.manifest is not None else DEFAULT_COREUTILS
                )
                content = generate_coreutils_manifest(
                    args.root,
                    args.paths,
                    hash_normalization=args.normalization,
                    manifest_path=manifest_arg,
                )
                line_count = len(content.splitlines())
                _write_utf8_lf(
                    sys.stdout,
                    f"Wrote {line_count} SHA-256 digests "
                    f"(format=coreutils, normalization={args.normalization!r}) "
                    f"to {manifest_arg}.\n",
                )
                return EXIT_OK

            schema_version = (
                MANIFEST_SCHEMA_VERSION_V1
                if args.schema_version is None
                else args.schema_version
            )
            manifest_arg = (
                args.manifest
                if args.manifest is not None
                else (
                    DEFAULT_MANIFEST
                    if schema_version == MANIFEST_SCHEMA_VERSION_V1
                    else DEFAULT_MANIFEST_V0
                )
            )
            manifest = generate_manifest(
                args.root,
                args.paths,
                hash_normalization=args.normalization,
                manifest_path=manifest_arg,
                manifest_version=schema_version,
            )
            _write_utf8_lf(
                sys.stdout,
                f"Wrote {len(manifest['files'])} SHA-256 digests "
                f"(schema=v{schema_version}, normalization={manifest['hash_normalization']!r}) "
                f"to {manifest_arg}.\n",
            )
            return EXIT_OK

        if args.fmt != MANIFEST_FORMAT_JSON:
            raise ValueError(
                "--format coreutils without --write requires the 'verify' subcommand"
            )
        if args.schema_version is not None:
            raise ValueError(
                "--schema-version is only valid with --write; "
                "verify auto-detects schema version"
            )
        if args.paths:
            raise ValueError("Positional file paths are only valid with --write")

        manifest_arg = args.manifest if args.manifest is not None else DEFAULT_MANIFEST
        result = verify_manifest(args.root, manifest_arg)
        _write_utf8_lf(
            sys.stdout,
            f"Verified {result.verified} files in {result.manifest_path.name} "
            f"(schema=v{result.manifest_version}, normalization={result.hash_normalization!r}).\n",
        )
        return EXIT_OK
    except SignatureError as exc:
        _write_utf8_lf(sys.stderr, f"Signature verification error: {exc}\n")
        return EXIT_INTEGRITY_FAILURE
    except (OSError, UnicodeError, ValueError) as exc:
        _write_utf8_lf(sys.stderr, f"SHA-256 manifest error: {exc}\n")
        return EXIT_USAGE_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
