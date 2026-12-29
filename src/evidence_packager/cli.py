"""Thin CLI wrapper for SHA-256 manifest generation and verification (Slices 0-1).

Full ``pack``, ``verify`` (multi-error tamper report and GNU ``sha256sum``
interop), and ``sign`` subcommands with exit codes ``0/1/2/3`` land in Slices
2-4.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from evidence_packager.packaging import (
    DEFAULT_MANIFEST_FILENAME,
    DEFAULT_NORMALIZATION,
    LEGACY_MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION_V0,
    MANIFEST_SCHEMA_VERSION_V1,
    generate_manifest,
    verify_manifest,
)

DEFAULT_MANIFEST = DEFAULT_MANIFEST_FILENAME
DEFAULT_MANIFEST_V0 = LEGACY_MANIFEST_FILENAME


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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="koality-evidence-packager",
        description="Generate or verify deterministic SHA-256 manifests (Slices 0-1).",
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
            f"{DEFAULT_MANIFEST_V0} for --write --schema-version 0)."
        ),
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Generate and write the manifest from the provided relative paths.",
    )
    parser.add_argument(
        "--schema-version",
        type=int,
        choices=(MANIFEST_SCHEMA_VERSION_V0, MANIFEST_SCHEMA_VERSION_V1),
        default=None,
        help=(
            "Manifest schema version when using --write (default: 1). "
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
    args = parser.parse_args(argv)

    try:
        if args.write:
            if not args.paths:
                raise ValueError("--write requires at least one relative file path")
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
            return 0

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
        return 0
    except (OSError, UnicodeError, ValueError) as exc:
        _write_utf8_lf(sys.stderr, f"SHA-256 manifest error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
