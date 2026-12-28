"""Thin Slice 0 CLI wrapper for SHA-256 manifest generation and verification.

Full ``pack``, ``verify`` (multi-error tamper report and GNU ``sha256sum``
interop), and ``sign`` subcommands with exit codes ``0/1/2/3`` land in Slices
1-4.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from evidence_packager.packaging import (
    DEFAULT_NORMALIZATION,
    generate_manifest,
    verify_manifest,
)

DEFAULT_MANIFEST = "sha256-manifest.json"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="koality-evidence-packager",
        description="Generate or verify deterministic SHA-256 manifests (Slice 0).",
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
        help=f"Manifest path relative to --root or absolute (default: {DEFAULT_MANIFEST}).",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Generate and write the manifest from the provided relative paths.",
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
            manifest = generate_manifest(
                args.root,
                args.paths,
                hash_normalization=args.normalization,
                manifest_path=args.manifest,
            )
            print(
                f"Wrote {len(manifest['files'])} SHA-256 digests "
                f"(normalization={manifest['hash_normalization']!r}) to {args.manifest}."
            )
            return 0

        if args.paths:
            raise ValueError("Positional file paths are only valid with --write")

        result = verify_manifest(args.root, args.manifest)
        print(
            f"Verified {result.verified} files in {result.manifest_path.name} "
            f"(normalization={result.hash_normalization!r})."
        )
        return 0
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"SHA-256 manifest error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
