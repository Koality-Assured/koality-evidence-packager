<div align="center">

![Koality Evidence Packager Banner](assets/koality-evidence-packager-banner.svg)

# Koality Evidence Packager

<p align="center">
  <img src="assets/koality-evidence-packager-logo.svg" alt="Koality Evidence Packager Logo" width="128" height="128" />
</p>

**Deterministic offline evidence bundles with SHA-256 manifest verification.**

[![CI](https://github.com/Koality-Assured/koality-evidence-packager/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-evidence-packager/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-evidence-packager)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0 & 1 (Manifest Library & Schema v1)

This repository implements **Slices 0 and 1** of `koality-evidence-packager`:

- **Reusable library module (`evidence_packager.packaging`)** extracted and hardened from the per-paper `verify_sha256_manifest.py` scripts in `Koality-Assured/koality-whitepapers`:
  - `generate_manifest_v1(root, paths, hash_normalization="none", manifest_path=None)`
  - `generate_manifest(root, paths, hash_normalization="none", manifest_path=None, manifest_version=0)`
  - `verify_manifest(root, manifest_path)`
  - `normalized_bytes(raw_bytes, normalization="none")`
  - `serialize_manifest(manifest)`
- **Bundle layout & Manifest Schema v1** ([`docs/MANIFEST.md`](docs/MANIFEST.md)): `bundle/` directory plus `bundle/evidence-manifest.json` containing `{manifest_version: 1, hash_algorithm: "SHA-256", hash_normalization, files: [{path, sha256, size}]}` with fixed key order, lexicographic POSIX path sorting, 2-space indent, LF line endings, and a single trailing newline.
- **Strict schema validation & versioning**: refuses unknown `manifest_version` values, unexpected extra keys (`additionalProperties: false`), invalid/negative/boolean `size` values, and `size` mismatches. `verify_manifest()` auto-detects Slice 0 legacy list-shaped manifests (`sha256-manifest.json`, no `manifest_version`, no `size`).
- **Explicit normalization modes**: raw bytes (`"none"`, alias `"raw"`) is the default so line-ending or encoding rewrites cannot pass silently; declared CRLF/CR-to-LF normalization (`"CRLF and CR line endings normalized to LF before hashing"`) is an explicit compatibility option for existing `koality-whitepapers` benchmark manifests.
- **Hardened path & case checks**: rejects absolute paths, `..` and `.` segments, Windows drives (`C:foo`, `C:/...`), UNC paths, backslashes, null bytes, empty/double slashes, colons/NTFS streams, trailing dots/spaces, reserved Windows device names, 8.3 short-name aliases, duplicate entries, self-references, symlinks/junctions escaping the bundle root, and case-only mismatches on disk (checked segment-by-segment on both Windows and Linux).
- **Strict RFC 8259 JSON parsing**: rejects UTF-8 BOM, `NaN`/`Infinity`/`-Infinity`, non-finite floats, lone UTF-16 surrogates, duplicate keys, excessive nesting (`MAX_JSON_DEPTH = 64`), and catches `RecursionError`.
- **Thin CLI wrapper (`koality-evidence-packager`)**: `--write` defaults to schema v1 (`evidence-manifest.json`), accepts `--schema-version 0` for Slice 0 compatibility (`sha256-manifest.json`), and auto-detects schema version on verify. Writes UTF-8 LF output with exit code `0` (verified/written) or `1` (error to stderr).
- **Zero network calls and zero LLM calls** anywhere in the package.

Capabilities planned for later slices (deterministic `pack` archives, multi-error tamper reports and GNU `sha256sum` interop, detached Ed25519 signing, and release packaging) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-evidence-packager.git
cd koality-evidence-packager
python -m pip install -e ".[dev]"
```

## Library Usage

```python
from evidence_packager import (
    NORMALIZATION_CRLF_TO_LF,
    generate_manifest,
    generate_manifest_v1,
    verify_manifest,
)

# Schema v1 with raw bytes ("none" default) and canonical path sorting
manifest = generate_manifest_v1(
    "./bundle",
    ["report.json", "logs/run.txt"],
    manifest_path="evidence-manifest.json",
)
result = verify_manifest("./bundle", "evidence-manifest.json")
print(f"Verified {result.verified} files (schema v{result.manifest_version})")

# Slice 0 compatibility: generate legacy list-shaped manifest (preserves order)
legacy = generate_manifest(
    "./benchmark",
    ["METHOD.md", "logs/output.txt"],
    hash_normalization=NORMALIZATION_CRLF_TO_LF,
    manifest_path="sha256-manifest.json",
)

# Auto-detects both schema v1 and Slice 0 legacy manifests
verify_manifest("./benchmark", "sha256-manifest.json")
```

## CLI Usage (Slices 0–1)

```bash
# Write a schema v1 manifest (evidence-manifest.json) using default raw-byte SHA-256
koality-evidence-packager --root ./bundle --write report.json logs/run.txt

# Verify a schema v1 manifest (or auto-detect a legacy Slice 0 manifest with --manifest)
koality-evidence-packager --root ./bundle
koality-evidence-packager --root ./benchmark --manifest sha256-manifest.json

# Write a Slice 0 compatibility manifest (sha256-manifest.json) with CRLF/CR -> LF normalization
koality-evidence-packager --root ./benchmark --write --schema-version 0 \
  --normalization "CRLF and CR line endings normalized to LF before hashing" \
  METHOD.md logs/output.txt
```

`python -m evidence_packager` accepts the exact same arguments.

### Exit Codes (Slices 0–1)

| Code | Meaning |
| --- | --- |
| `0` | Success (manifest written or all entries verified) |
| `1` | Any error (malformed manifest, unsupported version, extra keys, size/digest mismatch, missing file, path escape, case mismatch, or usage error) |

Slice 3 introduces the full `verify` exit-code contract (`0` verified, `1` usage/environment error, `2` integrity failure with tamper report, `3` malformed manifest).

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Extract and harden manifest library (`packaging.py`), thin CLI, synthetic unit tests | **Implemented** |
| Slice 1 | Bundle layout and manifest schema v1 ([`docs/MANIFEST.md`](docs/MANIFEST.md), `manifest_version`, `size`, golden test) | **Implemented** |
| Slice 2 | Canonical ordering and deterministic archive (`pack`) output | Planned (next) |
| Slice 3 | `verify` command with multi-entry tamper reports (`0/1/2/3`) and `--format coreutils` | Planned |
| Slice 4 | Optional detached Ed25519 signing (`sign` / signature verification) | Planned |
| Slice 5 | Docker image, PyInstaller single-file binary, and release compatibility suite | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
