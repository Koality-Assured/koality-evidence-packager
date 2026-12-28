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

## Status: Slice 0 (Manifest Library)

This repository implements **Slice 0** of `koality-evidence-packager`:

- **Reusable library module (`evidence_packager.packaging`)** extracted and hardened from the per-paper `verify_sha256_manifest.py` scripts in `Koality-Assured/koality-whitepapers`:
  - `generate_manifest(root, paths, hash_normalization="none", manifest_path=None)`
  - `verify_manifest(root, manifest_path)`
  - `normalized_bytes(raw_bytes, normalization="none")`
  - `serialize_manifest(manifest)`
- **Manifest format compatibility**: emits and verifies `{hash_algorithm, hash_normalization, files: [{path, sha256}]}` with 2-space indent, LF endings, and trailing newline, preserving caller-supplied path order.
- **Explicit normalization modes**: raw bytes (`"none"`, alias `"raw"`) is the default so line-ending or encoding rewrites cannot pass silently; declared CRLF/CR-to-LF normalization (`"CRLF and CR line endings normalized to LF before hashing"`) is an explicit compatibility option for existing `koality-whitepapers` benchmark manifests.
- **Hardened path & case checks**: rejects absolute paths, `..` and `.` segments, Windows drives (`C:foo`, `C:/...`), UNC paths, backslashes, null bytes, empty/double slashes, duplicate entries, self-references, symlinks/junctions escaping the bundle root, and case-only mismatches on disk (checked segment-by-segment on both Windows and Linux).
- **Strict RFC 8259 JSON parsing**: rejects UTF-8 BOM, `NaN`/`Infinity`/`-Infinity`, duplicate keys, excessive nesting (`MAX_JSON_DEPTH = 64`), and catches `RecursionError`.
- **Thin CLI wrapper (`koality-evidence-packager`)** for generating and verifying manifests with exit code `0` (verified/written) or `1` (error to stderr).
- **Zero network calls and zero LLM calls** anywhere in the package.

Capabilities planned for later slices (schema v1, canonical ordering and zip determinism, multi-error tamper reports and GNU `sha256sum` interop, detached Ed25519 signing, and release packaging) are **not implemented yet** — see [Roadmap](#roadmap) below.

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
    verify_manifest,
)

# Default: raw bytes ("none")
manifest = generate_manifest(
    "./evidence",
    ["report.json", "logs/run.txt"],
    manifest_path="sha256-manifest.json",
)
result = verify_manifest("./evidence", "sha256-manifest.json")
print(f"Verified {result.verified} files")

# Compatibility mode for koality-whitepapers benchmark manifests
verify_manifest("./benchmark", "sha256-manifest.json")
```

## CLI Usage (Slice 0)

```bash
# Write a manifest using default raw-byte SHA-256
koality-evidence-packager --root ./evidence --write report.json logs/run.txt

# Verify an existing manifest
koality-evidence-packager --root ./evidence --manifest sha256-manifest.json

# Write a compatibility manifest with declared CRLF/CR -> LF normalization
koality-evidence-packager --root ./benchmark --write \
  --normalization "CRLF and CR line endings normalized to LF before hashing" \
  METHOD.md logs/output.txt
```

`python -m evidence_packager` accepts the exact same arguments.

### Exit Codes (Slice 0)

| Code | Meaning |
| --- | --- |
| `0` | Success (manifest written or all entries verified) |
| `1` | Any error (malformed manifest, missing file, digest mismatch, path escape, case mismatch, or usage error) |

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
| Slice 1 | Bundle layout and manifest schema v1 (`docs/MANIFEST.md`, `manifest_version`, `size`) | Planned (next) |
| Slice 2 | Canonical ordering and deterministic archive (`pack`) output | Planned |
| Slice 3 | `verify` command with multi-entry tamper reports (`0/1/2/3`) and `--format coreutils` | Planned |
| Slice 4 | Optional detached Ed25519 signing (`sign` / signature verification) | Planned |
| Slice 5 | Docker image, PyInstaller single-file binary, and release compatibility suite | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
