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

## Status: Slices 0–4 Implemented

This repository implements **Slices 0, 1, 2, 3, and 4** of `koality-evidence-packager`, completing the end-to-end deterministic offline workflow (**bundle → canonical pack → manifest → optional Ed25519 sign → verify → tamper report**):

- **Reusable library module (`evidence_packager.packaging`)** extracted and hardened from the per-paper `verify_sha256_manifest.py` scripts in `Koality-Assured/koality-whitepapers`:
  - `generate_manifest_v1(root, paths, hash_normalization="none", manifest_path=None)`
  - `generate_manifest(root, paths, hash_normalization="none", manifest_path=None, manifest_version=0)`
  - `generate_coreutils_manifest(root, paths, hash_normalization="none", manifest_path=None)`
  - `walk_bundle_files(root, exclude=())`
  - `pack_bundle(root, out_path, paths=None, manifest_path="evidence-manifest.json", hash_normalization="none")`
  - `verify_packed_bundle(archive_path, manifest_path="evidence-manifest.json")`
  - `verify_manifest(root, manifest_path)`
  - `verify_bundle_report(root, manifest_path, fmt="json")`
  - `sign_manifest(root, manifest_path, private_key_path, signature_path=None)`
  - `verify_manifest_signature(root, manifest_path, public_key_path=None, signature_path=None, require_signature=False)`
  - `normalized_bytes(raw_bytes, normalization="none")`
  - `serialize_manifest(manifest)`
  - `escape_coreutils_filename` / `unescape_coreutils_filename` / `format_coreutils_line` / `parse_coreutils_manifest`
- **Bundle layout & Manifest Schema v1** ([`docs/MANIFEST.md`](docs/MANIFEST.md)): `bundle/` directory plus `bundle/evidence-manifest.json` containing `{manifest_version: 1, hash_algorithm: "SHA-256", hash_normalization, files: [{path, sha256, size}]}` with fixed key order, lexicographic POSIX path sorting, 2-space indent, LF line endings, and a single trailing newline.
- **Canonical ordering & deterministic zip `pack` (Slice 2)**: writes a freshly generated schema v1 manifest (`evidence-manifest.json` by default) and all evidence files into a byte-deterministic `.zip` archive in strict lexicographic POSIX path order with fixed timestamp `(1980, 1, 1, 0, 0, 0)`, `create_system = 3` (Unix), normalized mode `0o100644 << 16`, `ZIP_DEFLATED` level `9`, and zero extra fields/UID/GID/comments. Rejects symlinks, NTFS junctions, non-regular files, `--out` inside `--root`, and all traversal/reserved-name/ADS vectors. Includes `verify_packed_bundle()` for safe zip-slip-checked unpack + verify roundtrips.
- **Multi-failure `verify` subcommand & tamper reports (Slice 3)**: recomputes every entry without stopping at the first failure, collecting all `missing`, `mismatch` (with `size_mismatch` detail on schema v1), `unreadable`, `case_mismatch`, and `path_escape` failures sorted deterministically by `(path, kind)` into a fixed-key JSON report (`report_version: "1"`).
- **GNU coreutils `sha256sum` interop (`--format coreutils`)**: emits strictly raw-byte `<prefix><hex64> *<filename>` lines (rejecting CRLF→LF normalization so emitted digests always match POSIX `sha256sum -c` and `verify --format coreutils`) and parses both `*` and ` ` mode flags with leading `\` escaping for `\`, `\n`, and `\r`.
- **Strict schema validation & versioning**: refuses unknown `manifest_version` values, unexpected extra keys (`additionalProperties: false`), invalid/negative/boolean `size` values, invalid hex digests, and malformed coreutils lines with exit code `3`. Auto-detects Slice 0 legacy list-shaped manifests (`sha256-manifest.json`).
- **Explicit normalization modes**: raw bytes (`"none"`, alias `"raw"`) is the default so line-ending or encoding rewrites cannot pass silently; declared CRLF/CR-to-LF normalization (`"CRLF and CR line endings normalized to LF before hashing"`) is an explicit compatibility option for existing `koality-whitepapers` benchmark manifests.
- **Hardened path & case checks**: rejects absolute paths, `..` and `.` segments, Windows drives (`C:foo`, `C:/...`), UNC paths, backslashes, null bytes, empty/double slashes, colons/NTFS streams, trailing dots/spaces, reserved Windows device names, 8.3 short-name aliases, duplicate entries, self-references, symlinks/junctions escaping the bundle root (all symlinks/junctions during `pack`), and case-only mismatches on disk on both Windows and Linux.
- **Strict RFC 8259 JSON parsing**: rejects UTF-8 BOM, `NaN`/`Infinity`/`-Infinity`, non-finite floats, lone UTF-16 surrogates, duplicate keys, excessive nesting (`MAX_JSON_DEPTH = 64`), and catches `RecursionError`.
- **Zero network calls and zero LLM calls** anywhere in the package.
- **Optional detached Ed25519 signing (Slice 4, [`docs/SIGNING.md`](docs/SIGNING.md))**: `sign` writes a raw 64-byte RFC 8032 Ed25519 signature over exact manifest file bytes (default `<manifest>.sig`). Rejects private keys inside the bundle root, hardlinks, symlinks/junctions, group/world-readable POSIX permissions, oversized files, encrypted PKCS#8 keys without passphrase, and non-Ed25519 keys with exit code `2` (never leaking key bytes). `verify` validates signatures before parsing the manifest and fails closed (exit `2`) on tampering, wrong/missing public keys, corrupted/truncated/oversized/non-canonical (`S >= L`) signatures, or stripped signature files when `--public-key` or `--require-signature` is supplied.

Release packaging (Docker image and PyInstaller single-file binary) is **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-evidence-packager.git
cd koality-evidence-packager
python -m pip install -e ".[dev]"
```

## Quick Demo: Bundle → Manifest → Verify → Tamper Report

```bash
# 1. Create a synthetic bundle
mkdir -p ./bundle/logs
printf 'alpha\n' > ./bundle/report.txt
printf 'run ok\n' > ./bundle/logs/run.txt

# 2. Generate a canonical schema v1 manifest (evidence-manifest.json)
koality-evidence-packager --root ./bundle --write report.txt logs/run.txt

# 3. Verify intact bundle -> exit 0, JSON report status="verified"
koality-evidence-packager verify --root ./bundle

# 4. Tamper with a file and re-verify -> exit 2, full tamper report written
printf 'TAMPERED!\n' > ./bundle/report.txt
koality-evidence-packager verify --root ./bundle --report-out tamper-report.json
echo "exit=$?"   # 2
cat tamper-report.json
```

Example tamper report (`tamper-report.json`):

```json
{
  "report_version": "1",
  "manifest_path": "evidence-manifest.json",
  "manifest_version": 1,
  "status": "failed",
  "total_files": 2,
  "verified_count": 1,
  "failed_count": 1,
  "failures": [
    {
      "path": "report.txt",
      "kind": "mismatch",
      "expected_sha256": "b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060",
      "actual_sha256": "aae89746f718283c9acf17c1393d0ca16af98f3c14835dd6ac8ff4118ab5ae53",
      "expected_size": 6,
      "actual_size": 10,
      "detail": "SHA-256 mismatch and size_mismatch for report.txt: expected 6 bytes (b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060), got 10 bytes (aae89746f718283c9acf17c1393d0ca16af98f3c14835dd6ac8ff4118ab5ae53)"
    }
  ]
}
```

## CLI Usage

```bash
# Pack a directory deterministically into a byte-identical zip with schema v1 manifest
koality-evidence-packager pack --root ./bundle --out ./bundle.zip

# Pack explicit paths (sorted canonically regardless of argument order)
koality-evidence-packager pack --root ./bundle --out ./bundle.zip logs/run.txt report.json

# Write a schema v1 manifest (evidence-manifest.json) using default raw-byte SHA-256
koality-evidence-packager --root ./bundle --write report.json logs/run.txt

# Sign the manifest with an external Ed25519 PKCS#8 PEM private key (creates evidence-manifest.json.sig)
koality-evidence-packager sign --root ./bundle --private-key ./signing-keys/ed25519.key

# Verify a signed bundle (auto-discovers sibling .sig; fails closed exit 2 if stripped or tampered)
koality-evidence-packager verify --root ./bundle --public-key ./signing-keys/ed25519.pub --require-signature

# Verify with full multi-failure JSON tamper report and exit codes 0/1/2/3
koality-evidence-packager verify --root ./bundle
koality-evidence-packager verify --root ./bundle --report-out tamper-report.json

# Verify a Slice 0 legacy manifest (auto-detected)
koality-evidence-packager verify --root ./benchmark --manifest sha256-manifest.json

# Emit and verify GNU coreutils sha256sum-compatible manifests
koality-evidence-packager --root ./bundle --write --format coreutils report.json logs/run.txt
koality-evidence-packager verify --root ./bundle --format coreutils

# Write a Slice 0 compatibility manifest (sha256-manifest.json) with CRLF/CR -> LF normalization
koality-evidence-packager --root ./benchmark --write --schema-version 0 \
  --normalization "CRLF and CR line endings normalized to LF before hashing" \
  METHOD.md logs/output.txt

# Legacy Slice 0-1 verify mode (exit 0 verified / 1 any error) remains supported
koality-evidence-packager --root ./bundle
```

`python -m evidence_packager` accepts the exact same arguments.

### Exit Codes (`verify` / `sign` subcommands)

| Subcommand | Code | Meaning |
| --- | --- | --- |
| `verify` | `0` | All entries verified (and signature verified when present, or unsigned when none exists/requested) |
| `verify` | `1` | Usage or environment error (invalid CLI args, missing/unreadable manifest file outside manifest content) |
| `verify` | `2` | At least one integrity failure or detached Ed25519 signature/key failure (tamper report still written) |
| `verify` | `3` | Malformed manifest (JSON syntax error, schema violation, unknown `manifest_version`, invalid hex, malformed coreutils line) |
| `sign` | `0` | Detached 64-byte Ed25519 signature written atomically |
| `sign` | `1` | Usage or environment error (invalid CLI args, missing/unreadable manifest or key path, I/O error) |
| `sign` | `2` | Key safety or cryptographic rejection (key inside bundle, symlink/junction, open POSIX mode, non-Ed25519/encrypted/corrupt key) |

See [`docs/SIGNING.md`](docs/SIGNING.md) for key formats, OpenSSL key generation, trust model, and Windows ACL notes.

The legacy Slice 0–1 invocation without the `verify` subcommand preserves its original `0` (verified/written) / `1` (any error) contract.

## Library Usage

```python
from evidence_packager import (
    NORMALIZATION_CRLF_TO_LF,
    generate_coreutils_manifest,
    generate_manifest,
    generate_manifest_v1,
    pack_bundle,
    verify_bundle_report,
    verify_manifest,
    verify_packed_bundle,
)

# Deterministic zip archive with canonical schema v1 manifest
packed = pack_bundle("./bundle", "./bundle.zip")
roundtrip = verify_packed_bundle(packed.archive_path)
assert roundtrip["status"] == "verified"

# Schema v1 with raw bytes ("none" default) and canonical path sorting
generate_manifest_v1(
    "./bundle",
    ["report.json", "logs/run.txt"],
    manifest_path="evidence-manifest.json",
)

# Multi-failure tamper report (never stops on first failure)
report = verify_bundle_report("./bundle", "evidence-manifest.json")
assert report["status"] == "verified"

# GNU coreutils format emit & verify
generate_coreutils_manifest(
    "./bundle", ["report.json", "logs/run.txt"], manifest_path="SHA256SUMS"
)
cu_report = verify_bundle_report("./bundle", "SHA256SUMS", fmt="coreutils")

# Slice 0 compatibility: generate legacy list-shaped manifest (preserves order)
generate_manifest(
    "./benchmark",
    ["METHOD.md", "logs/output.txt"],
    hash_normalization=NORMALIZATION_CRLF_TO_LF,
    manifest_path="sha256-manifest.json",
)
verify_manifest("./benchmark", "sha256-manifest.json")
```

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
| Slice 2 | Canonical ordering and deterministic archive (`pack`) output | **Implemented** |
| Slice 3 | `verify` command with multi-entry tamper reports (`0/1/2/3`) and `--format coreutils` | **Implemented** |
| Slice 4 | Optional detached Ed25519 signing (`sign` / signature verification, [`docs/SIGNING.md`](docs/SIGNING.md)) | **Implemented** |
| Slice 5 | Docker image, PyInstaller single-file binary, and release compatibility suite | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
