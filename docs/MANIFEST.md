# Evidence Bundle Layout & Manifest Schema v1

This document specifies the deterministic bundle layout, **manifest schema v1**, canonical serialization rules, versioning policy, and Slice 0 legacy compatibility contract for `koality-evidence-packager`.

---

## Bundle Layout

An evidence bundle is a self-contained directory containing caller-supplied files plus a single manifest file at its root:

```text
bundle/
├── evidence-manifest.json
└── <caller-supplied relative files and subdirectories>
```

- `bundle/` holds all evidence artifacts (logs, configs, reports, binary captures) at relative paths below the bundle root.
- `bundle/evidence-manifest.json` is the canonical schema v1 manifest path.
- The manifest MUST NOT list itself in `files`.
- Symlinks and junctions that resolve outside `bundle/` are rejected during both generation and verification.
- No timestamps, hostnames, usernames, absolute paths, or runtime metadata are recorded in the manifest.

---

## Manifest Schema v1

Manifests MUST be valid strict RFC 8259 JSON encoded as **UTF-8 without BOM**. Duplicate object keys, `NaN`/`Infinity`/`-Infinity`, non-finite numbers, lone UTF-16 surrogates, and nesting deeper than `64` levels are rejected.

### Top-Level Object (`additionalProperties: false`)

The top-level object MUST contain **exactly** these four keys. Unexpected extra keys are rejected.

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `manifest_version` | integer | yes | Schema major version. MUST be strictly integer `1` (booleans, strings, floats, `0`, and any other integer are rejected). |
| `hash_algorithm` | string | yes | Digest algorithm identifier. MUST be `"SHA-256"` (FIPS 180-4). |
| `hash_normalization` | string | yes | Declared pre-hash byte normalization mode (see [Normalization Modes](#normalization-modes)). |
| `files` | array | yes | Non-empty array of file entry objects, sorted lexicographically by `path` when generated. |

### File Entry Object (`additionalProperties: false`)

Each item in `files` MUST contain **exactly** these three keys. Unexpected extra keys are rejected.

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `path` | string | yes | Normalized POSIX forward-slash relative path inside `bundle/` (see [Path Rules](#path-rules)). |
| `sha256` | string | yes | 64 lowercase hexadecimal characters (`[0-9a-f]{64}`) representing the SHA-256 digest of the hashed byte sequence. |
| `size` | integer | yes | Non-negative integer (`>= 0`, never boolean) giving the exact byte length of the **hashed byte sequence**. |

### `size` Semantics

`size` records `len(normalized_bytes(raw_bytes, hash_normalization))` — the exact byte count of the byte stream fed into SHA-256:

- Under raw mode (`"none"`, default, or alias `"raw"`): `size` equals the exact on-disk file size in bytes.
- Under explicit line-ending normalization (`"CRLF and CR line endings normalized to LF before hashing"`): `size` equals the byte length **after** converting `CRLF` and bare `CR` to `LF`, matching the exact digested byte stream so Windows and Linux checkouts agree on both `size` and `sha256`.

Verification rejects any entry whose computed `size` does not match the manifest value (in addition to constant-time SHA-256 comparison).

### Normalization Modes

| Value | Behavior | Default |
| --- | --- | --- |
| `"none"` | Raw bytes hashed unmodified; preserves CRLF/CR/LF and binary data byte-for-byte. | **yes** |
| `"raw"` | Alias for `"none"`; raw bytes hashed unmodified. | no |
| `"CRLF and CR line endings normalized to LF before hashing"` | Replaces `\r\n` with `\n`, then replaces bare `\r` with `\n` before hashing. Explicit compatibility option for `koality-whitepapers` manifests. | no |

Raw bytes (`"none"`) is the default because line-ending normalization can mask low-level tampering such as EOL rewrites or encoding changes.

### Path Rules

Both generation and verification enforce identical path validation rules on every `path`:

- Forward slashes (`/`) only; backslashes (`\`) are rejected.
- No leading `/` or absolute POSIX paths.
- No empty string, empty segments (`//`), or trailing slash (`/`).
- No `.` or `..` path traversal segments.
- No Windows drive prefixes (`C:foo`, `C:/...`), UNC paths, or colons (`:` / NTFS alternate data streams).
- No null bytes (`\x00`).
- No trailing `.` or space in any path segment.
- No reserved Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), with or without extensions or trailing spaces.
- No duplicate paths or case-only collisions between entries.
- Exact segment-by-segment canonical casing checked on disk on **both** Windows and Linux (case-only mismatches fail closed).
- Non-canonical filesystem aliases (such as Windows 8.3 short names absent from directory listings) are rejected.
- Every resolved entry must be a regular file strictly inside `bundle/` (symlinks/junctions escaping root and directories are rejected).

---

## Canonical Serialization

Schema v1 generators emit deterministic bytes using the following rules:

1. **Fixed top-level key order:** `manifest_version`, `hash_algorithm`, `hash_normalization`, `files`.
2. **Fixed entry key order:** `path`, `sha256`, `size`.
3. **Canonical entry ordering:** `files` sorted lexicographically by `path` using Unicode code-point order (locale-independent).
4. **JSON formatting:** 2-space indentation, standard `", "` / `": "` separators, `ensure_ascii=True` escaping (`json.dumps(manifest, indent=2)`), UTF-8 without BOM, LF (`\n`) line endings, and a single trailing LF.

Given identical file contents, relative paths, and `hash_normalization`, schema v1 output is byte-identical across runs and platforms.

### Example (`tests/golden/evidence_manifest_v1.json`)

For a synthetic fixture bundle containing `a/nested.bin` (`\x00\x01\x02\x03`), `empty.txt` (empty), `notes.txt` (`hello world\n`), and `z.json` (`{"ok": true}\n`):

```json
{
  "manifest_version": 1,
  "hash_algorithm": "SHA-256",
  "hash_normalization": "none",
  "files": [
    {
      "path": "a/nested.bin",
      "sha256": "054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8",
      "size": 4
    },
    {
      "path": "empty.txt",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size": 0
    },
    {
      "path": "notes.txt",
      "sha256": "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447",
      "size": 12
    },
    {
      "path": "z.json",
      "sha256": "55f66c2c5aeb275ff5b1ae26b321d5c0b8ceda8c034b19c2643e046d024919f3",
      "size": 13
    }
  ]
}
```

---

## Versioning Rule

1. Schema versions are positive integers starting at `1`.
2. Any **breaking change** — removing or renaming a field, changing a field type or semantic meaning, adding a required field, or modifying canonical serialization or hash semantics — requires bumping `manifest_version` to the next major integer (`2`, `3`, ...).
3. Schema v1 forbids unknown extra properties (`additionalProperties: false`). Silent extension under `manifest_version: 1` is not permitted.
4. Verifiers **fail closed** on any unknown `manifest_version` (including `0`, `2`, `"1"`, `true`, `1.0`, or `null`) rather than guessing how to interpret an unfamiliar schema.

---

## Slice 0 Legacy Compatibility (`koality-whitepapers`)

The `koality-whitepapers` AD/AD CS list-shaped manifests (`sha256-manifest.json`) predate `manifest_version` and `size`. They remain supported through explicit compatibility detection:

- **Detection rule:** if the top-level JSON object does **not** contain `manifest_version`, the verifier treats it as the Slice 0 legacy list shape.
- **Exact top-level keys:** `hash_algorithm`, `hash_normalization`, `files`.
- **Exact entry keys:** `path`, `sha256` (no `size`).
- **Ordering:** legacy generation (`generate_manifest(..., manifest_version=0)` or CLI `--write --schema-version 0`) preserves caller-supplied `path` order for byte-compatibility with existing manifests.
- **Verification:** `verify_manifest()` and the CLI verify Slice 0 manifests automatically without requiring any extra flag.
- **Explicit rejection:** a manifest that sets `"manifest_version": 0` is rejected as an unsupported version; the legacy format is identified solely by the absence of `manifest_version`.

Other legacy dict-shaped `koality-whitepapers` manifests (where `files` is a JSON object map rather than a list) are out of scope for Slice 1 and tracked under the Slice 5 backward-compatibility suite.

---

## Reference JSON Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Koality Evidence Manifest v1",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "manifest_version",
    "hash_algorithm",
    "hash_normalization",
    "files"
  ],
  "properties": {
    "manifest_version": { "type": "integer", "const": 1 },
    "hash_algorithm": { "const": "SHA-256" },
    "hash_normalization": {
      "enum": [
        "none",
        "raw",
        "CRLF and CR line endings normalized to LF before hashing"
      ]
    },
    "files": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["path", "sha256", "size"],
        "properties": {
          "path": { "type": "string", "minLength": 1 },
          "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
          "size": { "type": "integer", "minimum": 0 }
        }
      }
    }
  }
}
```

---

## Tamper Report Schema (`report_version: "1"`, Slice 3)

The `verify` subcommand (`koality-evidence-packager verify ...`) and `verify_bundle_report(root, manifest_path, fmt="json")` evaluate every entry without stopping on the first error and emit a deterministic JSON tamper report (2-space indent, fixed key order, LF line endings, single trailing LF, UTF-8):

| Top-Level Key | Type | Description |
| --- | --- | --- |
| `report_version` | string | Fixed `"1"`. |
| `manifest_path` | string | Manifest path as supplied (POSIX-normalized when passed as `Path`). |
| `manifest_version` | integer or string | `0` (Slice 0 legacy JSON), `1` (schema v1 JSON), or `"coreutils"`. |
| `status` | string | `"verified"` when `failed_count == 0`, otherwise `"failed"`. |
| `total_files` | integer | Total number of entries declared in the manifest. |
| `verified_count` | integer | Number of entries that passed all checks. |
| `failed_count` | integer | Number of entries in `failures`. |
| `failures` | array | Failure objects sorted lexicographically by `(path, kind)`. |

Each object in `failures` has fixed key order: `path`, `kind`, `expected_sha256`, `actual_sha256`, `expected_size`, `actual_size`, `detail`.

Failure `kind` values:

- `missing`: target file or parent directory does not exist on disk.
- `mismatch`: SHA-256 digest and/or schema v1 `size` differs from manifest (`detail` includes `size_mismatch` whenever `size` differs).
- `unreadable`: target is not a regular file, or `stat`/listing/read raised `OSError`.
- `case_mismatch`: on-disk segment differs only in letter case.
- `path_escape`: path violates traversal/separator/reserved-name/alias/symlink rules or references the manifest itself.

### Exit Codes (`verify` subcommand)

| Code | Meaning |
| --- | --- |
| `0` | All entries verified (and detached Ed25519 signature verified when present; report emitted). |
| `1` | Usage or environment error (invalid CLI args, unreadable/missing manifest file outside manifest content). |
| `2` | At least one integrity failure or detached Ed25519 signature/key failure (tamper report still written to `--report-out` or stdout). |
| `3` | Malformed manifest (JSON syntax error, schema violation, unknown `manifest_version`, invalid hex, malformed coreutils line). |

When a detached Ed25519 signature is present or requested (`--signature`, `--public-key`, or `--require-signature`), the report appends a `"signature"` object (`status`, `algorithm`, `signature_path`, `public_key_path`, `detail`) and verifies the signature over exact manifest bytes **before** parsing the manifest. See [`SIGNING.md`](SIGNING.md) for key formats, signature format, trust model, and `sign` exit codes.

---

## GNU Coreutils Interop (`--format coreutils`, Slice 3)

- Format per line: `<prefix><hex64> <mode><filename>\n` where `<hex64>` is 64 lowercase hex characters and `<mode>` is `*` (binary) or ` ` (text). Emission (`generate_coreutils_manifest` / `--write --format coreutils`) is strictly raw-byte SHA-256 with binary mode `*` to match POSIX `sha256sum -c`; non-raw `hash_normalization` modes (such as `CRLF and CR line endings normalized to LF before hashing`) are rejected.
- Filenames containing `\`, `\n`, or `\r` receive a leading `\` line prefix with `\` → `\\`, `\n` → `\n`, and `\r` → `\r` escaping per GNU coreutils `sha256sum`.
- Line-ending tolerance on parse: `parse_coreutils_manifest` strips a single trailing `\r` immediately before `\n` (accepting CRLF-terminated checksum files); any bare `\r` inside a line is rejected as malformed with exit `3`.
- Verification parses both `*` and ` ` mode flags, always hashes raw bytes (`"none"`), rejects malformed lines / bad hex / bad escapes / BOM / invalid UTF-8 / duplicates with exit `3`, and applies the same bundle path-safety rules (`path_escape` for backslashes, traversal, reserved names, etc.) with exit `2`.

---

## Deterministic Archive Format (`pack`, Slice 2)

The `pack` subcommand (`koality-evidence-packager pack --root <dir> --out <bundle.zip> [paths...]`) and `pack_bundle()` write a self-contained, byte-deterministic `.zip` archive containing all selected evidence files plus a freshly generated canonical schema v1 manifest (`evidence-manifest.json` by default, configurable with `--manifest`).

### Archive Layout

Archive entries sit at the zip root so unpacking directly into a directory produces the canonical `bundle/` layout:

```text
<bundle.zip>
├── <sorted evidence files at POSIX relative paths>
└── evidence-manifest.json   (sorted into the same lexicographic member list)
```

- When `[paths...]` is omitted, `walk_bundle_files()` performs a top-down `os.walk(followlinks=False)` with sorted `dirnames` and `filenames` in Unicode code-point order, excluding any pre-existing file at the target `manifest_path` so the canonical manifest is always regenerated.
- When `[paths...]` is provided explicitly, passing `manifest_path` is rejected as self-inclusion.
- `--out` MUST NOT resolve inside `--root`.

### Deterministic Zip Metadata

Every archive member (evidence files and manifest alike) is written with fixed metadata so identical inputs produce byte-identical `.zip` SHA-256 digests regardless of argument order, file modification times, umask, UID/GID, or operating system:

| Property | Fixed Value |
| --- | --- |
| Member ordering | Strict lexicographic Unicode code-point order over POSIX `/` relative paths |
| `date_time` | `(1980, 1, 1, 0, 0, 0)` |
| `create_system` | `3` (Unix) |
| `create_version` / `extract_version` | `20` |
| `external_attr` | `0o100644 << 16` (`S_IFREG \| 0o644`) |
| `internal_attr` / `reserved` / `flag_bits` / `volume` | `0` (`flag_bits` UTF-8 flag set automatically for non-ASCII names) |
| Compression method / level | `ZIP_DEFLATED`, level `9` |
| `extra` / member `comment` / archive `comment` | `b""` (empty; no UID/GID/timestamp extra fields) |

### Exit Codes (`pack` subcommand)

| Code | Meaning |
| --- | --- |
| `0` | Archive written successfully (summary line with SHA-256 and byte length emitted to stdout as UTF-8 LF). |
| `1` | Usage or environment error (invalid CLI args, missing/invalid root, empty explicit path list, `--out` inside `--root` or symlink/junction, invalid path, symlink/junction/non-regular file, I/O error). |

### Safety & Normalization Rules

- Symlinks, NTFS junctions / reparse points, and non-regular files (FIFOs, sockets, devices) are rejected during both directory walks and explicit path resolution.
- `os.walk` errors propagate immediately (`onerror` re-raises) so unreadable directories fail closed.
- All [Path Rules](#path-rules) (no absolute paths, `..`/`.` traversal, backslashes, Windows drives, ADS/colons, reserved names, trailing dots/spaces, duplicate paths, directory-prefix case collisions such as `Dir/x.txt` vs `dir/y.txt`, or file-vs-directory collisions such as `sub` vs `sub/child.txt`) are enforced before any archive is written.
- Directory entries ending in `/` and MS-DOS directory entries (`external_attr & 0x10` when POSIX `S_IFMT == 0`) are rejected during archive verification.
- Passing an explicit empty `paths=[]` list to `pack_bundle()` raises `ManifestError`; omit `paths` (`None`) to auto-walk `--root`.
- `--out` is checked against `--root` both lexically (`os.path.abspath`) and after resolution, and symlink/junction output paths are rejected.
- File hashing and zip writing stream in fixed 64 KiB chunks so large bundles do not load all file contents into memory.
- Raw file bytes are stored unmodified inside the archive. When `--normalization` is set to `CRLF and CR line endings normalized to LF before hashing`, only the manifest's `size` and `sha256` use the normalized byte stream; unpacking and verifying with `verify` recomputes digests under that declared mode.
- The archive is written to a sibling temp file and atomically moved into place with `os.replace()` only after all entries succeed.
- `verify_packed_bundle(archive_path, manifest_path="evidence-manifest.json", *, max_members=10_000, max_member_bytes=256 MiB, max_total_bytes=1 GiB)`:
  - Rejects duplicate, case-colliding, directory-prefix-colliding, file-vs-directory-colliding, unsafe, directory, MS-DOS directory, or non-regular/symlink archive members.
  - Enforces streaming decompression caps against actual decompressed byte counts (never trusting `ZipInfo.file_size`).
  - Parses and validates the manifest **before** extracting other members and rejects any unlisted extra archive member not declared in the manifest.
- **Cross-`zlib` determinism note:** `pack` fixes `ZIP_DEFLATED` level `9`, `create_system = 3`, timestamps, permissions, and empty extra fields/comments. Byte-for-byte archive identity across platforms holds when both hosts use matching `zlib` deflate output (verified in CI on `ubuntu-latest` and `windows-latest`). Major `zlib` implementation forks (e.g., zlib-ng vs stock zlib) can emit distinct valid deflate byte streams for identical input; the inner schema v1 `evidence-manifest.json` bytes remain identical regardless of `zlib` version.
