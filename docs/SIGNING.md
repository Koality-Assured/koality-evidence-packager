# Detached Ed25519 Signing & Verification (Slice 4)

`koality-evidence-packager` supports optional detached **RFC 8032 Ed25519** signatures over the **exact bytes** of a manifest file (`evidence-manifest.json`, legacy `sha256-manifest.json`, or coreutils `SHA256SUMS`).

---

## Signature Format

- **Algorithm:** Ed25519 (RFC 8032, deterministic signing — identical manifest bytes and key always produce identical signatures).
- **Encoding:** Raw detached **64-byte binary blob** (`R || S`, 32 bytes each, little-endian scalar `S`). No JSON envelope, base64 wrapper, or timestamp header is added at v1.
- **Input bytes:** The exact on-disk byte sequence of the manifest file. Manifests are **never** re-serialized, re-indented, or newline-normalized during signing or verification.
- **Canonical check:** Verifiers enforce `len(signature) == 64` and `0 <= S < L` (RFC 8032 §5.1.7) in addition to the OpenSSL/Ed25519 verifier in `cryptography`.
- **Default path:** `<manifest>.sig` sibling (for example, `evidence-manifest.json.sig` or `SHA256SUMS.sig`).

DSSE / in-toto attestation envelopes are deferred as a post-v1 interoperability path.

---

## Key File Formats

Keys are operator-supplied local files in standard OpenSSL PEM format. The tool never generates, stores, copies, or persists private keys inside an evidence bundle.

| Role | Format | PEM Header |
| --- | --- | --- |
| Signing (private key) | Unencrypted PKCS#8 PEM, strictly Ed25519 | `-----BEGIN PRIVATE KEY-----` |
| Verification (public key) | SubjectPublicKeyInfo PEM, strictly Ed25519 | `-----BEGIN PUBLIC KEY-----` |

Rejected key inputs (fail closed with exit code `2`, never printing key contents):

- Encrypted PKCS#8 private keys (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) without passphrase support.
- Non-Ed25519 algorithms (`RSA`, `ECDSA`, `Ed448`, `X25519`, `DSA`, `DH`).
- Public keys passed where a private key is expected, or vice versa.
- Multiple PEM blocks, leading/trailing garbage, UTF-8 BOM, null bytes, bare CR, or non-ASCII bytes.
- Oversized key files (`> 16 KiB`).
- Symlinks, NTFS junctions / reparse points, and non-regular files (directories, FIFOs, devices).

### Generating Keys with OpenSSL

Store the private key **outside** the bundle directory and restrict access:

```bash
# Generate an unencrypted Ed25519 PKCS#8 private key (outside ./bundle!)
openssl genpkey -algorithm ED25519 -out ./signing-keys/ed25519.key

# Extract the matching SubjectPublicKeyInfo public key for recipients
openssl pkey -in ./signing-keys/ed25519.key -pubout -out ./signing-keys/ed25519.pub

# POSIX: restrict private key permissions (required by `sign`)
chmod 600 ./signing-keys/ed25519.key
```

On **Windows (NTFS)**, Python's `os.fstat().st_mode` does not expose NTFS ACLs, so the POSIX `0o077` permission-bit check is skipped automatically on Windows. Restrict the key file with NTFS ACLs instead:

```powershell
icacls .\signing-keys\ed25519.key /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
```

---

## Trust Model

1. **Who signs:** The bundle producer signs the manifest using a local Ed25519 private key held outside the bundle directory.
2. **Public key distribution:** Recipients MUST obtain the producer's Ed25519 public key (`ed25519.pub`) through a trusted out-of-band channel (for example, a pinned repository release note, signed commit, or organizational key registry) — never blindly trust a public key shipped inside the same unverified bundle.
3. **What a signature proves:** Possession of the matching Ed25519 private key for those exact manifest bytes, transitively binding every file's SHA-256 digest (and schema v1 `size`).
4. **Optional signing vs. fail-closed verification:** Signing is optional; an unsigned bundle with no `.sig` file and no signature flags verifies normally under Slice 3 rules. Once a signature exists or verification asks for one, the verifier **fails closed** (exit `2`) on any missing, invalid, or mismatched signature/key.

---

## CLI Usage

```bash
# Sign evidence-manifest.json -> sibling evidence-manifest.json.sig
koality-evidence-packager sign \
  --root ./bundle \
  --private-key ./signing-keys/ed25519.key

# Sign an alternate manifest to an explicit output path
koality-evidence-packager sign \
  --root ./bundle \
  --manifest SHA256SUMS \
  --private-key ./signing-keys/ed25519.key \
  --signature ./sigs/SHA256SUMS.sig

# Verify a signed bundle (auto-discovers sibling evidence-manifest.json.sig)
koality-evidence-packager verify \
  --root ./bundle \
  --public-key ./signing-keys/ed25519.pub

# Require a signature even if someone stripped evidence-manifest.json.sig
koality-evidence-packager verify \
  --root ./bundle \
  --public-key ./signing-keys/ed25519.pub \
  --require-signature

# Verify with an explicit detached signature path
koality-evidence-packager verify \
  --root ./bundle \
  --manifest SHA256SUMS \
  --format coreutils \
  --signature ./sigs/SHA256SUMS.sig \
  --public-key ./signing-keys/ed25519.pub
```

### Verification Matrix (`verify` subcommand)

| Signature file | `--public-key` | `--require-signature` | Explicit `--signature` | Outcome |
| --- | --- | --- | --- | --- |
| Absent | Absent | No | No | Unsigned bundle; verify manifest entries only (Slice 3 report, no `signature` object). Exit `0` / `2` / `3`. |
| Absent | Present | No / Yes | No | Fail closed (prevents signature-stripping downgrade). `signature.status="missing"`, exit `2`. |
| Absent | Absent | Yes | No | Fail closed. `signature.status="missing"`, exit `2`. |
| Absent | Absent / Present | No / Yes | Yes | Fail closed. `signature.status="missing"`, exit `2`. |
| Present (incl. dangling symlink) | Absent | No / Yes | No / Yes | Fail closed. `signature.status="failed"`, exit `2`. |
| Present | Invalid / wrong key / bad sig / modified manifest | No / Yes | No / Yes | Fail closed **before parsing manifest**. `signature.status="failed"`, exit `2`. |
| Present | Valid key + valid sig | No / Yes | No / Yes | `signature.status="verified"`; proceed to parse and verify all manifest entries. Exit `0` / `2` / `3`. |

---

## Exit Codes

### `sign` subcommand

| Code | Meaning |
| --- | --- |
| `0` | Detached 64-byte Ed25519 signature written atomically (summary line emitted to stdout as UTF-8 LF). |
| `1` | Usage or environment error (invalid CLI args, missing/unreadable manifest or key path, control chars in paths, I/O error). |
| `2` | Key safety or cryptographic rejection (private key inside bundle or hardlinked inside bundle, symlink/junction/non-regular file, group/world-readable POSIX permissions, oversized file, encrypted key without passphrase, non-Ed25519 key, corrupt PEM, output colliding with key or manifest). |

### `verify` subcommand (with Slice 4)

| Code | Meaning |
| --- | --- |
| `0` | All manifest entries verified, and signature verified (or unsigned when no signature exists and none was requested). |
| `1` | Usage or environment error (invalid CLI args, missing/unreadable manifest file, report write error). |
| `2` | Integrity failure **or** signature/key failure (JSON tamper report still written to stdout or `--report-out`). |
| `3` | Malformed manifest (invalid JSON, schema violation, unknown `manifest_version`, invalid hex, malformed coreutils line). |

---

## Library API

```python
from evidence_packager import (
    sign_manifest,
    verify_bundle_report,
    verify_manifest_signature,
)

# Sign exact bytes of evidence-manifest.json -> evidence-manifest.json.sig
sig_result = sign_manifest(
    "./bundle", "evidence-manifest.json", "./signing-keys/ed25519.key"
)

# Verify signature alone (raises SignatureError / KeyFileError on failure)
sig_check = verify_manifest_signature(
    "./bundle",
    "evidence-manifest.json",
    public_key_path="./signing-keys/ed25519.pub",
)

# Full bundle verification with signature checked before manifest parsing
report = verify_bundle_report(
    "./bundle",
    "evidence-manifest.json",
    public_key_path="./signing-keys/ed25519.pub",
    require_signature=True,
)
assert report["status"] == "verified"
assert report["signature"]["status"] == "verified"
```
