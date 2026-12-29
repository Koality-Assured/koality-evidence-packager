"""Comprehensive tests for Slice 4 detached Ed25519 signing and verification.

All keys are generated dynamically in-memory or loaded from official RFC 8032
Section 7.1 public hex test vectors — zero raw PEM private keys are committed
to this repository.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evidence_packager import (
    DEFAULT_COREUTILS_FILENAME,
    DEFAULT_MANIFEST_FILENAME,
    ED25519_SIGNATURE_LENGTH,
    EXIT_INTEGRITY_FAILURE,
    EXIT_MALFORMED,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    LEGACY_MANIFEST_FILENAME,
    MANIFEST_FORMAT_COREUTILS,
    MANIFEST_SCHEMA_VERSION_V0,
    MAX_KEY_FILE_BYTES,
    NORMALIZATION_CRLF_TO_LF,
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_STATUS_FAILED,
    SIGNATURE_STATUS_MISSING,
    SIGNATURE_STATUS_UNSIGNED,
    SIGNATURE_STATUS_VERIFIED,
    KeyFileError,
    SignatureError,
    SignatureMissingError,
    SignatureVerificationError,
    default_signature_path,
    generate_coreutils_manifest,
    generate_manifest,
    generate_manifest_v1,
    load_ed25519_private_key,
    load_ed25519_public_key,
    sign_manifest,
    verify_bundle_report,
    verify_manifest,
    verify_manifest_signature,
    verify_signature_bytes,
)
from evidence_packager.cli import main as cli_main

_ED25519_ORDER_L = 2**252 + 27742317777372353535851937790883648493

# Official RFC 8032 Section 7.1 test vectors (raw hex only).
_RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def _write_bytes(path: Path, data: bytes, mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mode is not None and os.name == "posix":
        os.chmod(path, mode)
    return path


def _make_ed25519_keypair(key_dir: Path, prefix: str = "ed25519") -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = _write_bytes(key_dir / f"{prefix}.key", priv_pem, mode=0o600)
    pub_path = _write_bytes(key_dir / f"{prefix}.pub", pub_pem, mode=0o644)
    return priv_path, pub_path


def _make_bundle(bundle_dir: Path) -> Path:
    _write_bytes(bundle_dir / "alpha.txt", b"alpha\n")
    _write_bytes(bundle_dir / "sub" / "data.bin", b"\x00\x01\x02\x03")
    generate_manifest_v1(
        bundle_dir,
        ["alpha.txt", "sub/data.bin"],
        manifest_path=DEFAULT_MANIFEST_FILENAME,
    )
    return bundle_dir / DEFAULT_MANIFEST_FILENAME


class TestRFC8032VectorsAndRoundtrip:
    @pytest.mark.parametrize("sk_hex,pk_hex,msg_hex,sig_hex", _RFC8032_VECTORS)
    def test_rfc8032_test_vectors_match_and_verify(
        self,
        tmp_path: Path,
        sk_hex: str,
        pk_hex: str,
        msg_hex: str,
        sig_hex: str,
    ) -> None:
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
        pk = sk.public_key()
        assert (
            pk.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex()
            == pk_hex
        )
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)
        assert sk.sign(msg) == expected_sig
        verify_signature_bytes(msg, expected_sig, pk)

        # Roundtrip through file-based sign_manifest + verify_manifest_signature.
        bundle = tmp_path / "bundle"
        manifest = _write_bytes(bundle / DEFAULT_MANIFEST_FILENAME, msg)
        keys = tmp_path / "keys"
        priv_path = _write_bytes(
            keys / "vec.key",
            sk.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            mode=0o600,
        )
        pub_path = _write_bytes(
            keys / "vec.pub",
            pk.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
        result = sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)
        assert result.signature_size == ED25519_SIGNATURE_LENGTH
        assert result.signature_path.read_bytes() == expected_sig
        assert result.manifest_sha256 == hashlib.sha256(msg).hexdigest()
        assert result.signature_sha256 == hashlib.sha256(expected_sig).hexdigest()
        assert manifest.read_bytes() == msg

        check = verify_manifest_signature(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
        )
        assert check.status == SIGNATURE_STATUS_VERIFIED

    def test_sign_verify_roundtrip_deterministic_cli_and_library(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        manifest = _make_bundle(bundle)
        manifest_before = manifest.read_bytes()
        priv_path, pub_path = _make_ed25519_keypair(keys)

        rc = cli_main(
            [
                "sign",
                "--root",
                str(bundle),
                "--private-key",
                str(priv_path),
            ]
        )
        assert rc == EXIT_OK
        out = capsys.readouterr().out
        assert "\r" not in out
        assert "Ed25519" in out
        assert priv_path.read_bytes().decode("ascii").splitlines()[1] not in out

        sig_path = bundle / default_signature_path(DEFAULT_MANIFEST_FILENAME)
        sig_first = sig_path.read_bytes()
        assert len(sig_first) == ED25519_SIGNATURE_LENGTH
        assert manifest.read_bytes() == manifest_before

        # Ed25519 is deterministic: signing again yields identical bytes.
        res_second = sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)
        assert res_second.signature_path.read_bytes() == sig_first

        # Private key must never have been copied into the bundle directory.
        for item in bundle.rglob("*"):
            if item.is_file():
                assert item.read_bytes() != priv_path.read_bytes()

        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--public-key",
                str(pub_path),
                "--require-signature",
            ]
        )
        assert rc == EXIT_OK
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "verified"
        assert report["signature"] == {
            "status": SIGNATURE_STATUS_VERIFIED,
            "algorithm": SIGNATURE_ALGORITHM_ED25519,
            "signature_path": "evidence-manifest.json.sig",
            "public_key_path": str(pub_path),
            "detail": "Detached Ed25519 signature verified over exact manifest bytes",
        }

        # Legacy verify_manifest also succeeds with matching public key.
        legacy_res = verify_manifest(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
        )
        assert legacy_res.verified == 2

    def test_sign_verify_explicit_signature_and_legacy_and_coreutils_manifests(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _write_bytes(bundle / "doc.txt", b"hello\r\nworld\r\n")
        priv_path, pub_path = _make_ed25519_keypair(keys)

        # Slice 0 legacy manifest
        generate_manifest(
            bundle,
            ["doc.txt"],
            hash_normalization=NORMALIZATION_CRLF_TO_LF,
            manifest_path=LEGACY_MANIFEST_FILENAME,
            manifest_version=MANIFEST_SCHEMA_VERSION_V0,
        )
        v0_sig = tmp_path / "sigs" / "v0.sig"
        rc = cli_main(
            [
                "sign",
                "--root",
                str(bundle),
                "--manifest",
                LEGACY_MANIFEST_FILENAME,
                "--private-key",
                str(priv_path),
                "--signature",
                str(v0_sig),
            ]
        )
        assert rc == EXIT_OK
        capsys.readouterr()

        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--manifest",
                LEGACY_MANIFEST_FILENAME,
                "--signature",
                str(v0_sig),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_OK
        assert json.loads(capsys.readouterr().out)["signature"]["status"] == "verified"

        # GNU coreutils manifest
        generate_coreutils_manifest(
            bundle, ["doc.txt"], manifest_path=DEFAULT_COREUTILS_FILENAME
        )
        sign_manifest(bundle, DEFAULT_COREUTILS_FILENAME, priv_path)
        cu_report = verify_bundle_report(
            bundle,
            DEFAULT_COREUTILS_FILENAME,
            fmt=MANIFEST_FORMAT_COREUTILS,
            public_key_path=pub_path,
        )
        assert cu_report["status"] == "verified"
        assert cu_report["signature"]["status"] == SIGNATURE_STATUS_VERIFIED

    def test_unsigned_bundle_omits_signature_key_for_slice3_parity(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _make_bundle(bundle)
        report = verify_bundle_report(bundle, DEFAULT_MANIFEST_FILENAME)
        assert report["status"] == "verified"
        assert "signature" not in report
        assert list(report.keys()) == [
            "report_version",
            "manifest_path",
            "manifest_version",
            "status",
            "total_files",
            "verified_count",
            "failed_count",
            "failures",
        ]
        unsigned = verify_manifest_signature(bundle, DEFAULT_MANIFEST_FILENAME)
        assert unsigned.status == SIGNATURE_STATUS_UNSIGNED


class TestSignatureTamperAndFailClosed:
    def test_manifest_modified_valid_json_fails_exit_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        manifest = _make_bundle(bundle)
        priv_path, pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        # Even a single whitespace byte change must fail closed with exit 2.
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED

    def test_manifest_modified_invalid_json_exits_2_not_3(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        manifest = _make_bundle(bundle)
        priv_path, pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        manifest.write_bytes(manifest.read_bytes() + b"X")
        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["manifest_version"] is None
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED

    def test_manifest_crlf_rewrite_fails_signature_exit_2(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        manifest = _make_bundle(bundle)
        priv_path, pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        manifest.write_bytes(manifest.read_bytes().replace(b"\n", b"\r\n"))
        report = verify_bundle_report(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
        )
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED

    def test_valid_sig_but_tampered_file_reports_verified_sig_and_file_mismatch(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv_path, pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        (bundle / "alpha.txt").write_bytes(b"ALPHA\n")
        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_VERIFIED
        assert report["failed_count"] == 1
        assert report["failures"][0]["path"] == "alpha.txt"

    def test_valid_sig_over_malformed_manifest_still_exits_3(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _write_bytes(bundle / DEFAULT_MANIFEST_FILENAME, b"{not valid json\n")
        priv_path, pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_MALFORMED
        assert "Malformed manifest error" in capsys.readouterr().err

    def test_wrong_public_key_fails_closed_exit_2(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv_a, _pub_a = _make_ed25519_keypair(keys, prefix="a")
        _priv_b, pub_b = _make_ed25519_keypair(keys, prefix="b")
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_a)

        report = verify_bundle_report(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_b
        )
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED

    def test_corrupted_truncated_oversized_and_non_canonical_signatures_rejected(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv_path, pub_path = _make_ed25519_keypair(keys)
        res = sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)
        valid_sig = res.signature_path.read_bytes()

        # 1-bit flip
        flipped = bytearray(valid_sig)
        flipped[0] ^= 0x01
        res.signature_path.write_bytes(bytes(flipped))
        assert (
            verify_bundle_report(
                bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
            )["signature"]["status"]
            == SIGNATURE_STATUS_FAILED
        )

        # Truncated / empty / oversized
        for bad_len_sig in (
            b"",
            valid_sig[:32],
            valid_sig[:63],
            valid_sig + b"\x00",
            b"A" * 100_000,
        ):
            res.signature_path.write_bytes(bad_len_sig)
            rep = verify_bundle_report(
                bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
            )
            assert rep["status"] == "failed"
            assert rep["signature"]["status"] == SIGNATURE_STATUS_FAILED

        # Non-canonical S >= L (use RFC 8032 vector 1 where S + L < 2**256)
        vec_sig = bytes.fromhex(_RFC8032_VECTORS[0][3])
        s_val = int.from_bytes(vec_sig[32:], "little")
        assert s_val + _ED25519_ORDER_L < 2**256
        non_canon = vec_sig[:32] + (s_val + _ED25519_ORDER_L).to_bytes(32, "little")
        res.signature_path.write_bytes(non_canon)
        rep = verify_bundle_report(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_path
        )
        assert rep["status"] == "failed"
        assert rep["signature"]["status"] == SIGNATURE_STATUS_FAILED
        assert "Non-canonical" in rep["signature"]["detail"]

    def test_missing_public_key_when_signature_present_fails_closed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv_path, _pub_path = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

        rc = cli_main(["verify", "--root", str(bundle)])
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED
        assert "--public-key" in report["signature"]["detail"]

        # Legacy verify_manifest also fails closed.
        with pytest.raises(SignatureVerificationError):
            verify_manifest(bundle, DEFAULT_MANIFEST_FILENAME)

    def test_missing_signature_fails_closed_when_required_or_key_or_explicit_sig_given(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        _priv_path, pub_path = _make_ed25519_keypair(keys)

        # --require-signature without .sig
        rc = cli_main(["verify", "--root", str(bundle), "--require-signature"])
        assert rc == EXIT_INTEGRITY_FAILURE
        rep = json.loads(capsys.readouterr().out)
        assert rep["signature"]["status"] == SIGNATURE_STATUS_MISSING

        # --public-key without .sig (prevents signature stripping)
        rc = cli_main(["verify", "--root", str(bundle), "--public-key", str(pub_path)])
        assert rc == EXIT_INTEGRITY_FAILURE
        rep = json.loads(capsys.readouterr().out)
        assert rep["signature"]["status"] == SIGNATURE_STATUS_MISSING

        # explicit --signature pointing to missing file
        rc = cli_main(
            [
                "verify",
                "--root",
                str(bundle),
                "--signature",
                str(tmp_path / "nonexistent.sig"),
                "--public-key",
                str(pub_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        rep = json.loads(capsys.readouterr().out)
        assert rep["signature"]["status"] == SIGNATURE_STATUS_MISSING

        with pytest.raises(SignatureMissingError):
            verify_manifest_signature(
                bundle, DEFAULT_MANIFEST_FILENAME, require_signature=True
            )

    def test_relative_signature_traversal_fails_closed_exit_2(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        _priv_path, pub_path = _make_ed25519_keypair(keys)

        report = verify_bundle_report(
            bundle,
            DEFAULT_MANIFEST_FILENAME,
            signature_path="../outside.sig",
            public_key_path=pub_path,
        )
        assert report["status"] == "failed"
        assert report["signature"]["status"] == SIGNATURE_STATUS_FAILED
        assert "Unsafe signature path" in report["signature"]["detail"]


class TestKeySafetyAndHardening:
    def test_refuses_private_key_inside_bundle_root(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        _make_bundle(bundle)
        priv_inside, _pub = _make_ed25519_keypair(bundle / "nested", prefix="secret")

        rc = cli_main(
            [
                "sign",
                "--root",
                str(bundle),
                "--private-key",
                str(priv_inside),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        assert "inside the bundle directory" in capsys.readouterr().err
        assert not (bundle / "evidence-manifest.json.sig").exists()

    def test_refuses_private_key_hardlinked_inside_bundle_root(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv_path, _pub = _make_ed25519_keypair(keys)
        hardlink = bundle / "leaked.key"
        try:
            os.link(priv_path, hardlink)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Hardlinks not supported here: {exc}")

        with pytest.raises(KeyFileError, match="hardlinked inside the bundle"):
            sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, priv_path)

    def test_refuses_non_ed25519_keys_and_swapped_key_roles(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        ed_priv, ed_pub = _make_ed25519_keypair(keys)
        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, ed_priv)

        non_ed_keys = [
            ("rsa", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            ("ecdsa", ec.generate_private_key(ec.SECP256R1())),
            ("ed448", ed448.Ed448PrivateKey.generate()),
            ("x25519", x25519.X25519PrivateKey.generate()),
        ]
        for name, key in non_ed_keys:
            priv_pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            pub_pem = key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            priv_file = _write_bytes(keys / f"{name}.key", priv_pem, mode=0o600)
            pub_file = _write_bytes(keys / f"{name}.pub", pub_pem, mode=0o644)

            rc = cli_main(
                [
                    "sign",
                    "--root",
                    str(bundle),
                    "--private-key",
                    str(priv_file),
                ]
            )
            assert rc == EXIT_INTEGRITY_FAILURE, (
                f"Expected exit 2 for {name} private key"
            )
            err = capsys.readouterr().err
            assert "only Ed25519" in err

            rep = verify_bundle_report(
                bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=pub_file
            )
            assert rep["status"] == "failed"
            assert rep["signature"]["status"] == SIGNATURE_STATUS_FAILED
            assert "only Ed25519" in rep["signature"]["detail"]

        # Public key passed as private key (0o600 so we hit the PEM-role check on POSIX)
        ed_pub_600 = _write_bytes(
            keys / "ed_pub_600.key", ed_pub.read_bytes(), mode=0o600
        )
        with pytest.raises(KeyFileError, match="got a public key"):
            load_ed25519_private_key(ed_pub_600)

        # Private key passed as public key
        with pytest.raises(KeyFileError, match="got a private key"):
            load_ed25519_public_key(ed_priv)

    def test_refuses_encrypted_private_key_without_leaking_material(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        priv = Ed25519PrivateKey.generate()
        enc_pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"synthetic-test-pass"),
        )
        enc_path = _write_bytes(keys / "enc.key", enc_pem, mode=0o600)
        rc = cli_main(
            [
                "sign",
                "--root",
                str(bundle),
                "--private-key",
                str(enc_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        err = capsys.readouterr().err
        assert "Encrypted" in err
        secret_line = enc_pem.decode("ascii").splitlines()[1]
        assert secret_line not in err

    def test_refuses_malformed_pem_and_oversized_key_files(
        self, tmp_path: Path
    ) -> None:
        keys = tmp_path / "keys"
        ed_priv, ed_pub = _make_ed25519_keypair(keys)
        valid_priv_pem = ed_priv.read_bytes()
        valid_pub_pem = ed_pub.read_bytes()

        bad_priv_payloads = [
            b"",
            b"not a pem key\n",
            b"\xef\xbb\xbf" + valid_priv_pem,
            valid_priv_pem + b"\x00",
            valid_priv_pem.replace(b"\n", b"\r"),
            valid_priv_pem + valid_priv_pem,
            valid_priv_pem + b"trailing garbage\n",
            b"A" * (MAX_KEY_FILE_BYTES + 1),
        ]
        for idx, data in enumerate(bad_priv_payloads):
            p = _write_bytes(keys / f"bad_priv_{idx}.key", data, mode=0o600)
            with pytest.raises(KeyFileError) as exc_info:
                load_ed25519_private_key(p)
            # Ensure no raw base64 line from a valid key is ever echoed in error text.
            b64_line = valid_priv_pem.decode("ascii").splitlines()[1]
            assert b64_line not in str(exc_info.value)

        bad_pub_payloads = [
            b"",
            b"\xef\xbb\xbf" + valid_pub_pem,
            valid_pub_pem + valid_pub_pem,
            b"B" * (MAX_KEY_FILE_BYTES + 1),
        ]
        for idx, data in enumerate(bad_pub_payloads):
            p = _write_bytes(keys / f"bad_pub_{idx}.pub", data, mode=0o644)
            with pytest.raises(KeyFileError):
                load_ed25519_public_key(p)

    def test_posix_rejects_world_or_group_readable_private_key(
        self, tmp_path: Path
    ) -> None:
        if os.name != "posix":
            pytest.skip("POSIX permission-bit check is skipped on Windows (NTFS ACLs)")
        keys = tmp_path / "keys"
        ed_priv, _ed_pub = _make_ed25519_keypair(keys)
        for bad_mode in (0o640, 0o644, 0o666):
            os.chmod(ed_priv, bad_mode)
            with pytest.raises(KeyFileError, match="chmod 600"):
                load_ed25519_private_key(ed_priv)

    def test_refuses_symlinks_for_key_sig_and_dangling_sig(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        ed_priv, ed_pub = _make_ed25519_keypair(keys)

        sym_priv = keys / "sym.key"
        sym_pub = keys / "sym.pub"
        try:
            sym_priv.symlink_to(ed_priv)
            sym_pub.symlink_to(ed_pub)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"OS does not permit creating symlinks here: {exc}")

        with pytest.raises(KeyFileError, match="Symlink"):
            sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, sym_priv)

        sign_manifest(bundle, DEFAULT_MANIFEST_FILENAME, ed_priv)
        rep_pub = verify_bundle_report(
            bundle, DEFAULT_MANIFEST_FILENAME, public_key_path=sym_pub
        )
        assert rep_pub["status"] == "failed"
        assert rep_pub["signature"]["status"] == SIGNATURE_STATUS_FAILED

        # Dangling sibling .sig symlink must fail closed, never look "unsigned".
        sig_path = bundle / default_signature_path(DEFAULT_MANIFEST_FILENAME)
        sig_path.unlink()
        sig_path.symlink_to(tmp_path / "does-not-exist.sig")
        rep_dangling = verify_bundle_report(bundle, DEFAULT_MANIFEST_FILENAME)
        assert rep_dangling["status"] == "failed"
        assert rep_dangling["signature"]["status"] == SIGNATURE_STATUS_FAILED

    def test_refuses_ntfs_junction_key_and_sig_on_windows(self, tmp_path: Path) -> None:
        if os.name != "nt":
            pytest.skip("NTFS junctions only exist on Windows")
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        ed_priv, ed_pub = _make_ed25519_keypair(keys)
        junction = tmp_path / "key_junc"
        proc = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(junction), str(keys)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            pytest.skip(f"Unable to create NTFS junction: {proc.stderr.strip()}")
        try:
            # Verify our signature/key safety rejects direct junction paths.
            with pytest.raises((KeyFileError, SignatureError)):
                sign_manifest(
                    bundle,
                    DEFAULT_MANIFEST_FILENAME,
                    ed_priv,
                    signature_path=junction / "out.sig",
                )
            with pytest.raises((KeyFileError, SignatureError)):
                load_ed25519_public_key(junction)
        finally:
            if junction.exists():
                os.rmdir(junction)

    def test_refuses_signature_output_colliding_with_manifest_or_key(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        manifest = _make_bundle(bundle)
        ed_priv, _ed_pub = _make_ed25519_keypair(keys)

        with pytest.raises(SignatureError, match="overwrite the manifest"):
            sign_manifest(
                bundle,
                DEFAULT_MANIFEST_FILENAME,
                ed_priv,
                signature_path=manifest,
            )
        with pytest.raises(KeyFileError, match="overwrite the private key"):
            sign_manifest(
                bundle,
                DEFAULT_MANIFEST_FILENAME,
                ed_priv,
                signature_path=ed_priv,
            )

    def test_refuses_control_chars_and_non_regular_key_via_mock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        ed_priv, _ed_pub = _make_ed25519_keypair(keys)

        assert (
            cli_main(
                [
                    "sign",
                    "--root",
                    str(bundle),
                    "--private-key",
                    f"{ed_priv}\n",
                ]
            )
            == EXIT_USAGE_ERROR
        )

        orig_lstat = os.lstat

        class _FakeFifoStat:
            st_mode = stat.S_IFIFO | 0o600
            st_file_attributes = 0
            st_reparse_tag = 0
            st_ino = 1
            st_dev = 1
            st_size = 0

        def _fake_lstat(path: Path | str, *args: object, **kwargs: object):
            if Path(path) == ed_priv:
                return _FakeFifoStat()
            return orig_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", _fake_lstat)
        with pytest.raises(KeyFileError, match="not a regular file"):
            load_ed25519_private_key(ed_priv)

    def test_sign_missing_manifest_or_key_exits_1(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        keys = tmp_path / "keys"
        _make_bundle(bundle)
        ed_priv, _ed_pub = _make_ed25519_keypair(keys)

        assert (
            cli_main(
                [
                    "sign",
                    "--root",
                    str(bundle),
                    "--manifest",
                    "missing.json",
                    "--private-key",
                    str(ed_priv),
                ]
            )
            == EXIT_USAGE_ERROR
        )
        assert (
            cli_main(
                [
                    "sign",
                    "--root",
                    str(bundle),
                    "--private-key",
                    str(keys / "missing.key"),
                ]
            )
            == EXIT_USAGE_ERROR
        )
