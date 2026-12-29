"""Unit tests for Slice 0 and Slice 1 manifest generation and verification (synthetic only)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_packager import (
    DEFAULT_MANIFEST_FILENAME,
    HASH_ALGORITHM_SHA256,
    LEGACY_MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION_V0,
    MANIFEST_SCHEMA_VERSION_V1,
    MAX_JSON_DEPTH,
    NORMALIZATION_CRLF_TO_LF,
    NORMALIZATION_RAW,
    NORMALIZATION_RAW_ALIAS,
    CaseMismatchError,
    ManifestError,
    PathEscapeError,
    generate_manifest,
    generate_manifest_v1,
    normalized_bytes,
    serialize_manifest,
    verify_manifest,
)
from evidence_packager.cli import main as cli_main


def _write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestNormalizedBytes:
    def test_raw_default_preserves_line_endings_and_binary(self) -> None:
        raw = b"a\r\nb\rc\n\x00\xff"
        assert normalized_bytes(raw) == raw
        assert normalized_bytes(raw, NORMALIZATION_RAW) == raw
        assert normalized_bytes(raw, NORMALIZATION_RAW_ALIAS) == raw

    def test_crlf_to_lf_normalization(self) -> None:
        raw = b"line1\r\nline2\rline3\nline4\r\r\n"
        assert normalized_bytes(raw, NORMALIZATION_CRLF_TO_LF) == (
            b"line1\nline2\nline3\nline4\n\n"
        )

    def test_unsupported_normalization_raises(self) -> None:
        with pytest.raises(ValueError, match="Unsupported hash_normalization"):
            normalized_bytes(b"hello", "utf-8")

    def test_non_bytes_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="raw_bytes must be bytes"):
            normalized_bytes("hello")  # type: ignore[arg-type]


class TestGenerateAndVerify:
    def test_default_raw_mode_distinguishes_crlf_and_lf(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "crlf.txt", b"hello\r\nworld\r\n")
        _write_bytes(tmp_path / "lf.txt", b"hello\nworld\n")

        manifest = generate_manifest(tmp_path, ["crlf.txt", "lf.txt"])
        assert manifest["hash_algorithm"] == HASH_ALGORITHM_SHA256
        assert manifest["hash_normalization"] == NORMALIZATION_RAW
        assert manifest["files"][0]["sha256"] != manifest["files"][1]["sha256"]
        assert manifest["files"][0]["sha256"] == _sha256(b"hello\r\nworld\r\n")
        assert manifest["files"][1]["sha256"] == _sha256(b"hello\nworld\n")

    def test_raw_alias_accepted_and_verifies(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha\r\n")
        manifest_path = tmp_path / "sha256-manifest.json"
        manifest = generate_manifest(
            tmp_path,
            ["a.txt"],
            hash_normalization=NORMALIZATION_RAW_ALIAS,
            manifest_path=manifest_path,
        )
        assert manifest["hash_normalization"] == NORMALIZATION_RAW_ALIAS
        result = verify_manifest(tmp_path, "sha256-manifest.json")
        assert result.verified == 1
        assert result.hash_normalization == NORMALIZATION_RAW_ALIAS

    def test_crlf_normalization_mode_matches_lf_digest(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "crlf.txt", b"hello\r\nworld\r\n")
        _write_bytes(tmp_path / "lf.txt", b"hello\nworld\n")
        _write_bytes(tmp_path / "cr.txt", b"hello\rworld\r")

        manifest = generate_manifest(
            tmp_path,
            ["crlf.txt", "lf.txt", "cr.txt"],
            hash_normalization=NORMALIZATION_CRLF_TO_LF,
            manifest_path="sha256-manifest.json",
        )
        digests = {entry["sha256"] for entry in manifest["files"]}
        assert digests == {_sha256(b"hello\nworld\n")}

        result = verify_manifest(tmp_path, tmp_path / "sha256-manifest.json")
        assert result.verified == 3
        assert result.files == ("crlf.txt", "lf.txt", "cr.txt")

    def test_byte_identical_output_and_order_preservation(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "z.txt", b"z")
        _write_bytes(tmp_path / "sub/a.bin", b"\x00\x01\x02")
        _write_bytes(tmp_path / "empty.txt", b"")

        order = ["z.txt", "sub/a.bin", "empty.txt"]
        m1 = serialize_manifest(generate_manifest(tmp_path, order))
        m2 = serialize_manifest(generate_manifest(tmp_path, order))
        assert m1 == m2
        assert m1.endswith("\n")
        assert "\r" not in m1

        parsed = json.loads(m1)
        assert list(parsed.keys()) == [
            "hash_algorithm",
            "hash_normalization",
            "files",
        ]
        assert [item["path"] for item in parsed["files"]] == order
        assert parsed["files"][2]["sha256"] == _sha256(b"")

    def test_generate_rejects_empty_paths_and_str_paths(self, tmp_path: Path) -> None:
        with pytest.raises(ManifestError, match="at least one file"):
            generate_manifest(tmp_path, [])
        with pytest.raises(TypeError, match="not str or bytes"):
            generate_manifest(tmp_path, "a.txt")

    def test_generate_rejects_duplicate_paths(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"a")
        with pytest.raises(ManifestError, match="Duplicate path"):
            generate_manifest(tmp_path, ["a.txt", "a.txt"])

    def test_generate_rejects_self_inclusion(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "sha256-manifest.json", b"{}")
        with pytest.raises(PathEscapeError, match="include itself"):
            generate_manifest(
                tmp_path,
                ["sha256-manifest.json"],
                manifest_path="sha256-manifest.json",
            )

    def test_generate_rejects_directory_manifest_output_path(
        self, tmp_path: Path
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"a")
        out_dir = tmp_path / "out_dir"
        out_dir.mkdir()
        with pytest.raises(ManifestError, match="is a directory"):
            generate_manifest(tmp_path, ["a.txt"], manifest_path=out_dir)

    def test_generate_rejects_case_colliding_inputs(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"a")
        with pytest.raises(CaseMismatchError, match="Case-colliding path"):
            generate_manifest(tmp_path, ["a.txt", "A.txt"])

    def test_generate_rejects_backslash_in_posix_path_object(
        self, tmp_path: Path
    ) -> None:
        if os.sep == "\\":
            pytest.skip("WindowsPath collapses '/' and '\\' on construction")
        with pytest.raises(PathEscapeError, match="Backslash"):
            generate_manifest(tmp_path, [Path(r"sub\a.txt")])


class TestMalformedManifests:
    def _write_manifest(self, root: Path, content: str | bytes) -> Path:
        manifest_path = root / "sha256-manifest.json"
        if isinstance(content, bytes):
            manifest_path.write_bytes(content)
        else:
            manifest_path.write_text(content, encoding="utf-8", newline="\n")
        return manifest_path

    def test_invalid_json_syntax(self, tmp_path: Path) -> None:
        self._write_manifest(tmp_path, "{not json")
        with pytest.raises(ManifestError, match="Malformed manifest JSON"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_invalid_utf8_and_bom_rejected(self, tmp_path: Path) -> None:
        self._write_manifest(tmp_path, b"\xff\xfe")
        with pytest.raises(ManifestError, match="valid UTF-8"):
            verify_manifest(tmp_path, "sha256-manifest.json")

        self._write_manifest(tmp_path, "\ufeff{}")
        with pytest.raises(ManifestError, match="UTF-8 BOM"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
    def test_non_rfc8259_constants_rejected(
        self, tmp_path: Path, constant: str
    ) -> None:
        self._write_manifest(
            tmp_path,
            f'{{"hash_algorithm": "SHA-256", "hash_normalization": "none", "bad": {constant}, "files": []}}',
        )
        with pytest.raises(ManifestError, match="Non-RFC-8259 JSON constant"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize("huge_float", ["1e999", "-1e999"])
    def test_non_finite_float_overflow_rejected(
        self, tmp_path: Path, huge_float: str
    ) -> None:
        self._write_manifest(
            tmp_path,
            f'{{"hash_algorithm": "SHA-256", "hash_normalization": "none", "bad": {huge_float}, "files": []}}',
        )
        with pytest.raises(ManifestError, match="Non-finite JSON number"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_lone_surrogate_rejected(self, tmp_path: Path) -> None:
        self._write_manifest(
            tmp_path,
            '{"hash_algorithm": "SHA-256", "hash_normalization": "none", '
            '"note": "\\uD800", "files": []}',
        )
        with pytest.raises(ManifestError, match="Lone UTF-16 surrogate"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_oversized_integer_value_error_wrapped(self, tmp_path: Path) -> None:
        huge_int = "9" * 5000
        self._write_manifest(
            tmp_path,
            f'{{"hash_algorithm": "SHA-256", "hash_normalization": "none", "bad": {huge_int}, "files": []}}',
        )
        with pytest.raises(ManifestError, match="Malformed manifest JSON"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_duplicate_json_keys_rejected(self, tmp_path: Path) -> None:
        self._write_manifest(
            tmp_path,
            '{"hash_algorithm": "SHA-256", "hash_algorithm": "SHA-256", '
            '"hash_normalization": "none", "files": []}',
        )
        with pytest.raises(ManifestError, match="Duplicate JSON key"):
            verify_manifest(tmp_path, "sha256-manifest.json")

        self._write_manifest(
            tmp_path,
            '{"hash_algorithm": "SHA-256", "hash_normalization": "none", '
            '"files": [{"path": "a.txt", "sha256": "' + "0" * 64 + '", '
            '"sha256": "' + "1" * 64 + '"}]}',
        )
        with pytest.raises(ManifestError, match="Duplicate JSON key"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_excessive_nesting_depth_rejected(self, tmp_path: Path) -> None:
        nested = "[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1)
        self._write_manifest(tmp_path, nested)
        with pytest.raises(ManifestError, match="nesting depth exceeds"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_recursion_error_handled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._write_manifest(tmp_path, "{}")

        def _raise_recursion(*args: object, **kwargs: object) -> None:
            raise RecursionError("simulated recursion limit")

        monkeypatch.setattr(json, "loads", _raise_recursion)
        with pytest.raises(ManifestError, match="Malformed manifest JSON"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize("bad_algo", [None, "MD5", "SHA-512", "sha-256", 256])
    def test_unsupported_algorithm_rejected(
        self, tmp_path: Path, bad_algo: object
    ) -> None:
        payload = {
            "hash_algorithm": bad_algo,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": "0" * 64}],
        }
        self._write_manifest(tmp_path, json.dumps(payload))
        with pytest.raises(ManifestError, match="Unsupported hash_algorithm"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize("bad_norm", [None, "utf-8", "crlf", "LF", 1])
    def test_unsupported_normalization_rejected(
        self, tmp_path: Path, bad_norm: object
    ) -> None:
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": bad_norm,
            "files": [{"path": "a.txt", "sha256": "0" * 64}],
        }
        self._write_manifest(tmp_path, json.dumps(payload))
        with pytest.raises(ManifestError, match="Unsupported hash_normalization"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize(
        "payload",
        [
            [],
            "text",
            {
                "hash_algorithm": "SHA-256",
                "hash_normalization": "none",
                "files": [],
            },
            {
                "hash_algorithm": "SHA-256",
                "hash_normalization": "none",
                "files": "not-a-list",
            },
            {
                "hash_algorithm": "SHA-256",
                "hash_normalization": "none",
                "files": ["not-a-dict"],
            },
            {
                "hash_algorithm": "SHA-256",
                "hash_normalization": "none",
                "files": [{"sha256": "0" * 64}],
            },
        ],
    )
    def test_invalid_schema_shapes_rejected(
        self, tmp_path: Path, payload: object
    ) -> None:
        self._write_manifest(tmp_path, json.dumps(payload))
        with pytest.raises(ManifestError):
            verify_manifest(tmp_path, "sha256-manifest.json")


class TestIntegrityAndSecurity:
    def test_missing_file_rejected(self, tmp_path: Path) -> None:
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "missing.txt", "sha256": "0" * 64}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(ManifestError, match="Missing manifest file"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_directory_entry_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "subdir").mkdir()
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "subdir", "sha256": "0" * 64}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(ManifestError, match="not a regular file"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_self_reference_rejected(self, tmp_path: Path) -> None:
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "sha256-manifest.json", "sha256": "0" * 64}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(PathEscapeError, match="references manifest itself"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize(
        "bad_digest",
        [
            "A" * 64,
            "0" * 63,
            "0" * 65,
            "g" * 64,
            " " + "0" * 63,
            "",
            None,
            12345,
        ],
    )
    def test_invalid_digest_hex_rejected(
        self, tmp_path: Path, bad_digest: object
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"hello")
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": bad_digest}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(ManifestError, match="Invalid SHA-256 hex digest"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_digest_mismatch_detected(self, tmp_path: Path) -> None:
        target = _write_bytes(tmp_path / "evidence.txt", b"original")
        generate_manifest(
            tmp_path, ["evidence.txt"], manifest_path="sha256-manifest.json"
        )
        target.write_bytes(b"tampered")
        with pytest.raises(ManifestError, match="SHA-256 mismatch"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_duplicate_entries_rejected(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"hello")
        digest = _sha256(b"hello")
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [
                {"path": "a.txt", "sha256": digest},
                {"path": "a.txt", "sha256": digest},
            ],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(ManifestError, match="Duplicate manifest path entry"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_case_colliding_manifest_entries_rejected(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"hello")
        digest = _sha256(b"hello")
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [
                {"path": "a.txt", "sha256": digest},
                {"path": "A.txt", "sha256": digest},
            ],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(CaseMismatchError, match="Case-colliding manifest path"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    @pytest.mark.parametrize(
        "escape_path",
        [
            "",
            ".",
            "..",
            "../secret.txt",
            "sub/../../secret.txt",
            "sub/../a.txt",
            "./a.txt",
            "/etc/passwd",
            "//server/share/file.txt",
            "a//b.txt",
            "a/",
            "a\\b.txt",
            "..\\secret.txt",
            "\\\\server\\share\\file.txt",
            "C:/Windows/win.ini",
            "C:\\Windows\\win.ini",
            "C:secret.txt",
            "a\x00b.txt",
            "file.txt::$DATA",
            "file.txt:stream",
            "sub/a:b.txt",
            "readme.txt.",
            "readme.txt ",
            "sub./a.txt",
            "sub /a.txt",
            "NUL",
            "nul.txt",
            "CON",
            "prn.json",
            "AUX",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt9.tar.gz",
            "sub/NUL .txt",
        ],
    )
    def test_path_escape_vectors_rejected(
        self, tmp_path: Path, escape_path: str
    ) -> None:
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": escape_path, "sha256": "0" * 64}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(PathEscapeError):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_non_canonical_alias_rejected_simulated_short_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Simulate an 8.3 short name that exists on disk but is absent from listdir."""
        _write_bytes(tmp_path / "verylongfilename.txt", b"data")
        digest = _sha256(b"data")
        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "VERYLO~1.TXT", "sha256": digest}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )

        orig_exists = Path.exists

        def _fake_exists(self: Path) -> bool:
            if self.name == "VERYLO~1.TXT":
                return True
            return orig_exists(self)

        monkeypatch.setattr(Path, "exists", _fake_exists)
        with pytest.raises(PathEscapeError, match="Non-canonical path alias"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_real_windows_83_short_name_rejected_if_present(
        self, tmp_path: Path
    ) -> None:
        if os.name != "nt":
            pytest.skip("Windows 8.3 short names only apply on NTFS/Windows")
        import ctypes

        target = _write_bytes(tmp_path / "verylongfilename_alias_test.txt", b"data")
        buf = ctypes.create_unicode_buffer(1024)
        length = ctypes.windll.kernel32.GetShortPathNameW(str(target), buf, len(buf))
        if length == 0:
            pytest.skip("8.3 short name lookup unavailable")
        short_name = Path(buf.value).name
        if short_name == target.name:
            pytest.skip("8.3 short name generation is disabled on this volume")

        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": short_name, "sha256": _sha256(b"data")}],
        }
        (tmp_path / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(PathEscapeError, match="Non-canonical path alias"):
            verify_manifest(tmp_path, "sha256-manifest.json")

    def test_case_only_mismatch_rejected_leaf_and_parent(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "sub" / "report.txt", b"data")
        digest = _sha256(b"data")

        for wrong_case in ("sub/Report.txt", "Sub/report.txt"):
            payload = {
                "hash_algorithm": HASH_ALGORITHM_SHA256,
                "hash_normalization": NORMALIZATION_RAW,
                "files": [{"path": wrong_case, "sha256": digest}],
            }
            (tmp_path / "sha256-manifest.json").write_text(
                json.dumps(payload), encoding="utf-8"
            )
            with pytest.raises(CaseMismatchError, match="case mismatch"):
                verify_manifest(tmp_path, "sha256-manifest.json")

    def test_symlink_escaping_root_rejected(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        outside = _write_bytes(tmp_path / "outside.txt", b"secret")
        link = bundle / "escape.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"OS does not permit creating symlinks here: {exc}")

        payload = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "escape.txt", "sha256": _sha256(b"secret")}],
        }
        (bundle / "sha256-manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        with pytest.raises(PathEscapeError, match="escapes bundle root"):
            verify_manifest(bundle, "sha256-manifest.json")


class TestCLI:
    def test_cli_write_and_verify_roundtrip(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        rc = cli_main(["--root", str(tmp_path), "--write", "a.txt"])
        assert rc == 0
        assert "Wrote 1 SHA-256 digests" in capsys.readouterr().out

        rc = cli_main(["--root", str(tmp_path)])
        assert rc == 0
        assert "Verified 1 files" in capsys.readouterr().out

    def test_cli_tamper_and_missing_manifest_return_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        target = _write_bytes(tmp_path / "a.txt", b"alpha")
        assert cli_main(["--root", str(tmp_path), "--write", "a.txt"]) == 0
        target.write_bytes(b"beta")

        rc = cli_main(["--root", str(tmp_path)])
        assert rc == 1
        assert "Size mismatch" in capsys.readouterr().err

        target.write_bytes(b"ALPHA")
        rc = cli_main(["--root", str(tmp_path)])
        assert rc == 1
        assert "SHA-256 mismatch" in capsys.readouterr().err

        rc = cli_main(["--root", str(tmp_path), "--manifest", "nope.json"])
        assert rc == 1
        assert "SHA-256 manifest error" in capsys.readouterr().err

    def test_cli_write_without_paths_returns_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli_main(["--root", str(tmp_path), "--write"])
        assert rc == 1
        assert "at least one relative file path" in capsys.readouterr().err

    def test_python_module_invocation(self, tmp_path: Path) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "evidence_packager", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert "koality-evidence-packager" in proc.stdout

    def test_cli_unicode_manifest_under_cp1252_and_lf_only(
        self, tmp_path: Path
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        manifest_name = "mf_\u65e5\u672c.json"
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "cp1252"

        write_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "evidence_packager",
                "--root",
                str(tmp_path),
                "--manifest",
                manifest_name,
                "--write",
                "a.txt",
            ],
            capture_output=True,
            env=env,
            check=False,
        )
        assert write_proc.returncode == 0
        assert b"\r" not in write_proc.stdout
        assert manifest_name in write_proc.stdout.decode("utf-8")

        verify_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "evidence_packager",
                "--root",
                str(tmp_path),
                "--manifest",
                manifest_name,
            ],
            capture_output=True,
            env=env,
            check=False,
        )
        assert verify_proc.returncode == 0
        assert b"\r" not in verify_proc.stdout
        assert manifest_name in verify_proc.stdout.decode("utf-8")

    def test_cli_fallback_when_stdout_has_no_buffer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        monkeypatch.setattr(sys, "stdout", buf_out)
        monkeypatch.setattr(sys, "stderr", buf_err)

        assert cli_main(["--root", str(tmp_path), "--write", "a.txt"]) == 0
        assert buf_out.getvalue().endswith("\n")
        assert "\r" not in buf_out.getvalue()


GOLDEN_V1_PATH = Path(__file__).parent / "golden" / "evidence_manifest_v1.json"


class TestSchemaV1:
    def test_golden_manifest_v1_byte_exact_conformance(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "z.json", b'{"ok": true}\n')
        _write_bytes(bundle / "notes.txt", b"hello world\n")
        _write_bytes(bundle / "empty.txt", b"")
        _write_bytes(bundle / "a" / "nested.bin", b"\x00\x01\x02\x03")

        manifest_file = bundle / DEFAULT_MANIFEST_FILENAME
        # Supply paths in deliberately unsorted order; schema v1 must sort lexicographically.
        manifest = generate_manifest_v1(
            bundle,
            ["z.json", "notes.txt", "empty.txt", "a/nested.bin"],
            manifest_path=manifest_file,
        )

        expected_bytes = GOLDEN_V1_PATH.read_bytes()
        assert b"\r" not in expected_bytes
        assert expected_bytes.endswith(b"\n")
        assert manifest_file.read_bytes() == expected_bytes
        assert serialize_manifest(manifest).encode("utf-8") == expected_bytes

        # Confirm fixed key order at top level and inside every entry.
        assert list(manifest.keys()) == [
            "manifest_version",
            "hash_algorithm",
            "hash_normalization",
            "files",
        ]
        for entry in manifest["files"]:
            assert list(entry.keys()) == ["path", "sha256", "size"]

        result = verify_manifest(bundle, DEFAULT_MANIFEST_FILENAME)
        assert result.manifest_version == MANIFEST_SCHEMA_VERSION_V1
        assert result.verified == 4
        assert result.files == ("a/nested.bin", "empty.txt", "notes.txt", "z.json")

    def test_size_semantics_under_raw_and_crlf_normalization(
        self, tmp_path: Path
    ) -> None:
        raw_content = b"line1\r\nline2\rline3\n"
        _write_bytes(tmp_path / "eol.txt", raw_content)

        raw_manifest = generate_manifest_v1(tmp_path, ["eol.txt"])
        assert raw_manifest["files"][0]["size"] == len(raw_content)
        assert raw_manifest["files"][0]["sha256"] == _sha256(raw_content)

        norm_content = b"line1\nline2\nline3\n"
        norm_manifest = generate_manifest_v1(
            tmp_path,
            ["eol.txt"],
            hash_normalization=NORMALIZATION_CRLF_TO_LF,
            manifest_path=DEFAULT_MANIFEST_FILENAME,
        )
        assert norm_manifest["files"][0]["size"] == len(norm_content)
        assert norm_manifest["files"][0]["sha256"] == _sha256(norm_content)

        result = verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)
        assert result.manifest_version == MANIFEST_SCHEMA_VERSION_V1
        assert result.verified == 1

    @pytest.mark.parametrize(
        "bad_version",
        [0, 2, -1, "1", True, False, 1.0, None],
    )
    def test_unknown_or_invalid_manifest_version_rejected(
        self, tmp_path: Path, bad_version: object
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        payload = {
            "manifest_version": bad_version,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": _sha256(b"alpha"), "size": 5}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Unsupported manifest_version"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

    @pytest.mark.parametrize("bad_version", [2, -1, "1", True, False, 1.0, None])
    def test_generate_rejects_invalid_manifest_version(
        self, tmp_path: Path, bad_version: object
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        with pytest.raises(ManifestError, match="Unsupported manifest_version"):
            generate_manifest(
                tmp_path,
                ["a.txt"],
                manifest_version=bad_version,  # type: ignore[arg-type]
            )

    def test_extra_keys_rejected_v1_and_v0(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        digest = _sha256(b"alpha")

        v1_extra_top = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "extra": "nope",
            "files": [{"path": "a.txt", "sha256": digest, "size": 5}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(v1_extra_top), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Unexpected key"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

        v1_extra_entry = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": digest, "size": 5, "mode": "0644"}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(v1_extra_entry), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Unexpected key"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

        v0_extra_top = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "unexpected": True,
            "files": [{"path": "a.txt", "sha256": digest}],
        }
        (tmp_path / LEGACY_MANIFEST_FILENAME).write_text(
            json.dumps(v0_extra_top), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Unexpected key"):
            verify_manifest(tmp_path, LEGACY_MANIFEST_FILENAME)

        v0_extra_entry = {
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": digest, "size": 5}],
        }
        (tmp_path / LEGACY_MANIFEST_FILENAME).write_text(
            json.dumps(v0_extra_entry), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Unexpected key"):
            verify_manifest(tmp_path, LEGACY_MANIFEST_FILENAME)

    def test_v1_missing_size_rejected(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": _sha256(b"alpha")}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Missing required key"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

    @pytest.mark.parametrize(
        "bad_size",
        [-1, -100, True, False, 5.0, "5", None],
    )
    def test_v1_invalid_size_values_rejected(
        self, tmp_path: Path, bad_size: object
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": _sha256(b"alpha"), "size": bad_size}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Invalid byte size"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

    def test_v1_size_mismatch_rejected(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": _sha256(b"alpha"), "size": 6}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8", newline="\n"
        )
        with pytest.raises(ManifestError, match="Size mismatch"):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

    def test_v1_path_escape_rejected(self, tmp_path: Path) -> None:
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "../secret.txt", "sha256": "0" * 64, "size": 1}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8", newline="\n"
        )
        with pytest.raises(PathEscapeError):
            verify_manifest(tmp_path, DEFAULT_MANIFEST_FILENAME)

    def test_slice0_compat_autodetected_and_verified(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "b.txt", b"beta\r\n")
        _write_bytes(tmp_path / "a.txt", b"alpha\n")

        manifest = generate_manifest(
            tmp_path,
            ["b.txt", "a.txt"],
            hash_normalization=NORMALIZATION_CRLF_TO_LF,
            manifest_path=LEGACY_MANIFEST_FILENAME,
            manifest_version=MANIFEST_SCHEMA_VERSION_V0,
        )
        assert "manifest_version" not in manifest
        assert [item["path"] for item in manifest["files"]] == ["b.txt", "a.txt"]
        assert "size" not in manifest["files"][0]

        result = verify_manifest(tmp_path, LEGACY_MANIFEST_FILENAME)
        assert result.manifest_version == MANIFEST_SCHEMA_VERSION_V0
        assert result.verified == 2
        assert result.files == ("b.txt", "a.txt")

    def test_cli_schema_version_defaults_and_v0_compat(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "b.txt", b"beta")
        _write_bytes(tmp_path / "a.txt", b"alpha")

        # Default --write produces schema v1 at evidence-manifest.json.
        assert cli_main(["--root", str(tmp_path), "--write", "b.txt", "a.txt"]) == 0
        out = capsys.readouterr().out
        assert "schema=v1" in out
        assert DEFAULT_MANIFEST_FILENAME in out
        v1_data = json.loads(
            (tmp_path / DEFAULT_MANIFEST_FILENAME).read_text(encoding="utf-8")
        )
        assert v1_data["manifest_version"] == 1
        assert [item["path"] for item in v1_data["files"]] == ["a.txt", "b.txt"]

        # Verify defaults to evidence-manifest.json and reports schema=v1.
        assert cli_main(["--root", str(tmp_path)]) == 0
        assert "schema=v1" in capsys.readouterr().out

        # --write --schema-version 0 writes legacy manifest at sha256-manifest.json.
        assert (
            cli_main(
                [
                    "--root",
                    str(tmp_path),
                    "--write",
                    "--schema-version",
                    "0",
                    "b.txt",
                    "a.txt",
                ]
            )
            == 0
        )
        out = capsys.readouterr().out
        assert "schema=v0" in out
        assert LEGACY_MANIFEST_FILENAME in out

        # Verify auto-detects legacy manifest when passed --manifest.
        assert (
            cli_main(["--root", str(tmp_path), "--manifest", LEGACY_MANIFEST_FILENAME])
            == 0
        )
        assert "schema=v0" in capsys.readouterr().out

        # --schema-version without --write is rejected with exit code 1.
        assert cli_main(["--root", str(tmp_path), "--schema-version", "1"]) == 1
        assert "only valid with --write" in capsys.readouterr().err

        # Positional paths without --write are rejected with exit code 1.
        assert cli_main(["--root", str(tmp_path), "a.txt"]) == 1
        assert "only valid with --write" in capsys.readouterr().err
