"""Comprehensive tamper matrix, exit-code, and coreutils interop tests (Slice 3).

All fixtures are synthetic and contain no credentials or real PII.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_packager import (
    DEFAULT_COREUTILS_FILENAME,
    DEFAULT_MANIFEST_FILENAME,
    EXIT_INTEGRITY_FAILURE,
    EXIT_MALFORMED,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    FAILURE_KIND_CASE_MISMATCH,
    FAILURE_KIND_MISMATCH,
    FAILURE_KIND_MISSING,
    FAILURE_KIND_PATH_ESCAPE,
    FAILURE_KIND_UNREADABLE,
    HASH_ALGORITHM_SHA256,
    LEGACY_MANIFEST_FILENAME,
    MANIFEST_FORMAT_COREUTILS,
    MANIFEST_SCHEMA_VERSION_V0,
    MANIFEST_SCHEMA_VERSION_V1,
    NORMALIZATION_CRLF_TO_LF,
    NORMALIZATION_RAW,
    TAMPER_REPORT_VERSION,
    MalformedManifestError,
    ManifestError,
    escape_coreutils_filename,
    format_coreutils_line,
    generate_coreutils_manifest,
    generate_manifest,
    generate_manifest_v1,
    parse_coreutils_manifest,
    serialize_manifest,
    unescape_coreutils_filename,
    verify_bundle_report,
)
from evidence_packager.cli import main as cli_main

REPORT_TOP_KEYS = [
    "report_version",
    "manifest_path",
    "manifest_version",
    "status",
    "total_files",
    "verified_count",
    "failed_count",
    "failures",
]

FAILURE_KEYS = [
    "path",
    "kind",
    "expected_sha256",
    "actual_sha256",
    "expected_size",
    "actual_size",
    "detail",
]


def _write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestVerifyReportSchemaAndIntact:
    def test_intact_v1_bundle_verified_and_exact_key_order(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha\n")
        _write_bytes(tmp_path / "sub" / "b.bin", b"\x00\x01\x02")
        generate_manifest_v1(
            tmp_path,
            ["sub/b.bin", "a.txt"],
            manifest_path=DEFAULT_MANIFEST_FILENAME,
        )

        report = verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME)
        assert list(report.keys()) == REPORT_TOP_KEYS
        assert report["report_version"] == TAMPER_REPORT_VERSION
        assert report["manifest_path"] == DEFAULT_MANIFEST_FILENAME
        assert report["manifest_version"] == MANIFEST_SCHEMA_VERSION_V1
        assert report["status"] == "verified"
        assert report["total_files"] == 2
        assert report["verified_count"] == 2
        assert report["failed_count"] == 0
        assert report["failures"] == []

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_OK
        out = capsys.readouterr().out
        assert out.endswith("\n")
        assert "\r" not in out
        assert json.loads(out) == report

    def test_intact_v0_legacy_manifest_verified(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "notes.txt", b"hello\r\n")
        generate_manifest(
            tmp_path,
            ["notes.txt"],
            hash_normalization=NORMALIZATION_CRLF_TO_LF,
            manifest_path=LEGACY_MANIFEST_FILENAME,
            manifest_version=MANIFEST_SCHEMA_VERSION_V0,
        )

        report = verify_bundle_report(tmp_path, LEGACY_MANIFEST_FILENAME)
        assert report["status"] == "verified"
        assert report["manifest_version"] == MANIFEST_SCHEMA_VERSION_V0
        assert report["total_files"] == 1
        assert report["verified_count"] == 1
        assert report["failed_count"] == 0

    def test_report_out_written_on_success_and_failure_raw_utf8_lf(
        self, tmp_path: Path
    ) -> None:
        target = _write_bytes(tmp_path / "a.txt", b"alpha")
        generate_manifest_v1(
            tmp_path, ["a.txt"], manifest_path=DEFAULT_MANIFEST_FILENAME
        )

        ok_report_path = tmp_path / "reports" / "ok.json"
        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--report-out",
                str(ok_report_path),
            ]
        )
        assert rc == EXIT_OK
        ok_bytes = ok_report_path.read_bytes()
        assert b"\r" not in ok_bytes
        assert ok_bytes.endswith(b"\n")
        assert json.loads(ok_bytes.decode("utf-8"))["status"] == "verified"

        target.write_bytes(b"ALPHA!")
        fail_report_path = tmp_path / "reports" / "tamper.json"
        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--report-out",
                str(fail_report_path),
            ]
        )
        assert rc == EXIT_INTEGRITY_FAILURE
        fail_bytes = fail_report_path.read_bytes()
        assert b"\r" not in fail_bytes
        assert fail_bytes.endswith(b"\n")
        parsed = json.loads(fail_bytes.decode("utf-8"))
        assert parsed["status"] == "failed"
        assert parsed["failed_count"] == 1
        assert parsed["failures"][0]["kind"] == FAILURE_KIND_MISMATCH

    def test_manifest_path_object_normalized_posix(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        generate_manifest_v1(
            tmp_path, ["a.txt"], manifest_path=Path("meta/evidence-manifest.json")
        )
        report = verify_bundle_report(tmp_path, Path("meta/evidence-manifest.json"))
        assert report["manifest_path"] == "meta/evidence-manifest.json"


class TestTamperMatrix:
    def test_mutated_byte_same_size_and_different_size(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        same_size = _write_bytes(tmp_path / "same.txt", b"hello")
        diff_size = _write_bytes(tmp_path / "diff.txt", b"short")
        generate_manifest_v1(
            tmp_path,
            ["same.txt", "diff.txt"],
            manifest_path=DEFAULT_MANIFEST_FILENAME,
        )

        same_size.write_bytes(b"Hello")
        diff_size.write_bytes(b"much longer")

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["total_files"] == 2
        assert report["verified_count"] == 0
        assert report["failed_count"] == 2

        diff_failure, same_failure = report["failures"]
        assert list(diff_failure.keys()) == FAILURE_KEYS
        assert diff_failure["path"] == "diff.txt"
        assert diff_failure["kind"] == FAILURE_KIND_MISMATCH
        assert diff_failure["expected_sha256"] == _sha256(b"short")
        assert diff_failure["actual_sha256"] == _sha256(b"much longer")
        assert diff_failure["expected_size"] == 5
        assert diff_failure["actual_size"] == 11
        assert "size_mismatch" in diff_failure["detail"]

        assert same_failure["path"] == "same.txt"
        assert same_failure["kind"] == FAILURE_KIND_MISMATCH
        assert same_failure["expected_sha256"] == _sha256(b"hello")
        assert same_failure["actual_sha256"] == _sha256(b"Hello")
        assert same_failure["expected_size"] == 5
        assert same_failure["actual_size"] == 5
        assert "size_mismatch" not in same_failure["detail"]

    def test_v1_size_only_mismatch_reported(self, tmp_path: Path) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "a.txt", "sha256": _sha256(b"alpha"), "size": 99}],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )
        report = verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME)
        assert report["status"] == "failed"
        failure = report["failures"][0]
        assert failure["kind"] == FAILURE_KIND_MISMATCH
        assert failure["expected_sha256"] == failure["actual_sha256"]
        assert failure["expected_size"] == 99
        assert failure["actual_size"] == 5
        assert "size_mismatch" in failure["detail"]

    def test_deleted_and_renamed_file_reported_as_missing(self, tmp_path: Path) -> None:
        deleted = _write_bytes(tmp_path / "deleted.txt", b"gone")
        renamed = _write_bytes(tmp_path / "old_name.txt", b"moved")
        generate_manifest_v1(
            tmp_path,
            ["deleted.txt", "old_name.txt"],
            manifest_path=DEFAULT_MANIFEST_FILENAME,
        )

        deleted.unlink()
        renamed.rename(tmp_path / "new_name.txt")

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_INTEGRITY_FAILURE
        report = verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME)
        assert report["failed_count"] == 2
        assert [f["path"] for f in report["failures"]] == [
            "deleted.txt",
            "old_name.txt",
        ]
        for failure in report["failures"]:
            assert failure["kind"] == FAILURE_KIND_MISSING
            assert failure["actual_sha256"] is None
            assert failure["actual_size"] is None

    def test_unreadable_directory_and_permission_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "dir_entry").mkdir()
        blocked = _write_bytes(tmp_path / "blocked.txt", b"secret")
        subdir = tmp_path / "locked_dir"
        _write_bytes(subdir / "inner.txt", b"hidden")

        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [
                {"path": "blocked.txt", "sha256": _sha256(b"secret"), "size": 6},
                {"path": "dir_entry", "sha256": "0" * 64, "size": 0},
                {
                    "path": "locked_dir/inner.txt",
                    "sha256": _sha256(b"hidden"),
                    "size": 6,
                },
            ],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )

        orig_read_bytes = Path.read_bytes
        orig_listdir = os.listdir

        def _fake_read_bytes(self: Path) -> bytes:
            if self == blocked.resolve():
                raise PermissionError("simulated access denied")
            return orig_read_bytes(self)

        def _fake_listdir(path: Path | str) -> list[str]:
            if Path(path).resolve() == subdir.resolve():
                raise PermissionError("simulated listdir denied")
            return orig_listdir(path)

        monkeypatch.setattr(Path, "read_bytes", _fake_read_bytes)
        monkeypatch.setattr(os, "listdir", _fake_listdir)

        report = verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME)
        assert report["status"] == "failed"
        assert report["failed_count"] == 3
        assert [f["kind"] for f in report["failures"]] == [
            FAILURE_KIND_UNREADABLE,
            FAILURE_KIND_UNREADABLE,
            FAILURE_KIND_UNREADABLE,
        ]
        assert [f["path"] for f in report["failures"]] == [
            "blocked.txt",
            "dir_entry",
            "locked_dir/inner.txt",
        ]

    def test_path_escape_collected_in_report_exit_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [
                {"path": "../evil.txt", "sha256": "0" * 64, "size": 1},
                {"path": DEFAULT_MANIFEST_FILENAME, "sha256": "1" * 64, "size": 1},
            ],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "failed"
        assert report["failed_count"] == 2
        assert [f["path"] for f in report["failures"]] == [
            "../evil.txt",
            DEFAULT_MANIFEST_FILENAME,
        ]
        assert all(f["kind"] == FAILURE_KIND_PATH_ESCAPE for f in report["failures"])

    def test_symlink_escape_collected_as_path_escape(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        outside = _write_bytes(tmp_path / "outside.txt", b"secret")
        link = bundle / "escape.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"OS does not permit creating symlinks here: {exc}")

        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [{"path": "escape.txt", "sha256": _sha256(b"secret"), "size": 6}],
        }
        (bundle / DEFAULT_MANIFEST_FILENAME).write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )

        report = verify_bundle_report(bundle, DEFAULT_MANIFEST_FILENAME)
        assert report["failed_count"] == 1
        assert report["failures"][0]["kind"] == FAILURE_KIND_PATH_ESCAPE

    def test_case_only_mismatch_reported_as_case_mismatch(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "sub" / "report.txt", b"data")
        digest = _sha256(b"data")

        for wrong_case in ("sub/Report.txt", "Sub/report.txt"):
            payload = {
                "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
                "hash_algorithm": HASH_ALGORITHM_SHA256,
                "hash_normalization": NORMALIZATION_RAW,
                "files": [{"path": wrong_case, "sha256": digest, "size": 4}],
            }
            (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
                serialize_manifest(payload), encoding="utf-8", newline="\n"
            )

            rc = cli_main(["verify", "--root", str(tmp_path)])
            assert rc == EXIT_INTEGRITY_FAILURE
            report = json.loads(capsys.readouterr().out)
            assert report["failed_count"] == 1
            assert report["failures"][0]["path"] == wrong_case
            assert report["failures"][0]["kind"] == FAILURE_KIND_CASE_MISMATCH

    def test_multi_failure_bundle_collects_all_in_sorted_order(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "ok.txt", b"intact")
        _write_bytes(tmp_path / "bad.txt", b"tampered!")
        _write_bytes(tmp_path / "case.txt", b"case")
        (tmp_path / "folder").mkdir()

        payload = {
            "manifest_version": MANIFEST_SCHEMA_VERSION_V1,
            "hash_algorithm": HASH_ALGORITHM_SHA256,
            "hash_normalization": NORMALIZATION_RAW,
            "files": [
                {"path": "z_missing.txt", "sha256": _sha256(b"missing"), "size": 7},
                {"path": "ok.txt", "sha256": _sha256(b"intact"), "size": 6},
                {"path": "folder", "sha256": "0" * 64, "size": 0},
                {"path": "Case.txt", "sha256": _sha256(b"case"), "size": 4},
                {"path": "bad.txt", "sha256": _sha256(b"original"), "size": 8},
                {"path": "../evil.txt", "sha256": "2" * 64, "size": 1},
            ],
        }
        (tmp_path / DEFAULT_MANIFEST_FILENAME).write_text(
            serialize_manifest(payload), encoding="utf-8", newline="\n"
        )

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_INTEGRITY_FAILURE
        report = json.loads(capsys.readouterr().out)

        assert report["status"] == "failed"
        assert report["total_files"] == 6
        assert report["verified_count"] == 1
        assert report["failed_count"] == 5
        assert [(f["path"], f["kind"]) for f in report["failures"]] == [
            ("../evil.txt", FAILURE_KIND_PATH_ESCAPE),
            ("Case.txt", FAILURE_KIND_CASE_MISMATCH),
            ("bad.txt", FAILURE_KIND_MISMATCH),
            ("folder", FAILURE_KIND_UNREADABLE),
            ("z_missing.txt", FAILURE_KIND_MISSING),
        ]


class TestExitCodesMalformedAndUsage:
    @pytest.mark.parametrize(
        "content",
        [
            "{not valid json",
            b"\xff\xfe",
            "\ufeff{}",
            "[]",
            json.dumps(
                {
                    "manifest_version": 99,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [{"path": "a.txt", "sha256": "0" * 64, "size": 0}],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 0,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [{"path": "a.txt", "sha256": "0" * 64, "size": 0}],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 1,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "extra": True,
                    "files": [{"path": "a.txt", "sha256": "0" * 64, "size": 0}],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 1,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [{"path": "a.txt", "sha256": "NOTHEX", "size": 0}],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 1,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [{"path": "a.txt", "sha256": "0" * 64, "size": True}],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 1,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [],
                }
            ),
            json.dumps(
                {
                    "manifest_version": 1,
                    "hash_algorithm": HASH_ALGORITHM_SHA256,
                    "hash_normalization": NORMALIZATION_RAW,
                    "files": [
                        {"path": "a.txt", "sha256": "0" * 64, "size": 0},
                        {"path": "a.txt", "sha256": "0" * 64, "size": 0},
                    ],
                }
            ),
        ],
    )
    def test_malformed_json_manifests_exit_3(
        self,
        tmp_path: Path,
        content: str | bytes,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        manifest_path = tmp_path / DEFAULT_MANIFEST_FILENAME
        if isinstance(content, bytes):
            manifest_path.write_bytes(content)
        else:
            manifest_path.write_text(content, encoding="utf-8", newline="\n")

        with pytest.raises(MalformedManifestError):
            verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME)

        rc = cli_main(["verify", "--root", str(tmp_path)])
        assert rc == EXIT_MALFORMED
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Malformed manifest error" in captured.err

    def test_usage_and_env_errors_exit_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Unknown CLI flag on verify must exit 1 (NOT argparse's default 2!).
        rc = cli_main(["verify", "--definitely-invalid-flag"])
        assert rc == EXIT_USAGE_ERROR
        assert "Usage error" in capsys.readouterr().err

        # Missing manifest file -> exit 1.
        rc = cli_main(["verify", "--root", str(tmp_path), "--manifest", "missing.json"])
        assert rc == EXIT_USAGE_ERROR
        assert "SHA-256 manifest error" in capsys.readouterr().err

        # Manifest path is a directory -> exit 1.
        (tmp_path / "dir_mf").mkdir()
        rc = cli_main(["verify", "--root", str(tmp_path), "--manifest", "dir_mf"])
        assert rc == EXIT_USAGE_ERROR
        assert "SHA-256 manifest error" in capsys.readouterr().err

        # Missing bundle root -> exit 1.
        rc = cli_main(["verify", "--root", str(tmp_path / "no_such_root")])
        assert rc == EXIT_USAGE_ERROR
        assert "SHA-256 manifest error" in capsys.readouterr().err

        # Caller-supplied relative --manifest escaping root -> exit 1.
        rc = cli_main(["verify", "--root", str(tmp_path), "--manifest", "../out.json"])
        assert rc == EXIT_USAGE_ERROR
        assert "SHA-256 manifest error" in capsys.readouterr().err

        # Unwritable --report-out (directory) -> exit 1.
        _write_bytes(tmp_path / "a.txt", b"alpha")
        generate_manifest_v1(
            tmp_path, ["a.txt"], manifest_path=DEFAULT_MANIFEST_FILENAME
        )
        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--report-out",
                str(tmp_path / "dir_mf"),
            ]
        )
        assert rc == EXIT_USAGE_ERROR
        assert "Unable to write tamper report" in capsys.readouterr().err

        # Unsupported fmt in library -> ValueError.
        with pytest.raises(ValueError, match="Unsupported manifest format"):
            verify_bundle_report(tmp_path, DEFAULT_MANIFEST_FILENAME, fmt="xml")


class TestCoreutilsInterop:
    @pytest.mark.parametrize(
        "filename",
        [
            "plain.txt",
            "dir/with spaces/file name.txt",
            "unicode_\u65e5\u672c_\u00e9.txt",
            "back\\slash.txt",
            "line\nbreak.txt",
            "carriage\rreturn.txt",
            "combo\\a\nb\rc.txt",
        ],
    )
    def test_escape_unescape_and_line_codec_roundtrip(self, filename: str) -> None:
        digest = _sha256(filename.encode("utf-8"))
        escaped, needs_prefix = escape_coreutils_filename(filename)
        expected_prefix = any(ch in filename for ch in ("\\", "\n", "\r"))
        assert needs_prefix is expected_prefix

        if needs_prefix:
            assert unescape_coreutils_filename(escaped) == filename

        line = format_coreutils_line(digest, filename, binary=True)
        assert line.endswith("\n")
        assert line.startswith("\\") is expected_prefix
        parsed = parse_coreutils_manifest(line.encode("utf-8"))
        assert parsed == [
            {
                "path": filename,
                "sha256": digest,
                "binary": True,
                "size": None,
            }
        ]

    def test_coreutils_cli_emit_and_verify_roundtrip(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "b file.txt", b"beta\n")
        _write_bytes(tmp_path / "sub" / "caf\u00e9.txt", b"coffee\r\n")

        rc = cli_main(
            [
                "--root",
                str(tmp_path),
                "--write",
                "--format",
                MANIFEST_FORMAT_COREUTILS,
                "sub/caf\u00e9.txt",
                "b file.txt",
            ]
        )
        assert rc == EXIT_OK
        assert "format=coreutils" in capsys.readouterr().out

        sums_path = tmp_path / DEFAULT_COREUTILS_FILENAME
        raw_sums = sums_path.read_bytes()
        assert b"\r" not in raw_sums
        lines = raw_sums.decode("utf-8").splitlines()
        expected_beta = _sha256(b"beta\n")
        expected_coffee = _sha256(b"coffee\r\n")
        assert lines == [
            f"{expected_beta} *b file.txt",
            f"{expected_coffee} *sub/caf\u00e9.txt",
        ]

        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--format",
                MANIFEST_FORMAT_COREUTILS,
            ]
        )
        assert rc == EXIT_OK
        report = json.loads(capsys.readouterr().out)
        assert report["manifest_version"] == MANIFEST_FORMAT_COREUTILS
        assert report["manifest_path"] == DEFAULT_COREUTILS_FILENAME
        assert report["status"] == "verified"
        assert report["verified_count"] == 2
        assert report["failed_count"] == 0

    def test_coreutils_rejects_crlf_normalization_and_roundtrips_raw_crlf(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        raw_crlf = b"a\r\nb\r\n"
        _write_bytes(tmp_path / "note.txt", raw_crlf)

        with pytest.raises(ManifestError, match="strictly raw-byte SHA-256"):
            generate_coreutils_manifest(
                tmp_path,
                ["note.txt"],
                hash_normalization=NORMALIZATION_CRLF_TO_LF,
                manifest_path=DEFAULT_COREUTILS_FILENAME,
            )

        rc = cli_main(
            [
                "--root",
                str(tmp_path),
                "--write",
                "--format",
                MANIFEST_FORMAT_COREUTILS,
                "--normalization",
                NORMALIZATION_CRLF_TO_LF,
                "note.txt",
            ]
        )
        assert rc == EXIT_USAGE_ERROR
        assert "strictly raw-byte SHA-256" in capsys.readouterr().err

        content = generate_coreutils_manifest(
            tmp_path,
            ["note.txt"],
            manifest_path=DEFAULT_COREUTILS_FILENAME,
        )
        expected_raw = _sha256(raw_crlf)
        assert content == f"{expected_raw} *note.txt\n"

        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--format",
                MANIFEST_FORMAT_COREUTILS,
            ]
        )
        assert rc == EXIT_OK
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "verified"
        assert report["verified_count"] == 1
        assert report["failed_count"] == 0

    def test_coreutils_multi_failure_tamper_report(self, tmp_path: Path) -> None:
        ok_file = _write_bytes(tmp_path / "ok.txt", b"ok")
        bad_file = _write_bytes(tmp_path / "bad.txt", b"before")
        sums = (
            format_coreutils_line(_sha256(b"ok"), "ok.txt")
            + format_coreutils_line(_sha256(b"before"), "bad.txt")
            + format_coreutils_line(_sha256(b"gone"), "missing.txt")
            + format_coreutils_line("0" * 64, "../escape.txt")
            + format_coreutils_line("1" * 64, "..\\win_escape.txt")
        )
        _write_bytes(tmp_path / DEFAULT_COREUTILS_FILENAME, sums.encode("utf-8"))
        bad_file.write_bytes(b"after!")
        assert ok_file.exists()

        report = verify_bundle_report(
            tmp_path, DEFAULT_COREUTILS_FILENAME, fmt=MANIFEST_FORMAT_COREUTILS
        )
        assert report["status"] == "failed"
        assert report["total_files"] == 5
        assert report["verified_count"] == 1
        assert report["failed_count"] == 4
        assert [(f["path"], f["kind"]) for f in report["failures"]] == [
            ("../escape.txt", FAILURE_KIND_PATH_ESCAPE),
            ("..\\win_escape.txt", FAILURE_KIND_PATH_ESCAPE),
            ("bad.txt", FAILURE_KIND_MISMATCH),
            ("missing.txt", FAILURE_KIND_MISSING),
        ]

    @pytest.mark.parametrize(
        "bad_content",
        [
            b"",
            b"\n",
            b"\xef\xbb\xbf" + f"{'0' * 64} *a.txt\n".encode("utf-8"),
            b"\xff\xfe",
            b"not a checksum line\n",
            f"{'G' * 64} *a.txt\n".encode("utf-8"),
            f"{'A' * 64} *a.txt\n".encode("utf-8"),
            f"{'0' * 64}_*a.txt\n".encode("utf-8"),
            f"{'0' * 64} ?a.txt\n".encode("utf-8"),
            f"{'0' * 64} *\n".encode("utf-8"),
            f"\\{'0' * 64} *bad\\zescape.txt\n".encode("utf-8"),
            f"\\{'0' * 64} *trailing\\\n".encode("utf-8"),
            f"{'0' * 64} *bare\rcr.txt\n".encode("utf-8"),
            f"{'0' * 64} *dup.txt\n{'0' * 64} *dup.txt\n".encode("utf-8"),
            f"{'0' * 64} *dup.txt\n{'0' * 64} *Dup.txt\n".encode("utf-8"),
        ],
    )
    def test_malformed_coreutils_lines_exit_3(
        self,
        tmp_path: Path,
        bad_content: bytes,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _write_bytes(tmp_path / DEFAULT_COREUTILS_FILENAME, bad_content)
        rc = cli_main(
            [
                "verify",
                "--root",
                str(tmp_path),
                "--format",
                MANIFEST_FORMAT_COREUTILS,
            ]
        )
        assert rc == EXIT_MALFORMED
        assert "Malformed manifest error" in capsys.readouterr().err

    def test_coreutils_flag_guards_return_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write_bytes(tmp_path / "a.txt", b"alpha")
        rc = cli_main(
            [
                "--root",
                str(tmp_path),
                "--write",
                "--format",
                MANIFEST_FORMAT_COREUTILS,
                "--schema-version",
                "1",
                "a.txt",
            ]
        )
        assert rc == EXIT_USAGE_ERROR
        assert "only valid with --format json" in capsys.readouterr().err

        rc = cli_main(["--root", str(tmp_path), "--format", MANIFEST_FORMAT_COREUTILS])
        assert rc == EXIT_USAGE_ERROR
        assert "requires the 'verify' subcommand" in capsys.readouterr().err


class TestRawUtf8AndDeterminism:
    def test_stdout_raw_utf8_lf_under_cp1252_and_byte_identical(
        self, tmp_path: Path
    ) -> None:
        unicode_name = "log_\u65e5\u672c.txt"
        target = _write_bytes(tmp_path / unicode_name, b"original")
        _write_bytes(tmp_path / "gone_\u00e9.txt", b"bye")
        generate_manifest_v1(
            tmp_path,
            [unicode_name, "gone_\u00e9.txt"],
            manifest_path=DEFAULT_MANIFEST_FILENAME,
        )
        target.write_bytes(b"modified")
        (tmp_path / "gone_\u00e9.txt").unlink()

        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "cp1252"
        cmd = [
            sys.executable,
            "-m",
            "evidence_packager",
            "verify",
            "--root",
            str(tmp_path),
        ]

        run1 = subprocess.run(cmd, capture_output=True, env=env, check=False)
        run2 = subprocess.run(cmd, capture_output=True, env=env, check=False)

        assert run1.returncode == EXIT_INTEGRITY_FAILURE
        assert run2.returncode == EXIT_INTEGRITY_FAILURE
        assert run1.stdout == run2.stdout
        assert b"\r" not in run1.stdout
        assert run1.stdout.endswith(b"\n")

        report = json.loads(run1.stdout.decode("utf-8"))
        assert report["status"] == "failed"
        assert report["failed_count"] == 2
        assert [f["path"] for f in report["failures"]] == [
            "gone_\u00e9.txt",
            unicode_name,
        ]
