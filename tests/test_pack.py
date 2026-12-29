"""Unit and determinism tests for Slice 2 canonical ordering and zip ``pack``.

All fixtures are synthetic and contain no credentials or real PII.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from evidence_packager import (
    DEFAULT_MANIFEST_FILENAME,
    DETERMINISTIC_ZIP_COMPRESSION,
    DETERMINISTIC_ZIP_CREATE_SYSTEM,
    DETERMINISTIC_ZIP_DATE_TIME,
    DETERMINISTIC_ZIP_EXTERNAL_ATTR,
    DETERMINISTIC_ZIP_VERSION,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    MANIFEST_SCHEMA_VERSION_V1,
    NORMALIZATION_CRLF_TO_LF,
    NORMALIZATION_RAW,
    CaseMismatchError,
    MalformedManifestError,
    ManifestError,
    PathEscapeError,
    pack_bundle,
    verify_bundle_report,
    verify_packed_bundle,
    walk_bundle_files,
)
from evidence_packager.cli import main as cli_main


def _write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestWalkBundleFiles:
    def test_walk_returns_sorted_posix_paths_and_excludes_manifest(
        self, tmp_path: Path
    ) -> None:
        _write_bytes(tmp_path / "z.json", b'{"z": 1}\n')
        _write_bytes(tmp_path / "a" / "nested.bin", b"\x00\x01\x02")
        _write_bytes(tmp_path / "empty.txt", b"")
        _write_bytes(tmp_path / "M.txt", b"upper")
        _write_bytes(tmp_path / "m_lower.txt", b"lower")
        _write_bytes(tmp_path / DEFAULT_MANIFEST_FILENAME, b"{}\n")

        result = walk_bundle_files(tmp_path, exclude=(DEFAULT_MANIFEST_FILENAME,))
        assert result == ["M.txt", "a/nested.bin", "empty.txt", "m_lower.txt", "z.json"]

    def test_walk_rejects_case_collision_on_case_sensitive_fs(
        self, tmp_path: Path
    ) -> None:
        if os.name == "nt":
            pytest.skip("Windows NTFS is case-insensitive by default")
        _write_bytes(tmp_path / "Report.txt", b"one")
        _write_bytes(tmp_path / "report.txt", b"two")
        with pytest.raises(CaseMismatchError, match="Case-colliding path"):
            walk_bundle_files(tmp_path)

    def test_walk_rejects_windows_reserved_name_and_trailing_dot_via_mock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_bytes(tmp_path / "ok.txt", b"ok")
        orig_walk = os.walk

        for bad_name in ("CON.txt", "bad.", "bad ", "file:ads"):

            def _fake_walk(
                top: Path | str,
                topdown: bool = True,
                followlinks: bool = False,
                _name: str = bad_name,
            ):
                yield str(top), [], [_name]

            monkeypatch.setattr(os, "walk", _fake_walk)
            with pytest.raises(PathEscapeError):
                walk_bundle_files(tmp_path)

        monkeypatch.setattr(os, "walk", orig_walk)

    def test_walk_rejects_symlink_file_and_dir(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        target = _write_bytes(tmp_path / "outside.txt", b"secret")
        link_file = bundle / "sym.txt"
        try:
            link_file.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"OS does not permit creating symlinks here: {exc}")

        with pytest.raises(PathEscapeError, match="Symlink or junction"):
            walk_bundle_files(bundle)

        link_file.unlink()
        inner_dir = _write_bytes(tmp_path / "inner_dir" / "a.txt", b"a").parent
        link_dir = bundle / "symdir"
        link_dir.symlink_to(inner_dir, target_is_directory=True)
        with pytest.raises(PathEscapeError, match="Symlink or junction"):
            walk_bundle_files(bundle)

    def test_walk_rejects_internal_symlink(self, tmp_path: Path) -> None:
        real = _write_bytes(tmp_path / "real.txt", b"data")
        internal_link = tmp_path / "alias.txt"
        try:
            internal_link.symlink_to(real)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"OS does not permit creating symlinks here: {exc}")

        with pytest.raises(PathEscapeError, match="Symlink or junction"):
            walk_bundle_files(tmp_path)

    def test_walk_rejects_ntfs_junction_if_supported(self, tmp_path: Path) -> None:
        if os.name != "nt":
            pytest.skip("NTFS junctions only exist on Windows")
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        outside = tmp_path / "outside_dir"
        _write_bytes(outside / "secret.txt", b"secret")
        junction = bundle / "junc"

        proc = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            pytest.skip(f"Unable to create NTFS junction: {proc.stderr.strip()}")

        try:
            with pytest.raises(PathEscapeError, match="Symlink or junction"):
                walk_bundle_files(bundle)
            with pytest.raises(PathEscapeError, match="Symlink or junction"):
                pack_bundle(bundle, tmp_path / "out.zip", ["junc/secret.txt"])
        finally:
            if junction.exists():
                os.rmdir(junction)

    def test_walk_rejects_non_regular_file_via_mock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_bytes(tmp_path / "fifo_like", b"")
        orig_lstat = os.lstat

        class _FakeStat:
            st_mode = stat.S_IFIFO | 0o644
            st_file_attributes = 0

        def _fake_lstat(path: Path | str, *args: object, **kwargs: object):
            if Path(path).name == "fifo_like":
                return _FakeStat()
            return orig_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", _fake_lstat)
        with pytest.raises(ManifestError, match="not a regular file"):
            walk_bundle_files(tmp_path)


class TestDeterministicPack:
    def _build_fixture(self, root: Path, mtime: float) -> list[str]:
        files = {
            "z.json": b'{"ok": true}\n',
            "notes.txt": b"hello world\n",
            "empty.txt": b"",
            "a/nested.bin": b"\x00\x01\x02\x03",
            "sub/caf\u00e9.txt": b"coffee\n",
        }
        for rel, data in files.items():
            path = _write_bytes(root / rel, data)
            os.utime(path, (mtime, mtime))
        return list(files.keys())

    def test_pack_twice_shuffled_orders_and_diff_mtimes_byte_identical(
        self, tmp_path: Path
    ) -> None:
        root_a = tmp_path / "bundle_a"
        root_b = tmp_path / "bundle_b"
        order_a = self._build_fixture(root_a, mtime=1_600_000_000.0)
        order_b = list(reversed(self._build_fixture(root_b, mtime=1_750_000_000.0)))

        zip_a = tmp_path / "out_a.zip"
        zip_b = tmp_path / "out_b.zip"
        zip_walk = tmp_path / "out_walk.zip"

        res_a = pack_bundle(root_a, zip_a, order_a)
        res_b = pack_bundle(root_b, zip_b, order_b)
        res_walk = pack_bundle(root_b, zip_walk)

        bytes_a = zip_a.read_bytes()
        bytes_b = zip_b.read_bytes()
        bytes_walk = zip_walk.read_bytes()

        assert bytes_a == bytes_b == bytes_walk
        assert res_a.archive_sha256 == _sha256(bytes_a)
        assert res_b.archive_sha256 == res_a.archive_sha256
        assert res_walk.archive_sha256 == res_a.archive_sha256
        assert res_a.archive_size == len(bytes_a)
        assert res_a.file_count == 5
        assert res_a.member_count == 6
        assert res_a.manifest_path == DEFAULT_MANIFEST_FILENAME
        assert res_a.hash_normalization == NORMALIZATION_RAW

    def test_zip_headers_normalized_and_members_sorted(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        self._build_fixture(bundle, mtime=1_700_000_000.0)
        archive = tmp_path / "bundle.zip"
        pack_bundle(bundle, archive)

        expected_members = sorted(
            [
                "a/nested.bin",
                "empty.txt",
                DEFAULT_MANIFEST_FILENAME,
                "notes.txt",
                "sub/caf\u00e9.txt",
                "z.json",
            ]
        )

        with zipfile.ZipFile(archive, "r") as zf:
            assert zf.comment == b""
            infos = zf.infolist()
            assert [info.filename for info in infos] == expected_members
            for info in infos:
                assert info.date_time == DETERMINISTIC_ZIP_DATE_TIME
                assert info.create_system == DETERMINISTIC_ZIP_CREATE_SYSTEM
                assert info.create_version == DETERMINISTIC_ZIP_VERSION
                assert info.extract_version == DETERMINISTIC_ZIP_VERSION
                assert info.external_attr == DETERMINISTIC_ZIP_EXTERNAL_ATTR
                assert info.internal_attr == 0
                assert info.reserved == 0
                assert info.volume == 0
                assert info.compress_type == DETERMINISTIC_ZIP_COMPRESSION
                assert info.extra == b""
                assert info.comment == b""

            manifest_bytes = zf.read(DEFAULT_MANIFEST_FILENAME)
            assert b"\r" not in manifest_bytes
            assert manifest_bytes.endswith(b"\n")
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            assert manifest["manifest_version"] == MANIFEST_SCHEMA_VERSION_V1
            assert manifest["hash_normalization"] == NORMALIZATION_RAW
            assert [item["path"] for item in manifest["files"]] == [
                "a/nested.bin",
                "empty.txt",
                "notes.txt",
                "sub/caf\u00e9.txt",
                "z.json",
            ]

        report = verify_packed_bundle(archive)
        assert report["status"] == "verified"
        assert report["total_files"] == 5
        assert report["verified_count"] == 5
        assert report["failed_count"] == 0

    def test_crlf_vs_lf_behavior_per_declared_mode(self, tmp_path: Path) -> None:
        crlf_root = tmp_path / "crlf"
        lf_root = tmp_path / "lf"
        _write_bytes(crlf_root / "doc.txt", b"line1\r\nline2\r\n")
        _write_bytes(lf_root / "doc.txt", b"line1\nline2\n")

        # Raw default: EOL difference MUST produce distinct manifest and zip digests.
        raw_crlf_zip = tmp_path / "raw_crlf.zip"
        raw_lf_zip = tmp_path / "raw_lf.zip"
        res_raw_crlf = pack_bundle(crlf_root, raw_crlf_zip)
        res_raw_lf = pack_bundle(lf_root, raw_lf_zip)
        assert res_raw_crlf.archive_sha256 != res_raw_lf.archive_sha256
        with (
            zipfile.ZipFile(raw_crlf_zip, "r") as zc,
            zipfile.ZipFile(raw_lf_zip, "r") as zl,
        ):
            assert zc.read(DEFAULT_MANIFEST_FILENAME) != zl.read(
                DEFAULT_MANIFEST_FILENAME
            )
            assert zc.read("doc.txt") == b"line1\r\nline2\r\n"
            assert zl.read("doc.txt") == b"line1\nline2\n"

        # Declared CRLF->LF mode: manifests match byte-for-byte while raw zip member
        # bytes are preserved and both archives roundtrip-verify cleanly.
        norm_crlf_zip = tmp_path / "norm_crlf.zip"
        norm_lf_zip = tmp_path / "norm_lf.zip"
        res_norm_crlf = pack_bundle(
            crlf_root, norm_crlf_zip, hash_normalization=NORMALIZATION_CRLF_TO_LF
        )
        res_norm_lf = pack_bundle(
            lf_root, norm_lf_zip, hash_normalization=NORMALIZATION_CRLF_TO_LF
        )
        assert res_norm_crlf.archive_sha256 != res_norm_lf.archive_sha256
        with (
            zipfile.ZipFile(norm_crlf_zip, "r") as zc,
            zipfile.ZipFile(norm_lf_zip, "r") as zl,
        ):
            assert zc.read(DEFAULT_MANIFEST_FILENAME) == zl.read(
                DEFAULT_MANIFEST_FILENAME
            )
            manifest = json.loads(zc.read(DEFAULT_MANIFEST_FILENAME).decode("utf-8"))
            assert manifest["files"][0]["size"] == len(b"line1\nline2\n")
            assert manifest["files"][0]["sha256"] == _sha256(b"line1\nline2\n")
            assert zc.read("doc.txt") == b"line1\r\nline2\r\n"
            assert zl.read("doc.txt") == b"line1\nline2\n"

        assert verify_packed_bundle(norm_crlf_zip)["status"] == "verified"
        assert verify_packed_bundle(norm_lf_zip)["status"] == "verified"

        # Re-packing identical CRLF fixture twice under normalized mode is byte-identical.
        norm_crlf_zip_2 = tmp_path / "norm_crlf_2.zip"
        res_norm_crlf_2 = pack_bundle(
            crlf_root, norm_crlf_zip_2, hash_normalization=NORMALIZATION_CRLF_TO_LF
        )
        assert res_norm_crlf_2.archive_sha256 == res_norm_crlf.archive_sha256

    def test_pack_auto_walk_skips_existing_manifest_and_unpacks_to_verify(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "a.txt", b"alpha\n")
        _write_bytes(bundle / DEFAULT_MANIFEST_FILENAME, b'{"stale": true}\n')

        archive = tmp_path / "bundle.zip"
        result = pack_bundle(bundle, archive)
        assert result.file_count == 1
        assert result.member_count == 2

        unpack_dir = tmp_path / "unpacked"
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(unpack_dir)

        report = verify_bundle_report(unpack_dir, DEFAULT_MANIFEST_FILENAME)
        assert report["status"] == "verified"
        assert report["verified_count"] == 1

    def test_pack_rejects_unsafe_inputs_and_output_paths(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "a.txt", b"alpha")

        with pytest.raises(PathEscapeError, match="inside bundle root"):
            pack_bundle(bundle, bundle / "inside.zip")

        out_dir = tmp_path / "out_dir"
        out_dir.mkdir()
        with pytest.raises(IsADirectoryError):
            pack_bundle(bundle, out_dir)

        with pytest.raises(PathEscapeError, match="include itself"):
            pack_bundle(bundle, tmp_path / "self.zip", [DEFAULT_MANIFEST_FILENAME])

        with pytest.raises(ManifestError, match="Duplicate path"):
            pack_bundle(bundle, tmp_path / "dup.zip", ["a.txt", "a.txt"])

        with pytest.raises(CaseMismatchError, match="Case-colliding path"):
            pack_bundle(bundle, tmp_path / "case.zip", ["a.txt", "A.txt"])

        with pytest.raises(TypeError, match="not str or bytes"):
            pack_bundle(bundle, tmp_path / "str.zip", "a.txt")

        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        with pytest.raises(ManifestError, match="No regular files"):
            pack_bundle(empty_dir, tmp_path / "empty.zip")

        for bad_path in (
            "../outside.txt",
            "/etc/passwd",
            "C:/win.ini",
            "sub\\a.txt",
            "NUL",
            "a.txt:stream",
            "a.txt.",
            "a.txt ",
        ):
            with pytest.raises(PathEscapeError):
                pack_bundle(bundle, tmp_path / "bad.zip", [bad_path])

    def test_pack_cli_roundtrip_and_utf8_lf_stdio(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "b.txt", b"beta\n")
        _write_bytes(bundle / "a.txt", b"alpha\n")
        archive = tmp_path / "out.zip"

        rc = cli_main(
            [
                "pack",
                "--root",
                str(bundle),
                "--out",
                str(archive),
                "b.txt",
                "a.txt",
            ]
        )
        assert rc == EXIT_OK
        out = capsys.readouterr().out
        assert out.endswith("\n")
        assert "\r" not in out
        assert "Packed 2 files" in out
        expected_sha = _sha256(archive.read_bytes())
        assert expected_sha in out

        # Usage error (missing --out) exits 1, NOT argparse's 2.
        rc_bad = cli_main(["pack", "--root", str(bundle)])
        assert rc_bad == EXIT_USAGE_ERROR
        assert "Usage error" in capsys.readouterr().err

        # Subprocess under cp1252 emits valid raw UTF-8 LF output.
        unicode_name = "doc_\u65e5\u672c.txt"
        _write_bytes(bundle / unicode_name, b"jp\n")
        archive_jp = tmp_path / "jp_\u65e5\u672c.zip"
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "cp1252"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "evidence_packager",
                "pack",
                "--root",
                str(bundle),
                "--out",
                str(archive_jp),
            ],
            capture_output=True,
            env=env,
            check=False,
        )
        assert proc.returncode == EXIT_OK
        assert b"\r" not in proc.stdout
        assert archive_jp.name in proc.stdout.decode("utf-8")
        assert verify_packed_bundle(archive_jp)["status"] == "verified"

    def test_verify_packed_bundle_rejects_tampered_and_unsafe_archives(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "a.txt", b"alpha")
        archive = tmp_path / "good.zip"
        pack_bundle(bundle, archive)

        # Tampered content -> report status="failed", mismatch failure.
        tampered = tmp_path / "tampered.zip"
        with (
            zipfile.ZipFile(archive, "r") as zin,
            zipfile.ZipFile(tampered, "w") as zout,
        ):
            for info in zin.infolist():
                data = b"TAMPER" if info.filename == "a.txt" else zin.read(info)
                zout.writestr(info, data)
        report = verify_packed_bundle(tampered)
        assert report["status"] == "failed"
        assert report["failed_count"] == 1
        assert report["failures"][0]["kind"] == "mismatch"

        # Zip-slip traversal member rejected.
        zipslip = tmp_path / "zipslip.zip"
        with zipfile.ZipFile(zipslip, "w") as zf:
            zf.writestr("../evil.txt", b"evil")
        with pytest.raises(PathEscapeError):
            verify_packed_bundle(zipslip)

        # Symlink archive member rejected.
        symzip = tmp_path / "sym.zip"
        with zipfile.ZipFile(symzip, "w") as zf:
            info = zipfile.ZipInfo("link.txt")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, b"/etc/passwd")
        with pytest.raises(PathEscapeError, match="Non-regular archive member"):
            verify_packed_bundle(symzip)

        # Duplicate archive member rejected.
        dupzip = tmp_path / "dup.zip"
        with zipfile.ZipFile(dupzip, "w") as zf:
            zf.writestr("a.txt", b"one")
            with pytest.warns(UserWarning, match="Duplicate name"):
                zf.writestr("a.txt", b"two")
        with pytest.raises(MalformedManifestError, match="Duplicate archive member"):
            verify_packed_bundle(dupzip)

        # Missing manifest rejected.
        nomanifest = tmp_path / "nomanifest.zip"
        with zipfile.ZipFile(nomanifest, "w") as zf:
            zf.writestr("a.txt", b"one")
        with pytest.raises(FileNotFoundError, match="not found in archive"):
            verify_packed_bundle(nomanifest)
