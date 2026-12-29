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
                onerror: object = None,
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
            st_reparse_tag = 0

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
        with pytest.raises(MalformedManifestError, match="Duplicate path in archive"):
            verify_packed_bundle(dupzip)

        # Missing manifest rejected.
        nomanifest = tmp_path / "nomanifest.zip"
        with zipfile.ZipFile(nomanifest, "w") as zf:
            zf.writestr("a.txt", b"one")
        with pytest.raises(FileNotFoundError, match="not found in archive"):
            verify_packed_bundle(nomanifest)

    def test_verify_packed_bundle_rejects_unlisted_extra_member_and_dos_dir(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "a.txt", b"alpha")
        archive = tmp_path / "good.zip"
        pack_bundle(bundle, archive)

        # Unlisted extra archive member injected alongside valid manifest.
        extra_zip = tmp_path / "extra.zip"
        with (
            zipfile.ZipFile(archive, "r") as zin,
            zipfile.ZipFile(extra_zip, "w") as zout,
        ):
            for info in zin.infolist():
                zout.writestr(info, zin.read(info))
            zout.writestr("unlisted-payload.txt", b"injected")
        with pytest.raises(MalformedManifestError, match="Unlisted extra archive"):
            verify_packed_bundle(extra_zip)

        # MS-DOS directory attribute (0x10) with zero POSIX file type and no trailing '/'.
        dos_dir_zip = tmp_path / "dosdir.zip"
        with zipfile.ZipFile(dos_dir_zip, "w") as zf:
            info = zipfile.ZipInfo("sneaky_dir")
            info.create_system = 0
            info.external_attr = 0x10
            zf.writestr(info, b"")
        with pytest.raises(PathEscapeError, match="Directory archive member"):
            verify_packed_bundle(dos_dir_zip)

        # Trailing slash directory entry rejected.
        slash_dir_zip = tmp_path / "slashdir.zip"
        with zipfile.ZipFile(slash_dir_zip, "w") as zf:
            zf.writestr("subdir/", b"")
        with pytest.raises(PathEscapeError):
            verify_packed_bundle(slash_dir_zip)

    def test_verify_packed_bundle_enforces_streaming_caps_and_spoofed_header(
        self, tmp_path: Path
    ) -> None:
        import struct

        bundle = tmp_path / "bundle"
        payload = b"A" * (128 * 1024)  # 128 KiB highly compressible payload
        _write_bytes(bundle / "big.txt", payload)
        _write_bytes(bundle / "small.txt", b"tiny")
        archive = tmp_path / "capped.zip"
        pack_bundle(bundle, archive)

        # Member count cap.
        with pytest.raises(ManifestError, match="exceeding max_members"):
            verify_packed_bundle(archive, max_members=2)

        # Per-member byte cap (honest header).
        with pytest.raises(ManifestError, match="exceeds max_member_bytes"):
            verify_packed_bundle(archive, max_member_bytes=1024)

        # Total extracted byte cap.
        with pytest.raises(ManifestError, match="exceeds max_total_bytes"):
            verify_packed_bundle(
                archive, max_member_bytes=200_000, max_total_bytes=1024
            )

        # Invalid cap parameters rejected.
        for kwargs in (
            {"max_members": 0},
            {"max_members": True},
            {"max_member_bytes": -1},
            {"max_total_bytes": False},
        ):
            with pytest.raises(ValueError):
                verify_packed_bundle(archive, **kwargs)  # type: ignore[arg-type]

        # Spoofed central-directory AND local-header uncompressed size (set to 1 byte)
        # must still fail closed before exceeding caps (CPython raises BadZipFile on
        # CRC mismatch during the bounded chunk read).
        orig_bytes = archive.read_bytes()
        target_size = struct.pack("<I", len(payload))
        assert orig_bytes.count(target_size) >= 2
        spoofed_1 = orig_bytes.replace(target_size, struct.pack("<I", 1))
        spoofed_1_zip = tmp_path / "spoofed_1.zip"
        spoofed_1_zip.write_bytes(spoofed_1)
        with pytest.raises((ManifestError, zipfile.BadZipFile)):
            verify_packed_bundle(spoofed_1_zip, max_member_bytes=1024)

        # Even if a decompressor stream ignores a spoofed header file_size=1 and
        # yields full 64 KiB chunks, the live byte counter fails closed with ManifestError.
        class _SpoofedStream:
            def __init__(self, data: bytes) -> None:
                self._pos = 0
                self._data = data

            def __enter__(self) -> _SpoofedStream:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                if self._pos >= len(self._data):
                    return b""
                end = len(self._data) if n < 0 else self._pos + n
                chunk = self._data[self._pos : end]
                self._pos = end
                return chunk

        orig_open = zipfile.ZipFile.open

        def _fake_open(self: zipfile.ZipFile, name, mode="r", *args, **kwargs):
            info = name if isinstance(name, zipfile.ZipInfo) else self.getinfo(name)
            if info.filename == "big.txt":
                info.file_size = 1
                return _SpoofedStream(payload)
            return orig_open(self, name, mode, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(zipfile.ZipFile, "open", _fake_open)
            with pytest.raises(ManifestError, match="exceeds max_member_bytes"):
                verify_packed_bundle(archive, max_member_bytes=1024)

    def test_verify_packed_bundle_rejects_malformed_manifest_before_extracting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bad_mf_zip = tmp_path / "bad_mf.zip"
        with zipfile.ZipFile(bad_mf_zip, "w") as zf:
            zf.writestr(DEFAULT_MANIFEST_FILENAME, b"{not json")
            zf.writestr("payload.txt", b"should-not-extract")

        opened: list[str] = []
        orig_open = zipfile.ZipFile.open

        def _spy_open(self: zipfile.ZipFile, name, mode="r", *args, **kwargs):
            entry = name.filename if isinstance(name, zipfile.ZipInfo) else str(name)
            opened.append(entry)
            return orig_open(self, name, mode, *args, **kwargs)

        monkeypatch.setattr(zipfile.ZipFile, "open", _spy_open)
        with pytest.raises(MalformedManifestError):
            verify_packed_bundle(bad_mf_zip)
        assert opened == [DEFAULT_MANIFEST_FILENAME]

    def test_walk_onerror_propagates_oserror(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _failing_walk(top, topdown=True, onerror=None, followlinks=False):
            if onerror is not None:
                onerror(PermissionError("simulated unreadable directory"))
            return iter(())

        monkeypatch.setattr(os, "walk", _failing_walk)
        with pytest.raises(PermissionError, match="simulated unreadable directory"):
            walk_bundle_files(tmp_path)

    def test_prefix_case_and_file_vs_dir_collisions_rejected(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "Dir" / "x.txt", b"x")
        _write_bytes(bundle / "sub", b"file")

        # Directory-prefix case collision in pack_bundle.
        with pytest.raises(CaseMismatchError, match="Directory-prefix case collision"):
            pack_bundle(bundle, tmp_path / "pc.zip", ["Dir/x.txt", "dir/y.txt"])

        # File-vs-directory collision in pack_bundle (both orders).
        with pytest.raises(PathEscapeError, match="File-vs-directory"):
            pack_bundle(bundle, tmp_path / "fd1.zip", ["sub", "sub/child.txt"])
        with pytest.raises(PathEscapeError, match="File-vs-directory"):
            pack_bundle(bundle, tmp_path / "fd2.zip", ["sub/child.txt", "sub"])

        # Directory-prefix case collision and file-vs-dir collision in verify_packed_bundle.
        dir_case_zip = tmp_path / "dircase.zip"
        with zipfile.ZipFile(dir_case_zip, "w") as zf:
            zf.writestr("Dir/x.txt", b"x")
            zf.writestr("dir/y.txt", b"y")
        with pytest.raises(CaseMismatchError, match="Directory-prefix case collision"):
            verify_packed_bundle(dir_case_zip)

        file_dir_zip = tmp_path / "filedir.zip"
        with zipfile.ZipFile(file_dir_zip, "w") as zf:
            zf.writestr("sub", b"file")
            zf.writestr("sub/child.txt", b"child")
        with pytest.raises(PathEscapeError, match="File-vs-directory"):
            verify_packed_bundle(file_dir_zip)

    def test_pack_rejects_explicit_empty_paths_and_out_inside_root_junction(
        self, tmp_path: Path
    ) -> None:
        bundle = tmp_path / "bundle"
        _write_bytes(bundle / "a.txt", b"alpha")

        # Explicit empty list MUST raise instead of falling back to auto-walk.
        with pytest.raises(ManifestError, match="at least one file"):
            pack_bundle(bundle, tmp_path / "empty_list.zip", [])

        # Output inside bundle via NTFS junction pointing outside MUST be rejected.
        if os.name == "nt":
            outside = tmp_path / "outside_out"
            outside.mkdir()
            junc = bundle / "out_junc"
            proc = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(junc), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                try:
                    with pytest.raises(PathEscapeError, match="inside bundle root"):
                        pack_bundle(bundle, junc / "escaped.zip", ["a.txt"])
                    with pytest.raises(PathEscapeError, match="symlink or junction"):
                        pack_bundle(bundle, junc, ["a.txt"])
                finally:
                    if junc.exists():
                        os.rmdir(junc)

    def test_pack_streaming_crlf_boundary_across_64k_chunk(
        self, tmp_path: Path
    ) -> None:
        # Place '\r' at byte 65535 and '\n' at byte 65536 (chunk boundary).
        raw = b"x" * 65535 + b"\r\n" + b"y" * 100
        expected_norm = b"x" * 65535 + b"\n" + b"y" * 100
        bundle = tmp_path / "boundary"
        _write_bytes(bundle / "edge.txt", raw)

        archive = tmp_path / "boundary.zip"
        pack_bundle(bundle, archive, hash_normalization=NORMALIZATION_CRLF_TO_LF)
        with zipfile.ZipFile(archive, "r") as zf:
            manifest = json.loads(zf.read(DEFAULT_MANIFEST_FILENAME).decode("utf-8"))
            entry = manifest["files"][0]
            assert entry["size"] == len(expected_norm)
            assert entry["sha256"] == _sha256(expected_norm)
            assert zf.read("edge.txt") == raw

        assert verify_packed_bundle(archive)["status"] == "verified"

    def test_verify_packed_bundle_manifest_over_64k_and_half_total_cap(
        self, tmp_path: Path
    ) -> None:
        # Regression test: _read_zip_member_capped must compare cumulative
        # member_bytes against total_remaining (not already-decremented total_rem),
        # so a manifest > 64 KiB that exceeds max_total_bytes / 2 still verifies
        # when total uncompressed size fits within max_total_bytes.
        bundle = tmp_path / "large_mf"
        # Create enough entries with long filenames so evidence-manifest.json > 64 KiB.
        file_count = 350
        for idx in range(file_count):
            name = f"dir_{idx:03d}/" + ("segment_" * 10) + f"{idx:03d}.txt"
            _write_bytes(bundle / name, b"x")

        archive = tmp_path / "large_mf.zip"
        pack_bundle(bundle, archive)

        with zipfile.ZipFile(archive, "r") as zf:
            mf_size = zf.getinfo(DEFAULT_MANIFEST_FILENAME).file_size
            total_size = sum(info.file_size for info in zf.infolist())

        assert mf_size > 65_536
        # Choose max_total_bytes so mf_size > max_total_bytes / 2 AND total_size <= max_total_bytes.
        assert mf_size * 2 > total_size
        cap_total = total_size
        report = verify_packed_bundle(
            archive,
            max_member_bytes=mf_size,
            max_total_bytes=cap_total,
        )
        assert report["status"] == "verified"
        assert report["verified_count"] == file_count

        # And cap_total - 1 must fail closed.
        with pytest.raises(ManifestError, match="exceeds max_total_bytes"):
            verify_packed_bundle(
                archive,
                max_member_bytes=mf_size,
                max_total_bytes=cap_total - 1,
            )
