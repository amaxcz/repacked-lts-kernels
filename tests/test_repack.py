"""Unit tests for deb_utils, repack, and apt_repo."""

from __future__ import annotations

import base64
import datetime
import email.message
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from compression import zstd
from unittest import mock

import apt_repo
import deb_utils
import release_notes
import repack


class _FakeHTTPResponse:
    """Minimal HTTP response context manager for mocking ``urllib.request.urlopen``."""

    def __init__(self, status: int, payload: bytes) -> None:
        self.status = status
        self._buf = io.BytesIO(payload)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_sample_deb(
    dest: pathlib.Path,
    files: dict[str, bytes],
    control_fields: dict[str, str] | None = None,
    data_compression: str = "zst",
    symlinks: dict[str, str] | None = None,
    hardlinks: dict[str, str] | None = None,
) -> None:
    """Build a synthetic ``.deb`` fixture for unit tests."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        seen_dirs: set[str] = {"./"}
        root_dir = tarfile.TarInfo("./")
        root_dir.type = tarfile.DIRTYPE
        root_dir.mode = 0o755
        tar.addfile(root_dir)

        for rel_path, data in files.items():
            parts = rel_path.strip("./").split("/")
            cur = "."
            for part in parts[:-1]:
                cur = f"{cur}/{part}"
                if f"{cur}/" not in seen_dirs:
                    seen_dirs.add(f"{cur}/")
                    dinfo = tarfile.TarInfo(f"{cur}/")
                    dinfo.type = tarfile.DIRTYPE
                    dinfo.mode = 0o755
                    tar.addfile(dinfo)
            info = tarfile.TarInfo(rel_path)
            info.mode = 0o644
            info.size = len(data)
            info.uid = 1000
            info.gid = 1000
            tar.addfile(info, io.BytesIO(data))

        for link_path, target in (symlinks or {}).items():
            info = tarfile.TarInfo(link_path)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mode = 0o777
            tar.addfile(info)

        for link_path, target in (hardlinks or {}).items():
            info = tarfile.TarInfo(link_path)
            info.type = tarfile.LNKTYPE
            info.linkname = target
            tar.addfile(info)

    raw_tar = tar_buf.getvalue()
    if data_compression == "zst":
        member_name = "data.tar.zst"
        data_bytes = zstd.compress(raw_tar)
    elif data_compression == "xz":
        member_name = "data.tar.xz"
        data_bytes = lzma.compress(raw_tar, format=lzma.FORMAT_XZ)
    else:
        raise ValueError(data_compression)

    ctrl = control_fields or {"Package": "dummy", "Version": "1.0", "Architecture": "amd64"}
    ctrl_bytes = ("\n".join(f"{k}: {v}" for k, v in ctrl.items()) + "\n").encode("utf-8")

    control_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=control_buf, mode="wb") as gf:
        with tarfile.open(fileobj=gf, mode="w", format=tarfile.GNU_FORMAT) as tar:
            cinfo = tarfile.TarInfo("./control")
            cinfo.size = len(ctrl_bytes)
            tar.addfile(cinfo, io.BytesIO(ctrl_bytes))

    with dest.open("wb") as fh:
        fh.write(deb_utils.AR_MAGIC)
        for name, payload in (
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", control_buf.getvalue()),
            (member_name, data_bytes),
        ):
            fh.write(deb_utils.format_ar_header(name, len(payload), 0))
            fh.write(payload)
            if len(payload) % 2 == 1:
                fh.write(b"\n")


def _read_ar_members(deb_path: pathlib.Path) -> list[tuple[str, bytes]]:
    """Parse ``ar`` archive members independently to validate output structure."""
    members: list[tuple[str, bytes]] = []
    with deb_path.open("rb") as fh:
        assert fh.read(len(deb_utils.AR_MAGIC)) == deb_utils.AR_MAGIC
        while True:
            hdr = fh.read(60)
            if not hdr:
                break
            name = hdr[0:16].decode("ascii").rstrip(" ").rstrip("/")
            size = int(hdr[48:58].decode("ascii").strip())
            payload = fh.read(size)
            if size % 2 == 1:
                fh.read(1)
            members.append((name, payload))
    return members


class ConfigAndParsingTests(unittest.TestCase):
    """Tests for TOML config validation, Release/Packages parsing, and version ordering."""

    def test_load_config_toml(self) -> None:
        """Verify config.toml loads package, security, APT, and target sections cleanly."""
        cfg = deb_utils.load_config(pathlib.Path(__file__).resolve().parent.parent / "config.toml")
        self.assertEqual(cfg.package.name_suffix, "-legacy")
        self.assertEqual(cfg.package.version_suffix, "amaxcz")
        self.assertEqual(cfg.security.verify_upstream_sig, "auto")
        self.assertEqual(cfg.apt.suite, "legacy")
        self.assertEqual([t.id for t in cfg.targets], ["5.15-lts", "6.8-lts", "7.0-lts"])

    def test_load_config_validation_errors(self) -> None:
        """Verify invalid TOML, bad presets, and duplicate target IDs raise RepackError."""
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "bad.toml"
            p.write_text("[package\n", encoding="utf-8")
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.load_config(p)

            p.write_text("[package]\nxz_preset = 99\n", encoding="utf-8")
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.load_config(p)

            p.write_text(
                '[[targets]]\nid = "a"\nsuite = "s1"\n[[targets]]\nid = "a"\nsuite = "s2"\n',
                encoding="utf-8",
            )
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.load_config(p)

        with self.assertRaises(deb_utils.RepackError):
            deb_utils.load_config(pathlib.Path("/nonexistent/config.toml"))

    def test_format_repacked_version(self) -> None:
        """Verify repacked version includes suffix and UTC timestamp."""
        pkg_cfg = deb_utils.PackageConfig(version_suffix="amaxcz", append_timestamp=True)
        dt = datetime.datetime(2026, 11, 28, 17, 30, tzinfo=datetime.timezone.utc)
        self.assertEqual(
            repack.format_repacked_version("6.8.0-151.151", pkg_cfg, now_utc=dt),
            "6.8.0-151.151+amaxcz.20261128.1730",
        )

    def test_parse_release_and_packages_with_crlf_and_malformed(self) -> None:
        """Verify CRLF handling, folded lines, newest selection, and malformed entry skipping."""
        digest_a = "a" * 64
        release_text = (
            "Suite: noble-security\r\n"
            "SHA256:\r\n"
            f" {digest_a} 12345 main/binary-amd64/Packages.gz\r\n"
        )
        artifacts = deb_utils.parse_release_sha256(release_text)
        self.assertEqual(artifacts["main/binary-amd64/Packages.gz"].size, 12345)

        sha1, sha2, sha3 = "1" * 64, "2" * 64, "3" * 64
        packages_text = (
            "Package: bad-entry\r\nVersion: 1.0\r\nFilename: pool/bad.deb\r\nSize: notanint\r\nSHA256: zzz\r\n\r\n"
            "Package: linux-image-generic\r\n"
            "Version: 6.8.0-48.48\r\n"
            "Depends: linux-image-6.8.0-48-generic\r\n"
            "Filename: pool/a.deb\r\nSize: 100\r\n"
            f"SHA256: {sha1}\r\n\r\n"
            "Package: linux-image-generic\r\n"
            "Version: 6.8.0-49.49\r\n"
            "Depends: linux-image-6.8.0-49-generic\r\n"
            "Description: line one\r\n folded line two\r\n"
            "Filename: pool/b.deb\r\nSize: 100\r\n"
            f"SHA256: {sha2}\r\n\r\n"
            "Package: linux-image-6.8.0-49-generic\r\n"
            "Version: 6.8.0-49.49\r\n"
            "Filename: pool/c.deb\r\nSize: 2000\r\n"
            f"SHA256: {sha3}\r\n\r\n"
            "Package: linux-image-unsigned-6.8.0-49-generic\r\n"
            "Version: 6.8.0-49.49\r\n"
            "Filename: pool/c-unsigned.deb\r\nSize: 2100\r\n"
            f"SHA256: {sha3}\r\n\r\n"
            "Package: linux-modules-6.8.0-49-generic\r\n"
            "Version: 6.8.0-49.49\r\n"
            "Filename: pool/d.deb\r\nSize: 3000\r\n"
            f"SHA256: {sha3}\r\n"
        )
        pkgs = deb_utils.parse_packages_index(packages_text)
        self.assertNotIn("bad-entry", pkgs)
        self.assertIn("folded line two", pkgs["linux-image-generic"].raw_fields["Description"])
        abi, img, mod, extra = repack.resolve_kernel_packages(pkgs)
        self.assertEqual(abi, "6.8.0-49-generic")
        self.assertEqual(img.name, "linux-image-6.8.0-49-generic")
        self.assertEqual(img.version, "6.8.0-49.49")
        self.assertEqual(mod.size, 3000)
        self.assertIsNone(extra)

        # Unsigned image alone must not satisfy resolve_kernel_packages
        pkgs_unsigned_only = {k: v for k, v in pkgs.items() if k != "linux-image-6.8.0-49-generic"}
        with self.assertRaises(repack.RepackError):
            repack.resolve_kernel_packages(pkgs_unsigned_only)

    def test_resolve_kernel_packages_missing_errors(self) -> None:
        """Verify missing meta/image/modules packages raise RepackError."""
        with self.assertRaises(repack.RepackError):
            repack.resolve_kernel_packages({})

        sha = "a" * 64
        only_meta = {
            "linux-image-generic": deb_utils.PackageEntry(
                "linux-image-generic", "6.8.0-49.49", "a.deb", 1, sha, depends="linux-image-6.8.0-49-generic"
            )
        }
        with self.assertRaises(repack.RepackError):
            repack.resolve_kernel_packages(only_meta)

    def test_compare_deb_versions(self) -> None:
        """Verify Debian Policy 5.6.12 version ordering (epochs, tilde, numeric runs)."""
        self.assertGreater(
            deb_utils.compare_deb_versions("6.8.0-49.49+amaxcz.20261128.1730", "6.8.0-49.49"), 0
        )
        self.assertGreater(deb_utils.compare_deb_versions("6.8.0-49.49", "6.8.0-49.49~rc1"), 0)
        self.assertLess(deb_utils.compare_deb_versions("6.8.0-49.49~", "6.8.0-49.49"), 0)
        self.assertGreater(deb_utils.compare_deb_versions("1:5.15.0-1", "6.8.0-99.99"), 0)
        self.assertEqual(deb_utils.compare_deb_versions("0:6.8.0-49.49", "6.8.0-49.49"), 0)
        self.assertLess(deb_utils.compare_deb_versions("5.15.0-9.9", "5.15.0-10.10"), 0)


class NetworkAndLockTests(unittest.TestCase):
    """Tests for HTTP retries, integrity errors, gpgv modes, locks, and signal unwinding."""

    def test_download_retries_and_integrity_failures(self) -> None:
        """Verify 503 retries, 403 fail-fast, size/SHA-256 mismatch, and partial cleanup."""
        payload = b"hello kernel bytes"
        digest = hashlib.sha256(payload).hexdigest()
        hdrs = email.message.Message()
        err_503 = urllib.error.HTTPError("http://example.test/retry", 503, "Busy", hdrs, None)
        err_403 = urllib.error.HTTPError("http://example.test/deny", 403, "Forbidden", hdrs, None)
        err_404 = urllib.error.HTTPError("http://example.test/missing", 404, "Not Found", hdrs, None)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            dest = tmp_dir / "ok.bin"
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=[err_503, _FakeHTTPResponse(200, payload)],
            ), mock.patch("time.sleep"):
                ok = deb_utils.download_to_path(
                    "http://example.test/retry",
                    dest,
                    timeout=5.0,
                    retries=2,
                    expected_size=len(payload),
                    expected_sha256=digest,
                )
            self.assertTrue(ok)
            self.assertEqual(dest.read_bytes(), payload)

            # 403 must not retry
            deny_dest = tmp_dir / "deny.bin"
            with mock.patch("urllib.request.urlopen", side_effect=err_403) as m403:
                with self.assertRaises(deb_utils.RepackError):
                    deb_utils.download_to_path("http://example.test/deny", deny_dest, timeout=5.0, retries=3)
            self.assertEqual(m403.call_count, 1)
            self.assertFalse(deny_dest.exists())

            # SHA-256 mismatch cleans up .part and leaves no dest
            bad_sha = tmp_dir / "badsha.bin"
            with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(200, payload)):
                with self.assertRaises(deb_utils.RepackError):
                    deb_utils.download_to_path(
                        "http://example.test/badsha",
                        bad_sha,
                        timeout=5.0,
                        retries=1,
                        expected_sha256="0" * 64,
                    )
            self.assertFalse(bad_sha.exists())
            self.assertEqual(list(tmp_dir.glob("*.part")), [])

            # Size mismatch fails
            bad_sz = tmp_dir / "badsize.bin"
            with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(200, payload)):
                with self.assertRaises(deb_utils.RepackError):
                    deb_utils.download_to_path(
                        "http://example.test/badsize",
                        bad_sz,
                        timeout=5.0,
                        retries=1,
                        expected_size=9999,
                    )
            self.assertFalse(bad_sz.exists())

            # Empty body fails
            empty_dest = tmp_dir / "empty.bin"
            with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(200, b"")):
                with self.assertRaises(deb_utils.RepackError):
                    deb_utils.download_to_path("http://example.test/empty", empty_dest, timeout=5.0, retries=1)

            # allow_not_found returns False on 404
            missing_dest = tmp_dir / "missing.bin"
            with mock.patch("urllib.request.urlopen", side_effect=err_404):
                found = deb_utils.download_to_path(
                    "http://example.test/missing",
                    missing_dest,
                    timeout=5.0,
                    retries=2,
                    allow_not_found=True,
                )
            self.assertFalse(found)

    def test_verify_release_signature_modes(self) -> None:
        """Verify gpgv signature modes ('off', 'auto', 'require')."""
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            rel = p / "Release"
            sig = p / "Release.gpg"
            rel.write_text("Suite: noble-security\n", encoding="utf-8")
            sig.write_text("sig", encoding="utf-8")
            missing_keyring = p / "missing.gpg"

            self.assertFalse(deb_utils.verify_release_signature(rel, sig, missing_keyring, mode="off"))
            self.assertFalse(deb_utils.verify_release_signature(rel, sig, missing_keyring, mode="auto"))
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.verify_release_signature(rel, sig, missing_keyring, mode="require")

    def test_lock_symlink_protection_and_signal_cleanup(self) -> None:
        """Verify flock prevents concurrent runs, rejects symlinks, and SIGTERM cleans temp dirs."""
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "test.lock"
            with deb_utils.acquire_run_lock(lock_path, enabled=True):
                with self.assertRaises(deb_utils.RepackError) as ctx:
                    with deb_utils.acquire_run_lock(lock_path, enabled=True):
                        pass
                self.assertIn(str(os.getpid()), str(ctx.exception))

            victim = pathlib.Path(tmp) / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            sym_lock = pathlib.Path(tmp) / "sym.lock"
            sym_lock.symlink_to(victim)
            if hasattr(os, "O_NOFOLLOW"):
                with self.assertRaises(deb_utils.RepackError):
                    with deb_utils.acquire_run_lock(sym_lock, enabled=True):
                        pass
                self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

        created_dir: pathlib.Path | None = None
        with self.assertRaises(deb_utils.SignalInterrupt) as ctx:
            with deb_utils.install_signal_handlers():
                with tempfile.TemporaryDirectory() as tmp:
                    created_dir = pathlib.Path(tmp)
                    os.kill(os.getpid(), signal.SIGTERM)
        self.assertEqual(ctx.exception.signum, signal.SIGTERM)
        assert created_dir is not None
        self.assertFalse(created_dir.exists())


class DebRepackAndAptRepoTests(unittest.TestCase):
    """Tests for ar/.deb parsing, 3-package repacking, maintainer scripts, and apt_repo."""

    def test_corrupt_deb_archives_raise_repack_error(self) -> None:
        """Verify corrupt magic, bad ar headers, and missing control raise RepackError."""
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            bad_magic = p / "bad_magic.deb"
            bad_magic.write_bytes(b"NOT_AR")
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.read_deb_control(bad_magic)

            bad_hdr = p / "bad_hdr.deb"
            bad_hdr.write_bytes(deb_utils.AR_MAGIC + b"short")
            with self.assertRaises(deb_utils.RepackError):
                deb_utils.read_deb_control(bad_hdr)

    def test_repack_3_packages_usrmerge_links_md5sums_and_ownership(self) -> None:
        """Verify usrmerge normalization, fs/nls promotion, hardlinks/symlinks, md5sums, and metadata."""
        abi = "6.8.0-49-generic"
        up_ver = "6.8.0-49.49"
        now_utc = datetime.datetime(2026, 11, 28, 17, 30, tzinfo=datetime.timezone.utc)
        pkg_cfg = deb_utils.PackageConfig()
        repack_ver = repack.format_repacked_version(up_ver, pkg_cfg, now_utc=now_utc)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            up_mod = tmp_dir / "modules.deb"
            up_extra = tmp_dir / "modules-extra.deb"
            up_img = tmp_dir / "image.deb"

            upstream_cl = gzip.compress(
                b"linux (6.8.0-49.49) noble-security; urgency=medium\n\n  * Upstream CVE fix.\n\n -- Ubuntu <u@ubuntu.com>  Fri, 27 Nov 2026 10:00:00 +0000\n"
            )
            _make_sample_deb(
                up_mod,
                files={
                    f"./usr/lib/modules/{abi}/kernel/ext4.ko.zst": zstd.compress(b"ko-zst"),
                    f"./usr/lib/modules/{abi}/modules.order": b"kernel/ext4.ko\n",
                    f"./usr/lib/modules/{abi}/modules.dep": b"stale.ko.zst:\n",
                    f"./usr/share/doc/linux-modules-{abi}/changelog.Debian.gz": upstream_cl,
                    f"./usr/share/doc/linux-modules-{abi}/copyright": b"GPL-2.0\n",
                },
                symlinks={f"./usr/lib/modules/{abi}/alias.ko.zst": "kernel/ext4.ko.zst"},
                hardlinks={f"./usr/lib/modules/{abi}/hard.ko.zst": f"./usr/lib/modules/{abi}/kernel/ext4.ko.zst"},
            )
            _make_sample_deb(
                up_extra,
                files={
                    f"./usr/lib/modules/{abi}/kernel/fs/nls/nls_utf8.ko.zst": zstd.compress(b"utf8-ko"),
                    f"./usr/lib/modules/{abi}/kernel/fs/nls/nls_cp866.ko.zst": zstd.compress(b"cp866-ko"),
                    f"./usr/lib/modules/{abi}/kernel/drivers/gpu/dummy.ko.zst": zstd.compress(b"gpu-ko"),
                },
            )
            _make_sample_deb(
                up_img,
                files={
                    f"./boot/vmlinuz-{abi}": b"kernel-bytes",
                    f"./usr/share/doc/linux-image-{abi}/changelog.Debian.gz": upstream_cl,
                },
            )

            out_dir = tmp_dir / "built"
            out_dir.mkdir()
            specs = dict(repack._make_specs(abi, repack_ver, has_extra=True, pkg_cfg=pkg_cfg))

            mod_out = out_dir / f"linux-modules-{abi}-legacy_{repack_ver}_amd64.deb"
            _, zst_n, xz_n, top_cl = repack.repack_single_deb(
                up_mod, mod_out, specs["modules.deb"], abi, "legacy",
                repack_ver, "amd64", pkg_cfg, ["Repacked test"], now_utc, extra_deb_dir=tmp_dir,
            )
            self.assertEqual((zst_n, xz_n), (3, 0))
            self.assertIn("Upstream CVE fix.", top_cl)

            extra_out = out_dir / f"linux-modules-extra-{abi}-legacy_{repack_ver}_amd64.deb"
            repack.repack_single_deb(
                up_extra, extra_out, specs["modules-extra.deb"], abi, "legacy",
                repack_ver, "amd64", pkg_cfg, ["Repacked test"], now_utc, extra_deb_dir=tmp_dir,
            )

            img_out = out_dir / f"linux-image-{abi}-legacy_{repack_ver}_amd64.deb"
            repack.repack_single_deb(
                up_img, img_out, specs["image.deb"], abi, "legacy",
                repack_ver, "amd64", pkg_cfg, ["Repacked test"], now_utc, extra_deb_dir=tmp_dir,
            )

            img_ctrl = deb_utils.read_deb_control(img_out)
            self.assertEqual(
                img_ctrl["Depends"],
                f"linux-modules-{abi}-legacy (= {repack_ver}), kmod | module-init-tools, initramfs-tools | linux-initramfs-tool",
            )
            self.assertEqual(img_ctrl["Suggests"], f"linux-modules-extra-{abi}-legacy (= {repack_ver})")
            self.assertEqual(img_ctrl["Conflicts"], f"linux-image-{abi}, linux-image-unsigned-{abi}")
            self.assertEqual(img_ctrl["Replaces"], f"linux-image-{abi}, linux-image-unsigned-{abi}")

            # Verify md5sums, root:root ownership, usrmerge rewrite, symlink/hardlink rewrite, and changelog
            members = dict(_read_ar_members(mod_out))
            with tarfile.open(fileobj=gzip.GzipFile(fileobj=io.BytesIO(members["control.tar.gz"])), mode="r:") as ct:
                md5_lines = ct.extractfile("./md5sums").read().decode("utf-8").splitlines()
                expected_md5s = {p: d for d, p in (line.split("  ", 1) for line in md5_lines)}

            with tarfile.open(fileobj=lzma.LZMAFile(io.BytesIO(members["data.tar.xz"])), mode="r:") as dt:
                for m in dt.getmembers():
                    self.assertEqual((m.uid, m.gid, m.uname, m.gname), (0, 0, "root", "root"))
                    if m.isreg():
                        actual = hashlib.md5(dt.extractfile(m).read()).hexdigest()
                        self.assertEqual(expected_md5s[m.name[2:]], actual)
                names = dt.getnames()
                self.assertIn(f"./lib/modules/{abi}/kernel/ext4.ko", names)
                self.assertIn(f"./lib/modules/{abi}/kernel/fs/nls/nls_utf8.ko", names)
                self.assertNotIn(f"./lib/modules/{abi}/modules.dep", names)
                self.assertEqual(dt.getmember(f"./lib/modules/{abi}/alias.ko").linkname, "kernel/ext4.ko")
                self.assertEqual(
                    dt.getmember(f"./lib/modules/{abi}/hard.ko").linkname,
                    f"./lib/modules/{abi}/kernel/ext4.ko",
                )
                cl_text = gzip.decompress(
                    dt.extractfile(f"./usr/share/doc/linux-modules-{abi}-legacy/changelog.Debian.gz").read()
                ).decode("utf-8")
                self.assertTrue(cl_text.startswith(f"linux-modules-{abi}-legacy ({repack_ver}) legacy;"))
                self.assertIn("Upstream CVE fix.", cl_text)

            extra_members = dict(_read_ar_members(extra_out))
            with tarfile.open(fileobj=lzma.LZMAFile(io.BytesIO(extra_members["data.tar.xz"])), mode="r:") as edt:
                enames = edt.getnames()
                self.assertIn(f"./lib/modules/{abi}/kernel/drivers/gpu/dummy.ko", enames)
                self.assertNotIn(f"./lib/modules/{abi}/kernel/fs/nls/nls_utf8.ko", enames)

    def test_maintainer_scripts_execution_and_grub_handling(self) -> None:
        """Execute generated postinst/postrm in a stubbed PATH to verify $1 handling and GRUB modes."""
        abi = "6.8.0-49-generic"
        specs = dict(repack._make_specs(abi, "6.8.0-49.49+amaxcz.1", has_extra=True, pkg_cfg=deb_utils.PackageConfig()))

        for spec in specs.values():
            for script in (spec.postinst, spec.postrm):
                if script is not None:
                    self.assertTrue(script.startswith("#!/bin/sh\n"), f"Bad shebang in script: {script[:40]!r}")
                    proc = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            state_dir = root / "initramfs-state"
            state_dir.mkdir()
            log_file = root / "calls.log"
            grub_file = root / "grub"

            def _make_stub(name: str, body: str) -> None:
                p = bin_dir / name
                p.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                p.chmod(0o755)

            _make_stub("dpkg-query", "printf '2.13-38+deb7u12\\n2.13-38+deb7u12\\n'")
            _make_stub("dpkg", "exit 0")
            _make_stub("depmod", f'echo "depmod $*" >> {log_file}')
            _make_stub(
                "update-initramfs",
                'case "${DPKG_MAINTSCRIPT_PACKAGE:-}" in linux-image-*) '
                'if [ -z "${INITRAMFS_TOOLS_KERNEL_HOOK:-}" ]; then '
                'echo "update-initramfs: deferring update (hook will be called later)"; exit 0; fi ;; esac\n'
                f'echo "initramfs $*" >> {log_file}\n'
                f'if [ "$1" = "-c" ] || [ "$1" = "-u" ]; then printf "img" > {root}/initrd.img-{abi}; fi',
            )
            _make_stub("update-grub", f'echo "grub" >> {log_file}')
            dpkg_env = dict(os.environ, DPKG_MAINTSCRIPT_PACKAGE=f"linux-image-{abi}-legacy")

            img_postinst = (
                specs["image.deb"]
                .postinst.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"export PATH={bin_dir}:/usr/bin:/bin")
                .replace("/etc/default/grub", str(grub_file))
                .replace("/boot/initrd.img-", f"{root}/initrd.img-")
                .replace("/var/lib/initramfs-tools", str(state_dir))
                .replace("/etc/kernel/postinst.d", str(root / "postinst.d"))
            )
            img_postrm = (
                specs["image.deb"]
                .postrm.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"export PATH={bin_dir}:/usr/bin:/bin")
                .replace("/boot/initrd.img-", f"{root}/initrd.img-")
            )
            postinst_path = root / "postinst"
            postinst_path.write_text(img_postinst, encoding="utf-8")
            postinst_path.chmod(0o755)
            postrm_path = root / "postrm"
            postrm_path.write_text(img_postrm, encoding="utf-8")
            postrm_path.chmod(0o755)

            # 1) upgrade on postrm must NOT delete initrd or run update-initramfs -d (direct exec tests shebang)
            (root / f"initrd.img-{abi}").write_bytes(b"initrd")
            proc = subprocess.run([str(postrm_path), "upgrade", "2.0"], env=dpkg_env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((root / f"initrd.img-{abi}").exists())
            self.assertFalse(log_file.exists())

            # 2) remove on postrm MUST run update-initramfs -d and remove initrd
            proc = subprocess.run([str(postrm_path), "remove"], env=dpkg_env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse((root / f"initrd.img-{abi}").exists())
            self.assertIn(f"initramfs -d -k {abi}", log_file.read_text(encoding="utf-8"))

            # 3) configure on postinst without initrd runs `update-initramfs -c` and without REPACKED_LTS_PATCH_GRUB preserves grub
            log_file.unlink()
            grub_file.write_text('GRUB_CMDLINE_LINUX="quiet"\n', encoding="utf-8")
            proc = subprocess.run([str(postinst_path), "configure"], env=dpkg_env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(grub_file.read_text(encoding="utf-8"), 'GRUB_CMDLINE_LINUX="quiet"\n')
            self.assertIn(f"initramfs -c -k {abi}", log_file.read_text(encoding="utf-8"))
            self.assertTrue((root / f"initrd.img-{abi}").is_file())

            # 4) configure when initrd already exists runs `-u`, and REPACKED_LTS_PATCH_GRUB=1 appends vsyscall=emulate
            log_file.unlink()
            env = dict(dpkg_env, REPACKED_LTS_PATCH_GRUB="1")
            proc = subprocess.run([str(postinst_path), "configure"], env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(grub_file.read_text(encoding="utf-8"), 'GRUB_CMDLINE_LINUX="quiet vsyscall=emulate"\n')
            self.assertTrue(pathlib.Path(f"{grub_file}.bak-repacked-lts").is_file())
            self.assertIn(f"initramfs -u -k {abi}", log_file.read_text(encoding="utf-8"))

            # 5) configure without any initramfs generator fails loudly (isolate PATH from host dracut/update-initramfs)
            no_gen_bin = root / "no-gen-bin"
            no_gen_bin.mkdir()
            for stub_name in ("dpkg-query", "dpkg", "depmod", "update-grub"):
                shutil.copy2(bin_dir / stub_name, no_gen_bin / stub_name)
            for util in ("head", "grep", "cp", "sed", "mv", "rm"):
                found = shutil.which(util)
                if found:
                    (no_gen_bin / util).symlink_to(found)
            postinst_no_gen = root / "postinst-no-gen"
            postinst_no_gen.write_text(
                img_postinst.replace(f"export PATH={bin_dir}:/usr/bin:/bin", f"export PATH={no_gen_bin}"),
                encoding="utf-8",
            )
            postinst_no_gen.chmod(0o755)
            proc = subprocess.run([str(postinst_no_gen), "configure"], text=True, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("No initramfs generator found", proc.stderr)

    def test_apt_repo_retention_and_overlap_guard(self) -> None:
        """Verify keep_versions pruning, Release UTC Date, and input/output overlap guard."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            in_dir = tmp_dir / "debs"
            in_dir.mkdir()

            for abi, ver in (("6.8.0-48-generic", "6.8.0-48.48+amaxcz.1"), ("6.8.0-49-generic", "6.8.0-49.49+amaxcz.2")):
                _make_sample_deb(
                    in_dir / f"linux-image-{abi}-legacy_{ver}_amd64.deb",
                    files={f"./boot/vmlinuz-{abi}": b"vmlinuz"},
                    control_fields={
                        "Package": f"linux-image-{abi}-legacy",
                        "Version": ver,
                        "Architecture": "amd64",
                        "Depends": f"linux-modules-{abi}-legacy (= {ver})",
                        "Suggests": f"linux-modules-extra-{abi}-legacy (= {ver})",
                        "Description": "kernel",
                    },
                )
                _make_sample_deb(
                    in_dir / f"linux-modules-{abi}-legacy_{ver}_amd64.deb",
                    files={f"./lib/modules/{abi}/modules.order": b""},
                    control_fields={
                        "Package": f"linux-modules-{abi}-legacy",
                        "Version": ver,
                        "Architecture": "amd64",
                        "Description": "modules",
                    },
                )
                _make_sample_deb(
                    in_dir / f"linux-modules-extra-{abi}-legacy_{ver}_amd64.deb",
                    files={f"./lib/modules/{abi}/kernel/extra.ko": b"ko"},
                    control_fields={
                        "Package": f"linux-modules-extra-{abi}-legacy",
                        "Version": ver,
                        "Architecture": "amd64",
                        "Depends": f"linux-modules-{abi}-legacy (= {ver})",
                        "Description": "extra",
                    },
                )
                _make_sample_deb(
                    in_dir / f"linux-image-legacy-6.8_{ver}_amd64.deb",
                    files={},
                    control_fields={
                        "Package": "linux-image-legacy-6.8",
                        "Version": ver,
                        "Architecture": "amd64",
                        "Depends": f"linux-image-{abi}-legacy (= {ver})",
                        "Description": "meta",
                    },
                )
                _make_sample_deb(
                    in_dir / f"linux-image-legacy-6.8-full_{ver}_amd64.deb",
                    files={},
                    control_fields={
                        "Package": "linux-image-legacy-6.8-full",
                        "Version": ver,
                        "Architecture": "amd64",
                        "Depends": f"linux-image-{abi}-legacy (= {ver}), linux-modules-extra-{abi}-legacy (= {ver})",
                        "Description": "meta-full",
                    },
                )
            # An incomplete newer version (image only) must be ignored in favor of 6.8.0-49
            _make_sample_deb(
                in_dir / "linux-image-6.8.0-50-generic-legacy_6.8.0-50.50+amaxcz.3_amd64.deb",
                files={"./boot/vmlinuz-6.8.0-50-generic": b"vmlinuz"},
                control_fields={
                    "Package": "linux-image-6.8.0-50-generic-legacy",
                    "Version": "6.8.0-50.50+amaxcz.3",
                    "Architecture": "amd64",
                    "Description": "kernel",
                },
            )

            repo_dir = tmp_dir / "repo"
            apt_repo.build_apt_repository(
                input_dirs=[in_dir],
                output_dir=repo_dir,
                apt_cfg=deb_utils.AptConfig(keep_versions=1, base_url="https://example.test/apt"),
            )

            # Rebuilding from repo/pool into repo itself must be rejected safely
            with self.assertRaises(deb_utils.RepackError):
                apt_repo.build_apt_repository(
                    input_dirs=[repo_dir / "pool"],
                    output_dir=repo_dir,
                    apt_cfg=deb_utils.AptConfig(),
                )
            self.assertTrue((repo_dir / "dists" / "legacy" / "Release").is_file())

            packages_text = (repo_dir / "dists" / "legacy" / "main" / "binary-amd64" / "Packages").read_text(
                encoding="utf-8"
            )
            parsed = deb_utils.parse_packages_index(packages_text)
            self.assertIn("linux-image-6.8.0-49-generic-legacy", parsed)
            self.assertIn("linux-image-legacy-6.8", parsed)
            self.assertIn("linux-image-legacy-6.8-full", parsed)
            self.assertNotIn("linux-image-6.8.0-48-generic-legacy", parsed)
            self.assertTrue((repo_dir / "llms.txt").is_file())
            self.assertTrue((repo_dir / "robots.txt").is_file())
            self.assertIn(
                "Content-Signal: ai-train=no, search=yes, ai-input=yes",
                (repo_dir / "robots.txt").read_text(encoding="utf-8"),
            )
            self.assertTrue((repo_dir / "sitemap.xml").is_file())
            self.assertIn("linux-image-legacy-6.8-full", (repo_dir / "llms.txt").read_text(encoding="utf-8"))

            # Conflicting SHA-256 for identical (Package, Version, Architecture) must raise RepackError
            dup_dir = tmp_dir / "dup_conflict"
            dup_dir.mkdir()
            _make_sample_deb(
                dup_dir / "linux-image-6.8.0-49-generic-legacy_6.8.0-49.49+amaxcz.2_amd64.deb",
                files={"./boot/vmlinuz-6.8.0-49-generic": b"different-vmlinuz-bytes"},
                control_fields={
                    "Package": "linux-image-6.8.0-49-generic-legacy",
                    "Version": "6.8.0-49.49+amaxcz.2",
                    "Architecture": "amd64",
                    "Depends": "linux-modules-6.8.0-49-generic-legacy (= 6.8.0-49.49+amaxcz.2)",
                    "Description": "kernel",
                },
            )
            with self.assertRaises(deb_utils.RepackError):
                apt_repo.build_apt_repository(
                    input_dirs=[in_dir, dup_dir],
                    output_dir=tmp_dir / "repo_conflict",
                    apt_cfg=deb_utils.AptConfig(),
                )

            release_text = (repo_dir / "dists" / "legacy" / "Release").read_text(encoding="utf-8")
            self.assertIn(" UTC\n", release_text)
            self.assertIn("https://example.test/apt", (repo_dir / "index.html").read_text(encoding="utf-8"))


class OrchestrationAndCliTests(unittest.TestCase):
    """Tests for build_target_packages (SKIP/dry-run) and CLI exit codes."""

    def test_build_target_packages_skip_and_dry_run(self) -> None:
        """Verify dry-run and SKIP path write GITHUB_ENV without downloading .debs."""
        pkg_idx = (
            "Package: linux-image-generic\nVersion: 6.8.0-49.49\n"
            "Depends: linux-image-6.8.0-49-generic\nFilename: a.deb\nSize: 1\n"
            f"SHA256: {'a'*64}\n\n"
            "Package: linux-image-6.8.0-49-generic\nVersion: 6.8.0-49.49\n"
            f"Filename: b.deb\nSize: 2\nSHA256: {'b'*64}\n\n"
            "Package: linux-modules-6.8.0-49-generic\nVersion: 6.8.0-49.49\n"
            f"Filename: c.deb\nSize: 3\nSHA256: {'c'*64}\n"
        )
        pkg_gz = gzip.compress(pkg_idx.encode("utf-8"))
        rel_text = f"SHA256:\n {hashlib.sha256(pkg_gz).hexdigest()} {len(pkg_gz)} main/binary-amd64/Packages.gz\n".encode("utf-8")
        apt_idx = gzip.compress(
            b"Package: linux-image-6.8.0-49-generic-legacy\nVersion: 6.8.0-49.49+amaxcz.1\n\n"
            b"Package: linux-modules-6.8.0-49-generic-legacy\nVersion: 6.8.0-49.49+amaxcz.1\n\n"
            b"Package: linux-image-legacy-6.8\nVersion: 6.8.0-49.49+amaxcz.1\n\n"
        )

        def fake_dl(url: str, dest: pathlib.Path, **kwargs: object) -> bool:
            if url.endswith("/Release"):
                dest.write_bytes(rel_text)
                return True
            if url.endswith("/apt/Packages.gz"):
                dest.write_bytes(apt_idx)
                return True
            if url.endswith("/Packages.gz"):
                dest.write_bytes(pkg_gz)
                return True
            raise AssertionError(f"Unexpected download: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            gh_env = pathlib.Path(tmp) / "gh.env"
            target = deb_utils.TargetConfig(id="6.8-lts", branch="6.8 LTS", suite="noble-security")
            with mock.patch("repack.download_to_path", side_effect=fake_dl), mock.patch.dict(
                os.environ, {"GITHUB_ENV": str(gh_env)}
            ):
                built = repack.build_target_packages(
                    target=target,
                    pkg_cfg=deb_utils.PackageConfig(),
                    sec_cfg=deb_utils.SecurityConfig(verify_upstream_sig="off"),
                    changelog_suite="legacy",
                    output_dir=pathlib.Path(tmp) / "out",
                    timeout=5.0,
                    retries=1,
                    check_apt_url="https://example.test/apt/Packages.gz",
                    force=False,
                    dry_run=False,
                )
            self.assertEqual(built, [])
            env_text = gh_env.read_text(encoding="utf-8")
            self.assertIn("ABI=6.8.0-49-generic\n", env_text)
            self.assertIn("SKIP=true\n", env_text)

    def test_cli_exit_codes(self) -> None:
        """Verify main() returns 2 on invalid args and 1 on RepackError."""
        self.assertEqual(repack.default_mirror_for_suite("noble-security"), "http://security.ubuntu.com/ubuntu")
        self.assertEqual(repack.default_mirror_for_suite("noble-updates"), "http://archive.ubuntu.com/ubuntu")

        cfg = deb_utils.load_config(pathlib.Path(__file__).resolve().parent.parent / "config.toml")
        t68 = next(t for t in cfg.targets if t.id == "6.8-lts")
        self.assertEqual(t68.candidate_suites(), ("noble-security", "noble-updates"))

        sec_pkgs = {"linux-image-generic": deb_utils.PackageEntry("linux-image-generic", "6.8.0-155.155", "amd64", "", 1, "a" * 64)}
        upd_same = {"linux-image-generic": deb_utils.PackageEntry("linux-image-generic", "6.8.0-155.155", "amd64", "", 1, "b" * 64)}
        upd_newer = {"linux-image-generic": deb_utils.PackageEntry("linux-image-generic", "6.8.0-163.163", "amd64", "", 1, "c" * 64)}

        with mock.patch(
            "repack.fetch_verified_suite_packages",
            side_effect=[
                ("noble-security", "http://security.ubuntu.com/ubuntu", sec_pkgs),
                ("noble-updates", "http://archive.ubuntu.com/ubuntu", upd_same),
            ],
        ):
            chosen_suite, _, _ = repack.select_best_suite_packages(t68, cfg.security, 10.0, 1)
            self.assertEqual(chosen_suite, "noble-security")

        with mock.patch(
            "repack.fetch_verified_suite_packages",
            side_effect=[
                ("noble-security", "http://security.ubuntu.com/ubuntu", sec_pkgs),
                ("noble-updates", "http://archive.ubuntu.com/ubuntu", upd_newer),
            ],
        ):
            chosen_suite, _, _ = repack.select_best_suite_packages(t68, cfg.security, 10.0, 1)
            self.assertEqual(chosen_suite, "noble-updates")

        self.assertEqual(repack.main(["--retries", "0"]), 2)
        self.assertEqual(repack.main(["--timeout", "-1"]), 2)
        self.assertEqual(repack.main(["--target", "missing-target"]), 1)
        self.assertEqual(apt_repo.main(["--input-dir", "/nonexistent", "--output-dir", "/tmp/x"]), 1)

    def test_generate_openpgp_rsa_keypair_and_apt_signing(self) -> None:
        """Verify OpenPGP v4 RSA key generation, RFC 4880 self-sig math, CLI export, and GPG signing."""
        fixed_ts = 1795900000
        pair = deb_utils.generate_openpgp_rsa_keypair(
            user_id="Test Repo <repo@example.test>",
            bits=2048,
            created_at=fixed_ts,
        )
        self.assertEqual(len(pair.fingerprint), 40)
        self.assertEqual(pair.key_id, pair.fingerprint[-16:])
        self.assertTrue(pair.private_key_asc.startswith("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n"))
        self.assertTrue(pair.public_key_asc.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"))
        self.assertFalse(pair.public_key_gpg.startswith(b"-----BEGIN"))

        # Validate ASCII armor CRC-24 and unpack Tag 6 + Tag 13 + Tag 2 packets
        def _dearmor(armored: str) -> bytes:
            body_lines = [
                line for line in armored.splitlines()[2:-1] if line and not line.startswith("=")
            ]
            crc_lines = [line for line in armored.splitlines() if line.startswith("=")]
            self.assertEqual(len(crc_lines), 1)
            raw = base64.b64decode("".join(body_lines))
            expected_crc = deb_utils._crc24_openpgp(raw).to_bytes(3, "big")
            self.assertEqual(base64.b64decode(crc_lines[0][1:]), expected_crc)
            return raw

        self.assertEqual(_dearmor(pair.public_key_asc), pair.public_key_gpg)
        priv_raw = _dearmor(pair.private_key_asc)
        self.assertGreater(len(priv_raw), len(pair.public_key_gpg))

        def _split_packets(data: bytes) -> list[tuple[int, bytes]]:
            out: list[tuple[int, bytes]] = []
            idx = 0
            while idx < len(data):
                tag_byte = data[idx]
                tag = (tag_byte >> 2) & 0x0F
                ltype = tag_byte & 0x03
                idx += 1
                if ltype == 0:
                    plen = data[idx]
                    idx += 1
                elif ltype == 1:
                    plen = int.from_bytes(data[idx : idx + 2], "big")
                    idx += 2
                else:
                    raise AssertionError(f"Unexpected packet length type: {ltype}")
                out.append((tag, data[idx : idx + plen]))
                idx += plen
            return out

        pub_pkts = _split_packets(pair.public_key_gpg)
        self.assertEqual([t for t, _ in pub_pkts], [6, 13, 2])
        pub_body = pub_pkts[0][1]
        uid_body = pub_pkts[1][1]
        sig_body = pub_pkts[2][1]
        self.assertEqual(uid_body, b"Test Repo <repo@example.test>")

        # Verify public key fingerprint and RSA signature math
        n_bits = int.from_bytes(pub_body[6:8], "big")
        n_bytes_len = (n_bits + 7) // 8
        n = int.from_bytes(pub_body[8 : 8 + n_bytes_len], "big")
        e_pos = 8 + n_bytes_len
        e_bits = int.from_bytes(pub_body[e_pos : e_pos + 2], "big")
        e = int.from_bytes(pub_body[e_pos + 2 : e_pos + 2 + (e_bits + 7) // 8], "big")
        self.assertEqual(
            hashlib.sha1(b"\x99" + len(pub_body).to_bytes(2, "big") + pub_body).hexdigest().upper(),
            pair.fingerprint,
        )

        hashed_len = int.from_bytes(sig_body[4:6], "big")
        sig_header = sig_body[: 6 + hashed_len]
        unhashed_len = int.from_bytes(sig_body[6 + hashed_len : 8 + hashed_len], "big")
        mpi_offset = 8 + hashed_len + unhashed_len + 2
        sig_bits = int.from_bytes(sig_body[mpi_offset : mpi_offset + 2], "big")
        sig_int = int.from_bytes(sig_body[mpi_offset + 2 : mpi_offset + 2 + (sig_bits + 7) // 8], "big")

        expected_digest = hashlib.sha256(
            b"\x99"
            + len(pub_body).to_bytes(2, "big")
            + pub_body
            + b"\xb4"
            + len(uid_body).to_bytes(4, "big")
            + uid_body
            + sig_header
            + b"\x04\xff"
            + len(sig_header).to_bytes(4, "big")
        ).digest()
        recovered_em = pow(sig_int, e, n).to_bytes(n_bytes_len, "big")
        self.assertTrue(recovered_em.endswith(deb_utils._SHA256_DIGEST_INFO_PREFIX + expected_digest))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            priv_p = tmp_dir / "priv.asc"
            asc_p = tmp_dir / "pub.asc"
            gpg_p = tmp_dir / "pub.gpg"
            rc = apt_repo.main(
                [
                    "--generate-gpg-key",
                    "--gpg-bits",
                    "2048",
                    "--gpg-user-id",
                    "CLI Test <cli@example.test>",
                    "--private-key-out",
                    str(priv_p),
                    "--public-key-asc-out",
                    str(asc_p),
                    "--public-key-gpg-out",
                    str(gpg_p),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(priv_p.stat().st_mode & 0o777, 0o600)
            self.assertIn("-----BEGIN PGP PUBLIC KEY BLOCK-----", asc_p.read_text(encoding="utf-8"))
            self.assertFalse(gpg_p.read_bytes().startswith(b"-----BEGIN"))

            # Verify _sign_release invokes gpg for Release.gpg, InRelease, key.asc, and binary key.gpg
            suite_dir = tmp_dir / "suite"
            suite_dir.mkdir()
            (suite_dir / "Release").write_text("Origin: test\n", encoding="utf-8")
            seen_cmds: list[list[str]] = []

            def _fake_gpg(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                seen_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

            with mock.patch("apt_repo.subprocess.run", side_effect=_fake_gpg):
                key_meta = apt_repo._sign_release(suite_dir, tmp_dir, pair.fingerprint)
            self.assertEqual(len(seen_cmds), 5)
            self.assertIn("--detach-sign", seen_cmds[0])
            self.assertIn("--clearsign", seen_cmds[1])
            self.assertIn("--export", seen_cmds[2])
            self.assertIn(str(tmp_dir / "key.asc"), seen_cmds[2])
            self.assertIn("--armor", seen_cmds[2])
            self.assertIn("--export", seen_cmds[3])
            self.assertIn(str(tmp_dir / "key.gpg"), seen_cmds[3])
            self.assertNotIn("--armor", seen_cmds[3])
            self.assertIn("--fingerprint", seen_cmds[4])
            self.assertEqual(key_meta["fingerprint"], pair.fingerprint)

            html_doc = apt_repo._render_index_html(
                deb_utils.AptConfig(),
                [],
                has_gpg=True,
                key_meta={**key_meta, "key_gpg_sha256": "deadbeef" * 8},
            )
            self.assertIn("key.asc", html_doc)
            self.assertIn("key.gpg", html_doc)
            formatted_fp = " ".join(pair.fingerprint[i : i + 4] for i in range(0, len(pair.fingerprint), 4))
            self.assertIn(formatted_fp, html_doc)
            self.assertNotIn("[trusted=yes]", html_doc)
            self.assertIn("install -m 0644", html_doc)
            self.assertIn("KEY_SHA256=", html_doc)
            self.assertIn("KEY_PATH=", html_doc)
            self.assertIn("dont-stop-me-now-archive-keyring.gpg", html_doc)
            self.assertIn("Option 1 — Plain HTTP", html_doc)
            self.assertIn("Option 2 — HTTPS", html_doc)
            self.assertIn("deb http://", html_doc)
            self.assertIn("deb [signed-by=/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg]", html_doc)
            self.assertIn("sha256sum -c -", html_doc)
            self.assertIn('More projects: <a href="https://dont-stop-me-now.com/">dont-stop-me-now.com</a>', html_doc)
            self.assertIn('href="https://github.com/amaxcz/repacked-lts-kernels"', html_doc)
            self.assertIn("&copy;", html_doc)
            self.assertIn('<a href="https://github.com/amaxcz">Aleksey Maximov</a>', html_doc)
            self.assertIn("MIT License", html_doc)
            self.assertIn("GPL-2.0", html_doc)
            self.assertIn("not affiliated with or endorsed by", html_doc)
            self.assertIn('<meta name="description"', html_doc)
            self.assertIn('<meta name="keywords"', html_doc)
            self.assertIn('http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate"', html_doc)
            self.assertIn('<meta name="robots" content="index, follow">', html_doc)
            self.assertIn('property="og:title"', html_doc)
            self.assertIn("Repository updated:", html_doc)
            self.assertIn('<meta name="twitter:card" content="summary">', html_doc)
            self.assertIn("Wheezy", html_doc)
            self.assertIn("glibc", html_doc)

            # End-to-end verification with real GnuPG when installed (e.g. GitHub Actions)
            if shutil.which("gpg") and shutil.which("gpgv"):
                gnupg_home = tmp_dir / "gnupg"
                gnupg_home.mkdir(mode=0o700)
                in_dir = tmp_dir / "debs"
                in_dir.mkdir()
                _make_sample_deb(
                    in_dir / "linux-image-6.8.0-49-generic-legacy_6.8.0-49.49+amaxcz.1_amd64.deb",
                    files={"./boot/vmlinuz-6.8.0-49-generic": b"vmlinuz"},
                    control_fields={
                        "Package": "linux-image-6.8.0-49-generic-legacy",
                        "Version": "6.8.0-49.49+amaxcz.1",
                        "Architecture": "amd64",
                        "Depends": "linux-modules-6.8.0-49-generic-legacy (= 6.8.0-49.49+amaxcz.1)",
                        "Description": "kernel",
                    },
                )
                _make_sample_deb(
                    in_dir / "linux-modules-6.8.0-49-generic-legacy_6.8.0-49.49+amaxcz.1_amd64.deb",
                    files={"./lib/modules/6.8.0-49-generic/modules.order": b""},
                    control_fields={
                        "Package": "linux-modules-6.8.0-49-generic-legacy",
                        "Version": "6.8.0-49.49+amaxcz.1",
                        "Architecture": "amd64",
                        "Description": "modules",
                    },
                )
                _make_sample_deb(
                    in_dir / "linux-image-legacy-6.8_6.8.0-49.49+amaxcz.1_amd64.deb",
                    files={},
                    control_fields={
                        "Package": "linux-image-legacy-6.8",
                        "Version": "6.8.0-49.49+amaxcz.1",
                        "Architecture": "amd64",
                        "Depends": "linux-image-6.8.0-49-generic-legacy (= 6.8.0-49.49+amaxcz.1)",
                        "Description": "meta",
                    },
                )
                repo_out = tmp_dir / "signed_repo"
                with mock.patch.dict(os.environ, {"GNUPGHOME": str(gnupg_home)}):
                    imp = subprocess.run(
                        ["gpg", "--batch", "--import"],
                        input=pair.private_key_asc,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(imp.returncode, 0, imp.stderr)
                    apt_repo.build_apt_repository(
                        input_dirs=[in_dir],
                        output_dir=repo_out,
                        apt_cfg=deb_utils.AptConfig(),
                        gpg_key_id=pair.fingerprint,
                    )
                self.assertTrue((repo_out / "key.asc").read_text(encoding="utf-8").startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
                self.assertFalse((repo_out / "key.gpg").read_bytes().startswith(b"-----BEGIN"))
                ver = subprocess.run(
                    [
                        "gpgv",
                        "--keyring",
                        str(repo_out / "key.gpg"),
                        str(repo_out / "dists" / "legacy" / "Release.gpg"),
                        str(repo_out / "dists" / "legacy" / "Release"),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(ver.returncode, 0, ver.stderr)

    def test_verify_upstream_script_matches_and_detects_tampering(self) -> None:
        """Verify verify_upstream.py proves byte-for-byte match and catches altered .ko/vmlinuz."""
        import verify_upstream

        abi = "6.8.0-49-generic"
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            up_deb = p / "up.deb"
            ok_deb = p / "ok.deb"
            bad_deb = p / "bad.deb"
            _make_sample_deb(
                up_deb,
                files={
                    f"./boot/vmlinuz-{abi}": b"canonical-vmlinuz",
                    f"./usr/lib/modules/{abi}/kernel/ext4.ko.zst": zstd.compress(b"canonical-ko"),
                },
            )
            _make_sample_deb(
                ok_deb,
                files={
                    f"./boot/vmlinuz-{abi}": b"canonical-vmlinuz",
                    f"./lib/modules/{abi}/kernel/ext4.ko": b"canonical-ko",
                },
            )
            _make_sample_deb(
                bad_deb,
                files={
                    f"./boot/vmlinuz-{abi}": b"canonical-vmlinuz",
                    f"./lib/modules/{abi}/kernel/ext4.ko": b"tampered-ko",
                },
            )
            vmlinuz_n, ko_n = verify_upstream.verify_package_sets(
                [("up", up_deb.read_bytes())], [("ok", ok_deb.read_bytes())]
            )
            self.assertEqual((vmlinuz_n, ko_n), (1, 1))
            with self.assertRaises(verify_upstream.VerifyError):
                verify_upstream.verify_package_sets(
                    [("up", up_deb.read_bytes())], [("bad", bad_deb.read_bytes())]
                )
            # Missing module in repacked package must also fail two-way verification
            missing_mod_deb = p / "missing_mod.deb"
            _make_sample_deb(
                missing_mod_deb,
                files={f"./boot/vmlinuz-{abi}": b"canonical-vmlinuz"},
            )
            with self.assertRaises(verify_upstream.VerifyError):
                verify_upstream.verify_package_sets(
                    [("up", up_deb.read_bytes())], [("missing_mod", missing_mod_deb.read_bytes())]
                )

    def test_security_report_html_and_csv(self) -> None:
        """Verify security_report.py classifies UCT CVE statuses and renders HTML/CSV."""
        import security_report

        self.assertEqual(
            security_report._classify_series_status("released (6.8.0-49.49)", "6.8.0-50.50")[0],
            "fixed",
        )
        self.assertEqual(
            security_report._classify_series_status("released (6.8.0-51.51)", "6.8.0-50.50")[0],
            "fix-available",
        )
        self.assertEqual(
            security_report._classify_series_status("not-affected (code not present)", "6.8.0-50.50")[0],
            "not-affected",
        )
        self.assertEqual(
            security_report._classify_series_status("needed", "6.8.0-50.50")[0],
            "vulnerable",
        )
        self.assertEqual(
            security_report._classify_series_status("needs-triage", "6.8.0-50.50")[0],
            "investigating",
        )
        self.assertEqual(
            security_report._classify_series_status("ignored (end of life)", "6.8.0-50.50")[0],
            "deferred",
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            pkg_index = p / "repo" / "dists" / "legacy" / "main" / "binary-amd64" / "Packages"
            pkg_index.parent.mkdir(parents=True)
            pkg_index.write_text(
                "\n".join(
                    [
                        "Package: linux-image-5.15.0-200-generic-legacy",
                        "Version: 5.15.0-200.210+amaxcz.20261130.0600",
                        "Architecture: amd64",
                        "Size: 123",
                        "SHA256: " + ("0" * 64),
                        "Filename: pool/main/linux-image-5.15.0-200-generic-legacy_5.15.0-200.210+amaxcz.20261130.0600_amd64.deb",
                        "",
                        "Package: linux-image-6.8.0-50-generic-legacy",
                        "Version: 6.8.0-50.50+amaxcz.20261130.0600",
                        "Architecture: amd64",
                        "Size: 456",
                        "SHA256: " + ("1" * 64),
                        "Filename: pool/main/linux-image-6.8.0-50-generic-legacy_6.8.0-50.50+amaxcz.20261130.0600_amd64.deb",
                        "",
                        "Package: linux-image-7.0.0-44-generic-legacy",
                        "Version: 7.0.0-44.44+amaxcz.20261130.0600",
                        "Architecture: amd64",
                        "Size: 789",
                        "SHA256: " + ("2" * 64),
                        "Filename: pool/main/linux-image-7.0.0-44-generic-legacy_7.0.0-44.44+amaxcz.20261130.0600_amd64.deb",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            tracker = p / "uct"
            (tracker / "active").mkdir(parents=True)
            (tracker / "retired").mkdir(parents=True)
            (tracker / "active" / "CVE-2024-0001").write_text(
                "\n".join(
                    [
                        "Candidate: CVE-2024-0001",
                        "PublicDate: 2024-05-01",
                        "Priority: high",
                        "Description:",
                        " Example kernel fix present in 6.8 but still needed in 5.15.",
                        "References:",
                        " https://ubuntu.com/security/CVE-2024-0001",
                        "jammy_linux: needed",
                        "noble_linux: released (6.8.0-49.49)",
                        "resolute_linux: released (7.0.0-44.44)",
                    ]
                ),
                encoding="utf-8",
            )
            (tracker / "retired" / "CVE-2023-0002").write_text(
                "\n".join(
                    [
                        "Candidate: CVE-2023-0002",
                        "PublicDate: 2023-02-10",
                        "Priority: medium",
                        "Description:",
                        " Fixed in both LTS branches.",
                        "jammy_linux: released (5.15.0-100.110)",
                        "noble_linux: not-affected",
                        "resolute_linux: not-affected",
                    ]
                ),
                encoding="utf-8",
            )

            out_dir = p / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "sitemap.xml").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                "  <url><loc>https://repacked-lts-kernels.dont-stop-me-now.com/</loc><lastmod>2026-01-01T00:00:00Z</lastmod></url>\n"
                "  <url><loc>https://repacked-lts-kernels.dont-stop-me-now.com/security/</loc><lastmod>2026-01-01T00:00:00Z</lastmod></url>\n"
                "</urlset>\n",
                encoding="utf-8",
            )
            (out_dir / "llms.txt").write_text("# Test\n", encoding="utf-8")
            html_path, csv_path = security_report.generate_security_report(
                packages_dir=p / "repo",
                output_dir=out_dir,
                tracker_dir=tracker,
                config_path=pathlib.Path(__file__).resolve().parent.parent / "config.toml",
            )
            html_text = html_path.read_text(encoding="utf-8")
            html_2024 = (out_dir / "security" / "2024" / "index.html").read_text(encoding="utf-8")
            html_2023 = (out_dir / "security" / "2023" / "index.html").read_text(encoding="utf-8")
            csv_text = csv_path.read_text(encoding="utf-8")
            sitemap_text = (out_dir / "sitemap.xml").read_text(encoding="utf-8")
            llms_text = (out_dir / "llms.txt").read_text(encoding="utf-8")
            self.assertEqual(html_path, out_dir / "security" / "index.html")
            self.assertIn('href="2024/"', html_text)
            self.assertIn('href="2023/"', html_text)
            self.assertIn('<link rel="canonical" href="https://repacked-lts-kernels.dont-stop-me-now.com/security/">', html_text)
            self.assertIn('<link rel="canonical" href="https://repacked-lts-kernels.dont-stop-me-now.com/security/2024/">', html_2024)
            self.assertIn("<td>Unknown</td>", html_text)
            self.assertIn("Understanding CVE Status", html_text)
            self.assertLess(html_text.index("Top 10 Open CVEs"), html_text.index("Browse CVEs by Year"))
            self.assertIn('More projects: <a href="https://dont-stop-me-now.com/">dont-stop-me-now.com</a>', html_text)
            self.assertNotIn("compare_deb_versions()", html_text)
            self.assertIn('More projects: <a href="https://dont-stop-me-now.com/">dont-stop-me-now.com</a>', html_2024)
            self.assertIn("/security/</loc>", sitemap_text)
            self.assertIn("/security/2024/</loc>", sitemap_text)
            self.assertIn("/security/2023/</loc>", sitemap_text)
            self.assertIn("/security/2024/", llms_text)
            self.assertIn('id="CVE-2024-0001"', html_text)
            self.assertNotIn('id="CVE-2023-0002"', html_text)
            self.assertIn('id="CVE-2024-0001"', html_2024)
            self.assertIn('id="CVE-2023-0002"', html_2023)
            self.assertIn("5.15.0-200.210", html_text)
            self.assertIn("6.8.0-50.50", html_text)
            self.assertIn("7.0.0-44.44", html_text)
            self.assertIn("Vulnerable", html_2024)
            self.assertIn("Fixed", html_2023)
            self.assertIn("Not affected", html_2023)
            self.assertIn("CVE-2024-0001,2024-05-01,high,Vulnerable,,Fixed,6.8.0-49.49,Fixed,7.0.0-44.44", csv_text)
            self.assertIn("CVE-2023-0002,2023-02-10,medium,Fixed,5.15.0-100.110,Not affected,,Not affected,", csv_text)

    def test_split_unified_modules_for_7_0(self) -> None:
        """Verify split_modules=True splits unified 7.0 modules into 3 disjoint .debs and passes verify_upstream."""
        import verify_upstream

        abi = "7.0.0-44-generic"
        ver = "7.0.0-44.44+amaxcz.20261201.0800"
        pkg_cfg = deb_utils.PackageConfig(xz_preset=1)
        now = datetime.datetime(2026, 12, 1, 8, 0, tzinfo=datetime.timezone.utc)

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            up_img = p / "image.deb"
            up_mod = p / "modules.deb"
            _make_sample_deb(
                up_img,
                files={
                    f"./boot/vmlinuz-{abi}": b"vmlinuz-7.0",
                    f"./usr/share/doc/linux-image-{abi}/changelog.Debian.gz": gzip.compress(b"ch"),
                },
            )
            _make_sample_deb(
                up_mod,
                files={
                    f"./lib/modules/{abi}/modules.order": b"ext4.ko\n",
                    f"./lib/modules/{abi}/kernel/fs/ext4/ext4.ko.zst": zstd.compress(b"ko-ext4"),
                    f"./lib/modules/{abi}/kernel/drivers/gpu/drm/i915.ko.zst": zstd.compress(b"ko-i915"),
                    f"./lib/modules/{abi}/kernel/drivers/net/wireless/iwlwifi.ko.zst": zstd.compress(b"ko-wifi"),
                    f"./usr/share/doc/linux-modules-{abi}/changelog.Debian.gz": gzip.compress(b"ch"),
                },
            )
            specs = repack._make_specs(abi, ver, has_extra=False, pkg_cfg=pkg_cfg, split_modules=True)
            self.assertEqual(len(specs), 4)
            built: list[pathlib.Path] = []
            for local_name, spec in specs:
                out_deb = p / f"{spec.repacked_pkg_name}_{ver}_amd64.deb"
                repack.repack_single_deb(
                    upstream_deb=p / local_name,
                    dest_deb=out_deb,
                    spec=spec,
                    abi=abi,
                    changelog_suite="legacy",
                    repacked_version=ver,
                    arch="amd64",
                    pkg_cfg=pkg_cfg,
                    changelog_bullets=["test"],
                    now_utc=now,
                    extra_deb_dir=p,
                )
                built.append(out_deb)

            vmlinuz_n, ko_n = verify_upstream.verify_package_sets(
                [("image.deb", up_img.read_bytes()), ("modules.deb", up_mod.read_bytes())],
                [(b.name, b.read_bytes()) for b in built],
            )
            self.assertEqual((vmlinuz_n, ko_n), (1, 3))

            def _paths(deb_path: pathlib.Path) -> set[str]:
                with deb_utils.open_deb_tar_member(deb_path, "data.tar") as tf:
                    return {m.name for m in tf if not m.isdir()}

            mod_paths = _paths(p / f"linux-modules-{abi}-legacy_{ver}_amd64.deb")
            gpu_paths = _paths(p / f"linux-modules-gpu-{abi}-legacy_{ver}_amd64.deb")
            ext_paths = _paths(p / f"linux-modules-extra-{abi}-legacy_{ver}_amd64.deb")
            self.assertIn(f"./lib/modules/{abi}/kernel/fs/ext4/ext4.ko", mod_paths)
            self.assertNotIn(f"./lib/modules/{abi}/kernel/drivers/gpu/drm/i915.ko", mod_paths)
            self.assertIn(f"./lib/modules/{abi}/kernel/drivers/gpu/drm/i915.ko", gpu_paths)
            self.assertNotIn(f"./lib/modules/{abi}/modules.order", gpu_paths)
            self.assertIn(f"./lib/modules/{abi}/kernel/drivers/net/wireless/iwlwifi.ko", ext_paths)
            self.assertNotIn(f"./lib/modules/{abi}/modules.order", ext_paths)

            # Verify _existing_report_matches skips clone when HEAD and kernel versions match
            import security_report

            repo_dir = p / "skip_repo"
            pkg_idx = repo_dir / "dists" / "legacy" / "main" / "binary-amd64" / "Packages"
            pkg_idx.parent.mkdir(parents=True)
            pkg_idx.write_text(
                f"Package: linux-image-{abi}-legacy\nVersion: {ver}\nArchitecture: amd64\n"
                f"Size: 1\nSHA256: {'0' * 64}\nFilename: pool/main/a.deb\n",
                encoding="utf-8",
            )
            out_skip = p / "skip_out"
            (out_skip / "security").mkdir(parents=True)
            fake_sha = "0a87bdaa083678ad98d4b0349e253375afc13ed2"
            (out_skip / "security" / "index.html").write_text(
                f'https://git.launchpad.net/ubuntu-cve-tracker/commit/?id={fake_sha}" '
                "Published 5.15 LTS: <code>unavailable</code> "
                "Published 6.8 LTS: <code>unavailable</code> "
                "Published 7.0 LTS: <code>7.0.0-44.44</code>",
                encoding="utf-8",
            )
            (out_skip / "security.csv").write_text("cve_id\n", encoding="utf-8")
            with mock.patch("subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout=f"{fake_sha}\tHEAD\n", stderr=""
                )
                security_report.generate_security_report(
                    packages_dir=repo_dir,
                    output_dir=out_skip,
                    config_path=pathlib.Path(__file__).resolve().parent.parent / "config.toml",
                )
            self.assertEqual(mock_run.call_count, 1)
            self.assertIn("ls-remote", mock_run.call_args[0][0])

    def test_repack_headers_and_apt_repo_all_arch(self) -> None:
        """Verify repack_headers.py repacks headers and apt_repo indexes Architecture: all into binary-amd64."""
        import repack_headers

        abi = "6.8.0-151-generic"
        base_abi = "6.8.0-151"
        ver = "6.8.0-151.151+amaxcz.20261201.1200"
        pkg_cfg = deb_utils.PackageConfig(xz_preset=1)
        now = datetime.datetime(2026, 12, 1, 12, 0, tzinfo=datetime.timezone.utc)

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            base_deb = p / "base.deb"
            gen_deb = p / "gen.deb"
            _make_sample_deb(
                base_deb,
                files={
                    f"./usr/src/linux-headers-{base_abi}/include/linux/module.h": b"/* header */\n",
                    f"./usr/share/doc/linux-headers-{base_abi}/changelog.Debian.gz": gzip.compress(b"ch"),
                },
            )
            _make_sample_deb(
                gen_deb,
                files={
                    f"./usr/src/linux-headers-{abi}/.config": b"CONFIG_X86_64=y\n",
                    f"./usr/src/linux-headers-{abi}/scripts/basic/fixdep": b"\x7fELF-orig",
                    f"./usr/share/doc/linux-headers-{abi}/changelog.Debian.gz": gzip.compress(b"ch"),
                },
            )

            out_dir = p / "out"
            out_dir.mkdir()
            out_base = out_dir / f"linux-headers-{base_abi}-legacy_{ver}_all.deb"
            out_gen = out_dir / f"linux-headers-{abi}-legacy_{ver}_amd64.deb"
            out_meta = out_dir / f"linux-headers-legacy-6.8_{ver}_amd64.deb"

            repack_headers._repack_headers_deb(
                upstream_deb=base_deb,
                dest_deb=out_base,
                upstream_pkg_name=f"linux-headers-{base_abi}",
                repacked_pkg_name=f"linux-headers-{base_abi}-legacy",
                repacked_version=ver,
                arch="all",
                changelog_suite="legacy",
                description="base headers",
                depends="coreutils",
                pkg_cfg=pkg_cfg,
                bullets=["test"],
                now_utc=now,
            )
            repack_headers._repack_headers_deb(
                upstream_deb=gen_deb,
                dest_deb=out_gen,
                upstream_pkg_name=f"linux-headers-{abi}",
                repacked_pkg_name=f"linux-headers-{abi}-legacy",
                repacked_version=ver,
                arch="amd64",
                changelog_suite="legacy",
                description="generic headers",
                depends=f"linux-headers-{base_abi}-legacy (= {ver}), gcc, make",
                pkg_cfg=pkg_cfg,
                bullets=["test"],
                now_utc=now,
                replacements={f"./usr/src/linux-headers-{abi}/scripts/basic/fixdep": b"\x7fELF-static"},
            )
            repack.build_meta_deb(
                dest_deb=out_meta,
                meta_pkg_name="linux-headers-legacy-6.8",
                target_image_pkg=f"linux-headers-{abi}-legacy",
                repacked_version=ver,
                arch="amd64",
                changelog_suite="legacy",
                branch="6.8 LTS headers",
                pkg_cfg=pkg_cfg,
                now_utc=now,
            )

            with deb_utils.open_deb_tar_member(out_gen, "data.tar") as tf:
                fixdep_bytes = None
                for m in tf:
                    if m.name == f"./usr/src/linux-headers-{abi}/scripts/basic/fixdep":
                        fixdep_bytes = tf.extractfile(m).read()
                        break
                self.assertEqual(fixdep_bytes, b"\x7fELF-static")

            repo_out = p / "repo"
            apt_repo.build_apt_repository(
                input_dirs=[out_dir],
                output_dir=repo_out,
                apt_cfg=deb_utils.AptConfig(),
            )
            amd64_pkgs = (repo_out / "dists" / "legacy" / "main" / "binary-amd64" / "Packages").read_text(
                encoding="utf-8"
            )
            self.assertIn(f"Package: linux-headers-{base_abi}-legacy", amd64_pkgs)
            self.assertIn(f"Package: linux-headers-{abi}-legacy", amd64_pkgs)
            self.assertIn("Package: linux-headers-legacy-6.8", amd64_pkgs)
            self.assertFalse((repo_out / "dists" / "legacy" / "main" / "binary-all").exists())

            # Verify resolve_headers_packages uses PackageEntry.name / .depends cleanly
            pkgs_map = deb_utils.parse_packages_index(
                "\n".join(
                    [
                        "Package: linux-headers-6.8.0-151",
                        "Version: 6.8.0-151.151",
                        "Architecture: all",
                        "Size: 10",
                        "SHA256: " + ("0" * 64),
                        "Filename: pool/a.deb",
                        "",
                        "Package: linux-headers-6.8.0-151-generic",
                        "Version: 6.8.0-151.151",
                        "Architecture: amd64",
                        "Depends: linux-headers-6.8.0-151",
                        "Size: 10",
                        "SHA256: " + ("1" * 64),
                        "Filename: pool/b.deb",
                        "",
                    ]
                )
            )
            rb, rg = repack_headers.resolve_headers_packages(pkgs_map, "6.8.0-151-generic")
            self.assertEqual(rb.name, "linux-headers-6.8.0-151")
            self.assertEqual(rg.name, "linux-headers-6.8.0-151-generic")

    def test_repack_firmware_and_obsolete(self) -> None:
        """Verify repack_firmware.py decompresses firmware, builds obsolete + meta, and indexes in APT."""
        import repack_firmware

        now = datetime.datetime(2026, 12, 2, 1, 0, tzinfo=datetime.timezone.utc)
        pkg_cfg = deb_utils.PackageConfig()
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            # Build a fake resolute subpackage with .xz firmware + symlink + /usr/lib/firmware path
            up_res = p / "up_res.deb"
            _make_sample_deb(
                up_res,
                files={
                    "./usr/lib/firmware/rtl_nic/rtl8125.fw.xz": lzma.compress(b"FW-NEW"),
                    "./usr/share/doc/linux-firmware-realtek/copyright": b"Realtek license",
                    "./usr/share/doc/linux-firmware-realtek/changelog.Debian.gz": gzip.compress(b"ch"),
                },
                symlinks={"./usr/lib/firmware/rtl_nic/rtl8125-link.fw.xz": "rtl8125.fw.xz"},
            )
            # Build a fake jammy linux-firmware containing one common file and one obsolete file
            up_jam = p / "up_jam.deb"
            _make_sample_deb(
                up_jam,
                files={
                    "./lib/firmware/rtl_nic/rtl8125.fw": b"FW-OLD",
                    "./lib/firmware/bnx2/bnx2-old.fw": b"BNX2-OBSOLETE",
                    "./usr/share/doc/linux-firmware/copyright": b"Jammy copyright",
                },
                symlinks={
                    "./lib/firmware/bnx2/bnx2-link.fw": "bnx2-old.fw",
                    "./lib/firmware/bnx2/dangling.fw": "missing-target.fw",
                },
            )

            out_dir = p / "out"
            out_dir.mkdir()
            ver = "20260319-0ubuntu1+amaxcz.20261202.0100"
            sub_deb = out_dir / f"linux-firmware-realtek-legacy_{ver}_all.deb"
            fw_files, fw_syms, _sz = repack_firmware._repack_firmware_subpkg(
                upstream_deb=up_res,
                dest_deb=sub_deb,
                upstream_pkg_name="linux-firmware-realtek",
                repacked_pkg_name="linux-firmware-realtek-legacy",
                repacked_version=ver,
                changelog_suite="legacy",
                description="Realtek firmware",
                replaces=repack_firmware.DISTRO_FIRMWARE_REPLACEMENTS,
                pkg_cfg=pkg_cfg,
                bullets=["test"],
                now_utc=now,
            )
            self.assertIn("./lib/firmware/rtl_nic/rtl8125.fw", fw_files)
            self.assertEqual(fw_syms.get("./lib/firmware/rtl_nic/rtl8125-link.fw"), "rtl8125.fw")

            obs_shards = repack_firmware._build_obsolete_firmware_debs(
                jammy_deb=up_jam,
                output_dir=out_dir,
                repacked_version=ver,
                changelog_suite="legacy",
                resolute_paths=fw_files | set(fw_syms.keys()),
                pkg_cfg=pkg_cfg,
                now_utc=now,
            )
            self.assertEqual(len(obs_shards), 1)
            _obs_name, obs_deb, obs_count, _osz = obs_shards[0]
            self.assertEqual(obs_count, 1)
            with deb_utils.open_deb_tar_member(obs_deb, "data.tar") as tf:
                names = {m.name for m in tf}
                self.assertIn("./lib/firmware/bnx2/bnx2-old.fw", names)
                self.assertIn("./lib/firmware/bnx2/bnx2-link.fw", names)
                self.assertNotIn("./lib/firmware/bnx2/dangling.fw", names)
                self.assertNotIn("./lib/firmware/rtl_nic/rtl8125.fw", names)

            meta_deb = out_dir / f"linux-firmware-legacy_{ver}_all.deb"
            repack_firmware._build_firmware_metapackage(
                dest_deb=meta_deb,
                repacked_version=ver,
                jammy_version="20220329-0ubuntu3",
                depends_list=[
                    f"linux-firmware-realtek-legacy (= {ver})",
                    f"linux-firmware-legacy-obsolete (= {ver})",
                ],
                changelog_suite="legacy",
                pkg_cfg=pkg_cfg,
                now_utc=now,
            )
            meta_ctrl = deb_utils.read_deb_control(meta_deb)
            self.assertIn("linux-firmware", meta_ctrl["Conflicts"])
            self.assertIn("firmware-linux-nonfree", meta_ctrl["Provides"])
            self.assertEqual(meta_ctrl["X-Upstream-Jammy-Version"], "20220329-0ubuntu3")

            repo_out = p / "repo"
            apt_repo.build_apt_repository(
                input_dirs=[out_dir],
                output_dir=repo_out,
                apt_cfg=deb_utils.AptConfig(),
            )
            amd64_pkgs = (repo_out / "dists" / "legacy" / "main" / "binary-amd64" / "Packages").read_text(
                encoding="utf-8"
            )
            self.assertIn("Package: linux-firmware-realtek-legacy", amd64_pkgs)
            self.assertIn("Package: linux-firmware-legacy-obsolete", amd64_pkgs)
            self.assertIn("Package: linux-firmware-legacy", amd64_pkgs)
            self.assertIn("pool/main/l/linux-firmware-legacy/", amd64_pkgs)

    def test_version_constants_cli_and_releases_generator(self) -> None:
        """Verify __version__ format, --version CLI flags, and releases.json generator block."""
        version_re = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")
        self.assertRegex(deb_utils.__version__, version_re)
        self.assertRegex(repack.__version__, version_re)
        self.assertRegex(apt_repo.__version__, version_re)

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        deb_utils_proc = subprocess.run(
            [sys.executable, str(repo_root / "deb_utils.py"), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(deb_utils_proc.returncode, 0, deb_utils_proc.stderr)
        self.assertEqual(deb_utils_proc.stdout.strip(), f"deb_utils.py {deb_utils.__version__}")

        for script, mod in (("repack.py", repack), ("apt_repo.py", apt_repo)):
            proc = subprocess.run(
                [sys.executable, str(repo_root / script), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                proc.stdout.strip(),
                f"{script} {mod.__version__} (deb_utils {deb_utils.__version__})",
            )

        manifest = json.loads(
            apt_repo._render_releases_json(
                apt_cfg=deb_utils.AptConfig(),
                kept_entries=[],
            )
        )
        self.assertEqual(
            manifest["generator"],
            {
                "deb_utils": deb_utils.__version__,
                "apt_repo": apt_repo.__version__,
            },
        )

    def test_release_notes_changelog_diff_and_bundle(self) -> None:
        """Verify release_notes.py diffs Debian changelogs between versions and builds release bundles."""
        sample_changelog = (
            "linux (6.8.0-155.155) noble; urgency=medium\n\n"
            "  * Fix networking race (LP: #2099999)\n"
            "  * CVE-2026-1234\n"
            "    - Fix use-after-free in netfilter\n\n"
            " -- Ubuntu Kernel Team <kernel@ubuntu.com>  Wed, 09 Dec 2026 12:00:00 +0000\n\n"
            "linux (6.8.0-153.153) noble; urgency=medium\n\n"
            "  * CVE-2026-1111\n\n"
            " -- Ubuntu Kernel Team <kernel@ubuntu.com>  Mon, 07 Dec 2026 12:00:00 +0000\n\n"
            "linux (6.8.0-151.151) noble; urgency=medium\n\n"
            "  * Old CVE-2025-9999\n\n"
            " -- Ubuntu Kernel Team <kernel@ubuntu.com>  Mon, 01 Dec 2026 12:00:00 +0000\n"
        )
        diff_text, cves = release_notes.diff_debian_changelog(
            sample_changelog, prev_version="6.8.0-151.151"
        )
        self.assertIn("6.8.0-155.155", diff_text)
        self.assertIn("6.8.0-153.153", diff_text)
        self.assertNotIn("6.8.0-151.151", diff_text)
        self.assertEqual(cves, ["CVE-2026-1111", "CVE-2026-1234"])

        with tempfile.TemporaryDirectory(prefix="relnotes-") as tmp:
            p = pathlib.Path(tmp)
            debs_dir = p / "new_debs"
            debs_dir.mkdir()
            deb_path = debs_dir / "linux-image-6.8.0-155-generic-legacy_6.8.0-155.155+amaxcz.20261209.1950_amd64.deb"
            _make_sample_deb(
                deb_path,
                files={
                    "./usr/share/doc/linux-image-6.8.0-155-generic/changelog.Debian.gz": gzip.compress(
                        sample_changelog.encode("utf-8")
                    )
                },
                control_fields={
                    "Package": "linux-image-6.8.0-155-generic-legacy",
                    "Version": "6.8.0-155.155+amaxcz.20261209.1950",
                    "Architecture": "amd64",
                    "Description": "Linux kernel image",
                },
            )
            old_rel = p / "releases.json"
            old_rel.write_text(
                json.dumps({"series": [{"series": "6.8", "upstream_version": "6.8.0-151.151"}]}),
                encoding="utf-8",
            )
            out_dir = p / "bundles"
            with mock.patch("release_notes._fetch_ubuntu_linux_changelog", return_value=sample_changelog):
                bundles = release_notes.build_release_bundles(
                    new_debs_dir=debs_dir,
                    output_dir=out_dir,
                    old_releases_json=old_rel,
                    run_url="https://github.com/amaxcz/repacked-lts-kernels/actions/runs/123",
                )
            self.assertEqual(len(bundles), 1)
            b = bundles[0]
            self.assertEqual((b / "tag.txt").read_text(encoding="utf-8").strip(), "v6.8.0-155.155-legacy.20261209.1950")
            notes = (b / "notes.md").read_text(encoding="utf-8")
            self.assertIn("`6.8.0-155.155+amaxcz.20261209.1950` (`amd64`) (previous: `6.8.0-151.151`).", notes)
            self.assertIn("### Changelog", notes)
            self.assertNotIn("### Changelog (", notes)
            self.assertNotIn("## Linux 6.8 LTS", notes)
            self.assertIn("CVE-2026-1234", notes)
            self.assertNotIn("CVE-2025-9999", notes)
            self.assertNotIn("### Checksums", notes)
            self.assertTrue((b / "SHA256SUMS").is_file())


if __name__ == "__main__":
    unittest.main()
