#!/usr/bin/env python3.14
"""Repack Ubuntu ``resolute`` firmware + ``jammy`` obsolete blobs for legacy Debian/Ubuntu.

Normalizes ``/usr/lib/firmware`` -> ``/lib/firmware``, decompresses nested
``.zst``/``.xz`` firmware files (so Linux 5.15 and legacy ``initramfs-tools``
can load them directly without ``CONFIG_FW_LOADER_COMPRESS_ZSTD`` or custom
initramfs hooks), preserves Canonical's package split under ``*-legacy`` names,
adds ``linux-firmware-legacy-obsolete`` for the 646 files removed between
Jammy and Resolute, and builds the ``linux-firmware-legacy`` metapackage with
``Provides``/``Conflicts``/``Replaces`` for distro firmware packages.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import io
import logging
import lzma
import math
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile

from deb_utils import (
    PackageEntry,
    RepackError,
    build_control_tar_gz,
    compare_deb_versions,
    download_to_path,
    load_config,
    open_deb_tar_member,
    parse_packages_index,
    parse_release_sha256,
    verify_release_signature,
    write_deb_archive,
)
from repack import (
    PackageConfig,
    SecurityConfig,
    apt_repo_already_has_kernel,
    format_changelog_entry,
    format_repacked_version,
)

try:
    from compression import zstd as _py_zstd  # Python 3.14+
except ImportError:
    _py_zstd = None

LOG = logging.getLogger("repack_firmware")

DEFAULT_UBUNTU_MIRROR = "http://archive.ubuntu.com/ubuntu"
GITHUB_FILE_LIMIT_BYTES = 100 * 1024 * 1024  # 100 MiB hard limit for gh-pages git blobs

DISTRO_FIRMWARE_REPLACEMENTS = (
    "linux-firmware, firmware-linux, firmware-linux-free, firmware-linux-nonfree, "
    "firmware-iwlwifi, firmware-realtek, firmware-atheros, firmware-brcm80211, "
    "firmware-amd-graphics, firmware-intel-sound, firmware-misc-nonfree, "
    "firmware-mediatek, firmware-qcom-soc, firmware-qlogic, firmware-bnx2, "
    "firmware-bnx2x, firmware-cavium, firmware-libertas, firmware-ti-connectivity, "
    "firmware-sof-signed"
)


def _decompress_fw_payload(norm_path: str, payload: bytes) -> tuple[str, bytes]:
    if norm_path.endswith(".zst"):
        if _py_zstd is not None:
            return norm_path[:-4], _py_zstd.decompress(payload)
        proc = subprocess.run(["zstd", "-dc"], input=payload, capture_output=True)
        if proc.returncode != 0:
            raise RepackError(f"zstd decompression failed for {norm_path}: {proc.stderr.decode(errors='replace')}")
        return norm_path[:-4], proc.stdout
    if norm_path.endswith(".xz"):
        return norm_path[:-3], lzma.decompress(payload)
    return norm_path, payload


def _normalize_fw_path(raw_name: str) -> str:
    p = raw_name.lstrip("./")
    if p == "usr/lib/firmware":
        p = "lib/firmware"
    elif p.startswith("usr/lib/firmware/"):
        p = "lib/firmware/" + p[len("usr/lib/firmware/") :]
    return "./" + p if p else "."


def _strip_comp_ext(p: str) -> str:
    if p.endswith(".zst"):
        return p[:-4]
    if p.endswith(".xz"):
        return p[:-3]
    return p


def _fetch_verified_firmware_index(
    mirror: str,
    suites: list[str],
    sec_cfg: SecurityConfig,
    timeout: float,
    retries: int,
    work_dir: pathlib.Path,
) -> dict[str, PackageEntry]:
    merged: dict[str, PackageEntry] = {}
    mirror = mirror.rstrip("/")
    for suite in suites:
        rel_url = f"{mirror}/dists/{suite}/Release"
        rel_gpg_url = f"{mirror}/dists/{suite}/Release.gpg"
        idx_rel = "main/binary-amd64/Packages.gz"
        idx_url = f"{mirror}/dists/{suite}/{idx_rel}"

        rel_path = work_dir / f"{suite}-Release"
        gpg_path = work_dir / f"{suite}-Release.gpg"
        verified = False
        last_exc: Exception | None = None
        mirrors_to_try = [mirror]
        if "archive.ubuntu.com" in mirror and "azure.archive.ubuntu.com" not in mirror:
            mirrors_to_try.append("http://azure.archive.ubuntu.com/ubuntu")
        for m_url in mirrors_to_try:
            m_rel_url = f"{m_url.rstrip('/')}/dists/{suite}/Release"
            m_gpg_url = f"{m_url.rstrip('/')}/dists/{suite}/Release.gpg"
            if not download_to_path(m_rel_url, rel_path, timeout=timeout, retries=retries, allow_not_found=True):
                continue
            if sec_cfg.verify_upstream_sig == "off":
                verified = True
                mirror = m_url.rstrip("/")
                break
            has_gpg = download_to_path(
                m_gpg_url,
                gpg_path,
                timeout=timeout,
                retries=retries,
                allow_not_found=(sec_cfg.verify_upstream_sig != "require"),
            )
            if not has_gpg:
                if sec_cfg.verify_upstream_sig == "require":
                    last_exc = RepackError(f"Missing Release.gpg at {m_gpg_url}")
                    continue
                verified = True
                mirror = m_url.rstrip("/")
                break
            try:
                verify_release_signature(
                    rel_path,
                    gpg_path,
                    pathlib.Path(sec_cfg.ubuntu_keyring),
                    mode=sec_cfg.verify_upstream_sig,
                )
                verified = True
                mirror = m_url.rstrip("/")
                break
            except RepackError as exc:
                LOG.warning("Mirror %s GPG check failed for %s: %s", m_url, suite, exc)
                last_exc = exc
        if not verified:
            if last_exc is not None:
                raise last_exc
            continue
        idx_url = f"{mirror}/dists/{suite}/{idx_rel}"

        artifacts = parse_release_sha256(rel_path.read_text(encoding="utf-8", errors="replace"))
        if idx_rel not in artifacts:
            continue
        idx_art = artifacts[idx_rel]
        idx_gz = work_dir / f"{suite}-Packages.gz"
        download_to_path(
            idx_url,
            idx_gz,
            timeout=timeout,
            retries=retries,
            expected_size=idx_art.size,
            expected_sha256=idx_art.sha256,
        )
        pkgs = parse_packages_index(gzip.decompress(idx_gz.read_bytes()).decode("utf-8", errors="replace"))
        for name, entry in pkgs.items():
            if name == "linux-firmware" or name.startswith("linux-firmware-"):
                prev = merged.get(name)
                if prev is None or compare_deb_versions(entry.version, prev.version) > 0:
                    merged[name] = entry
    return merged


def _repack_firmware_subpkg(
    upstream_deb: pathlib.Path,
    dest_deb: pathlib.Path,
    upstream_pkg_name: str,
    repacked_pkg_name: str,
    repacked_version: str,
    changelog_suite: str,
    description: str,
    replaces: str,
    pkg_cfg: PackageConfig,
    bullets: list[str],
    now_utc: datetime.datetime,
) -> tuple[set[str], dict[str, str], int]:
    """Repack one upstream firmware ``.deb`` into uncompressed ``/lib/firmware`` + ``xz -9``."""
    up_doc = f"./usr/share/doc/{upstream_pkg_name}"
    re_doc = f"./usr/share/doc/{repacked_pkg_name}"
    mtime_int = int(now_utc.timestamp())
    fw_files: set[str] = set()
    fw_symlinks: dict[str, str] = {}
    seen_targets: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="repack-fw-") as tmp:
        data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"
        total_bytes = 0
        md5sums: list[tuple[str, str]] = []
        wrote_changelog = False

        with lzma.open(data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=9) as xz_fh:
            with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                with open_deb_tar_member(upstream_deb, "data.tar") as in_tar:
                    for member in in_tar:
                        norm = _normalize_fw_path(member.name)
                        if norm == up_doc:
                            target = re_doc
                        elif norm.startswith(up_doc + "/"):
                            target = re_doc + norm[len(up_doc) :]
                        else:
                            target = norm

                        # Remap /usr/lib parent if empty or replaced by /lib/firmware
                        if target in ("./usr/lib", "./usr/lib/firmware"):
                            continue

                        is_fw = target.startswith("./lib/firmware/")
                        out_info = tarfile.TarInfo(name=target)
                        out_info.mode = member.mode
                        out_info.mtime = member.mtime
                        out_info.uid = 0
                        out_info.gid = 0
                        out_info.uname = "root"
                        out_info.gname = "root"

                        if member.isdir():
                            if target in seen_targets:
                                continue
                            seen_targets.add(target)
                            out_info.type = tarfile.DIRTYPE
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            continue

                        if member.issym():
                            new_target = _strip_comp_ext(target) if is_fw else target
                            new_link = _strip_comp_ext(member.linkname) if is_fw else member.linkname
                            if new_target in seen_targets:
                                raise RepackError(f"Firmware path collision on symlink {new_target} in {upstream_pkg_name}")
                            seen_targets.add(new_target)
                            out_info.name = new_target
                            out_info.type = tarfile.SYMTYPE
                            out_info.linkname = new_link
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            if is_fw:
                                fw_symlinks[new_target] = new_link
                            continue

                        if member.islnk():
                            new_target = _strip_comp_ext(target) if is_fw else target
                            norm_link = _normalize_fw_path(member.linkname)
                            new_link = _strip_comp_ext(norm_link) if is_fw else norm_link
                            if new_target in seen_targets:
                                raise RepackError(f"Firmware path collision on hardlink {new_target} in {upstream_pkg_name}")
                            seen_targets.add(new_target)
                            out_info.name = new_target
                            out_info.type = tarfile.LNKTYPE
                            out_info.linkname = new_link
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            if is_fw:
                                fw_files.add(new_target)
                            continue

                        if not member.isreg():
                            continue
                        fh = in_tar.extractfile(member)
                        if fh is None:
                            continue
                        payload = fh.read()

                        if is_fw:
                            new_target, payload = _decompress_fw_payload(target, payload)
                        else:
                            new_target = target
                            if norm == f"{up_doc}/changelog.Debian.gz":
                                up_text = gzip.decompress(payload).decode("utf-8", errors="replace")
                                entry = format_changelog_entry(
                                    package_name=repacked_pkg_name,
                                    version=repacked_version,
                                    suite=changelog_suite,
                                    maintainer=pkg_cfg.maintainer,
                                    bullets=bullets,
                                    when=now_utc,
                                )
                                payload = gzip.compress(
                                    (entry.rstrip("\n") + "\n\n" + up_text.lstrip("\n")).encode("utf-8"),
                                    mtime=mtime_int,
                                )
                                wrote_changelog = True

                        if new_target in seen_targets:
                            raise RepackError(f"Firmware path collision on file {new_target} in {upstream_pkg_name}")
                        seen_targets.add(new_target)
                        out_info.name = new_target
                        out_info.type = tarfile.REGTYPE
                        out_info.size = len(payload)
                        out_tar.addfile(out_info, io.BytesIO(payload))
                        total_bytes += len(payload)
                        md5sums.append((hashlib.md5(payload).hexdigest(), new_target[2:]))
                        if is_fw:
                            fw_files.add(new_target)

                if not wrote_changelog:
                    entry = format_changelog_entry(
                        package_name=repacked_pkg_name,
                        version=repacked_version,
                        suite=changelog_suite,
                        maintainer=pkg_cfg.maintainer,
                        bullets=bullets,
                        when=now_utc,
                    )
                    cl_gz = gzip.compress(entry.encode("utf-8"), mtime=mtime_int)
                    cl_info = tarfile.TarInfo(name=f"{re_doc}/changelog.Debian.gz")
                    cl_info.type = tarfile.REGTYPE
                    cl_info.mode = 0o644
                    cl_info.mtime = mtime_int
                    cl_info.uid = 0
                    cl_info.gid = 0
                    cl_info.uname = "root"
                    cl_info.gname = "root"
                    cl_info.size = len(cl_gz)
                    out_tar.addfile(cl_info, io.BytesIO(cl_gz))
                    total_bytes += len(cl_gz)
                    md5sums.append((hashlib.md5(cl_gz).hexdigest(), f"{re_doc[2:]}/changelog.Debian.gz"))

        if not fw_files and not fw_symlinks:
            return fw_files, fw_symlinks, 0

        installed_kib = max(1, math.ceil(total_bytes / 1024))
        control_fields = {
            "Package": repacked_pkg_name,
            "Version": repacked_version,
            "Architecture": "all",
            "Maintainer": pkg_cfg.maintainer,
            "Installed-Size": str(installed_kib),
            "Section": "kernel",
            "Priority": "optional",
            "Depends": "coreutils",
            "Replaces": replaces,
            "Description": description,
        }
        control_tar_gz = build_control_tar_gz(
            control_fields=control_fields,
            md5sums=md5sums,
            mtime=mtime_int,
        )
        staged = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
        write_deb_archive(staged, control_tar_gz, data_tar_xz, mtime=mtime_int)
        os.replace(staged, dest_deb)

        deb_size = dest_deb.stat().st_size
        if deb_size >= GITHUB_FILE_LIMIT_BYTES:
            raise RepackError(
                f"Built firmware .deb {dest_deb.name} ({deb_size} bytes) exceeds 100 MiB GitHub Pages limit"
            )
        return fw_files, fw_symlinks, deb_size


def _build_obsolete_firmware_debs(
    jammy_deb: pathlib.Path,
    output_dir: pathlib.Path,
    repacked_version: str,
    changelog_suite: str,
    resolute_paths: set[str],
    pkg_cfg: PackageConfig,
    now_utc: datetime.datetime,
    max_raw_bytes_per_shard: int = 100 * 1024 * 1024,
) -> list[tuple[str, pathlib.Path, int, int]]:
    """Build ``linux-firmware-legacy-obsolete*`` .deb(s) with Jammy blobs absent from Resolute.

    Shards into ``-1``, ``-2``, ... when raw payload exceeds ``max_raw_bytes_per_shard`` so
    every ``.deb`` stays well below GitHub's 100 MiB file size limit.
    """
    up_doc = "./usr/share/doc/linux-firmware"
    mtime_int = int(now_utc.timestamp())

    obsolete_regs: dict[str, tuple[tarfile.TarInfo, bytes]] = {}
    obsolete_syms: dict[str, tuple[tarfile.TarInfo, str]] = {}
    doc_files: list[tuple[str, tarfile.TarInfo, bytes]] = []

    with open_deb_tar_member(jammy_deb, "data.tar") as in_tar:
        for member in in_tar:
            norm = _normalize_fw_path(member.name)
            if norm.startswith(up_doc + "/") and member.isreg():
                fh = in_tar.extractfile(member)
                if fh is not None:
                    doc_files.append((norm[len(up_doc) :], member, fh.read()))
                continue
            if not norm.startswith("./lib/firmware/"):
                continue
            if member.issym():
                new_t = _strip_comp_ext(norm)
                new_l = _strip_comp_ext(member.linkname)
                if new_t not in resolute_paths:
                    obsolete_syms[new_t] = (member, new_l)
            elif member.isreg():
                fh = in_tar.extractfile(member)
                if fh is None:
                    continue
                new_t, payload = _decompress_fw_payload(norm, fh.read())
                if new_t not in resolute_paths:
                    obsolete_regs[new_t] = (member, payload)

    all_known = resolute_paths | set(obsolete_regs.keys()) | set(obsolete_syms.keys())
    valid_syms: dict[str, tuple[tarfile.TarInfo, str]] = {}
    for sym_path, (member, link_target) in obsolete_syms.items():
        if link_target.startswith("/"):
            resolved = "." + link_target
        else:
            resolved = "./" + posix_normpath(pathlib.PurePosixPath(sym_path.lstrip("./")).parent / link_target)
        if resolved in all_known:
            valid_syms[sym_path] = (member, link_target)

    # Partition obsolete regular files into shards under max_raw_bytes_per_shard
    shards: list[list[str]] = [[]]
    cur_bytes = 0
    for path in sorted(obsolete_regs.keys()):
        sz = len(obsolete_regs[path][1])
        if shards[-1] and cur_bytes + sz > max_raw_bytes_per_shard:
            shards.append([])
            cur_bytes = 0
        shards[-1].append(path)
        cur_bytes += sz

    sym_list = sorted(valid_syms.keys())
    results: list[tuple[str, pathlib.Path, int, int]] = []

    for idx, reg_paths in enumerate(shards):
        pkg_name = (
            "linux-firmware-legacy-obsolete"
            if len(shards) == 1
            else f"linux-firmware-legacy-obsolete-{idx + 1}"
        )
        dest_deb = output_dir / f"{pkg_name}_{repacked_version}_all.deb"
        re_doc = f"./usr/share/doc/{pkg_name}"
        shard_syms = sym_list if idx == len(shards) - 1 else []
        bullets = [
            "Repackaged Jammy firmware blobs absent from Resolute for legacy hardware and GRUB rollback compatibility.",
            f"Contains {len(reg_paths)} regular files and {len(shard_syms)} symlinks.",
        ]

        with tempfile.TemporaryDirectory(prefix="repack-fw-obs-") as tmp:
            data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"
            total_bytes = 0
            md5sums: list[tuple[str, str]] = []
            emitted_dirs: set[str] = set()

            def _ensure_dirs(out_tar: tarfile.TarFile, file_path: str) -> None:
                parts = file_path.lstrip("./").split("/")
                for i in range(1, len(parts)):
                    d = "./" + "/".join(parts[:i])
                    if d not in emitted_dirs:
                        di = tarfile.TarInfo(d)
                        di.type = tarfile.DIRTYPE
                        di.mode = 0o755
                        di.mtime = mtime_int
                        di.uid = di.gid = 0
                        di.uname = di.gname = "root"
                        out_tar.addfile(di)
                        emitted_dirs.add(d)

            with lzma.open(data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=9) as xz_fh:
                with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                    for path in reg_paths:
                        member, payload = obsolete_regs[path]
                        _ensure_dirs(out_tar, path)
                        ti = tarfile.TarInfo(path)
                        ti.type = tarfile.REGTYPE
                        ti.mode = member.mode
                        ti.mtime = member.mtime
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        ti.size = len(payload)
                        out_tar.addfile(ti, io.BytesIO(payload))
                        total_bytes += len(payload)
                        md5sums.append((hashlib.md5(payload).hexdigest(), path[2:]))

                    for sym_path in shard_syms:
                        member, link_target = valid_syms[sym_path]
                        _ensure_dirs(out_tar, sym_path)
                        ti = tarfile.TarInfo(sym_path)
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = link_target
                        ti.mode = member.mode
                        ti.mtime = member.mtime
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        out_tar.addfile(ti)

                    wrote_changelog = False
                    for doc_rel, member, payload in doc_files:
                        doc_path = re_doc + doc_rel
                        _ensure_dirs(out_tar, doc_path)
                        if doc_path == f"{re_doc}/changelog.Debian.gz":
                            up_text = gzip.decompress(payload).decode("utf-8", errors="replace")
                            entry = format_changelog_entry(
                                package_name=pkg_name,
                                version=repacked_version,
                                suite=changelog_suite,
                                maintainer=pkg_cfg.maintainer,
                                bullets=bullets,
                                when=now_utc,
                            )
                            payload = gzip.compress(
                                (entry.rstrip("\n") + "\n\n" + up_text.lstrip("\n")).encode("utf-8"),
                                mtime=mtime_int,
                            )
                            wrote_changelog = True
                        ti = tarfile.TarInfo(doc_path)
                        ti.type = tarfile.REGTYPE
                        ti.mode = member.mode
                        ti.mtime = member.mtime
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        ti.size = len(payload)
                        out_tar.addfile(ti, io.BytesIO(payload))
                        total_bytes += len(payload)
                        md5sums.append((hashlib.md5(payload).hexdigest(), doc_path[2:]))

                    if not wrote_changelog:
                        cl_path = f"{re_doc}/changelog.Debian.gz"
                        _ensure_dirs(out_tar, cl_path)
                        entry = format_changelog_entry(
                            package_name=pkg_name,
                            version=repacked_version,
                            suite=changelog_suite,
                            maintainer=pkg_cfg.maintainer,
                            bullets=bullets,
                            when=now_utc,
                        )
                        cl_gz = gzip.compress(entry.encode("utf-8"), mtime=mtime_int)
                        ti = tarfile.TarInfo(cl_path)
                        ti.type = tarfile.REGTYPE
                        ti.mode = 0o644
                        ti.mtime = mtime_int
                        ti.uid = ti.gid = 0
                        ti.uname = ti.gname = "root"
                        ti.size = len(cl_gz)
                        out_tar.addfile(ti, io.BytesIO(cl_gz))
                        total_bytes += len(cl_gz)
                        md5sums.append((hashlib.md5(cl_gz).hexdigest(), cl_path[2:]))

            installed_kib = max(1, math.ceil(total_bytes / 1024))
            control_fields = {
                "Package": pkg_name,
                "Version": repacked_version,
                "Architecture": "all",
                "Maintainer": pkg_cfg.maintainer,
                "Installed-Size": str(installed_kib),
                "Section": "kernel",
                "Priority": "optional",
                "Depends": "coreutils",
                "Replaces": DISTRO_FIRMWARE_REPLACEMENTS,
                "Description": "Obsolete Jammy firmware blobs removed from Resolute (legacy compatibility)",
            }
            control_tar_gz = build_control_tar_gz(
                control_fields=control_fields,
                md5sums=md5sums,
                mtime=mtime_int,
            )
            staged = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
            write_deb_archive(staged, control_tar_gz, data_tar_xz, mtime=mtime_int)
            os.replace(staged, dest_deb)
            deb_size = dest_deb.stat().st_size
            if deb_size >= GITHUB_FILE_LIMIT_BYTES:
                raise RepackError(f"{dest_deb.name} ({deb_size} bytes) exceeds 100 MiB limit")
            results.append((pkg_name, dest_deb, len(reg_paths), deb_size))

    return results


def posix_normpath(p: pathlib.PurePosixPath) -> str:
    parts: list[str] = []
    for part in p.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def _build_firmware_metapackage(
    dest_deb: pathlib.Path,
    repacked_version: str,
    jammy_version: str,
    depends_list: list[str],
    changelog_suite: str,
    pkg_cfg: PackageConfig,
    now_utc: datetime.datetime,
) -> None:
    pkg_name = "linux-firmware-legacy"
    doc_dir = f"./usr/share/doc/{pkg_name}"
    mtime_int = int(now_utc.timestamp())
    bullets = [
        "Metapackage installing all Resolute firmware subpackages plus Jammy obsolete blobs.",
        "Replaces distribution firmware packages cleanly under /lib/firmware/.",
    ]
    entry = format_changelog_entry(
        package_name=pkg_name,
        version=repacked_version,
        suite=changelog_suite,
        maintainer=pkg_cfg.maintainer,
        bullets=bullets,
        when=now_utc,
    )
    cl_gz = gzip.compress(entry.encode("utf-8"), mtime=mtime_int)

    with tempfile.TemporaryDirectory(prefix="repack-fw-meta-") as tmp:
        data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"
        with lzma.open(data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=pkg_cfg.xz_preset) as xz_fh:
            with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                for d in ("./usr", "./usr/share", "./usr/share/doc", doc_dir):
                    di = tarfile.TarInfo(d)
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.mtime = mtime_int
                    di.uid = di.gid = 0
                    di.uname = di.gname = "root"
                    out_tar.addfile(di)
                cl_info = tarfile.TarInfo(f"{doc_dir}/changelog.Debian.gz")
                cl_info.type = tarfile.REGTYPE
                cl_info.mode = 0o644
                cl_info.mtime = mtime_int
                cl_info.uid = cl_info.gid = 0
                cl_info.uname = cl_info.gname = "root"
                cl_info.size = len(cl_gz)
                out_tar.addfile(cl_info, io.BytesIO(cl_gz))

        control_fields = {
            "Package": pkg_name,
            "Version": repacked_version,
            "Architecture": "all",
            "Maintainer": pkg_cfg.maintainer,
            "Installed-Size": "1",
            "Section": "metapackages",
            "Priority": "optional",
            "Depends": ", ".join(depends_list),
            "Provides": DISTRO_FIRMWARE_REPLACEMENTS,
            "Conflicts": DISTRO_FIRMWARE_REPLACEMENTS,
            "Replaces": DISTRO_FIRMWARE_REPLACEMENTS,
            "X-Upstream-Jammy-Version": jammy_version,
            "Description": "Complete legacy-compatible Linux firmware (Resolute + Jammy obsolete blobs)",
        }
        control_tar_gz = build_control_tar_gz(
            control_fields=control_fields,
            md5sums=[(hashlib.md5(cl_gz).hexdigest(), f"{doc_dir[2:]}/changelog.Debian.gz")],
            mtime=mtime_int,
        )
        staged = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
        write_deb_archive(staged, control_tar_gz, data_tar_xz, mtime=mtime_int)
        os.replace(staged, dest_deb)


def _apt_repo_has_current_firmware(
    apt_packages_gz_url: str,
    resolute_meta_ver: str,
    jammy_meta_ver: str,
    subpkgs: dict[str, PackageEntry],
    pkg_cfg: PackageConfig,
    timeout: float,
    retries: int,
) -> bool:
    """Return True only if live APT matches Resolute + Jammy versions and all Depends pins."""
    with tempfile.TemporaryDirectory(prefix="apt-fw-check-") as tmp:
        dest = pathlib.Path(tmp) / "Packages.gz"
        if not download_to_path(apt_packages_gz_url, dest, timeout=timeout, retries=retries, allow_not_found=True):
            return False
        live_pkgs = parse_packages_index(gzip.decompress(dest.read_bytes()).decode("utf-8", errors="replace"))

    live_meta = live_pkgs.get("linux-firmware-legacy")
    if live_meta is None:
        return False
    if not (
        live_meta.version == resolute_meta_ver
        or live_meta.version.startswith(resolute_meta_ver + "+")
    ):
        return False
    if live_meta.raw_fields.get("X-Upstream-Jammy-Version") != jammy_meta_ver:
        return False

    pinned_deps: dict[str, str] = {}
    for tok in live_meta.depends.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if "(=" not in tok or not tok.endswith(")"):
            return False
        dep_name, dep_ver_part = tok.split("(=", 1)
        pinned_deps[dep_name.strip()] = dep_ver_part[:-1].strip()

    for name, entry in subpkgs.items():
        re_name = f"{name}{pkg_cfg.name_suffix}"
        dep_ver = pinned_deps.get(re_name)
        live_sub = live_pkgs.get(re_name)
        if not dep_ver or live_sub is None or live_sub.version != dep_ver:
            return False
        if not (dep_ver == entry.version or dep_ver.startswith(entry.version + "+")):
            return False

    for dep_name, dep_ver in pinned_deps.items():
        live_dep = live_pkgs.get(dep_name)
        if live_dep is None or live_dep.version != dep_ver:
            return False

    return bool(pinned_deps)


def build_firmware_packages(
    pkg_cfg: PackageConfig,
    sec_cfg: SecurityConfig,
    changelog_suite: str,
    output_dir: pathlib.Path,
    mirror: str = DEFAULT_UBUNTU_MIRROR,
    timeout: float = 120.0,
    retries: int = 3,
    check_apt_url: str | None = None,
    force: bool = False,
) -> list[pathlib.Path]:
    """Download, decompress, and repack Resolute + Jammy obsolete firmware packages."""
    with tempfile.TemporaryDirectory(prefix="repack-firmware-") as tmp:
        work_dir = pathlib.Path(tmp)
        resolute_pkgs = _fetch_verified_firmware_index(
            mirror,
            ["resolute", "resolute-updates", "resolute-security"],
            sec_cfg,
            timeout,
            retries,
            work_dir,
        )
        jammy_pkgs = _fetch_verified_firmware_index(
            mirror,
            ["jammy", "jammy-updates", "jammy-security"],
            sec_cfg,
            timeout,
            retries,
            work_dir,
        )
        if "linux-firmware" not in jammy_pkgs:
            raise RepackError("Missing upstream jammy linux-firmware package")
        jammy_meta = jammy_pkgs["linux-firmware"]

        subpkgs = {
            name: entry
            for name, entry in sorted(resolute_pkgs.items())
            if name not in ("linux-firmware", "linux-firmware-minimal")
        }
        if not subpkgs:
            raise RepackError("No resolute linux-firmware-* subpackages found")

        meta_upstream_ver = (
            resolute_pkgs["linux-firmware"].version
            if "linux-firmware" in resolute_pkgs
            else max(e.version for e in subpkgs.values())
        )
        if (
            not force
            and check_apt_url
            and _apt_repo_has_current_firmware(
                check_apt_url,
                meta_upstream_ver,
                jammy_meta.version,
                subpkgs,
                pkg_cfg,
                timeout=timeout,
                retries=retries,
            )
        ):
            LOG.info(
                "Live APT already has linux-firmware-legacy (resolute=%s, jammy=%s); skipping.",
                meta_upstream_ver,
                jammy_meta.version,
            )
            return []

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        output_dir.mkdir(parents=True, exist_ok=True)
        built_debs: list[pathlib.Path] = []
        depends_list: list[str] = []
        resolute_paths: set[str] = set()

        for name, entry in subpkgs.items():
            up_deb = work_dir / f"{name}.deb"
            download_to_path(
                f"{mirror.rstrip('/')}/{entry.filename}",
                up_deb,
                timeout=timeout,
                retries=retries,
                expected_size=entry.size,
                expected_sha256=entry.sha256,
            )
            re_name = f"{name}{pkg_cfg.name_suffix}"
            re_ver = format_repacked_version(entry.version, pkg_cfg, now_utc)
            dest_deb = output_dir / f"{re_name}_{re_ver}_all.deb"
            bullets = [
                f"Repackaged Ubuntu resolute {name} ({entry.version}) with uncompressed /lib/firmware/.",
            ]
            fw_files, fw_syms, deb_size = _repack_firmware_subpkg(
                upstream_deb=up_deb,
                dest_deb=dest_deb,
                upstream_pkg_name=name,
                repacked_pkg_name=re_name,
                repacked_version=re_ver,
                changelog_suite=changelog_suite,
                description=f"Repackaged Ubuntu resolute firmware ({name}, uncompressed for legacy kernels)",
                replaces=f"{name}, {DISTRO_FIRMWARE_REPLACEMENTS}",
                pkg_cfg=pkg_cfg,
                bullets=bullets,
                now_utc=now_utc,
            )
            up_deb.unlink(missing_ok=True)
            if fw_files or fw_syms:
                resolute_paths.update(fw_files)
                resolute_paths.update(fw_syms.keys())
                built_debs.append(dest_deb)
                depends_list.append(f"{re_name} (= {re_ver})")
                LOG.info(
                    "Built %s (%d files, %d symlinks, %.2f MiB)",
                    dest_deb.name,
                    len(fw_files),
                    len(fw_syms),
                    deb_size / (1024 * 1024),
                )

        jammy_deb = work_dir / "jammy-linux-firmware.deb"
        download_to_path(
            f"{mirror.rstrip('/')}/{jammy_meta.filename}",
            jammy_deb,
            timeout=timeout,
            retries=retries,
            expected_size=jammy_meta.size,
            expected_sha256=jammy_meta.sha256,
        )
        meta_re_ver = format_repacked_version(meta_upstream_ver, pkg_cfg, now_utc)
        obs_shards = _build_obsolete_firmware_debs(
            jammy_deb=jammy_deb,
            output_dir=output_dir,
            repacked_version=meta_re_ver,
            changelog_suite=changelog_suite,
            resolute_paths=resolute_paths,
            pkg_cfg=pkg_cfg,
            now_utc=now_utc,
        )
        jammy_deb.unlink(missing_ok=True)
        for obs_name, obs_deb, obs_count, obs_size in obs_shards:
            built_debs.append(obs_deb)
            depends_list.append(f"{obs_name} (= {meta_re_ver})")
            LOG.info("Built %s (%d obsolete files, %.2f MiB)", obs_deb.name, obs_count, obs_size / (1024 * 1024))

        meta_deb = output_dir / f"linux-firmware-legacy_{meta_re_ver}_all.deb"
        _build_firmware_metapackage(
            dest_deb=meta_deb,
            repacked_version=meta_re_ver,
            jammy_version=jammy_meta.version,
            depends_list=depends_list,
            changelog_suite=changelog_suite,
            pkg_cfg=pkg_cfg,
            now_utc=now_utc,
        )
        built_debs.append(meta_deb)
        LOG.info("Built %s (%d subpackages)", meta_deb.name, len(depends_list))
        return built_debs


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, default=None)
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--mirror", default=DEFAULT_UBUNTU_MIRROR)
    parser.add_argument("--verify-upstream-sig", choices=["off", "auto", "require"], default=None)
    parser.add_argument("--check-apt-url", default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--retries", type=int, default=3)
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        sec_cfg = (
            SecurityConfig(
                verify_upstream_sig=args.verify_upstream_sig,
                ubuntu_keyring=pathlib.Path(cfg.security.ubuntu_keyring),
            )
            if args.verify_upstream_sig
            else cfg.security
        )
        build_firmware_packages(
            pkg_cfg=cfg.package,
            sec_cfg=sec_cfg,
            changelog_suite=cfg.apt.suite,
            output_dir=args.output_dir,
            mirror=args.mirror,
            timeout=args.timeout,
            retries=args.retries,
            check_apt_url=args.check_apt_url,
            force=args.force,
        )
        return 0
    except RepackError as exc:
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
