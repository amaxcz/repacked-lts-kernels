#!/usr/bin/env python3.14
"""Download and repack Ubuntu LTS security kernels for legacy Debian and Ubuntu hosts.

Each upstream kernel release is repackaged purely in Python 3.14+ into three
independent legacy-compatible ``.deb`` packages (plus a tracking metapackage):

- ``linux-modules-<abi>-legacy``: core kernel modules decompressed to ``.ko``,
  including promoted ``kernel/fs/nls/*`` charset modules (UTF-8, CP866, CP1251,
  KOI8-R) moved out of ``modules-extra`` so CIFS/SMB/VFAT mounts work on minimal VMs.
- ``linux-image-<abi>-legacy``: kernel image depending on ``linux-modules``,
  ``kmod | module-init-tools``, and ``initramfs-tools | linux-initramfs-tool``
  (unversioned), while suggesting ``linux-modules-extra``.
- ``linux-modules-extra-<abi>-legacy``: optional GPU, audio, Wi-Fi, media, and
  exotic hardware drivers.
- ``linux-image-legacy-<branch>``: tracking metapackage for ``apt-get upgrade``.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import email.utils
import gzip
import hashlib
import io
import logging
import lzma
import math
import os
import pathlib
import re
import shutil
import sys
import tarfile
import tempfile
import textwrap
from typing import Callable

if sys.version_info < (3, 14):
    raise SystemExit(
        f"Python 3.14+ is required (found {sys.version_info.major}.{sys.version_info.minor})."
    )

from compression import zstd
from verify_upstream import VerifyError, verify_package_sets

from deb_utils import (
    CHUNK_SIZE,
    PackageConfig,
    PackageEntry,
    RepackError,
    RepoConfig,
    SecurityConfig,
    SignalInterrupt,
    TargetConfig,
    __version__ as DEB_UTILS_VERSION,
    acquire_run_lock,
    build_control_tar_gz,
    deb_version_gt,
    download_to_path,
    install_signal_handlers,
    load_config,
    open_deb_tar_member,
    parse_packages_index,
    parse_release_sha256,
    verify_release_signature,
    write_deb_archive,
)

__version__ = "2026.12.02.1314"

LOG = logging.getLogger("repack")

ABI_RE = re.compile(r"linux-image-(\d+\.\d+\.\d+-\d+-generic)")
SPLIT_MODULES_THRESHOLD_BYTES = 80 * 1024 * 1024

# depmod outputs must be stripped at repack time because they either reference
# compressed .ko.zst/.ko.xz paths or use newer kmod binary map formats. Target
# hosts regenerate them via `depmod -a` inside postinst.
DEPMOD_GENERATED_BASENAMES = frozenset(
    {
        "modules.alias",
        "modules.alias.bin",
        "modules.builtin.alias.bin",
        "modules.builtin.bin",
        "modules.dep",
        "modules.dep.bin",
        "modules.devname",
        "modules.softdep",
        "modules.symbols",
        "modules.symbols.bin",
    }
)


@dataclasses.dataclass(frozen=True)
class RepackSpec:
    """Transformation specification for one upstream-to-legacy ``.deb`` package."""

    upstream_pkg_name: str
    repacked_pkg_name: str
    description: str
    depends: str = ""
    suggests: str = ""
    conflicts: str = ""
    replaces: str = ""
    postinst: str | None = None
    postrm: str | None = None
    strip_depmod: bool = False
    expect_ko: bool = False
    ko_only: bool = False
    exclude_predicate: Callable[[str], bool] | None = None
    promote_from: tuple[tuple[str, Callable[[str], bool]], ...] = ()


@dataclasses.dataclass
class _RepackStreamState:
    """Mutable accumulator shared across primary and donor tar streams."""

    out_tar: tarfile.TarFile
    spec: RepackSpec
    changelog_suite: str
    repacked_version: str
    pkg_cfg: PackageConfig
    changelog_bullets: list[str]
    now_utc: datetime.datetime
    upstream_doc_prefix: str
    repacked_doc_prefix: str
    seen_dirs: set[str] = dataclasses.field(default_factory=set)
    seen_files: set[str] = dataclasses.field(default_factory=set)
    md5sums: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    total_bytes: int = 0
    ko_count: int = 0
    zst_count: int = 0
    xz_count: int = 0
    promoted_count: int = 0
    wrote_changelog: bool = False
    upstream_top_changelog: str = ""


# ---------------------------------------------------------------------------
# Upstream Resolution & Version / Changelog Formatting
# ---------------------------------------------------------------------------


def default_mirror_for_suite(suite: str) -> str:
    """Return the default Ubuntu mirror URL for ``suite``."""
    if suite.endswith(("-updates", "-proposed")):
        return "http://archive.ubuntu.com/ubuntu"
    return "http://security.ubuntu.com/ubuntu"


def resolve_kernel_packages(
    packages: dict[str, PackageEntry],
) -> tuple[str, PackageEntry, PackageEntry, PackageEntry | None]:
    """Resolve kernel ABI and its ``image``, ``modules``, and optional ``modules-extra``."""
    meta = packages.get("linux-image-generic")
    if meta is None:
        raise RepackError("Package 'linux-image-generic' not found in Packages index")

    search_text = meta.depends or meta.raw_fields.get("Description", "")
    match = ABI_RE.search(search_text)
    if match is None:
        raise RepackError(
            f"Could not determine kernel ABI from linux-image-generic Depends: {meta.depends!r}"
        )
    abi = match.group(1)

    image_pkg = packages.get(f"linux-image-{abi}")
    if image_pkg is None:
        raise RepackError(f"Required package 'linux-image-{abi}' not found in index")

    modules_pkg = packages.get(f"linux-modules-{abi}")
    if modules_pkg is None:
        raise RepackError(f"Required package 'linux-modules-{abi}' not found in index")

    extra_pkg = packages.get(f"linux-modules-extra-{abi}")
    return abi, image_pkg, modules_pkg, extra_pkg


def format_repacked_version(
    upstream_version: str,
    pkg_cfg: PackageConfig,
    now_utc: datetime.datetime | None = None,
) -> str:
    """Build a dpkg-sortable repacked version like ``6.8.0-151.151+amaxcz.20261128.1725``."""
    suffix_parts: list[str] = []
    if pkg_cfg.version_suffix:
        suffix_parts.append(pkg_cfg.version_suffix)
    if pkg_cfg.append_timestamp:
        dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
        suffix_parts.append(dt.strftime("%Y%m%d.%H%M"))
    if not suffix_parts:
        return upstream_version
    return f"{upstream_version}+{'.'.join(suffix_parts)}"


def write_github_env(values: dict[str, str]) -> None:
    """Append ``KEY=VALUE`` lines to ``GITHUB_ENV`` when running in GitHub Actions."""
    env_path = os.environ.get("GITHUB_ENV")
    if not env_path:
        return
    with pathlib.Path(env_path).open("a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def format_changelog_entry(
    package_name: str,
    version: str,
    suite: str,
    maintainer: str,
    bullets: list[str],
    when: datetime.datetime | None = None,
) -> str:
    """Format a standard Debian changelog paragraph with RFC 2822 timestamp."""
    dt = when or datetime.datetime.now(datetime.timezone.utc)
    rfc2822_date = email.utils.format_datetime(dt)
    lines = [f"{package_name} ({version}) {suite}; urgency=medium", ""]
    for item in bullets:
        lines.append(f"  * {item}")
    lines.extend(["", f" -- {maintainer}  {rfc2822_date}", ""])
    return "\n".join(lines) + "\n"


def extract_top_changelog_stanza(changelog_text: str) -> str:
    """Return the newest stanza from a Debian changelog text."""
    lines: list[str] = []
    started = False
    for line in changelog_text.splitlines():
        if not started:
            if not line.strip():
                continue
            started = True
        lines.append(line)
        if line.startswith(" -- "):
            break
    return "\n".join(lines).strip()


# ---------------------------------------------------------------------------
# Tar Stream Normalization & Single-Package Repacking
# ---------------------------------------------------------------------------


def _normalize_tar_path(name: str) -> str:
    """Canonicalize tar member names to ``./...`` form and rewrite usrmerged modules.

    Debian 7's ``kmod 9`` only searches ``/lib/modules/<abi>`` (not
    ``/usr/lib/modules/<abi>``), so any usrmerged ``./usr/lib/modules`` tree is
    normalized back to ``./lib/modules``.
    """
    cleaned = name.strip()
    if cleaned in (".", "./", ""):
        return "./"
    if not cleaned.startswith("./"):
        cleaned = "./" + cleaned.lstrip("/")
    if cleaned == "./usr/lib/modules" or cleaned == "./usr/lib/modules/":
        return "./lib/modules/"
    if cleaned.startswith("./usr/lib/modules/"):
        return "./lib/modules/" + cleaned[len("./usr/lib/modules/") :]
    return cleaned


def _relocate_doc_path(norm_path: str, upstream_doc_prefix: str, repacked_doc_prefix: str) -> str:
    """Map an upstream ``/usr/share/doc/<pkg>`` path to the repacked doc directory."""
    if norm_path == upstream_doc_prefix or norm_path == f"{upstream_doc_prefix}/":
        return f"{repacked_doc_prefix}/"
    if norm_path.startswith(f"{upstream_doc_prefix}/"):
        return repacked_doc_prefix + norm_path[len(upstream_doc_prefix) :]
    return norm_path


def _posix_dirname(path: str) -> str:
    """Return POSIX parent directory for a ``./...`` tar path."""
    idx = path.rstrip("/").rfind("/")
    return path[:idx] if idx > 0 else "."


def _strip_module_ext(name: str) -> tuple[str, str | None]:
    """Strip ``.ko.zst`` or ``.ko.xz`` suffix, returning ``(new_name, comp_kind)``."""
    if name.endswith(".ko.zst"):
        return name[:-4], "zst"
    if name.endswith(".ko.xz"):
        return name[:-3], "xz"
    return name, None


def _clone_tar_info(member: tarfile.TarInfo, new_name: str, size: int) -> tarfile.TarInfo:
    """Clone a ``TarInfo`` entry normalized to ``root:root`` ownership for GNU tar."""
    info = tarfile.TarInfo(name=new_name)
    info.type = member.type
    info.mode = member.mode
    info.mtime = member.mtime
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.devmajor = member.devmajor
    info.devminor = member.devminor
    info.linkname = member.linkname
    info.size = size
    return info


def _add_dir_if_missing(
    out_tar: tarfile.TarFile,
    seen_dirs: set[str],
    dir_path: str,
    mtime: int,
) -> None:
    """Emit parent directory entries if they have not already been written."""
    clean = dir_path.rstrip("/") or "."
    parts = [p for p in clean.split("/") if p and p != "."]
    cur = "."
    if "." not in seen_dirs:
        root_info = tarfile.TarInfo(name="./")
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        root_info.mtime = mtime
        root_info.uid = 0
        root_info.gid = 0
        root_info.uname = "root"
        root_info.gname = "root"
        out_tar.addfile(root_info)
        seen_dirs.add(".")

    for part in parts:
        cur = f"{cur}/{part}"
        if cur not in seen_dirs:
            dinfo = tarfile.TarInfo(name=f"{cur}/")
            dinfo.type = tarfile.DIRTYPE
            dinfo.mode = 0o755
            dinfo.mtime = mtime
            dinfo.uid = 0
            dinfo.gid = 0
            dinfo.uname = "root"
            dinfo.gname = "root"
            out_tar.addfile(dinfo)
            seen_dirs.add(cur)


def _rewrite_linkname(member: tarfile.TarInfo, state: _RepackStreamState) -> str:
    """Normalize hardlink and symlink targets consistently with file transformations."""
    link = member.linkname
    if member.islnk():
        link = _normalize_tar_path(link)
        link = _relocate_doc_path(link, state.upstream_doc_prefix, state.repacked_doc_prefix)
    stripped, _ = _strip_module_ext(link)
    return stripped


def _emit_tar_member(
    state: _RepackStreamState,
    in_tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    target_path: str,
    source_deb: pathlib.Path,
    allow_changelog: bool,
) -> bool:
    """Transform and stream one tar entry into ``state.out_tar``.

    Returns True if a regular file was emitted (used to track promoted counts).
    """
    mtime_int = int(state.now_utc.timestamp())

    if member.isdir():
        dedup_dir = target_path.rstrip("/") or "."
        if dedup_dir in state.seen_dirs:
            return False
        state.seen_dirs.add(dedup_dir)
        state.out_tar.addfile(_clone_tar_info(member, target_path, 0))
        return False

    stripped_path, comp_kind = _strip_module_ext(target_path)
    new_info = _clone_tar_info(member, stripped_path, 0)
    if member.islnk() or member.issym():
        new_info.linkname = _rewrite_linkname(member, state)

    if not member.isreg():
        if allow_changelog and target_path == f"{state.repacked_doc_prefix}/changelog.Debian.gz":
            return False
        if stripped_path in state.seen_files:
            return False
        state.seen_files.add(stripped_path)
        state.out_tar.addfile(new_info)
        return False

    src_fh = in_tar.extractfile(member)
    if src_fh is None:
        raise RepackError(f"Failed reading {member.name} from {source_deb}")

    if allow_changelog and target_path == f"{state.repacked_doc_prefix}/changelog.Debian.gz":
        try:
            upstream_text = gzip.decompress(src_fh.read()).decode("utf-8", errors="replace")
        except (gzip.BadGzipFile, OSError) as exc:
            raise RepackError(
                f"Corrupt changelog.Debian.gz inside {source_deb}: {exc}"
            ) from exc
        state.upstream_top_changelog = extract_top_changelog_stanza(upstream_text)
        entry = format_changelog_entry(
            package_name=state.spec.repacked_pkg_name,
            version=state.repacked_version,
            suite=state.changelog_suite,
            maintainer=state.pkg_cfg.maintainer,
            bullets=state.changelog_bullets,
            when=state.now_utc,
        )
        gz_payload = gzip.compress((entry + upstream_text.lstrip("\n")).encode("utf-8"), mtime=mtime_int)
        new_info.size = len(gz_payload)
        state.total_bytes += len(gz_payload)
        state.md5sums.append((hashlib.md5(gz_payload).hexdigest(), target_path[2:]))
        state.seen_files.add(target_path)
        state.out_tar.addfile(new_info, io.BytesIO(gz_payload))
        state.wrote_changelog = True
        return True

    final_path, comp_kind = stripped_path, comp_kind
    if final_path in state.seen_files:
        return False
    state.seen_files.add(final_path)
    new_info.name = final_path

    if final_path.endswith(".ko"):
        state.ko_count += 1

    if comp_kind is not None:
        raw_bytes = src_fh.read()
        try:
            if comp_kind == "zst":
                payload_bytes = zstd.decompress(raw_bytes)
                state.zst_count += 1
            else:
                payload_bytes = lzma.decompress(raw_bytes)
                state.xz_count += 1
        except (zstd.ZstdError, lzma.LZMAError) as exc:
            raise RepackError(
                f"Failed decompressing {member.name} from {source_deb}: {exc}"
            ) from exc
        new_info.size = len(payload_bytes)
        state.total_bytes += len(payload_bytes)
        state.md5sums.append((hashlib.md5(payload_bytes).hexdigest(), final_path[2:]))
        state.out_tar.addfile(new_info, io.BytesIO(payload_bytes))
        return True

    # Stream plain regular files via SpooledTemporaryFile to bound RAM while
    # computing MD5 and exact byte length before writing the tar header.
    hasher = hashlib.md5()
    buf_file = tempfile.SpooledTemporaryFile(max_size=4 * 1024 * 1024)
    try:
        copied = 0
        while True:
            chunk = src_fh.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            buf_file.write(chunk)
            copied += len(chunk)
        buf_file.seek(0)
        new_info.size = copied
        state.total_bytes += copied
        state.md5sums.append((hasher.hexdigest(), final_path[2:]))
        state.out_tar.addfile(new_info, buf_file)
    finally:
        buf_file.close()
    return True


def _write_standalone_changelog(state: _RepackStreamState) -> None:
    """Write a standalone ``changelog.Debian.gz`` if the upstream package lacked one."""
    mtime_int = int(state.now_utc.timestamp())
    _add_dir_if_missing(state.out_tar, state.seen_dirs, state.repacked_doc_prefix, mtime_int)
    entry = format_changelog_entry(
        package_name=state.spec.repacked_pkg_name,
        version=state.repacked_version,
        suite=state.changelog_suite,
        maintainer=state.pkg_cfg.maintainer,
        bullets=state.changelog_bullets,
        when=state.now_utc,
    )
    gz_payload = gzip.compress(entry.encode("utf-8"), mtime=mtime_int)
    cl_path = f"{state.repacked_doc_prefix}/changelog.Debian.gz"
    cl_info = tarfile.TarInfo(name=cl_path)
    cl_info.type = tarfile.REGTYPE
    cl_info.mode = 0o644
    cl_info.mtime = mtime_int
    cl_info.uid = 0
    cl_info.gid = 0
    cl_info.uname = "root"
    cl_info.gname = "root"
    cl_info.size = len(gz_payload)
    state.total_bytes += len(gz_payload)
    state.md5sums.append((hashlib.md5(gz_payload).hexdigest(), cl_path[2:]))
    state.out_tar.addfile(cl_info, io.BytesIO(gz_payload))


def repack_single_deb(
    upstream_deb: pathlib.Path,
    dest_deb: pathlib.Path,
    spec: RepackSpec,
    abi: str,
    changelog_suite: str,
    repacked_version: str,
    arch: str,
    pkg_cfg: PackageConfig,
    changelog_bullets: list[str],
    now_utc: datetime.datetime,
    extra_deb_dir: pathlib.Path | None = None,
) -> tuple[int, int, int, str]:
    """Repack one upstream ``.deb`` into ``control.tar.gz`` + ``data.tar.xz``.

    Returns:
        Tuple of ``(installed_size_kib, zst_count, xz_count, upstream_top_changelog)``.

    Raises:
        RepackError: On corrupt archives, missing expected modules/donors, or I/O errors.
    """
    upstream_doc_prefix = f"./usr/share/doc/{spec.upstream_pkg_name}"
    repacked_doc_prefix = f"./usr/share/doc/{spec.repacked_pkg_name}"
    mtime_int = int(now_utc.timestamp())

    with tempfile.TemporaryDirectory(prefix="repack-single-") as tmp:
        data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"

        try:
            with lzma.open(
                data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=pkg_cfg.xz_preset
            ) as xz_fh:
                with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                    state = _RepackStreamState(
                        out_tar=out_tar,
                        spec=spec,
                        changelog_suite=changelog_suite,
                        repacked_version=repacked_version,
                        pkg_cfg=pkg_cfg,
                        changelog_bullets=changelog_bullets,
                        now_utc=now_utc,
                        upstream_doc_prefix=upstream_doc_prefix,
                        repacked_doc_prefix=repacked_doc_prefix,
                    )

                    with open_deb_tar_member(upstream_deb, "data.tar") as in_tar:
                        for member in in_tar:
                            norm_path = _normalize_tar_path(member.name)

                            if spec.strip_depmod:
                                mod_prefix = f"./lib/modules/{abi}/"
                                if norm_path.startswith(mod_prefix):
                                    rel_mod = norm_path[len(mod_prefix) :]
                                    if rel_mod in DEPMOD_GENERATED_BASENAMES:
                                        continue

                            if spec.exclude_predicate is not None and spec.exclude_predicate(norm_path):
                                continue

                            if spec.ko_only:
                                is_doc = norm_path == upstream_doc_prefix or norm_path.startswith(
                                    upstream_doc_prefix + "/"
                                )
                                is_ko = (not member.isdir()) and norm_path.endswith(
                                    (".ko", ".ko.zst", ".ko.xz")
                                )
                                if not is_doc and not is_ko:
                                    continue
                                if is_ko:
                                    _add_dir_if_missing(
                                        out_tar,
                                        state.seen_dirs,
                                        _posix_dirname(norm_path),
                                        mtime_int,
                                    )

                            target_path = _relocate_doc_path(
                                norm_path, upstream_doc_prefix, repacked_doc_prefix
                            )

                            _emit_tar_member(
                                state=state,
                                in_tar=in_tar,
                                member=member,
                                target_path=target_path,
                                source_deb=upstream_deb,
                                allow_changelog=True,
                            )

                    if spec.promote_from:
                        if extra_deb_dir is None:
                            raise RepackError(
                                f"Donor directory required to promote files for {spec.repacked_pkg_name}"
                            )
                        for donor_name, predicate in spec.promote_from:
                            donor_path = extra_deb_dir / donor_name
                            if not donor_path.is_file():
                                raise RepackError(
                                    f"Expected donor archive missing for promotion: {donor_path}"
                                )
                            donor_promoted = 0
                            with open_deb_tar_member(donor_path, "data.tar") as donor_tar:
                                for member in donor_tar:
                                    norm_path = _normalize_tar_path(member.name)
                                    if not predicate(norm_path):
                                        continue
                                    if not member.isdir():
                                        _add_dir_if_missing(
                                            out_tar,
                                            state.seen_dirs,
                                            _posix_dirname(norm_path),
                                            mtime_int,
                                        )
                                    if _emit_tar_member(
                                        state=state,
                                        in_tar=donor_tar,
                                        member=member,
                                        target_path=norm_path,
                                        source_deb=donor_path,
                                        allow_changelog=False,
                                    ):
                                        donor_promoted += 1
                            if donor_promoted == 0:
                                raise RepackError(
                                    f"Promoted 0 files from {donor_path} into {spec.repacked_pkg_name} "
                                    "(upstream module layout may have changed)"
                                )
                            state.promoted_count += donor_promoted

                    if spec.expect_ko and state.ko_count == 0:
                        raise RepackError(
                            f"No .ko kernel modules found inside {upstream_deb} "
                            "(upstream module layout may have changed)"
                        )

                    if not state.wrote_changelog:
                        _write_standalone_changelog(state)
        except (tarfile.TarError, lzma.LZMAError, OSError) as exc:
            raise RepackError(f"Failed building {dest_deb.name}: {exc}") from exc

        installed_size_kib = max(1, math.ceil(state.total_bytes / 1024))
        control_fields = {
            "Package": spec.repacked_pkg_name,
            "Version": repacked_version,
            "Section": pkg_cfg.section,
            "Priority": pkg_cfg.priority,
            "Architecture": arch,
            "Installed-Size": str(installed_size_kib),
            "Maintainer": pkg_cfg.maintainer,
            "Depends": spec.depends,
            "Suggests": spec.suggests,
            "Conflicts": spec.conflicts,
            "Replaces": spec.replaces,
            "Description": spec.description,
        }
        control_tar_gz = build_control_tar_gz(
            control_fields=control_fields,
            md5sums=state.md5sums,
            postinst=spec.postinst,
            postrm=spec.postrm,
            mtime=mtime_int,
        )

        staged_deb = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
        try:
            write_deb_archive(staged_deb, control_tar_gz, data_tar_xz, mtime=mtime_int)
            os.replace(staged_deb, dest_deb)
        finally:
            if staged_deb.exists():
                staged_deb.unlink()

    return installed_size_kib, state.zst_count, state.xz_count, state.upstream_top_changelog


# ---------------------------------------------------------------------------
# Metapackage Builder & Target Orchestration
# ---------------------------------------------------------------------------


def build_meta_deb(
    dest_deb: pathlib.Path,
    meta_pkg_name: str,
    target_image_pkg: str,
    repacked_version: str,
    arch: str,
    changelog_suite: str,
    branch: str,
    pkg_cfg: PackageConfig,
    now_utc: datetime.datetime,
    extra_depends_pkgs: tuple[str, ...] = (),
) -> None:
    """Build a lightweight metapackage pinning the latest kernel in a branch."""
    mtime_int = int(now_utc.timestamp())
    doc_dir = f"./usr/share/doc/{meta_pkg_name}"
    cl_path = f"{doc_dir}/changelog.Debian.gz"
    depends_parts = [f"{target_image_pkg} (= {repacked_version})"]
    for extra_pkg in extra_depends_pkgs:
        depends_parts.append(f"{extra_pkg} (= {repacked_version})")
    depends_str = ", ".join(depends_parts)
    entry = format_changelog_entry(
        package_name=meta_pkg_name,
        version=repacked_version,
        suite=changelog_suite,
        maintainer=pkg_cfg.maintainer,
        bullets=[f"Updated {branch} metapackage dependency to {depends_str}."],
        when=now_utc,
    )
    gz_payload = gzip.compress(entry.encode("utf-8"), mtime=mtime_int)
    md5sums = [(hashlib.md5(gz_payload).hexdigest(), cl_path[2:])]

    with tempfile.TemporaryDirectory(prefix="repack-meta-") as tmp:
        data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"
        try:
            with lzma.open(
                data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=pkg_cfg.xz_preset
            ) as xz_fh:
                with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                    seen: set[str] = set()
                    _add_dir_if_missing(out_tar, seen, doc_dir, mtime_int)
                    cl_info = tarfile.TarInfo(name=cl_path)
                    cl_info.type = tarfile.REGTYPE
                    cl_info.mode = 0o644
                    cl_info.mtime = mtime_int
                    cl_info.uid = 0
                    cl_info.gid = 0
                    cl_info.uname = "root"
                    cl_info.gname = "root"
                    cl_info.size = len(gz_payload)
                    out_tar.addfile(cl_info, io.BytesIO(gz_payload))
        except (tarfile.TarError, lzma.LZMAError, OSError) as exc:
            raise RepackError(f"Failed building metapackage {dest_deb.name}: {exc}") from exc

        desc = (
            f"Latest security-patched Ubuntu {branch} legacy kernel + modules-extra metapackage"
            if extra_depends_pkgs
            else f"Latest security-patched Ubuntu {branch} legacy kernel metapackage"
        )
        control_fields = {
            "Package": meta_pkg_name,
            "Version": repacked_version,
            "Section": pkg_cfg.section,
            "Priority": pkg_cfg.priority,
            "Architecture": arch,
            "Installed-Size": str(max(1, math.ceil(len(gz_payload) / 1024))),
            "Maintainer": pkg_cfg.maintainer,
            "Depends": depends_str,
            "Description": desc,
        }
        control_tar_gz = build_control_tar_gz(
            control_fields=control_fields,
            md5sums=md5sums,
            mtime=mtime_int,
        )
        staged_deb = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
        try:
            write_deb_archive(staged_deb, control_tar_gz, data_tar_xz, mtime=mtime_int)
            os.replace(staged_deb, dest_deb)
        finally:
            if staged_deb.exists():
                staged_deb.unlink()


def apt_repo_already_has_kernel(
    apt_packages_gz_url: str,
    image_pkg_name: str,
    upstream_version: str,
    timeout: float,
    retries: int,
    expected_pkg_names: list[str] | None = None,
) -> bool:
    """Return True if the live APT ``Packages.gz`` already publishes the full kernel set.

    When the target URL follows standard ``.../dists/<suite>/<component>/binary-<arch>/Packages.gz``
    layout and ``gpgv`` is available, verifies ``Release`` + ``Release.gpg`` against
    ``key.gpg`` and checks the ``Packages.gz`` SHA-256 digest before trusting the result.
    """
    with tempfile.TemporaryDirectory(prefix="apt-check-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        dest = tmp_dir / "Packages.gz"
        expected_size: int | None = None
        expected_sha256: str | None = None

        marker = "/dists/"
        if marker in apt_packages_gz_url and shutil.which("gpgv"):
            repo_root, rest = apt_packages_gz_url.split(marker, 1)
            parts = rest.split("/", 1)
            if len(parts) == 2 and parts[0] and parts[1]:
                suite_url = f"{repo_root}{marker}{parts[0]}"
                rel_index = parts[1]
                key_path = tmp_dir / "key.gpg"
                rel_path = tmp_dir / "Release"
                sig_path = tmp_dir / "Release.gpg"
                try:
                    has_key = download_to_path(
                        f"{repo_root}/key.gpg", key_path, timeout=timeout, retries=retries, allow_not_found=True
                    )
                    has_rel = download_to_path(
                        f"{suite_url}/Release", rel_path, timeout=timeout, retries=retries, allow_not_found=True
                    )
                    has_sig = download_to_path(
                        f"{suite_url}/Release.gpg", sig_path, timeout=timeout, retries=retries, allow_not_found=True
                    )
                    if has_key and has_rel and has_sig:
                        verify_release_signature(rel_path, sig_path, key_path)
                        artifacts = parse_release_sha256(rel_path.read_text(encoding="utf-8", errors="replace"))
                        art = artifacts.get(rel_index)
                        if art is None:
                            LOG.warning("Live Release missing %s; building anyway.", rel_index)
                            return False
                        expected_size = art.size
                        expected_sha256 = art.sha256
                except RepackError as exc:
                    LOG.warning("Live APT signature/Release check failed (%s); building anyway.", exc)
                    return False

        try:
            found = download_to_path(
                apt_packages_gz_url,
                dest,
                timeout=timeout,
                retries=retries,
                expected_size=expected_size,
                expected_sha256=expected_sha256,
                allow_not_found=True,
            )
        except RepackError as exc:
            LOG.warning("Could not query live APT index (%s); building anyway.", exc)
            return False

        if not found:
            LOG.info("Live APT index not found yet (%s); proceeding with build.", apt_packages_gz_url)
            return False
        try:
            text = gzip.decompress(dest.read_bytes()).decode("utf-8", errors="replace")
        except (gzip.BadGzipFile, OSError) as exc:
            LOG.warning("Live APT index %s is unreadable (%s); building anyway.", apt_packages_gz_url, exc)
            return False

        pkgs = parse_packages_index(text)
        names_to_check = expected_pkg_names or [image_pkg_name]
        for pkg_name in names_to_check:
            existing = pkgs.get(pkg_name)
            if existing is None:
                LOG.info("Live APT index missing %s; proceeding with build.", pkg_name)
                return False
            if not (
                existing.version == upstream_version
                or existing.version.startswith(f"{upstream_version}+")
            ):
                LOG.info(
                    "Live APT index has %s=%s (expected %s); proceeding with build.",
                    pkg_name,
                    existing.version,
                    upstream_version,
                )
                return False
        return True


def _make_specs(
    abi: str,
    repacked_version: str,
    has_extra: bool,
    pkg_cfg: PackageConfig,
    split_modules: bool = False,
) -> list[tuple[str, RepackSpec]]:
    """Construct transformation specs and maintainer scripts for a kernel ABI."""
    suf = pkg_cfg.name_suffix
    mod_name = f"linux-modules-{abi}{suf}"
    gpu_name = f"linux-modules-gpu-{abi}{suf}"
    extra_name = f"linux-modules-extra-{abi}{suf}"
    img_name = f"linux-image-{abi}{suf}"

    up_mod_name = f"linux-modules-{abi}"
    up_extra_name = f"linux-modules-extra-{abi}"
    up_img_name = f"linux-image-{abi}"
    up_img_conflicts = f"linux-image-{abi}, linux-image-unsigned-{abi}"

    # PATH is explicitly set in every maintainer script because legacy `su`
    # without `-` omits `/sbin` and `/usr/sbin` on Debian 7.
    # Both postinst and postrm gate actions on $1 so upgrades do not wipe initrd/modules.
    mod_postinst = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        case "$1" in
          configure)
            depmod -a __ABI__
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    mod_postrm = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        case "$1" in
          remove|purge)
            rm -f /lib/modules/__ABI__/modules.dep /lib/modules/__ABI__/modules.dep.bin \
                  /lib/modules/__ABI__/modules.alias /lib/modules/__ABI__/modules.alias.bin \
                  /lib/modules/__ABI__/modules.symbols /lib/modules/__ABI__/modules.symbols.bin \
                  /lib/modules/__ABI__/modules.softdep /lib/modules/__ABI__/modules.devname \
                  /lib/modules/__ABI__/modules.builtin.bin /lib/modules/__ABI__/modules.builtin.alias.bin
            rmdir /lib/modules/__ABI__ 2>/dev/null || true
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    extra_postinst = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        case "$1" in
          configure)
            depmod -a __ABI__
            if [ -f "/boot/vmlinuz-__ABI__" ] && command -v update-initramfs >/dev/null 2>&1; then
              if [ -e "/boot/initrd.img-__ABI__" ]; then
                INITRAMFS_TOOLS_KERNEL_HOOK=1 update-initramfs -u -k __ABI__ || true
              else
                INITRAMFS_TOOLS_KERNEL_HOOK=1 update-initramfs -c -k __ABI__ || true
              fi
            fi
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    extra_postrm = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        case "$1" in
          remove|purge)
            if [ -d "/lib/modules/__ABI__" ]; then
              depmod -a __ABI__ || true
            fi
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    # Debian 7 GRUB 1.99 ignores /etc/default/grub.d/*.cfg, and modifying
    # /etc/default/grub unconditionally breaks ucf upgrades (Debian Policy 10.7.4).
    # We therefore only inspect glibc < 2.19 and warn/advise unless REPACKED_LTS_PATCH_GRUB=1.
    img_postinst = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin

        case "$1" in
          configure)
            libc_ver=$(dpkg-query -W -f='${Version}\n' libc6 2>/dev/null | head -n 1 || true)
            if [ -n "$libc_ver" ] && dpkg --compare-versions "$libc_ver" lt "2.19"; then
              if [ -f /etc/default/grub ] && command -v update-grub >/dev/null 2>&1; then
                if ! grep -Ev '^[[:space:]]*#' /etc/default/grub | grep -Eq 'vsyscall='; then
                  if [ "${REPACKED_LTS_PATCH_GRUB:-0}" = "1" ]; then
                    [ -f /etc/default/grub.bak-repacked-lts ] || cp /etc/default/grub /etc/default/grub.bak-repacked-lts
                    if grep -Eq '^GRUB_CMDLINE_LINUX="' /etc/default/grub; then
                      cp /etc/default/grub /etc/default/grub.repacked-tmp
                      sed 's/^GRUB_CMDLINE_LINUX="\([^"]*\)"/GRUB_CMDLINE_LINUX="\1 vsyscall=emulate"/; s/GRUB_CMDLINE_LINUX=" /GRUB_CMDLINE_LINUX="/' /etc/default/grub > /etc/default/grub.repacked-tmp
                      mv /etc/default/grub.repacked-tmp /etc/default/grub
                    elif grep -Eq "^GRUB_CMDLINE_LINUX='" /etc/default/grub; then
                      cp /etc/default/grub /etc/default/grub.repacked-tmp
                      sed "s/^GRUB_CMDLINE_LINUX='\([^']*\)'/GRUB_CMDLINE_LINUX='\1 vsyscall=emulate'/; s/GRUB_CMDLINE_LINUX=' /GRUB_CMDLINE_LINUX='/" /etc/default/grub > /etc/default/grub.repacked-tmp
                      mv /etc/default/grub.repacked-tmp /etc/default/grub
                    else
                      printf '\nGRUB_CMDLINE_LINUX="vsyscall=emulate"\n' >> /etc/default/grub
                    fi
                    echo "[repacked-lts-kernels] Added vsyscall=emulate to /etc/default/grub (REPACKED_LTS_PATCH_GRUB=1)."
                  else
                    echo "[NOTE] glibc < 2.19 detected; kernel uses XONLY vsyscall. If legacy static binaries fail, add 'vsyscall=emulate' to /etc/default/grub." >&2
                  fi
                fi
              else
                echo "========================================================================" >&2
                echo "[WARNING] glibc < 2.19 detected and no /etc/default/grub found." >&2
                echo "[WARNING] If legacy binaries fail, pass 'vsyscall=emulate' in your bootloader cmdline." >&2
                echo "========================================================================" >&2
              fi
            fi

            if [ -d "/lib/modules/__ABI__" ]; then
              depmod -a __ABI__
            fi
            if command -v update-initramfs >/dev/null 2>&1; then
              if [ -e "/boot/initrd.img-__ABI__" ]; then
                INITRAMFS_TOOLS_KERNEL_HOOK=1 update-initramfs -u -k __ABI__
              else
                rm -f "/var/lib/initramfs-tools/__ABI__"
                INITRAMFS_TOOLS_KERNEL_HOOK=1 update-initramfs -c -k __ABI__
              fi
              if [ ! -s "/boot/initrd.img-__ABI__" ]; then
                echo "[ERROR] /boot/initrd.img-__ABI__ was not generated by update-initramfs." >&2
                exit 1
              fi
            elif command -v dracut >/dev/null 2>&1; then
              dracut --force --kver __ABI__
            elif [ -d /etc/kernel/postinst.d ] && command -v run-parts >/dev/null 2>&1; then
              run-parts --arg=__ABI__ --arg=/boot/vmlinuz-__ABI__ /etc/kernel/postinst.d
            else
              echo "[ERROR] No initramfs generator found (update-initramfs or dracut); cannot generate /boot/initrd.img-__ABI__." >&2
              exit 1
            fi
            if command -v update-grub >/dev/null 2>&1; then
              update-grub
            fi
            if [ -x /usr/share/update-notifier/notify-reboot-required ]; then
              DPKG_MAINTSCRIPT_PACKAGE="linux-image-__ABI__-legacy" /usr/share/update-notifier/notify-reboot-required || true
            elif [ -d /var/run ] && [ -w /var/run ]; then
              echo "*** System restart required ***" > /var/run/reboot-required
              printf '%s\n' "linux-image-__ABI__-legacy" >> /var/run/reboot-required.pkgs
            fi
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    img_postrm = textwrap.dedent(
        r"""
        #!/bin/sh
        set -e
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        case "$1" in
          remove|purge)
            if command -v update-initramfs >/dev/null 2>&1; then
              INITRAMFS_TOOLS_KERNEL_HOOK=1 update-initramfs -d -k __ABI__ || true
            fi
            rm -f /boot/initrd.img-__ABI__
            if command -v update-grub >/dev/null 2>&1; then
              update-grub || true
            fi
            ;;
        esac
        """
    ).lstrip("\n").replace("__ABI__", abi)

    nls_prefix = f"./lib/modules/{abi}/kernel/fs/nls/"
    mod_k_prefix = f"./lib/modules/{abi}/kernel/"
    gpu_prefixes = (
        f"{mod_k_prefix}drivers/gpu/",
        f"{mod_k_prefix}drivers/media/",
        f"{mod_k_prefix}drivers/video/",
        f"{mod_k_prefix}sound/",
    )
    extra_prefixes = (
        f"{mod_k_prefix}drivers/net/wireless/",
        f"{mod_k_prefix}net/wireless/",
        f"{mod_k_prefix}net/mac80211/",
        f"{mod_k_prefix}drivers/bluetooth/",
        f"{mod_k_prefix}net/bluetooth/",
        f"{mod_k_prefix}drivers/hid/",
        f"{mod_k_prefix}drivers/input/",
        f"{mod_k_prefix}drivers/staging/",
        f"{mod_k_prefix}drivers/iio/",
        f"{mod_k_prefix}drivers/hwmon/",
        f"{mod_k_prefix}drivers/leds/",
        f"{mod_k_prefix}drivers/platform/",
        f"{mod_k_prefix}drivers/accel/",
        f"{mod_k_prefix}drivers/nfc/",
        f"{mod_k_prefix}drivers/thunderbolt/",
        f"{mod_k_prefix}drivers/firewire/",
        f"{mod_k_prefix}drivers/mmc/",
        f"{mod_k_prefix}drivers/mtd/",
        f"{mod_k_prefix}drivers/fpga/",
        f"{mod_k_prefix}drivers/comedi/",
        f"{mod_k_prefix}drivers/isdn/",
        f"{mod_k_prefix}drivers/atm/",
        f"{mod_k_prefix}net/atm/",
        f"{mod_k_prefix}net/can/",
        f"{mod_k_prefix}drivers/net/can/",
        f"{mod_k_prefix}drivers/net/wwan/",
        f"{mod_k_prefix}drivers/net/wan/",
        f"{mod_k_prefix}drivers/power/",
        f"{mod_k_prefix}drivers/regulator/",
        f"{mod_k_prefix}drivers/extcon/",
        f"{mod_k_prefix}drivers/pwm/",
        f"{mod_k_prefix}drivers/cxl/",
        f"{mod_k_prefix}drivers/most/",
        f"{mod_k_prefix}drivers/greybus/",
        f"{mod_k_prefix}drivers/gnss/",
        f"{mod_k_prefix}drivers/accessibility/",
        f"{mod_k_prefix}drivers/auxdisplay/",
        f"{mod_k_prefix}drivers/bcma/",
        f"{mod_k_prefix}drivers/ssb/",
        f"{mod_k_prefix}drivers/soundwire/",
        f"{mod_k_prefix}drivers/slimbus/",
        f"{mod_k_prefix}drivers/spmi/",
    )
    usb_core_prefixes = (
        f"{mod_k_prefix}drivers/usb/host/",
        f"{mod_k_prefix}drivers/usb/core/",
        f"{mod_k_prefix}drivers/usb/common/",
        f"{mod_k_prefix}drivers/usb/storage/",
    )

    def _is_nls_entry(path: str) -> bool:
        return path == nls_prefix.rstrip("/") or path.startswith(nls_prefix)

    def _is_ko_path(path: str) -> bool:
        return path.endswith((".ko", ".ko.zst", ".ko.xz"))

    def _is_gpu_ko(path: str) -> bool:
        return _is_ko_path(path) and path.startswith(gpu_prefixes)

    def _is_extra_ko(path: str) -> bool:
        if not _is_ko_path(path) or path.startswith(gpu_prefixes):
            return False
        if path.startswith(f"{mod_k_prefix}drivers/usb/") and not path.startswith(usb_core_prefixes):
            return True
        return path.startswith(extra_prefixes)

    img_suggests = ""
    if has_extra:
        img_suggests = f"{extra_name} (= {repacked_version})"
    elif split_modules:
        img_suggests = f"{gpu_name} (= {repacked_version}), {extra_name} (= {repacked_version})"

    specs: list[tuple[str, RepackSpec]] = [
        (
            "modules.deb",
            RepackSpec(
                upstream_pkg_name=up_mod_name,
                repacked_pkg_name=mod_name,
                description=f"Linux kernel modules for {abi} (uncompressed .ko + fs/nls for legacy systems)",
                depends="kmod | module-init-tools",
                conflicts=up_mod_name,
                replaces=up_mod_name,
                postinst=mod_postinst,
                postrm=mod_postrm,
                strip_depmod=True,
                expect_ko=True,
                exclude_predicate=(lambda p: _is_gpu_ko(p) or _is_extra_ko(p))
                if split_modules
                else None,
                promote_from=(("modules-extra.deb", _is_nls_entry),) if has_extra else (),
            ),
        ),
        (
            "image.deb",
            RepackSpec(
                upstream_pkg_name=up_img_name,
                repacked_pkg_name=img_name,
                description=f"Security-patched Ubuntu LTS kernel image {abi} for legacy Debian/Ubuntu",
                depends=(
                    f"{mod_name} (= {repacked_version}), "
                    "kmod | module-init-tools, "
                    "initramfs-tools | linux-initramfs-tool"
                ),
                suggests=img_suggests,
                conflicts=up_img_conflicts,
                replaces=up_img_conflicts,
                postinst=img_postinst,
                postrm=img_postrm,
                strip_depmod=False,
                expect_ko=False,
            ),
        ),
    ]
    if has_extra:
        specs.append(
            (
                "modules-extra.deb",
                RepackSpec(
                    upstream_pkg_name=up_extra_name,
                    repacked_pkg_name=extra_name,
                    description=f"Extra Linux kernel modules for {abi} (uncompressed .ko for legacy systems)",
                    depends=f"{mod_name} (= {repacked_version}), kmod | module-init-tools",
                    conflicts=up_extra_name,
                    replaces=up_extra_name,
                    postinst=extra_postinst,
                    postrm=extra_postrm,
                    strip_depmod=True,
                    expect_ko=True,
                    exclude_predicate=_is_nls_entry,
                ),
            )
        )
    elif split_modules:
        specs.extend(
            [
                (
                    "modules.deb",
                    RepackSpec(
                        upstream_pkg_name=up_mod_name,
                        repacked_pkg_name=gpu_name,
                        description=f"GPU, media, and sound kernel modules for {abi} (uncompressed .ko for legacy systems)",
                        depends=f"{mod_name} (= {repacked_version}), kmod | module-init-tools",
                        conflicts=up_mod_name,
                        replaces=up_mod_name,
                        postinst=extra_postinst,
                        postrm=extra_postrm,
                        strip_depmod=True,
                        expect_ko=True,
                        ko_only=True,
                        exclude_predicate=lambda p: _is_ko_path(p) and not _is_gpu_ko(p),
                    ),
                ),
                (
                    "modules.deb",
                    RepackSpec(
                        upstream_pkg_name=up_mod_name,
                        repacked_pkg_name=extra_name,
                        description=f"Extra peripheral kernel modules for {abi} (uncompressed .ko for legacy systems)",
                        depends=f"{mod_name} (= {repacked_version}), kmod | module-init-tools",
                        conflicts=up_mod_name,
                        replaces=up_mod_name,
                        postinst=extra_postinst,
                        postrm=extra_postrm,
                        strip_depmod=True,
                        expect_ko=True,
                        ko_only=True,
                        exclude_predicate=lambda p: _is_ko_path(p) and not _is_extra_ko(p),
                    ),
                ),
            ]
        )
    return specs


def fetch_verified_suite_packages(
    suite: str,
    arch: str,
    mirror_override: str | None,
    sec_cfg: SecurityConfig,
    timeout: float,
    retries: int,
) -> tuple[str, str, dict[str, PackageEntry]]:
    """Fetch and cryptographically verify ``Packages.gz`` for one Ubuntu ``suite``."""
    mirror = (mirror_override or default_mirror_for_suite(suite)).rstrip("/")
    release_url = f"{mirror}/dists/{suite}/Release"
    release_gpg_url = f"{mirror}/dists/{suite}/Release.gpg"
    index_rel_path = f"main/binary-{arch}/Packages.gz"
    index_url = f"{mirror}/dists/{suite}/{index_rel_path}"

    with tempfile.TemporaryDirectory(prefix=f"repack-{suite}-{arch}-") as tmp:
        work_dir = pathlib.Path(tmp)

        LOG.info("Fetching Release manifest: %s", release_url)
        release_path = work_dir / "Release"
        download_to_path(release_url, release_path, timeout=timeout, retries=retries)

        release_gpg_path = work_dir / "Release.gpg"
        if sec_cfg.verify_upstream_sig != "off":
            has_gpg_file = download_to_path(
                release_gpg_url,
                release_gpg_path,
                timeout=timeout,
                retries=retries,
                allow_not_found=(sec_cfg.verify_upstream_sig != "require"),
            )
            if has_gpg_file:
                verified = verify_release_signature(
                    release_path=release_path,
                    release_gpg_path=release_gpg_path,
                    keyring_path=pathlib.Path(sec_cfg.ubuntu_keyring),
                    mode=sec_cfg.verify_upstream_sig,
                )
                if verified:
                    LOG.info("Verified upstream Release signature via gpgv.")
                else:
                    LOG.warning(
                        "Skipping upstream gpgv check (gpgv or keyring %s not found).",
                        sec_cfg.ubuntu_keyring,
                    )
            elif sec_cfg.verify_upstream_sig == "require":
                raise RepackError(f"Upstream signature missing: {release_gpg_url}")

        artifacts = parse_release_sha256(release_path.read_text(encoding="utf-8", errors="replace"))
        expected_index = artifacts.get(index_rel_path)
        if expected_index is None:
            raise RepackError(
                f"Index {index_rel_path} not listed in SHA256 section of {release_url}"
            )

        packages_gz = work_dir / "Packages.gz"
        LOG.info("Fetching Packages index: %s", index_url)
        download_to_path(
            index_url,
            packages_gz,
            timeout=timeout,
            retries=retries,
            expected_size=expected_index.size,
            expected_sha256=expected_index.sha256,
        )

        try:
            packages_text = gzip.decompress(packages_gz.read_bytes()).decode(
                "utf-8", errors="replace"
            )
        except (gzip.BadGzipFile, OSError) as exc:
            raise RepackError(f"Failed to decompress {index_url}: {exc}") from exc

        return suite, mirror, parse_packages_index(packages_text)


def select_best_suite_packages(
    target: TargetConfig,
    sec_cfg: SecurityConfig,
    timeout: float,
    retries: int,
) -> tuple[str, str, dict[str, PackageEntry]]:
    """Select the candidate suite with the newest kernel version (earlier suite wins ties)."""
    best: tuple[str, str, dict[str, PackageEntry], str] | None = None
    for suite in target.candidate_suites():
        s_name, mirror, packages = fetch_verified_suite_packages(
            suite=suite,
            arch=target.arch,
            mirror_override=target.mirror,
            sec_cfg=sec_cfg,
            timeout=timeout,
            retries=retries,
        )
        meta = packages.get("linux-image-generic")
        cand_ver = meta.version if meta is not None else "0"
        if best is None or deb_version_gt(cand_ver, best[3]):
            best = (s_name, mirror, packages, cand_ver)
    assert best is not None
    return best[0], best[1], best[2]


def build_target_packages(
    target: TargetConfig,
    pkg_cfg: PackageConfig,
    sec_cfg: SecurityConfig,
    changelog_suite: str,
    output_dir: pathlib.Path,
    timeout: float,
    retries: int,
    check_apt_url: str | None,
    force: bool,
    dry_run: bool,
) -> list[pathlib.Path]:
    """Download, verify, and repack all legacy ``.deb`` packages for ``target``."""
    selected_suite, mirror, packages = select_best_suite_packages(
        target=target,
        sec_cfg=sec_cfg,
        timeout=timeout,
        retries=retries,
    )

    with tempfile.TemporaryDirectory(prefix=f"repack-{selected_suite}-{target.arch}-") as tmp:
        work_dir = pathlib.Path(tmp)
        abi, image_pkg, modules_pkg, extra_pkg = resolve_kernel_packages(packages)
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        repacked_version = format_repacked_version(image_pkg.version, pkg_cfg, now_utc=now_utc)
        image_repacked_name = f"linux-image-{abi}{pkg_cfg.name_suffix}"

        LOG.info(
            "Resolved kernel ABI (%s/%s): %s (upstream %s -> %s)",
            selected_suite,
            target.arch,
            abi,
            image_pkg.version,
            repacked_version,
        )
        write_github_env(
            {
                "ABI": abi,
                "UPSTREAM_VER": image_pkg.version,
                "REPACK_VER": repacked_version,
            }
        )

        will_split_modules = (extra_pkg is None) and (modules_pkg.size > SPLIT_MODULES_THRESHOLD_BYTES)
        major_minor = ".".join(abi.split(".")[:2])
        expected_set = [
            f"linux-modules-{abi}{pkg_cfg.name_suffix}",
            image_repacked_name,
            f"linux-image{pkg_cfg.name_suffix}-{major_minor}",
        ]
        if extra_pkg is not None or will_split_modules:
            expected_set.append(f"linux-modules-extra-{abi}{pkg_cfg.name_suffix}")
            if will_split_modules:
                expected_set.append(f"linux-modules-gpu-{abi}{pkg_cfg.name_suffix}")
            if target.meta_package:
                expected_set.append(f"{target.meta_package}-full")

        if (
            not force
            and check_apt_url
            and apt_repo_already_has_kernel(
                check_apt_url,
                image_repacked_name,
                image_pkg.version,
                timeout=timeout,
                retries=retries,
                expected_pkg_names=expected_set,
            )
        ):
            LOG.info(
                "APT repository already has %s (%s); skipping build.",
                image_repacked_name,
                image_pkg.version,
            )
            write_github_env({"SKIP": "true"})
            return []

        if dry_run:
            LOG.info("Dry run complete. Would download:")
            LOG.info("  image: %s/%s (%d bytes)", mirror, image_pkg.filename, image_pkg.size)
            LOG.info("  modules: %s/%s (%d bytes)", mirror, modules_pkg.filename, modules_pkg.size)
            if extra_pkg is not None:
                LOG.info(
                    "  modules-extra: %s/%s (%d bytes)",
                    mirror,
                    extra_pkg.filename,
                    extra_pkg.size,
                )
            return []

        downloads: list[tuple[str, PackageEntry]] = [
            ("image.deb", image_pkg),
            ("modules.deb", modules_pkg),
        ]
        if extra_pkg is not None:
            downloads.append(("modules-extra.deb", extra_pkg))

        for local_name, entry in downloads:
            deb_url = f"{mirror}/{entry.filename}"
            deb_path = work_dir / local_name
            LOG.info("Downloading %s (%d bytes)...", entry.name, entry.size)
            download_to_path(
                deb_url,
                deb_path,
                timeout=timeout,
                retries=retries,
                expected_size=entry.size,
                expected_sha256=entry.sha256,
            )

        output_dir.mkdir(parents=True, exist_ok=True)
        built_paths: list[pathlib.Path] = []
        bullets = [
            f"Repacked from Ubuntu {selected_suite} (Source: linux {image_pkg.version}).",
            "Recompressed package members to control.tar.gz + data.tar.xz for legacy dpkg (>= 1.15.6).",
            "Decompressed kernel modules (.ko.zst/.ko.xz -> .ko) and deferred depmod to postinst.",
        ]

        split_modules = (extra_pkg is None) and (
            (work_dir / "modules.deb").stat().st_size > SPLIT_MODULES_THRESHOLD_BYTES
        )
        specs = _make_specs(
            abi,
            repacked_version,
            extra_pkg is not None,
            pkg_cfg,
            split_modules=split_modules,
        )
        for local_name, spec in specs:
            out_name = f"{spec.repacked_pkg_name}_{repacked_version}_{target.arch}.deb"
            dest_deb = output_dir / out_name
            LOG.info("Repacking %s -> %s ...", spec.upstream_pkg_name, out_name)
            kib, zst_n, xz_n, _ = repack_single_deb(
                upstream_deb=work_dir / local_name,
                dest_deb=dest_deb,
                spec=spec,
                abi=abi,
                changelog_suite=changelog_suite,
                repacked_version=repacked_version,
                arch=target.arch,
                pkg_cfg=pkg_cfg,
                changelog_bullets=bullets,
                now_utc=now_utc,
                extra_deb_dir=work_dir,
            )
            LOG.info(
                "Built %s (%d bytes, %d KiB installed, %d .ko.zst, %d .ko.xz)",
                dest_deb.name,
                dest_deb.stat().st_size,
                kib,
                zst_n,
                xz_n,
            )
            built_paths.append(dest_deb)

        try:
            vmlinuz_n, ko_n = verify_package_sets(
                [(local_name, (work_dir / local_name).read_bytes()) for local_name, _ in downloads],
                [(p.name, p.read_bytes()) for p in built_paths],
            )
        except VerifyError as exc:
            raise RepackError(f"Post-build upstream integrity verification failed: {exc}") from exc
        LOG.info(
            "Verified built packages against upstream byte-for-byte (%d vmlinuz, %d .ko modules).",
            vmlinuz_n,
            ko_n,
        )

        if target.meta_package:
            meta_name = f"{target.meta_package}_{repacked_version}_{target.arch}.deb"
            meta_deb = output_dir / meta_name
            build_meta_deb(
                dest_deb=meta_deb,
                meta_pkg_name=target.meta_package,
                target_image_pkg=image_repacked_name,
                repacked_version=repacked_version,
                arch=target.arch,
                changelog_suite=changelog_suite,
                branch=target.branch,
                pkg_cfg=pkg_cfg,
                now_utc=now_utc,
            )
            LOG.info("Built metapackage %s (%d bytes)", meta_deb.name, meta_deb.stat().st_size)
            built_paths.append(meta_deb)

            if extra_pkg is not None or split_modules:
                full_meta_pkg = f"{target.meta_package}-full"
                full_meta_name = f"{full_meta_pkg}_{repacked_version}_{target.arch}.deb"
                full_meta_deb = output_dir / full_meta_name
                extra_deps = (
                    (
                        f"linux-modules-gpu-{abi}{pkg_cfg.name_suffix}",
                        f"linux-modules-extra-{abi}{pkg_cfg.name_suffix}",
                    )
                    if split_modules
                    else (f"linux-modules-extra-{abi}{pkg_cfg.name_suffix}",)
                )
                build_meta_deb(
                    dest_deb=full_meta_deb,
                    meta_pkg_name=full_meta_pkg,
                    target_image_pkg=image_repacked_name,
                    repacked_version=repacked_version,
                    arch=target.arch,
                    changelog_suite=changelog_suite,
                    branch=target.branch,
                    pkg_cfg=pkg_cfg,
                    now_utc=now_utc,
                    extra_depends_pkgs=extra_deps,
                )
                LOG.info(
                    "Built full metapackage %s (%d bytes)",
                    full_meta_deb.name,
                    full_meta_deb.stat().st_size,
                )
                built_paths.append(full_meta_deb)

        write_github_env({"SKIP": "false"})
        return built_paths


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _resolve_target(cfg: RepoConfig, args: argparse.Namespace) -> TargetConfig:
    """Resolve CLI ``--target`` / ``--suite`` options against ``config.toml``."""
    if args.target:
        for item in cfg.targets:
            if item.id == args.target:
                suite = args.suite or item.suite
                suites = (args.suite,) if args.suite else item.candidate_suites()
                return TargetConfig(
                    id=item.id,
                    branch=item.branch,
                    suite=suite,
                    arch=args.arch or item.arch,
                    meta_package=item.meta_package,
                    mirror=args.mirror or item.mirror,
                    suites=suites,
                )
        raise RepackError(f"Target {args.target!r} not found in config")

    suite = args.suite or "noble-security"
    arch = args.arch or "amd64"
    for item in cfg.targets:
        if suite in item.candidate_suites() and item.arch == arch:
            return TargetConfig(
                id=item.id,
                branch=item.branch,
                suite=suite,
                arch=arch,
                meta_package=item.meta_package,
                mirror=args.mirror or item.mirror,
                suites=(suite,),
            )
    return TargetConfig(
        id=suite,
        branch=suite,
        suite=suite,
        arch=arch,
        meta_package="",
        mirror=args.mirror,
        suites=(suite,),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Repack Ubuntu LTS kernels into legacy .deb packages purely in Python 3.14."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (deb_utils {DEB_UTILS_VERSION})",
    )
    parser.add_argument(
        "--config",
        type=pathlib.Path,
        default=None,
        help="Path to config.toml (default: config.toml next to repack.py).",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Target id defined in config.toml (e.g., 5.15-lts or 6.8-lts).",
    )
    parser.add_argument("--suite", default=None, help="Override Ubuntu suite.")
    parser.add_argument("--arch", default=None, help="Override Debian architecture.")
    parser.add_argument("--mirror", default=None, help="Override Ubuntu mirror URL.")
    parser.add_argument(
        "--output-dir",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Directory where resulting .deb packages are written.",
    )
    parser.add_argument("--timeout", type=float, default=60.0, help="HTTP timeout in seconds.")
    parser.add_argument("--retries", type=int, default=3, help="HTTP retry count.")
    parser.add_argument(
        "--verify-upstream-sig",
        choices=("auto", "require", "off"),
        default=None,
        help="Upstream Release GPG verification mode (overrides config.toml).",
    )
    parser.add_argument(
        "--ubuntu-keyring",
        default=None,
        help="Path to Ubuntu archive keyring .gpg file.",
    )
    parser.add_argument(
        "--check-apt-url",
        default=None,
        help="Skip build if this live APT Packages.gz already contains the upstream version.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force rebuild even if --check-apt-url already lists this upstream version.",
    )
    parser.add_argument("--no-lock", action="store_true", help="Disable exclusive run lock.")
    parser.add_argument(
        "--lock-dir",
        type=pathlib.Path,
        default=pathlib.Path(tempfile.gettempdir()),
        help="Directory for advisory run lock files.",
    )
    parser.add_argument("--maintainer", default=None, help="Override Maintainer field.")
    parser.add_argument("--dry-run", action="store_true", help="Resolve index metadata only.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.retries < 1:
        LOG.error("--retries must be >= 1")
        return 2
    if args.timeout <= 0:
        LOG.error("--timeout must be > 0")
        return 2

    try:
        cfg = load_config(args.config)
        pkg_cfg = cfg.package
        if args.maintainer:
            pkg_cfg = dataclasses.replace(pkg_cfg, maintainer=args.maintainer)
        sec_cfg = cfg.security
        if args.verify_upstream_sig is not None:
            sec_cfg = dataclasses.replace(sec_cfg, verify_upstream_sig=args.verify_upstream_sig)
        if args.ubuntu_keyring is not None:
            sec_cfg = dataclasses.replace(sec_cfg, ubuntu_keyring=args.ubuntu_keyring)
        target = _resolve_target(cfg, args)

        safe_suite = re.sub(r"[^A-Za-z0-9_.-]", "_", target.suite)
        safe_arch = re.sub(r"[^A-Za-z0-9_.-]", "_", target.arch)
        lock_path = args.lock_dir / f"repacked-lts-kernels-{safe_suite}-{safe_arch}.lock"

        with install_signal_handlers():
            with acquire_run_lock(lock_path, enabled=not args.no_lock):
                build_target_packages(
                    target=target,
                    pkg_cfg=pkg_cfg,
                    sec_cfg=sec_cfg,
                    changelog_suite=cfg.apt.suite,
                    output_dir=args.output_dir.resolve(),
                    timeout=args.timeout,
                    retries=args.retries,
                    check_apt_url=args.check_apt_url,
                    force=args.force,
                    dry_run=args.dry_run,
                )
        return 0
    except SignalInterrupt as exc:
        LOG.warning("Aborted on signal %d; temporary state cleaned up.", exc.signum)
        return 128 + exc.signum
    except RepackError as exc:
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
