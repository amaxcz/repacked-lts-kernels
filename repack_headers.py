#!/usr/bin/env python3.14
"""Repack Ubuntu LTS ``linux-headers`` packages for legacy Debian/Ubuntu hosts.

Preserves Canonical's original kernel headers, ``.config``, ``Module.symvers``,
and ``include/generated/*`` while statically relinking/rebuilding the host ELF
helper binaries (``fixdep``, ``modpost``, ``objtool``, ``resolve_btfids``,
``sign-file``, etc.) with ``gcc -static`` so they do not depend on the target
host's ``glibc``, ``libelf``, ``libdw``, or ``libssl`` versions.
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
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from deb_utils import (
    PackageEntry,
    RepackError,
    build_control_tar_gz,
    download_to_path,
    load_config,
    open_deb_tar_member,
    parse_packages_index,
    parse_release_sha256,
    verify_release_signature,
    write_deb_archive,
)
from repack import (
    ABI_RE,
    PackageConfig,
    SecurityConfig,
    TargetConfig,
    apt_repo_already_has_kernel,
    build_meta_deb,
    default_mirror_for_suite,
    format_changelog_entry,
    format_repacked_version,
)

LOG = logging.getLogger("repack_headers")

_HEADERS_ABI_RE = re.compile(r"linux-headers-(\d+\.\d+\.\d+-\d+-generic)")


def _pkg_config_static_libs(*libs: str) -> list[str]:
    """Return static linker flags via ``pkg-config --libs --static``, or ``-l`` fallbacks."""
    if shutil.which("pkg-config"):
        proc = subprocess.run(
            ["pkg-config", "--libs", "--static", *libs],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip().split()
    mapping = {
        "libelf": "-lelf",
        "libdw": "-ldw",
        "zlib": "-lz",
        "libzstd": "-lzstd",
        "libcrypto": "-lcrypto",
    }
    return [mapping.get(lib, f"-l{lib}") for lib in libs]


def _verify_static_elf(bin_path: pathlib.Path) -> None:
    """Ensure ``bin_path`` is a static x86_64 ELF without ``PT_INTERP`` or ``DYNAMIC``."""
    if not bin_path.is_file() or bin_path.read_bytes()[:4] != b"\x7fELF":
        raise RepackError(f"Expected ELF binary was not produced: {bin_path}")
    readelf_bin = shutil.which("readelf")
    if not readelf_bin:
        raise RepackError("readelf is required to verify static ELF binaries.")
    proc = subprocess.run(
        [readelf_bin, "-lW", str(bin_path)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RepackError(f"readelf failed on {bin_path}: {proc.stderr.strip()}")
    if "INTERP" in proc.stdout or "DYNAMIC" in proc.stdout:
        raise RepackError(f"Binary {bin_path} is not statically linked (found INTERP/DYNAMIC)")


def _run_gcc_static(
    output_bin: pathlib.Path,
    inputs: list[pathlib.Path],
    extra_flags: list[str] | None = None,
) -> None:
    """Compile or relink ``inputs`` into a statically linked ``output_bin``."""
    cmd = [
        "gcc",
        "-O2",
        "-static",
        "-no-pie",
        "-o",
        str(output_bin),
        *(str(p) for p in inputs),
        *(extra_flags or []),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RepackError(
            f"Static build failed for {output_bin.name}: {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    if shutil.which("strip"):
        subprocess.run(["strip", str(output_bin)], capture_output=True, check=False)
    _verify_static_elf(output_bin)


def build_static_header_tools(
    base_deb: pathlib.Path,
    arch_deb: pathlib.Path,
    abi: str,
    work_dir: pathlib.Path,
) -> dict[str, bytes]:
    """Extract ``base_deb`` + ``arch_deb`` and statically rebuild/relink host ELF tools.

    Returns:
        Mapping of normalized archive path (e.g. ``./usr/src/linux-headers-.../scripts/basic/fixdep``)
        to statically linked ELF bytes.
    """
    if not shutil.which("gcc"):
        raise RepackError("gcc is required to build static linux-headers host tools.")

    extract_root = work_dir / "hdr_extract"
    extract_root.mkdir(parents=True, exist_ok=True)
    for deb in (base_deb, arch_deb):
        with open_deb_tar_member(deb, "data.tar") as tf:
            tf.extractall(extract_root, filter="tar")

    arch_hdr = extract_root / "usr" / "src" / f"linux-headers-{abi}"
    base_abi = abi.removesuffix("-generic")
    base_candidates = [
        extract_root / "usr" / "src" / f"linux-headers-{base_abi}",
        *sorted((extract_root / "usr" / "src").glob(f"linux-*-headers-{base_abi}")),
    ]
    base_hdr = next((c for c in base_candidates if c.is_dir()), None)
    if not arch_hdr.is_dir() or base_hdr is None:
        raise RepackError(f"Expected linux-headers directories not found under {extract_root}")

    stage_bin = work_dir / "static_bins"
    stage_bin.mkdir(parents=True, exist_ok=True)
    replacements: dict[str, bytes] = {}

    def _replace(rel_path: str, built_bin: pathlib.Path) -> None:
        norm = f"./usr/src/linux-headers-{abi}/{rel_path}"
        replacements[norm] = built_bin.read_bytes()
        LOG.info("Static tool %s (%d bytes)", rel_path, len(replacements[norm]))

    # 1. Relink multi-object / tools binaries from existing .o archives
    relink_specs: list[tuple[str, list[str], list[str]]] = [
        (
            "tools/objtool/objtool",
            [
                "tools/objtool/objtool-in.o",
                "tools/objtool/libsubcmd/libsubcmd-in.o",
                "tools/objtool/libsubcmd.a",
                "tools/objtool/libsubcmd/libsubcmd.a",
            ],
            _pkg_config_static_libs("libelf", "zlib"),
        ),
        (
            "tools/bpf/resolve_btfids/resolve_btfids",
            [
                "tools/bpf/resolve_btfids/resolve_btfids-in.o",
                "tools/bpf/resolve_btfids/libbpf/libbpf.a",
                "tools/bpf/resolve_btfids/libsubcmd/libsubcmd-in.o",
                "tools/bpf/resolve_btfids/libsubcmd.a",
                "tools/bpf/resolve_btfids/libsubcmd/libsubcmd.a",
            ],
            _pkg_config_static_libs("libelf", "zlib", "libzstd"),
        ),
        ("tools/objtool/fixdep", ["tools/objtool/fixdep-in.o"], []),
        ("tools/objtool/libsubcmd/fixdep", ["tools/objtool/libsubcmd/fixdep-in.o"], []),
        ("tools/bpf/resolve_btfids/fixdep", ["tools/bpf/resolve_btfids/fixdep-in.o"], []),
        (
            "tools/bpf/resolve_btfids/libsubcmd/fixdep",
            ["tools/bpf/resolve_btfids/libsubcmd/fixdep-in.o"],
            [],
        ),
        (
            "tools/bpf/resolve_btfids/libbpf/staticobjs/fixdep",
            ["tools/bpf/resolve_btfids/libbpf/staticobjs/fixdep-in.o"],
            [],
        ),
        (
            "scripts/mod/modpost",
            [
                "scripts/mod/modpost.o",
                "scripts/mod/file2alias.o",
                "scripts/mod/sumversion.o",
                "scripts/mod/symsearch.o",
            ],
            [],
        ),
        (
            "scripts/genksyms/genksyms",
            [
                "scripts/genksyms/genksyms.o",
                "scripts/genksyms/lex.lex.o",
                "scripts/genksyms/parse.tab.o",
            ],
            [],
        ),
        (
            "scripts/kconfig/conf",
            [
                "scripts/kconfig/conf.o",
                "scripts/kconfig/confdata.o",
                "scripts/kconfig/expr.o",
                "scripts/kconfig/lexer.lex.o",
                "scripts/kconfig/menu.o",
                "scripts/kconfig/parser.tab.o",
                "scripts/kconfig/preprocess.o",
                "scripts/kconfig/symbol.o",
                "scripts/kconfig/util.o",
            ],
            [],
        ),
        (
            "arch/x86/tools/relocs",
            [
                "arch/x86/tools/relocs_32.o",
                "arch/x86/tools/relocs_64.o",
                "arch/x86/tools/relocs_common.o",
            ],
            [],
        ),
    ]
    for rel_bin, obj_rels, ldlibs in relink_specs:
        target_orig = arch_hdr / rel_bin
        if not target_orig.is_file():
            continue
        objs = [arch_hdr / o for o in obj_rels if (arch_hdr / o).is_file()]
        if not objs:
            continue
        out_bin = stage_bin / rel_bin.replace("/", "_")
        try:
            _run_gcc_static(out_bin, objs, ldlibs)
        except RepackError:
            if rel_bin == "tools/objtool/objtool":
                # Newer kernels (e.g. 7.0) may also link libdw in objtool
                _run_gcc_static(out_bin, objs, _pkg_config_static_libs("libdw", "libelf", "zlib"))
            else:
                raise
        _replace(rel_bin, out_bin)

    # 2. Compile single-file C tools from base_hdr/scripts
    c_specs: list[tuple[str, str, list[str], bool]] = [
        (
            "scripts/basic/fixdep",
            "scripts/basic/fixdep.c",
            [
                f"-I{base_hdr / 'scripts/include'}",
                f"-I{arch_hdr / 'scripts/include'}",
                f"-I{base_hdr / 'scripts'}",
                f"-I{base_hdr / 'tools/include'}",
            ],
            True,
        ),
        ("scripts/mod/mk_elfconfig", "scripts/mod/mk_elfconfig.c", [], True),
        ("scripts/asn1_compiler", "scripts/asn1_compiler.c", [f"-I{base_hdr / 'include'}"], True),
        ("scripts/kallsyms", "scripts/kallsyms.c", [], False),
        (
            "scripts/sorttable",
            "scripts/sorttable.c",
            [
                f"-I{base_hdr / 'scripts'}",
                f"-I{base_hdr / 'scripts/include'}",
                f"-I{base_hdr / 'tools/include'}",
                f"-I{arch_hdr / 'tools/include'}",
                f"-I{base_hdr / 'include'}",
            ],
            False,
        ),
        ("scripts/insert-sys-cert", "scripts/insert-sys-cert.c", [], False),
        ("scripts/bin2c", "scripts/bin2c.c", [], False),
        (
            "scripts/extract-cert",
            "scripts/extract-cert.c",
            [*_pkg_config_static_libs("libcrypto", "zlib"), "-ldl", "-pthread"],
            False,
        ),
        (
            "arch/x86/tools/vdso2c",
            "arch/x86/tools/vdso2c.c",
            [f"-I{base_hdr / 'tools/include'}", f"-I{base_hdr / 'arch/x86/include'}"],
            False,
        ),
        ("scripts/tracepoint-update", "scripts/tracepoint-update.c", [], False),
        (
            "scripts/sign-file",
            "scripts/sign-file.c",
            [*_pkg_config_static_libs("libcrypto", "zlib"), "-ldl", "-pthread"],
            True,
        ),
        (
            "scripts/selinux/genheaders/genheaders",
            "scripts/selinux/genheaders/genheaders.c",
            [
                f"-I{base_hdr / 'include/uapi'}",
                f"-I{base_hdr / 'include'}",
                f"-I{base_hdr / 'security/selinux/include'}",
            ],
            False,
        ),
        (
            "scripts/selinux/mdp/mdp",
            "scripts/selinux/mdp/mdp.c",
            [
                f"-I{base_hdr / 'include/uapi'}",
                f"-I{base_hdr / 'include'}",
                f"-I{base_hdr / 'security/selinux/include'}",
            ],
            False,
        ),
    ]
    for rel_bin, c_rel, cflags, required in c_specs:
        target_orig = arch_hdr / rel_bin
        c_src = base_hdr / c_rel
        if not target_orig.is_file() or not c_src.is_file():
            continue
        out_bin = stage_bin / rel_bin.replace("/", "_")
        try:
            _run_gcc_static(out_bin, [c_src], cflags)
        except RepackError as exc:
            if required:
                raise
            LOG.warning("Skipping optional non-module tool %s: %s", rel_bin, exc)
            continue
        _replace(rel_bin, out_bin)

    _audit_header_elfs(arch_hdr, abi, replacements)
    return replacements


_OPTIONAL_NON_MODULE_TOOLS = frozenset(
    {
        "scripts/sorttable",
        "scripts/kallsyms",
        "scripts/insert-sys-cert",
        "scripts/bin2c",
        "scripts/extract-cert",
        "scripts/generate_rust_target",
        "scripts/gendwarfksyms/gendwarfksyms",
        "scripts/ipe/polgen/polgen",
        "scripts/tracepoint-update",
        "arch/x86/tools/vdso2c",
        "scripts/selinux/genheaders/genheaders",
        "scripts/selinux/mdp/mdp",
    }
)


def _audit_header_elfs(
    arch_hdr: pathlib.Path,
    abi: str,
    replacements: dict[str, bytes],
) -> None:
    """Audit all ELF executables under ``arch_hdr`` after static tool replacement."""
    readelf_bin = shutil.which("readelf")
    if not readelf_bin:
        raise RepackError("readelf is required to audit header ELF executables.")
    dyn_optional: list[str] = []
    dyn_unexpected: list[str] = []

    for path in sorted(arch_hdr.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.endswith((".o", ".a", ".ko")):
            continue
        try:
            with path.open("rb") as fh:
                if fh.read(4) != b"\x7fELF":
                    continue
        except OSError:
            continue
        rel = path.relative_to(arch_hdr).as_posix()
        norm = f"./usr/src/linux-headers-{abi}/{rel}"
        if norm in replacements:
            continue
        proc = subprocess.run([readelf_bin, "-lW", str(path)], capture_output=True, text=True)
        if proc.returncode != 0:
            raise RepackError(f"readelf failed during audit on {rel}: {proc.stderr.strip()}")
        if "INTERP" in proc.stdout or "DYNAMIC" in proc.stdout:
            if rel in _OPTIONAL_NON_MODULE_TOOLS:
                dyn_optional.append(rel)
            else:
                dyn_unexpected.append(rel)

    LOG.info(
        "ELF executable audit: %d static, %d optional dynamic (%s)",
        len(replacements),
        len(dyn_optional),
        ", ".join(dyn_optional) if dyn_optional else "none",
    )
    if dyn_unexpected:
        raise RepackError(
            "ELF audit failed: unexpected dynamic executables remaining: "
            + ", ".join(dyn_unexpected)
        )


def resolve_headers_packages(
    packages: dict[str, PackageEntry],
    abi: str,
) -> tuple[PackageEntry, PackageEntry]:
    """Resolve upstream ``linux-headers-<abi>`` and ``linux-headers-<abi>-generic`` entries."""
    generic_name = f"linux-headers-{abi}"
    generic_pkg = packages.get(generic_name)
    if generic_pkg is None:
        raise RepackError(f"Missing upstream package: {generic_name}")

    base_abi = abi.removesuffix("-generic")
    base_pkg = packages.get(f"linux-headers-{base_abi}")
    if base_pkg is None:
        # Handle HWE headers naming if ever encountered (e.g. linux-hwe-7.0-headers-<base_abi>)
        for name, entry in packages.items():
            if name.endswith(f"-headers-{base_abi}") and name in generic_pkg.depends:
                base_pkg = entry
                break
    if base_pkg is None:
        raise RepackError(f"Missing upstream base headers package for {abi}")
    return base_pkg, generic_pkg


def _repack_headers_deb(
    upstream_deb: pathlib.Path,
    dest_deb: pathlib.Path,
    upstream_pkg_name: str,
    repacked_pkg_name: str,
    repacked_version: str,
    arch: str,
    changelog_suite: str,
    description: str,
    depends: str,
    pkg_cfg: PackageConfig,
    bullets: list[str],
    now_utc: datetime.datetime,
    replacements: dict[str, bytes] | None = None,
    postinst: str | None = None,
    postrm: str | None = None,
    extra_symlinks: dict[str, str] | None = None,
) -> int:
    """Repack one ``linux-headers`` ``.deb`` into legacy format with optional ELF replacements."""
    up_doc = f"./usr/share/doc/{upstream_pkg_name}"
    re_doc = f"./usr/share/doc/{repacked_pkg_name}"
    mtime_int = int(now_utc.timestamp())
    repl = replacements or {}
    seen_targets: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="repack-hdr-") as tmp:
        data_tar_xz = pathlib.Path(tmp) / "data.tar.xz"
        total_bytes = 0
        md5sums: list[tuple[str, str]] = []
        wrote_changelog = False

        with lzma.open(data_tar_xz, "wb", format=lzma.FORMAT_XZ, preset=pkg_cfg.xz_preset) as xz_fh:
            with tarfile.open(fileobj=xz_fh, mode="w|", format=tarfile.GNU_FORMAT) as out_tar:
                with open_deb_tar_member(upstream_deb, "data.tar") as in_tar:
                    for member in in_tar:
                        name = member.name.lstrip("./")
                        norm = "./" + name if name else "."
                        if norm == up_doc:
                            target = re_doc
                        elif norm.startswith(up_doc + "/"):
                            target = re_doc + norm[len(up_doc) :]
                        else:
                            target = norm
                        seen_targets.add(target)

                        out_info = tarfile.TarInfo(name=target)
                        out_info.mode = member.mode
                        out_info.mtime = member.mtime
                        out_info.uid = 0
                        out_info.gid = 0
                        out_info.uname = "root"
                        out_info.gname = "root"

                        if member.isdir():
                            out_info.type = tarfile.DIRTYPE
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            continue
                        if member.issym():
                            out_info.type = tarfile.SYMTYPE
                            out_info.linkname = member.linkname
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            continue
                        if member.islnk():
                            out_info.type = tarfile.LNKTYPE
                            ln = member.linkname.lstrip("./")
                            out_info.linkname = "./" + ln if ln else "."
                            out_info.size = 0
                            out_tar.addfile(out_info)
                            continue
                        if not member.isreg():
                            continue

                        if norm in repl:
                            payload = repl[norm]
                            out_info.mode = 0o755
                        else:
                            fh = in_tar.extractfile(member)
                            if fh is None:
                                continue
                            payload = fh.read()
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

                        out_info.type = tarfile.REGTYPE
                        out_info.size = len(payload)
                        out_tar.addfile(out_info, io.BytesIO(payload))
                        total_bytes += len(payload)
                        md5sums.append((hashlib.md5(payload).hexdigest(), target[2:]))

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

                for sym_path, sym_target in (extra_symlinks or {}).items():
                    if sym_path in seen_targets:
                        continue
                    parts = sym_path.lstrip("./").split("/")
                    for i in range(1, len(parts)):
                        parent = "./" + "/".join(parts[:i])
                        if parent not in seen_targets:
                            p_info = tarfile.TarInfo(name=parent)
                            p_info.type = tarfile.DIRTYPE
                            p_info.mode = 0o755
                            p_info.mtime = mtime_int
                            p_info.uid = 0
                            p_info.gid = 0
                            p_info.uname = "root"
                            p_info.gname = "root"
                            out_tar.addfile(p_info)
                            seen_targets.add(parent)
                    s_info = tarfile.TarInfo(name=sym_path)
                    s_info.type = tarfile.SYMTYPE
                    s_info.linkname = sym_target
                    s_info.mode = 0o777
                    s_info.mtime = mtime_int
                    s_info.uid = 0
                    s_info.gid = 0
                    s_info.uname = "root"
                    s_info.gname = "root"
                    out_tar.addfile(s_info)
                    seen_targets.add(sym_path)

        installed_kib = max(1, math.ceil(total_bytes / 1024))
        control_fields = {
            "Package": repacked_pkg_name,
            "Version": repacked_version,
            "Section": "devel",
            "Priority": pkg_cfg.priority,
            "Architecture": arch,
            "Installed-Size": str(installed_kib),
            "Maintainer": pkg_cfg.maintainer,
            "Depends": depends,
            "Conflicts": upstream_pkg_name,
            "Replaces": upstream_pkg_name,
            "Description": description,
        }
        control_tar_gz = build_control_tar_gz(
            control_fields=control_fields,
            md5sums=md5sums,
            postinst=postinst,
            postrm=postrm,
            mtime=mtime_int,
        )
        staged = dest_deb.parent / f".{dest_deb.name}.{os.getpid()}.tmp"
        write_deb_archive(staged, control_tar_gz, data_tar_xz, mtime=mtime_int)
        os.replace(staged, dest_deb)
        return installed_kib


def verify_headers_module_build(headers_dir: pathlib.Path) -> None:
    """Smoke-test compiling a minimal out-of-tree kernel module against ``headers_dir``."""
    if not (shutil.which("make") and shutil.which("gcc")):
        LOG.info("Skipping external module smoke build (make/gcc unavailable).")
        return
    with tempfile.TemporaryDirectory(prefix="hdr-kmod-smoke-") as tmp:
        mod_dir = pathlib.Path(tmp)
        (mod_dir / "testmod.c").write_text(
            "#include <linux/module.h>\n"
            "#include <linux/init.h>\n"
            "static int __init test_init(void) { return 0; }\n"
            "static void __exit test_exit(void) {}\n"
            "module_init(test_init);\n"
            "module_exit(test_exit);\n"
            'MODULE_LICENSE("GPL");\n',
            encoding="utf-8",
        )
        (mod_dir / "Makefile").write_text("obj-m += testmod.o\n", encoding="utf-8")
        proc = subprocess.run(
            ["make", "-C", str(headers_dir), f"M={mod_dir}", "modules"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            raise RepackError(f"External module smoke build failed:\n{proc.stdout}\n{proc.stderr}")
        ko = mod_dir / "testmod.ko"
        if not ko.is_file() or ko.stat().st_size == 0:
            raise RepackError("External module smoke build produced no testmod.ko")
        LOG.info("Verified external module build against %s (%d bytes)", headers_dir.name, ko.stat().st_size)


def build_target_headers(
    target: TargetConfig,
    pkg_cfg: PackageConfig,
    sec_cfg: SecurityConfig,
    changelog_suite: str,
    output_dir: pathlib.Path,
    timeout: float,
    retries: int,
    check_apt_url: str | None,
    force: bool,
    abi_override: str | None = None,
) -> list[pathlib.Path]:
    """Download, verify, statically relink tools, and repack ``linux-headers`` for ``target``."""
    mirror = (target.mirror or default_mirror_for_suite(target.suite)).rstrip("/")
    release_url = f"{mirror}/dists/{target.suite}/Release"
    release_gpg_url = f"{mirror}/dists/{target.suite}/Release.gpg"
    index_rel_path = f"main/binary-{target.arch}/Packages.gz"
    index_url = f"{mirror}/dists/{target.suite}/{index_rel_path}"

    with tempfile.TemporaryDirectory(prefix=f"repack-hdr-{target.suite}-") as tmp:
        work_dir = pathlib.Path(tmp)
        release_path = work_dir / "Release"
        download_to_path(release_url, release_path, timeout=timeout, retries=retries)
        release_gpg_path = work_dir / "Release.gpg"
        if sec_cfg.verify_upstream_sig != "off":
            has_gpg = download_to_path(
                release_gpg_url,
                release_gpg_path,
                timeout=timeout,
                retries=retries,
                allow_not_found=(sec_cfg.verify_upstream_sig != "require"),
            )
            if has_gpg:
                verify_release_signature(
                    release_path,
                    release_gpg_path,
                    pathlib.Path(sec_cfg.ubuntu_keyring),
                    mode=sec_cfg.verify_upstream_sig,
                )
            elif sec_cfg.verify_upstream_sig == "require":
                raise RepackError(f"Missing Release.gpg at {release_gpg_url}")

        artifacts = parse_release_sha256(release_path.read_text(encoding="utf-8", errors="replace"))
        if index_rel_path not in artifacts:
            raise RepackError(f"Upstream Release missing {index_rel_path}")
        idx_art = artifacts[index_rel_path]
        idx_gz = work_dir / "Packages.gz"
        download_to_path(
            index_url,
            idx_gz,
            timeout=timeout,
            retries=retries,
            expected_size=idx_art.size,
            expected_sha256=idx_art.sha256,
        )
        packages = parse_packages_index(gzip.decompress(idx_gz.read_bytes()).decode("utf-8", errors="replace"))

        series_prefix = target.id.split("-", 1)[0]
        if abi_override:
            abi = abi_override
        else:
            img_candidates = [
                e
                for name, e in packages.items()
                if name.startswith(f"linux-image-{series_prefix}.") and name.endswith("-generic")
            ]
            if not img_candidates:
                raise RepackError(f"No linux-image-{series_prefix}.*-generic found in {target.suite}")
            from deb_utils import compare_deb_versions
            import functools

            newest_img = max(
                img_candidates,
                key=functools.cmp_to_key(lambda a, b: compare_deb_versions(a.version, b.version)),
            )
            m_abi = ABI_RE.match(newest_img.name)
            if not m_abi:
                raise RepackError(f"Unexpected image package name: {newest_img.name}")
            abi = m_abi.group(1)
        base_pkg, generic_pkg = resolve_headers_packages(packages, abi)

        suf = pkg_cfg.name_suffix
        base_abi = abi.removesuffix("-generic")
        re_base_name = f"linux-headers-{base_abi}{suf}"
        re_generic_name = f"linux-headers-{abi}{suf}"
        hdr_meta_name = f"linux-headers{suf}-{series_prefix}"

        if (
            not force
            and check_apt_url
            and apt_repo_already_has_kernel(
                check_apt_url,
                re_generic_name,
                generic_pkg.version,
                timeout=timeout,
                retries=retries,
                expected_pkg_names=[re_base_name, re_generic_name, hdr_meta_name],
            )
        ):
            LOG.info("Live APT already has headers for %s (%s); skipping.", target.id, generic_pkg.version)
            return []

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        repacked_version = format_repacked_version(generic_pkg.version, pkg_cfg, now_utc)
        base_deb = work_dir / "headers-base.deb"
        generic_deb = work_dir / "headers-generic.deb"
        download_to_path(
            f"{mirror}/{base_pkg.filename}",
            base_deb,
            timeout=timeout,
            retries=retries,
            expected_size=base_pkg.size,
            expected_sha256=base_pkg.sha256,
        )
        download_to_path(
            f"{mirror}/{generic_pkg.filename}",
            generic_deb,
            timeout=timeout,
            retries=retries,
            expected_size=generic_pkg.size,
            expected_sha256=generic_pkg.sha256,
        )

        replacements = build_static_header_tools(base_deb, generic_deb, abi, work_dir)

        bullets = [
            f"Repackaged Ubuntu {target.suite} kernel headers ({generic_pkg.version}) for legacy Debian/Ubuntu.",
            f"Statically linked {len(replacements)} host ELF build tools (no target glibc/libelf/libssl runtime deps).",
        ]

        output_dir.mkdir(parents=True, exist_ok=True)
        out_base = output_dir / f"{re_base_name}_{repacked_version}_all.deb"
        out_generic = output_dir / f"{re_generic_name}_{repacked_version}_{target.arch}.deb"
        out_meta = output_dir / f"{hdr_meta_name}_{repacked_version}_{target.arch}.deb"

        _repack_headers_deb(
            upstream_deb=base_deb,
            dest_deb=out_base,
            upstream_pkg_name=base_pkg.name,
            repacked_pkg_name=re_base_name,
            repacked_version=repacked_version,
            arch="all",
            changelog_suite=changelog_suite,
            description=f"Header files related to Linux kernel {base_abi} (legacy dpkg format)",
            depends="coreutils",
            pkg_cfg=pkg_cfg,
            bullets=bullets,
            now_utc=now_utc,
        )
        _repack_headers_deb(
            upstream_deb=generic_deb,
            dest_deb=out_generic,
            upstream_pkg_name=generic_pkg.name,
            repacked_pkg_name=re_generic_name,
            repacked_version=repacked_version,
            arch=target.arch,
            changelog_suite=changelog_suite,
            description=f"Linux kernel headers for {abi} with statically linked host build tools",
            depends=f"{re_base_name} (= {repacked_version}), gcc, make",
            pkg_cfg=pkg_cfg,
            bullets=bullets,
            now_utc=now_utc,
            replacements=replacements,
            extra_symlinks={f"./lib/modules/{abi}/build": f"/usr/src/linux-headers-{abi}"},
        )
        build_meta_deb(
            dest_deb=out_meta,
            meta_pkg_name=hdr_meta_name,
            target_image_pkg=re_generic_name,
            repacked_version=repacked_version,
            arch=target.arch,
            changelog_suite=changelog_suite,
            branch=f"{target.branch} headers",
            pkg_cfg=pkg_cfg,
            now_utc=now_utc,
        )

        # Smoke-test the actual repacked .deb contents (not the intermediate extract tree)
        smoke_root = work_dir / "deb_smoke_extract"
        smoke_root.mkdir(parents=True, exist_ok=True)
        for built_deb in (out_base, out_generic):
            with open_deb_tar_member(built_deb, "data.tar") as tf:
                tf.extractall(smoke_root, filter="tar")
        verify_headers_module_build(smoke_root / "usr" / "src" / f"linux-headers-{abi}")

        LOG.info("Built headers set: %s, %s, %s", out_base.name, out_generic.name, out_meta.name)
        return [out_base, out_generic, out_meta]


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, default=None)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--verify-upstream-sig", choices=["off", "auto", "require"], default=None)
    parser.add_argument("--check-apt-url", default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--abi", default=None)
    parser.add_argument("--timeout", type=float, default=30.0)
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
        matches = [t for t in cfg.targets if t.id == args.target]
        if not matches:
            raise RepackError(f"Target '{args.target}' not found in config")
        build_target_headers(
            target=matches[0],
            pkg_cfg=cfg.package,
            sec_cfg=sec_cfg,
            changelog_suite=cfg.apt.suite,
            output_dir=args.output_dir,
            timeout=args.timeout,
            retries=args.retries,
            check_apt_url=args.check_apt_url,
            force=args.force,
            abi_override=args.abi or None,
        )
        return 0
    except RepackError as exc:
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
