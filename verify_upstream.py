#!/usr/bin/env python3.14
"""Standalone verifier proving repacked kernel binaries and modules match Canonical's upstream Ubuntu .debs byte-for-byte.

Requires only Python 3.14+ stdlib (no third-party packages). Optionally uses
``gpgv`` + ``/usr/share/keyrings/ubuntu-archive-keyring.gpg`` to verify the
upstream Ubuntu ``Release.gpg`` signature as well.

Example:
    python3.14 verify_upstream.py --target 6.8-lts
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import lzma
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from compression import zstd

TARGETS: dict[str, tuple[tuple[str, ...], str]] = {
    "5.15-lts": (("jammy-security", "jammy-updates"), "linux-image-legacy-5.15"),
    "6.8-lts": (("noble-security", "noble-updates"), "linux-image-legacy-6.8"),
    "7.0-lts": (("resolute-security", "resolute-updates"), "linux-image-legacy-7.0"),
}


def _default_mirror(suite: str) -> str:
    if suite.endswith(("-updates", "-proposed")):
        return "http://archive.ubuntu.com/ubuntu"
    return "http://security.ubuntu.com/ubuntu"
AR_MAGIC = b"!<arch>\n"


class VerifyError(RuntimeError):
    """Raised when verification fails or upstream/repacked files mismatch."""


def _fetch_bytes(url: str, timeout: float = 60.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "repacked-lts-kernels-verifier/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except (urllib.error.URLError, OSError) as exc:
        raise VerifyError(f"Failed downloading {url}: {exc}") from exc


def _parse_packages(text: str) -> dict[str, dict[str, str]]:
    pkgs: dict[str, dict[str, str]] = {}
    for block in re.split(r"\n{2,}", text.strip()):
        if not block.strip():
            continue
        fields: dict[str, str] = {}
        last_key: str | None = None
        for line in block.splitlines():
            if line.startswith((" ", "\t")) and last_key:
                fields[last_key] += "\n" + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                last_key = k.strip()
                fields[last_key] = v.strip()
        if "Package" in fields:
            pkgs[fields["Package"]] = fields
    return pkgs


def _parse_release_sha256(text: str) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    in_sha256 = False
    for line in text.splitlines():
        if line.startswith("SHA256:"):
            in_sha256 = True
            continue
        if in_sha256:
            if not line.startswith((" ", "\t")):
                break
            parts = line.split()
            if len(parts) >= 3:
                out[parts[2]] = (parts[0], int(parts[1]))
    return out


def _extract_data_tar_bytes(deb_bytes: bytes, label: str) -> tuple[str, bytes]:
    if not deb_bytes.startswith(AR_MAGIC):
        raise VerifyError(f"{label}: invalid ar magic")
    pos = len(AR_MAGIC)
    while pos + 60 <= len(deb_bytes):
        hdr = deb_bytes[pos : pos + 60]
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii", errors="replace").strip())
        body = deb_bytes[pos + 60 : pos + 60 + size]
        pos += 60 + size + (size % 2)
        if name.startswith("data.tar"):
            return name, body
    raise VerifyError(f"{label}: missing data.tar.* member")


def _decompress_tar(name: str, data: bytes) -> bytes:
    if name == "data.tar":
        return data
    if name.endswith(".zst"):
        return zstd.decompress(data)
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".gz"):
        return gzip.decompress(data)
    raise VerifyError(f"Unsupported data archive compression: {name}")


def collect_kernel_file_hashes(deb_bytes: bytes, label: str, *, is_upstream: bool) -> dict[str, str]:
    """Return ``{normalized_path: sha256_hex}`` for all kernel images and modules."""
    tar_name, raw_comp = _extract_data_tar_bytes(deb_bytes, label)
    raw_tar = _decompress_tar(tar_name, raw_comp)
    hashes: dict[str, str] = {}

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for member in tf:
            if not member.isreg():
                continue
            path = member.name
            if not path.startswith("./"):
                path = "./" + path.lstrip("/")
            if path.startswith("./usr/lib/modules/"):
                path = "./lib/modules/" + path[len("./usr/lib/modules/") :]

            is_vmlinuz = path.startswith("./boot/vmlinuz-")
            is_mod = path.startswith("./lib/modules/") and (
                path.endswith(".ko") or path.endswith(".ko.zst") or path.endswith(".ko.xz")
            )
            if not (is_vmlinuz or is_mod):
                continue

            fh = tf.extractfile(member)
            if fh is None:
                raise VerifyError(f"{label}: failed to extract {member.name}")
            payload = fh.read()
            if is_upstream and path.endswith(".ko.zst"):
                payload = zstd.decompress(payload)
                path = path[:-4]
            elif is_upstream and path.endswith(".ko.xz"):
                payload = lzma.decompress(payload)
                path = path[:-3]

            if path in hashes:
                raise VerifyError(f"{label}: duplicate kernel/module path {path}")
            hashes[path] = hashlib.sha256(payload).hexdigest()
    return hashes


def verify_package_sets(
    upstream_debs: list[tuple[str, bytes]],
    repacked_debs: list[tuple[str, bytes]],
) -> tuple[int, int]:
    """Verify two-way byte-for-byte equality of every kernel image and module."""
    upstream_hashes: dict[str, str] = {}
    for name, data in upstream_debs:
        for path, digest in collect_kernel_file_hashes(data, name, is_upstream=True).items():
            upstream_hashes[path] = digest

    repacked_hashes: dict[str, str] = {}
    for name, data in repacked_debs:
        for path, digest in collect_kernel_file_hashes(data, name, is_upstream=False).items():
            if path in repacked_hashes:
                raise VerifyError(f"Duplicate path across repacked packages: {path}")
            repacked_hashes[path] = digest

    if not repacked_hashes:
        raise VerifyError("No kernel images or modules found in repacked packages.")

    mismatches: list[str] = []
    missing_upstream: list[str] = []
    for path, digest in sorted(repacked_hashes.items()):
        up_digest = upstream_hashes.get(path)
        if up_digest is None:
            missing_upstream.append(path)
        elif up_digest != digest:
            mismatches.append(f"{path}: repacked={digest} != upstream={up_digest}")

    missing_repacked = [path for path in sorted(upstream_hashes) if path not in repacked_hashes]

    if missing_upstream or missing_repacked or mismatches:
        details = (
            [f"extra:{p}" for p in missing_upstream[:3]]
            + [f"missing:{p}" for p in missing_repacked[:3]]
            + mismatches[:3]
        )
        raise VerifyError(
            f"Verification FAILED ({len(missing_upstream)} extra, "
            f"{len(missing_repacked)} missing, {len(mismatches)} modified): "
            + "; ".join(details)
        )

    vmlinuz_count = sum(1 for p in repacked_hashes if p.startswith("./boot/vmlinuz-"))
    if vmlinuz_count != 1:
        raise VerifyError(f"Expected exactly 1 vmlinuz image, found {vmlinuz_count}")
    ko_count = sum(1 for p in repacked_hashes if p.endswith(".ko"))
    return vmlinuz_count, ko_count


def run_online_verification(
    target: str,
    repo_url: str,
    ubuntu_mirror: str | None,
    ubuntu_keyring: str,
    skip_ubuntu_gpg: bool = False,
) -> int:
    suites, meta_pkg = TARGETS[target]
    repo_url = repo_url.rstrip("/")

    print(f"[1/4] Fetching repacked APT index from {repo_url} ({meta_pkg})...")
    repacked_pkgs = _parse_packages(
        gzip.decompress(_fetch_bytes(f"{repo_url}/dists/legacy/main/binary-amd64/Packages.gz")).decode(
            "utf-8", errors="replace"
        )
    )
    meta = repacked_pkgs.get(meta_pkg)
    if not meta:
        raise VerifyError(f"Metapackage {meta_pkg} not found at {repo_url}")

    dep_match = re.search(r"(linux-image-\d+\.\d+\.\d+-\d+-\S+)", meta.get("Depends", ""))
    if not dep_match:
        raise VerifyError(f"Could not parse kernel ABI from {meta_pkg} Depends: {meta.get('Depends')}")
    repacked_img_name = dep_match.group(1)
    suffix = "-legacy" if repacked_img_name.endswith("-legacy") else ""
    abi = repacked_img_name[: -len(suffix)] if suffix else repacked_img_name
    abi = abi.removeprefix("linux-image-")
    repacked_ver = meta["Version"]
    upstream_ver = repacked_ver.split("+", 1)[0]

    repacked_targets = [repacked_img_name, f"linux-modules-{abi}{suffix}"]
    gpu_name = f"linux-modules-gpu-{abi}{suffix}"
    if gpu_name in repacked_pkgs:
        repacked_targets.append(gpu_name)
    extra_name = f"linux-modules-extra-{abi}{suffix}"
    if extra_name in repacked_pkgs:
        repacked_targets.append(extra_name)

    selected_suite = suites[0]
    selected_mirror = (ubuntu_mirror or _default_mirror(selected_suite)).rstrip("/")
    authenticated = False
    up_pkgs: dict[str, dict[str, str]] = {}

    for cand_suite in suites:
        cand_mirror = (ubuntu_mirror or _default_mirror(cand_suite)).rstrip("/")
        print(f"[2/4] Fetching Ubuntu {cand_suite} Release & checking ABI {abi} ({upstream_ver})...")
        up_rel_bytes = _fetch_bytes(f"{cand_mirror}/dists/{cand_suite}/Release")
        cand_auth = False
        if not skip_ubuntu_gpg:
            if not (shutil.which("gpgv") and pathlib.Path(ubuntu_keyring).is_file()):
                raise VerifyError(
                    f"gpgv or keyring {ubuntu_keyring} not found for cryptographic upstream verification "
                    "(install ubuntu-archive-keyring/gpgv, or pass --skip-ubuntu-gpg for unauthenticated hash matching)."
                )
            up_sig_bytes = _fetch_bytes(f"{cand_mirror}/dists/{cand_suite}/Release.gpg")
            with tempfile.TemporaryDirectory(prefix="verify-ubuntu-") as tmp:
                rel_p = pathlib.Path(tmp) / "Release"
                sig_p = pathlib.Path(tmp) / "Release.gpg"
                rel_p.write_bytes(up_rel_bytes)
                sig_p.write_bytes(up_sig_bytes)
                proc = subprocess.run(
                    ["gpgv", "--keyring", ubuntu_keyring, str(sig_p), str(rel_p)],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    raise VerifyError(f"Ubuntu Release.gpg verification failed: {proc.stderr.strip()}")
            cand_auth = True
            print("      Ubuntu Release.gpg signature verified via ubuntu-keyring.")
        else:
            print("      [NOTE] --skip-ubuntu-gpg set; matching SHA-256 against unauthenticated Release.")

        up_artifacts = _parse_release_sha256(up_rel_bytes.decode("utf-8", errors="replace"))
        idx_rel = "main/binary-amd64/Packages.gz"
        if idx_rel not in up_artifacts:
            raise VerifyError(f"Upstream {cand_suite}/Release missing {idx_rel}")
        exp_idx_sha, _ = up_artifacts[idx_rel]
        up_idx_gz = _fetch_bytes(f"{cand_mirror}/dists/{cand_suite}/{idx_rel}")
        if hashlib.sha256(up_idx_gz).hexdigest() != exp_idx_sha:
            raise VerifyError("Upstream Packages.gz SHA-256 mismatch!")
        cand_pkgs = _parse_packages(gzip.decompress(up_idx_gz).decode("utf-8", errors="replace"))
        img_entry = cand_pkgs.get(f"linux-image-{abi}")
        if img_entry and img_entry.get("Version") == upstream_ver:
            selected_suite = cand_suite
            selected_mirror = cand_mirror
            authenticated = cand_auth
            up_pkgs = cand_pkgs
            break
    else:
        raise VerifyError(
            f"linux-image-{abi} ({upstream_ver}) not found in any configured suite ({', '.join(suites)})"
        )

    ubuntu_mirror = selected_mirror

    up_extra_pkg = f"linux-modules-extra-{abi}"
    if up_extra_pkg in up_pkgs and extra_name not in repacked_pkgs:
        raise VerifyError(
            f"Upstream has {up_extra_pkg}, but {extra_name} is missing from repacked repository."
        )

    up_names = [f"linux-image-{abi}", f"linux-modules-{abi}"]
    if up_extra_pkg in up_pkgs and extra_name in repacked_pkgs:
        up_names.append(up_extra_pkg)

    print("[3/4] Downloading upstream Ubuntu .debs and repacked .debs...")
    upstream_debs: list[tuple[str, bytes]] = []
    for pkg in up_names:
        entry = up_pkgs.get(pkg)
        if not entry:
            raise VerifyError(f"Upstream package {pkg} not found in {suite}")
        if entry["Version"] != upstream_ver:
            raise VerifyError(
                f"Upstream version moved on ({pkg}: {entry['Version']} != repacked {upstream_ver})."
            )
        deb_bytes = _fetch_bytes(f"{ubuntu_mirror}/{entry['Filename']}")
        if hashlib.sha256(deb_bytes).hexdigest() != entry["SHA256"]:
            raise VerifyError(f"Upstream SHA-256 mismatch for {pkg}")
        upstream_debs.append((pkg, deb_bytes))

    repacked_debs: list[tuple[str, bytes]] = []
    for pkg in repacked_targets:
        entry = repacked_pkgs[pkg]
        if entry["Version"] != repacked_ver:
            raise VerifyError(
                f"Inconsistent repacked version for {pkg}: {entry['Version']} != {repacked_ver}"
            )
        deb_bytes = _fetch_bytes(f"{repo_url}/{entry['Filename']}")
        if hashlib.sha256(deb_bytes).hexdigest() != entry["SHA256"]:
            raise VerifyError(f"Repacked SHA-256 mismatch for {pkg}")
        repacked_debs.append((pkg, deb_bytes))

    print("[4/4] Comparing SHA-256 of every vmlinuz and decompressed .ko module (two-way)...")
    vmlinuz_n, ko_n = verify_package_sets(upstream_debs, repacked_debs)
    status_tag = "VERIFIED_AUTHENTICATED" if authenticated else "MATCHED_UNAUTHENTICATED"
    print(
        f"{status_tag}: {vmlinuz_n} kernel image(s) and {ko_n} .ko modules in {target} "
        f"({abi}, {repacked_ver}) match Canonical upstream Ubuntu ({upstream_ver}) byte-for-byte."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=sorted(TARGETS.keys()), default="6.8-lts")
    parser.add_argument("--repo-url", default="http://repacked-lts-kernels.dont-stop-me-now.com")
    parser.add_argument("--ubuntu-mirror", default=None)
    parser.add_argument("--ubuntu-keyring", default="/usr/share/keyrings/ubuntu-archive-keyring.gpg")
    parser.add_argument("--skip-ubuntu-gpg", action="store_true")
    args = parser.parse_args(argv)
    try:
        return run_online_verification(
            target=args.target,
            repo_url=args.repo_url,
            ubuntu_mirror=args.ubuntu_mirror,
            ubuntu_keyring=args.ubuntu_keyring,
            skip_ubuntu_gpg=args.skip_ubuntu_gpg,
        )
    except VerifyError as exc:
        print(f"VERIFICATION_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
