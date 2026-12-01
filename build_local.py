"""Build an installable kernel bundle directly from the signed Ubuntu archive."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import pathlib
import shutil
import sys
import tempfile

from deb_utils import (
    RepackError,
    SignalInterrupt,
    acquire_run_lock,
    install_signal_handlers,
    load_config,
    read_deb_control,
)
from repack import build_target_packages

CONFIG = pathlib.Path(__file__).with_name("config.toml")
UBUNTU_MIRROR = "https://security.ubuntu.com/ubuntu"


def build_bundle(args: argparse.Namespace) -> pathlib.Path:
    cfg = load_config(CONFIG)
    target = next((target for target in cfg.targets if target.id == args.target), None)
    if target is None:
        raise RepackError(f"Unknown target {args.target!r}. Available: {', '.join(t.id for t in cfg.targets)}")

    keyring = args.ubuntu_keyring or pathlib.Path(cfg.security.ubuntu_keyring)
    keyring = keyring.resolve()
    if not shutil.which("gpgv") or not keyring.is_file():
        raise RepackError(f"Install gpgv and provide a trusted Ubuntu archive keyring (expected {keyring}).")
    security = dataclasses.replace(cfg.security, verify_upstream_sig="require", ubuntu_keyring=str(keyring))
    target = dataclasses.replace(target, mirror=target.mirror or UBUNTU_MIRROR)

    output = args.output_dir.absolute()
    parent = output.parent.resolve()
    output = parent / output.name
    lock_path = parent / f".{output.name}.build.lock"
    with install_signal_handlers(), acquire_run_lock(lock_path):
        if output.exists() or output.is_symlink():
            raise RepackError(f"Output directory already exists: {output}")
        with tempfile.TemporaryDirectory(prefix=f".{output.name}-", dir=parent) as temp:
            bundle = pathlib.Path(temp) / "bundle"
            paths = build_target_packages(
                target=target,
                pkg_cfg=cfg.package,
                sec_cfg=security,
                changelog_suite=cfg.apt.suite,
                output_dir=bundle,
                timeout=60,
                retries=3,
                check_apt_url=None,
                force=False,
                dry_run=False,
                expected_upstream_version=args.expect_upstream_version,
                emit_github_env=False,
            )
            manifest = describe_bundle(paths, cfg.package.name_suffix, target.meta_package, args.profile)
            version = manifest["packages"][0]["version"]
            has_suffix = cfg.package.append_timestamp or bool(cfg.package.version_suffix)
            manifest.update(
                upstream_version=version.rsplit("+", 1)[0] if has_suffix else version,
                schema_version=1,
                target=target.id,
                profile=args.profile,
                architecture=target.arch,
                upstream_suite=target.suite,
                upstream_mirror=target.mirror,
            )
            (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            (bundle / "SHA256SUMS").write_text(
                "".join(f"{package['sha256']}  {package['file']}\n" for package in manifest["packages"]),
                encoding="utf-8",
            )
            bundle.rename(output)
    return output / "manifest.json"


def describe_bundle(paths: list[pathlib.Path], suffix: str, meta: str, profile: str) -> dict:
    by_name: dict[str, tuple[pathlib.Path, dict[str, str]]] = {}
    for path in paths:
        control = read_deb_control(path)
        name = control.get("Package")
        if not name or not control.get("Version") or name in by_name:
            raise RepackError(f"Missing or duplicate package metadata in {path.name}.")
        by_name[name] = (path, control)

    boot_images = [
        name for name in by_name
        if name.startswith("linux-image-") and name.endswith(suffix)
        and name not in {meta, f"{meta}-full"}
    ]
    if len(boot_images) != 1:
        raise RepackError("Expected exactly one repacked kernel image.")
    image = boot_images[0]
    abi = image.removeprefix("linux-image-").removesuffix(suffix)
    base_modules = f"linux-modules-{abi}{suffix}"
    required = {image, base_modules, meta}
    if not required.issubset(by_name):
        raise RepackError("The kernel image, base modules and metapackage are required.")

    if profile == "full":
        full_meta = f"{meta}-full"
        if full_meta not in by_name:
            raise RepackError("This Ubuntu build has no separate full profile. Use --profile minimal.")
        selected_meta = full_meta
        required.update(name for name in by_name if name.startswith(("linux-modules-extra-", "linux-modules-gpu-")))
        required.remove(meta)
        required.add(full_meta)
    else:
        selected_meta = meta

    packages = []
    for name, (path, control) in sorted(by_name.items()):
        if name not in required:
            path.unlink()
            continue
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        packages.append({
            "name": name,
            "version": control["Version"],
            "file": path.name,
            "size": path.stat().st_size,
            "sha256": digest,
        })

    return {"kernel_release": abi, "metapackage": selected_meta, "packages": packages}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="6.8-lts", help="Target from config.toml (default: 6.8-lts)")
    parser.add_argument("--profile", choices=("minimal", "full"), default="minimal")
    parser.add_argument("--output-dir", required=True, type=pathlib.Path, help="New directory for the bundle")
    parser.add_argument("--ubuntu-keyring", type=pathlib.Path, help="Path to a trusted Ubuntu archive keyring")
    parser.add_argument("--expect-upstream-version", help="Fail if the Ubuntu pocket selects a different version")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        manifest = build_bundle(args)
    except SignalInterrupt as exc:
        logging.warning("Aborted on signal %d.", exc.signum)
        return 128 + exc.signum
    except (OSError, RepackError) as exc:
        logging.error("%s", exc)
        return 1
    print(manifest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
