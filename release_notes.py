#!/usr/bin/env python3.14
"""Generate GitHub Release metadata, changelog diffs, and SHA256SUMS for built .deb packages."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import pathlib
import re
import sys
import urllib.error
import urllib.request

if sys.version_info < (3, 14):
    raise SystemExit(
        f"Python 3.14+ is required (found {sys.version_info.major}.{sys.version_info.minor})."
    )

from deb_utils import (
    CHUNK_SIZE,
    compare_deb_versions,
    load_config,
    open_deb_tar_member,
    read_deb_control,
)

__version__ = "2026.12.10.0912"

LOG = logging.getLogger("release_notes")

_CHANGELOG_HEADER_RE = re.compile(
    r"^([a-z0-9][a-z0-9+.-]+)\s+\(([^)]+)\)\s+([^;]+);\s*urgency=.*$"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_SERIES_PATTERNS = (
    re.compile(r"^linux-(?:image|modules|modules-extra|modules-gpu|headers)-(\d+\.\d+)\.\d+-\d+-\S+-legacy$"),
    re.compile(r"^linux-(?:image|headers)-legacy-(\d+\.\d+)(?:-full)?$"),
)
_MAX_CHANGELOG_LINES = 180
_MAX_CHANGELOG_FETCH_BYTES = 256 * 1024


def _sha256_file(path: pathlib.Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def _detect_series(pkg_name: str) -> str | None:
    if pkg_name.startswith("linux-firmware-"):
        return "firmware"
    for pat in _SERIES_PATTERNS:
        m = pat.match(pkg_name)
        if m:
            return m.group(1)
    return None


def _fetch_ubuntu_linux_changelog(upstream_ver: str, timeout: float = 15.0) -> str | None:
    """Fetch the top portion of Ubuntu's upstream ``linux`` changelog from changelogs.ubuntu.com."""
    url = (
        f"https://changelogs.ubuntu.com/changelogs/pool/main/l/linux/"
        f"linux_{upstream_ver}/changelog"
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            return resp.read(_MAX_CHANGELOG_FETCH_BYTES).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        LOG.warning("Could not fetch upstream changelog from %s: %s", url, exc)
        return None


def _extract_deb_changelog(deb_path: pathlib.Path) -> str | None:
    """Read and decompress ``changelog.Debian.gz`` from inside a ``.deb`` archive."""
    with open_deb_tar_member(deb_path, "data.tar") as tar:
        for member in tar:
            if not member.isfile():
                continue
            norm = member.name.lstrip("./")
            if norm.startswith("usr/share/doc/") and norm.endswith("/changelog.Debian.gz"):
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                return gzip.decompress(fh.read()).decode("utf-8", errors="replace")
    return None


def diff_debian_changelog(
    changelog_text: str,
    prev_version: str | None = None,
    max_lines: int = _MAX_CHANGELOG_LINES,
) -> tuple[str, list[str]]:
    """Extract changelog stanzas newer than ``prev_version`` and any CVE IDs mentioned.

    If ``prev_version`` is ``None`` or not reached, returns the newest stanza only
    (so first-ever releases stay concise).
    """
    lines = changelog_text.splitlines()
    stanzas: list[tuple[str, list[str]]] = []
    cur_ver: str | None = None
    cur_lines: list[str] = []

    for line in lines:
        m = _CHANGELOG_HEADER_RE.match(line)
        if m:
            if cur_ver is not None:
                stanzas.append((cur_ver, cur_lines))
            cur_ver = m.group(2)
            cur_lines = [line]
        elif cur_ver is not None:
            cur_lines.append(line)
    if cur_ver is not None:
        stanzas.append((cur_ver, cur_lines))

    if not stanzas:
        return "", []

    selected: list[list[str]] = []
    if prev_version:
        for ver, st_lines in stanzas:
            if compare_deb_versions(ver, prev_version) <= 0:
                break
            selected.append(st_lines)

    if not selected:
        selected = [stanzas[0][1]]

    combined: list[str] = []
    for st_lines in selected:
        if combined:
            combined.append("")
        combined.extend(st_lines)

    cves = sorted(set(_CVE_RE.findall("\n".join(combined))))
    if len(combined) > max_lines:
        omitted = len(combined) - max_lines
        combined = combined[:max_lines] + [
            f"... ({omitted} more lines omitted; see full changelog on Launchpad)"
        ]
    return "\n".join(combined).strip(), cves


def _load_prev_versions(old_releases_json: pathlib.Path | None) -> dict[str, str]:
    if old_releases_json is None or not old_releases_json.is_file():
        return {}
    try:
        data = json.loads(old_releases_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    out: dict[str, str] = {}
    for entry in data.get("series", []):
        if isinstance(entry, dict):
            series = entry.get("series")
            up_ver = entry.get("upstream_version")
            if isinstance(series, str) and isinstance(up_ver, str) and up_ver:
                out[series] = up_ver
    return out


def _make_tag(repacked_version: str, series: str) -> str:
    clean = repacked_version.replace("+amaxcz.", "-legacy.").replace("+", "-")
    if series == "firmware":
        return f"vlinux-firmware-{clean}"
    return f"v{clean}"


def build_release_bundles(
    new_debs_dir: pathlib.Path,
    output_dir: pathlib.Path,
    old_releases_json: pathlib.Path | None = None,
    config_path: pathlib.Path | None = None,
    run_url: str = "",
) -> list[pathlib.Path]:
    """Group newly built ``.deb`` files by series and emit release metadata bundles."""
    cfg = load_config(config_path)
    prev_versions = _load_prev_versions(old_releases_json)

    by_series: dict[str, list[tuple[pathlib.Path, dict[str, str]]]] = {}
    for deb in sorted(new_debs_dir.glob("*.deb")):
        ctrl = read_deb_control(deb)
        series = _detect_series(ctrl["Package"])
        if series is None:
            continue
        by_series.setdefault(series, []).append((deb, ctrl))

    if not by_series:
        LOG.info("No newly built .deb packages found in %s; nothing to bundle.", new_debs_dir)
        return []

    output_dir.mkdir(parents=True, exist_ok=True)
    bundles: list[pathlib.Path] = []
    https_base = cfg.apt.base_url.rstrip("/")
    if https_base.startswith("http://"):
        https_base = "https://" + https_base[len("http://") :]

    for series, items in sorted(by_series.items()):
        bundle_dir = output_dir / series
        bundle_dir.mkdir(parents=True, exist_ok=True)

        # Prefer the main linux-image-<abi>-legacy for kernels, or a Resolute subpackage for firmware
        # (the metapackage only carries a synthetic 2-line repackager changelog).
        primary_deb, primary_ctrl = items[0]
        abi = ""
        if series == "firmware":
            for candidate_name in ("linux-firmware-misc-legacy", "linux-firmware-nvidia-graphics-legacy"):
                found = next((pair for pair in items if pair[1]["Package"] == candidate_name), None)
                if found is not None:
                    primary_deb, primary_ctrl = found
                    break
            else:
                for deb, ctrl in items:
                    pkg = ctrl["Package"]
                    if pkg != "linux-firmware-legacy" and "-obsolete-" not in pkg:
                        primary_deb, primary_ctrl = deb, ctrl
                        break
        else:
            for deb, ctrl in items:
                pkg = ctrl["Package"]
                m_abi = re.match(r"^linux-image-(\d+\.\d+\.\d+-\d+-\S+)-legacy$", pkg)
                if m_abi:
                    primary_deb, primary_ctrl = deb, ctrl
                    abi = m_abi.group(1)
                    break

        repacked_ver = primary_ctrl["Version"]
        upstream_ver = repacked_ver.split("+", 1)[0]
        prev_ver = prev_versions.get(series)
        tag = _make_tag(repacked_ver, series)

        if series == "firmware":
            title = f"Linux Firmware Legacy ({upstream_ver})"
            install_pkg = "linux-firmware-legacy"
            changelog_url = "https://launchpad.net/ubuntu/+source/linux-firmware/+changelog"
            changelog_raw = _extract_deb_changelog(primary_deb)
        else:
            title = f"Linux {series} LTS ({abi or upstream_ver})"
            install_pkg = f"linux-image-legacy-{series}"
            changelog_url = "https://launchpad.net/ubuntu/+source/linux/+changelog"
            changelog_raw = _fetch_ubuntu_linux_changelog(upstream_ver) or _extract_deb_changelog(primary_deb)
        changelog_diff, cves = (
            diff_debian_changelog(changelog_raw, prev_version=prev_ver)
            if changelog_raw
            else ("", [])
        )

        sha_lines: list[str] = []
        asset_paths: list[str] = []
        for deb, _ctrl in items:
            digest = _sha256_file(deb)
            sha_lines.append(f"{digest}  {deb.name}")
            asset_paths.append(str(deb.resolve()))

        sha_file = bundle_dir / "SHA256SUMS"
        sha_file.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        asset_paths.append(str(sha_file.resolve()))

        notes_lines = [
            f"## {title}",
            "",
            f"- **Package version:** `{repacked_ver}` (`{primary_ctrl.get('Architecture', 'amd64')}`)",
            f"- **Upstream Ubuntu version:** `{upstream_ver}`"
            + (f" (previous: `{prev_ver}`)" if prev_ver and prev_ver != upstream_ver else ""),
            f"- **APT repository:** {https_base}/",
            f"- **CVE & Security Tracker:** {https_base}/security/",
        ]
        if run_url:
            notes_lines.append(f"- **Build & upstream verification run:** {run_url}")

        if cves:
            cve_links = ", ".join(
                f"[{cve}](https://ubuntu.com/security/cves/{cve})" for cve in cves
            )
            notes_lines.extend(["", f"### CVEs Mentioned in Upstream Changelog ({len(cves)})", "", cve_links])

        if changelog_diff:
            heading = (
                f"### Ubuntu Changelog (`{prev_ver}` -> `{upstream_ver}`)"
                if prev_ver and prev_ver != upstream_ver
                else f"### Ubuntu Changelog (`{upstream_ver}`)"
            )
            notes_lines.extend(
                [
                    "",
                    heading,
                    "",
                    "```text",
                    changelog_diff,
                    "```",
                    "",
                    f"Full upstream changelog: {changelog_url}",
                ]
            )

        notes_lines.extend(
            [
                "",
                "### Install via APT",
                "",
                "```bash",
                "apt-get update",
                f"apt-get install {install_pkg}",
                "```",
            ]
        )

        (bundle_dir / "tag.txt").write_text(tag + "\n", encoding="utf-8")
        (bundle_dir / "title.txt").write_text(title + "\n", encoding="utf-8")
        (bundle_dir / "notes.md").write_text("\n".join(notes_lines) + "\n", encoding="utf-8")
        (bundle_dir / "assets.txt").write_text("\n".join(asset_paths) + "\n", encoding="utf-8")
        bundles.append(bundle_dir)
        LOG.info("Prepared release bundle %s (%s, %d assets)", tag, series, len(asset_paths))

    return bundles


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepare GitHub Release notes, changelog diffs, and SHA256SUMS for built .deb packages."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--new-debs-dir", type=pathlib.Path, required=True, help="Directory with newly built .debs.")
    parser.add_argument("--output-dir", type=pathlib.Path, required=True, help="Output directory for release bundles.")
    parser.add_argument("--old-releases-json", type=pathlib.Path, default=None, help="Previous releases.json path.")
    parser.add_argument("--config", type=pathlib.Path, default=None, help="Path to config.toml.")
    parser.add_argument("--run-url", default="", help="GitHub Actions run URL.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    args = parse_args(argv)
    build_release_bundles(
        new_debs_dir=args.new_debs_dir,
        output_dir=args.output_dir,
        old_releases_json=args.old_releases_json,
        config_path=args.config,
        run_url=args.run_url,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
