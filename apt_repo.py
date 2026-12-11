#!/usr/bin/env python3.14
"""Generate a classic Debian/Ubuntu APT repository (``pool/`` + ``dists/``) in pure Python.

Reads ``.deb`` packages from one or more input directories, prunes older ABI builds
per kernel series according to ``config.toml`` (``apt.keep_versions``), stages
into a sibling temporary directory before swapping cleanly into ``output_dir``,
and writes ``Packages``, ``Packages.gz``, ``Packages.xz``, ``Release``, optional
RSA GPG signatures, and an ``index.html`` landing page for GitHub Pages.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import hashlib
import html
import json
import logging
import lzma
import os
import pathlib
import re
import shutil
import subprocess
import sys

if sys.version_info < (3, 14):
    raise SystemExit(
        f"Python 3.14+ is required (found {sys.version_info.major}.{sys.version_info.minor})."
    )

from deb_utils import (
    AptConfig,
    CHUNK_SIZE,
    RepackError,
    __version__ as DEB_UTILS_VERSION,
    compare_deb_versions,
    generate_openpgp_rsa_keypair,
    load_config,
    read_deb_control,
)

__version__ = "2026.12.02.1314"

LOG = logging.getLogger("apt_repo")

CONTROL_FIELD_ORDER = (
    "Package",
    "Version",
    "Architecture",
    "Maintainer",
    "Installed-Size",
    "Depends",
    "Recommends",
    "Suggests",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Provides",
    "Section",
    "Priority",
    "Homepage",
    "Description",
)

_ABI_SERIES_RE = re.compile(r"^(linux-(?:image|modules-gpu|modules-extra|modules))-(\d+\.\d+)\.\d+-\d+-\S+$")
_META_SERIES_RE = re.compile(r"^(linux-image-legacy)-(\d+\.\d+)(-full)?$")
_HDR_ABI_SERIES_RE = re.compile(r"^(linux-headers)-(\d+\.\d+)\.\d+-\d+(?:-(generic))?-legacy$")
_HDR_META_SERIES_RE = re.compile(r"^(linux-headers-legacy)-(\d+\.\d+)$")


# ---------------------------------------------------------------------------
# Path Validation, Pool Layout, Retention & Hashing
# ---------------------------------------------------------------------------


def _validate_output_dir(output_dir: pathlib.Path, input_dirs: list[pathlib.Path]) -> None:
    """Reject dangerous or overlapping ``output_dir`` paths before touching disk."""
    resolved_out = output_dir.resolve()
    home = pathlib.Path.home().resolve()
    if resolved_out in (pathlib.Path(resolved_out.anchor), home):
        raise RepackError(f"Refusing unsafe APT output directory: {resolved_out}")

    for src in input_dirs:
        resolved_in = src.resolve()
        if (
            resolved_out == resolved_in
            or resolved_out in resolved_in.parents
            or resolved_in in resolved_out.parents
        ):
            raise RepackError(
                f"APT output directory {resolved_out} must not overlap input directory {resolved_in}"
            )


def _pool_subdir(package_name: str, component: str) -> pathlib.Path:
    """Return Debian-style ``pool/<component>/<prefix>/<group>`` relative path."""
    prefix = (
        "lib" + package_name[3:4]
        if package_name.startswith("lib") and len(package_name) > 3
        else package_name[:1]
    )
    if package_name.startswith(("linux-image-legacy-", "linux-headers-legacy-")):
        group = "linux-legacy-meta"
    elif package_name.startswith("linux-firmware"):
        group = "linux-firmware-legacy"
    elif package_name.startswith("linux-"):
        group = "linux"
    else:
        group = package_name
    return pathlib.Path("pool") / component / prefix / group


def _retention_key(package_name: str, arch: str) -> tuple[str, str, str]:
    """Group ABI-bumped kernel packages within the same ``major.minor`` series.

    Because kernel ABI numbers change on every upstream update (e.g., ``-151`` ->
    ``-152``), grouping solely by ``Package`` name would retain every historical
    ABI forever. Grouping by ``(role, major.minor, arch)`` enforces
    ``keep_versions`` cleanly across ABI bumps.
    """
    m = _ABI_SERIES_RE.match(package_name)
    if m:
        return (m.group(1), m.group(2), arch)
    m_meta = _META_SERIES_RE.match(package_name)
    if m_meta:
        role = f"{m_meta.group(1)}{m_meta.group(3) or ''}"
        return (role, m_meta.group(2), arch)
    m_hdr = _HDR_ABI_SERIES_RE.match(package_name)
    if m_hdr:
        role = "linux-headers-generic" if m_hdr.group(3) else "linux-headers-base"
        return (role, m_hdr.group(2), "amd64" if arch == "all" else arch)
    m_hdr_meta = _HDR_META_SERIES_RE.match(package_name)
    if m_hdr_meta:
        return ("linux-headers-legacy", m_hdr_meta.group(2), arch)
    return (package_name, "", arch)


class _VersionKey:
    """Total ordering key wrapper around ``compare_deb_versions``."""

    def __init__(self, ver: str) -> None:
        self.ver = ver

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _VersionKey):
            return NotImplemented
        return compare_deb_versions(self.ver, other.ver) < 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _VersionKey):
            return NotImplemented
        return compare_deb_versions(self.ver, other.ver) == 0


def _hash_file(path: pathlib.Path) -> tuple[int, str, str, str]:
    """Compute ``(size, md5, sha1, sha256)`` in a single streaming pass."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


# ---------------------------------------------------------------------------
# APT Metadata Serialization, GPG Signing & Landing Page
# ---------------------------------------------------------------------------


def _format_packages_stanza(
    control: dict[str, str],
    filename: str,
    size: int,
    md5sum: str,
    sha1sum: str,
    sha256sum: str,
) -> str:
    """Serialize one ``Packages`` stanza with APT repository location and hashes."""
    lines: list[str] = []
    emitted: set[str] = set()

    for key in CONTROL_FIELD_ORDER:
        if key == "Description":
            continue
        if key in control and control[key]:
            lines.append(f"{key}: {control[key]}")
            emitted.add(key)

    for key, val in control.items():
        if key in emitted or key == "Description" or not val:
            continue
        lines.append(f"{key}: {val}")

    lines.extend(
        [
            f"Filename: {filename}",
            f"Size: {size}",
            f"MD5sum: {md5sum}",
            f"SHA1: {sha1sum}",
            f"SHA256: {sha256sum}",
        ]
    )
    if "Description" in control and control["Description"]:
        lines.append(f"Description: {control['Description']}")

    return "\n".join(lines) + "\n"


def _render_index_html(
    apt_cfg: AptConfig,
    kept_entries: list[tuple[dict[str, str], str, int, str]],
    has_gpg: bool,
    key_meta: dict[str, str] | None = None,
) -> str:
    """Render a minimal static HTML index page for GitHub Pages."""
    suite = html.escape(apt_cfg.suite)
    component = html.escape(apt_cfg.component)
    title = html.escape(apt_cfg.label)
    desc = html.escape(apt_cfg.description)
    base_url = apt_cfg.base_url.rstrip("/")

    main_rows = []
    fw_sub_rows = []
    kernel_series_found: list[str] = []
    headers_count = 0
    for ctrl, rel_path, size, sha256 in sorted(
        kept_entries, key=lambda x: (x[0]["Package"], x[0]["Version"])
    ):
        raw_pkg = ctrl["Package"]
        pkg = html.escape(raw_pkg)
        ver = html.escape(ctrl["Version"])
        arch = html.escape(ctrl["Architecture"])
        href = html.escape(rel_path)
        size_mib = (
            f"{size / (1024 * 1024):.2f} MiB"
            if size >= 1024 * 1024
            else f"{size / 1024:.1f} KiB"
        )
        row_html = (
            f"<tr><td><code>{pkg}</code></td><td><code>{ver}</code></td>"
            f"<td>{arch}</td><td>{size_mib}</td>"
            f'<td><a href="{href}">{html.escape(pathlib.Path(rel_path).name)}</a></td>'
            f'<td class="sha256"><code>{sha256}</code></td></tr>'
        )
        m_meta = _META_SERIES_RE.match(raw_pkg)
        if m_meta and not m_meta.group(3):
            kernel_series_found.append(m_meta.group(2))
        if raw_pkg.startswith("linux-headers"):
            headers_count += 1
        if raw_pkg.startswith("linux-firmware-") and raw_pkg != "linux-firmware-legacy":
            fw_sub_rows.append(row_html)
        else:
            main_rows.append(row_html)

    series_summary = " / ".join(sorted(set(kernel_series_found))) or "5.15 / 6.8 / 7.0"
    total_pkg_count = len(kept_entries)

    keyring_name = "dont-stop-me-now-archive-keyring.gpg"

    def _apt_block(
        url: str,
        verify_sha256: str | None = None,
        use_signed_by: bool = False,
    ) -> tuple[str, str]:
        if has_gpg and use_signed_by:
            keyring_path = f"/etc/apt/keyrings/{keyring_name}"
            src = f"deb [signed-by={keyring_path}] {url} {suite} {component}"
        elif has_gpg:
            keyring_path = f"/etc/apt/trusted.gpg.d/{keyring_name}"
            src = f"deb {url} {suite} {component}"
        else:
            keyring_path = ""
            src = f"deb [trusted=yes] {url} {suite} {component}"

        if has_gpg:
            fetch_cmd = (
                f'  curl -fsSL -o "$TEMP_KEYRING" {url}/key.gpg && \\\n'
                if url.startswith("https://")
                else f'  wget -qO "$TEMP_KEYRING" {url}/key.gpg && \\\n'
            )
            prep_dir = "  install -d -m 0755 /etc/apt/keyrings && \\\n" if use_signed_by else ""
            if verify_sha256:
                key_block = (
                    "(\n"
                    f'  KEY_SHA256="{verify_sha256}"\n'
                    f'  KEY_PATH="{keyring_path}"\n'
                    '  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {\n'
                    "    TEMP_KEYRING=$(mktemp) && \\\n"
                    f"  {fetch_cmd}"
                    '    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \\\n'
                    f"{'  ' + prep_dir if prep_dir else ''}"
                    '    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"\n'
                    '    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]\n'
                    "  }\n"
                    ") && \\\n"
                )
            else:
                direct_fetch = (
                    f'curl -fsSL -o "{keyring_path}" {url}/key.gpg\n'
                    if url.startswith("https://")
                    else f'wget -qO "{keyring_path}" {url}/key.gpg\n'
                )
                key_block = (
                    ("install -d -m 0755 /etc/apt/keyrings && " if use_signed_by else "")
                    + direct_fetch
                )
            cmd = (
                f"{key_block}"
                f'echo "{src}" \\\n'
                f"  > /etc/apt/sources.list.d/{apt_cfg.origin}.list && \\\n"
                "apt-get update && \\\n"
                "apt-get install linux-image-legacy-6.8\n"
                "# Or 7.0 / 5.15 (append -full for extra/GPU modules)\n"
                "# Optional: apt-get install linux-headers-legacy-6.8   # static build tools\n"
                "# Optional: apt-get install linux-firmware-legacy      # replaces distro firmware"
            )
        else:
            cmd = (
                f'echo "{src}" > /etc/apt/sources.list.d/{apt_cfg.origin}.list\n'
                "apt-get update\n"
                "apt-get install linux-image-legacy-6.8     # or 7.0 / 5.15 (-full for extra/GPU)\n"
                "# Optional: apt-get install linux-headers-legacy-6.8   # static build tools\n"
                "# Optional: apt-get install linux-firmware-legacy      # replaces distro firmware"
            )
        return src, cmd

    key_gpg_sha = key_meta.get("key_gpg_sha256") if key_meta else None
    if base_url.startswith(("http://", "https://")):
        host_part = base_url.split("://", 1)[1]
        http_url = f"http://{host_part}"
        https_url = f"https://{host_part}"
        http_src, http_cmd = _apt_block(http_url, verify_sha256=key_gpg_sha, use_signed_by=False)
        https_src, https_cmd = _apt_block(https_url, verify_sha256=key_gpg_sha, use_signed_by=True)
        apt_config_html = (
            "<h3>Option 1 — Plain HTTP (Debian 7, Ubuntu 12.04, outdated CA stores)</h3>\n"
            "<p>Use plain HTTP when your system's current CA bundle or legacy GnuTLS cannot verify modern HTTPS endpoints yet. "
            "Package authenticity is still verified by the RSA-4096 GPG signature and pinned SHA-256 key checksum "
            f'(verify the checksum independently against <a href="{html.escape(apt_cfg.homepage, quote=True)}">GitHub over HTTPS</a> if downloading the key over HTTP).</p>\n'
            f"<pre>{html.escape(http_cmd)}</pre>\n"
            "<h3>Option 2 — HTTPS with <code>signed-by</code> (Debian 9+, Ubuntu 16.04+)</h3>\n"
            "<p>Use HTTPS with scoped keyring verification on systems that already support TLS 1.2+ and <code>signed-by=</code>:</p>\n"
            f"<pre>{html.escape(https_cmd)}</pre>\n"
        )
        source_lines_html = (
            f"<p>Source lines: <code>{html.escape(http_src)}</code> · "
            f"<code>{html.escape(https_src)}</code></p>\n"
        )
    else:
        source_entry, apt_snippet = _apt_block(base_url)
        apt_config_html = f"<pre>{html.escape(apt_snippet)}</pre>\n"
        source_lines_html = f"<p>Source line: <code>{html.escape(source_entry)}</code></p>\n"

    if has_gpg:
        meta_lines: list[str] = []
        if key_meta:
            if key_meta.get("fingerprint"):
                fp = key_meta["fingerprint"]
                formatted_fp = " ".join(fp[i : i + 4] for i in range(0, len(fp), 4))
                meta_lines.append(f"OpenPGP Fingerprint: <code>{html.escape(formatted_fp)}</code>")
            if key_meta.get("key_gpg_sha256"):
                meta_lines.append(
                    f'SHA-256 (<code>key.gpg</code>): <code>{html.escape(key_meta["key_gpg_sha256"])}</code>'
                )
            if key_meta.get("key_asc_sha256"):
                meta_lines.append(
                    f'SHA-256 (<code>key.asc</code>): <code>{html.escape(key_meta["key_asc_sha256"])}</code>'
                )
        meta_html = f"<p>{'<br>'.join(meta_lines)}</p>\n" if meta_lines else ""
        key_links_html = (
            f"{source_lines_html}"
            '<p>Public keys: <a href="key.asc"><code>key.asc</code></a> (ASCII-armored) · '
            '<a href="key.gpg"><code>key.gpg</code></a> '
            '(binary keyring for <code>/etc/apt/keyrings/</code> or <code>/etc/apt/trusted.gpg.d/</code>)</p>\n'
            f"{meta_html}"
        )
    else:
        key_links_html = source_lines_html

    homepage = html.escape(apt_cfg.homepage, quote=True)
    author = html.escape(apt_cfg.author)
    author_url = html.escape(apt_cfg.author_url, quote=True)
    author_html = f'<a href="{author_url}">{author}</a>' if apt_cfg.author_url else author
    now_utc_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    year = datetime.datetime.now(datetime.timezone.utc).year
    footer_html = (
        "<hr>\n"
        "<footer><p>"
        'More projects: <a href="https://dont-stop-me-now.com/">dont-stop-me-now.com</a> · '
        + (f'Project: <a href="{homepage}">{homepage}</a> · ' if apt_cfg.homepage else "")
        + f"&copy; {year} {author_html}. Packaging tools: MIT License.</p>\n"
        "<p>Kernel binaries are unmodified upstream Ubuntu kernels (GPL-2.0, with the Linux "
        "syscall note); the exact upstream source version is recorded in each package's "
        '<code>changelog.Debian.gz</code>, and sources are available from '
        '<a href="https://launchpad.net/ubuntu/+source/linux">Ubuntu Launchpad</a>. '
        "This is an unofficial repackaging and is not affiliated with or endorsed by "
        "Canonical or Ubuntu. Provided as-is at your own risk — keep your stock kernel for GRUB rollback.</p></footer>\n"
    )
    gh_pages_url = f"{homepage}/tree/gh-pages" if apt_cfg.homepage else ""
    header_link_html = (
        f'<p><a href="{homepage}">Source code &amp; documentation on GitHub</a> · '
        f'Packages hosted on <a href="{gh_pages_url}">GitHub Pages (<code>gh-pages</code>)</a> via Cloudflare</p>\n'
        if apt_cfg.homepage
        else ""
    )

    meta_desc = html.escape(
        f"Original Ubuntu LTS kernels ({series_summary}) repackaged for legacy Debian 7-11, "
        "Ubuntu 12.04-20.04, and Linux Mint. Current kernel security and bug fixes, drivers, "
        "headers, firmware and CVE tracking via signed APT — no compilation, no glibc or OS upgrade.",
        quote=True,
    )
    meta_keywords = html.escape(
        "Debian 7 Wheezy kernel, Debian 8 Jessie, Debian 9 Stretch, Debian 10 Buster, "
        "Debian 11 Bullseye, Ubuntu 12.04 Precise, Ubuntu 14.04 Trusty, Ubuntu 16.04 Xenial, "
        "Ubuntu 18.04 Bionic, Ubuntu 20.04 Focal, Linux Mint, LTS kernel 5.15, LTS kernel 6.8, "
        "LTS kernel 7.0, kernel upgrade without glibc upgrade, EOL Debian kernel security updates, "
        "repacked deb, linux-headers, linux-firmware, APT repository",
        quote=True,
    )
    page_title = f"{title} — Linux Kernel Security Updates for Legacy Debian, Ubuntu &amp; Mint"
    https_canonical_base = (
        f"https://{base_url.split('://', 1)[1]}"
        if base_url.startswith("http://")
        else base_url
    )
    canonical_url = html.escape(f"{https_canonical_base}/" if https_canonical_base else "", quote=True)
    canonical_html = f'<link rel="canonical" href="{canonical_url}">\n' if canonical_url else ""
    og_url_html = f'<meta property="og:url" content="{canonical_url}">\n' if canonical_url else ""

    verify_url = f"{homepage}/blob/main/verify_upstream.py" if apt_cfg.homepage else ""
    raw_verify_url = (
        homepage.replace("https://github.com/", "https://raw.githubusercontent.com/")
        + "/main/verify_upstream.py"
        if apt_cfg.homepage.startswith("https://github.com/")
        else ""
    )
    verify_html = ""
    if verify_url and raw_verify_url:
        verify_cmd = (
            f"curl -fsSLO {raw_verify_url}\n"
            "python3.14 verify_upstream.py --target 6.8-lts   # or 5.15-lts / 7.0-lts"
        )
        verify_html = (
            "<h2>Security Updates, CVE Tracking &amp; Upstream Verification</h2>\n"
            "<p>This repository tracks Canonical's official Ubuntu LTS security updates automatically "
            "(checked hourly) to bring kernel CVE fixes to legacy hosts as quickly as possible. "
            'Explore the <a href="security/"><strong>Linux Kernel CVE &amp; Security Tracker</strong></a> '
            '(<a href="security.csv">CSV</a>) for per-CVE status across 5.15 LTS, 6.8 LTS, and 7.0 LTS, or browse '
            "Ubuntu's official trackers: "
            '<a href="https://ubuntu.com/security/notices?package=linux">Ubuntu Security Notices (USN)</a> · '
            '<a href="https://ubuntu.com/security/cves?package=linux">Ubuntu CVE Tracker</a> · '
            '<a href="https://launchpad.net/ubuntu/+source/linux/+changelog">Ubuntu Linux Changelog</a>.</p>\n'
            "<p>Preserves Canonical's original kernel and module signatures (<code>vmlinuz</code> UEFI Secure Boot "
            "signature and embedded SHA-512 signatures on every <code>.ko</code> module), allowing Secure Boot "
            "on systems with a compatible trusted boot chain — so no kernel or module binary can be silently altered. You can "
            "independently verify all SHA-256 file hashes against signed packages from "
            '<a href="http://security.ubuntu.com/ubuntu/dists/"><code>security.ubuntu.com</code></a> '
            'and <a href="https://launchpad.net/ubuntu/+source/linux">Ubuntu Launchpad</a> using '
            f'<a href="{verify_url}"><code>verify_upstream.py</code></a>:</p>\n'
            f"<pre>{html.escape(verify_cmd)}</pre>\n"
        )

    fw_details_html = (
        f'<details class="fw-details"><summary>Show all {len(fw_sub_rows)} firmware subpackages '
        "(installed automatically by <code>linux-firmware-legacy</code>)</summary>\n"
        '<div class="table-wrap"><table><thead><tr><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>File</th><th>SHA-256</th></tr></thead>\n'
        f"<tbody>{''.join(fw_sub_rows)}</tbody></table></div></details>\n"
        if fw_sub_rows
        else ""
    )

    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        '<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">\n'
        '<meta http-equiv="Pragma" content="no-cache">\n'
        '<meta http-equiv="Expires" content="0">\n'
        '<meta name="robots" content="index, follow">\n'
        f'<meta name="author" content="{html.escape(apt_cfg.author, quote=True)}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="theme-color" content="#0f172a" media="(prefers-color-scheme: dark)">\n'
        '<meta name="theme-color" content="#f8fafc" media="(prefers-color-scheme: light)">\n'
        '<link rel="icon" type="image/svg+xml" href="favicon.svg">\n'
        f"<title>{page_title}</title>\n"
        f'<meta name="description" content="{meta_desc}">\n'
        f'<meta name="keywords" content="{meta_keywords}">\n'
        f"{canonical_html}"
        '<meta property="og:type" content="website">\n'
        f'<meta property="og:site_name" content="{title}">\n'
        f'<meta property="og:title" content="{page_title}">\n'
        f'<meta property="og:description" content="{meta_desc}">\n'
        f"{og_url_html}"
        '<meta name="twitter:card" content="summary">\n'
        f'<meta name="twitter:title" content="{page_title}">\n'
        f'<meta name="twitter:description" content="{meta_desc}">\n'
        "<style>\n"
        ":root{--bg:#ffffff;--fg:#1e293b;--muted:#475569;--card:#f8fafc;--border:#e2e8f0;--code-bg:#f1f5f9;--link:#0369a1}\n"
        "@media (prefers-color-scheme:dark){:root{--bg:#0f172a;--fg:#e2e8f0;--muted:#94a3b8;--card:#1e293b;--border:#334155;--code-bg:#0b1120;--link:#38bdf8}}\n"
        "*{box-sizing:border-box}\n"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1120px;margin:2rem auto;padding:0 1rem;line-height:1.55;background:var(--bg);color:var(--fg)}\n"
        "a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}\n"
        "h1{margin-bottom:.25rem;font-size:1.9rem}h2{margin-top:2rem;border-bottom:1px solid var(--border);padding-bottom:.35rem}\n"
        ".subtitle{margin:0 0 1rem;color:var(--muted);font-size:1.05rem;font-weight:500}\n"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.85rem;margin:1.25rem 0 1.5rem}\n"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.85rem 1rem}\n"
        ".card h3{margin:0 0 .3rem;font-size:1rem}.card p{margin:0;color:var(--muted);font-size:.9rem}\n"
        "pre,code{background:var(--code-bg);padding:2px 5px;border-radius:4px;font-size:.88em;border:1px solid var(--border)}\n"
        "pre{padding:12px;overflow:auto}pre code{border:none;padding:0}\n"
        ".table-wrap{overflow-x:auto;margin-top:.85rem}\n"
        "table{border-collapse:collapse;width:100%}\n"
        "th,td{border:1px solid var(--border);padding:6px 8px;text-align:left;vertical-align:top}\n"
        "th{background:var(--card);white-space:nowrap}\n"
        ".sha256 code{word-break:break-all;font-size:.8em}\n"
        ".fw-details{margin-top:1rem;background:var(--card);border:1px solid var(--border);border-radius:6px;padding:.6rem .9rem}\n"
        ".fw-details summary{cursor:pointer;font-weight:600}\n"
        "footer{font-size:.9rem;color:var(--muted);margin-top:1.75rem}\n"
        "hr{border:0;border-top:1px solid var(--border);margin:2rem 0 1rem}\n"
        "</style></head>\n"
        f"<body><h1>{title}</h1>\n"
        '<p class="subtitle">Old Linux. New kernels. Sleep well.</p>\n'
        "<p><strong>Keep your existing Linux system while receiving current kernel security fixes and bug fixes — without upgrading <code>glibc</code> or the underlying distribution.</strong></p>\n"
        "<p>Legacy Debian (7–11), Ubuntu (12.04–20.04), and Linux Mint systems often remain in service long after their stock kernels stop receiving security updates. "
        "Modern upstream kernel packages, however, are not designed for older package managers, system libraries, and userspace environments.</p>\n"
        f"<p><strong>Repacked LTS Kernels</strong> bridges this gap by repackaging <strong>original, unmodified Ubuntu LTS kernel binaries ({html.escape(series_summary)})</strong> "
        "into legacy-compatible Debian packages. Kernel and module binaries are verified byte-for-byte against upstream rather than rebuilt from source. "
        "No compilation. No dependency hell. Just APT (plain <code>http://</code> and <code>https://</code> with RSA-4096 GPG signing).</p>\n"
        f"{header_link_html}"
        '<div class="cards">\n'
        f'<div class="card"><h3><a href="#security">Kernel Security &amp; Bug Fixes</a></h3><p>Continuous upstream Ubuntu LTS kernel updates (<code>{html.escape(series_summary)}</code>) and per-CVE tracking.</p></div>\n'
        '<div class="card"><h3><a href="#security">Original Ubuntu Binaries</a></h3><p>Repackaged, not recompiled. Byte-for-byte SHA-256 verification against Canonical upstream.</p></div>\n'
        '<div class="card"><h3><a href="#apt-config">Legacy Compatibility</a></h3><p>Keep your existing <code>glibc</code>, userspace, and distribution (Debian 7–11, Ubuntu 12.04–20.04, Mint).</p></div>\n'
        f'<div class="card"><h3><a href="#packages">Complete Kernel Stack</a></h3><p>Core/extra/GPU drivers, static-tool headers ({headers_count} packages), and uncompressed firmware ({len(fw_sub_rows)} subpackages) — {total_pkg_count} packages.</p></div>\n'
        "</div>\n"
        "<h2>Why Repack Instead of Official Packages or Rebuilding?</h2>\n"
        '<div class="table-wrap"><table><thead><tr><th>Aspect</th><th>Official Modern Packages</th><th>Repacked LTS Kernels</th></tr></thead><tbody>\n'
        "<tr><td>Original Ubuntu binaries</td><td>Yes</td><td>Yes (unmodified)</td></tr>\n"
        "<tr><td>Security &amp; bug fixes</td><td>Yes</td><td>Yes, from upstream</td></tr>\n"
        "<tr><td>Older <code>dpkg</code> / <code>apt</code> compatibility</td><td>Not guaranteed</td><td>Primary goal</td></tr>\n"
        "<tr><td><code>glibc</code> upgrade</td><td>May be required</td><td>Not required</td></tr>\n"
        "<tr><td>Package &amp; module format</td><td><code>zstd</code> / compressed <code>.ko</code></td><td>Legacy <code>xz</code>/<code>gz</code>, uncompressed <code>.ko</code></td></tr>\n"
        "<tr><td>CVE tracking</td><td>Upstream</td><td>Built-in <a href=\"security/\">CVE Tracker</a></td></tr>\n"
        "<tr><td>Custom kernel recompilation</td><td>—</td><td>No (byte-for-byte verified)</td></tr>\n"
        "</tbody></table></div>\n"
        '<h2 id="apt-config">APT Configuration</h2>\n'
        f"{apt_config_html}"
        f"{key_links_html}"
        '<h2 id="packages">Published Packages</h2>\n'
        f"<p>Repository updated: <code>{now_utc_str}</code> ({total_pkg_count} packages)</p>\n"
        '<div class="table-wrap"><table><thead><tr><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>File</th><th>SHA-256</th></tr></thead>\n'
        f"<tbody>{''.join(main_rows)}</tbody></table></div>\n"
        f"{fw_details_html}"
        "<h2>Which Kernel Should I Choose?</h2>\n"
        "<ul>\n"
        "<li><strong><code>7.0 LTS</code> (<code>linux-image-legacy-7.0</code> — Ubuntu 26.04, supported until 2031):</strong> Newest LTS baseline with the latest filesystem/ext4, networking, <code>io_uring</code>, eBPF, and hardware fixes. Ideal for Debian 10–11 and Ubuntu 18.04/20.04 (also works on older releases if firmware/userspace fits).</li>\n"
        "<li><strong><code>6.8 LTS</code> (<code>linux-image-legacy-6.8</code> — Ubuntu 24.04, supported until 2029):</strong> Proven balanced default across legacy Debian 7–11 and Ubuntu 12.04–20.04 with EEVDF scheduler and Multi-Gen LRU. Boot and check <code>dmesg</code>, storage, network, and key services.</li>\n"
        "<li><strong>Fallback to <code>5.15 LTS</code> (<code>linux-image-legacy-5.15</code> — Ubuntu 22.04):</strong> If <code>7.0</code> or <code>6.8</code> hits an issue with legacy hardware, proprietary drivers, or old user-space assumptions in <code>dmesg</code>, switch to the conservative <code>5.15 LTS</code> baseline — or reboot back into your stock distro kernel via GRUB at any time.</li>\n"
        "<li><strong>Minimal vs. Full Driver Set (<code>-full</code>):</strong> The standard metapackage (<code>linux-image-legacy-7.0</code> / <code>6.8</code> / <code>5.15</code>) is sufficient for most VMs and servers. Choose <code>-full</code> (<code>linux-image-legacy-7.0-full</code> / <code>6.8-full</code> / <code>5.15-full</code>) if you need additional GPU, Wi-Fi, audio, media, storage, or other hardware drivers (<code>linux-modules-extra</code> / <code>linux-modules-gpu</code>), with automatic tracking across kernel ABI updates.</li>\n"
        "<li><strong>Optional Headers &amp; Firmware:</strong> Install <code>linux-headers-legacy-{5.15,6.8,7.0}</code> for out-of-tree module builds (host tools are statically linked; a compatible target <code>gcc</code> is still required). Install <code>linux-firmware-legacy</code> for uncompressed Resolute + Jammy obsolete blobs (optional; replaces distro <code>linux-firmware</code> / <code>firmware-*</code> packages).</li>\n"
        "</ul>\n"
        "<h2>What Can a Modern Kernel Bring to an Old Linux System?</h2>\n"
        "<ul>\n"
        "<li><strong>Networking:</strong> WireGuard VPN, TCP BBR, <code>nftables</code>, modern network drivers.</li>\n"
        "<li><strong>Containers:</strong> OverlayFS, cgroups v2, modern namespaces, and <code>seccomp</code> capabilities.</li>\n"
        "<li><strong>Storage:</strong> NVMe, modern Btrfs and XFS improvements, <code>io_uring</code>.</li>\n"
        "<li><strong>Hardware &amp; Virtualization:</strong> Newer CPUs, USB controllers, Ethernet/Wi-Fi adapters, GPUs, and modern KVM/VirtIO improvements.</li>\n"
        "<li><strong>Security &amp; Performance:</strong> Upstream Ubuntu kernel CVE fixes, newer kernel exploit mitigations, and years of scheduler, memory, and I/O improvements — all without replacing <code>glibc</code> or your distribution.</li>\n"
        "</ul>\n"
        "<p><em>Note: Some capabilities require compatible user-space tools (e.g. <code>wireguard-tools</code>, "
        "<code>iproute2</code>, <code>btrfs-progs</code>), firmware, or extra modules. Kernel upgrades do not "
        "resolve vulnerabilities in existing user-space packages.</em></p>\n"
        '<div id="security">'
        f"{verify_html}"
        "</div>\n"
        f"{footer_html}"
        "</body></html>\n"
    )


def _render_discovery_files(
    apt_cfg: AptConfig,
    kept_entries: list[tuple[dict[str, str], str, int, str]],
    key_meta: dict[str, str] | None = None,
) -> tuple[str, str, str]:
    """Render ``(llms_txt, robots_txt, sitemap_xml)`` from live repository metadata."""
    base_url = apt_cfg.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    http_url = f"http://{host_part}" if host_part else base_url
    https_url = f"https://{host_part}" if host_part else base_url
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    pkg_lines = []
    for ctrl, rel_path, size, sha256 in sorted(
        kept_entries, key=lambda x: (x[0]["Package"], x[0]["Version"])
    ):
        pkg_lines.append(
            f"- {ctrl['Package']} ({ctrl['Version']}, {ctrl['Architecture']}, {size} bytes): "
            f"{https_url}/{rel_path} | sha256={sha256}"
        )

    fp = key_meta.get("fingerprint", "") if key_meta else ""
    key_gpg_sha = key_meta.get("key_gpg_sha256", "") if key_meta else ""
    llms_lines = [
        f"# {apt_cfg.label}",
        "",
        "> Old Linux. New kernels. Sleep well.",
        "> Original, unmodified Ubuntu LTS Linux kernels (5.15, 6.8, and 7.0) repackaged for legacy amd64 Debian (7-11),",
        "> Ubuntu (12.04-20.04), and Linux Mint systems — continuous kernel security and bug fixes without upgrading glibc or your OS.",
        "",
        "## Key Facts",
        "- Kernel series: Linux 5.15 LTS, 6.8 LTS, and 7.0 LTS (unmodified Canonical Ubuntu kernel binaries).",
        "- Architecture: amd64 (x86_64) for kernels/headers; all for base headers and firmware.",
        "- Package format: control.tar.gz + data.tar.xz (dpkg >= 1.15.6), uncompressed .ko modules and uncompressed /lib/firmware/.",
        "- No glibc or userland upgrade required; stock distro kernel is preserved for GRUB rollback.",
        "- Kernel metapackages: linux-image-legacy-7.0, linux-image-legacy-6.8, linux-image-legacy-5.15 (VM/server); "
        "linux-image-legacy-7.0-full, linux-image-legacy-6.8-full, linux-image-legacy-5.15-full (bare metal with extra/GPU modules).",
        "- Optional headers metapackages (statically linked host build tools): linux-headers-legacy-7.0, linux-headers-legacy-6.8, linux-headers-legacy-5.15.",
        "- Optional firmware metapackage (Resolute + Jammy obsolete blobs, replaces distro firmware): linux-firmware-legacy.",
        f"- Plain HTTP endpoint (for Debian 7 / Ubuntu 12.04 legacy GnuTLS & TLS-filtered networks): {http_url}/",
        f"- HTTPS endpoint: {https_url}/",
        f"- Source code & documentation: {apt_cfg.homepage}",
        f"- Machine-readable release manifest (JSON): {https_url}/releases.json",
        f"- CVE & Security Tracker (5.15 / 6.8 / 7.0 LTS): {https_url}/security/ (CSV: {https_url}/security.csv)",
        f"- Byte-for-byte upstream verifier: {apt_cfg.homepage}/blob/main/verify_upstream.py",
        *(
            [f"- OpenPGP RSA-4096 fingerprint: {fp}", f"- key.gpg SHA-256: {key_gpg_sha}"]
            if fp or key_gpg_sha
            else []
        ),
        f"- Last repository build: {now_iso}",
        "",
        "## Installation (APT)",
        *(
            [
                f"wget -qO /tmp/{apt_cfg.origin}.gpg {http_url}/key.gpg",
                f'echo "{key_gpg_sha}  /tmp/{apt_cfg.origin}.gpg" | sha256sum -c -',
                f"install -m 644 /tmp/{apt_cfg.origin}.gpg /etc/apt/trusted.gpg.d/{apt_cfg.origin}.gpg",
            ]
            if key_gpg_sha
            else [f"wget -qO /etc/apt/trusted.gpg.d/{apt_cfg.origin}.gpg {http_url}/key.gpg"]
        ),
        f'echo "deb {http_url} {apt_cfg.suite} {apt_cfg.component}" > /etc/apt/sources.list.d/{apt_cfg.origin}.list',
        "apt-get update && apt-get install linux-image-legacy-6.8",
        "",
        "## Published Packages",
        *pkg_lines,
        "",
    ]
    robots_txt = (
        "User-agent: *\n"
        "Content-Signal: ai-train=no, search=yes, ai-input=yes\n"
        "Allow: /\n"
        f"Sitemap: {https_url}/sitemap.xml\n"
    )
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{html.escape(https_url)}/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/security/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/llms.txt</loc><lastmod>{now_iso}</lastmod></url>\n"
        "</urlset>\n"
    )
    return "\n".join(llms_lines), robots_txt, sitemap_xml


def _render_releases_json(
    apt_cfg: AptConfig,
    kept_entries: list[tuple[dict[str, str], str, int, str]],
    key_meta: dict[str, str] | None = None,
) -> str:
    """Render machine-readable ``releases.json`` manifest for monitoring and AI agents."""
    base_url = apt_cfg.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    https_url = f"https://{host_part}" if host_part else base_url
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    series_map: dict[str, dict[str, object]] = {}
    for ctrl, rel_path, size, sha256 in sorted(
        kept_entries, key=lambda x: (x[0]["Package"], x[0]["Version"])
    ):
        pkg_name = ctrl["Package"]
        ver = ctrl["Version"]
        _role, series, _arch = _retention_key(pkg_name, ctrl["Architecture"])
        if series == "ungrouped":
            continue
        sec = series_map.setdefault(
            series,
            {
                "series": series,
                "abi": None,
                "repacked_version": ver,
                "upstream_version": ver.split("+", 1)[0],
                "meta_package": f"linux-image-legacy-{series}",
                "full_meta_package": f"linux-image-legacy-{series}-full",
                "packages": [],
            },
        )
        m_abi = re.match(r"^linux-image-(\d+\.\d+\.\d+-\d+-\S+)-legacy$", pkg_name)
        if m_abi:
            sec["abi"] = m_abi.group(1)
        cast_pkgs = sec["packages"]
        assert isinstance(cast_pkgs, list)
        cast_pkgs.append(
            {
                "package": pkg_name,
                "version": ver,
                "architecture": ctrl["Architecture"],
                "size": size,
                "sha256": sha256,
                "filename": rel_path,
                "url": f"{https_url}/{rel_path}" if https_url else rel_path,
            }
        )

    payload = {
        "schema_version": 1,
        "generated_at": now_iso,
        "generator": {
            "deb_utils": DEB_UTILS_VERSION,
            "apt_repo": __version__,
        },
        "apt_suite": apt_cfg.suite,
        "apt_component": apt_cfg.component,
        "https_url": https_url,
        "openpgp_fingerprint": (key_meta or {}).get("fingerprint", ""),
        "key_gpg_sha256": (key_meta or {}).get("key_gpg_sha256", ""),
        "series": sorted(series_map.values(), key=lambda s: str(s["series"])),
    }
    return json.dumps(payload, indent=2) + "\n"


def _sign_release(
    suite_dir: pathlib.Path,
    output_dir: pathlib.Path,
    gpg_key_id: str,
    gpg_passphrase: str | None = None,
) -> dict[str, str]:
    """Create ``Release.gpg``, ``InRelease``, ``key.asc``, and binary ``key.gpg``."""
    release_file = suite_dir / "Release"
    release_gpg = suite_dir / "Release.gpg"
    in_release = suite_dir / "InRelease"
    key_asc = output_dir / "key.asc"
    key_gpg = output_dir / "key.gpg"

    auth_args = ["--pinentry-mode", "loopback", "--passphrase-fd", "0"] if gpg_passphrase else []
    stdin_bytes = f"{gpg_passphrase}\n".encode("utf-8") if gpg_passphrase else None

    sign_cmds = [
        (["gpg", "--batch", "--yes", *auth_args, "--digest-algo", "SHA256", "--armor", "-u", gpg_key_id, "-o", str(release_gpg), "--detach-sign", str(release_file)], stdin_bytes),
        (["gpg", "--batch", "--yes", *auth_args, "--digest-algo", "SHA256", "-u", gpg_key_id, "-o", str(in_release), "--clearsign", str(release_file)], stdin_bytes),
        (["gpg", "--batch", "--yes", "--armor", "-o", str(key_asc), "--export", gpg_key_id], None),
        (["gpg", "--batch", "--yes", "-o", str(key_gpg), "--export", gpg_key_id], None),
    ]
    for args, payload in sign_cmds:
        proc = subprocess.run(args, input=payload, capture_output=True, check=False)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RepackError(f"GPG command failed ({' '.join(args)}): {err}")

    meta: dict[str, str] = {}
    fp_proc = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--fingerprint", gpg_key_id],
        capture_output=True,
        check=False,
    )
    if fp_proc.returncode == 0:
        for line in fp_proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if parts[0] == "fpr" and len(parts) > 9 and parts[9]:
                meta["fingerprint"] = parts[9]
                break
    if "fingerprint" not in meta and len(gpg_key_id) == 40:
        meta["fingerprint"] = gpg_key_id.upper()
    if key_gpg.is_file():
        meta["key_gpg_sha256"] = hashlib.sha256(key_gpg.read_bytes()).hexdigest()
    if key_asc.is_file():
        meta["key_asc_sha256"] = hashlib.sha256(key_asc.read_bytes()).hexdigest()
    return meta


# ---------------------------------------------------------------------------
# Repository Builder & CLI Entrypoint
# ---------------------------------------------------------------------------


def build_apt_repository(
    input_dirs: list[pathlib.Path],
    output_dir: pathlib.Path,
    apt_cfg: AptConfig,
    gpg_key_id: str | None = None,
    gpg_passphrase: str | None = None,
) -> pathlib.Path:
    """Build a complete classic APT repository tree under ``output_dir``.

    Builds inside a sibling staging directory before replacing ``output_dir`` so
    errors never leave a half-written repository or clobber source inputs.
    """
    _validate_output_dir(output_dir, input_dirs)

    deb_files: list[pathlib.Path] = []
    for src_dir in input_dirs:
        if not src_dir.exists():
            continue
        deb_files.extend(sorted(p for p in src_dir.rglob("*.deb") if p.is_file()))

    if not deb_files:
        raise RepackError("No .deb packages found to index into APT repository.")

    # Group packages into atomic (series, arch) -> version -> role -> (ctrl, deb) sets
    # so retention never mixes an image from one ABI with modules from another, and
    # reject any (Package, Version, Architecture) collision with differing SHA-256.
    series_map: dict[tuple[str, str], dict[str, dict[str, tuple[dict[str, str], pathlib.Path]]]] = {}
    headers_map: dict[tuple[str, str], dict[str, dict[str, tuple[dict[str, str], pathlib.Path]]]] = {}
    ungrouped: dict[tuple[str, str], dict[tuple[str, str], tuple[dict[str, str], pathlib.Path]]] = {}
    seen_pva_sha: dict[tuple[str, str, str], str] = {}
    for deb in deb_files:
        ctrl = read_deb_control(deb)
        pkg = ctrl.get("Package")
        ver = ctrl.get("Version")
        arch = ctrl.get("Architecture")
        if not (pkg and ver and arch):
            raise RepackError(f"Invalid control metadata in {deb}")
        deb_sha = hashlib.sha256(deb.read_bytes()).hexdigest()
        pva = (pkg, ver, arch)
        if pva in seen_pva_sha:
            if seen_pva_sha[pva] != deb_sha:
                raise RepackError(
                    f"Conflicting SHA-256 for {pkg}_{ver}_{arch}: "
                    f"{seen_pva_sha[pva]} vs {deb_sha} ({deb})"
                )
            continue
        seen_pva_sha[pva] = deb_sha
        role, series, key_arch = _retention_key(pkg, arch)
        if series and role in ("linux-headers-base", "linux-headers-generic", "linux-headers-legacy"):
            by_ver = headers_map.setdefault((series, key_arch), {})
            by_ver.setdefault(ver, {})[role] = (ctrl, deb)
        elif series:
            by_ver = series_map.setdefault((series, key_arch), {})
            by_ver.setdefault(ver, {})[role] = (ctrl, deb)
        else:
            ungrouped.setdefault((role, key_arch), {})[(ver, pkg)] = (ctrl, deb)

    selected: list[tuple[dict[str, str], pathlib.Path]] = []
    for (series, key_arch), by_ver in sorted(series_map.items()):
        complete_vers: list[str] = []
        for ver in sorted(by_ver.keys(), key=_VersionKey, reverse=True):
            roles = by_ver[ver]
            required_roles = {"linux-image", "linux-modules", "linux-image-legacy"}
            if not required_roles.issubset(roles.keys()):
                LOG.warning(
                    "Skipping incomplete kernel set for %s/%s version %s (roles=%s)",
                    series,
                    key_arch,
                    ver,
                    sorted(roles.keys()),
                )
                continue
            img_ctrl = roles["linux-image"][0]
            mod_ctrl = roles["linux-modules"][0]
            meta_ctrl = roles["linux-image-legacy"][0]
            img_pkg = img_ctrl["Package"]
            mod_pkg = mod_ctrl["Package"]
            suggests = f"{img_ctrl.get('Suggests', '')} {meta_ctrl.get('Suggests', '')}"
            if "linux-modules-extra-" in suggests and "linux-modules-extra" not in roles:
                LOG.warning(
                    "Skipping kernel set missing suggested modules-extra for %s/%s version %s",
                    series,
                    key_arch,
                    ver,
                )
                continue
            if "linux-modules-gpu-" in suggests and "linux-modules-gpu" not in roles:
                LOG.warning(
                    "Skipping kernel set missing suggested modules-gpu for %s/%s version %s",
                    series,
                    key_arch,
                    ver,
                )
                continue
            if f"{img_pkg} (= {ver})" not in meta_ctrl.get("Depends", "") or f"{mod_pkg} (= {ver})" not in img_ctrl.get("Depends", ""):
                LOG.warning(
                    "Skipping kernel set with broken Depends graph for %s/%s version %s",
                    series,
                    key_arch,
                    ver,
                )
                continue
            if "linux-modules-extra" in roles:
                extra_ctrl = roles["linux-modules-extra"][0]
                if f"{mod_pkg} (= {ver})" not in extra_ctrl.get("Depends", ""):
                    LOG.warning(
                        "Skipping kernel set with broken modules-extra Depends for %s/%s version %s",
                        series,
                        key_arch,
                        ver,
                    )
                    continue
            if "linux-modules-gpu" in roles:
                gpu_ctrl = roles["linux-modules-gpu"][0]
                if f"{mod_pkg} (= {ver})" not in gpu_ctrl.get("Depends", ""):
                    LOG.warning(
                        "Skipping kernel set with broken modules-gpu Depends for %s/%s version %s",
                        series,
                        key_arch,
                        ver,
                    )
                    continue
            if ("linux-modules-extra" in roles or "linux-modules-gpu" in roles) and (
                "linux-image-legacy-full" not in roles
            ):
                LOG.warning(
                    "Skipping kernel set missing -full metapackage for %s/%s version %s",
                    series,
                    key_arch,
                    ver,
                )
                continue
            if "linux-image-legacy-full" in roles:
                full_ctrl = roles["linux-image-legacy-full"][0]
                extra_pkg_name = roles["linux-modules-extra"][0]["Package"] if "linux-modules-extra" in roles else ""
                gpu_pkg_name = roles["linux-modules-gpu"][0]["Package"] if "linux-modules-gpu" in roles else ""
                full_deps = full_ctrl.get("Depends", "")
                if (
                    (not extra_pkg_name and not gpu_pkg_name)
                    or f"{img_pkg} (= {ver})" not in full_deps
                    or (extra_pkg_name and f"{extra_pkg_name} (= {ver})" not in full_deps)
                    or (gpu_pkg_name and f"{gpu_pkg_name} (= {ver})" not in full_deps)
                ):
                    LOG.warning(
                        "Skipping kernel set with broken -full metapackage Depends for %s/%s version %s",
                        series,
                        key_arch,
                        ver,
                    )
                    continue
            complete_vers.append(ver)
        if not complete_vers:
            raise RepackError(
                f"No complete kernel package set found for series {series} ({key_arch})."
            )
        for ver in complete_vers[: apt_cfg.keep_versions]:
            for role in sorted(by_ver[ver].keys()):
                selected.append(by_ver[ver][role])

    for (series, key_arch), by_ver in sorted(headers_map.items()):
        complete_hdr_vers: list[str] = []
        for ver in sorted(by_ver.keys(), key=_VersionKey, reverse=True):
            roles = by_ver[ver]
            req = {"linux-headers-base", "linux-headers-generic", "linux-headers-legacy"}
            if not req.issubset(roles.keys()):
                LOG.warning(
                    "Skipping incomplete headers set for %s/%s version %s (roles=%s)",
                    series,
                    key_arch,
                    ver,
                    sorted(roles.keys()),
                )
                continue
            base_ctrl = roles["linux-headers-base"][0]
            gen_ctrl = roles["linux-headers-generic"][0]
            meta_ctrl = roles["linux-headers-legacy"][0]
            if (
                f"{base_ctrl['Package']} (= {ver})" not in gen_ctrl.get("Depends", "")
                or f"{gen_ctrl['Package']} (= {ver})" not in meta_ctrl.get("Depends", "")
            ):
                LOG.warning(
                    "Skipping headers set with broken Depends graph for %s/%s version %s",
                    series,
                    key_arch,
                    ver,
                )
                continue
            complete_hdr_vers.append(ver)
        for ver in complete_hdr_vers[: apt_cfg.keep_versions]:
            for role in sorted(by_ver[ver].keys()):
                selected.append(by_ver[ver][role])

    # Warn (never block) if latest published image ABI and headers ABI diverge for a series.
    pub_img: dict[tuple[str, str], tuple[str, str]] = {}
    pub_hdr: dict[tuple[str, str], tuple[str, str]] = {}
    for ctrl, _src in selected:
        pkg_name = ctrl.get("Package", "")
        ver = ctrl.get("Version", "")
        arch = ctrl.get("Architecture", "")
        m_img = _ABI_SERIES_RE.match(pkg_name)
        if m_img:
            key = (m_img.group(1), arch)
            if key not in pub_img or _VersionKey(ver) > _VersionKey(pub_img[key][0]):
                pub_img[key] = (ver, pkg_name.removeprefix("linux-image-").removesuffix("-legacy"))
            continue
        m_hdr = _HDR_ABI_SERIES_RE.match(pkg_name)
        if m_hdr:
            key = (m_hdr.group(1), arch)
            if key not in pub_hdr or _VersionKey(ver) > _VersionKey(pub_hdr[key][0]):
                pub_hdr[key] = (ver, pkg_name.removeprefix("linux-headers-").removesuffix("-legacy"))
    for key, (_iver, img_abi) in sorted(pub_img.items()):
        if key in pub_hdr:
            _hver, hdr_abi = pub_hdr[key]
            if img_abi != hdr_abi:
                LOG.warning(
                    "ABI mismatch for %s/%s: published image is %s while published headers is %s",
                    key[0],
                    key[1],
                    img_abi,
                    hdr_abi,
                )

    for _key, versions_map in sorted(ungrouped.items()):
        ordered_keys = sorted(
            versions_map.keys(),
            key=lambda vp: (_VersionKey(vp[0]), vp[1]),
            reverse=True,
        )
        for vp in ordered_keys[: apt_cfg.keep_versions]:
            selected.append(versions_map[vp])

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = output_dir.parent / f".{output_dir.name}.{os.getpid()}.stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    try:
        arches = sorted({ctrl["Architecture"] for ctrl, _ in selected if ctrl["Architecture"] != "all"})
        if not arches:
            arches = ["amd64"]
        by_arch_stanzas: dict[str, list[str]] = {arch: [] for arch in arches}
        kept_entries: list[tuple[dict[str, str], str, int, str]] = []

        for ctrl, src_deb in selected:
            rel_dir = _pool_subdir(ctrl["Package"], apt_cfg.component)
            dest_dir = stage_dir / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest_deb = dest_dir / src_deb.name
            shutil.copy2(src_deb, dest_deb)

            rel_filename = (rel_dir / src_deb.name).as_posix()
            size, md5sum, sha1sum, sha256sum = _hash_file(dest_deb)
            if size > 100 * 1024 * 1024:
                raise RepackError(
                    f"Package {src_deb.name} is {size} bytes (> 100 MiB GitHub file size limit)."
                )
            stanza = _format_packages_stanza(ctrl, rel_filename, size, md5sum, sha1sum, sha256sum)
            if ctrl["Architecture"] == "all":
                for target_arch in arches:
                    by_arch_stanzas[target_arch].append(stanza)
            else:
                by_arch_stanzas[ctrl["Architecture"]].append(stanza)
            kept_entries.append((ctrl, rel_filename, size, sha256sum))

        suite_dir = stage_dir / "dists" / apt_cfg.suite
        suite_dir.mkdir(parents=True, exist_ok=True)
        index_records: list[tuple[str, int, str, str, str]] = []
        # Format Date with explicit "UTC" as expected by older Debian apt versions.
        now_utc_str = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%a, %d %b %Y %H:%M:%S UTC"
        )

        for arch in arches:
            bin_dir = suite_dir / apt_cfg.component / f"binary-{arch}"
            bin_dir.mkdir(parents=True, exist_ok=True)

            packages_path = bin_dir / "Packages"
            packages_bytes = "\n".join(by_arch_stanzas[arch]).encode("utf-8")
            packages_path.write_bytes(packages_bytes)

            packages_gz_path = bin_dir / "Packages.gz"
            packages_gz_path.write_bytes(gzip.compress(packages_bytes, mtime=0))

            packages_xz_path = bin_dir / "Packages.xz"
            packages_xz_path.write_bytes(lzma.compress(packages_bytes, format=lzma.FORMAT_XZ))

            comp_release_path = bin_dir / "Release"
            comp_release_text = (
                f"Archive: {apt_cfg.suite}\n"
                f"Component: {apt_cfg.component}\n"
                f"Origin: {apt_cfg.origin}\n"
                f"Label: {apt_cfg.label}\n"
                f"Architecture: {arch}\n"
            )
            comp_release_path.write_text(comp_release_text, encoding="utf-8")

            for path in (packages_path, packages_gz_path, packages_xz_path, comp_release_path):
                rel = path.relative_to(suite_dir).as_posix()
                sz, md5s, sha1s, sha256s = _hash_file(path)
                index_records.append((rel, sz, md5s, sha1s, sha256s))

        release_lines = [
            f"Origin: {apt_cfg.origin}",
            f"Label: {apt_cfg.label}",
            f"Suite: {apt_cfg.suite}",
            f"Codename: {apt_cfg.suite}",
            f"Date: {now_utc_str}",
            f"Architectures: {' '.join(arches)}",
            f"Components: {apt_cfg.component}",
            f"Description: {apt_cfg.description}",
            "MD5Sum:",
            *(f" {md5s} {sz:16d} {rel}" for rel, sz, md5s, _1, _2 in index_records),
            "SHA1:",
            *(f" {sha1s} {sz:16d} {rel}" for rel, sz, _m, sha1s, _2 in index_records),
            "SHA256:",
            *(f" {sha256s} {sz:16d} {rel}" for rel, sz, _m, _1, sha256s in index_records),
            "",
        ]
        (suite_dir / "Release").write_text("\n".join(release_lines), encoding="utf-8")

        has_gpg = bool(gpg_key_id)
        key_meta: dict[str, str] | None = None
        if gpg_key_id:
            key_meta = _sign_release(suite_dir, stage_dir, gpg_key_id, gpg_passphrase=gpg_passphrase)

        # .nojekyll ensures GitHub Pages serves dotfiles/paths literally without Jekyll processing.
        (stage_dir / ".nojekyll").write_text("", encoding="utf-8")
        (stage_dir / "favicon.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="6" fill="#0f172a"/>'
            '<text x="16" y="22" font-family="monospace" font-size="16" font-weight="bold" '
            'fill="#38bdf8" text-anchor="middle">K</text></svg>\n',
            encoding="utf-8",
        )
        (stage_dir / "index.html").write_text(
            _render_index_html(apt_cfg, kept_entries, has_gpg=has_gpg, key_meta=key_meta),
            encoding="utf-8",
        )
        llms_txt, robots_txt, sitemap_xml = _render_discovery_files(apt_cfg, kept_entries, key_meta=key_meta)
        (stage_dir / "llms.txt").write_text(llms_txt, encoding="utf-8")
        (stage_dir / "robots.txt").write_text(robots_txt, encoding="utf-8")
        (stage_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")
        (stage_dir / "releases.json").write_text(
            _render_releases_json(apt_cfg, kept_entries, key_meta=key_meta),
            encoding="utf-8",
        )

        backup_dir = output_dir.parent / f".{output_dir.name}.{os.getpid()}.old"
        if backup_dir.exists():
            shutil.rmtree(backup_dir)
        had_existing = output_dir.exists()
        if had_existing:
            os.replace(output_dir, backup_dir)
        try:
            os.replace(stage_dir, output_dir)
        except Exception:
            if had_existing and backup_dir.exists() and not output_dir.exists():
                os.replace(backup_dir, output_dir)
            raise
        if had_existing and backup_dir.exists():
            shutil.rmtree(backup_dir)
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    LOG.info(
        "Generated APT repository in %s (%d packages across %s)",
        output_dir,
        len(kept_entries),
        ", ".join(arches),
    )
    return output_dir


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Build a classic Debian/Ubuntu APT repository (pool/ + dists/) from .deb files."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (deb_utils {DEB_UTILS_VERSION})",
    )
    parser.add_argument("--config", type=pathlib.Path, default=None, help="Path to config.toml.")
    parser.add_argument(
        "--input-dir",
        type=pathlib.Path,
        action="append",
        default=None,
        help="Directory containing .deb files (repeatable, e.g. new builds + existing pool).",
    )
    parser.add_argument(
        "--output-dir",
        type=pathlib.Path,
        default=None,
        help="Target directory for the generated APT repository.",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Override APT base URL displayed in generated index.html.",
    )
    parser.add_argument(
        "--gpg-key-id",
        default=os.environ.get("GPG_KEY_ID") or None,
        help="Optional GPG key ID/fingerprint to sign Release.gpg and InRelease.",
    )
    parser.add_argument(
        "--gpg-passphrase-env",
        default="GPG_PASSPHRASE",
        help="Environment variable holding optional GPG passphrase (default: GPG_PASSPHRASE).",
    )
    parser.add_argument(
        "--generate-gpg-key",
        action="store_true",
        help="Generate an RSA OpenPGP v4 signing keypair without requiring gnupg and exit.",
    )
    parser.add_argument(
        "--gpg-user-id",
        default=None,
        help="User ID for --generate-gpg-key (defaults to APT origin + package maintainer).",
    )
    parser.add_argument(
        "--gpg-bits",
        type=int,
        default=4096,
        help="RSA key size in bits for --generate-gpg-key (default: 4096).",
    )
    parser.add_argument(
        "--private-key-out",
        type=pathlib.Path,
        default=None,
        help="Write ASCII-armored private key to this path (chmod 0600); otherwise prints to stdout.",
    )
    parser.add_argument(
        "--public-key-asc-out",
        type=pathlib.Path,
        default=None,
        help="Optional output path for the ASCII-armored public key (.asc).",
    )
    parser.add_argument(
        "--public-key-gpg-out",
        type=pathlib.Path,
        default=None,
        help="Optional output path for the binary OpenPGP public keyring (.gpg).",
    )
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
    try:
        cfg = load_config(args.config)
        if args.generate_gpg_key:
            uid = args.gpg_user_id or cfg.package.maintainer
            pair = generate_openpgp_rsa_keypair(user_id=uid, bits=args.gpg_bits)
            if args.public_key_asc_out is not None:
                args.public_key_asc_out.write_text(pair.public_key_asc, encoding="utf-8")
            if args.public_key_gpg_out is not None:
                args.public_key_gpg_out.write_bytes(pair.public_key_gpg)
            if args.private_key_out is not None:
                args.private_key_out.write_text(pair.private_key_asc, encoding="utf-8")
                args.private_key_out.chmod(0o600)
            else:
                sys.stdout.write(pair.private_key_asc)
            LOG.info(
                "Generated RSA-%d OpenPGP keypair: fingerprint=%s key_id=%s uid=%r",
                args.gpg_bits,
                pair.fingerprint,
                pair.key_id,
                pair.user_id,
            )
            return 0

        if not args.input_dir or args.output_dir is None:
            LOG.error("--input-dir and --output-dir are required unless --generate-gpg-key is used.")
            return 2

        apt_cfg = cfg.apt
        if args.base_url:
            apt_cfg = dataclasses.replace(apt_cfg, base_url=args.base_url.rstrip("/"))
        gpg_passphrase = os.environ.get(args.gpg_passphrase_env) or None
        build_apt_repository(
            input_dirs=[p.resolve() for p in args.input_dir],
            output_dir=args.output_dir.resolve(),
            apt_cfg=apt_cfg,
            gpg_key_id=args.gpg_key_id,
            gpg_passphrase=gpg_passphrase,
        )
        return 0
    except RepackError as exc:
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
