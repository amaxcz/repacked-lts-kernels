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
    compare_deb_versions,
    generate_openpgp_rsa_keypair,
    load_config,
    read_deb_control,
)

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
    if package_name.startswith("linux-image-legacy-"):
        group = "linux-legacy-meta"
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

    rows = []
    for ctrl, rel_path, size, sha256 in sorted(
        kept_entries, key=lambda x: (x[0]["Package"], x[0]["Version"])
    ):
        pkg = html.escape(ctrl["Package"])
        ver = html.escape(ctrl["Version"])
        arch = html.escape(ctrl["Architecture"])
        href = html.escape(rel_path)
        size_mib = (
            f"{size / (1024 * 1024):.2f} MiB"
            if size >= 1024 * 1024
            else f"{size / 1024:.1f} KiB"
        )
        rows.append(
            f"<tr><td><code>{pkg}</code></td><td><code>{ver}</code></td>"
            f"<td>{arch}</td><td>{size_mib}</td>"
            f'<td><a href="{href}">{html.escape(pathlib.Path(rel_path).name)}</a></td>'
            f'<td class="sha256"><code>{sha256}</code></td></tr>'
        )

    def _apt_block(url: str, verify_sha256: str | None = None) -> tuple[str, str]:
        src = (
            f"deb {url} {suite} {component}"
            if has_gpg
            else f"deb [trusted=yes] {url} {suite} {component}"
        )
        if has_gpg:
            if verify_sha256:
                key_cmd = (
                    f"wget -qO /tmp/{apt_cfg.origin}.gpg {url}/key.gpg && "
                    f'echo "{verify_sha256}  /tmp/{apt_cfg.origin}.gpg" | sha256sum -c - && '
                    f"install -m 644 /tmp/{apt_cfg.origin}.gpg /etc/apt/trusted.gpg.d/{apt_cfg.origin}.gpg"
                )
            else:
                key_cmd = f"wget -qO /etc/apt/trusted.gpg.d/{apt_cfg.origin}.gpg {url}/key.gpg"
            cmd = (
                f"{key_cmd}\n"
                f'echo "{src}" > /etc/apt/sources.list.d/{apt_cfg.origin}.list\n'
                "apt-get update && apt-get install linux-image-legacy-6.8   # or linux-image-legacy-6.8-full"
            )
        else:
            cmd = (
                f'echo "{src}" > /etc/apt/sources.list.d/{apt_cfg.origin}.list\n'
                "apt-get update && apt-get install linux-image-legacy-6.8   # or linux-image-legacy-6.8-full"
            )
        return src, cmd

    key_gpg_sha = key_meta.get("key_gpg_sha256") if key_meta else None
    if base_url.startswith(("http://", "https://")):
        host_part = base_url.split("://", 1)[1]
        http_url = f"http://{host_part}"
        https_url = f"https://{host_part}"
        http_src, http_cmd = _apt_block(http_url)
        https_src, https_cmd = _apt_block(https_url, verify_sha256=key_gpg_sha)
        apt_config_html = (
            "<p><strong>Option 1 — Plain HTTP</strong> "
            "(Debian 7 / Ubuntu 12.04 with legacy GnuTLS, and TLS-filtered networks):</p>\n"
            f"<pre>{html.escape(http_cmd)}</pre>\n"
            "<p><strong>Option 2 — HTTPS</strong> "
            "(Debian 8+ / Ubuntu 14.04+ / Linux Mint; requires <code>apt-transport-https</code> on Debian &le; 9 / Ubuntu &le; 16.04):</p>\n"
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
                meta_lines.append(f'Fingerprint: <code>{html.escape(key_meta["fingerprint"])}</code>')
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
            '<p>Public keys: <a href="key.asc"><code>key.asc</code></a> (ASCII-armored, '
            f'<code>wget -qO- {html.escape(base_url)}/key.asc | apt-key add -</code>) · '
            '<a href="key.gpg"><code>key.gpg</code></a> '
            '(binary keyring for <code>/etc/apt/trusted.gpg.d/</code>)</p>\n'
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
        f"{apt_cfg.description} Drop-in Ubuntu LTS Linux kernels (6.8, 5.15) for Debian 7-11 "
        "(Wheezy, Jessie, Stretch, Buster, Bullseye), Ubuntu 12.04-20.04, and Linux Mint "
        "without glibc upgrades. Supports plain HTTP and HTTPS with RSA-4096 GPG signing.",
        quote=True,
    )
    meta_keywords = html.escape(
        "Debian 7 Wheezy kernel, Debian 8 Jessie, Debian 9 Stretch, Debian 10 Buster, "
        "Debian 11 Bullseye, Ubuntu 12.04 Precise, Ubuntu 14.04 Trusty, Ubuntu 16.04 Xenial, "
        "Ubuntu 18.04 Bionic, Ubuntu 20.04 Focal, Linux Mint, LTS kernel 6.8, LTS kernel 5.15, "
        "APT repository, without glibc upgrade, legacy Linux kernel, deb package",
        quote=True,
    )
    page_title = f"{title} — Legacy Debian &amp; Ubuntu LTS Kernel APT Repository"
    canonical_url = html.escape(f"{base_url}/" if base_url else "", quote=True)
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
            "python3.14 verify_upstream.py --target 6.8-lts   # or 5.15-lts"
        )
        verify_html = (
            "<h2>Security Updates, CVE Tracking &amp; Upstream Verification</h2>\n"
            "<p>This repository tracks Canonical's official Ubuntu LTS security updates automatically "
            "(checked hourly) to bring kernel CVE fixes to legacy hosts as quickly as possible. "
            'Explore the <a href="security.html"><strong>Linux Kernel CVE &amp; Security Tracker</strong></a> '
            '(<a href="security.csv">CSV</a>) for per-CVE status across 5.15 LTS and 6.8 LTS, or browse '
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
        '<meta name="theme-color" content="#f7f7f9">\n'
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
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1120px;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#1f2328}\n"
        "h1,h2{margin-top:1.5rem}\n"
        "pre,code{background:#f4f4f6;padding:2px 5px;border-radius:4px;font-size:.9em}\n"
        "pre{padding:12px;overflow:auto}\n"
        ".table-wrap{overflow-x:auto;margin-top:1rem}\n"
        "table{border-collapse:collapse;width:100%}\n"
        "th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}\n"
        "th{background:#f7f7f9;white-space:nowrap}\n"
        ".sha256 code{word-break:break-all;font-size:.82em}\n"
        "footer{font-size:.9rem;color:#555;margin-top:1.5rem}\n"
        "</style></head>\n"
        f"<body><h1>{title}</h1>\n"
        "<p><strong>Need a modern, CVE-patched Linux kernel on an old server without breaking your OS?</strong> "
        "Install Ubuntu LTS kernels (<strong>6.8</strong> / <strong>5.15</strong>) on any legacy "
        "<code>amd64</code> <strong>Debian (7–11)</strong>, <strong>Ubuntu (12.04–20.04)</strong>, or "
        "<strong>Linux Mint</strong> (or theoretically any Debian-based) system via <code>apt-get</code> — no <code>dist-upgrade</code>, "
        "no <code>glibc</code> bump, no dependency hell.</p>\n"
        f"<p>{desc} Supports Debian Wheezy/Jessie/Stretch/Buster/Bullseye and Ubuntu "
        "Precise/Trusty/Xenial/Bionic/Focal over both plain <code>http://</code> (for 2012-era "
        "GnuTLS and TLS-filtered networks) and <code>https://</code> with RSA-4096 GPG signing.</p>\n"
        f"{header_link_html}"
        "<h2>APT Configuration</h2>\n"
        f"{apt_config_html}"
        f"{key_links_html}"
        "<h2>Published Packages</h2>\n"
        f"<p>Repository updated: <code>{now_utc_str}</code></p>\n"
        '<div class="table-wrap"><table><thead><tr><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>File</th><th>SHA-256</th></tr></thead>\n'
        f"<tbody>{''.join(rows)}</tbody></table></div>\n"
        "<h2>Which Kernel Should I Choose?</h2>\n"
        "<ul>\n"
        "<li><strong><code>7.0 LTS</code> (<code>linux-image-legacy-7.0</code> — Ubuntu 26.04, supported until 2031):</strong> Newest LTS baseline with the latest filesystem/ext4, networking, <code>io_uring</code>, eBPF, and hardware fixes. Ideal for Debian 10–11 and Ubuntu 18.04/20.04 (also works on older releases if firmware/userspace fits).</li>\n"
        "<li><strong><code>6.8 LTS</code> (<code>linux-image-legacy-6.8</code> — Ubuntu 24.04, supported until 2029):</strong> Proven balanced default across legacy Debian 7–11 and Ubuntu 12.04–20.04 with EEVDF scheduler and Multi-Gen LRU. Boot and check <code>dmesg</code>, storage, network, and key services.</li>\n"
        "<li><strong>Fallback to <code>5.15 LTS</code> (<code>linux-image-legacy-5.15</code> — Ubuntu 22.04):</strong> If <code>7.0</code> or <code>6.8</code> hits an issue with legacy hardware, proprietary drivers, or old user-space assumptions in <code>dmesg</code>, switch to the conservative <code>5.15 LTS</code> baseline — or reboot back into your stock distro kernel via GRUB at any time.</li>\n"
        "<li><strong>Minimal vs. Full Driver Set (<code>-full</code>):</strong> The standard metapackage (<code>linux-image-legacy-7.0</code> / <code>6.8</code> / <code>5.15</code>) is sufficient for most VMs and servers. Choose <code>-full</code> (<code>linux-image-legacy-7.0-full</code> / <code>6.8-full</code> / <code>5.15-full</code>) if you need additional GPU, Wi-Fi, audio, media, storage, or other hardware drivers (<code>linux-modules-extra</code> / <code>linux-modules-gpu</code>), with automatic tracking across kernel ABI updates.</li>\n"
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
        f"{verify_html}"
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
        "> Modern Ubuntu LTS Linux kernels (5.15, 6.8, and 7.0) repackaged for legacy amd64 Debian (7-11),",
        "> Ubuntu (12.04-20.04), and Linux Mint systems without upgrading glibc or replacing userspace.",
        "",
        "## Key Facts",
        "- Kernel series: Linux 5.15 LTS, 6.8 LTS, and 7.0 LTS (unmodified Canonical Ubuntu kernel binaries).",
        "- Architecture: amd64 (x86_64).",
        "- Package format: control.tar.gz + data.tar.xz (dpkg >= 1.15.6), uncompressed .ko modules.",
        "- No glibc or userland upgrade required; stock distro kernel is preserved for GRUB rollback.",
        "- Metapackages: linux-image-legacy-7.0, linux-image-legacy-6.8, linux-image-legacy-5.15 (VM/server); "
        "linux-image-legacy-7.0-full, linux-image-legacy-6.8-full, linux-image-legacy-5.15-full (bare metal with extra/GPU modules).",
        f"- Plain HTTP endpoint (for Debian 7 / Ubuntu 12.04 legacy GnuTLS & TLS-filtered networks): {http_url}/",
        f"- HTTPS endpoint: {https_url}/",
        f"- Source code & documentation: {apt_cfg.homepage}",
        f"- Local builder for AI agents and automated deployment: {apt_cfg.homepage}/blob/main/docs/local-builder.md",
        f"- CVE & Security Tracker (5.15 / 6.8 / 7.0 LTS): {https_url}/security.html (CSV: {https_url}/security.csv)",
        f"- Byte-for-byte upstream verifier: {apt_cfg.homepage}/blob/main/verify_upstream.py",
        *(
            [f"- OpenPGP RSA-4096 fingerprint: {fp}", f"- key.gpg SHA-256: {key_gpg_sha}"]
            if fp or key_gpg_sha
            else []
        ),
        f"- Last repository build: {now_iso}",
        "",
        "## Installation (APT)",
        f"wget -qO /etc/apt/trusted.gpg.d/{apt_cfg.origin}.gpg {http_url}/key.gpg",
        f'echo "deb {http_url} {apt_cfg.suite} {apt_cfg.component}" > /etc/apt/sources.list.d/{apt_cfg.origin}.list',
        "apt-get update && apt-get install linux-image-legacy-6.8",
        "",
        "## Published Packages",
        *pkg_lines,
        "",
    ]
    robots_txt = f"User-agent: *\nAllow: /\nSitemap: {https_url}/sitemap.xml\n"
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{html.escape(https_url)}/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/security.html</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/llms.txt</loc><lastmod>{now_iso}</lastmod></url>\n"
        "</urlset>\n"
    )
    return "\n".join(llms_lines), robots_txt, sitemap_xml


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
        if series:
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
            if "linux-image-legacy-full" in roles:
                full_ctrl = roles["linux-image-legacy-full"][0]
                extra_pkg_name = roles["linux-modules-extra"][0]["Package"] if "linux-modules-extra" in roles else ""
                full_deps = full_ctrl.get("Depends", "")
                if (
                    not extra_pkg_name
                    or f"{img_pkg} (= {ver})" not in full_deps
                    or f"{extra_pkg_name} (= {ver})" not in full_deps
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
        arches = sorted({ctrl["Architecture"] for ctrl, _ in selected})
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
        (stage_dir / "index.html").write_text(
            _render_index_html(apt_cfg, kept_entries, has_gpg=has_gpg, key_meta=key_meta),
            encoding="utf-8",
        )
        llms_txt, robots_txt, sitemap_xml = _render_discovery_files(apt_cfg, kept_entries, key_meta=key_meta)
        (stage_dir / "llms.txt").write_text(llms_txt, encoding="utf-8")
        (stage_dir / "robots.txt").write_text(robots_txt, encoding="utf-8")
        (stage_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")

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
