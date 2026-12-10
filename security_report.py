#!/usr/bin/env python3.14
"""Generate ``security.html`` and ``security.csv`` from Ubuntu CVE Tracker data.

Compares the upstream Ubuntu versions actually published in the local APT
repository against Canonical's ``ubuntu-cve-tracker`` statuses for ``jammy``
(5.15 LTS) and ``noble`` (6.8 LTS) using ``compare_deb_versions()``.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import html
import io
import json
import logging
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from deb_utils import (
    RepackError,
    compare_deb_versions,
    load_config,
    parse_packages_index,
)

LOG = logging.getLogger("security_report")

UCT_GIT_URL = "https://git.launchpad.net/ubuntu-cve-tracker"
_PRIORITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "negligible": 4,
    "untriaged": 5,
    "unknown": 6,
}
_STATUS_LABEL = {
    "fixed": "Fixed",
    "not-affected": "Not affected",
    "fix-available": "Fix available",
    "vulnerable": "Vulnerable",
    "deferred": "Ignored / Deferred",
    "investigating": "Under investigation",
    "unknown": "Unknown",
}
_PKG_SERIES_RE = re.compile(r"^linux-image-(\d+\.\d+)\.\d+-\d+-\S+-legacy$")
_VER_IN_PARENS_RE = re.compile(r"^([^\s(]+)(?:\s*\(([^)]+)\))?")


def _parse_uct_cve_file(text: str, filename: str) -> dict[str, object] | None:
    """Parse one Ubuntu CVE Tracker file into a compact dict, or None if irrelevant."""
    fields: dict[str, str] = {}
    last_key: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line.startswith((" ", "\t")) and last_key is not None:
            fields[last_key] = (fields[last_key] + "\n" + raw_line.strip()).strip()
        elif ":" in raw_line:
            key, val = raw_line.split(":", 1)
            last_key = key.strip()
            fields[last_key] = val.strip()

    jammy_raw = fields.get("jammy_linux", "").strip()
    noble_raw = fields.get("noble_linux", "").strip()
    resolute_raw = fields.get("resolute_linux", "").strip()
    if not jammy_raw and not noble_raw and not resolute_raw:
        return None

    cve_id = fields.get("Candidate", filename).strip()
    if not cve_id.startswith("CVE-"):
        return None

    priority = (fields.get("Priority_linux") or fields.get("Priority") or "unknown").strip().lower()
    if priority not in _PRIORITY_RANK:
        priority = "unknown"

    pub_date = fields.get("PublicDate", "").strip()[:10]
    desc = fields.get("Ubuntu-Description") or fields.get("Description") or ""
    desc_one_line = " ".join(line.strip() for line in desc.splitlines() if line.strip())
    desc_one_line = re.sub(
        r"^(?:In the Linux kernel,\s*the following vulnerability has been resolved:\s*)+",
        "",
        desc_one_line,
        flags=re.IGNORECASE,
    ).strip()
    if len(desc_one_line) > 260:
        desc_one_line = desc_one_line[:257].rstrip() + "..."

    refs = [
        line.strip()
        for line in (fields.get("References", "") + "\n" + fields.get("Bugs", "")).splitlines()
        if line.strip().startswith(("http://", "https://"))
    ]

    return {
        "id": cve_id,
        "published": pub_date or "—",
        "priority": priority,
        "description": desc_one_line or "—",
        "jammy_raw": jammy_raw,
        "noble_raw": noble_raw,
        "resolute_raw": resolute_raw,
        "references": refs[:4],
    }


def _classify_series_status(raw_spec: str, published_upstream_ver: str | None) -> tuple[str, str]:
    """Map an Ubuntu CVE Tracker ``<release>_linux`` entry to ``(status_key, fixed_ver)``."""
    if not raw_spec:
        return "unknown", ""

    m = _VER_IN_PARENS_RE.match(raw_spec.strip())
    if not m:
        return "unknown", ""
    state = m.group(1).lower()
    detail = (m.group(2) or "").strip()

    if state == "released":
        fixed_ver = detail
        if published_upstream_ver and fixed_ver:
            if compare_deb_versions(published_upstream_ver, fixed_ver) >= 0:
                return "fixed", fixed_ver
            return "fix-available", fixed_ver
        return "fix-available", fixed_ver
    if state in ("not-affected", "dne"):
        return "not-affected", detail
    if state in ("needed", "active", "pending"):
        return "vulnerable", detail
    if state in ("deferred", "ignored"):
        return "deferred", detail
    if state in ("needs-triage",):
        return "investigating", detail
    return "unknown", detail


def extract_published_upstream_versions(repo_dir: pathlib.Path, suite: str = "legacy") -> dict[str, str]:
    """Read ``Packages`` in ``repo_dir`` and return ``{'5.15': upstream_ver, '6.8': upstream_ver}``."""
    versions: dict[str, str] = {}
    for pkg_path in (repo_dir / "dists" / suite).rglob("Packages"):
        if not pkg_path.is_file():
            continue
        parsed = parse_packages_index(pkg_path.read_text(encoding="utf-8", errors="replace"))
        for pkg_name, entry in parsed.items():
            m = _PKG_SERIES_RE.match(pkg_name)
            if not m:
                continue
            series = m.group(1)
            up_ver = entry.version.split("+", 1)[0]
            if series not in versions or compare_deb_versions(up_ver, versions[series]) > 0:
                versions[series] = up_ver
    return versions


def collect_cve_rows(
    tracker_dir: pathlib.Path,
    published_versions: dict[str, str],
) -> list[dict[str, object]]:
    """Scan ``active/`` and ``retired/`` in ``tracker_dir`` and classify all kernel CVEs."""
    rows: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    for subdir in ("active", "retired"):
        folder = tracker_dir / subdir
        if not folder.is_dir():
            continue
        for cve_file in sorted(folder.iterdir()):
            if not cve_file.is_file() or not cve_file.name.startswith("CVE-"):
                continue
            if cve_file.name in seen_ids:
                continue
            parsed = _parse_uct_cve_file(
                cve_file.read_text(encoding="utf-8", errors="replace"),
                cve_file.name,
            )
            if parsed is None:
                continue
            seen_ids.add(cve_file.name)

            st_515, fix_515 = _classify_series_status(
                str(parsed["jammy_raw"]), published_versions.get("5.15")
            )
            st_68, fix_68 = _classify_series_status(
                str(parsed["noble_raw"]), published_versions.get("6.8")
            )
            st_70, fix_70 = _classify_series_status(
                str(parsed["resolute_raw"]), published_versions.get("7.0")
            )

            # Skip very old pre-5.15 retired CVEs where 5.15, 6.8, and 7.0 are DNE/not-affected
            # unless published in 2021+ so the HTML table remains fast and relevant.
            pub = str(parsed["published"])
            if (
                subdir == "retired"
                and st_515 == "not-affected"
                and st_68 == "not-affected"
                and st_70 == "not-affected"
                and pub < "2021-01-01"
            ):
                continue

            rows.append(
                {
                    "id": parsed["id"],
                    "published": pub,
                    "priority": parsed["priority"],
                    "description": parsed["description"],
                    "status_515": st_515,
                    "fixed_515": fix_515,
                    "status_68": st_68,
                    "fixed_68": fix_68,
                    "status_70": st_70,
                    "fixed_70": fix_70,
                    "references": parsed["references"],
                }
            )

    rows.sort(key=lambda r: (str(r["published"]), str(r["id"])), reverse=True)
    return rows


def render_security_csv(rows: list[dict[str, object]]) -> str:
    """Serialize CVE rows as UTF-8 CSV for automation and auditors."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "cve_id",
            "published",
            "priority",
            "status_5_15",
            "fixed_in_5_15",
            "status_6_8",
            "fixed_in_6_8",
            "status_7_0",
            "fixed_in_7_0",
            "ubuntu_cve_url",
            "nvd_url",
            "description",
        ]
    )
    for r in rows:
        cid = str(r["id"])
        writer.writerow(
            [
                cid,
                r["published"],
                r["priority"],
                _STATUS_LABEL.get(str(r["status_515"]), str(r["status_515"])),
                r["fixed_515"],
                _STATUS_LABEL.get(str(r["status_68"]), str(r["status_68"])),
                r["fixed_68"],
                _STATUS_LABEL.get(str(r["status_70"]), str(r["status_70"])),
                r["fixed_70"],
                f"https://ubuntu.com/security/{cid}",
                f"https://nvd.nist.gov/vuln/detail/{cid}",
                r["description"],
            ]
        )
    return buf.getvalue()


def _summarize_counts(rows: list[dict[str, object]], key: str) -> dict[str, int]:
    counts = {
        "fixed": 0,
        "not-affected": 0,
        "vulnerable": 0,
        "crit_high_open": 0,
        "fix-available": 0,
        "investigating": 0,
        "deferred": 0,
        "unknown": 0,
    }
    for r in rows:
        st = str(r[key])
        if st in counts:
            counts[st] += 1
        if st == "vulnerable" and str(r["priority"]) in ("critical", "high"):
            counts["crit_high_open"] += 1
    return counts


def _cve_year(row: dict[str, object]) -> str:
    """Extract the 4-digit year from a CVE ID (falling back to published date)."""
    cid = str(row.get("id", ""))
    parts = cid.split("-")
    if len(parts) >= 2 and len(parts[1]) == 4 and parts[1].isdigit():
        return parts[1]
    pub = str(row.get("published", ""))[:4]
    return pub if len(pub) == 4 and pub.isdigit() else "other"


def _badge(st: str) -> str:
    lbl = html.escape(_STATUS_LABEL.get(st, st))
    return f'<span class="badge st-{html.escape(st)}">{lbl}</span>'


def _render_cve_table_rows(rows: list[dict[str, object]]) -> str:
    """Render HTML ``<tr>`` elements for a list of CVE rows."""
    tr_html: list[str] = []
    for r in rows:
        cid = html.escape(str(r["id"]))
        prio = html.escape(str(r["priority"]))
        pub = html.escape(str(r["published"]))
        desc = html.escape(str(r["description"]))
        s515 = str(r["status_515"])
        s68 = str(r["status_68"])
        s70 = str(r["status_70"])
        f515 = html.escape(str(r["fixed_515"]) or "—")
        f68 = html.escape(str(r["fixed_68"]) or "—")
        f70 = html.escape(str(r["fixed_70"]) or "—")
        refs_links = [
            f'<a href="https://ubuntu.com/security/{cid}">Ubuntu</a>',
            f'<a href="https://nvd.nist.gov/vuln/detail/{cid}">NVD</a>',
        ]
        for idx, ref in enumerate(list(r["references"])[:2], 1):
            refs_links.append(f'<a href="{html.escape(str(ref), quote=True)}">Ref{idx}</a>')
        tr_html.append(
            f'<tr id="{cid}" data-p="{prio}" data-515="{html.escape(s515)}" data-68="{html.escape(s68)}" data-70="{html.escape(s70)}">'
            f'<td><a href="#{cid}"><code>{cid}</code></a></td>'
            f"<td>{pub}</td>"
            f'<td><span class="prio prio-{prio}">{prio}</span></td>'
            f"<td>{_badge(s515)}<br><small><code>{f515}</code></small></td>"
            f"<td>{_badge(s68)}<br><small><code>{f68}</code></small></td>"
            f"<td>{_badge(s70)}<br><small><code>{f70}</code></small></td>"
            f"<td>{desc}</td>"
            f'<td>{" · ".join(refs_links)}</td></tr>'
        )
    return "".join(tr_html)


_COMMON_CSS = (
    "body{font-family:system-ui,-apple-system,sans-serif;max-width:1240px;margin:2rem auto;padding:0 1rem;line-height:1.45;color:#1f2328}\n"
    "code,pre{background:#f4f4f6;padding:2px 5px;border-radius:4px;font-size:.88em}\n"
    ".table-wrap{overflow-x:auto;margin-top:1rem}\n"
    "table{border-collapse:collapse;width:100%}\n"
    "th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;font-size:.92em}\n"
    "th{background:#f7f7f9;white-space:nowrap}\n"
    ".controls{display:flex;flex-wrap:wrap;gap:8px;margin:1rem 0;align-items:center}\n"
    ".controls input,.controls select{padding:6px 10px;border:1px solid #ccc;border-radius:4px;font-size:.95em}\n"
    ".badge,.prio{display:inline-block;padding:1px 6px;border-radius:4px;font-size:.82em;font-weight:600}\n"
    ".st-fixed{background:#dafbe1;color:#116329}.st-not-affected{background:#eaeef2;color:#57606a}\n"
    ".st-fix-available{background:#fff8c5;color:#7d4e00}.st-vulnerable{background:#ffebe9;color:#cf222e}\n"
    ".st-deferred,.st-investigating,.st-unknown{background:#f6f8fa;color:#57606a}\n"
    ".prio-critical{background:#cf222e;color:#fff}.prio-high{background:#ffebe9;color:#cf222e}\n"
    ".prio-medium{background:#fff8c5;color:#7d4e00}.prio-low,.prio-negligible{background:#eaeef2;color:#57606a}\n"
    'tr[data-p="critical"]{background:#fff5f5}\n'
    ".year-nav{display:flex;flex-wrap:wrap;gap:8px;margin:.75rem 0}\n"
    ".year-nav a,.year-nav strong{padding:3px 9px;border:1px solid #d0d7de;border-radius:4px;text-decoration:none;font-size:.9em}\n"
    ".year-nav strong{background:#1f2328;color:#fff;border-color:#1f2328}\n"
    "footer{font-size:.9rem;color:#555;margin-top:1.5rem}\n"
)


def _render_html_shell(title: str, description: str, canonical: str, body: str) -> str:
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        '<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">\n'
        '<meta name="robots" content="index, follow">\n'
        f"<title>{title}</title>\n"
        f'<meta name="description" content="{description}">\n'
        + (f'<link rel="canonical" href="{canonical}">\n' if canonical else "")
        + f"<style>\n{_COMMON_CSS}</style></head>\n"
        f"<body>\n{body}\n</body></html>\n"
    )


def _render_footer(
    homepage: str,
    author: str = "Aleksey Maximov",
    author_url: str = "https://github.com/amaxcz",
) -> str:
    year = datetime.datetime.now(datetime.timezone.utc).year
    hp_esc = html.escape(homepage, quote=True)
    author_esc = html.escape(author)
    author_html = (
        f'<a href="{html.escape(author_url, quote=True)}">{author_esc}</a>'
        if author_url
        else author_esc
    )
    proj_part = f'Project: <a href="{hp_esc}">{hp_esc}</a> · ' if homepage else ""
    return (
        "<hr><footer><p>"
        'More projects: <a href="https://dont-stop-me-now.com/">dont-stop-me-now.com</a> · '
        f"{proj_part}&copy; {year} {author_html}. Packaging tools: MIT License."
        "</p></footer>"
    )


def render_security_html(
    rows: list[dict[str, object]],
    published_versions: dict[str, str],
    homepage: str,
    base_url: str,
    by_year: dict[str, list[dict[str, object]]] | None = None,
    tracker_rev: str = "",
    author: str = "Aleksey Maximov",
    author_url: str = "https://github.com/amaxcz",
) -> str:
    """Render ``security/index.html`` with overall summary, yearly links, and top-10 open Critical/High CVEs."""
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    c515 = _summarize_counts(rows, "status_515")
    c68 = _summarize_counts(rows, "status_68")
    c70 = _summarize_counts(rows, "status_70")
    v515 = html.escape(published_versions.get("5.15", "unavailable"))
    v68 = html.escape(published_versions.get("6.8", "unavailable"))
    v70 = html.escape(published_versions.get("7.0", "unavailable"))
    https_base = (
        f"https://{base_url.split('://', 1)[1]}"
        if base_url.startswith("http://")
        else base_url
    )
    canonical = html.escape(f"{https_base.rstrip('/')}/security/", quote=True) if https_base else ""

    if by_year is None:
        by_year = {}
        for r in rows:
            by_year.setdefault(_cve_year(r), []).append(r)

    sorted_years = sorted(by_year.keys(), reverse=True)
    year_rows_html: list[str] = []
    for yr in sorted_years:
        yr_list = by_year[yr]
        y515 = _summarize_counts(yr_list, "status_515")
        y68 = _summarize_counts(yr_list, "status_68")
        y70 = _summarize_counts(yr_list, "status_70")
        yr_esc = html.escape(yr)
        year_rows_html.append(
            f'<tr><td><a href="{yr_esc}/"><strong>{yr_esc}</strong></a></td>'
            f"<td>{len(yr_list)}</td>"
            f"<td>{y515['fixed']} fixed / {y515['vulnerable']} open / {y515['fix-available']} pending</td>"
            f"<td>{y68['fixed']} fixed / {y68['vulnerable']} open / {y68['fix-available']} pending</td>"
            f"<td>{y70['fixed']} fixed / {y70['vulnerable']} open / {y70['fix-available']} pending</td></tr>"
        )

    open_all = [
        r
        for r in rows
        if (
            str(r["status_515"]) in ("vulnerable", "fix-available")
            or str(r["status_68"]) in ("vulnerable", "fix-available")
            or str(r["status_70"]) in ("vulnerable", "fix-available")
        )
    ]
    # rows is already sorted newest-first; Python's stable sort keeps newest first within each priority tier.
    open_all.sort(
        key=lambda r: (
            _PRIORITY_RANK.get(str(r["priority"]), 9),
            0
            if (
                str(r["status_515"]) == "vulnerable"
                or str(r["status_68"]) == "vulnerable"
                or str(r["status_70"]) == "vulnerable"
            )
            else 1,
        )
    )
    top_open = open_all[:10]
    top_table_html = (
        '<div class="table-wrap"><table id="cvetbl"><thead><tr>'
        "<th>CVE</th><th>Published</th><th>Priority</th><th>5.15 LTS</th><th>6.8 LTS</th><th>7.0 LTS</th><th>Description</th><th>References</th>"
        "</tr></thead>\n"
        f"<tbody>{_render_cve_table_rows(top_open)}</tbody></table></div>\n"
        if top_open
        else "<p>No open CVEs currently tracked.</p>\n"
    )

    rev_html = (
        f' (rev <a href="https://git.launchpad.net/ubuntu-cve-tracker/commit/?id={html.escape(tracker_rev, quote=True)}">'
        f"<code>{html.escape(tracker_rev[:12])}</code></a>)"
        if tracker_rev
        else ""
    )
    body = (
        "<h1>Linux Kernel Security &amp; CVE Tracker</h1>\n"
        '<p><a href="../">&larr; Back to APT Repository</a> · '
        '<a href="../security.csv">Download <code>security.csv</code></a> · '
        f'<a href="{html.escape(homepage, quote=True)}">GitHub</a></p>\n'
        f"<p>Generated: <code>{now_str}</code> · Published 5.15 LTS: <code>{v515}</code> · "
        f"Published 6.8 LTS: <code>{v68}</code> · Published 7.0 LTS: <code>{v70}</code> · Source: "
        f'<a href="https://git.launchpad.net/ubuntu-cve-tracker">Ubuntu CVE Tracker</a>{rev_html} &amp; '
        '<a href="https://ubuntu.com/security/notices?package=linux">Ubuntu Security Notices</a>.</p>\n'
        "<h2>Kernel Security Summary (5.15 / 6.8 / 7.0 LTS)</h2>\n"
        '<div class="table-wrap"><table><thead><tr><th>Security Status</th><th>5.15 LTS (<code>jammy</code>)</th><th>6.8 LTS (<code>noble</code>)</th><th>7.0 LTS (<code>resolute</code>)</th></tr></thead><tbody>\n'
        f"<tr><td>Fixed in published kernel</td><td>{c515['fixed']}</td><td>{c68['fixed']}</td><td>{c70['fixed']}</td></tr>\n"
        f"<tr><td>Not affected</td><td>{c515['not-affected']}</td><td>{c68['not-affected']}</td><td>{c70['not-affected']}</td></tr>\n"
        f"<tr><td>Open (Vulnerable)</td><td>{c515['vulnerable']}</td><td>{c68['vulnerable']}</td><td>{c70['vulnerable']}</td></tr>\n"
        f"<tr><td>Critical / High open</td><td>{c515['crit_high_open']}</td><td>{c68['crit_high_open']}</td><td>{c70['crit_high_open']}</td></tr>\n"
        f"<tr><td>Fix available (awaiting repack)</td><td>{c515['fix-available']}</td><td>{c68['fix-available']}</td><td>{c70['fix-available']}</td></tr>\n"
        f"<tr><td>Under investigation</td><td>{c515['investigating']}</td><td>{c68['investigating']}</td><td>{c70['investigating']}</td></tr>\n"
        f"<tr><td>Ignored / Deferred</td><td>{c515['deferred']}</td><td>{c68['deferred']}</td><td>{c70['deferred']}</td></tr>\n"
        f"<tr><td>Unknown</td><td>{c515['unknown']}</td><td>{c68['unknown']}</td><td>{c70['unknown']}</td></tr>\n"
        "</tbody></table></div>\n"
        "<h2>Understanding CVE Status</h2>\n"
        "<p>This report reflects Canonical's Ubuntu CVE Tracker assessment for the exact upstream kernel versions published by this repository. "
        "An open CVE does not necessarily mean a host is exploitable — real exposure depends on kernel config, loaded modules, hardware, and privileges. "
        "<strong>Fixed</strong> means the published kernel includes Ubuntu's security patch; <strong>Not affected</strong> means Canonical considers the branch unaffected. "
        "This report covers kernel vulnerabilities only, not the underlying legacy OS or userspace packages.</p>\n"
        f"<h2>Top 10 Open CVEs ({len(open_all)} total)</h2>\n"
        f"{top_table_html}"
        "<h2>Browse CVEs by Year</h2>\n"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Year</th><th>Total CVEs</th><th>5.15 LTS (<code>jammy</code>)</th><th>6.8 LTS (<code>noble</code>)</th><th>7.0 LTS (<code>resolute</code>)</th>"
        "</tr></thead>\n"
        f"<tbody>{''.join(year_rows_html)}</tbody></table></div>\n"
        f"{_render_footer(homepage, author=author, author_url=author_url)}"
    )
    return _render_html_shell(
        title="Linux Kernel Security &amp; CVE Tracker — 5.15 / 6.8 / 7.0 LTS",
        description="Automated CVE status report for repacked Ubuntu 5.15, 6.8, and 7.0 LTS kernels compared against Canonical Ubuntu CVE Tracker.",
        canonical=canonical,
        body=body,
    )


def render_year_security_html(
    year: str,
    year_rows: list[dict[str, object]],
    all_years: list[str],
    published_versions: dict[str, str],
    homepage: str,
    base_url: str,
    author: str = "Aleksey Maximov",
    author_url: str = "https://github.com/amaxcz",
) -> str:
    """Render searchable ``security/YYYY/index.html`` for one CVE year."""
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    y515 = _summarize_counts(year_rows, "status_515")
    y68 = _summarize_counts(year_rows, "status_68")
    y70 = _summarize_counts(year_rows, "status_70")
    v515 = html.escape(published_versions.get("5.15", "unavailable"))
    v68 = html.escape(published_versions.get("6.8", "unavailable"))
    v70 = html.escape(published_versions.get("7.0", "unavailable"))
    yr_esc = html.escape(year)
    https_base = (
        f"https://{base_url.split('://', 1)[1]}"
        if base_url.startswith("http://")
        else base_url
    )
    canonical = (
        html.escape(f"{https_base.rstrip('/')}/security/{year}/", quote=True) if https_base else ""
    )

    nav_items = [
        f"<strong>{html.escape(y)}</strong>"
        if y == year
        else f'<a href="../{html.escape(y)}/">{html.escape(y)}</a>'
        for y in all_years
    ]
    body = (
        f"<h1>Linux Kernel CVE Tracker — {yr_esc}</h1>\n"
        '<p><a href="../">&larr; Security Overview</a> · '
        '<a href="../../">APT Repository</a> · '
        '<a href="../../security.csv">Download <code>security.csv</code></a> · '
        f'<a href="{html.escape(homepage, quote=True)}">GitHub</a></p>\n'
        f'<div class="year-nav">{"".join(nav_items)}</div>\n'
        f"<p>Generated: <code>{now_str}</code> · Published 5.15 LTS: <code>{v515}</code> · "
        f"Published 6.8 LTS: <code>{v68}</code> · Published 7.0 LTS: <code>{v70}</code> · "
        f"5.15: <strong>{y515['fixed']}</strong> fixed, <strong>{y515['vulnerable']}</strong> open · "
        f"6.8: <strong>{y68['fixed']}</strong> fixed, <strong>{y68['vulnerable']}</strong> open · "
        f"7.0: <strong>{y70['fixed']}</strong> fixed, <strong>{y70['vulnerable']}</strong> open.</p>\n"
        '<div class="controls">'
        '<input id="q" type="search" placeholder="Search CVE ID or description..." size="32">'
        '<select id="flt">'
        '<option value="all">All statuses</option>'
        '<option value="open">Open (Vulnerable in any)</option>'
        '<option value="fixed">Fixed in any</option>'
        '<option value="ch">Critical / High</option>'
        '<option value="only70">Fixed in 7.0, Vulnerable in 6.8/5.15</option>'
        '<option value="only68">Fixed in 6.8, Vulnerable in 5.15</option>'
        '<option value="only515">Fixed in 5.15, Vulnerable in 6.8</option>'
        "</select>"
        f'<span id="cnt">Showing {len(year_rows)} CVEs</span>'
        "</div>\n"
        '<div class="table-wrap"><table id="cvetbl"><thead><tr>'
        "<th>CVE</th><th>Published</th><th>Priority</th><th>5.15 LTS</th><th>6.8 LTS</th><th>7.0 LTS</th><th>Description</th><th>References</th>"
        "</tr></thead>\n"
        f"<tbody>{_render_cve_table_rows(year_rows)}</tbody></table></div>\n"
        f"{_render_footer(homepage, author=author, author_url=author_url)}\n"
        "<script>\n"
        "(function(){var q=document.getElementById('q'),f=document.getElementById('flt'),cnt=document.getElementById('cnt'),"
        "rows=document.querySelectorAll('#cvetbl tbody tr');"
        "function apply(){var term=q.value.toLowerCase(),fv=f.value,vis=0;"
        "for(var i=0;i<rows.length;i++){var r=rows[i],s5=r.dataset['515'],s6=r.dataset['68'],s7=r.dataset['70'],p=r.dataset.p,ok=true;"
        "if(fv==='open')ok=(s5==='vulnerable'||s6==='vulnerable'||s7==='vulnerable');"
        "else if(fv==='fixed')ok=(s5==='fixed'||s6==='fixed'||s7==='fixed');"
        "else if(fv==='ch')ok=(p==='critical'||p==='high');"
        "else if(fv==='only70')ok=(s7==='fixed'&&(s6==='vulnerable'||s5==='vulnerable'));"
        "else if(fv==='only68')ok=(s6==='fixed'&&s5==='vulnerable');"
        "else if(fv==='only515')ok=(s5==='fixed'&&s6==='vulnerable');"
        "if(ok&&term)ok=r.textContent.toLowerCase().indexOf(term)!==-1;"
        "r.style.display=ok?'':'none';if(ok)vis++;}"
        "cnt.textContent='Showing '+vis+' of '+rows.length+' CVEs';}"
        "q.addEventListener('input',apply);f.addEventListener('change',apply);})();\n"
        "</script>"
    )
    return _render_html_shell(
        title=f"Linux Kernel CVE Tracker ({yr_esc}) — 5.15 / 6.8 / 7.0 LTS",
        description=f"Ubuntu 5.15, 6.8, and 7.0 LTS kernel CVE statuses for {year}.",
        canonical=canonical,
        body=body,
    )


_COMMIT_IN_HTML_RE = re.compile(r"ubuntu-cve-tracker/commit/\?id=([0-9a-f]{7,64})")


def _existing_report_matches(
    output_dir: pathlib.Path,
    remote_rev: str,
    published_versions: dict[str, str],
) -> bool:
    """Return True if existing ``security/index.html`` already matches ``remote_rev`` and kernel versions."""
    html_path = output_dir / "security" / "index.html"
    csv_path = output_dir / "security.csv"
    if not (remote_rev and html_path.is_file() and csv_path.is_file()):
        return False
    text = html_path.read_text(encoding="utf-8", errors="replace")
    m = _COMMIT_IN_HTML_RE.search(text)
    if not m or m.group(1) != remote_rev:
        return False
    for series in ("5.15", "6.8", "7.0"):
        expected = html.escape(published_versions.get(series, "unavailable"))
        if f"Published {series} LTS: <code>{expected}</code>" not in text:
            return False
    return True


def generate_security_report(
    packages_dir: pathlib.Path,
    output_dir: pathlib.Path,
    tracker_dir: pathlib.Path | None = None,
    config_path: pathlib.Path | None = None,
    force: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    """Build ``security/index.html``, ``security/YYYY/index.html``, and ``security.csv`` inside ``output_dir``."""
    cfg = load_config(config_path)
    published_versions = extract_published_upstream_versions(packages_dir, suite=cfg.apt.suite)
    LOG.info("Published upstream kernel versions in %s: %s", packages_dir, published_versions)

    if tracker_dir is None and not force and (output_dir / "security" / "index.html").is_file():
        ls_proc = subprocess.run(
            ["git", "-c", "http.version=HTTP/1.1", "ls-remote", UCT_GIT_URL, "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if ls_proc.returncode == 0 and ls_proc.stdout.strip():
            remote_rev = ls_proc.stdout.strip().split()[0]
            if _existing_report_matches(output_dir, remote_rev, published_versions):
                LOG.info(
                    "Ubuntu CVE Tracker HEAD (%s) and kernel versions unchanged; skipping clone.",
                    remote_rev[:12],
                )
                return output_dir / "security" / "index.html", output_dir / "security.csv"

    with tempfile.TemporaryDirectory(prefix="uct-") as tmp:
        if tracker_dir is None:
            clone_dir = pathlib.Path(tmp) / "ubuntu-cve-tracker"
            last_err = ""
            for attempt in range(1, 4):
                LOG.info("Cloning %s (depth=1, attempt %d/3)...", UCT_GIT_URL, attempt)
                proc = subprocess.run(
                    [
                        "git",
                        "-c",
                        "http.version=HTTP/1.1",
                        "clone",
                        "--depth=1",
                        "--single-branch",
                        "--sparse",
                        UCT_GIT_URL,
                        str(clone_dir),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=240,
                )
                if proc.returncode == 0:
                    sp = subprocess.run(
                        ["git", "-C", str(clone_dir), "sparse-checkout", "set", "active", "retired"],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    if sp.returncode == 0:
                        break
                    last_err = sp.stderr.strip()
                else:
                    last_err = proc.stderr.strip()
                shutil_rm = pathlib.Path(clone_dir)
                if shutil_rm.exists():
                    import shutil

                    shutil.rmtree(shutil_rm, ignore_errors=True)
                if attempt < 3:
                    time.sleep(15 * attempt)
            else:
                raise RepackError(f"Failed cloning {UCT_GIT_URL} after 3 attempts: {last_err}")
            resolved_tracker = clone_dir
        else:
            resolved_tracker = tracker_dir

        rows = collect_cve_rows(resolved_tracker, published_versions)
        rev_proc = subprocess.run(
            ["git", "-C", str(resolved_tracker), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        tracker_rev = rev_proc.stdout.strip() if rev_proc.returncode == 0 else ""

    output_dir.mkdir(parents=True, exist_ok=True)
    for stale_name in ("security.html",):
        (output_dir / stale_name).unlink(missing_ok=True)
    for stale in output_dir.glob("security-*.html"):
        stale.unlink(missing_ok=True)

    by_year: dict[str, list[dict[str, object]]] = {}
    for r in rows:
        by_year.setdefault(_cve_year(r), []).append(r)
    all_years = sorted(by_year.keys(), reverse=True)

    sec_dir = output_dir / "security"
    if sec_dir.exists():
        shutil.rmtree(sec_dir)
    sec_dir.mkdir(parents=True, exist_ok=True)

    html_path = sec_dir / "index.html"
    csv_path = output_dir / "security.csv"
    html_path.write_text(
        render_security_html(
            rows,
            published_versions,
            homepage=cfg.apt.homepage,
            base_url=cfg.apt.base_url,
            by_year=by_year,
            tracker_rev=tracker_rev,
            author=cfg.apt.author,
            author_url=cfg.apt.author_url,
        ),
        encoding="utf-8",
    )
    for yr in all_years:
        yr_dir = sec_dir / yr
        yr_dir.mkdir(parents=True, exist_ok=True)
        (yr_dir / "index.html").write_text(
            render_year_security_html(
                yr,
                by_year[yr],
                all_years,
                published_versions,
                homepage=cfg.apt.homepage,
                base_url=cfg.apt.base_url,
                author=cfg.apt.author,
                author_url=cfg.apt.author_url,
            ),
            encoding="utf-8",
        )
    csv_path.write_text(render_security_csv(rows), encoding="utf-8")

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    https_base = cfg.apt.base_url.rstrip("/")
    if https_base.startswith("http://"):
        https_base = "https://" + https_base[len("http://") :]
    sitemap_path = output_dir / "sitemap.xml"
    if sitemap_path.is_file() and https_base:
        raw_sm = sitemap_path.read_text(encoding="utf-8", errors="replace")
        # Keep non-security entries (e.g. / and /llms.txt), then append updated /security/ and /security/YYYY/.
        kept_urls = [
            m.group(0)
            for m in re.finditer(r"  <url><loc>([^<]+)</loc>.*?</url>", raw_sm)
            if "/security" not in m.group(1)
        ]
        sec_urls = [
            f"  <url><loc>{html.escape(https_base)}/security/</loc><lastmod>{now_iso}</lastmod></url>",
            *[
                f"  <url><loc>{html.escape(https_base)}/security/{html.escape(yr)}/</loc><lastmod>{now_iso}</lastmod></url>"
                for yr in all_years
            ],
        ]
        sitemap_path.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            + "\n".join(kept_urls + sec_urls)
            + "\n</urlset>\n",
            encoding="utf-8",
        )

    llms_path = output_dir / "llms.txt"
    if llms_path.is_file() and https_base:
        raw_llms = llms_path.read_text(encoding="utf-8", errors="replace")
        marker = "\n## CVE Pages by Year\n"
        base_llms = raw_llms.split(marker, 1)[0].rstrip()
        cve_section = [
            "",
            "## CVE Pages by Year",
            f"- Methodology: Debian version comparison (compare_deb_versions) of published 5.15/6.8/7.0 upstream versions against Canonical ubuntu-cve-tracker{f' (rev {tracker_rev[:12]})' if tracker_rev else ''}.",
            *[f"- {yr} ({len(by_year[yr])} CVEs): {https_base}/security/{yr}/" for yr in all_years],
            "",
        ]
        llms_path.write_text(base_llms + "\n" + "\n".join(cve_section), encoding="utf-8")

    releases_path = output_dir / "releases.json"
    if releases_path.is_file():
        try:
            rel_data = json.loads(releases_path.read_text(encoding="utf-8"))
            if isinstance(rel_data, dict):
                rel_data["tracker_revision"] = tracker_rev
                rel_data["cve_report_generated_at"] = now_iso
                rel_data["cve_summary"] = {
                    "5.15": _summarize_counts(rows, "status_515"),
                    "6.8": _summarize_counts(rows, "status_68"),
                    "7.0": _summarize_counts(rows, "status_70"),
                }
                releases_path.write_text(json.dumps(rel_data, indent=2) + "\n", encoding="utf-8")
        except (OSError, json.JSONDecodeError) as exc:
            LOG.warning("Could not update %s with CVE metadata: %s", releases_path, exc)
    LOG.info(
        "Generated %s (%d yearly pages) and %s (%d CVEs).",
        html_path,
        len(all_years),
        csv_path,
        len(rows),
    )
    return html_path, csv_path


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages-dir", type=pathlib.Path, required=True)
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--tracker-dir", type=pathlib.Path, default=None)
    parser.add_argument("--config", type=pathlib.Path, default=None)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        generate_security_report(
            packages_dir=args.packages_dir,
            output_dir=args.output_dir,
            tracker_dir=args.tracker_dir,
            config_path=args.config,
            force=args.force,
        )
        return 0
    except RepackError as exc:
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
