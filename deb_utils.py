"""Shared pure-Python utilities for Debian packaging, TOML config, locking, and HTTP.

This module relies exclusively on the Python 3.14+ standard library (including
``tomllib`` and ``compression.zstd``) so kernel repacking and APT repository
generation run identically on macOS, Linux, and CI runners without external
``dpkg-deb``, ``depmod``, ``apt-ftparchive``, or third-party ``pip`` packages.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import contextlib
import dataclasses
import fcntl
import gzip
import hashlib
import http.client
import io
import lzma
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
from typing import IO, Callable, Iterator

if sys.version_info < (3, 14):
    raise SystemExit(
        f"Python 3.14+ is required (found {sys.version_info.major}.{sys.version_info.minor})."
    )

from compression import zstd

__version__ = "2026.12.02.1314"

__all__ = [
    "AR_MAGIC",
    "AptConfig",
    "CHUNK_SIZE",
    "OpenPGPKeyPair",
    "PackageConfig",
    "PackageEntry",
    "ReleaseArtifact",
    "RepackError",
    "RepoConfig",
    "SHA256_HEX_RE",
    "SecurityConfig",
    "SignalInterrupt",
    "TargetConfig",
    "__version__",
    "acquire_run_lock",
    "build_control_tar_gz",
    "compare_deb_versions",
    "deb_version_gt",
    "download_to_path",
    "format_ar_header",
    "generate_openpgp_rsa_keypair",
    "install_signal_handlers",
    "load_config",
    "open_deb_tar_member",
    "parse_packages_index",
    "parse_release_sha256",
    "parse_stanza",
    "read_deb_control",
    "verify_release_signature",
    "write_deb_archive",
]

CHUNK_SIZE = 64 * 1024
AR_MAGIC = b"!<arch>\n"
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
VALID_SIG_MODES = frozenset({"auto", "require", "off"})


# ---------------------------------------------------------------------------
# Exceptions & Configuration Models
# ---------------------------------------------------------------------------


class RepackError(RuntimeError):
    """Raised when downloading, verifying, repacking, or indexing fails."""


class SignalInterrupt(BaseException):
    """Raised on POSIX termination signals so context managers unwind cleanly.

    Inherits from ``BaseException`` (not ``Exception``) so generic error handlers
    never swallow an abort signal while ``with`` blocks still clean up temp dirs
    and release advisory locks deterministically.
    """

    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(f"Interrupted by signal {signum}")


@dataclasses.dataclass(frozen=True)
class PackageConfig:
    """Control metadata and compression defaults for generated ``.deb`` packages."""

    maintainer: str = "amaxcz <amaxcz@users.noreply.github.com>"
    name_suffix: str = "-legacy"
    version_suffix: str = "amaxcz"
    append_timestamp: bool = True
    section: str = "kernel"
    priority: str = "optional"
    xz_preset: int = 6


@dataclasses.dataclass(frozen=True)
class SecurityConfig:
    """Upstream Ubuntu Release GPG verification settings."""

    verify_upstream_sig: str = "auto"
    ubuntu_keyring: str = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"


@dataclasses.dataclass(frozen=True)
class AptConfig:
    """APT repository metadata and retention policy for ``apt_repo.py``."""

    suite: str = "legacy"
    component: str = "main"
    origin: str = "repacked-lts-kernels"
    label: str = "Repacked Ubuntu LTS Kernels"
    description: str = (
        "Security-patched Ubuntu LTS kernels repackaged for legacy Debian/Ubuntu."
    )
    base_url: str = "http://repacked-lts-kernels.dont-stop-me-now.com"
    keep_versions: int = 1
    homepage: str = "https://github.com/amaxcz/repacked-lts-kernels"
    author: str = "Aleksey Maximov"
    author_url: str = "https://github.com/amaxcz"


@dataclasses.dataclass(frozen=True)
class TargetConfig:
    """Upstream Ubuntu kernel suite and architecture target."""

    id: str
    branch: str
    suite: str
    arch: str = "amd64"
    meta_package: str = ""
    mirror: str | None = None
    suites: tuple[str, ...] = ()

    def candidate_suites(self) -> tuple[str, ...]:
        """Return ordered candidate suites (highest priority first)."""
        return self.suites or (self.suite,)


@dataclasses.dataclass(frozen=True)
class RepoConfig:
    """Top-level configuration parsed from ``config.toml``."""

    package: PackageConfig
    security: SecurityConfig
    apt: AptConfig
    targets: tuple[TargetConfig, ...]


@dataclasses.dataclass(frozen=True)
class PackageEntry:
    """Metadata for a binary package parsed from a Debian ``Packages`` index."""

    name: str
    version: str
    filename: str
    size: int
    sha256: str
    depends: str = ""
    raw_fields: dict[str, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class ReleaseArtifact:
    """Expected byte size and SHA-256 digest for an index listed in ``Release``."""

    path: str
    size: int
    sha256: str


class _BoundedReader(io.RawIOBase):
    """Read-only stream view clamped to ``size`` bytes of an underlying ``ar`` file."""

    def __init__(self, fh: IO[bytes], size: int) -> None:
        self._fh = fh
        self._remaining = size

    def readable(self) -> bool:
        """Return True to satisfy ``io.BufferedIOBase`` / compression wrappers."""
        return True

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes without reading past the ``ar`` member boundary."""
        if self._remaining <= 0:
            return b""
        to_read = self._remaining if size is None or size < 0 else min(size, self._remaining)
        data = self._fh.read(to_read)
        self._remaining -= len(data)
        return data

    def readinto(self, b: bytearray | memoryview) -> int:
        """Fill ``b`` with up to ``len(b)`` bytes from the current ``ar`` member."""
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def load_config(config_path: pathlib.Path | None = None) -> RepoConfig:
    """Load and validate ``config.toml`` via stdlib ``tomllib``.

    Args:
        config_path: Explicit path to a TOML config file. When omitted, defaults
            to ``config.toml`` alongside this module if present, otherwise returns
            built-in defaults.

    Returns:
        Validated ``RepoConfig`` instance.

    Raises:
        RepackError: If the config file is missing, invalid TOML, or has invalid fields.
    """
    if config_path is None:
        default_path = pathlib.Path(__file__).resolve().parent / "config.toml"
        if not default_path.exists():
            return RepoConfig(
                package=PackageConfig(),
                security=SecurityConfig(),
                apt=AptConfig(),
                targets=(),
            )
        config_path = default_path

    if not config_path.exists():
        raise RepackError(f"Config file not found: {config_path}")

    try:
        with config_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (tomllib.TOMLDecodeError, OSError) as exc:
        raise RepackError(f"Failed to parse config {config_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise RepackError(f"Invalid config root in {config_path}: expected TOML table")

    try:
        pkg_raw = raw.get("package", {})
        xz_preset = int(pkg_raw.get("xz_preset", PackageConfig.xz_preset))
        if not 0 <= xz_preset <= 9:
            raise RepackError(f"Invalid package.xz_preset {xz_preset}: must be 0..9")
        pkg_cfg = PackageConfig(
            maintainer=str(pkg_raw.get("maintainer", PackageConfig.maintainer)),
            name_suffix=str(pkg_raw.get("name_suffix", PackageConfig.name_suffix)),
            version_suffix=str(pkg_raw.get("version_suffix", PackageConfig.version_suffix)),
            append_timestamp=bool(pkg_raw.get("append_timestamp", PackageConfig.append_timestamp)),
            section=str(pkg_raw.get("section", PackageConfig.section)),
            priority=str(pkg_raw.get("priority", PackageConfig.priority)),
            xz_preset=xz_preset,
        )

        sec_raw = raw.get("security", {})
        sig_mode = str(sec_raw.get("verify_upstream_sig", SecurityConfig.verify_upstream_sig))
        if sig_mode not in VALID_SIG_MODES:
            raise RepackError(
                f"Invalid security.verify_upstream_sig {sig_mode!r}: expected one of {sorted(VALID_SIG_MODES)}"
            )
        sec_cfg = SecurityConfig(
            verify_upstream_sig=sig_mode,
            ubuntu_keyring=str(sec_raw.get("ubuntu_keyring", SecurityConfig.ubuntu_keyring)),
        )

        apt_raw = raw.get("apt", {})
        keep_versions = int(apt_raw.get("keep_versions", AptConfig.keep_versions))
        if keep_versions < 1:
            raise RepackError(f"Invalid apt.keep_versions {keep_versions}: must be >= 1")
        apt_cfg = AptConfig(
            suite=str(apt_raw.get("suite", AptConfig.suite)),
            component=str(apt_raw.get("component", AptConfig.component)),
            origin=str(apt_raw.get("origin", AptConfig.origin)),
            label=str(apt_raw.get("label", AptConfig.label)),
            description=str(apt_raw.get("description", AptConfig.description)),
            base_url=str(apt_raw.get("base_url", AptConfig.base_url)).rstrip("/"),
            keep_versions=keep_versions,
            homepage=str(apt_raw.get("homepage", AptConfig.homepage)).strip(),
            author=str(apt_raw.get("author", AptConfig.author)).strip(),
            author_url=str(apt_raw.get("author_url", AptConfig.author_url)).strip(),
        )

        targets: list[TargetConfig] = []
        seen_ids: set[str] = set()
        for item in raw.get("targets", []):
            tid = str(item["id"]).strip()
            raw_suites = item.get("suites")
            if raw_suites is not None:
                if not isinstance(raw_suites, list) or not raw_suites:
                    raise RepackError(f"Target {tid!r} 'suites' must be a non-empty list")
                suites = tuple(str(s).strip() for s in raw_suites if str(s).strip())
                if not suites:
                    raise RepackError(f"Target {tid!r} 'suites' must contain non-empty suite names")
                suite = suites[0]
            else:
                suite = str(item["suite"]).strip()
                suites = (suite,)
            arch = str(item.get("arch", "amd64")).strip()
            if not tid or not suite or not arch:
                raise RepackError("Target entries require non-empty 'id', 'suite', and 'arch'")
            if tid in seen_ids:
                raise RepackError(f"Duplicate target id in config: {tid!r}")
            seen_ids.add(tid)
            targets.append(
                TargetConfig(
                    id=tid,
                    branch=str(item.get("branch", tid)),
                    suite=suite,
                    arch=arch,
                    meta_package=str(item.get("meta_package", "")),
                    mirror=item.get("mirror"),
                    suites=suites,
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise RepackError(f"Invalid configuration in {config_path}: {exc}") from exc

    return RepoConfig(package=pkg_cfg, security=sec_cfg, apt=apt_cfg, targets=tuple(targets))


# ---------------------------------------------------------------------------
# Signal Handling & Concurrency Locking
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def install_signal_handlers() -> Iterator[None]:
    """Install SIGINT, SIGTERM, and SIGHUP handlers raising ``SignalInterrupt``.

    Once a signal triggers unwinding, handlers switch to ``SIG_IGN`` while
    ``finally`` blocks run so a second signal does not abort temp-dir cleanup.
    """
    handled = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGHUP"):
        handled.append(signal.SIGHUP)

    previous: dict[int, signal.Handlers] = {}

    def _handler(signum: int, _frame: object) -> None:
        for sig in handled:
            signal.signal(sig, signal.SIG_IGN)
        raise SignalInterrupt(signum)

    for sig in handled:
        previous[sig] = signal.getsignal(sig)
        signal.signal(sig, _handler)

    try:
        yield
    finally:
        for sig, prev in previous.items():
            signal.signal(sig, prev)


@contextlib.contextmanager
def acquire_run_lock(lock_path: pathlib.Path, enabled: bool = True) -> Iterator[None]:
    """Acquire a non-blocking exclusive ``flock`` for a ``(suite, arch)`` target.

    Uses ``O_NOFOLLOW`` when available so a pre-existing symlink in a shared
    temp directory cannot be truncated or overwritten.
    """
    if not enabled:
        yield
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o644)
    except OSError as exc:
        raise RepackError(f"Cannot open lock file {lock_path}: {exc}") from exc

    acquired = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except BlockingIOError as exc:
            holder = ""
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                pid_text = os.read(fd, 64).decode("utf-8", errors="replace").strip()
                if pid_text:
                    holder = f" (held by PID {pid_text})"
            except OSError:
                pass
            raise RepackError(
                f"Another repack process is already running for this target{holder}: {lock_path}"
            ) from exc

        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        yield
    finally:
        if acquired:
            try:
                os.ftruncate(fd, 0)
            except OSError:
                pass
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


# ---------------------------------------------------------------------------
# HTTP Fetching & Integrity / GPG Verification
# ---------------------------------------------------------------------------


def _is_retryable_http_error(code: int) -> bool:
    """Return True for transient HTTP status codes (429 and 5xx)."""
    return code == 429 or 500 <= code < 600


def download_to_path(
    url: str,
    dest: pathlib.Path,
    timeout: float,
    retries: int,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    allow_not_found: bool = False,
) -> bool:
    """Stream ``url`` to ``dest`` via a ``.part`` staging file with hash verification.

    Args:
        url: HTTP/HTTPS URL to fetch.
        dest: Final destination path (only created atomically on full verification).
        timeout: Socket timeout in seconds per attempt.
        retries: Total attempts before failing on transient errors.
        expected_size: Optional exact byte length check.
        expected_sha256: Optional hex SHA-256 digest check.
        allow_not_found: If True, return False cleanly on HTTP 404.

    Returns:
        True when downloaded and verified, False if ``allow_not_found`` and 404.

    Raises:
        RepackError: On HTTP errors, network failures, size mismatch, or SHA-256 mismatch.
    """
    last_error: Exception | None = None
    part_path = dest.parent / f".{dest.name}.{os.getpid()}.part"

    for attempt in range(1, retries + 1):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            },
        )
        hasher = hashlib.sha256()
        total_bytes = 0

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                if status != 200:
                    raise RepackError(f"Unexpected HTTP status {status} for {url}")

                with part_path.open("wb") as fh:
                    while True:
                        chunk = resp.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        fh.write(chunk)
                        hasher.update(chunk)
                        total_bytes += len(chunk)

            if total_bytes == 0:
                raise RepackError(f"Downloaded empty response from {url}")
            if expected_size is not None and total_bytes != expected_size:
                raise RepackError(
                    f"Size mismatch for {url}: expected {expected_size} bytes, got {total_bytes}"
                )
            digest = hasher.hexdigest()
            if expected_sha256 is not None and digest.lower() != expected_sha256.lower():
                raise RepackError(
                    f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {digest}"
                )
            os.replace(part_path, dest)
            return True

        except urllib.error.HTTPError as exc:
            last_error = exc
            if part_path.exists():
                part_path.unlink()
            if allow_not_found and exc.code == 404:
                return False
            if not _is_retryable_http_error(exc.code) or attempt == retries:
                raise RepackError(f"HTTP error {exc.code} downloading {url}: {exc.reason}") from exc
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            last_error = exc
            if part_path.exists():
                part_path.unlink()
            if attempt == retries:
                raise RepackError(f"Network error downloading {url}: {exc}") from exc
        except RepackError:
            if part_path.exists():
                part_path.unlink()
            raise

        backoff = min(2 ** (attempt - 1), 8)
        time.sleep(backoff)

    raise RepackError(f"Failed downloading {url}: {last_error}")


def verify_release_signature(
    release_path: pathlib.Path,
    release_gpg_path: pathlib.Path,
    keyring_path: pathlib.Path,
    mode: str = "auto",
) -> bool:
    """Verify an upstream Ubuntu ``Release`` + ``Release.gpg`` pair using ``gpgv``.

    Args:
        release_path: Local path to ``Release``.
        release_gpg_path: Local path to detached signature ``Release.gpg``.
        keyring_path: Path to trusted Ubuntu archive keyring (``.gpg``).
        mode: ``"auto"`` (verify if ``gpgv`` and keyring exist), ``"require"``, or ``"off"``.

    Returns:
        True if cryptographically verified, False if skipped under ``"auto"``/``"off"``.

    Raises:
        RepackError: If verification fails or is required but tools/keyring are missing.
    """
    if mode not in VALID_SIG_MODES:
        raise RepackError(f"Invalid signature verification mode: {mode!r}")
    if mode == "off":
        return False

    gpgv_bin = shutil.which("gpgv")
    has_keyring = keyring_path.is_file()
    if gpgv_bin is None or not has_keyring:
        if mode == "require":
            raise RepackError(
                f"Upstream GPG verification required, but gpgv ({gpgv_bin}) or keyring ({keyring_path}) is missing."
            )
        return False

    proc = subprocess.run(
        [gpgv_bin, "--keyring", str(keyring_path), str(release_gpg_path), str(release_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        details = proc.stderr.strip() or proc.stdout.strip() or "invalid signature"
        raise RepackError(f"Upstream Release GPG verification failed: {details}")
    return True


# ---------------------------------------------------------------------------
# Debian Version Comparison & Deb822 Index Parsing
# ---------------------------------------------------------------------------


def parse_release_sha256(release_text: str) -> dict[str, ReleaseArtifact]:
    """Parse the ``SHA256:`` block from an APT ``Release`` file."""
    artifacts: dict[str, ReleaseArtifact] = {}
    in_sha256 = False

    for line in release_text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            in_sha256 = line.strip() == "SHA256:"
            continue
        if not in_sha256:
            continue

        parts = line.split()
        if len(parts) != 3:
            continue
        digest, size_str, rel_path = parts
        if not SHA256_HEX_RE.match(digest) or not size_str.isdigit():
            continue
        artifacts[rel_path] = ReleaseArtifact(
            path=rel_path,
            size=int(size_str),
            sha256=digest.lower(),
        )

    return artifacts


def _split_deb_version(ver: str) -> tuple[int, str, str]:
    """Split a Debian version string into ``(epoch, upstream, revision)``."""
    if ":" in ver:
        epoch_str, rest = ver.split(":", 1)
        epoch = int(epoch_str) if epoch_str.isdigit() else 0
    else:
        epoch, rest = 0, ver
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, ""
    return epoch, upstream, revision


def _deb_char_rank(ch: str) -> int:
    """Return Debian Policy 5.6.12 sort rank: ``~`` < end < letters < punctuation."""
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_deb_part(a: str, b: str) -> int:
    """Compare either the upstream or revision component per Debian Policy 5.6.12."""
    ia, ib = 0, 0
    na, nb = len(a), len(b)

    while ia < na or ib < nb:
        while (ia < na and not a[ia].isdigit()) or (ib < nb and not b[ib].isdigit()):
            ca = _deb_char_rank(a[ia]) if (ia < na and not a[ia].isdigit()) else 0
            cb = _deb_char_rank(b[ib]) if (ib < nb and not b[ib].isdigit()) else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if ia < na and not a[ia].isdigit():
                ia += 1
            if ib < nb and not b[ib].isdigit():
                ib += 1

        da_start = ia
        while ia < na and a[ia].isdigit():
            ia += 1
        db_start = ib
        while ib < nb and b[ib].isdigit():
            ib += 1
        va = int(a[da_start:ia] or "0")
        vb = int(b[db_start:ib] or "0")
        if va != vb:
            return -1 if va < vb else 1

    return 0


def compare_deb_versions(v1: str, v2: str) -> int:
    """Compare two Debian package versions (-1 if v1 < v2, 0 if equal, 1 if v1 > v2)."""
    e1, u1, r1 = _split_deb_version(v1)
    e2, u2, r2 = _split_deb_version(v2)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    cmp_u = _compare_deb_part(u1, u2)
    if cmp_u != 0:
        return cmp_u
    return _compare_deb_part(r1, r2)


def deb_version_gt(v1: str, v2: str) -> bool:
    """Return True if Debian version ``v1`` is strictly greater than ``v2``."""
    return compare_deb_versions(v1, v2) > 0


def parse_stanza(block: str) -> dict[str, str]:
    """Parse a single deb822 / RFC822-style paragraph preserving insertion order."""
    fields: dict[str, str] = {}
    current_key: str | None = None

    for line in block.splitlines():
        if not line:
            continue
        if line[0] in (" ", "\t"):
            if current_key is not None:
                fields[current_key] = f"{fields[current_key]}\n{line.rstrip()}"
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current_key = key.strip()
        fields[current_key] = value.strip()

    return fields


def parse_packages_index(
    packages_text: str,
    version_gt: Callable[[str, str], bool] = deb_version_gt,
) -> dict[str, PackageEntry]:
    """Parse a Debian ``Packages`` index, retaining the newest version per package name."""
    normalized = packages_text.replace("\r\n", "\n")
    packages: dict[str, PackageEntry] = {}

    for raw_block in re.split(r"\n\s*\n", normalized.strip()):
        if not raw_block.strip():
            continue
        fields = parse_stanza(raw_block)
        name = fields.get("Package")
        version = fields.get("Version")
        filename = fields.get("Filename", "")
        size_str = fields.get("Size", "0")
        sha256 = fields.get("SHA256", "")
        if not (name and version):
            continue
        if filename and (not size_str.isdigit() or not SHA256_HEX_RE.match(sha256)):
            continue

        existing = packages.get(name)
        if existing is not None and not version_gt(version, existing.version):
            continue

        packages[name] = PackageEntry(
            name=name,
            version=version,
            filename=filename,
            size=int(size_str) if size_str.isdigit() else 0,
            sha256=sha256.lower(),
            depends=fields.get("Depends", ""),
            raw_fields=fields,
        )

    return packages


# ---------------------------------------------------------------------------
# Pure-Python ``ar`` & ``.deb`` Reader / Writer
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def open_deb_tar_member(deb_path: pathlib.Path, member_prefix: str) -> Iterator[tarfile.TarFile]:
    """Locate and stream ``control.tar.*`` or ``data.tar.*`` inside a ``.deb`` archive."""
    try:
        with deb_path.open("rb") as fh:
            magic = fh.read(len(AR_MAGIC))
            if magic != AR_MAGIC:
                raise RepackError(f"Invalid .deb archive (missing ar magic): {deb_path}")

            while True:
                hdr = fh.read(60)
                if not hdr:
                    break
                if len(hdr) != 60 or hdr[58:60] != b"`\n":
                    raise RepackError(f"Corrupt ar header in {deb_path}")

                # Both GNU ar ("name/") and dpkg-deb ("name") trailing conventions are handled.
                raw_name = hdr[0:16].decode("ascii", errors="replace").rstrip(" ").rstrip("/")
                size_str = hdr[48:58].decode("ascii", errors="replace").strip()
                if not size_str.isdigit():
                    raise RepackError(f"Invalid ar member size {size_str!r} in {deb_path}")
                member_size = int(size_str)

                if raw_name == member_prefix or raw_name.startswith(f"{member_prefix}."):
                    payload = _BoundedReader(fh, member_size)
                    if raw_name == member_prefix:
                        with tarfile.open(fileobj=payload, mode="r|") as tar:
                            yield tar
                    elif raw_name.endswith(".zst"):
                        with zstd.ZstdFile(payload, "rb") as zf:
                            with tarfile.open(fileobj=zf, mode="r|") as tar:
                                yield tar
                    elif raw_name.endswith(".xz"):
                        with lzma.LZMAFile(payload, "rb") as xf:
                            with tarfile.open(fileobj=xf, mode="r|") as tar:
                                yield tar
                    elif raw_name.endswith(".gz"):
                        with gzip.GzipFile(fileobj=payload, mode="rb") as gf:
                            with tarfile.open(fileobj=gf, mode="r|") as tar:
                                yield tar
                    elif raw_name.endswith(".bz2"):
                        with bz2.BZ2File(payload, "rb") as bf:
                            with tarfile.open(fileobj=bf, mode="r|") as tar:
                                yield tar
                    else:
                        raise RepackError(
                            f"Unsupported archive member {raw_name!r} in {deb_path}"
                        )
                    return

                # ar members are 2-byte aligned; odd payloads have a single '\n' pad byte.
                fh.seek(member_size + (member_size % 2), os.SEEK_CUR)
    except (tarfile.TarError, zstd.ZstdError, lzma.LZMAError, gzip.BadGzipFile, OSError) as exc:
        raise RepackError(f"Failed reading {member_prefix}.* from {deb_path}: {exc}") from exc

    raise RepackError(f"No {member_prefix}.* member found in {deb_path}")


def read_deb_control(deb_path: pathlib.Path) -> dict[str, str]:
    """Read and parse ``./control`` from a ``.deb`` package."""
    try:
        with open_deb_tar_member(deb_path, "control.tar") as tar:
            for member in tar:
                if member.name.lstrip("./") == "control" and member.isreg():
                    fh = tar.extractfile(member)
                    if fh is None:
                        break
                    text = fh.read().decode("utf-8", errors="replace")
                    return parse_stanza(text)
    except (tarfile.TarError, OSError) as exc:
        raise RepackError(f"Failed reading control metadata from {deb_path}: {exc}") from exc
    raise RepackError(f"Missing control file inside {deb_path}")


def format_ar_header(name: str, size: int, mtime: int) -> bytes:
    """Format a 60-byte ``ar`` member header owned by ``root:root``."""
    if len(name.encode("ascii")) > 16:
        raise RepackError(f"ar member name exceeds 16 bytes: {name!r}")
    header = (
        f"{name:<16}"
        f"{mtime:<12d}"
        f"{0:<6d}"
        f"{0:<6d}"
        f"{0o100644:<8o}"
        f"{size:<10d}"
        "`\n"
    ).encode("ascii")
    if len(header) != 60:
        raise RepackError(f"Unexpected ar header length {len(header)} for {name!r}")
    return header


def write_deb_archive(
    dest_deb: pathlib.Path,
    control_tar_gz: bytes,
    data_tar_xz_path: pathlib.Path,
    mtime: int | None = None,
) -> None:
    """Assemble a legacy-compatible ``.deb`` ``ar`` archive.

    Uses ``control.tar.gz`` + ``data.tar.xz`` (not ``control.tar.xz``, which
    requires ``dpkg >= 1.17.6`` and fails on Debian 7 ``dpkg 1.16``).
    """
    stamp = int(time.time()) if mtime is None else mtime
    debian_binary = b"2.0\n"
    data_size = data_tar_xz_path.stat().st_size

    try:
        with dest_deb.open("wb") as out_fh:
            out_fh.write(AR_MAGIC)

            for name, payload in (("debian-binary", debian_binary), ("control.tar.gz", control_tar_gz)):
                out_fh.write(format_ar_header(name, len(payload), stamp))
                out_fh.write(payload)
                if len(payload) % 2 == 1:
                    out_fh.write(b"\n")

            out_fh.write(format_ar_header("data.tar.xz", data_size, stamp))
            with data_tar_xz_path.open("rb") as data_fh:
                while True:
                    chunk = data_fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    out_fh.write(chunk)
            if data_size % 2 == 1:
                out_fh.write(b"\n")
    except OSError as exc:
        raise RepackError(f"Failed writing .deb archive {dest_deb}: {exc}") from exc


def build_control_tar_gz(
    control_fields: dict[str, str],
    md5sums: list[tuple[str, str]],
    postinst: str | None = None,
    postrm: str | None = None,
    mtime: int | None = None,
) -> bytes:
    """Create a ``dpkg 1.16``-compatible ``control.tar.gz`` archive in memory.

    Uses ``tarfile.GNU_FORMAT`` so legacy GNU tar / ``dpkg`` versions do not see
    PAX extended headers.
    """
    stamp = int(time.time()) if mtime is None else mtime
    control_lines = [f"{k}: {v}" for k, v in control_fields.items() if v != ""]
    control_bytes = ("\n".join(control_lines) + "\n").encode("utf-8")
    md5sums_bytes = "".join(f"{digest}  {rel}\n" for digest, rel in md5sums).encode("utf-8")

    out_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=out_buf, mode="wb", mtime=stamp) as gz_fh:
        with tarfile.open(fileobj=gz_fh, mode="w|", format=tarfile.GNU_FORMAT) as tar:
            root_dir = tarfile.TarInfo(name="./")
            root_dir.type = tarfile.DIRTYPE
            root_dir.mode = 0o755
            root_dir.mtime = stamp
            root_dir.uid = 0
            root_dir.gid = 0
            root_dir.uname = "root"
            root_dir.gname = "root"
            tar.addfile(root_dir)

            entries: list[tuple[str, int, bytes]] = [
                ("./control", 0o644, control_bytes),
                ("./md5sums", 0o644, md5sums_bytes),
            ]
            if postinst is not None:
                entries.append(("./postinst", 0o755, postinst.encode("utf-8")))
            if postrm is not None:
                entries.append(("./postrm", 0o755, postrm.encode("utf-8")))

            for name, mode, data in entries:
                info = tarfile.TarInfo(name=name)
                info.type = tarfile.REGTYPE
                info.mode = mode
                info.mtime = stamp
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    return out_buf.getvalue()


# ---------------------------------------------------------------------------
# Pure-Python OpenPGP v4 RSA Key Generator (RFC 4880 + openssl genrsa)
# ---------------------------------------------------------------------------

_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


@dataclasses.dataclass(frozen=True)
class OpenPGPKeyPair:
    """Generated OpenPGP v4 RSA keypair in ASCII-armored and binary formats."""

    fingerprint: str
    key_id: str
    user_id: str
    private_key_asc: str
    public_key_asc: str
    public_key_gpg: bytes


def _read_der_element(buf: bytes, offset: int, expected_tag: int) -> tuple[bytes, int]:
    """Decode one ASN.1 DER TLV element and return ``(payload, next_offset)``."""
    if offset >= len(buf) or buf[offset] != expected_tag:
        raise RepackError(
            f"Unexpected ASN.1 DER tag at offset {offset}: expected 0x{expected_tag:02x}"
        )
    offset += 1
    if offset >= len(buf):
        raise RepackError("Truncated ASN.1 DER length")
    first = buf[offset]
    offset += 1
    if (first & 0x80) == 0:
        length = first
    else:
        num_octets = first & 0x7F
        if num_octets == 0 or offset + num_octets > len(buf):
            raise RepackError("Invalid ASN.1 DER long length")
        length = int.from_bytes(buf[offset : offset + num_octets], "big")
        offset += num_octets
    end = offset + length
    if end > len(buf):
        raise RepackError("Truncated ASN.1 DER value")
    return buf[offset:end], end


def _parse_pkcs1_rsa_der(der_bytes: bytes) -> tuple[int, int, int, int, int]:
    """Parse PKCS#1 ``RSAPrivateKey`` DER bytes into ``(n, e, d, p, q)``."""
    seq_payload, seq_end = _read_der_element(der_bytes, 0, 0x30)
    if seq_end != len(der_bytes):
        raise RepackError("Trailing data after PKCS#1 RSAPrivateKey DER sequence")

    ints: list[int] = []
    pos = 0
    for _ in range(6):
        val_bytes, pos = _read_der_element(seq_payload, pos, 0x02)
        ints.append(int.from_bytes(val_bytes, "big", signed=False))

    _version, n, e, d, p, q = ints
    if n <= 0 or e <= 1 or d <= 0 or p <= 1 or q <= 1 or p * q != n:
        raise RepackError("Parsed PKCS#1 RSA key failed structural validation")
    return n, e, d, p, q


def _parse_pkcs8_rsa_der(der_bytes: bytes) -> tuple[int, int, int, int, int]:
    """Extract PKCS#1 ``RSAPrivateKey`` from a PKCS#8 ``PrivateKeyInfo`` DER structure."""
    seq_payload, seq_end = _read_der_element(der_bytes, 0, 0x30)
    if seq_end != len(der_bytes):
        raise RepackError("Trailing data after PKCS#8 PrivateKeyInfo DER sequence")
    _ver, pos = _read_der_element(seq_payload, 0, 0x02)
    _alg, pos = _read_der_element(seq_payload, pos, 0x30)
    pkcs1_der, _end = _read_der_element(seq_payload, pos, 0x04)
    return _parse_pkcs1_rsa_der(pkcs1_der)


def _encode_pgp_mpi(value: int) -> bytes:
    """Encode a non-negative integer as an RFC 4880 Multi-Precision Integer (MPI)."""
    if value < 0:
        raise RepackError("OpenPGP MPI value must be non-negative")
    bit_len = value.bit_length()
    if bit_len == 0:
        return b"\x00\x00"
    byte_len = (bit_len + 7) // 8
    return bit_len.to_bytes(2, "big") + value.to_bytes(byte_len, "big")


def _pgp_packet(tag: int, body: bytes) -> bytes:
    """Wrap ``body`` in an RFC 4880 old-format packet header for wide compatibility."""
    length = len(body)
    if length < 256:
        header = bytes([0x80 | (tag << 2) | 0, length])
    elif length < 65536:
        header = bytes([0x80 | (tag << 2) | 1]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x80 | (tag << 2) | 2]) + length.to_bytes(4, "big")
    return header + body


def _pgp_subpacket(sub_type: int, payload: bytes) -> bytes:
    """Encode an RFC 4880 signature subpacket."""
    total_len = 1 + len(payload)
    if total_len < 192:
        hdr = bytes([total_len])
    elif total_len < 8384:
        adj = total_len - 192
        hdr = bytes([((adj >> 8) + 192) & 0xFF, adj & 0xFF])
    else:
        hdr = bytes([0xFF]) + total_len.to_bytes(4, "big")
    return hdr + bytes([sub_type]) + payload


def _crc24_openpgp(data: bytes) -> int:
    """Compute the RFC 4880 24-bit CRC checksum over raw packet bytes."""
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _armor_openpgp(block_label: str, payload: bytes) -> str:
    """Encode OpenPGP binary packets into RFC 4880 ASCII armor with CRC-24."""
    b64 = base64.b64encode(payload).decode("ascii")
    wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    crc_bytes = _crc24_openpgp(payload).to_bytes(3, "big")
    crc_b64 = base64.b64encode(crc_bytes).decode("ascii")
    return (
        f"-----BEGIN PGP {block_label} BLOCK-----\n\n"
        f"{wrapped}\n"
        f"={crc_b64}\n"
        f"-----END PGP {block_label} BLOCK-----\n"
    )


def generate_openpgp_rsa_keypair(
    user_id: str,
    bits: int = 4096,
    created_at: int | None = None,
    openssl_bin: str = "openssl",
) -> OpenPGPKeyPair:
    """Generate an OpenPGP v4 RSA keypair compatible with GnuPG 1.4+ and 2.x.

    Uses the system ``openssl genrsa`` binary for prime/key generation and builds
    the RFC 4880 Secret-Key, Public-Key, User ID, and SHA-256 self-certification
    packets directly in Python without requiring ``gnupg``.
    """
    uid_clean = user_id.strip()
    if not uid_clean or "\n" in uid_clean or "\r" in uid_clean:
        raise RepackError(f"Invalid OpenPGP User ID: {user_id!r}")
    if bits < 2048:
        raise RepackError(f"RSA key size must be >= 2048 bits (got {bits})")

    resolved_openssl = shutil.which(openssl_bin)
    if resolved_openssl is None and os.path.isabs(openssl_bin) and os.access(openssl_bin, os.X_OK):
        resolved_openssl = openssl_bin
    if resolved_openssl is None and openssl_bin == "openssl" and os.access("/usr/bin/openssl", os.X_OK):
        resolved_openssl = "/usr/bin/openssl"
    if resolved_openssl is None:
        raise RepackError(f"Required OpenSSL binary not found: {openssl_bin!r}")

    proc = subprocess.run(
        [resolved_openssl, "genrsa", str(bits)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RepackError(f"openssl genrsa failed: {proc.stderr.strip()}")

    pem_pkcs1 = re.search(
        r"-----BEGIN RSA PRIVATE KEY-----\s*(.*?)\s*-----END RSA PRIVATE KEY-----",
        proc.stdout,
        re.DOTALL,
    )
    pem_pkcs8 = re.search(
        r"-----BEGIN PRIVATE KEY-----\s*(.*?)\s*-----END PRIVATE KEY-----",
        proc.stdout,
        re.DOTALL,
    )
    if pem_pkcs1 is not None:
        n, e, d, p, q = _parse_pkcs1_rsa_der(base64.b64decode(pem_pkcs1.group(1)))
    elif pem_pkcs8 is not None:
        n, e, d, p, q = _parse_pkcs8_rsa_der(base64.b64decode(pem_pkcs8.group(1)))
    else:
        raise RepackError("openssl genrsa output did not contain a PKCS#1 or PKCS#8 RSA key block")

    if p > q:
        p, q = q, p
    u = pow(p, -1, q)

    ts = int(time.time()) if created_at is None else int(created_at)
    pub_body = (
        b"\x04"
        + ts.to_bytes(4, "big")
        + b"\x01"
        + _encode_pgp_mpi(n)
        + _encode_pgp_mpi(e)
    )
    pub_hash_input = b"\x99" + len(pub_body).to_bytes(2, "big") + pub_body
    fingerprint_bytes = hashlib.sha1(pub_hash_input).digest()
    fingerprint_hex = fingerprint_bytes.hex().upper()
    key_id_bytes = fingerprint_bytes[12:20]
    key_id_hex = key_id_bytes.hex().upper()

    sec_material = (
        _encode_pgp_mpi(d)
        + _encode_pgp_mpi(p)
        + _encode_pgp_mpi(q)
        + _encode_pgp_mpi(u)
    )
    sec_checksum = (sum(sec_material) & 0xFFFF).to_bytes(2, "big")
    sec_body = pub_body + b"\x00" + sec_material + sec_checksum

    uid_bytes = uid_clean.encode("utf-8")
    hashed_subs = b"".join(
        [
            _pgp_subpacket(2, ts.to_bytes(4, "big")),       # Signature Creation Time
            _pgp_subpacket(27, b"\x03"),                    # Key Flags: Certify + Sign
            _pgp_subpacket(33, b"\x04" + fingerprint_bytes),  # Issuer Fingerprint
            _pgp_subpacket(11, b"\x09\x08\x07"),            # Preferred Symmetric: AES-256/192/128
            _pgp_subpacket(21, b"\x08\x0a\x09\x02"),        # Preferred Hash: SHA256/512/384/1
            _pgp_subpacket(30, b"\x01"),                    # Features: MDC
        ]
    )
    unhashed_subs = _pgp_subpacket(16, key_id_bytes)        # Issuer Key ID (for GnuPG 1.4)

    sig_header = b"\x04\x13\x01\x08" + len(hashed_subs).to_bytes(2, "big") + hashed_subs
    uid_hash_input = b"\xb4" + len(uid_bytes).to_bytes(4, "big") + uid_bytes
    trailer = b"\x04\xff" + len(sig_header).to_bytes(4, "big")
    digest = hashlib.sha256(pub_hash_input + uid_hash_input + sig_header + trailer).digest()

    digest_info = _SHA256_DIGEST_INFO_PREFIX + digest
    mod_len = (n.bit_length() + 7) // 8
    pad_len = mod_len - len(digest_info) - 3
    if pad_len < 8:
        raise RepackError("RSA modulus too small for PKCS#1 v1.5 SHA-256 padding")
    em = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(em, "big"), d, n)

    sig_body = (
        sig_header
        + len(unhashed_subs).to_bytes(2, "big")
        + unhashed_subs
        + digest[:2]
        + _encode_pgp_mpi(sig_int)
    )

    uid_pkt = _pgp_packet(13, uid_bytes)
    sig_pkt = _pgp_packet(2, sig_body)
    public_key_gpg = _pgp_packet(6, pub_body) + uid_pkt + sig_pkt
    private_key_bytes = _pgp_packet(5, sec_body) + uid_pkt + sig_pkt

    return OpenPGPKeyPair(
        fingerprint=fingerprint_hex,
        key_id=key_id_hex,
        user_id=uid_clean,
        private_key_asc=_armor_openpgp("PRIVATE KEY", private_key_bytes),
        public_key_asc=_armor_openpgp("PUBLIC KEY", public_key_gpg),
        public_key_gpg=public_key_gpg,
    )


if __name__ == "__main__":
    _parser = argparse.ArgumentParser(
        description="Shared pure-Python utilities for Debian packaging, TOML config, locking, and HTTP."
    )
    _parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    _parser.parse_args()
    _parser.print_help()
