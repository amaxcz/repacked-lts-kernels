# repacked-lts-kernels

**Old Linux. New kernels. Sleep well.**

**Keep your existing Linux system while receiving current kernel security fixes and bug fixes — without upgrading `glibc` or the underlying distribution.**

Legacy `amd64` Debian (`7–11`), Ubuntu (`12.04–20.04`), and Linux Mint systems often remain in service long after their stock kernels stop receiving security updates. Modern upstream kernel packages, however, are not designed for older package managers, system libraries, and userspace environments.

**Repacked LTS Kernels** bridges this gap by repackaging **original, unmodified Ubuntu LTS kernel binaries (`5.15`, `6.8`, and `7.0`)** into legacy-compatible Debian packages. Kernel and module binaries are verified byte-for-byte against upstream rather than rebuilt from source. A signed APT repository delivers automated kernel updates, optional extra/GPU drivers, kernel headers with static build tools, hardware firmware, and detailed CVE tracking. No compilation. No `glibc` upgrade. Just APT.

### Why Repack Instead of Official Packages or Rebuilding?

| Aspect | Official Modern Packages | Repacked LTS Kernels |
| --- | --- | --- |
| Original Ubuntu binaries | Yes | Yes (unmodified) |
| Security & bug fixes | Yes | Yes, from upstream |
| Older `dpkg` / `apt` compatibility | Not guaranteed | Primary goal |
| `glibc` upgrade | May be required | Not required |
| Package & module format | `zstd` / compressed `.ko` | Legacy `xz`/`gz`, uncompressed `.ko` |
| CVE tracking | Upstream | Built-in CVE Tracker |
| Custom kernel recompilation | — | No (byte-for-byte verified) |

**Public Web & APT Repository** *(available over both HTTP and HTTPS; served from this repository's [`gh-pages`](https://github.com/amaxcz/repacked-lts-kernels/tree/gh-pages) branch via GitHub Pages + Cloudflare)*:
- **Plain HTTP** *(Debian 7, Ubuntu 12.04, legacy GnuTLS, TLS-filtered networks)*: http://repacked-lts-kernels.dont-stop-me-now.com/
- **HTTPS** *(Debian 8+, Ubuntu 14.04+, Linux Mint, key checksum verification; requires `apt-transport-https` on Debian ≤ 9 / Ubuntu ≤ 16.04)*: https://repacked-lts-kernels.dont-stop-me-now.com/
- **CVE & Security Tracker** *(5.15 / 6.8 / 7.0 LTS per-CVE status & CSV)*: https://repacked-lts-kernels.dont-stop-me-now.com/security/ ([plain HTTP](http://repacked-lts-kernels.dont-stop-me-now.com/security/) · [CSV](https://repacked-lts-kernels.dont-stop-me-now.com/security.csv))

## Quick Start (TL;DR)

Signed with the shared **RSA-4096** GPG key (`dont-stop-me-now-archive-keyring.gpg`, compatible with `gpgv 1.4` on Debian 7).

### Option 1 — Plain HTTP (Debian 7–8, Ubuntu 12.04–14.04, outdated CA stores)

Works when your system's current CA bundle, `curl`, or legacy GnuTLS cannot verify modern HTTPS endpoints. The key is verified against its pinned SHA-256 checksum, and `apt-get` verifies the RSA-4096 `InRelease` signature and `.deb` SHA-256 hashes:

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://repacked-lts-kernels.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://repacked-lts-kernels.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/repacked-lts-kernels.list && \
apt-get update && \
apt-get install linux-image-legacy-6.8
# Or 7.0 (Ubuntu 26.04 GA) / 5.15 (append -full for extra/GPU modules)
# Optional:
apt-get install linux-headers-legacy-6.8    # ABI-matched headers with static host build tools
apt-get install linux-firmware-legacy       # uncompressed Resolute + Jammy obsolete firmware (replaces distro firmware)
```

### Option 2 — HTTPS with `signed-by` (Debian 9+, Ubuntu 16.04+)

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    curl -fsSL -o "$TEMP_KEYRING" https://repacked-lts-kernels.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -d -m 0755 /etc/apt/keyrings && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb [signed-by=/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg] https://repacked-lts-kernels.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/repacked-lts-kernels.list && \
apt-get update && \
apt-get install linux-image-legacy-6.8
```

### Available Metapackages

| Metapackage | Purpose | Notes |
| --- | --- | --- |
| `linux-image-legacy-{5.15,6.8,7.0}` | Kernel + core modules | Recommended default for VMs and servers |
| `linux-image-legacy-{5.15,6.8,7.0}-full` | Kernel + extra & GPU modules | Adds `linux-modules-extra` (and `linux-modules-gpu` on 7.0) |
| `linux-headers-legacy-{5.15,6.8,7.0}` | Kernel headers + static tools | Host tools (`fixdep`, `modpost`, `objtool`, `sign-file`) statically linked; compatible target `gcc` still required |
| `linux-firmware-legacy` | Hardware firmware (all series) | Optional; uncompressed `/lib/firmware/` (`Resolute` + `Jammy` obsolete), replaces distro `linux-firmware` / `firmware-*` |

Key verification checksums (pinned here over GitHub HTTPS):
- **OpenPGP Fingerprint:** `8DDA A69F DE6C 2B8A 76D1 EEBC 6C97 03C9 87E8 BE47`
- **SHA-256 (`key.gpg`):** `f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02`
- **SHA-256 (`key.asc`):** `d7f3f0da42ddedc9c8b162523a2f893e838877f5a7d138b191c867c39dee47a5`

> [!NOTE]
> **Unsigned / local mirrors:** Official builds at `repacked-lts-kernels.dont-stop-me-now.com` publish signed `Release.gpg` and `InRelease` metadata. If you run an unsigned local mirror or fork without `GPG_PRIVATE_KEY`, add `[trusted=yes]` (see note #4 below for `APT::Get::AllowUnauthenticated`).

## Debian 7 (Wheezy) & Ubuntu 12.04 Notes

1. **Why Cloudflare + plain HTTP (`repacked-lts-kernels.dont-stop-me-now.com`):** Legacy systems are what they are — Debian 7 and Ubuntu 12.04 still run 2012-era `libgnutls26` and outdated CA bundles that cannot complete modern TLS handshakes (`gnutls_handshake() failed: A TLS fatal alert has been received`), failing on both GitHub Pages' strict TLS 1.2/1.3 and Cloudflare Free's ECDSA (`prime256v1`) Universal SSL certificates. Meanwhile, bare GitHub Pages (`*.github.io`) forces a `301` redirect from HTTP to HTTPS. Rather than forcing manual `.deb` transfers on every box, we front the repo with a **Cloudflare proxy** on `repacked-lts-kernels.dont-stop-me-now.com` (`Enforce HTTPS` off on GitHub Pages; `Always Use HTTPS`, `Automatic HTTPS Rewrites`, `Browser Integrity Check`, and static `.gz` caching disabled on Cloudflare). That lets Debian 7 use **`http://repacked-lts-kernels.dont-stop-me-now.com`** directly over plain HTTP with full **RSA-4096 GPG** verification (just like `http://archive.debian.org`), while Debian 8+/Ubuntu 14.04+ can use either `http://` or `https://`. Plain HTTP (`http://`) also works in regions with TLS/SNI filtering or internet restrictions, and behind VPNs, routers, or corporate firewalls that block or break HTTPS — with package authenticity and integrity still verified by the RSA-4096 GPG signature. *(For offline/air-gapped boxes, you can still copy the `.deb` files manually and run:)*
     ```bash
     dpkg -i linux-modules-6.8.0-*-legacy_*_amd64.deb linux-image-6.8.0-*-legacy_*_amd64.deb
     ```
2. **`vsyscall` on `glibc 2.13` / `2.15`:** Ubuntu LTS kernels enable `CONFIG_LEGACY_VSYSCALL_XONLY=y`, which handles normal `glibc` calls. If you run legacy static binaries or debuggers that *read* the vsyscall page, pass `vsyscall=emulate` on the kernel command line (or set `REPACKED_LTS_PATCH_GRUB=1` before installing if GRUB `/etc/default/grub` is present). Non-GRUB bootloaders (WSL, `extlinux`, `vfkit`) print a reminder when `glibc < 2.19`.
3. **Rollback & GRUB default:** Keep your stock kernel installed so you can choose it in GRUB if anything breaks. First reboot into another kernel (such as your stock distro kernel), then uninstall the repacked kernel cleanly:
   ```bash
   apt-get remove linux-image-legacy-6.8 linux-image-legacy-6.8-full \
     linux-image-6.8.0-*-legacy linux-modules-6.8.0-*-legacy linux-modules-extra-6.8.0-*-legacy
   ```
4. **Legacy `apt.conf` options (`AllowUnauthenticated` / `Check-Valid-Until`):** `[trusted=yes]` in `sources.list` already scopes unauthenticated access to this repository on Debian 7 (`apt 0.9.7`) and Ubuntu 12.04 (`apt 0.8.16`), and our `Release` omits `Valid-Until`. If an older `apt` client or an EOL `archive.debian.org` setup still fails signature or expiration checks, pass the flags per command rather than weakening `/etc/apt/apt.conf` globally:
   ```bash
   apt-get -o APT::Get::AllowUnauthenticated=true -o Acquire::Check-Valid-Until=false update
   apt-get -o APT::Get::AllowUnauthenticated=true install linux-image-legacy-6.8
   ```
   *(Or, on an isolated Debian 7 / EOL host where `archive.debian.org` already requires disabling expired key/validity checks globally, put in `/etc/apt/apt.conf`:)*
   ```text
   APT::Get::AllowUnauthenticated "true";
   Acquire::Check-Valid-Until "false";
   ```
5. **Surviving legacy mirrors for base packages (Debian 7–11 & Ubuntu EOL):**
   - Clean up dead mirrors in `/etc/apt/sources.list` and keep only `archive.debian.org` (`deb-src` lines are commented out to speed up `apt-get update`). Pick the ready-to-copy block for your Debian version:
   <details>
   <summary>Show <code>/etc/apt/sources.list</code> blocks for Debian 7–10 (<code>archive.debian.org</code>)</summary>

   **Debian 7 (Wheezy):**
   ```text
   # Debian 7 (wheezy) EOL archive — binary packages:
   deb http://archive.debian.org/debian-archive/debian/ wheezy main contrib non-free
   deb http://archive.debian.org/debian-archive/debian-security/ wheezy/updates main contrib non-free
   deb http://archive.debian.org/debian-archive/debian/ wheezy-backports main contrib non-free

   # Source packages (uncomment if needed):
   # deb-src http://archive.debian.org/debian-archive/debian/ wheezy main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian-security/ wheezy/updates main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian/ wheezy-backports main contrib non-free
   ```

   **Debian 8 (Jessie):**
   ```text
   # Debian 8 (jessie) EOL archive — binary packages:
   deb http://archive.debian.org/debian-archive/debian/ jessie main contrib non-free
   deb http://archive.debian.org/debian-archive/debian-security/ jessie/updates main contrib non-free
   deb http://archive.debian.org/debian-archive/debian/ jessie-backports main contrib non-free

   # Source packages (uncomment if needed):
   # deb-src http://archive.debian.org/debian-archive/debian/ jessie main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian-security/ jessie/updates main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian/ jessie-backports main contrib non-free
   ```

   **Debian 9 (Stretch):**
   ```text
   # Debian 9 (stretch) EOL archive — binary packages:
   deb http://archive.debian.org/debian-archive/debian/ stretch main contrib non-free
   deb http://archive.debian.org/debian-archive/debian-security/ stretch/updates main contrib non-free
   deb http://archive.debian.org/debian-archive/debian/ stretch-backports main contrib non-free

   # Source packages (uncomment if needed):
   # deb-src http://archive.debian.org/debian-archive/debian/ stretch main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian-security/ stretch/updates main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian/ stretch-backports main contrib non-free
   ```

   **Debian 10 (Buster):**
   ```text
   # Debian 10 (buster) EOL archive — binary packages:
   deb http://archive.debian.org/debian-archive/debian/ buster main contrib non-free
   deb http://archive.debian.org/debian-archive/debian-security/ buster/updates main contrib non-free
   deb http://archive.debian.org/debian-archive/debian/ buster-backports main contrib non-free

   # Source packages (uncomment if needed):
   # deb-src http://archive.debian.org/debian-archive/debian/ buster main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian-security/ buster/updates main contrib non-free
   # deb-src http://archive.debian.org/debian-archive/debian/ buster-backports main contrib non-free
   ```
   </details>

   *(For EOL Ubuntu releases such as 12.04 `precise` or 14.04 `trusty`, use `http://old-releases.ubuntu.com/ubuntu/`.)*
   - For later **Debian 7–11 Extended LTS** updates, put the surviving Freexian mirror in `/etc/apt/sources.list.d/freexian-elts.list` (browse available suites at http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts/dists/ — *thank you to the Budapest University of Technology and Economics (BME) for keeping this historical archive online*):
   <details>
   <summary>Show <code>/etc/apt/sources.list.d/freexian-elts.list</code> blocks for Debian 7–11</summary>

   **Debian 7 (Wheezy):**
   ```text
   # Debian 7 (wheezy) Freexian Extended LTS:
   deb http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts wheezy-lts main contrib non-free
   # deb-src http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts wheezy-lts main contrib non-free
   ```

   **Debian 8 (Jessie):**
   ```text
   # Debian 8 (jessie) Freexian Extended LTS:
   deb http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts jessie-lts main contrib non-free
   # deb-src http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts jessie-lts main contrib non-free
   ```

   **Debian 9 (Stretch):**
   ```text
   # Debian 9 (stretch) Freexian Extended LTS:
   deb http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts stretch-lts main contrib non-free
   # deb-src http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts stretch-lts main contrib non-free
   ```

   **Debian 10 (Buster):**
   ```text
   # Debian 10 (buster) Freexian Extended LTS:
   deb http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts buster-lts main contrib non-free
   # deb-src http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts buster-lts main contrib non-free
   ```

   **Debian 11 (Bullseye):**
   ```text
   # Debian 11 (bullseye) Freexian Extended LTS:
   deb http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts bullseye-lts main contrib non-free
   # deb-src http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts bullseye-lts main contrib non-free
   ```
   </details>

   - Install the Freexian archive keyring so `apt-get update` verifies signatures cleanly (without `NO_PUBKEY`):

     ```bash
     wget http://fake.eik.bme.hu/pub/mirrors/deb.freexian.com/extended-lts/pool/main/f/freexian-archive-keyring/freexian-archive-keyring_2022.06.08_all.deb
     dpkg -i freexian-archive-keyring_2022.06.08_all.deb
     ```

     *(Pass `-o Acquire::Check-Valid-Until=false` if `apt-get` flags expired `Release` timestamps.)*

## Automatic Kernel Updates (`unattended-upgrades`)

On minimal Debian systems `unattended-upgrades` is not installed by default (`apt-get install unattended-upgrades`), and on Ubuntu it only tracks official security pockets. To automatically pull new CVE-patched kernels from this repository across Debian 7–11, Ubuntu 12.04–20.04, and Mint (all versions from `0.79+` onward support `Origins-Pattern`), create a drop-in file `/etc/apt/apt.conf.d/51unattended-upgrades-repacked-lts`:

```text
// Allow unattended kernel upgrades from repacked-lts-kernels (legacy suite):
Unattended-Upgrade::Origins-Pattern {
    "origin=repacked-lts-kernels,archive=legacy";
};
```

- **Enable daily runs & auto-reboot on kernel update:** Create `/etc/apt/apt.conf.d/60repacked-lts-upgrades` (numbers `> 50` override `20auto-upgrades` and `50unattended-upgrades` cleanly without name collisions; please check and verify your original `/etc/apt/apt.conf.d/50unattended-upgrades` configuration for any default reboot/schedule settings, or omit the `Automatic-Reboot` lines if you prefer manual reboots):
  ```text
  APT::Periodic::Update-Package-Lists "1";
  APT::Periodic::Unattended-Upgrade "1";
  // Running kernel stays in memory until reboot; auto-reboot ensures new CVE fixes actually take effect:
  Unattended-Upgrade::Automatic-Reboot "true";
  // Reboot even while SSH/console sessions are open (Debian 9+ / Ubuntu 16.04+):
  Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
  // Debian 8+ / Ubuntu 14.04+ only (schedule off-peak reboot):
  // Unattended-Upgrade::Automatic-Reboot-Time "04:00";
  // Prevents conffile prompts and works around Debian 7 (python-apt 0.8.8):
  Dpkg::Options {
      "--force-confdef";
      "--force-confold";
  };
  ```
- **Test without making changes:** `unattended-upgrades -d --dry-run` (should list `origin=repacked-lts-kernels,archive=legacy` under `Allowed origins`)
- **Keep your rollback kernel:** Leave `Remove-Unused-Dependencies` / `Remove-Unused-Kernel-Packages` at `"false"` so `unattended-upgrades` does not remove your stock distro kernel.
- **Userspace / Freexian ELTS (optional):** The snippet above updates **only** kernels from `repacked-lts-kernels`. If you also configured `freexian-elts` and want unattended user-space security updates too, create `/etc/apt/apt.conf.d/52unattended-upgrades-freexian-elts` using the block for your Debian version:
  <details>
  <summary>Show <code>/etc/apt/apt.conf.d/52unattended-upgrades-freexian-elts</code> blocks for Debian 7–11</summary>

  **Debian 7 (Wheezy):**
  ```text
  Unattended-Upgrade::Origins-Pattern {
      "origin=Freexian,archive=wheezy-lts,label=Freexian-Extended-LTS";
  };
  ```

  **Debian 8 (Jessie):**
  ```text
  Unattended-Upgrade::Origins-Pattern {
      "origin=Freexian,archive=jessie-lts,label=Freexian-Extended-LTS";
  };
  ```

  **Debian 9 (Stretch):**
  ```text
  Unattended-Upgrade::Origins-Pattern {
      "origin=Freexian,archive=stretch-lts,label=Freexian-Extended-LTS";
  };
  ```

  **Debian 10 (Buster):**
  ```text
  Unattended-Upgrade::Origins-Pattern {
      "origin=Freexian,archive=buster-lts,label=Freexian-Extended-LTS";
  };
  ```

  **Debian 11 (Bullseye):**
  ```text
  Unattended-Upgrade::Origins-Pattern {
      "origin=Freexian,archive=bullseye-lts,label=Freexian-Extended-LTS";
  };
  ```
  </details>

- **Reboot required for new kernels:** Installing a newer kernel updates `/boot` and GRUB (creating `/var/run/reboot-required`), but the **running kernel stays in memory until you reboot**. Check `/var/run/reboot-required` / `uname -r` and reboot manually unless you enabled `Automatic-Reboot` in `60repacked-lts-upgrades` above.

## Why This Project Exists

Plenty of `amd64` servers and VMs running **Debian (7–11), Ubuntu (12.04–20.04), or Linux Mint** (or theoretically any Debian-based system) are past standard free security support yet cannot be dist-upgraded in place because user-space applications rely on pinned runtimes and old libraries. Meanwhile, you still need a newer kernel with active CVE fixes and modern drivers — **even on systems as old as Debian 7 (Wheezy), or on Debian 10/11 and Ubuntu 18.04/20.04 stuck on 4.19/5.4/5.10 kernels**.

Upstream Ubuntu LTS security updates are checked **automatically every hour** so new CVE fixes land rapidly. You can inspect per-CVE status (`Fixed`, `Fix available`, `Vulnerable`, `Not affected`, etc.) for the exact published `5.15 LTS`, `6.8 LTS`, and `7.0 LTS` builds in the live tracker, or check Canonical's upstream feeds directly:
- **Repository CVE & Security Tracker:** https://repacked-lts-kernels.dont-stop-me-now.com/security/ ([CSV export](https://repacked-lts-kernels.dont-stop-me-now.com/security.csv), generated from Canonical's `ubuntu-cve-tracker`)
- **Ubuntu Security Notices (USN):** https://ubuntu.com/security/notices?package=linux
- **Ubuntu CVE Tracker (`linux`):** https://ubuntu.com/security/cves?package=linux
- **Upstream Kernel Changelog:** https://launchpad.net/ubuntu/+source/linux/+changelog

Normally, trying to install an upstream `.deb` kernel on an older distro means falling down a rabbit hole: `dpkg` chokes on `zstd`, `kmod` chokes on `.ko.zst`, `apt` demands newer `libc6`/`linux-base`/`initramfs-tools` versions, or you spend hours wondering which upstream package is even compatible and what else it will break.

The goal of this project is **minimal-effort, rapid kernel security patching for any legacy `.deb` host — without touching `glibc`, upgrading dependency trees, or risking a full OS upgrade**:

- **Zero distro-upgrade ripple:** No `libc6`, `linux-base`, or userland version bumps — installs cleanly alongside your existing system and stock kernel via `apt-get`, `dpkg -i`, or Ansible (`DEBIAN_FRONTEND=noninteractive`).

### What the Repacker Changes

1. **Conflict-free package naming & monotonic versioning:** Uses dedicated `-legacy` package names (e.g. `linux-image-<abi>-legacy`) and `<upstream>+<suffix>.<YYYYMMDD.HHMM>` versions so packages never collide with stock legacy distro kernels (only `Conflicts:`/`Replaces:` with an upstream Ubuntu package of the exact same ABI) and always upgrade cleanly via `apt-get`.
2. **Legacy `dpkg` format (`dpkg >= 1.15.6`):** Recompresses upstream `data.tar.zst` and `control.tar.zst` into `control.tar.gz` + `data.tar.xz` using GNU tar headers and `root:root` ownership (avoiding `control.tar.xz`, which requires `dpkg >= 1.17.6`).
3. **Signed kernel & `.ko` modules + target-side `depmod`:** Preserves Canonical's original kernel and module signatures (`vmlinuz` UEFI Secure Boot signature and embedded `SHA-512` module signatures `~Module signature appended~`), allowing Secure Boot on systems with a compatible trusted boot chain. Decompresses `.ko.zst` / `.ko.xz` to plain `.ko`, normalizes `/usr/lib/modules` to `/lib/modules`, strips upstream `depmod` maps, and runs `depmod -a` in `postinst` so binary module indices match the target host's `kmod 9` / `module-init-tools`.
4. **Minimal unversioned dependencies:** Replaces Ubuntu's distro-specific `Depends:` (`linux-base`, versioned `kmod`, etc.) with minimal unversioned `kmod | module-init-tools` and `initramfs-tools | linux-initramfs-tool` for unattended installation across all supported releases.
5. **Essential NLS codepages (`fs/nls/*`) promoted out of `modules-extra` + `-full` metapackages:** Ubuntu ships `cifs.ko`/`ksmbd.ko` in `linux-modules` but puts `nls_utf8.ko`, `nls_cp866.ko`, `nls_cp1251.ko`, etc. in `linux-modules-extra` (~450 MiB unpacked of GPU, audio, Wi-Fi, and media drivers). We promote `kernel/fs/nls/*` into `linux-modules-<abi>-legacy` (~250 KiB overhead) and move `linux-modules-extra-<abi>-legacy` to `Suggests:`. On bare-metal machines that need the full extra driver set tracked automatically across ABI updates, install the `-full` metapackage:
   ```bash
   apt-get install linux-image-legacy-7.0-full   # or 6.8-full / 5.15-full
   ```
6. **Preserved changelogs:** Prepends a repacking changelog entry (e.g. `6.8.0-151.151+amaxcz.YYYYMMDD.HHMM`) onto upstream Ubuntu's `changelog.Debian.gz` under `/usr/share/doc/<pkg>/`.
7. **Verified upstream chain:** Verifies `Release` via `gpgv` + `ubuntu-keyring` (`--verify-upstream-sig require` in CI, `auto` locally) and validates SHA-256 + byte sizes for `Packages.gz` and every `.deb`.

### Which Kernel Should I Choose?

- **Start with `7.0 LTS` (`linux-image-legacy-7.0` — Ubuntu 26.04, supported until 2031) or `6.8 LTS` (`linux-image-legacy-6.8` — Ubuntu 24.04, supported until 2029):** `7.0 LTS` brings the latest filesystem (`ext4`, `btrfs`), networking, `io_uring`, eBPF, and hardware fixes (recommended for Debian 10–11 and Ubuntu 18.04/20.04; also works on older systems if firmware/userspace fits). `6.8 LTS` is the proven balanced default tested down to Debian 7. After rebooting, inspect `dmesg`, network interfaces, disks, and your services.
- **Fallback to `5.15 LTS` (`linux-image-legacy-5.15` — Ubuntu 22.04):** If `7.0` or `6.8` shows issues in `dmesg` with older hardware, proprietary modules, or conservative workloads, switch to the older `5.15 LTS` baseline — or fall back to your stock distro kernel in GRUB at any time.
- **Minimal vs. Full Driver Set (`-full`):** The standard metapackage (`linux-image-legacy-7.0` / `6.8` / `5.15`) is sufficient for most VMs and servers. Choose `-full` (`linux-image-legacy-7.0-full` / `6.8-full` / `5.15-full`) if you need additional GPU, Wi-Fi, audio, media, storage, or other hardware drivers (`linux-modules-extra` / `linux-modules-gpu`), with automatic tracking across kernel ABI updates.

### What Can a Modern Kernel Bring to an Old Linux System?

- **Networking:** WireGuard VPN, TCP BBR, `nftables`, modern network drivers.
- **Containers:** OverlayFS, cgroups v2, modern namespaces, and `seccomp` capabilities.
- **Storage:** NVMe, modern Btrfs and XFS improvements, `io_uring`.
- **Hardware & Virtualization:** Newer CPUs, USB controllers, Ethernet/Wi-Fi adapters, GPUs, and modern KVM/VirtIO improvements.
- **Security & Performance:** Upstream Ubuntu kernel security fixes, newer kernel-level exploit mitigations, and years of scheduler, memory, and disk I/O improvements — **all without replacing `glibc`, applications, or your Linux distribution**.

> Some capabilities require compatible user-space tools (e.g. `wireguard-tools`, `iproute2`, `btrfs-progs`), firmware, or additional kernel modules. Upgrading the kernel does not automatically upgrade user-space packages or resolve existing user-space vulnerabilities.

## Supported Systems (`amd64`)

Designed to work on legacy `amd64` Debian- and Ubuntu-based distributions with `dpkg >= 1.15.6`, `kmod` or `module-init-tools`, and `initramfs-tools` (or `linux-initramfs-tool`) — bringing `5.15` / `6.8` / `7.0` LTS kernels without touching `glibc` or Ubuntu Pro / ESM:

- **Debian** *(stock GA kernel)*: 7 Wheezy (`3.2`), 8 Jessie (`3.16`), 9 Stretch (`4.9`), 10 Buster (`4.19`, free LTS ended June 2024), 11 Bullseye (`5.10`, free LTS ended August 2026) — plus 12+ if desired
- **Ubuntu** *(stock GA kernel)*: 12.04 Precise (`3.2`), 14.04 Trusty (`3.13`), 16.04 Xenial (`4.4`), 18.04 Bionic (`4.15`), 20.04 Focal (`5.4`)
- **Linux Mint:** 13–20 (and theoretically any Debian-based distribution with `dpkg >= 1.15.6`)

*(Stock distribution GA kernel versions are shown; HWE and backports may provide newer versions.)*

## Scope & Trade-offs

- **Retention (`keep_versions = 1`):** Only the newest ABI of each LTS branch (`5.15`, `6.8`, `7.0`) is kept in the published `gh-pages` APT pool to respect GitHub Pages storage limits. Previously installed kernels on your host remain installed for GRUB rollback, though older ABIs cannot be re-downloaded from the live repo once superseded.
- **No `Valid-Until` in `Release`:** Intentionally omitted so legacy hosts with drifted clocks or infrequent updates do not fail `apt-get update` (as an accepted trade-off, replay of older signed `Release` files is not blocked by expiration).
- **Firmware, DKMS & Headers:** Optional kernel headers (`linux-headers-legacy-6.8`, `linux-headers-legacy-7.0`, `linux-headers-legacy-5.15`) are published with statically linked host build utilities (`fixdep`, `modpost`, `objtool`, `resolve_btfids`, `sign-file`, etc.) so they do not depend on the target host's `glibc`/`libelf`/`libssl` versions; however, third-party DKMS modules still require a compatible `gcc` toolchain on the target host (`>= 5.1` for 6.8, `>= 8.1` for 7.0). For hardware firmware, an optional `linux-firmware-legacy` metapackage is published alongside the kernels: it repacks Ubuntu `resolute` firmware subpackages plus `linux-firmware-legacy-obsolete` (Jammy blobs removed from Resolute) with all nested `.zst`/`.xz` files decompressed into standard `/lib/firmware/` (`xz -9` archive compression, replacing distro `linux-firmware`/`firmware-*` cleanly via `Conflicts`/`Replaces`/`Provides`).
- **Use at your own risk:** Kernel upgrades on legacy/production hosts are performed at your own responsibility. Always keep your stock distro kernel installed for GRUB rollback and ensure you have out-of-band console/KVM access and backups before rebooting.

## License & Kernel Source Code (GPLv2)

- The repacking scripts, workflow, and tests in this repository are licensed under the **MIT License** (see [LICENSE](LICENSE)).
- The repackaged Linux kernel binaries (`vmlinuz` and `.ko` modules) are **unmodified upstream Ubuntu kernel binaries** licensed under **GPL-2.0**, preserving Ubuntu's original `/usr/share/doc/<pkg>/copyright` and `changelog.Debian.gz`.
- **Commercial / closed-source software:** Running proprietary user-space applications on top of these kernels does **not** trigger GPL obligations for your application code, per the Linux kernel's explicit **`Linux-syscall-note`** exception.
- Every package's `changelog.Debian.gz` records the exact upstream Ubuntu `linux` source version (e.g. `6.8.0-151.151`, `5.15.0-204.214`, or `7.0.0-44.44`); corresponding source tarballs and `.dsc`/`.diff` patches are available from Ubuntu's archive (`https://launchpad.net/ubuntu/+source/linux` or `apt-get source linux` on Ubuntu `jammy`/`noble`/`resolute`).

---

## Internals, Architecture & Self-Hosting

*The sections below are for administrators, auditors, and developers who want to understand what the repacker does under the hood or run/fork the pipeline themselves.*

### How It's Built (Architecture)

Everything runs without a dedicated build server or third-party Python dependencies:

1. **Upstream verification & repacking ([repack.py](repack.py), [deb_utils.py](deb_utils.py)):** Fetches Canonical's signed Ubuntu LTS packages (`jammy-security` / `noble-security`), verifies `Release` via `gpgv` + `ubuntu-keyring`, validates SHA-256 and byte sizes, and rewrites archives and maintainer scripts into legacy-compatible `.deb` packages.
2. **APT repository, CVE tracker & RSA-4096 signing ([apt_repo.py](apt_repo.py), [security_report.py](security_report.py)):** Validates complete ABI sets and the 100 MiB file limit, builds `Packages`/`Packages.gz`/`Packages.xz` + `Release`, signs `Release.gpg` / `InRelease` with an RSA-4096 key, renders the static landing page, and generates `/security/` + `security.csv` from Canonical's `ubuntu-cve-tracker`.
3. **Zero-cost delivery ([build-kernels.yml](.github/workflows/build-kernels.yml) -> `gh-pages` -> Cloudflare):** GitHub Actions tracks upstream updates hourly (and refreshes the CVE report daily), publishes signed artifacts to `gh-pages`, and Cloudflare fronts the custom domain so both plain `http://` (for 2012-era TLS/GnuTLS) and `https://` work cleanly.

### Enabling GitHub Pages & GPG Signing

1. In GitHub repository settings: **Settings -> Pages -> Source: Deploy from a branch -> `gh-pages` / `/ (root)`**, with Custom domain `repacked-lts-kernels.dont-stop-me-now.com` (`CNAME` is written automatically during publish) and **Enforce HTTPS** disabled so legacy `http://` APT clients work alongside `https://`.
2. *(Required for automated signed publishing)* Add an **RSA 4096** `GPG_PRIVATE_KEY` (and optional `GPG_PASSPHRASE`) in **Settings -> Secrets and variables -> Actions**. You can generate a compatible RSA-4096 OpenPGP key without installing `gnupg` using the built-in Python helper:
   ```bash
   python3.14 apt_repo.py --generate-gpg-key | gh secret set GPG_PRIVATE_KEY
   ```
   Once published, clients verify signatures via `key.gpg` (binary keyring in `/etc/apt/trusted.gpg.d/`) or `key.asc` (`apt-key add -`):
   ```bash
   wget -qO /etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg \
     http://repacked-lts-kernels.dont-stop-me-now.com/key.gpg
   echo "deb http://repacked-lts-kernels.dont-stop-me-now.com legacy main" \
     > /etc/apt/sources.list.d/repacked-lts-kernels.list
   ```

### Configuration & Local Usage

All package metadata, version suffixes, compression settings (`xz_preset`), GPG verification mode, APT retention (`keep_versions`), and target branches live in [config.toml](config.toml).

Requires Python 3.14+ (zero external Python packages or Linux-only build tools):

```bash
python3.14 repack.py --target 6.8-lts --output-dir ./out
python3.14 apt_repo.py --input-dir ./out --output-dir ./repo
```

Run the unit test suite:

```bash
python3.14 -m unittest discover -s tests -v
```

### Independent Upstream Verification (`verify_upstream.py`)

Every build automatically runs a two-way byte-for-byte check before publishing. Because Canonical cryptographically signs both `vmlinuz` (UEFI Secure Boot) and every `.ko` module (embedded SHA-512 signature), no kernel or module binary can be altered without breaking upstream verification. You can also verify the live repository independently at any time — [verify_upstream.py](verify_upstream.py) is a standalone Python 3.14 script (zero external packages) that downloads the official Ubuntu `.deb`s from `security.ubuntu.com` (requiring `Release.gpg` verification via `ubuntu-archive-keyring.gpg` by default, or `--skip-ubuntu-gpg` for unauthenticated hash matching), downloads the repacked `.deb`s from this repository, decompresses `.ko.zst` / `.ko.xz` modules, and proves that **every kernel image and `.ko` module matches Canonical's upstream binaries in both directions (zero modified, zero missing)**:

```bash
curl -fsSLO https://raw.githubusercontent.com/amaxcz/repacked-lts-kernels/main/verify_upstream.py
python3.14 verify_upstream.py --target 6.8-lts   # or 5.15-lts / 7.0-lts (add --skip-ubuntu-gpg if ubuntu-archive-keyring is not installed locally)
```

Example output on `5.15-lts`:
```text
VERIFIED_AUTHENTICATED: 1 kernel image(s) and 6025 .ko modules in 5.15-lts (5.15.0-204-generic, 5.15.0-204.214+amaxcz.20261130.0659) match Canonical upstream Ubuntu (5.15.0-204.214) byte-for-byte.
```

---

If this project saved an old server for you, feel free to leave a star on GitHub — compatibility reports and bug reports in Issues are always welcome.

More projects: [dont-stop-me-now.com](https://dont-stop-me-now.com/)
