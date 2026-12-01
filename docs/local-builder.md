# Local kernel builds for AI agents and automated deployment

Use this path when your pipeline should fetch kernel packages directly from Ubuntu and produce its own installable `.deb` files. It works for QEMU and other VM images, cloud guests such as Hetzner Cloud, and Debian-family hosts where you control the bootloader. Docker or Podman can provide the **build environment**. Ordinary containers run the kernel of their host, so installing the bundle into a container image has no effect on the running host kernel.

## Trust and inputs

Check out or download the source archive of a **reviewed full Git commit** from [GitHub](https://github.com/amaxcz/repacked-lts-kernels). The native builder needs only `build_local.py`, `repack.py`, `deb_utils.py`, `verify_upstream.py` and `config.toml`, together in one directory. The container recipe additionally needs `Dockerfile.builder`.

For example, set `REPACKER_COMMIT` to the reviewed SHA before downloading the source:

```sh
curl -fL --output repacker.tar.gz \
  "https://github.com/amaxcz/repacked-lts-kernels/archive/${REPACKER_COMMIT}.tar.gz"
mkdir repacker
tar -xzf repacker.tar.gz -C repacker --strip-components=1
cd repacker
```

The builder requires a trusted Ubuntu archive keyring and fails if Ubuntu's `Release.gpg` cannot be verified or an index or package fails its SHA-256 or size check. It compares all kernel images and modules against Ubuntu's packages before selecting the requested bundle. The project still supplies the repacking code and the maintainer scripts that will run in the guest. Review the pinned source and get the Ubuntu archive keyring from your builder's trusted package manager or from an existing trusted Ubuntu installation.

## Build with automatic dependencies

From the reviewed source directory on a machine with Docker, run:

```sh
docker build --file Dockerfile.builder --tag local-kernel-builder .
mkdir -p artifacts
docker run --rm --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$PWD/artifacts,dst=/out" \
  local-kernel-builder --target 6.8-lts --profile minimal --output-dir /out/kernel
```

The image installs Python 3.14, `gpgv`, the Ubuntu keyring and CA certificates via Ubuntu APT. The build uses no Python packages from PyPI, compiler, privileged container or Docker socket. Use a fresh output directory for each run. Podman accepts the same build and run arguments. On rootless Podman use `--userns=keep-id` to preserve ownership of the output. A CI deployment can pin the base image by digest as well as pinning the reviewed source commit.

### Run natively

On a POSIX build host with Python 3.14, `gpgv`, a trusted Ubuntu archive keyring and a working CA store:

```sh
python3.14 build_local.py --target 6.8-lts --profile minimal --output-dir artifacts/kernel
```

Use `--ubuntu-keyring /path/to/ubuntu-archive-keyring.gpg` if the builder uses a different keyring path. Python and the verification tools run on the **builder**. The target guest uses its existing package tools and initramfs generator.

## Contract for automation

| Input or output | Meaning |
| --- | --- |
| `--target` | `5.15-lts` (Ubuntu 22.04), `6.8-lts` (Ubuntu 24.04, default), or `7.0-lts` (Ubuntu 26.04). Output architecture is `amd64`. |
| `--profile minimal\|full` | The default bundle has the image, base modules and minimal metapackage. Use `full` for the extra modules and GPU packages where split out. The full profile fails explicitly if the selected build has no separate full profile. |
| `--expect-upstream-version VERSION` | Optional exact Ubuntu package version. If the pocket has moved on, the builder fails before downloading the kernel packages. This is a version check against the active archive. |
| Exit status and stdout | Exit 0 prints the local manifest path. Logs go to stderr. A failed build never publishes an incomplete bundle at the requested path. |
| `manifest.json` | Schema version, target, profile, Ubuntu suite and mirror, exact upstream version, expected `uname -r`, metapackage and the selected files with package versions, byte sizes and SHA-256 hashes. |
| `SHA256SUMS` | Transport-integrity checksums for all selected `.deb` files. Keep this file and the manifest in a trusted artifact channel. |
| Versioning | The repacked package versions include a UTC build stamp. Keep the output bundle for exact reuse across guests. |

## Install and deploy

On a disposable guest or in an image-building chroot with its target filesystems mounted, copy the **whole selected bundle** into a clean directory and verify its packages:

```sh
cd /path/to/kernel-bundle
sha256sum -c SHA256SUMS && dpkg -i ./*.deb
```

Run the install step as root in the target OS. Its existing distro sources or offline cache need to provide any missing `kmod` or initramfs dependencies. During image preparation, check that the guest's `/boot` and any EFI partition are mounted and that the bootloader has an entry for the new kernel. The package suffix `-legacy` is part of the Debian package names. Compare the running kernel against the manifest's `kernel_release` field.

For an in-place VM upgrade, first test the bundle on a clone or canary. Check for removals if the guest already has an Ubuntu package with the same ABI, preserve a bootable kernel with a different ABI, and check the new initramfs before reboot. After boot, verify the expected kernel, the root filesystem, the network and the services you need. For a tool that injects a host-side kernel directly, the bundle still contains both the image and the matching guest modules. Generate or carry the initramfs your boot method requires.

Each run produces a point-in-time artifact. Schedule builds in your own pipeline for subsequent security updates. To run a private APT repository, use `repack.py --verify-upstream-sig require` to build the complete package set, then index it with `apt_repo.py` and sign it with your own key.
