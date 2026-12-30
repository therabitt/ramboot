# Changelog

All notable changes to `ramboot` are documented in this file.

## [0.1.0] — 2026-12-30

First public release of `ramboot` — a zero-dependency-heavy, single-binary Rust tool (CLI + interactive TUI) to safely boot and install Linux ISOs into RAM without a USB flash drive.

### Added
- **Read-only diagnostics (`doctor` & `inspect`):**
  - Detects UEFI/BIOS, Secure Boot, kernel lockdown, memory headroom, root filesystem, Btrfs multi-mountpoints (`MOUNTPOINTS`), batteries, and installed boot tools (`efibootmgr`, `kexec`, `bsdtar`, `xorriso`, `lsblk`, `blkid`, `findmnt`, `grub-reboot`).
  - Recognizes Arch (`archiso`), Debian (`live-boot`), Ubuntu (`casper`, including layered `.squashfs` payloads), and Fedora (`dracut`), with `--verbose` and `--json` output and separate raw-ISO vs per-component FAT32 4 GiB checks.
- **Guided Mode (`--mode guided`):**
  - Stages extracted kernel, initrd, and payload layers onto a UEFI-readable FAT32/ESP partition under `<mount>/ramboot/<slug>/`.
  - Pure-Rust FIPS 180-4 SHA-256 verification, atomic JSON state manifest, and full PE/COFF EFI Application header validation (`MZ`, `e_lfanew`, `PE\0\0`, COFF/Optional header, `Subsystem == 10`, section table bounds) before touching NVRAM.
  - Uses `efibootmgr --create-only` and one-shot `BootNext` (never modifies `BootOrder`), with automatic rollback on failure and optional `--keep-rescue` marker + portable `ramboot-manifest.json`.
- **Minimal Disk Touch Mode (`--mode kexec`):**
  - Extracts only kernel + initrd into `/run/ramboot/<slug>` (tmpfs), resolves Btrfs subvolume loopback paths (e.g. `/@home/...`), detects Fedora `CDLABEL=` via `blkid`, validates kernel/initrd headers, and runs `kexec -l` without ever rebooting automatically.
  - Auto-clears stale post-reboot `kexec` manifests when `/sys/kernel/kexec_loaded == 0` and the tmpfs workdir is gone.
- **Safety, Cancel & Cleanup:**
  - `plan` and `prepare --dry-run` are strictly read-only; applying requires typing `yes` (or `--yes`).
  - `status [--verify]`, `undo`, `cancel` (alias for `undo`), and post-install `cleanup [--force]` discovering portable ESP manifests and orphan `ramboot (` UEFI entries.
  - Pure-Rust ANSI/termios interactive TUI wizard (`ramboot` / `ramboot tui`) with early heads-up warnings and a post-apply **`Keep Prepared & Exit` / `Cancel & Undo Now`** screen.
- **Testing & Release Infrastructure:**
  - 39 unit tests (zero warnings under `clippy -D warnings`), GitHub Actions CI, dual `MIT` / `Apache-2.0` license files, and disposable QEMU/OVMF smoke harness (`scripts/qemu-smoke.sh`, `docs/testing.md`).

### Verified End-to-End (QEMU/OVMF UEFI + Btrfs VM)
- Arch Linux (`7.3.11-arch1-2`, Btrfs `/@` & `/@home`) booting `archlinux-2026.12.01-x86_64.iso` (`7.3.6-arch1-2`):
  - Guided `BootNext` + `copytoram` + unmounted `/dev/vda` + automatic return to original OS + `--keep-rescue` / `cleanup --force`.
  - `kexec` loopback on Btrfs `/@home` + `cancel` (`kexec_loaded == 0`) + live `systemctl kexec`.
  - TUI post-apply `Cancel & Undo Now`.
