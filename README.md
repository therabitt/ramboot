# ramboot *(working title)*

[![CI](https://github.com/therabitt/ramboot/actions/workflows/ci.yml/badge.svg)](https://github.com/therabitt/ramboot/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)

A single-binary Rust tool (CLI + TUI, future GUI) to safely install or replace an operating system **without a USB flash drive**, automatically choosing the safest RAM-boot mechanism for your hardware.

> Read the full design blueprint in [docs/blueprint.md](docs/blueprint.md) and the VM test guide in [docs/testing.md](docs/testing.md).

## Current Status: V1 Complete (M1–M4)

- Workspace split cleanly into `ramboot-core` (engine logic, zero UI deps) and `ramboot-cli` (CLI + pure-Rust interactive TUI wizard).
- **Zero extra runtime or external crate dependencies** (only `serde`, `serde_json`, `thiserror`; pure-Rust FIPS 180-4 SHA-256; pure-Rust ANSI/termios TUI).
- Working commands:
  - `ramboot` *(in a TTY)* / `ramboot tui [--state <path>]` — interactive keyboard-driven wizard (Doctor → Pick ISO → Inspect → Choose Mode → Target/Rescue → Plan Preview → Dry-Run / Apply / Cleanup).
  - `ramboot doctor [--json]` — checks UEFI, Secure Boot, kernel lockdown, RAM, root filesystem, Btrfs multi-mountpoints, available boot tools (`efibootmgr`, `kexec`, `bsdtar`, `xorriso`, `lsblk`, `blkid`, `findmnt`, `grub-reboot`), and battery level.
  - `ramboot inspect <iso-or-dir> [--verbose] [--json]` — inspects Arch (`archiso`), Debian (`live-boot`), Ubuntu (`casper`, including layered `.squashfs` payloads), or Fedora (`dracut`) images, calculates RAM headroom, and distinguishes raw-ISO vs per-component FAT32 4 GiB limits.
  - `ramboot plan <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--keep-rescue] [--json]` — read-only execution plan for both **Guided (`BootNext`)** and **Minimal Disk Touch (`kexec`)** modes.
  - `ramboot prepare <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--dry-run] [--keep-rescue] [--yes] [--json]` — prepares the boot target safely with SHA-256 verification, atomic JSON manifest, and automatic rollback on failure.
    - **Guided mode:** extracts components onto FAT32/ESP, optionally writes `RAMBOOT_RESCUE_README.txt` (`--keep-rescue`), saves a portable `ramboot-manifest.json`, uses `efibootmgr --create-only` (never edits `BootOrder`), and arms one-shot `BootNext`.
    - **kexec mode:** extracts only kernel + initrd into `/run/ramboot/<slug>` (tmpfs), resolves Btrfs subvolume loopback paths, calls `kexec -l` (never reboots automatically), and lets you trigger `sudo systemctl kexec` or cancel with `sudo ramboot undo`.
  - `ramboot status [--verify] [--json]` — shows the active manifest (either mode) and verifies SHA-256 digests + UEFI `BootNext` or `/sys/kernel/kexec_loaded`.
  - `ramboot undo [--yes]` — cleanly reverts the active Guided (`BootNext`/entry + staged files) or `kexec` (`kexec -u` + temp files) preparation and removes the manifest.
  - `ramboot cleanup [--force] [--yes] [--json]` — post-install cleanup that discovers active manifests, portable `ramboot-manifest.json` files on mounted FAT32/ESP partitions, and orphan `ramboot (` UEFI entries (protects `--keep-rescue` entries unless `--force` is passed).

## Build & Run

```bash
cargo test --offline
cargo build --offline
cargo run --offline -- tui
cargo run --offline -- doctor
cargo run --offline -- inspect /path/to/distro.iso
cargo run --offline -- plan /path/to/distro.iso --mode guided --staging /boot
cargo run --offline -- plan /path/to/distro.iso --mode kexec
cargo run --offline -- prepare /path/to/distro.iso --mode kexec --dry-run
cargo run --offline -- cleanup
```

## Roadmap

- **M1 (Done):** `ramboot-core` foundations, `LinuxHost`, `IsoInspector`, `PreflightChecker`, read-only `inspect` & `doctor`.
- **M2 (Done):** `EfiBootNextStrategy` (`--mode guided`), Btrfs `MOUNTPOINTS`, layered squashfs support, pure-Rust SHA-256 verification, atomic JSON manifest, `plan`, `prepare`, `status`, `undo`, and automatic rollback.
- **M3 (Done):** `KexecStrategy` (`--mode kexec`), Btrfs subvolume loopback path resolution, `blkid` ISO label detection for Fedora, `/sys/kernel/kexec_loaded` verification, safe `kexec -l` / `kexec -u` lifecycle, and rollback.
- **M4 (Done):** Pure-Rust interactive TUI wizard (`ramboot` / `ramboot tui`), `--keep-rescue` marker + portable ESP manifest, `cleanup` with orphan EFI/ESP discovery, and QEMU/OVMF smoke harness ([scripts/qemu-smoke.sh](scripts/qemu-smoke.sh), [docs/testing.md](docs/testing.md)).
- **V2–V4:** Windows→Linux, Windows→Windows, Linux→Windows, and `ramboot-gui`.

*(Working title `ramboot` — Indonesian pun on "rambut" / hair; easy to rename before first public release.)*
