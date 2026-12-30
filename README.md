# ramboot *(working title)*

A single-binary Rust tool (CLI + TUI, future GUI) to safely install or replace an operating system **without a USB flash drive**, automatically choosing the safest RAM-boot mechanism for your hardware.

> Read the full design blueprint in [docs/blueprint.md](docs/blueprint.md).

## Current Status: M1 (`inspect` & `doctor` — 100% read-only)

- Workspace split cleanly into `ramboot-core` (engine logic, zero UI deps) and `ramboot-cli` (CLI frontend; TUI planned for M4).
- **Zero destructive writes** in M1.
- Working commands:
  - `ramboot doctor [--json]` — checks UEFI, Secure Boot, kernel lockdown, RAM, root filesystem, available boot tools (`efibootmgr`, `kexec`, `bsdtar`, `xorriso`, `lsblk`, `blkid`, `findmnt`), and battery level.
  - `ramboot inspect <iso-or-dir> [--json]` — inspects an ISO image (or extracted directory tree) for Arch (`archiso`), Debian (`live-boot`), Ubuntu (`casper`), or Fedora (`dracut`), calculates RAM headroom, and evaluates readiness for both **Guided (`BootNext`)** and **Minimal Disk Touch (`kexec`)** modes.

## Build & Run

```bash
cargo test
cargo run -- doctor
cargo run -- inspect /path/to/distro.iso
cargo run -- doctor --json
```

## Roadmap

- **M1 (Done):** `ramboot-core` foundations, `LinuxHost`, `IsoInspector`, `PreflightChecker`, read-only `inspect` & `doctor`.
- **M2:** `EfiBootNextStrategy` (`--mode guided`), `ExecutionPlan` + `--dry-run`, SHA-256 verification, JSON manifest, `status` & `undo`.
- **M3:** `KexecStrategy` (`--mode kexec`), starting with Arch `archiso` disk-backed ISO + `copytoram`.
- **M4:** `ratatui` interactive TUI wizard, `--keep-rescue`, `cleanup`, QEMU/OVMF test harness.
- **V2–V4:** Windows→Linux, Windows→Windows, Linux→Windows, and `ramboot-gui`.

*(Working title `ramboot` — Indonesian pun on "rambut" / hair; easy to rename before first public release.)*
