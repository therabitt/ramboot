# Safe Testing Guide (QEMU / OVMF)

Always verify real `BootNext` and `kexec` transitions inside a disposable VM before running on bare metal.

## 1. Automated Unit & Offline Checks

```bash
cargo test --offline
cargo build --offline
```

These cover:
- Host parsing (`meminfo`, `lockdown`, `lsblk` Btrfs `MOUNTPOINTS`, `findmnt` subvolumes, `df`, partition devices)
- ISO inspection (Arch, Debian, Ubuntu single + layered `.squashfs`, Fedora, FAT32 4 GiB checks)
- FIPS 180-4 SHA-256 vectors (NIST, streaming 1M `'a'`, padding boundaries)
- Atomic `StateStore` manifest persistence
- `EfiBootNextStrategy` (`--create-only`, `BootNext` verification, tamper detection, rollback, `--keep-rescue` marker, `undo`)
- `KexecStrategy` (distro cmdlines, Btrfs subvolume loopback paths, `kexec -l` / `kexec -u`, rollback, lockdown & directory guards)
- Post-install `cleanup` discovery (portable ESP manifests, orphan `ramboot (` EFI entries, `--keep-rescue` `--force` guard)
- Pure-Rust TUI helpers (key decoding, tilde expansion)

## 2. Read-Only Host Verification

```bash
cargo run --offline -- doctor
cargo run --offline -- inspect /path/to/distro.iso
cargo run --offline -- plan /path/to/distro.iso --mode guided --staging /boot
cargo run --offline -- plan /path/to/distro.iso --mode kexec
cargo run --offline -- prepare /path/to/distro.iso --mode kexec --dry-run
```

## 3. Disposable UEFI VM Verification

Install `qemu-desktop` and `edk2-ovmf` (on Arch: `sudo pacman -S qemu-desktop edk2-ovmf`), then launch a disposable VM:

```bash
chmod +x scripts/qemu-smoke.sh
./scripts/qemu-smoke.sh /path/to/live.iso
```

Inside the VM, test:
1. `ramboot doctor` detects UEFI + Secure Boot state + tools.
2. **Guided mode:** `sudo ramboot prepare /path/to/iso --mode guided --staging /boot --keep-rescue`, verify with `sudo ramboot status --verify`, reboot once, confirm the live OS loads into RAM, reboot again, confirm the original OS returns (because `BootOrder` was untouched).
3. **Cleanup:** Run `sudo ramboot cleanup` (should block without `--force` when `--keep-rescue` was set), then `sudo ramboot cleanup --force` and verify `/boot/ramboot` and the `ramboot (...)` EFI entry are gone.
4. **kexec mode:** `sudo ramboot prepare /path/to/iso --mode kexec`, check `sudo ramboot status --verify`, then either `sudo ramboot undo` or `sudo systemctl kexec`.
