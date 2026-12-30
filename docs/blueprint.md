# Blueprint: `ramboot` *(Working Title)*

> **One-line pitch:** A single-binary Rust tool (CLI + TUI, later GUI) that lets users safely install or replace an operating system **without a USB flash drive**, automatically picking the safest boot mechanism for their hardware.

---

## 1. Status: What Is Settled vs. Still Open

### Settled Decisions
- **Core Problem:** Installing or replacing an OS when the user has **no physical USB flash drive** — making it safe, repeatable, and trustworthy instead of fragile manual commands.
- **Positioning:** Don't chase "first to exist." Build the **safe, single-binary, boringly reliable standard** (like Ventoy/Rufus did in a crowded USB market), starting with an underserved niche: **Linux-to-Linux clean replacement & RAM-boot**.
- **Language:** **Rust** (single static binary, zero runtime dependencies, strong error handling, reusable core library).
- **Interfaces:** **CLI + TUI in V1**, proper **GUI** in a future update — powered by one shared `core` crate.
- **V1 Modes (Both Included):**
  1. **Guided Mode (`--mode guided`):** Maximum simplicity & reliability — staging partition/ESP + one-shot UEFI `BootNext` + distro RAM flag (`copytoram` / `toram` / `rd.live.ram`).
  2. **Minimal Disk Touch Mode (`--mode kexec`):** Zero partition / NVRAM / bootloader edits — jump directly into the live kernel & initramfs via `kexec`.
- **Long-Term Scope (Cross-OS):** Architected cleanly to expand across **all 4 flows**:
  1. Linux → Linux *(V1)*
  2. Windows → Linux *(V2)*
  3. Windows → Windows *(V3)*
  4. Linux → Windows *(V4)*
- **Non-Goals for V1:**
  - Legacy BIOS / CSM booting (UEFI + GPT only in V1)
  - Automatic online shrinking of mounted `ext4`/`xfs` root partitions
  - Bypassing Secure Boot, BitLocker, or kernel lockdown silently
  - macOS support (closed firmware/signing model; Macs already have Internet Recovery)

### Open Decisions (Confirm Before Scaffolding)
| Decision | Working Default | Alternatives |
|---|---|---|
| **Final Project Name** | `ramboot` *(free on crates.io; Indonesian "rambut" pun)* | `ramlift`, `nousb`, `memboot`, `kjump` *(cleaner GitHub search)* |
| **V1 Primary `kexec` Sub-Strategy** | Disk-backed ISO/squashfs + `copytoram` | Embedded squashfs inside initramfs cpio *(higher RAM, experimental flag later)* |
| **TUI Crate** | `ratatui` + `crossterm` | — |
| **ISO Reader Strategy** | Pure-Rust ISO 9660 reader where possible, `bsdtar`/`xorriso` fallback | Pure-Rust only (e.g., `hadris-iso` / `iso9660` eval during M1) |

---

## 2. Prior Art & Why This Is Worth Building

Existing tools solve *pieces* of this problem, which validates demand — yet leave a clear gap:

| Tool | Focus | Gap That Remains |
|---|---|---|
| **ULLI / ULLI-Next** | USB-less Linux installer (Windows + Linux GUI) | Beta-level Python/PowerShell/Qt stack; dual-boot bias via ~7 GB FAT32 staging (4 GB file limit, risky resizing) |
| **hop** | Windows → Linux dual-boot | Windows-only (C#/WinForms/PowerShell); dual-boot only |
| **NoUSB ISO Booter** | Python + GRUB2Win ISO booter | Windows-only, small early hobby project |
| **ISO-Recovery** | ArchISO-family from free space | Arch-only, Windows dual-boot focus |
| **Ventoy** | Multi-ISO booter (local disk F2 browse) | Great *after* Ventoy is installed; doesn't solve one-PC, zero-USB replacement without setting up Ventoy first |
| **SystemRescue** | Rescue live OS supporting `copytoram` | A single rescue distro, not a general installer tool |
| **`bin456789/reinstall`** | Automated VPS/server OS reinstalls | Built for headless servers/network DD, not desktop live ISOs |
| **`isoboot` (Rust)** | Multi-ISO GRUB booter | Targets USB sticks, not USB-less internal/RAM installs |

> [!TIP]
> **Key differentiator:** Almost every desktop tool assumes **Windows host + dual-booting**. There is no single-binary Rust CLI/TUI built for **safe, clean OS replacement** with **both `BootNext` and `kexec` strategies**, strict `--dry-run` planning, and built-in rollback/cleanup.

---

## 3. Core Technical Insight & Boot Mechanisms

On modern UEFI machines, **Linux and Windows boot installers through the same 3-step pattern:**
1. Firmware executes a small EFI loader once (`BootNext` or BCD one-shot).
2. A small environment loads into RAM (**initramfs** on Linux, **`boot.wim` / WinPE** on Windows).
3. That RAM environment mounts/fetches the big payload (**`squashfs`** on Linux, **`install.wim` / `install.esd`** on Windows).

### Mechanism Comparison (Pluggable Backends)
| Backend | Extra Partition? | RAM Needed | Offline? | Full Disk Wipe? | Target Phase |
|---|---|---|---|---|---|
| **`EfiBootNext` + `copytoram`/`toram`/`rd.live.ram`** | Optional (existing ESP if big enough, else staging partition) | High (~2× squashfs) | Yes | Yes | **V1** |
| **`Kexec` + ISO/`copytoram`** | No (reads existing disk until loaded to RAM) | High | Yes | Yes *(after RAM load)* | **V1** |
| **`IpxeEsp` (`netboot.xyz` / iPXE)** | No (~1 MB EFI file on existing ESP) | Medium–High | No (Ethernet) | Yes | Post-V1 |
| **`MicroRamTrampoline` (Alpine/custom ~100 MB initramfs)** | No | Very Low (~256–512 MB) | Optional | Yes | Post-V1 |
| **`WinBcdRamdisk` (`bootmgfw.efi` + BCD + `boot.wim`)** | Depends (`install.wim` >4 GB) | Medium–High | Yes | Needs staging/split/RAM | V2–V4 |

### Cross-OS Feasibility Matrix
| Flow | Difficulty | Key Gotchas |
|---|---|---|
| **Linux → Linux** | Easy–Medium | Secure Boot lockdown blocks `kexec`; FAT32 4 GB single-file limit; `ext4`/`xfs` can't shrink online |
| **Windows → Windows** | Medium | BitLocker; keeping `install.wim` safe during clean wipe of `C:` (separate volume or RAM) |
| **Windows → Linux** | Medium–Hard | BitLocker, Fast Startup, immovable NTFS files, **100 MB default Windows ESP**, Secure Boot |
| **Linux → Windows** | Hardest | **Windows 11 `install.wim` >4 GB** (needs NTFS staging, `.swm` split via `wimlib`, or streaming via `iPXE`/`wimboot`), MS-signed bootloader, TPM/Secure Boot |

---

## 4. Architecture & Rust Workspace Design

```text
ramboot/
├── Cargo.toml                     # Workspace root
├── docs/                          # Blueprint, ADRs, distro profiles
└── crates/
    ├── ramboot-core/              # ALL engine logic (no UI dependencies)
    │   ├── host/                  # HostAdapter trait (LinuxHost; later WindowsHost)
    │   ├── inspector/             # ImageInspector trait + distro profile DB
    │   ├── preflight/             # RAM, UEFI, Secure Boot, lockdown, FS, tools
    │   ├── strategy/              # BootStrategy trait (EfiBootNext, Kexec, ...)
    │   ├── plan/                  # Immutable ExecutionPlan + DryRun renderer
    │   ├── state/                 # JSON manifest, undo/rollback, post-boot cleanup
    │   └── error.rs               # Typed errors via `thiserror`
    ├── ramboot-cli/               # Binary crate: `clap` CLI + `ratatui` TUI
    │   ├── cli/                   # Subcommands: inspect, doctor, plan, prepare, exec, status, undo, cleanup
    │   └── tui/                   # Guided interactive wizard consuming ramboot-core
    └── (future) ramboot-gui/      # Tauri / iced / egui frontend over ramboot-core
```

### High-Level Component Flow

```mermaid
flowchart TD
    UI["CLI (clap) / TUI (ratatui) / Future GUI"] --> CORE["ramboot-core"]
    CORE --> INSP["ImageInspector (ISO / OS descriptor)"]
    CORE --> HOST["HostAdapter (LinuxHost / future WindowsHost)"]
    CORE --> PRE["PreflightChecker (RAM, UEFI, Secure Boot, FS)"]
    INSP --> PLAN["ExecutionPlan Builder (--dry-run)"]
    HOST --> PLAN
    PRE --> PLAN
    PLAN --> CONFIRM["User Confirmation"]
    CONFIRM --> STRAT["BootStrategy"]
    STRAT --> S1["EfiBootNextStrategy (Guided Mode)"]
    STRAT --> S2["KexecStrategy (Minimal Disk Touch)"]
    STRAT --> S3["Future: IpxeEsp / WinBcdRamdisk / Trampoline"]
    S1 --> STATE["JSON State Manifest (status / undo / cleanup)"]
    S2 --> STATE
```

### Core Trait Contracts (Conceptual)
- **`HostAdapter`**: `probe_firmware()`, `probe_security()`, `probe_memory()`, `list_disks_and_partitions()`, `available_tools()`.
- **`ImageInspector`**: `can_handle(path) -> bool`, `inspect(path) -> ImageDescriptor` (OS family, kernel path, initrd path, squashfs/wim path, size breakdown, boot arg template, minimum/recommended RAM).
- **`BootStrategy`**:
  - `compatibility(&HostSnapshot, &ImageDescriptor) -> CompatibilityReport` (supported / warning / blocked + reasons)
  - `plan(&PlanRequest) -> Result<ExecutionPlan>` (pure read-only; zero side effects!)
  - `apply(&ExecutionPlan, &ProgressSink) -> Result<AppliedState>`
  - `verify(&AppliedState) -> Result<VerificationReport>`
  - `undo(&AppliedState) -> Result<()>`

### Recommended Crate Stack (V1)
- **CLI:** `clap` (with `derive`)
- **TUI:** `ratatui` + `crossterm`
- **Serialization / State:** `serde` + `serde_json`
- **Errors:** `thiserror` (`ramboot-core`), `anyhow` (`ramboot-cli`)
- **Observability:** `tracing` + `tracing-subscriber` (file log + structured diagnostics)
- **Safety / Checksums:** `sha2` (verify staged files match source)

---

## 5. V1 Distro Support & Boot Parameter Profiles

Start with the 3 major families via a clean data-driven profile table (easy to add more later):

| Distro Family | Detection Signature | Live Kernel / Initrd | RAM Copy Flag |
|---|---|---|---|
| **Arch (`archiso`)** | `arch/boot/` + `arch/x86_64/airootfs.sfs` | `vmlinuz-linux` / `initramfs-linux.img` | `copytoram` |
| **Debian (`live-boot`)** | `.disk/info` + `live/filesystem.squashfs` | `live/vmlinuz*` / `live/initrd*` | `toram` |
| **Ubuntu (`casper`)** | `.disk/info` + `casper/filesystem.squashfs` | `casper/vmlinuz` / `casper/initrd` | `toram` |
| **Fedora (`dracut`)** | `LiveOS/squashfs.img` + `isolinux/` or `EFI/` | `images/pxeboot/vmlinuz` / `initrd.img` | `rd.live.ram=1` |

> [!IMPORTANT]
> **UEFI `BootNext` Nuance:** `efibootmgr --bootnext XXXX` selects an **EFI application** (e.g., GRUB, systemd-boot, or a direct EFISTUB kernel) — **not** a GRUB submenu entry directly.
> - For **direct EFISTUB / UKI** on the ESP: `efibootmgr --create ... --loader ... --unicode "<cmdline>"` + `--bootnext` boots cleanly in one shot without touching GRUB.
> - For **GRUB-based fallback**: pair with `grub-reboot "<entry>"` (or a dedicated temporary EFI entry).

---

## 6. Safety, Rollback & User Trust Model

Because modifying boot settings without a backup USB carries real risk, **safety is a first-class feature**:

```mermaid
flowchart LR
    A["inspect + doctor (read-only)"] --> B["Build ExecutionPlan"]
    B --> C["Dry-Run Preview"]
    C --> D{"Explicit Confirm"}
    D -- "No" --> E["Exit (0 changes)"]
    D -- "Yes" --> F["Snapshot State Manifest"]
    F --> G["Apply & SHA-256 Verify"]
    G --> H{"Verify OK?"}
    H -- "No" --> I["Auto-Rollback (undo)"]
    H -- "Yes" --> J["Ready to Reboot / kexec"]
```

1. **Read-only by default:** `inspect`, `doctor`, and `plan` never require destructive writes.
2. **Pre-flight gates (block vs. warn):**
   - **Hard block:** Non-UEFI firmware (V1), insufficient disk space in target staging partition, missing required binaries (`efibootmgr` for Guided, `kexec` for Kexec), kernel lockdown active (for `kexec`), unsupported >4 GB single file on FAT32 without split/extraction.
   - **Warn + confirm:** Tight RAM budget (<2× squashfs size), Secure Boot enabled, detected LUKS/LVM/btrfs layout notes, low battery on laptops (<30% warning).
3. **One-shot semantics:** Guided mode uses UEFI `BootNext` (or `grub-reboot`) so a *normal* reboot after aborting returns straight to the old OS.
4. **Checksum verification:** Verify SHA-256 of copied kernel, initramfs, and squashfs before setting `BootNext` or invoking `kexec`.
5. **State manifest & `undo`:** Record every created file, EFI boot entry ID, and modified config in a JSON manifest (e.g., `/var/lib/ramboot/state.json`) so `ramboot undo` cleanly reverts everything.
6. **Optional `--keep-rescue`:** Mark the staging partition with a clear warning label & helper instructions so users can keep it untouched until after first successful boot, then reclaim it with `ramboot cleanup`.

---

## 7. CLI & TUI Command Surface (V1)

```text
ramboot                          # Launches interactive TUI wizard
ramboot inspect <iso>            # Detect OS family, layout, RAM requirements (read-only)
ramboot doctor                   # Check UEFI, Secure Boot, lockdown, RAM, FS, kexec (read-only)
ramboot plan <iso> --mode <guided|kexec> [--staging <dev|path>] [--keep-rescue]
ramboot prepare <iso> --mode guided [--staging <dev|path>] [--dry-run] [--keep-rescue]
ramboot exec <iso> --mode kexec [--dry-run]
ramboot status                   # Show active staged session & BootNext entry
ramboot undo                     # Revert staged files & EFI boot entry using manifest
ramboot cleanup                  # Post-install cleanup helper (optional reclaim instructions)
```

---

## 8. Testing Strategy (Never Risk Real Hardware First)

- **Unit tests (`ramboot-core`):** Distro detection fixtures (mock ISO directory trees), RAM calculation, `ExecutionPlan` serialization, pre-flight rule matrix, manifest/undo logic.
- **Integration tests in QEMU + OVMF (UEFI):**
  - Spin up disposable QCOW2 disk images with GPT + ESP + root partition.
  - Take snapshots before every test run.
  - Verify end-to-end: ISO inspection → Guided `BootNext` boot into live RAM OS → confirm abort-reboot returns to host OS → verify `kexec` handoff on unlocked test VM → verify `undo` leaves NVRAM & ESP clean.
- **CI (non-destructive):** `cargo test`, `clippy`, `fmt`, static binary build check.

---

## 9. Phased Roadmap

### V1 — Linux → Linux (Core + CLI + TUI)
- **M1 (`inspect` + `doctor`):** Cargo workspace setup, `HostAdapter::Linux`, `ImageInspector` (Arch, Debian, Ubuntu, Fedora), read-only pre-flight checks & JSON/text output.
- **M2 (`--mode guided`):** `EfiBootNextStrategy` targeting an existing user-selected FAT32/ESP or staging partition, SHA-256 verification, `ExecutionPlan` + `--dry-run`, JSON manifest, `status` + `undo`.
- **M3 (`--mode kexec`):** `KexecStrategy` (start with Arch `archiso` + disk-backed ISO + `copytoram`, then expand to Debian/Ubuntu/Fedora), lockdown & RAM gates.
- **M4 (TUI + Safety Polish):** `ratatui` interactive wizard wrapping `ramboot-core`, `--keep-rescue` flow, `cleanup` command, QEMU/OVMF test suite, documentation.

### Post-V1 Extensions
- **V1.5:** Optional `IpxeEsp` (`netboot.xyz` ~1 MB binary on ESP) + optional `MicroRamTrampoline` for low-RAM PCs + desktop-friendly error diagnostics.
- **V2 — Windows → Linux:** `HostAdapter::Windows` (BitLocker, Fast Startup, NTFS checks, 100 MB ESP detection, signed boot/iPXE path).
- **V3 — Windows → Windows:** `WinBcdRamdisk` strategy reusing `HostAdapter::Windows` (`bcdedit` + `boot.wim` RAM disk).
- **V4 — Linux → Windows:** `install.wim` >4 GB handling (NTFS staging, `wimlib` `.swm` splitting, or `iPXE` + `wimboot`), Windows Boot Manager staging.
- **GUI:** Dedicated `ramboot-gui` crate calling `ramboot-core` directly.

---

## 10. Ready to Move Forward?

If this blueprint looks solid, the next concrete steps are:
1. Lock the **final project name** (keep `ramboot` or rename).
2. Decide where to initialize the **Rust project repository**.
3. Scaffold the **Cargo workspace + M1 (`inspect` + `doctor`)** — 100% read-only and immediately testable on your current Arch machine!
