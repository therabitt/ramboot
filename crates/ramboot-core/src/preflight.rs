use serde::{Deserialize, Serialize};

use crate::host::{FirmwareMode, HostSnapshot, LockdownMode, SecureBootState};
use crate::inspector::ImageDescriptor;
use crate::strategy::BootMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Ok,
    Warning,
    Blocker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    pub code: String,
    pub severity: CheckSeverity,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeReadiness {
    pub mode: BootMode,
    pub ready: bool,
    pub findings: Vec<CheckFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub host: HostSnapshot,
    pub guided: ModeReadiness,
    pub kexec: ModeReadiness,
    pub general_findings: Vec<CheckFinding>,
    pub recommended_mode: Option<BootMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub image: ImageDescriptor,
    pub guided: ModeReadiness,
    pub kexec: ModeReadiness,
    pub recommended_mode: Option<BootMode>,
}

#[derive(Debug, Default)]
pub struct PreflightChecker;

impl PreflightChecker {
    pub fn new() -> Self {
        Self
    }

    pub fn doctor(&self, host: &HostSnapshot) -> DoctorReport {
        let mut general_findings = Vec::new();
        let mut guided_findings = Vec::new();
        let mut kexec_findings = Vec::new();

        // Firmware check (applies to Guided UEFI BootNext).
        match host.firmware {
            FirmwareMode::Uefi => guided_findings.push(CheckFinding {
                code: "firmware.uefi".into(),
                severity: CheckSeverity::Ok,
                message: "UEFI firmware detected.".into(),
                hint: None,
            }),
            FirmwareMode::Bios => guided_findings.push(CheckFinding {
                code: "firmware.bios".into(),
                severity: CheckSeverity::Blocker,
                message: "Legacy BIOS/CSM detected; V1 Guided mode requires UEFI.".into(),
                hint: Some("Use kexec mode if unlocked, or wait for legacy GRUB support.".into()),
            }),
            FirmwareMode::Unknown => guided_findings.push(CheckFinding {
                code: "firmware.unknown".into(),
                severity: CheckSeverity::Warning,
                message: "Could not determine firmware mode.".into(),
                hint: Some("Verify /sys/firmware/efi exists.".into()),
            }),
        }

        // Secure Boot check.
        match host.secure_boot {
            SecureBootState::Enabled => {
                guided_findings.push(CheckFinding {
                    code: "security.secure_boot_enabled".into(),
                    severity: CheckSeverity::Warning,
                    message: "Secure Boot is enabled.".into(),
                    hint: Some(
                        "Direct unsigned kernels/loaders may be rejected unless signed or Secure Boot is disabled."
                            .into(),
                    ),
                });
                kexec_findings.push(CheckFinding {
                    code: "security.secure_boot_enabled".into(),
                    severity: CheckSeverity::Warning,
                    message: "Secure Boot is enabled; kexec may reject unsigned kernels.".into(),
                    hint: None,
                });
            }
            SecureBootState::Disabled => general_findings.push(CheckFinding {
                code: "security.secure_boot_disabled".into(),
                severity: CheckSeverity::Ok,
                message: "Secure Boot is disabled.".into(),
                hint: None,
            }),
            _ => {}
        }

        // Kernel lockdown (critical for kexec).
        match host.lockdown {
            LockdownMode::Integrity | LockdownMode::Confidentiality => {
                kexec_findings.push(CheckFinding {
                    code: "security.lockdown_active".into(),
                    severity: CheckSeverity::Blocker,
                    message: format!(
                        "Kernel lockdown ({:?}) blocks arbitrary kexec.",
                        host.lockdown
                    ),
                    hint: Some(
                        "Use Guided (BootNext) mode instead, or disable Secure Boot/lockdown."
                            .into(),
                    ),
                });
            }
            LockdownMode::None => kexec_findings.push(CheckFinding {
                code: "security.lockdown_none".into(),
                severity: CheckSeverity::Ok,
                message: "Kernel lockdown is inactive (kexec permitted).".into(),
                hint: None,
            }),
            LockdownMode::Unknown => {}
        }

        // Required tooling.
        let has_tool = |name: &str| host.tools.get(name).is_some_and(|t| t.found);

        if has_tool("efibootmgr") {
            guided_findings.push(CheckFinding {
                code: "tool.efibootmgr".into(),
                severity: CheckSeverity::Ok,
                message: "Found `efibootmgr`.".into(),
                hint: None,
            });
        } else {
            guided_findings.push(CheckFinding {
                code: "tool.efibootmgr_missing".into(),
                severity: CheckSeverity::Blocker,
                message: "Missing required tool `efibootmgr`.".into(),
                hint: Some("Install `efibootmgr` (e.g. `pacman -S efibootmgr`).".into()),
            });
        }

        if has_tool("kexec") {
            kexec_findings.push(CheckFinding {
                code: "tool.kexec".into(),
                severity: CheckSeverity::Ok,
                message: "Found `kexec`.".into(),
                hint: None,
            });
        } else {
            kexec_findings.push(CheckFinding {
                code: "tool.kexec_missing".into(),
                severity: CheckSeverity::Blocker,
                message: "Missing required tool `kexec`.".into(),
                hint: Some("Install `kexec-tools` (e.g. `pacman -S kexec-tools`).".into()),
            });
        }

        if !has_tool("bsdtar") && !has_tool("xorriso") {
            general_findings.push(CheckFinding {
                code: "tool.iso_reader_missing".into(),
                severity: CheckSeverity::Blocker,
                message: "Neither `bsdtar` nor `xorriso` is installed.".into(),
                hint: Some("Install `libarchive` (bsdtar) or `xorriso` to inspect ISOs.".into()),
            });
        }

        // Root filesystem note (online shrink awareness).
        if let Some(root) = &host.root_mount {
            let hint = match root.fstype.as_str() {
                "ext4" | "xfs" => Some(format!(
                    "`{}` root cannot shrink online; use an existing free/FAT32 partition or kexec mode.",
                    root.fstype
                )),
                "btrfs" => Some(
                    "`btrfs` supports online shrink, though V1 still prefers an existing staging partition or ESP."
                        .into(),
                ),
                _ => None,
            };
            general_findings.push(CheckFinding {
                code: "fs.root".into(),
                severity: CheckSeverity::Ok,
                message: format!("Root filesystem: {} ({})", root.fstype, root.source),
                hint,
            });
        }

        // Battery warning.
        for bat in &host.batteries {
            if bat.capacity_percent < 30 && bat.status.eq_ignore_ascii_case("discharging") {
                general_findings.push(CheckFinding {
                    code: "power.low_battery".into(),
                    severity: CheckSeverity::Warning,
                    message: format!(
                        "Battery `{}` is at {}% and discharging.",
                        bat.name, bat.capacity_percent
                    ),
                    hint: Some("Plug into AC power before modifying boot configuration.".into()),
                });
            }
        }

        let guided = finalize_mode(BootMode::Guided, guided_findings);
        let kexec = finalize_mode(BootMode::Kexec, kexec_findings);
        let recommended_mode = pick_recommended_mode(&guided, &kexec);

        DoctorReport {
            host: host.clone(),
            guided,
            kexec,
            general_findings,
            recommended_mode,
        }
    }

    pub fn evaluate_image(
        &self,
        host: &HostSnapshot,
        image: ImageDescriptor,
    ) -> CompatibilityReport {
        let doctor = self.doctor(host);
        let mut guided_findings = doctor.guided.findings;
        let mut kexec_findings = doctor.kexec.findings;

        let ram_check = |findings: &mut Vec<CheckFinding>| {
            if host.memory.total_bytes < image.min_ram_bytes {
                findings.push(CheckFinding {
                    code: "ram.insufficient".into(),
                    severity: CheckSeverity::Blocker,
                    message: format!(
                        "Total RAM ({:.1} GiB) is below minimum required ({:.1} GiB) for RAM boot.",
                        gib(host.memory.total_bytes),
                        gib(image.min_ram_bytes)
                    ),
                    hint: Some(
                        "Use a larger-RAM machine or future low-RAM staging/trampoline mode."
                            .into(),
                    ),
                });
            } else if host.memory.total_bytes < image.recommended_ram_bytes {
                findings.push(CheckFinding {
                    code: "ram.tight".into(),
                    severity: CheckSeverity::Warning,
                    message: format!(
                        "Total RAM ({:.1} GiB) meets minimum ({:.1} GiB) but is below recommended ({:.1} GiB).",
                        gib(host.memory.total_bytes),
                        gib(image.min_ram_bytes),
                        gib(image.recommended_ram_bytes)
                    ),
                    hint: Some("Close heavy apps before kexec or prefer Guided mode.".into()),
                });
            } else {
                findings.push(CheckFinding {
                    code: "ram.ok".into(),
                    severity: CheckSeverity::Ok,
                    message: format!(
                        "RAM headroom looks good ({:.1} GiB total, {:.1} GiB recommended).",
                        gib(host.memory.total_bytes),
                        gib(image.recommended_ram_bytes)
                    ),
                    hint: None,
                });
            }
        };

        ram_check(&mut guided_findings);
        ram_check(&mut kexec_findings);

        if image.any_component_exceeds_fat32 {
            guided_findings.push(CheckFinding {
                code: "fs.fat32_component_limit".into(),
                severity: CheckSeverity::Warning,
                message: "A single boot/payload file exceeds the 4 GiB FAT32 single-file limit."
                    .into(),
                hint: Some(
                    "FAT32 component staging cannot hold a file > 4 GiB; use `--mode kexec` or `--mode ipxe` (~1 MiB EFI netboot loader)."
                        .into(),
                ),
            });
        } else if image.raw_iso_exceeds_fat32 {
            guided_findings.push(CheckFinding {
                code: "fs.fat32_iso_limit".into(),
                severity: CheckSeverity::Warning,
                message: "Raw ISO exceeds the 4 GiB FAT32 limit, but individual extracted components fit on FAT32."
                    .into(),
                hint: Some(
                    "Guided mode extracts kernel, initrd, and payload layers instead of copying the raw ISO."
                        .into(),
                ),
            });
        }

        let guided = finalize_mode(BootMode::Guided, guided_findings);
        let kexec = finalize_mode(BootMode::Kexec, kexec_findings);
        let recommended_mode = pick_recommended_mode(&guided, &kexec);

        CompatibilityReport {
            image,
            guided,
            kexec,
            recommended_mode,
        }
    }
}

fn finalize_mode(mode: BootMode, findings: Vec<CheckFinding>) -> ModeReadiness {
    let ready = !findings
        .iter()
        .any(|f| f.severity == CheckSeverity::Blocker);
    ModeReadiness {
        mode,
        ready,
        findings,
    }
}

fn pick_recommended_mode(guided: &ModeReadiness, kexec: &ModeReadiness) -> Option<BootMode> {
    if guided.ready {
        Some(BootMode::Guided)
    } else if kexec.ready {
        Some(BootMode::Kexec)
    } else {
        None
    }
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{MemoryInfo, ToolAvailability};
    use crate::inspector::{DistroFamily, ImageDescriptor};
    use std::collections::BTreeMap;

    fn sample_host(has_kexec: bool, lockdown: LockdownMode, ram_gib: u64) -> HostSnapshot {
        let mut tools = BTreeMap::new();
        tools.insert(
            "efibootmgr".into(),
            ToolAvailability {
                name: "efibootmgr".into(),
                found: true,
                path: Some("/usr/bin/efibootmgr".into()),
            },
        );
        tools.insert(
            "kexec".into(),
            ToolAvailability {
                name: "kexec".into(),
                found: has_kexec,
                path: has_kexec.then(|| "/usr/bin/kexec".into()),
            },
        );
        tools.insert(
            "bsdtar".into(),
            ToolAvailability {
                name: "bsdtar".into(),
                found: true,
                path: Some("/usr/bin/bsdtar".into()),
            },
        );
        HostSnapshot {
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: Some("6.18.0".into()),
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Disabled,
            lockdown,
            memory: MemoryInfo {
                total_bytes: ram_gib * 1024 * 1024 * 1024,
                available_bytes: (ram_gib.saturating_sub(2)) * 1024 * 1024 * 1024,
            },
            root_mount: None,
            partitions: Vec::new(),
            batteries: Vec::new(),
            tools,
        }
    }

    #[test]
    fn blocks_kexec_when_missing_or_locked_down() {
        let checker = PreflightChecker::new();
        let report = checker.doctor(&sample_host(false, LockdownMode::Integrity, 16));
        assert!(report.guided.ready);
        assert!(!report.kexec.ready);
        assert_eq!(report.recommended_mode, Some(BootMode::Guided));
    }

    #[test]
    fn blocks_low_ram_image() {
        let checker = PreflightChecker::new();
        let img = ImageDescriptor {
            source_path: "huge.iso".into(),
            image_size_bytes: 5 * 1024 * 1024 * 1024,
            distro: DistroFamily::Ubuntu,
            kernel_path: "casper/vmlinuz".into(),
            kernel_size_bytes: 15 * 1024 * 1024,
            initrd_path: "casper/initrd".into(),
            initrd_size_bytes: 70 * 1024 * 1024,
            rootfs_path: "casper/filesystem.squashfs".into(),
            rootfs_size_bytes: 4 * 1024 * 1024 * 1024,
            payload_files: Vec::new(),
            total_staged_bytes: 4 * 1024 * 1024 * 1024 + 85 * 1024 * 1024,
            ram_boot_param: "toram".into(),
            recommended_cmdline: "boot=casper toram".into(),
            min_ram_bytes: 5 * 1024 * 1024 * 1024,
            recommended_ram_bytes: 8 * 1024 * 1024 * 1024,
            exceeds_fat32_limit: true,
            raw_iso_exceeds_fat32: true,
            any_component_exceeds_fat32: false,
            entry_count: 10,
        };
        let compat = checker.evaluate_image(&sample_host(true, LockdownMode::None, 4), img);
        assert!(!compat.guided.ready);
        assert!(!compat.kexec.ready);
        assert_eq!(compat.recommended_mode, None);
    }
}
