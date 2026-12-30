use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::error::{RambootError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareMode {
    Uefi,
    Bios,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureBootState {
    Enabled,
    Disabled,
    NotSupported,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownMode {
    None,
    Integrity,
    Confidentiality,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountInfo {
    pub mount_point: String,
    pub source: String,
    pub fstype: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionInfo {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub mount_point: Option<String>,
    pub parttype: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryInfo {
    pub name: String,
    pub capacity_percent: u8,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAvailability {
    pub name: String,
    pub found: bool,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub os: String,
    pub arch: String,
    pub kernel_release: Option<String>,
    pub firmware: FirmwareMode,
    pub secure_boot: SecureBootState,
    pub lockdown: LockdownMode,
    pub memory: MemoryInfo,
    pub root_mount: Option<MountInfo>,
    pub partitions: Vec<PartitionInfo>,
    pub batteries: Vec<BatteryInfo>,
    pub tools: BTreeMap<String, ToolAvailability>,
}

/// Platform abstraction so WindowsHost can plug in alongside LinuxHost in V2+.
pub trait HostAdapter {
    fn snapshot(&self) -> Result<HostSnapshot>;
}

const PROBED_TOOLS: &[&str] = &[
    "efibootmgr",
    "kexec",
    "bsdtar",
    "xorriso",
    "lsblk",
    "blkid",
    "findmnt",
    "grub-reboot",
];

#[derive(Debug, Default)]
pub struct LinuxHost;

impl LinuxHost {
    pub fn new() -> Self {
        Self
    }

    fn probe_firmware() -> FirmwareMode {
        if Path::new("/sys/firmware/efi").is_dir() {
            FirmwareMode::Uefi
        } else if Path::new("/sys/firmware").is_dir() {
            FirmwareMode::Bios
        } else {
            FirmwareMode::Unknown
        }
    }

    fn probe_secure_boot() -> SecureBootState {
        let efivars = Path::new("/sys/firmware/efi/efivars");
        if !efivars.is_dir() {
            return SecureBootState::NotSupported;
        }
        let Ok(entries) = fs::read_dir(efivars) else {
            return SecureBootState::Unknown;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("SecureBoot-") {
                return match fs::read(entry.path()) {
                    // EFI var format: 4-byte attributes header + 1-byte boolean value.
                    Ok(bytes) if bytes.len() >= 5 => match bytes[4] {
                        0 => SecureBootState::Disabled,
                        1 => SecureBootState::Enabled,
                        _ => SecureBootState::Unknown,
                    },
                    _ => SecureBootState::Unknown,
                };
            }
        }
        SecureBootState::NotSupported
    }

    fn probe_lockdown() -> LockdownMode {
        let Ok(content) = fs::read_to_string("/sys/kernel/security/lockdown") else {
            return LockdownMode::Unknown;
        };
        parse_lockdown(&content)
    }

    fn probe_memory() -> Result<MemoryInfo> {
        let content = fs::read_to_string("/proc/meminfo")?;
        parse_meminfo(&content)
    }

    fn probe_kernel_release() -> Option<String> {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn probe_root_mount() -> Option<MountInfo> {
        let content = fs::read_to_string("/proc/mounts").ok()?;
        parse_root_mount(&content)
    }

    fn probe_batteries() -> Vec<BatteryInfo> {
        let supply_dir = Path::new("/sys/class/power_supply");
        let Ok(entries) = fs::read_dir(supply_dir) else {
            return Vec::new();
        };
        let mut batteries = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = fs::read_to_string(path.join("type"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if kind != "Battery" {
                continue;
            }
            let capacity = fs::read_to_string(path.join("capacity"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok());
            if let Some(capacity_percent) = capacity {
                let status = fs::read_to_string(path.join("status"))
                    .unwrap_or_else(|_| "Unknown".to_string())
                    .trim()
                    .to_string();
                batteries.push(BatteryInfo {
                    name: entry.file_name().to_string_lossy().to_string(),
                    capacity_percent,
                    status,
                });
            }
        }
        batteries.sort_by(|a, b| a.name.cmp(&b.name));
        batteries
    }

    fn probe_tools() -> BTreeMap<String, ToolAvailability> {
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        let dirs: Vec<_> = std::env::split_paths(&path_var).collect();
        let mut tools = BTreeMap::new();
        for &name in PROBED_TOOLS {
            let mut found_path = None;
            for dir in &dirs {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    found_path = Some(candidate.to_string_lossy().to_string());
                    break;
                }
            }
            tools.insert(
                name.to_string(),
                ToolAvailability {
                    name: name.to_string(),
                    found: found_path.is_some(),
                    path: found_path,
                },
            );
        }
        tools
    }

    fn probe_partitions() -> Vec<PartitionInfo> {
        let output = Command::new("lsblk")
            .args([
                "-J",
                "-b",
                "-o",
                "NAME,PATH,SIZE,FSTYPE,LABEL,MOUNTPOINT,PARTTYPE,TYPE",
            ])
            .output();
        let Ok(output) = output else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let Ok(text) = String::from_utf8(output.stdout) else {
            return Vec::new();
        };
        parse_lsblk_json(&text).unwrap_or_default()
    }
}

impl HostAdapter for LinuxHost {
    fn snapshot(&self) -> Result<HostSnapshot> {
        Ok(HostSnapshot {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kernel_release: Self::probe_kernel_release(),
            firmware: Self::probe_firmware(),
            secure_boot: Self::probe_secure_boot(),
            lockdown: Self::probe_lockdown(),
            memory: Self::probe_memory()?,
            root_mount: Self::probe_root_mount(),
            partitions: Self::probe_partitions(),
            batteries: Self::probe_batteries(),
            tools: Self::probe_tools(),
        })
    }
}

pub fn parse_lockdown(content: &str) -> LockdownMode {
    for token in content.split_whitespace() {
        if token.starts_with('[') && token.ends_with(']') {
            let mode = &token[1..token.len() - 1];
            return match mode {
                "none" => LockdownMode::None,
                "integrity" => LockdownMode::Integrity,
                "confidentiality" => LockdownMode::Confidentiality,
                _ => LockdownMode::Unknown,
            };
        }
    }
    LockdownMode::Unknown
}

pub fn parse_meminfo(content: &str) -> Result<MemoryInfo> {
    let mut total_kib = None;
    let mut avail_kib = None;

    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }

    let total_bytes = total_kib
        .ok_or_else(|| RambootError::ParseError("missing MemTotal in /proc/meminfo".into()))?
        * 1024;
    let available_bytes = avail_kib.unwrap_or(total_kib.unwrap_or(0)) * 1024;

    Ok(MemoryInfo {
        total_bytes,
        available_bytes,
    })
}

pub fn parse_root_mount(content: &str) -> Option<MountInfo> {
    // Prefer the last entry mounted at `/` in case of rootfs + real root.
    let mut found = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(source), Some(mount_point), Some(fstype)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if mount_point == "/" {
            found = Some(MountInfo {
                source: source.to_string(),
                mount_point: mount_point.to_string(),
                fstype: fstype.to_string(),
            });
        }
    }
    found
}

#[derive(Deserialize)]
struct LsblkOutput {
    blockdevices: Vec<LsblkNode>,
}

#[derive(Deserialize)]
struct LsblkNode {
    name: String,
    path: Option<String>,
    size: Option<u64>,
    fstype: Option<String>,
    label: Option<String>,
    mountpoint: Option<String>,
    parttype: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    children: Vec<LsblkNode>,
}

fn collect_partitions(node: LsblkNode, out: &mut Vec<PartitionInfo>) {
    if node.kind.as_deref() == Some("part") {
        let path = node
            .path
            .unwrap_or_else(|| format!("/dev/{}", node.name));
        out.push(PartitionInfo {
            name: node.name,
            path,
            size_bytes: node.size.unwrap_or(0),
            fstype: node.fstype,
            label: node.label,
            mount_point: node.mountpoint,
            parttype: node.parttype,
        });
    }
    for child in node.children {
        collect_partitions(child, out);
    }
}

pub fn parse_lsblk_json(text: &str) -> Result<Vec<PartitionInfo>> {
    let parsed: LsblkOutput = serde_json::from_str(text)
        .map_err(|e| RambootError::ParseError(format!("lsblk JSON parse error: {e}")))?;
    let mut parts = Vec::new();
    for dev in parsed.blockdevices {
        collect_partitions(dev, &mut parts);
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lockdown_modes() {
        assert_eq!(
            parse_lockdown("[none] integrity confidentiality\n"),
            LockdownMode::None
        );
        assert_eq!(
            parse_lockdown("none [integrity] confidentiality\n"),
            LockdownMode::Integrity
        );
        assert_eq!(
            parse_lockdown("none integrity [confidentiality]\n"),
            LockdownMode::Confidentiality
        );
        assert_eq!(parse_lockdown("weird"), LockdownMode::Unknown);
    }

    #[test]
    fn parses_meminfo() {
        let sample = "MemTotal:       16384000 kB\nMemFree:         4000000 kB\nMemAvailable:   12000000 kB\n";
        let mem = parse_meminfo(sample).unwrap();
        assert_eq!(mem.total_bytes, 16_384_000 * 1024);
        assert_eq!(mem.available_bytes, 12_000_000 * 1024);
    }

    #[test]
    fn parses_root_mount_prefers_last() {
        let sample = "rootfs / rootfs rw 0 0\n/dev/nvme0n1p2 / btrfs rw,relatime 0 0\n";
        let root = parse_root_mount(sample).unwrap();
        assert_eq!(root.source, "/dev/nvme0n1p2");
        assert_eq!(root.fstype, "btrfs");
    }

    #[test]
    fn parses_lsblk_nested_partitions() {
        let sample = r#"{
            "blockdevices": [{
                "name": "nvme0n1",
                "size": 512110190592,
                "type": "disk",
                "children": [
                    {"name": "nvme0n1p1", "path": "/dev/nvme0n1p1", "size": 536870912, "fstype": "vfat", "mountpoint": "/boot", "type": "part"},
                    {"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "size": 511573319680, "fstype": "btrfs", "mountpoint": "/", "type": "part"}
                ]
            }]
        }"#;
        let parts = parse_lsblk_json(sample).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].fstype.as_deref(), Some("vfat"));
        assert_eq!(parts[1].mount_point.as_deref(), Some("/"));
    }
}
