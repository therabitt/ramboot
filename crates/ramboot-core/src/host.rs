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
    #[serde(default)]
    pub pkname: Option<String>,
    #[serde(default)]
    pub part_number: Option<u32>,
    pub size_bytes: u64,
    pub fstype: Option<String>,
    pub label: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub partuuid: Option<String>,
    pub mount_point: Option<String>,
    #[serde(default)]
    pub mount_points: Vec<String>,
    pub parttype: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingTarget {
    pub input_path: String,
    pub mount_root: String,
    pub source: String,
    #[serde(default)]
    pub btrfs_subvol: Option<String>,
    pub fstype: String,
    pub uuid: Option<String>,
    pub partuuid: Option<String>,
    pub disk_path: Option<String>,
    pub part_number: Option<u32>,
    pub available_bytes: u64,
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
                "NAME,PATH,PKNAME,PARTN,SIZE,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS,PARTTYPE,TYPE",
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
    #[serde(default)]
    pkname: Option<String>,
    #[serde(default)]
    partn: Option<u32>,
    size: Option<u64>,
    fstype: Option<String>,
    label: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    partuuid: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    mountpoints: Vec<Option<String>>,
    parttype: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    children: Vec<LsblkNode>,
}

fn normalize_mountpoints(
    single: Option<String>,
    multi: Vec<Option<String>>,
) -> (Option<String>, Vec<String>) {
    let mut mounts = Vec::new();
    for candidate in multi.into_iter().flatten().chain(single) {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !mounts.iter().any(|m| m == trimmed) {
            mounts.push(trimmed.to_string());
        }
    }
    // Ensure `/` is preferred as the primary mount point for Btrfs subvolumes.
    if let Some(root_idx) = mounts.iter().position(|m| m == "/")
        && root_idx > 0
    {
        let root = mounts.remove(root_idx);
        mounts.insert(0, root);
    }
    let primary = mounts.first().cloned();
    (primary, mounts)
}

fn collect_partitions(node: LsblkNode, parent_name: Option<&str>, out: &mut Vec<PartitionInfo>) {
    let current_name = node.name.clone();
    if node.kind.as_deref() == Some("part") {
        let path = node.path.unwrap_or_else(|| format!("/dev/{}", node.name));
        let pkname = node.pkname.or_else(|| parent_name.map(|s| s.to_string()));
        let (mount_point, mount_points) = normalize_mountpoints(node.mountpoint, node.mountpoints);
        out.push(PartitionInfo {
            name: node.name,
            path,
            pkname,
            part_number: node.partn,
            size_bytes: node.size.unwrap_or(0),
            fstype: node.fstype,
            label: node.label,
            uuid: node.uuid,
            partuuid: node.partuuid,
            mount_point,
            mount_points,
            parttype: node.parttype,
        });
    }
    for child in node.children {
        collect_partitions(child, Some(&current_name), out);
    }
}

pub fn parse_lsblk_json(text: &str) -> Result<Vec<PartitionInfo>> {
    let parsed: LsblkOutput = serde_json::from_str(text)
        .map_err(|e| RambootError::ParseError(format!("lsblk JSON parse error: {e}")))?;
    let mut parts = Vec::new();
    for dev in parsed.blockdevices {
        collect_partitions(dev, None, &mut parts);
    }
    Ok(parts)
}

#[derive(Deserialize)]
struct FindmntOutput {
    filesystems: Vec<FindmntEntry>,
}

#[derive(Deserialize)]
struct FindmntEntry {
    target: String,
    source: String,
    fstype: String,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    partuuid: Option<String>,
}

pub fn parse_findmnt_source_and_subvol(raw_source: &str) -> (String, Option<String>) {
    if let Some((dev, rest)) = raw_source.split_once('[') {
        let subvol = rest.trim_end_matches(']').trim().to_string();
        let subvol = if subvol.is_empty() || subvol == "/" {
            None
        } else if subvol.starts_with('/') {
            Some(subvol)
        } else {
            Some(format!("/{subvol}"))
        };
        (dev.to_string(), subvol)
    } else {
        (raw_source.to_string(), None)
    }
}

pub fn iso_fs_relative_path(
    iso_canonical: &Path,
    mount_root: &Path,
    btrfs_subvol: Option<&str>,
) -> Result<String> {
    let rel = iso_canonical.strip_prefix(mount_root).map_err(|_| {
        RambootError::ParseError(format!(
            "ISO path `{}` is not under mount root `{}`",
            iso_canonical.display(),
            mount_root.display()
        ))
    })?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let rel_trimmed = rel_str.trim_start_matches('/');
    let path = match btrfs_subvol {
        Some(subvol) if !subvol.trim_matches('/').is_empty() => {
            format!("/{}/{rel_trimmed}", subvol.trim_matches('/'))
        }
        _ => format!("/{rel_trimmed}"),
    };
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindmntRecord {
    pub target: String,
    pub source: String,
    pub btrfs_subvol: Option<String>,
    pub fstype: String,
    pub uuid: Option<String>,
    pub partuuid: Option<String>,
}

pub fn parse_findmnt_json(text: &str) -> Result<Option<FindmntRecord>> {
    let parsed: FindmntOutput = serde_json::from_str(text)
        .map_err(|e| RambootError::ParseError(format!("findmnt JSON parse error: {e}")))?;
    let Some(fs) = parsed.filesystems.into_iter().next() else {
        return Ok(None);
    };
    let (source, btrfs_subvol) = parse_findmnt_source_and_subvol(&fs.source);
    Ok(Some(FindmntRecord {
        target: fs.target,
        source,
        btrfs_subvol,
        fstype: fs.fstype,
        uuid: fs.uuid,
        partuuid: fs.partuuid,
    }))
}

pub fn parse_partition_device(
    source_path: &str,
    pkname: Option<&str>,
    partn: Option<u32>,
) -> Option<(String, u32)> {
    if let (Some(parent), Some(num)) = (pkname, partn) {
        let disk = if parent.starts_with('/') {
            parent.to_string()
        } else {
            format!("/dev/{parent}")
        };
        return Some((disk, num));
    }

    let trimmed = source_path.trim();
    if !trimmed.starts_with("/dev/") {
        return None;
    }

    let digit_start = trimmed
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|i| i + 1)?;
    if digit_start == 0 || digit_start >= trimmed.len() {
        return None;
    }
    let part_num = trimmed[digit_start..].parse::<u32>().ok()?;
    let prefix = &trimmed[..digit_start];

    // Handle nvme0n1p1, mmcblk0p1, loop0p1 (strip `p`) vs sda1, vda1.
    let disk = if let Some(stripped) = prefix.strip_suffix('p')
        && stripped.ends_with(|c: char| c.is_ascii_digit())
    {
        stripped.to_string()
    } else if let Some(parent) = pkname {
        if parent.starts_with('/') {
            parent.to_string()
        } else {
            format!("/dev/{parent}")
        }
    } else {
        prefix.to_string()
    };

    Some((disk, part_num))
}

pub fn is_fat_filesystem(fstype: &str) -> bool {
    matches!(
        fstype.trim().to_ascii_lowercase().as_str(),
        "vfat" | "fat" | "fat16" | "fat32" | "msdos"
    )
}

pub fn parse_df_available_bytes(output: &str) -> Result<u64> {
    let line = output
        .lines()
        .nth(1)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RambootError::ParseError("missing size row in `df` output".into()))?;
    line.parse::<u64>().map_err(|e| {
        RambootError::ParseError(format!("invalid `df` available bytes `{line}`: {e}"))
    })
}

pub fn available_space_bytes(path: &Path) -> Result<u64> {
    let output = Command::new("df")
        .args(["-B1", "--output=avail"])
        .arg(path)
        .output()
        .map_err(|e| RambootError::CommandFailed {
            command: format!("df -B1 --output=avail {}", path.display()),
            message: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(RambootError::CommandFailed {
            command: format!("df -B1 --output=avail {}", path.display()),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    parse_df_available_bytes(&String::from_utf8_lossy(&output.stdout))
}

pub fn resolve_staging_target(path: &Path, host: &HostSnapshot) -> Result<StagingTarget> {
    if !path.exists() {
        return Err(RambootError::NotFound(path.to_path_buf()));
    }
    let canonical = fs::canonicalize(path)?;
    let output = Command::new("findmnt")
        .args([
            "-n",
            "-J",
            "-o",
            "TARGET,SOURCE,FSTYPE,UUID,PARTUUID",
            "--target",
        ])
        .arg(&canonical)
        .output()
        .map_err(|_| RambootError::MissingTool {
            tool: "findmnt",
            hint: "install `util-linux` to resolve staging partition metadata",
        })?;
    if !output.status.success() {
        return Err(RambootError::CommandFailed {
            command: format!("findmnt --target {}", canonical.display()),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    let record =
        parse_findmnt_json(&String::from_utf8_lossy(&output.stdout))?.ok_or_else(|| {
            RambootError::ParseError(format!(
                "could not resolve mount point for `{}`",
                canonical.display()
            ))
        })?;
    let (mount_root, source, btrfs_subvol, fstype, uuid, partuuid) = (
        record.target,
        record.source,
        record.btrfs_subvol,
        record.fstype,
        record.uuid,
        record.partuuid,
    );

    let part_info = host.partitions.iter().find(|p| p.path == source);
    let uuid = uuid.or_else(|| part_info.and_then(|p| p.uuid.clone()));
    let partuuid = partuuid.or_else(|| part_info.and_then(|p| p.partuuid.clone()));
    let (disk_path, part_number) = parse_partition_device(
        &source,
        part_info.and_then(|p| p.pkname.as_deref()),
        part_info.and_then(|p| p.part_number),
    )
    .map(|(d, n)| (Some(d), Some(n)))
    .unwrap_or((None, None));

    let available_bytes = available_space_bytes(&canonical)?;

    Ok(StagingTarget {
        input_path: canonical.to_string_lossy().to_string(),
        mount_root,
        source,
        btrfs_subvol,
        fstype,
        uuid,
        partuuid,
        disk_path,
        part_number,
        available_bytes,
    })
}

pub fn probe_kexec_loaded() -> Option<bool> {
    let raw = fs::read_to_string("/sys/kernel/kexec_loaded").ok()?;
    match raw.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

pub fn probe_iso_label(iso_path: &Path) -> Option<String> {
    let output = Command::new("blkid")
        .args(["-o", "value", "-s", "LABEL"])
        .arg(iso_path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let label = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!label.is_empty()).then_some(label)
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
        assert_eq!(parts[1].pkname.as_deref(), Some("nvme0n1"));
    }

    #[test]
    fn prefers_root_mount_for_btrfs_mountpoints() {
        let sample = r#"{
            "blockdevices": [{
                "name": "nvme0n1",
                "size": 512110190592,
                "type": "disk",
                "children": [
                    {
                        "name": "nvme0n1p3",
                        "path": "/dev/nvme0n1p3",
                        "pkname": "nvme0n1",
                        "partn": 3,
                        "size": 473453035520,
                        "fstype": "btrfs",
                        "uuid": "1111-2222",
                        "mountpoints": ["/var/log", "/home", "/", null],
                        "type": "part"
                    }
                ]
            }]
        }"#;
        let parts = parse_lsblk_json(sample).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].mount_point.as_deref(), Some("/"));
        assert_eq!(parts[0].mount_points, vec!["/", "/var/log", "/home"]);
        assert_eq!(parts[0].part_number, Some(3));
        assert_eq!(parts[0].uuid.as_deref(), Some("1111-2222"));
    }

    #[test]
    fn parses_partition_devices_correctly() {
        assert_eq!(
            parse_partition_device("/dev/nvme0n1p1", None, None),
            Some(("/dev/nvme0n1".into(), 1))
        );
        assert_eq!(
            parse_partition_device("/dev/mmcblk0p2", None, None),
            Some(("/dev/mmcblk0".into(), 2))
        );
        assert_eq!(
            parse_partition_device("/dev/sda3", None, None),
            Some(("/dev/sda".into(), 3))
        );
        assert_eq!(
            parse_partition_device("/dev/vda1", Some("vda"), Some(1)),
            Some(("/dev/vda".into(), 1))
        );
    }

    #[test]
    fn parses_findmnt_json_and_strips_btrfs_subvol() {
        let sample = r#"{
            "filesystems": [{
                "target": "/",
                "source": "/dev/nvme0n1p3[/@]",
                "fstype": "btrfs",
                "uuid": "abcd-1234",
                "partuuid": "efgh-5678"
            }]
        }"#;
        let record = parse_findmnt_json(sample).unwrap().unwrap();
        assert_eq!(record.target, "/");
        assert_eq!(record.source, "/dev/nvme0n1p3");
        assert_eq!(record.btrfs_subvol.as_deref(), Some("/@"));
        assert_eq!(record.fstype, "btrfs");
        assert_eq!(record.uuid.as_deref(), Some("abcd-1234"));
        assert_eq!(record.partuuid.as_deref(), Some("efgh-5678"));
    }

    #[test]
    fn computes_iso_fs_relative_path_with_btrfs_subvol() {
        assert_eq!(
            iso_fs_relative_path(
                Path::new("/home/therabitt/Downloads/ubuntu.iso"),
                Path::new("/home"),
                Some("/@home")
            )
            .unwrap(),
            "/@home/therabitt/Downloads/ubuntu.iso"
        );
        assert_eq!(
            iso_fs_relative_path(
                Path::new("/home/therabitt/Downloads/arch.iso"),
                Path::new("/"),
                Some("/@")
            )
            .unwrap(),
            "/@/home/therabitt/Downloads/arch.iso"
        );
        assert_eq!(
            iso_fs_relative_path(
                Path::new("/mnt/data/debian.iso"),
                Path::new("/mnt/data"),
                None
            )
            .unwrap(),
            "/debian.iso"
        );
    }

    #[test]
    fn parses_df_available_bytes_output() {
        let sample = "   Avail\n4123456789\n";
        assert_eq!(parse_df_available_bytes(sample).unwrap(), 4_123_456_789);
    }
}
