use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::error::{RambootError, Result};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const FAT32_MAX_FILE_BYTES: u64 = 4 * GIB - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistroFamily {
    Arch,
    Debian,
    Ubuntu,
    Fedora,
}

impl DistroFamily {
    pub fn display_name(self) -> &'static str {
        match self {
            DistroFamily::Arch => "Arch Linux (archiso)",
            DistroFamily::Debian => "Debian (live-boot)",
            DistroFamily::Ubuntu => "Ubuntu (casper)",
            DistroFamily::Fedora => "Fedora (dracut)",
        }
    }

    pub fn ram_boot_param(self) -> &'static str {
        match self {
            DistroFamily::Arch => "copytoram",
            DistroFamily::Debian | DistroFamily::Ubuntu => "toram",
            DistroFamily::Fedora => "rd.live.ram=1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoEntry {
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadFile {
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDescriptor {
    pub source_path: String,
    pub image_size_bytes: u64,
    pub distro: DistroFamily,
    pub kernel_path: String,
    #[serde(default)]
    pub kernel_size_bytes: u64,
    pub initrd_path: String,
    #[serde(default)]
    pub initrd_size_bytes: u64,
    pub rootfs_path: String,
    pub rootfs_size_bytes: u64,
    #[serde(default)]
    pub payload_files: Vec<PayloadFile>,
    #[serde(default)]
    pub total_staged_bytes: u64,
    pub ram_boot_param: String,
    pub recommended_cmdline: String,
    pub min_ram_bytes: u64,
    pub recommended_ram_bytes: u64,
    pub exceeds_fat32_limit: bool,
    #[serde(default)]
    pub raw_iso_exceeds_fat32: bool,
    #[serde(default)]
    pub any_component_exceeds_fat32: bool,
    pub entry_count: usize,
}

/// Inspects an OS image and produces a normalized descriptor independent of UI.
pub trait ImageInspector {
    fn inspect(&self, path: &Path) -> Result<ImageDescriptor>;
}

#[derive(Debug, Default)]
pub struct IsoInspector;

impl IsoInspector {
    pub fn new() -> Self {
        Self
    }

    fn normalize_entry_path(raw: &str) -> String {
        let trimmed = raw.trim().trim_start_matches("./").trim_start_matches('/');
        trimmed.trim_end_matches('/').to_string()
    }

    fn read_directory_entries(dir: &Path) -> Result<(Vec<IsoEntry>, u64)> {
        let mut entries = Vec::new();
        let mut total_size = 0u64;
        walk_dir(dir, dir, &mut entries, &mut total_size)?;
        Ok((entries, total_size))
    }

    fn read_iso_entries(iso_path: &Path) -> Result<(Vec<IsoEntry>, u64)> {
        let image_size = fs::metadata(iso_path)?.len();
        if let Ok(output) = Command::new("bsdtar").args(["-tvf"]).arg(iso_path).output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let entries = parse_bsdtar_listing(&text);
                if !entries.is_empty() {
                    return Ok((entries, image_size));
                }
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(RambootError::CommandFailed {
                    command: format!("bsdtar -tvf {}", iso_path.display()),
                    message: stderr.trim().to_string(),
                });
            }
        }

        if let Ok(output) = Command::new("xorriso")
            .args(["-indev"])
            .arg(iso_path)
            .args(["-find", "/", "-exec", "lsdl"])
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            let entries = parse_bsdtar_listing(&text);
            if !entries.is_empty() {
                return Ok((entries, image_size));
            }
        }

        Err(RambootError::MissingTool {
            tool: "bsdtar",
            hint: "install `libarchive` (provides bsdtar) or `xorriso` to inspect .iso files",
        })
    }
}

impl ImageInspector for IsoInspector {
    fn inspect(&self, path: &Path) -> Result<ImageDescriptor> {
        if !path.exists() {
            return Err(RambootError::NotFound(path.to_path_buf()));
        }

        let (entries, image_size_bytes) = if path.is_dir() {
            Self::read_directory_entries(path)?
        } else {
            Self::read_iso_entries(path)?
        };

        describe_entries(path.to_string_lossy().to_string(), image_size_bytes, &entries)
    }
}

fn walk_dir(root: &Path, current: &Path, out: &mut Vec<IsoEntry>, total: &mut u64) -> Result<()> {
    for item in fs::read_dir(current)? {
        let item = item?;
        let meta = item.metadata()?;
        let path = item.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if meta.is_dir() {
            out.push(IsoEntry {
                path: IsoInspector::normalize_entry_path(&rel),
                size_bytes: 0,
                is_dir: true,
            });
            walk_dir(root, &path, out, total)?;
        } else {
            let size = meta.len();
            *total = total.saturating_add(size);
            out.push(IsoEntry {
                path: IsoInspector::normalize_entry_path(&rel),
                size_bytes: size,
                is_dir: false,
            });
        }
    }
    Ok(())
}

/// Parses `bsdtar -tvf` / `ls -l` style output lines:
/// `-r--r--r-- 1 0 0 854321024 Dec 01 12:00 arch/x86_64/airootfs.sfs`
pub fn parse_bsdtar_listing(text: &str) -> Vec<IsoEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 9 {
            continue;
        }
        let mode = tokens[0];
        let is_dir = mode.starts_with('d');
        let size_bytes = tokens[4].parse::<u64>().unwrap_or(0);
        let raw_path = tokens[8..].join(" ");
        let path = IsoInspector::normalize_entry_path(&raw_path);
        if path.is_empty() {
            continue;
        }
        entries.push(IsoEntry {
            path,
            size_bytes,
            is_dir,
        });
    }
    entries
}

pub fn describe_entries(
    source_path: String,
    image_size_bytes: u64,
    entries: &[IsoEntry],
) -> Result<ImageDescriptor> {
    let files: Vec<&IsoEntry> = entries.iter().filter(|e| !e.is_dir).collect();

    let find_exact = |target: &str| {
        files
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case(target))
            .copied()
    };

    let find_matching = |pred: &dyn Fn(&str) -> bool| {
        files
            .iter()
            .find(|e| pred(&e.path.to_ascii_lowercase()))
            .copied()
    };

    let collect_payloads = |pred: &dyn Fn(&str) -> bool| -> Vec<PayloadFile> {
        let mut matched: Vec<PayloadFile> = files
            .iter()
            .filter(|e| pred(&e.path.to_ascii_lowercase()))
            .map(|e| PayloadFile {
                path: e.path.clone(),
                size_bytes: e.size_bytes,
            })
            .collect();
        matched.sort_by(|a, b| a.path.cmp(&b.path));
        matched
    };

    let pick_primary_payload = |payloads: &[PayloadFile], preferred_suffixes: &[&str]| -> String {
        for suffix in preferred_suffixes {
            if let Some(hit) = payloads
                .iter()
                .find(|p| p.path.to_ascii_lowercase().ends_with(suffix))
            {
                return hit.path.clone();
            }
        }
        payloads
            .iter()
            .max_by_key(|p| p.size_bytes)
            .map(|p| p.path.clone())
            .unwrap_or_default()
    };

    let detected = {
        let arch_payloads = collect_payloads(&|p| p.ends_with("/airootfs.sfs"));
        let ubuntu_payloads =
            collect_payloads(&|p| p.starts_with("casper/") && p.ends_with(".squashfs"));
        let debian_payloads =
            collect_payloads(&|p| p.starts_with("live/") && p.ends_with(".squashfs"));
        let fedora_payloads = collect_payloads(&|p| {
            p.eq_ignore_ascii_case("liveos/squashfs.img") || p.ends_with("/squashfs.img")
        });

        if !arch_payloads.is_empty() {
            let kernel_entry = find_matching(&|p| {
                p.starts_with("arch/boot/")
                    && p.contains("vmlinuz")
                    && !p.ends_with(".sig")
                    && !p.ends_with(".asc")
            });
            let initrd_entry = find_matching(&|p| {
                p.starts_with("arch/boot/")
                    && p.contains("initramfs-linux.img")
                    && !p.ends_with(".sig")
            });
            let primary = pick_primary_payload(&arch_payloads, &["/airootfs.sfs"]);
            Some((
                DistroFamily::Arch,
                kernel_entry,
                "arch/boot/x86_64/vmlinuz-linux",
                initrd_entry,
                "arch/boot/x86_64/initramfs-linux.img",
                primary,
                arch_payloads,
                "copytoram",
            ))
        } else if !ubuntu_payloads.is_empty() {
            let kernel_entry = find_exact("casper/vmlinuz").or_else(|| {
                find_matching(&|p| {
                    p.starts_with("casper/vmlinuz")
                        && !p.ends_with(".sig")
                        && !p.ends_with(".asc")
                })
            });
            let initrd_entry = find_exact("casper/initrd").or_else(|| {
                find_matching(&|p| {
                    p.starts_with("casper/initrd")
                        && !p.ends_with(".sig")
                        && !p.ends_with(".asc")
                })
            });
            let primary = pick_primary_payload(
                &ubuntu_payloads,
                &["casper/filesystem.squashfs", "casper/minimal.squashfs"],
            );
            Some((
                DistroFamily::Ubuntu,
                kernel_entry,
                "casper/vmlinuz",
                initrd_entry,
                "casper/initrd",
                primary,
                ubuntu_payloads,
                "boot=casper toram",
            ))
        } else if !debian_payloads.is_empty() {
            let kernel_entry = find_matching(&|p| {
                p.starts_with("live/vmlinuz") && !p.ends_with(".sig") && !p.ends_with(".asc")
            });
            let initrd_entry = find_matching(&|p| {
                p.starts_with("live/initrd") && !p.ends_with(".sig") && !p.ends_with(".asc")
            });
            let primary = pick_primary_payload(&debian_payloads, &["live/filesystem.squashfs"]);
            Some((
                DistroFamily::Debian,
                kernel_entry,
                "live/vmlinuz",
                initrd_entry,
                "live/initrd.img",
                primary,
                debian_payloads,
                "boot=live components toram",
            ))
        } else if !fedora_payloads.is_empty() {
            let kernel_entry = find_exact("images/pxeboot/vmlinuz")
                .or_else(|| find_matching(&|p| p.ends_with("/vmlinuz") && !p.ends_with(".sig")));
            let initrd_entry = find_exact("images/pxeboot/initrd.img")
                .or_else(|| find_matching(&|p| p.ends_with("/initrd.img") && !p.ends_with(".sig")));
            let primary = pick_primary_payload(&fedora_payloads, &["liveos/squashfs.img"]);
            Some((
                DistroFamily::Fedora,
                kernel_entry,
                "images/pxeboot/vmlinuz",
                initrd_entry,
                "images/pxeboot/initrd.img",
                primary,
                fedora_payloads,
                "rd.live.ram=1",
            ))
        } else {
            None
        }
    };

    let (
        distro,
        kernel_entry,
        default_kernel,
        initrd_entry,
        default_initrd,
        rootfs_path,
        payload_files,
        recommended_cmdline,
    ) = detected.ok_or_else(|| {
        RambootError::UnsupportedImage(format!(
            "could not match Arch, Debian, Ubuntu, or Fedora layout in `{source_path}`"
        ))
    })?;

    let kernel_path = kernel_entry
        .map(|e| e.path.clone())
        .unwrap_or_else(|| default_kernel.to_string());
    let kernel_size_bytes = kernel_entry.map(|e| e.size_bytes).unwrap_or(0);
    let initrd_path = initrd_entry
        .map(|e| e.path.clone())
        .unwrap_or_else(|| default_initrd.to_string());
    let initrd_size_bytes = initrd_entry.map(|e| e.size_bytes).unwrap_or(0);

    let rootfs_size_bytes = payload_files
        .iter()
        .fold(0u64, |acc, p| acc.saturating_add(p.size_bytes));
    let total_staged_bytes = kernel_size_bytes
        .saturating_add(initrd_size_bytes)
        .saturating_add(rootfs_size_bytes);

    let max_component_bytes = payload_files
        .iter()
        .map(|p| p.size_bytes)
        .chain([kernel_size_bytes, initrd_size_bytes])
        .max()
        .unwrap_or(0);

    // Rough RAM sizing: ALL layered rootfs payloads in tmpfs + live userspace & installer headroom.
    let base_rootfs = if rootfs_size_bytes > 0 {
        rootfs_size_bytes
    } else {
        image_size_bytes
    };
    let min_ram_bytes = base_rootfs.saturating_add(512 * MIB);
    let recommended_ram_bytes = base_rootfs.saturating_mul(2).max(2 * GIB);
    let raw_iso_exceeds_fat32 = image_size_bytes > FAT32_MAX_FILE_BYTES;
    let any_component_exceeds_fat32 = max_component_bytes > FAT32_MAX_FILE_BYTES;
    let exceeds_fat32_limit = raw_iso_exceeds_fat32 || any_component_exceeds_fat32;

    Ok(ImageDescriptor {
        source_path,
        image_size_bytes,
        distro,
        kernel_path,
        kernel_size_bytes,
        initrd_path,
        initrd_size_bytes,
        rootfs_path,
        rootfs_size_bytes,
        payload_files,
        total_staged_bytes,
        ram_boot_param: distro.ram_boot_param().to_string(),
        recommended_cmdline: recommended_cmdline.to_string(),
        min_ram_bytes,
        recommended_ram_bytes,
        exceeds_fat32_limit,
        raw_iso_exceeds_fat32,
        any_component_exceeds_fat32,
        entry_count: entries.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_arch_iso_layout() {
        let listing = "\
dr-xr-xr-x  2 0 0         0 Dec 01 12:00 arch/boot/x86_64
-r--r--r--  1 0 0  14000000 Dec 01 12:00 arch/boot/x86_64/vmlinuz-linux
-r--r--r--  1 0 0  80000000 Dec 01 12:00 arch/boot/x86_64/initramfs-linux.img
-r--r--r--  1 0 0 900000000 Dec 01 12:00 arch/x86_64/airootfs.sfs
";
        let entries = parse_bsdtar_listing(listing);
        let desc = describe_entries("archlinux.iso".into(), 1_100_000_000, &entries).unwrap();
        assert_eq!(desc.distro, DistroFamily::Arch);
        assert_eq!(desc.ram_boot_param, "copytoram");
        assert_eq!(desc.rootfs_size_bytes, 900_000_000);
        assert!(!desc.exceeds_fat32_limit);
    }

    #[test]
    fn detects_ubuntu_and_fat32_warning() {
        let entries = vec![
            IsoEntry {
                path: "casper/vmlinuz".into(),
                size_bytes: 15_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/initrd".into(),
                size_bytes: 70_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/filesystem.squashfs".into(),
                size_bytes: 3 * GIB,
                is_dir: false,
            },
        ];
        let desc = describe_entries("ubuntu.iso".into(), 5 * GIB, &entries).unwrap();
        assert_eq!(desc.distro, DistroFamily::Ubuntu);
        assert_eq!(desc.ram_boot_param, "toram");
        assert!(desc.exceeds_fat32_limit);
    }

    #[test]
    fn detects_debian_iso() {
        let entries = vec![
            IsoEntry {
                path: "live/vmlinuz-6.12".into(),
                size_bytes: 10_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "live/initrd.img-6.12".into(),
                size_bytes: 50_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "live/filesystem.squashfs".into(),
                size_bytes: 1_500_000_000,
                is_dir: false,
            },
        ];
        let desc = describe_entries("debian.iso".into(), 1_600_000_000, &entries).unwrap();
        assert_eq!(desc.distro, DistroFamily::Debian);
        assert_eq!(desc.ram_boot_param, "toram");
    }

    #[test]
    fn detects_fedora_iso() {
        let entries = vec![
            IsoEntry {
                path: "images/pxeboot/vmlinuz".into(),
                size_bytes: 15_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "images/pxeboot/initrd.img".into(),
                size_bytes: 90_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "LiveOS/squashfs.img".into(),
                size_bytes: 2_000_000_000,
                is_dir: false,
            },
        ];
        let desc = describe_entries("fedora.iso".into(), 2_200_000_000, &entries).unwrap();
        assert_eq!(desc.distro, DistroFamily::Fedora);
        assert_eq!(desc.ram_boot_param, "rd.live.ram=1");
    }

    #[test]
    fn detects_ubuntu_layered_squashfs_and_ignores_gpg() {
        let entries = vec![
            IsoEntry {
                path: "casper/vmlinuz".into(),
                size_bytes: 15_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/initrd".into(),
                size_bytes: 70_000_000,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/minimal.squashfs".into(),
                size_bytes: 2 * GIB,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/minimal.squashfs.gpg".into(),
                size_bytes: 833,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/minimal.standard.squashfs".into(),
                size_bytes: GIB,
                is_dir: false,
            },
            IsoEntry {
                path: "casper/minimal.standard.live.squashfs".into(),
                size_bytes: 512 * MIB,
                is_dir: false,
            },
        ];
        let desc = describe_entries("ubuntu-25.10.iso".into(), 5 * GIB + 300 * MIB, &entries).unwrap();
        assert_eq!(desc.distro, DistroFamily::Ubuntu);
        assert_eq!(desc.rootfs_path, "casper/minimal.squashfs");
        assert_eq!(desc.payload_files.len(), 3);
        assert_eq!(desc.rootfs_size_bytes, 3 * GIB + 512 * MIB);
        assert_eq!(desc.total_staged_bytes, 85_000_000 + 3 * GIB + 512 * MIB);
        assert!(desc.raw_iso_exceeds_fat32);
        assert!(!desc.any_component_exceeds_fat32);
        assert!(desc.exceeds_fat32_limit);
    }

    #[test]
    fn rejects_unknown_iso() {
        let entries = vec![IsoEntry {
            path: "README.txt".into(),
            size_bytes: 42,
            is_dir: false,
        }];
        assert!(describe_entries("mystery.iso".into(), 42, &entries).is_err());
    }
}
