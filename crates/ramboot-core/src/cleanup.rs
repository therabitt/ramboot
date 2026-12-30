//! Post-install discovery and cleanup helpers.
//!
//! After a clean OS install, `/var/lib/ramboot/state.json` from the old root
//! partition is usually gone, while `<esp>/ramboot/<slug>/` and the UEFI
//! `BootXXXX` entry labeled `ramboot (...)` still survive. This module locates
//! both safely and removes only resources owned by `ramboot`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{RambootError, Result};
use crate::guided::{
    CommandRunner, EfiBootNextStrategy, RAMBOOT_DIR_NAME, STAGING_MANIFEST_NAME, SystemRunner,
    parse_boot_entries, parse_bootnext, validate_staging_containment,
};
use crate::host::{HostSnapshot, is_fat_filesystem};
use crate::kexec::KexecStrategy;
use crate::state::{AppliedState, StateStore};
use crate::strategy::{BootMode, BootStrategy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredManifest {
    pub manifest_path: String,
    pub state: AppliedState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanEfiEntry {
    pub boot_num: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupDiscovery {
    pub active_manifest: Option<DiscoveredManifest>,
    pub staged_manifests: Vec<DiscoveredManifest>,
    pub orphan_efi_entries: Vec<OrphanEfiEntry>,
}

/// Scans mounted FAT32/ESP partitions (plus standard mount points) for portable
/// `ramboot-manifest.json` files left behind after an OS install.
pub fn discover_staged_manifests(host: &HostSnapshot) -> Vec<DiscoveredManifest> {
    let mut roots = BTreeSet::new();
    for p in &host.partitions {
        if p.fstype.as_deref().is_some_and(is_fat_filesystem) {
            for mp in &p.mount_points {
                if mp.starts_with('/') {
                    roots.insert(PathBuf::from(mp));
                }
            }
            if let Some(mp) = &p.mount_point
                && mp.starts_with('/')
            {
                roots.insert(PathBuf::from(mp));
            }
        }
    }
    for standard in ["/boot", "/efi", "/boot/efi"] {
        let path = Path::new(standard);
        if path.is_dir() {
            roots.insert(path.to_path_buf());
        }
    }

    let mut found = Vec::new();
    for root in roots {
        let ramboot_dir = root.join(RAMBOOT_DIR_NAME);
        let Ok(entries) = fs::read_dir(&ramboot_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let sub = entry.path();
            if !sub.is_dir() {
                continue;
            }
            if validate_staging_containment(&root, &sub).is_err() {
                continue;
            }
            let manifest_path = sub.join(STAGING_MANIFEST_NAME);
            if !manifest_path.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(state) = serde_json::from_str::<AppliedState>(&text) else {
                continue;
            };
            found.push(DiscoveredManifest {
                manifest_path: manifest_path.to_string_lossy().to_string(),
                state,
            });
        }
    }
    found
}

/// Parses `efibootmgr` output for entries created by `ramboot` (label starts with `ramboot (`).
pub fn parse_ramboot_efi_entries(output: &str) -> Vec<OrphanEfiEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Boot") else {
            continue;
        };
        if rest.len() < 6 {
            continue;
        }
        let hex = &rest[..4];
        let sep = rest.as_bytes()[4];
        if (sep != b'*' && sep != b' ') || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let label = rest[5..].trim();
        let clean_label = label.split('\t').next().unwrap_or(label).trim();
        if clean_label.starts_with("ramboot (") {
            entries.push(OrphanEfiEntry {
                boot_num: hex.to_ascii_uppercase(),
                label: clean_label.to_string(),
            });
        }
    }
    entries
}

pub fn discover_cleanup(host: &HostSnapshot, state_store: &StateStore) -> CleanupDiscovery {
    discover_cleanup_with_runner(host, state_store, &SystemRunner)
}

pub fn discover_cleanup_with_runner(
    host: &HostSnapshot,
    state_store: &StateStore,
    runner: &dyn CommandRunner,
) -> CleanupDiscovery {
    let active_manifest = state_store.load().ok().flatten().map(|state| DiscoveredManifest {
        manifest_path: state_store.path().to_string_lossy().to_string(),
        state,
    });

    let known_bootnums: BTreeSet<String> = active_manifest
        .iter()
        .filter_map(|m| m.state.efi_boot_num.clone())
        .map(|s| s.to_ascii_uppercase())
        .collect();

    let staged_manifests: Vec<DiscoveredManifest> = discover_staged_manifests(host)
        .into_iter()
        .filter(|m| {
            // Avoid duplicating the exact same staging_dir already tracked in active_manifest.
            match &active_manifest {
                Some(active) => active.state.staging_dir != m.state.staging_dir,
                None => true,
            }
        })
        .collect();

    let mut tracked_bootnums = known_bootnums;
    for m in &staged_manifests {
        if let Some(b) = &m.state.efi_boot_num {
            tracked_bootnums.insert(b.to_ascii_uppercase());
        }
    }

    let orphan_efi_entries = match runner.run("efibootmgr", &[]) {
        Ok(out) if out.success => parse_ramboot_efi_entries(&out.stdout)
            .into_iter()
            .filter(|e| !tracked_bootnums.contains(&e.boot_num))
            .collect(),
        _ => Vec::new(),
    };

    CleanupDiscovery {
        active_manifest,
        staged_manifests,
        orphan_efi_entries,
    }
}

pub fn cleanup_manifest(
    state: &AppliedState,
    state_store: StateStore,
    force: bool,
) -> Result<()> {
    cleanup_manifest_with_runner(state, state_store, force, SystemRunner)
}

pub fn cleanup_manifest_with_runner<R: CommandRunner + 'static>(
    state: &AppliedState,
    state_store: StateStore,
    force: bool,
    runner: R,
) -> Result<()> {
    if state.keep_rescue && !force {
        return Err(RambootError::PreflightBlocked(
            "this entry was marked `--keep-rescue`; verify your new OS boots cleanly, then re-run with `--force`"
                .into(),
        ));
    }

    match state.mode {
        BootMode::Guided => {
            let strategy = EfiBootNextStrategy::with_runner(runner, state_store);
            strategy.undo(state)
        }
        BootMode::Kexec => {
            let strategy = KexecStrategy::with_runner_and_probe(runner, state_store, || Some(true));
            strategy.undo(state)
        }
        BootMode::Ipxe => {
            let strategy = EfiBootNextStrategy::with_runner(runner, state_store);
            strategy.undo(state)
        }
    }
}

pub fn delete_orphan_efi_entry(entry: &OrphanEfiEntry, runner: &dyn CommandRunner) -> Result<()> {
    if !entry.label.starts_with("ramboot (") {
        return Err(RambootError::PreflightBlocked(format!(
            "refusing to delete non-ramboot EFI entry Boot{} ({})",
            entry.boot_num, entry.label
        )));
    }
    let bootnum = entry.boot_num.to_ascii_uppercase();
    let current = runner.run("efibootmgr", &[])?;
    if !current.success {
        return Err(RambootError::CommandFailed {
            command: "efibootmgr".into(),
            message: current.stderr.trim().to_string(),
        });
    }
    if parse_bootnext(&current.stdout).as_deref() == Some(bootnum.as_str()) {
        let out = runner.run("efibootmgr", &["--delete-bootnext".to_string()])?;
        if !out.success {
            return Err(RambootError::CommandFailed {
                command: "efibootmgr --delete-bootnext".into(),
                message: out.stderr.trim().to_string(),
            });
        }
    }
    if parse_boot_entries(&current.stdout).contains(&bootnum) {
        let out = runner.run(
            "efibootmgr",
            &[
                "--bootnum".to_string(),
                bootnum.clone(),
                "--delete-bootnum".to_string(),
            ],
        )?;
        if !out.success {
            return Err(RambootError::CommandFailed {
                command: format!("efibootmgr --bootnum {bootnum} --delete-bootnum"),
                message: out.stderr.trim().to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guided::CommandOutput;
    use crate::state::STATE_SCHEMA_VERSION;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone)]
    struct MockCleanupRunner {
        deleted: Rc<RefCell<Vec<String>>>,
        boot_next: Rc<RefCell<Option<String>>>,
        entries: Rc<RefCell<Vec<(String, String)>>>,
    }

    impl MockCleanupRunner {
        fn new(boot_next: Option<&str>, entries: Vec<(&str, &str)>) -> Self {
            Self {
                deleted: Rc::new(RefCell::new(Vec::new())),
                boot_next: Rc::new(RefCell::new(boot_next.map(|s| s.to_string()))),
                entries: Rc::new(RefCell::new(
                    entries
                        .into_iter()
                        .map(|(n, l)| (n.to_string(), l.to_string()))
                        .collect(),
                )),
            }
        }
    }

    impl CommandRunner for MockCleanupRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
            assert_eq!(program, "efibootmgr");
            if args.is_empty() {
                let mut out = String::new();
                if let Some(bn) = self.boot_next.borrow().as_ref() {
                    out.push_str(&format!("BootNext: {bn}\n"));
                }
                for (n, l) in self.entries.borrow().iter() {
                    out.push_str(&format!("Boot{n}* {l}\n"));
                }
                return Ok(CommandOutput {
                    success: true,
                    stdout: out,
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "--delete-bootnext") {
                *self.boot_next.borrow_mut() = None;
                return Ok(CommandOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if let Some(pos) = args.iter().position(|a| a == "--bootnum") {
                let target = args[pos + 1].clone();
                self.deleted.borrow_mut().push(target.clone());
                self.entries.borrow_mut().retain(|(n, _)| n != &target);
                return Ok(CommandOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            Ok(CommandOutput {
                success: false,
                stdout: String::new(),
                stderr: "unexpected args".into(),
            })
        }
    }

    #[test]
    fn parses_only_ramboot_efi_entries() {
        let sample = "\
BootNext: 0005
BootOrder: 0001,0000
Boot0000* Windows Boot Manager\tHD(1,GPT,...)
Boot0001* Linux Boot Manager
Boot0005* ramboot (Arch Linux)\tHD(1,GPT,...)
Boot000A* ramboot (Ubuntu Live)
";
        let found = parse_ramboot_efi_entries(sample);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].boot_num, "0005");
        assert_eq!(found[0].label, "ramboot (Arch Linux)");
        assert_eq!(found[1].boot_num, "000A");
    }

    #[test]
    fn cleanup_blocks_keep_rescue_without_force() {
        let base = std::env::temp_dir().join(format!("ramboot_cleanup_kr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state = AppliedState {
            schema_version: STATE_SCHEMA_VERSION,
            mode: BootMode::Guided,
            source_image: "/tmp/arch.iso".into(),
            staging_root: Some(base.to_string_lossy().to_string()),
            staging_dir: Some(base.join("ramboot/arch-live").to_string_lossy().to_string()),
            staged_files: Vec::new(),
            file_records: Vec::new(),
            efi_boot_num: Some("0005".into()),
            efi_label: Some("ramboot (Arch Linux)".into()),
            boot_next_armed: true,
            keep_rescue: true,
            created_at_unix: 0,
        };
        let store = StateStore::new(base.join("state.json"));
        let runner = MockCleanupRunner::new(Some("0005"), vec![("0005", "ramboot (Arch Linux)")]);

        // Blocked without force.
        assert!(cleanup_manifest_with_runner(&state, store.clone(), false, runner.clone()).is_err());
        assert!(runner.deleted.borrow().is_empty());

        // Allowed with force.
        cleanup_manifest_with_runner(&state, store, true, runner.clone()).unwrap();
        assert_eq!(runner.deleted.borrow().as_slice(), &["0005"]);
        assert_eq!(*runner.boot_next.borrow(), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_to_delete_non_ramboot_efi_entry() {
        let runner = MockCleanupRunner::new(None, vec![("0000", "Windows Boot Manager")]);
        let entry = OrphanEfiEntry {
            boot_num: "0000".into(),
            label: "Windows Boot Manager".into(),
        };
        assert!(delete_orphan_efi_entry(&entry, &runner).is_err());
        assert!(runner.deleted.borrow().is_empty());
    }
}
