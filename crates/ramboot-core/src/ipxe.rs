//! Network boot backend (`IpxeEspStrategy`).
//!
//! Stages a single small (~1 MiB) UEFI network bootloader such as
//! `netboot.xyz.efi` or `ipxe.efi` onto an existing ESP/FAT32 partition under
//! `<mount_root>/ramboot/ipxe-netboot/`, validates its full PE/COFF EFI
//! Application header, registers a UEFI entry via `efibootmgr --create-only`
//! (never modifying `BootOrder`), arms one-shot `BootNext`, and verifies
//! SHA-256 digests.
//!
//! This bypasses both small ESP capacities and the FAT32 4 GiB file limit
//! completely while preserving the exact same rollback, `undo`/`cancel`, and
//! post-install `cleanup` guarantees as Guided mode.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{RambootError, Result};
use crate::guided::{
    CommandOutput, CommandRunner, EfiBootNextStrategy, RAMBOOT_DIR_NAME, RESCUE_README_NAME,
    STAGING_MANIFEST_NAME, SystemRunner, has_valid_pe_signature, parse_bootnext,
    parse_created_bootnum, remove_owned_files, to_efi_path, validate_safe_relative_path,
    validate_staging_containment,
};
use crate::host::{
    FirmwareMode, HostSnapshot, StagingTarget, is_fat_filesystem, resolve_staging_target,
};
use crate::inspector::ImageDescriptor;
use crate::sha256::sha256_file;
use crate::state::{AppliedState, STATE_SCHEMA_VERSION, StagedFileRecord, StateStore};
use crate::strategy::{
    BootMode, BootStrategy, CompatibilityStatus, ExecutionPlan, PlanRequest, PlanStep,
    PlannedFileCopy, ProgressSink, VerificationReport,
};

pub const IPXE_SLUG: &str = "ipxe-netboot";
pub const IPXE_DEFAULT_LABEL: &str = "ramboot (iPXE Netboot)";
const MIB: u64 = 1024 * 1024;
/// Extra headroom for ESP FAT32 metadata & manifest.
const IPXE_HEADROOM_BYTES: u64 = 16 * MIB;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSummary {
    pub wired_up: Vec<String>,
    pub wifi_up: Vec<String>,
}

/// Probes `/sys/class/net` for active wired vs Wi-Fi interfaces so `ipxe` mode
/// can warn honestly when Ethernet is absent (iPXE Wi-Fi support is limited).
pub fn probe_network_summary() -> NetworkSummary {
    let mut wired_up = Vec::new();
    let mut wifi_up = Vec::new();

    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return NetworkSummary { wired_up, wifi_up };
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let path = entry.path();
        let operstate = fs::read_to_string(path.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let carrier = fs::read_to_string(path.join("carrier"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let is_up = operstate == "up" || carrier == "1";
        if !is_up {
            continue;
        }
        let is_wifi = path.join("wireless").exists() || path.join("phy80211").exists();
        if is_wifi {
            wifi_up.push(name);
        } else if path.join("device").exists() {
            wired_up.push(name);
        }
    }
    wired_up.sort();
    wifi_up.sort();
    NetworkSummary { wired_up, wifi_up }
}

pub struct IpxeEspStrategy<R: CommandRunner = SystemRunner> {
    runner: R,
    state_store: StateStore,
    network_probe: Box<dyn Fn() -> NetworkSummary>,
}

impl Default for IpxeEspStrategy<SystemRunner> {
    fn default() -> Self {
        Self::new(StateStore::default())
    }
}

impl IpxeEspStrategy<SystemRunner> {
    pub fn new(state_store: StateStore) -> Self {
        Self {
            runner: SystemRunner,
            state_store,
            network_probe: Box::new(probe_network_summary),
        }
    }
}

impl<R: CommandRunner + 'static> IpxeEspStrategy<R> {
    pub fn with_runner_and_network(
        runner: R,
        state_store: StateStore,
        network_probe: impl Fn() -> NetworkSummary + 'static,
    ) -> Self {
        Self {
            runner,
            state_store,
            network_probe: Box::new(network_probe),
        }
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    pub fn plan_with_target(
        &self,
        host: &HostSnapshot,
        efi_source: &Path,
        target: &StagingTarget,
        keep_rescue: bool,
        dry_run: bool,
    ) -> Result<ExecutionPlan> {
        if host.firmware != FirmwareMode::Uefi {
            return Err(RambootError::PreflightBlocked(
                "iPXE / netboot.xyz ESP mode requires UEFI firmware.".into(),
            ));
        }
        if !host.tools.get("efibootmgr").is_some_and(|t| t.found) {
            return Err(RambootError::MissingTool {
                tool: "efibootmgr",
                hint: "install `efibootmgr` (e.g. `pacman -S efibootmgr`)",
            });
        }

        if !efi_source.exists() {
            return Err(RambootError::NotFound(efi_source.to_path_buf()));
        }
        if !efi_source.is_file() {
            return Err(RambootError::PreflightBlocked(format!(
                "EFI binary path `{}` is not a regular file",
                efi_source.display()
            )));
        }

        // Validate PE/COFF EFI Application header BEFORE planning writes.
        validate_efi_binary(efi_source)?;

        let efi_size = fs::metadata(efi_source)?.len();
        let file_name = efi_source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
            .ok_or_else(|| {
                RambootError::UnsafePath(format!(
                    "invalid EFI file name `{}`",
                    efi_source.display()
                ))
            })?
            .to_string();

        let (efi_disk, efi_part_number) = match (&target.disk_path, target.part_number) {
            (Some(disk), Some(num)) => (disk.clone(), num),
            _ => {
                return Err(RambootError::PreflightBlocked(format!(
                    "could not determine disk and partition number for staging source `{}`",
                    target.source
                )));
            }
        };

        let staging_root = PathBuf::from(&target.mount_root);
        let staging_dir = staging_root.join(RAMBOOT_DIR_NAME).join(IPXE_SLUG);
        let required_bytes = efi_size.saturating_add(IPXE_HEADROOM_BYTES);

        if target.available_bytes < required_bytes {
            return Err(RambootError::InsufficientSpace {
                path: staging_root,
                required_bytes,
                available_bytes: target.available_bytes,
            });
        }

        let mut warnings = Vec::new();
        if !is_fat_filesystem(&target.fstype) {
            warnings.push(format!(
                "Staging filesystem `{}` is not FAT32/vfat; standard UEFI firmware may not be able to execute the EFI binary directly.",
                target.fstype
            ));
        }

        let net = (self.network_probe)();
        if net.wired_up.is_empty() {
            if !net.wifi_up.is_empty() {
                warnings.push(format!(
                    "Only Wi-Fi interface(s) detected ({}). iPXE/netboot.xyz has limited Wi-Fi support; wired Ethernet is strongly recommended.",
                    net.wifi_up.join(", ")
                ));
            } else {
                warnings.push(
                    "No active wired Ethernet link detected. Connect Ethernet before rebooting into iPXE/netboot.xyz."
                        .into(),
                );
            }
        }

        let efi_loader_path =
            to_efi_path(&Path::new(RAMBOOT_DIR_NAME).join(IPXE_SLUG).join(&file_name));
        let efi_label = IPXE_DEFAULT_LABEL.to_string();
        let canonical_src =
            fs::canonicalize(efi_source).unwrap_or_else(|_| efi_source.to_path_buf());

        let mut steps = vec![
            PlanStep {
                description: format!("Create staging directory `{}`", staging_dir.display()),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Copy EFI network loader `{file_name}` ({:.2} MiB) and compute SHA-256 digest",
                    efi_size as f64 / MIB as f64
                ),
                target: Some(staging_dir.join(&file_name).to_string_lossy().to_string()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Run `efibootmgr --create-only --disk {efi_disk} --part {efi_part_number} --label \"{efi_label}\" --loader {efi_loader_path}` (does NOT modify BootOrder)"
                ),
                target: Some(format!("{efi_disk} (part {efi_part_number})")),
                destructive: false,
            },
            PlanStep {
                description: "Arm one-shot UEFI `BootNext` pointing to the new entry".into(),
                target: Some("UEFI NVRAM BootNext".into()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Save state manifest to `{}` for `status`, `undo`/`cancel`, and `cleanup`",
                    self.state_store.path().display()
                ),
                target: Some(self.state_store.path().to_string_lossy().to_string()),
                destructive: false,
            },
        ];

        if keep_rescue {
            steps.push(PlanStep {
                description:
                    "Write `RAMBOOT_RESCUE_README.txt` marker (requires `--force` on cleanup)"
                        .into(),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            });
        }

        Ok(ExecutionPlan {
            mode: BootMode::Ipxe,
            image_path: canonical_src.to_string_lossy().to_string(),
            cmdline: String::new(),
            dry_run,
            keep_rescue,
            staging_root: Some(target.mount_root.clone()),
            staging_dir: Some(staging_dir.to_string_lossy().to_string()),
            staging_fstype: Some(target.fstype.clone()),
            staging_uuid: target.uuid.clone(),
            staging_space_required_bytes: Some(required_bytes),
            staging_space_available_bytes: Some(target.available_bytes),
            efi_disk: Some(efi_disk),
            efi_part_number: Some(efi_part_number),
            efi_loader_path: Some(efi_loader_path),
            efi_label: Some(efi_label),
            staged_entries: vec![PlannedFileCopy {
                source_in_image: canonical_src.to_string_lossy().to_string(),
                dest_relative: file_name,
                size_bytes: efi_size,
            }],
            warnings,
            steps,
        })
    }

    pub fn plan_ipxe(
        &self,
        host: &HostSnapshot,
        efi_source: &Path,
        staging_path: &Path,
        keep_rescue: bool,
        dry_run: bool,
    ) -> Result<ExecutionPlan> {
        let target = resolve_staging_target(staging_path, host)?;
        self.plan_with_target(host, efi_source, &target, keep_rescue, dry_run)
    }

    fn run_checked(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
        let output = self.runner.run(program, args)?;
        if !output.success {
            let msg = if output.stderr.trim().is_empty() {
                output.stdout.trim().to_string()
            } else {
                output.stderr.trim().to_string()
            };
            if msg.to_ascii_lowercase().contains("permission denied")
                || msg.to_ascii_lowercase().contains("operation not permitted")
            {
                return Err(RambootError::PermissionDenied(format!(
                    "`{program}` failed: {msg} (try running with sudo)"
                )));
            }
            return Err(RambootError::CommandFailed {
                command: format!("{program} {}", args.join(" ")),
                message: msg,
            });
        }
        Ok(output)
    }

    fn rollback_best_effort(
        &self,
        staging_dir: &Path,
        created_files: &[PathBuf],
        created_bootnum: Option<&str>,
        armed_bootnext: bool,
    ) {
        if armed_bootnext
            && let Some(bootnum) = created_bootnum
            && let Ok(out) = self.runner.run("efibootmgr", &[])
            && out.success
            && parse_bootnext(&out.stdout).as_deref() == Some(bootnum)
        {
            let _ = self
                .runner
                .run("efibootmgr", &["--delete-bootnext".to_string()]);
        }

        if let Some(bootnum) = created_bootnum {
            let _ = self.runner.run(
                "efibootmgr",
                &[
                    "--bootnum".to_string(),
                    bootnum.to_string(),
                    "--delete-bootnum".to_string(),
                ],
            );
        }

        remove_owned_files(staging_dir, created_files);
    }
}

impl<R: CommandRunner + 'static> BootStrategy for IpxeEspStrategy<R> {
    fn mode(&self) -> BootMode {
        BootMode::Ipxe
    }

    fn check(&self, host: &HostSnapshot, _image: &ImageDescriptor) -> CompatibilityStatus {
        if host.firmware != FirmwareMode::Uefi
            || !host.tools.get("efibootmgr").is_some_and(|t| t.found)
        {
            CompatibilityStatus::Blocked
        } else if (self.network_probe)().wired_up.is_empty() {
            CompatibilityStatus::Warning
        } else {
            CompatibilityStatus::Supported
        }
    }

    fn plan(&self, _host: &HostSnapshot, _request: &PlanRequest) -> Result<ExecutionPlan> {
        Err(RambootError::PreflightBlocked(
            "iPXE mode requires `--efi <path-to-netboot.xyz.efi>` and `--staging <esp-mount>` (use `plan_ipxe`)"
                .into(),
        ))
    }

    fn apply(&self, plan: &ExecutionPlan, progress: &mut dyn ProgressSink) -> Result<AppliedState> {
        if plan.dry_run {
            return Err(RambootError::InvalidState(
                "refusing to apply a dry-run execution plan".into(),
            ));
        }

        if let Some(existing) = self.state_store.load()? {
            return Err(RambootError::InvalidState(format!(
                "an active prepared state already exists (mode {:?}, bootnum {:?}); run `ramboot status` or `ramboot undo` first",
                existing.mode, existing.efi_boot_num
            )));
        }

        let staging_root =
            PathBuf::from(plan.staging_root.as_deref().ok_or_else(|| {
                RambootError::InvalidState("plan is missing staging_root".into())
            })?);
        let staging_dir = PathBuf::from(
            plan.staging_dir
                .as_deref()
                .ok_or_else(|| RambootError::InvalidState("plan is missing staging_dir".into()))?,
        );
        let efi_disk = plan
            .efi_disk
            .as_deref()
            .ok_or_else(|| RambootError::InvalidState("plan is missing efi_disk".into()))?;
        let efi_part_number = plan
            .efi_part_number
            .ok_or_else(|| RambootError::InvalidState("plan is missing efi_part_number".into()))?;
        let efi_loader_path = plan
            .efi_loader_path
            .as_deref()
            .ok_or_else(|| RambootError::InvalidState("plan is missing efi_loader_path".into()))?;
        let efi_label = plan
            .efi_label
            .as_deref()
            .ok_or_else(|| RambootError::InvalidState("plan is missing efi_label".into()))?;

        validate_staging_containment(&staging_root, &staging_dir)?;

        if staging_dir.exists()
            && fs::read_dir(&staging_dir)
                .map(|mut it| it.next().is_some())
                .unwrap_or(false)
        {
            return Err(RambootError::InvalidState(format!(
                "staging directory `{}` already exists and is not empty; remove stale files or run `ramboot undo`",
                staging_dir.display()
            )));
        }

        let entry = plan.staged_entries.first().ok_or_else(|| {
            RambootError::InvalidState("iPXE plan is missing EFI binary entry".into())
        })?;
        let src_path = Path::new(&entry.source_in_image);
        validate_efi_binary(src_path)?;

        let total_steps = 5;
        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut created_bootnum: Option<String> = None;
        let mut armed_bootnext = false;

        let result = (|| -> Result<AppliedState> {
            progress.on_step(
                1,
                total_steps,
                &format!("Creating staging directory {}", staging_dir.display()),
            );
            fs::create_dir_all(&staging_dir).map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    RambootError::PermissionDenied(format!(
                        "cannot create `{}`: {e} (try running with sudo)",
                        staging_dir.display()
                    ))
                } else {
                    RambootError::Io(e)
                }
            })?;

            progress.on_step(
                2,
                total_steps,
                &format!(
                    "Copying {} ({:.2} MiB) and verifying SHA-256",
                    entry.dest_relative,
                    entry.size_bytes as f64 / MIB as f64
                ),
            );
            let dest_rel = validate_safe_relative_path(&entry.dest_relative)?;
            if dest_rel.components().count() != 1 {
                return Err(RambootError::UnsafePath(format!(
                    "iPXE destination `{}` must be a single file name inside `{}`",
                    entry.dest_relative,
                    staging_dir.display()
                )));
            }
            let src_hash = sha256_file(src_path)?;
            let dest = staging_dir.join(&dest_rel);
            fs::copy(src_path, &dest)?;
            created_files.push(dest.clone());

            let actual_hash = sha256_file(&dest)?;
            if actual_hash != src_hash {
                return Err(RambootError::VerificationFailed(format!(
                    "SHA-256 mismatch for `{}`: expected {src_hash}, got {actual_hash}",
                    entry.dest_relative
                )));
            }
            let actual_size = fs::metadata(&dest)?.len();

            let mut staged_files = vec![dest.to_string_lossy().to_string()];
            let mut file_records = vec![StagedFileRecord {
                relative_path: entry.dest_relative.clone(),
                absolute_path: dest.to_string_lossy().to_string(),
                size_bytes: actual_size,
                sha256: actual_hash,
            }];

            if plan.keep_rescue {
                let readme_path = staging_dir.join(RESCUE_README_NAME);
                let content = format!(
                    "RAMBOOT RESCUE ENTRY — iPXE / netboot.xyz\n\
                     =========================================\n\
                     Source EFI: {}\n\
                     EFI label:  {efi_label}\n\
                     \n\
                     After your new OS boots cleanly and you no longer need this entry:\n\
                       sudo ramboot cleanup --force\n",
                    entry.source_in_image
                );
                fs::write(&readme_path, content.as_bytes())?;
                created_files.push(readme_path.clone());
                let hash = sha256_file(&readme_path)?;
                staged_files.push(readme_path.to_string_lossy().to_string());
                file_records.push(StagedFileRecord {
                    relative_path: RESCUE_README_NAME.to_string(),
                    absolute_path: readme_path.to_string_lossy().to_string(),
                    size_bytes: content.len() as u64,
                    sha256: hash,
                });
            }

            progress.on_step(
                3,
                total_steps,
                "Creating UEFI boot entry (--create-only, BootOrder untouched)",
            );
            let before = self.run_checked("efibootmgr", &[])?;
            let create_args = vec![
                "--create-only".to_string(),
                "--disk".to_string(),
                efi_disk.to_string(),
                "--part".to_string(),
                efi_part_number.to_string(),
                "--label".to_string(),
                efi_label.to_string(),
                "--loader".to_string(),
                efi_loader_path.to_string(),
            ];
            self.run_checked("efibootmgr", &create_args)?;
            let after = self.run_checked("efibootmgr", &[])?;

            let bootnum =
                parse_created_bootnum(&before.stdout, &after.stdout).ok_or_else(|| {
                    RambootError::ParseError(
                    "could not identify newly created UEFI BootXXXX entry from `efibootmgr` output"
                        .into(),
                )
                })?;
            created_bootnum = Some(bootnum.clone());

            progress.on_step(
                4,
                total_steps,
                &format!("Arming one-shot BootNext -> {bootnum}"),
            );
            self.run_checked("efibootmgr", &["--bootnext".to_string(), bootnum.clone()])?;
            armed_bootnext = true;

            let check_next = self.run_checked("efibootmgr", &[])?;
            if parse_bootnext(&check_next.stdout).as_deref() != Some(bootnum.as_str()) {
                return Err(RambootError::VerificationFailed(format!(
                    "BootNext did not verify as {bootnum} after `efibootmgr --bootnext`"
                )));
            }

            let state = AppliedState {
                schema_version: STATE_SCHEMA_VERSION,
                mode: BootMode::Ipxe,
                source_image: entry.source_in_image.clone(),
                staging_root: Some(staging_root.to_string_lossy().to_string()),
                staging_dir: Some(staging_dir.to_string_lossy().to_string()),
                staged_files,
                file_records,
                efi_boot_num: Some(bootnum),
                efi_label: Some(efi_label.to_string()),
                boot_next_armed: true,
                keep_rescue: plan.keep_rescue,
                created_at_unix: AppliedState::now_unix(),
            };

            progress.on_step(
                5,
                total_steps,
                &format!(
                    "Writing state manifest {}",
                    self.state_store.path().display()
                ),
            );
            self.state_store.save(&state)?;

            let portable_manifest = staging_dir.join(STAGING_MANIFEST_NAME);
            if let Ok(json) = serde_json::to_vec_pretty(&state)
                && fs::write(&portable_manifest, json).is_ok()
            {
                created_files.push(portable_manifest);
            }
            Ok(state)
        })();

        if let Err(err) = result {
            self.rollback_best_effort(
                &staging_dir,
                &created_files,
                created_bootnum.as_deref(),
                armed_bootnext,
            );
            return Err(err);
        }

        result
    }

    fn verify(&self, state: &AppliedState) -> Result<VerificationReport> {
        // Reuse Guided verification logic (SHA-256 + EFI entry + BootNext).
        let dummy = EfiBootNextStrategy::with_runner(
            PassthroughRunner(&self.runner),
            self.state_store.clone(),
        );
        dummy.verify(state)
    }

    fn undo(&self, state: &AppliedState) -> Result<()> {
        let dummy = EfiBootNextStrategy::with_runner(
            PassthroughRunner(&self.runner),
            self.state_store.clone(),
        );
        dummy.undo(state)
    }
}

struct PassthroughRunner<'a, R: CommandRunner>(&'a R);

impl<R: CommandRunner> CommandRunner for PassthroughRunner<'_, R> {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
        self.0.run(program, args)
    }
}

/// Validates that `path` is a complete PE/COFF EFI Application binary.
pub fn validate_efi_binary(path: &Path) -> Result<()> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut buf = [0u8; 0x210];
    let n = file.read(&mut buf)?;
    if !has_valid_pe_signature(&mut file, file_len, &buf[..n]) {
        return Err(RambootError::VerificationFailed(format!(
            "`{}` is not a valid PE/COFF EFI Application binary",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{LockdownMode, MemoryInfo, SecureBootState, ToolAvailability};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    struct NoopProgress;
    impl ProgressSink for NoopProgress {
        fn on_step(&mut self, _index: usize, _total: usize, _message: &str) {}
    }

    #[derive(Clone)]
    struct MockEfiRunner {
        state: Rc<RefCell<MockEfiState>>,
    }

    struct MockEfiState {
        commands: Vec<(String, Vec<String>)>,
        has_entry_0007: bool,
        boot_next: Option<String>,
        fail_bootnext: bool,
    }

    impl MockEfiRunner {
        fn new(fail_bootnext: bool) -> Self {
            Self {
                state: Rc::new(RefCell::new(MockEfiState {
                    commands: Vec::new(),
                    has_entry_0007: false,
                    boot_next: None,
                    fail_bootnext,
                })),
            }
        }

        fn render(&self) -> String {
            let s = self.state.borrow();
            let mut out = String::new();
            if let Some(bn) = &s.boot_next {
                out.push_str(&format!("BootNext: {bn}\n"));
            }
            out.push_str("BootCurrent: 0001\nBootOrder: 0001,0000\n");
            out.push_str("Boot0000* Windows Boot Manager\n");
            out.push_str("Boot0001* Linux Boot Manager\n");
            if s.has_entry_0007 {
                out.push_str("Boot0007* ramboot (iPXE Netboot)\n");
            }
            out
        }
    }

    impl CommandRunner for MockEfiRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
            self.state
                .borrow_mut()
                .commands
                .push((program.to_string(), args.to_vec()));
            assert_eq!(program, "efibootmgr");
            if args.is_empty() {
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "--create-only") {
                self.state.borrow_mut().has_entry_0007 = true;
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }
            if let Some(pos) = args.iter().position(|a| a == "--bootnext") {
                if self.state.borrow().fail_bootnext {
                    return Ok(CommandOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "simulated BootNext failure".into(),
                    });
                }
                self.state.borrow_mut().boot_next = Some(args[pos + 1].to_ascii_uppercase());
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "--delete-bootnext") {
                self.state.borrow_mut().boot_next = None;
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "--delete-bootnum") {
                self.state.borrow_mut().has_entry_0007 = false;
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }
            Ok(CommandOutput {
                success: false,
                stdout: String::new(),
                stderr: "unhandled args".into(),
            })
        }
    }

    fn sample_host() -> HostSnapshot {
        let mut tools = BTreeMap::new();
        tools.insert(
            "efibootmgr".into(),
            ToolAvailability {
                name: "efibootmgr".into(),
                found: true,
                path: Some("/usr/bin/efibootmgr".into()),
            },
        );
        HostSnapshot {
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: Some("6.18.0".into()),
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Disabled,
            lockdown: LockdownMode::None,
            memory: MemoryInfo {
                total_bytes: 8 * 1024 * MIB,
                available_bytes: 4 * 1024 * MIB,
            },
            root_mount: None,
            partitions: Vec::new(),
            batteries: Vec::new(),
            tools,
        }
    }

    fn synthetic_efi_bytes() -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&(1u16).to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&(112u16).to_le_bytes());
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&(10u16).to_le_bytes());
        buf
    }

    #[test]
    fn ipxe_plan_apply_verify_undo_happy_path_and_wifi_warning() {
        let base = std::env::temp_dir().join(format!("ramboot_ipxe_ok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let stage_root = base.join("boot");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&stage_root).unwrap();
        let efi_src = base.join("netboot.xyz.efi");
        fs::write(&efi_src, synthetic_efi_bytes()).unwrap();

        let mock = MockEfiRunner::new(false);
        let strategy = IpxeEspStrategy::with_runner_and_network(
            mock.clone(),
            StateStore::new(&state_path),
            || NetworkSummary {
                wired_up: Vec::new(),
                wifi_up: vec!["wlan0".into()],
            },
        );
        let target = StagingTarget {
            input_path: stage_root.to_string_lossy().to_string(),
            mount_root: stage_root.to_string_lossy().to_string(),
            source: "/dev/nvme0n1p1".into(),
            btrfs_subvol: None,
            fstype: "vfat".into(),
            uuid: Some("1234-ABCD".into()),
            partuuid: None,
            disk_path: Some("/dev/nvme0n1".into()),
            part_number: Some(1),
            available_bytes: 100 * MIB,
        };

        let plan = strategy
            .plan_with_target(&sample_host(), &efi_src, &target, true, false)
            .unwrap();
        assert_eq!(plan.mode, BootMode::Ipxe);
        assert!(plan.warnings.iter().any(|w| w.contains("wlan0")));

        let applied = strategy.apply(&plan, &mut NoopProgress).unwrap();
        assert_eq!(applied.mode, BootMode::Ipxe);
        assert_eq!(applied.efi_boot_num.as_deref(), Some("0007"));
        assert!(
            stage_root
                .join("ramboot/ipxe-netboot/netboot.xyz.efi")
                .is_file()
        );
        assert!(
            stage_root
                .join("ramboot/ipxe-netboot/RAMBOOT_RESCUE_README.txt")
                .is_file()
        );
        assert!(
            stage_root
                .join("ramboot/ipxe-netboot/ramboot-manifest.json")
                .is_file()
        );

        assert!(strategy.verify(&applied).unwrap().ok);

        strategy.undo(&applied).unwrap();
        assert!(!mock.state.borrow().has_entry_0007);
        assert_eq!(mock.state.borrow().boot_next, None);
        assert!(!stage_root.join("ramboot").exists());
        assert!(!state_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ipxe_rejects_invalid_efi_and_rolls_back_on_bootnext_failure() {
        let base = std::env::temp_dir().join(format!("ramboot_ipxe_rb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let stage_root = base.join("boot");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&stage_root).unwrap();

        let bad_efi = base.join("bad.efi");
        fs::write(&bad_efi, b"<html>404 Not Found</html>").unwrap();

        let target = StagingTarget {
            input_path: stage_root.to_string_lossy().to_string(),
            mount_root: stage_root.to_string_lossy().to_string(),
            source: "/dev/nvme0n1p1".into(),
            btrfs_subvol: None,
            fstype: "vfat".into(),
            uuid: None,
            partuuid: None,
            disk_path: Some("/dev/nvme0n1".into()),
            part_number: Some(1),
            available_bytes: 100 * MIB,
        };

        let mock = MockEfiRunner::new(true);
        let strategy = IpxeEspStrategy::with_runner_and_network(
            mock.clone(),
            StateStore::new(&state_path),
            || NetworkSummary {
                wired_up: vec!["eth0".into()],
                wifi_up: Vec::new(),
            },
        );
        assert!(
            strategy
                .plan_with_target(&sample_host(), &bad_efi, &target, false, false)
                .is_err()
        );

        let good_efi = base.join("ipxe.efi");
        fs::write(&good_efi, synthetic_efi_bytes()).unwrap();
        let plan = strategy
            .plan_with_target(&sample_host(), &good_efi, &target, false, false)
            .unwrap();
        assert!(strategy.apply(&plan, &mut NoopProgress).is_err());
        assert!(!mock.state.borrow().has_entry_0007);
        assert_eq!(mock.state.borrow().boot_next, None);
        assert!(!stage_root.join("ramboot").exists());
        assert!(!state_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ipxe_apply_rejects_traversal_and_absolute_dest_relative() {
        let base = std::env::temp_dir().join(format!("ramboot_ipxe_trav_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let stage_root = base.join("boot");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&stage_root).unwrap();

        let good_efi = base.join("ipxe.efi");
        fs::write(&good_efi, synthetic_efi_bytes()).unwrap();
        let target = StagingTarget {
            input_path: stage_root.to_string_lossy().to_string(),
            mount_root: stage_root.to_string_lossy().to_string(),
            source: "/dev/nvme0n1p1".into(),
            btrfs_subvol: None,
            fstype: "vfat".into(),
            uuid: None,
            partuuid: None,
            disk_path: Some("/dev/nvme0n1".into()),
            part_number: Some(1),
            available_bytes: 100 * MIB,
        };

        let strategy = IpxeEspStrategy::with_runner_and_network(
            MockEfiRunner::new(false),
            StateStore::new(&state_path),
            || NetworkSummary {
                wired_up: vec!["eth0".into()],
                wifi_up: Vec::new(),
            },
        );
        let mut plan = strategy
            .plan_with_target(&sample_host(), &good_efi, &target, false, false)
            .unwrap();

        for bad in ["../escape.efi", "/tmp/escape.efi", "nested/dir.efi"] {
            plan.staged_entries[0].dest_relative = bad.into();
            let err = strategy.apply(&plan, &mut NoopProgress).unwrap_err();
            assert!(
                matches!(err, RambootError::UnsafePath(_)),
                "expected UnsafePath for `{bad}`, got {err}"
            );
        }

        assert!(!base.join("escape.efi").exists());
        assert!(!state_path.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
