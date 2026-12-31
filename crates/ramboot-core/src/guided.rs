//! Guided mode backend (`EfiBootNextStrategy`).
//!
//! Extracts kernel, initrd, and live payload layers onto a UEFI-readable staging
//! partition (typically the ESP or a dedicated FAT32 partition), creates a boot
//! entry with `efibootmgr --create-only` (without touching `BootOrder`), arms
//! one-shot `BootNext`, verifies SHA-256 digests, and rolls back automatically
//! if any step fails.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::error::{RambootError, Result};
use crate::host::{HostSnapshot, StagingTarget, is_fat_filesystem, resolve_staging_target};
use crate::inspector::{DistroFamily, ImageDescriptor};
use crate::preflight::{CheckSeverity, PreflightChecker};
use crate::sha256::sha256_file;
use crate::state::{AppliedState, STATE_SCHEMA_VERSION, StagedFileRecord, StateStore};
use crate::strategy::{
    BootMode, BootStrategy, CompatibilityStatus, ExecutionPlan, PlanRequest, PlanStep,
    PlannedFileCopy, ProgressSink, VerificationReport,
};

const MIB: u64 = 1024 * 1024;
/// Extra safety headroom for FAT32 cluster rounding and metadata.
const STAGING_HEADROOM_BYTES: u64 = 64 * MIB;
pub const RAMBOOT_DIR_NAME: &str = "ramboot";
pub const STAGING_MANIFEST_NAME: &str = "ramboot-manifest.json";
pub const RESCUE_README_NAME: &str = "RAMBOOT_RESCUE_README.txt";

/// Command abstraction so unit tests can verify every `efibootmgr` and `bsdtar`
/// invocation (including rollback) without touching firmware NVRAM.
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
        let output =
            Command::new(program)
                .args(args)
                .output()
                .map_err(|e| RambootError::CommandFailed {
                    command: format!("{program} {}", args.join(" ")),
                    message: e.to_string(),
                })?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }
}

pub struct EfiBootNextStrategy<R: CommandRunner = SystemRunner> {
    runner: R,
    state_store: StateStore,
}

impl Default for EfiBootNextStrategy<SystemRunner> {
    fn default() -> Self {
        Self::new(StateStore::default())
    }
}

impl EfiBootNextStrategy<SystemRunner> {
    pub fn new(state_store: StateStore) -> Self {
        Self {
            runner: SystemRunner,
            state_store,
        }
    }
}

impl<R: CommandRunner> EfiBootNextStrategy<R> {
    pub fn with_runner(runner: R, state_store: StateStore) -> Self {
        Self {
            runner,
            state_store,
        }
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    /// Builds a plan using an already-resolved `StagingTarget` (also useful for tests).
    pub fn plan_with_target(
        &self,
        host: &HostSnapshot,
        request: &PlanRequest,
        target: &StagingTarget,
    ) -> Result<ExecutionPlan> {
        let compat = PreflightChecker::new().evaluate_image(host, request.image.clone());
        if !compat.guided.ready {
            let blockers: Vec<String> = compat
                .guided
                .findings
                .iter()
                .filter(|f| f.severity == CheckSeverity::Blocker)
                .map(|f| f.message.clone())
                .collect();
            return Err(RambootError::PreflightBlocked(blockers.join("; ")));
        }

        let mut warnings: Vec<String> = compat
            .guided
            .findings
            .iter()
            .filter(|f| f.severity == CheckSeverity::Warning)
            .map(|f| f.message.clone())
            .collect();

        if !is_fat_filesystem(&target.fstype) {
            warnings.push(format!(
                "Staging filesystem `{}` is not FAT32/vfat; standard UEFI firmware may not be able to read the EFI kernel directly.",
                target.fstype
            ));
        }

        if is_fat_filesystem(&target.fstype) && request.image.any_component_exceeds_fat32 {
            return Err(RambootError::PreflightBlocked(
                "one or more extracted files exceed the 4 GiB FAT32 single-file limit".into(),
            ));
        }

        let (efi_disk, efi_part_number) = match (&target.disk_path, target.part_number) {
            (Some(disk), Some(num)) => (disk.clone(), num),
            _ => {
                return Err(RambootError::PreflightBlocked(format!(
                    "could not determine disk and partition number for staging source `{}`",
                    target.source
                )));
            }
        };

        let slug = slug_for_distro(request.image.distro);
        let staging_root = PathBuf::from(&target.mount_root);
        let staging_dir = staging_root.join(RAMBOOT_DIR_NAME).join(slug);

        let staged_entries = build_planned_copies(&request.image)?;
        let required_bytes = staged_entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes))
            .saturating_add(STAGING_HEADROOM_BYTES);

        if target.available_bytes < required_bytes {
            return Err(RambootError::InsufficientSpace {
                path: staging_root,
                required_bytes,
                available_bytes: target.available_bytes,
            });
        }

        let kernel_rel = validate_safe_relative_path(&request.image.kernel_path)?;
        let initrd_rel = validate_safe_relative_path(&request.image.initrd_path)?;

        let efi_loader_path =
            to_efi_path(&Path::new(RAMBOOT_DIR_NAME).join(slug).join(&kernel_rel));
        let efi_initrd_path =
            to_efi_path(&Path::new(RAMBOOT_DIR_NAME).join(slug).join(&initrd_rel));
        let efi_label = format!("ramboot ({})", short_distro_name(request.image.distro));

        let cmdline = build_efi_cmdline(
            &request.image,
            slug,
            target.uuid.as_deref(),
            &efi_initrd_path,
        )?;

        if target.uuid.is_none()
            && matches!(
                request.image.distro,
                DistroFamily::Ubuntu | DistroFamily::Debian
            )
        {
            warnings.push(
                "Staging partition UUID could not be resolved; live-boot/casper will search block devices for live-media-path."
                    .into(),
            );
        }

        let mut steps = vec![
            PlanStep {
                description: format!("Create staging directory `{}`", staging_dir.display()),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Extract {} file(s) ({:.2} GiB) from `{}` and compute SHA-256 digests",
                    staged_entries.len(),
                    gib(request.image.total_staged_bytes),
                    request.image.source_path
                ),
                target: Some(staging_dir.to_string_lossy().to_string()),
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
                    "Save state manifest to `{}` for `status` and `undo`",
                    self.state_store.path().display()
                ),
                target: Some(self.state_store.path().to_string_lossy().to_string()),
                destructive: false,
            },
        ];

        if request.keep_rescue {
            steps.push(PlanStep {
                description:
                    "Mark staged boot entry as rescue-kept (do not wipe this partition during OS install)"
                        .into(),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            });
        }

        Ok(ExecutionPlan {
            mode: BootMode::Guided,
            image_path: request.image.source_path.clone(),
            cmdline,
            dry_run: request.dry_run,
            keep_rescue: request.keep_rescue,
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
            staged_entries,
            warnings,
            steps,
        })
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
        expected_label: &str,
        armed_bootnext: bool,
    ) {
        if let Some(bootnum) = created_bootnum
            && let Ok(out) = self.runner.run("efibootmgr", &[])
            && out.success
            && parse_boot_entries(&out.stdout).contains(&bootnum.to_ascii_uppercase())
            && parse_boot_entry_label(&out.stdout, bootnum).as_deref() == Some(expected_label)
        {
            if armed_bootnext && parse_bootnext(&out.stdout).as_deref() == Some(bootnum) {
                let _ = self
                    .runner
                    .run("efibootmgr", &["--delete-bootnext".to_string()]);
            }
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

impl<R: CommandRunner> BootStrategy for EfiBootNextStrategy<R> {
    fn mode(&self) -> BootMode {
        BootMode::Guided
    }

    fn check(&self, host: &HostSnapshot, image: &ImageDescriptor) -> CompatibilityStatus {
        let compat = PreflightChecker::new().evaluate_image(host, image.clone());
        if !compat.guided.ready {
            CompatibilityStatus::Blocked
        } else if compat
            .guided
            .findings
            .iter()
            .any(|f| f.severity == CheckSeverity::Warning)
        {
            CompatibilityStatus::Warning
        } else {
            CompatibilityStatus::Supported
        }
    }

    fn plan(&self, host: &HostSnapshot, request: &PlanRequest) -> Result<ExecutionPlan> {
        let staging_path = request.staging_target.as_deref().ok_or_else(|| {
            RambootError::PreflightBlocked(
                "missing `--staging <path>` (pass a mounted FAT32 partition such as `/boot` or `/mnt/stage`)"
                    .into(),
            )
        })?;
        let target = resolve_staging_target(staging_path, host)?;
        self.plan_with_target(host, request, &target)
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

        let source_path = Path::new(&plan.image_path);
        if !source_path.exists() {
            return Err(RambootError::NotFound(source_path.to_path_buf()));
        }
        let source_is_dir = source_path.is_dir();

        let total_steps = plan.staged_entries.len() + 4;
        let mut step_idx = 0usize;
        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut created_bootnum: Option<String> = None;
        let mut armed_bootnext = false;

        let result = (|| -> Result<AppliedState> {
            step_idx += 1;
            progress.on_step(
                step_idx,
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

            let mut file_records = Vec::with_capacity(plan.staged_entries.len() + 1);
            let mut staged_files = Vec::with_capacity(plan.staged_entries.len() + 1);

            for entry in &plan.staged_entries {
                step_idx += 1;
                let rel = validate_safe_relative_path(&entry.dest_relative)?;
                let src_rel = validate_safe_relative_path(&entry.source_in_image)?;
                let dest = staging_dir.join(&rel);
                progress.on_step(
                    step_idx,
                    total_steps,
                    &format!(
                        "Staging {} ({:.1} MiB)",
                        entry.dest_relative,
                        entry.size_bytes as f64 / MIB as f64
                    ),
                );

                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }

                let expected_source_hash = if source_is_dir {
                    let src_file = source_path.join(&src_rel);
                    let src_hash = sha256_file(&src_file)?;
                    fs::copy(&src_file, &dest)?;
                    created_files.push(dest.clone());
                    Some(src_hash)
                } else {
                    let args = vec![
                        "-xf".to_string(),
                        source_path.to_string_lossy().to_string(),
                        "-C".to_string(),
                        staging_dir.to_string_lossy().to_string(),
                        entry.source_in_image.clone(),
                    ];
                    self.run_checked("bsdtar", &args)?;
                    created_files.push(dest.clone());
                    None
                };

                let meta = fs::symlink_metadata(&dest).map_err(|_| {
                    RambootError::VerificationFailed(format!(
                        "expected staged file `{}` was not created",
                        dest.display()
                    ))
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(RambootError::UnsafePath(format!(
                        "staged entry `{}` is not a regular file",
                        dest.display()
                    )));
                }
                let actual_size = meta.len();
                if entry.size_bytes > 0 && actual_size != entry.size_bytes {
                    return Err(RambootError::VerificationFailed(format!(
                        "size mismatch for `{}`: expected {} bytes, got {} bytes",
                        entry.dest_relative, entry.size_bytes, actual_size
                    )));
                }

                let actual_hash = sha256_file(&dest)?;
                if let Some(expected_hash) = expected_source_hash
                    && actual_hash != expected_hash
                {
                    return Err(RambootError::VerificationFailed(format!(
                        "SHA-256 mismatch for `{}`: expected {expected_hash}, got {actual_hash}",
                        entry.dest_relative
                    )));
                }

                staged_files.push(dest.to_string_lossy().to_string());
                file_records.push(StagedFileRecord {
                    relative_path: entry.dest_relative.clone(),
                    absolute_path: dest.to_string_lossy().to_string(),
                    size_bytes: actual_size,
                    sha256: actual_hash,
                });
            }

            if plan.keep_rescue {
                let readme_path = staging_dir.join(RESCUE_README_NAME);
                let content = format!(
                    "RAMBOOT RESCUE PARTITION — DO NOT FORMAT OR WIPE YET\n\
                     ====================================================\n\
                     This folder contains a staged live OS prepared by `ramboot`.\n\
                     Source image: {}\n\
                     EFI label:    {efi_label}\n\
                     \n\
                     After your new OS boots cleanly and you no longer need this rescue entry:\n\
                       sudo ramboot cleanup --force\n",
                    plan.image_path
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

            // Validate staged kernel & initrd headers BEFORE touching UEFI NVRAM.
            if let Some(kernel_rec) = file_records.first() {
                validate_kernel_header(Path::new(&kernel_rec.absolute_path), true)?;
            }
            if let Some(initrd_rec) = file_records.get(1) {
                validate_initrd_file(Path::new(&initrd_rec.absolute_path))?;
            }

            // Create EFI entry WITHOUT modifying BootOrder.
            step_idx += 1;
            progress.on_step(
                step_idx,
                total_steps,
                "Creating UEFI boot entry (--create-only, BootOrder untouched)",
            );
            let before = self.run_checked("efibootmgr", &[])?;
            let create_args = efibootmgr_create_args(
                efi_disk,
                efi_part_number,
                efi_loader_path,
                efi_label,
                &plan.cmdline,
            );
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

            // Arm one-shot BootNext.
            step_idx += 1;
            progress.on_step(
                step_idx,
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
                mode: BootMode::Guided,
                source_image: plan.image_path.clone(),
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

            step_idx += 1;
            progress.on_step(
                step_idx,
                total_steps,
                &format!(
                    "Writing state manifest {}",
                    self.state_store.path().display()
                ),
            );
            self.state_store.save(&state)?;

            // Write a portable copy on the staging partition so `ramboot cleanup`
            // can discover it even after a clean OS install wipes the old rootfs.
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
                efi_label,
                armed_bootnext,
            );
            return Err(err);
        }

        result
    }

    fn verify(&self, state: &AppliedState) -> Result<VerificationReport> {
        let mut ok = true;
        let mut details = Vec::new();

        for rec in &state.file_records {
            let path = Path::new(&rec.absolute_path);
            if !path.is_file() {
                ok = false;
                details.push(format!("[FAIL] Missing staged file: {}", rec.absolute_path));
                continue;
            }
            let meta = fs::metadata(path)?;
            if meta.len() != rec.size_bytes {
                ok = false;
                details.push(format!(
                    "[FAIL] Size mismatch for {}: expected {} bytes, got {} bytes",
                    rec.relative_path,
                    rec.size_bytes,
                    meta.len()
                ));
                continue;
            }
            let hash = sha256_file(path)?;
            if hash != rec.sha256 {
                ok = false;
                details.push(format!(
                    "[FAIL] SHA-256 mismatch for {}: expected {}, got {hash}",
                    rec.relative_path, rec.sha256
                ));
            } else {
                details.push(format!(
                    "[OK]   {} ({} bytes, sha256 {}...)",
                    rec.relative_path,
                    rec.size_bytes,
                    &hash[..12]
                ));
            }
        }

        if let Some(bootnum) = &state.efi_boot_num {
            match self.runner.run("efibootmgr", &[]) {
                Ok(out) if out.success => {
                    let entries = parse_boot_entries(&out.stdout);
                    if entries.contains(&bootnum.to_ascii_uppercase()) {
                        details.push(format!("[OK]   UEFI entry Boot{bootnum} is present."));
                    } else {
                        ok = false;
                        details.push(format!("[FAIL] UEFI entry Boot{bootnum} is missing."));
                    }
                    match parse_bootnext(&out.stdout) {
                        Some(next) if next.eq_ignore_ascii_case(bootnum) => {
                            details.push(format!("[OK]   BootNext is armed to Boot{next}."));
                        }
                        Some(other) => {
                            details.push(format!(
                                "[WARN] BootNext currently points to Boot{other} (not Boot{bootnum})."
                            ));
                        }
                        None => {
                            details.push(
                                "[WARN] BootNext is not currently armed (it may already have been consumed on reboot)."
                                    .into(),
                            );
                        }
                    }
                }
                Ok(out) => {
                    ok = false;
                    details.push(format!("[FAIL] `efibootmgr` failed: {}", out.stderr.trim()));
                }
                Err(err) => {
                    ok = false;
                    details.push(format!("[FAIL] Could not query `efibootmgr`: {err}"));
                }
            }
        }

        Ok(VerificationReport { ok, details })
    }

    fn undo(&self, state: &AppliedState) -> Result<()> {
        if let Some(bootnum) = &state.efi_boot_num {
            let bootnum_upper = bootnum.to_ascii_uppercase();
            let current = self.run_checked("efibootmgr", &[])?;

            if parse_boot_entries(&current.stdout).contains(&bootnum_upper) {
                let actual_label = parse_boot_entry_label(&current.stdout, &bootnum_upper);
                if actual_label.as_deref() != state.efi_label.as_deref()
                    || !state
                        .efi_label
                        .as_deref()
                        .is_some_and(|label| label.starts_with("ramboot ("))
                {
                    return Err(RambootError::PreflightBlocked(format!(
                        "refusing to modify Boot{bootnum_upper}: EFI entry label does not match the recorded Ramboot label"
                    )));
                }
                if parse_bootnext(&current.stdout).as_deref() == Some(bootnum_upper.as_str()) {
                    self.run_checked("efibootmgr", &["--delete-bootnext".to_string()])?;
                }
                self.run_checked(
                    "efibootmgr",
                    &[
                        "--bootnum".to_string(),
                        bootnum_upper,
                        "--delete-bootnum".to_string(),
                    ],
                )?;
            }
        }

        if let (Some(root), Some(dir)) = (&state.staging_root, &state.staging_dir) {
            let root_path = Path::new(root);
            let dir_path = Path::new(dir);
            validate_staging_containment(root_path, dir_path)?;
            let mut paths: Vec<PathBuf> = state.staged_files.iter().map(PathBuf::from).collect();
            paths.push(dir_path.join(STAGING_MANIFEST_NAME));
            remove_owned_files(dir_path, &paths);
        }

        self.state_store.remove()?;
        Ok(())
    }
}

pub fn slug_for_distro(distro: DistroFamily) -> &'static str {
    match distro {
        DistroFamily::Arch => "arch-live",
        DistroFamily::Debian => "debian-live",
        DistroFamily::Ubuntu => "ubuntu-live",
        DistroFamily::Fedora => "fedora-live",
    }
}

fn short_distro_name(distro: DistroFamily) -> &'static str {
    match distro {
        DistroFamily::Arch => "Arch Linux",
        DistroFamily::Debian => "Debian Live",
        DistroFamily::Ubuntu => "Ubuntu Live",
        DistroFamily::Fedora => "Fedora Live",
    }
}

/// Validates that a staged kernel image has a recognizable bootable header.
///
/// For UEFI `BootNext` (`require_efi_stub = true`), the kernel must contain a
/// valid PE/COFF header: `MZ` at offset `0x00`, a bounds-checked `e_lfanew`
/// pointer at offset `0x3c..0x40`, and the `PE\0\0` signature at `e_lfanew`.
/// For `kexec`, accepts a valid PE/COFF header, x86 Linux bzImage `HdrS`
/// (at offset `0x202`), or ELF (`\x7fELF`).
pub fn validate_kernel_header(path: &Path, require_efi_stub: bool) -> Result<()> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut buf = [0u8; 0x210];
    let n = file.read(&mut buf)?;
    if n < 4 {
        return Err(RambootError::VerificationFailed(format!(
            "kernel file `{}` is empty or truncated ({n} bytes)",
            path.display()
        )));
    }

    let has_pe = has_valid_pe_signature(&mut file, file_len, &buf[..n]);
    let has_elf = &buf[0..4] == b"\x7fELF";
    let has_bzimage = n >= 0x206 && &buf[0x202..0x206] == b"HdrS";

    if require_efi_stub {
        if !has_pe {
            return Err(RambootError::VerificationFailed(format!(
                "kernel `{}` does not have a valid PE/COFF (`MZ` + `PE\\0\\0`) header required for direct UEFI EFISTUB boot",
                path.display()
            )));
        }
        return Ok(());
    }

    if !has_pe && !has_bzimage && !has_elf {
        return Err(RambootError::VerificationFailed(format!(
            "kernel `{}` does not match any recognized Linux kernel header (PE/COFF, bzImage `HdrS`, or `ELF`)",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn has_valid_pe_signature<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    file_len: u64,
    prefix: &[u8],
) -> bool {
    const COFF_HEADER_LEN: u64 = 20;
    const PE_SIG_LEN: u64 = 4;
    const MIN_PE32_OPT_LEN: u64 = 96;
    const MIN_PE32_PLUS_OPT_LEN: u64 = 112;
    const SECTION_HEADER_LEN: u64 = 40;
    const IMAGE_SUBSYSTEM_EFI_APPLICATION: u16 = 10;

    if prefix.len() < 0x40 || prefix[0] != b'M' || prefix[1] != b'Z' {
        return false;
    }
    let e_lfanew =
        u32::from_le_bytes([prefix[0x3c], prefix[0x3d], prefix[0x3e], prefix[0x3f]]) as u64;
    if e_lfanew < 0x40 {
        return false;
    }

    // Need PE signature (4 bytes) + COFF file header (20 bytes).
    let Some(opt_start) = e_lfanew.checked_add(PE_SIG_LEN + COFF_HEADER_LEN) else {
        return false;
    };
    if opt_start > file_len {
        return false;
    }

    let mut pe_and_coff = [0u8; 24];
    if !read_at(reader, prefix, e_lfanew, &mut pe_and_coff) {
        return false;
    }
    if &pe_and_coff[0..4] != b"PE\0\0" {
        return false;
    }

    let coff = &pe_and_coff[4..24];
    let machine = u16::from_le_bytes([coff[0], coff[1]]);
    let expected_machine = if cfg!(target_arch = "x86_64") {
        0x8664
    } else if cfg!(target_arch = "x86") {
        0x014c
    } else if cfg!(target_arch = "aarch64") {
        0xAA64
    } else {
        return false;
    };
    if machine != expected_machine {
        return false;
    }
    let num_sections = u16::from_le_bytes([coff[2], coff[3]]) as u64;
    let size_of_optional_header = u16::from_le_bytes([coff[16], coff[17]]) as u64;
    if num_sections == 0 || size_of_optional_header < MIN_PE32_OPT_LEN {
        return false;
    }

    let Some(section_table_start) = opt_start.checked_add(size_of_optional_header) else {
        return false;
    };
    let Some(section_table_len) = num_sections.checked_mul(SECTION_HEADER_LEN) else {
        return false;
    };
    let Some(headers_end) = section_table_start.checked_add(section_table_len) else {
        return false;
    };
    if headers_end > file_len {
        return false;
    }

    // Read Optional Header prefix up to and including Subsystem (offset 68..70).
    let mut opt_prefix = [0u8; 70];
    if !read_at(reader, prefix, opt_start, &mut opt_prefix) {
        return false;
    }
    let magic = u16::from_le_bytes([opt_prefix[0], opt_prefix[1]]);
    let min_opt_len = match magic {
        0x010b => MIN_PE32_OPT_LEN,
        0x020b => MIN_PE32_PLUS_OPT_LEN,
        _ => return false,
    };
    if size_of_optional_header < min_opt_len {
        return false;
    }

    let subsystem = u16::from_le_bytes([opt_prefix[68], opt_prefix[69]]);
    subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION
}

fn read_at<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    prefix: &[u8],
    offset: u64,
    out: &mut [u8],
) -> bool {
    if let Some(end) = offset.checked_add(out.len() as u64)
        && end as usize <= prefix.len()
    {
        out.copy_from_slice(&prefix[offset as usize..end as usize]);
        return true;
    }
    if reader.seek(std::io::SeekFrom::Start(offset)).is_err() {
        return false;
    }
    reader.read_exact(out).is_ok()
}

/// Ensures an extracted initrd/initramfs file is present and non-empty.
pub fn validate_initrd_file(path: &Path) -> Result<()> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(RambootError::VerificationFailed(format!(
            "initrd file `{}` is empty or not a regular file",
            path.display()
        )));
    }
    Ok(())
}

/// Validates a relative path from an ISO or manifest so it cannot escape the staging dir.
pub fn validate_safe_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(RambootError::UnsafePath(format!("invalid path `{raw}`")));
    }
    let path = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RambootError::UnsafePath(format!(
                    "path traversal or absolute path rejected: `{raw}`"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(RambootError::UnsafePath(format!(
            "empty relative path `{raw}`"
        )));
    }
    Ok(clean)
}

/// Ensures `staging_dir` is strictly `<staging_root>/ramboot/<slug>` (never deletes root or `/boot`).
pub(crate) fn validate_staging_containment(staging_root: &Path, staging_dir: &Path) -> Result<()> {
    let rel = staging_dir.strip_prefix(staging_root).map_err(|_| {
        RambootError::UnsafePath(format!(
            "staging dir `{}` is not inside staging root `{}`",
            staging_dir.display(),
            staging_root.display()
        ))
    })?;
    let parts: Vec<_> = rel.components().collect();
    if parts.len() != 2
        || parts[0].as_os_str() != RAMBOOT_DIR_NAME
        || !matches!(parts[1], Component::Normal(_))
    {
        return Err(RambootError::UnsafePath(format!(
            "refusing staging dir `{}`: must be `<root>/{RAMBOOT_DIR_NAME}/<slug>`",
            staging_dir.display()
        )));
    }
    Ok(())
}

fn build_planned_copies(image: &ImageDescriptor) -> Result<Vec<PlannedFileCopy>> {
    let mut copies = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |src: &str, size_bytes: u64| -> Result<()> {
        let clean = validate_safe_relative_path(src)?;
        let normalized = clean.to_string_lossy().replace('\\', "/");
        if seen.insert(normalized.clone()) {
            copies.push(PlannedFileCopy {
                source_in_image: src.to_string(),
                dest_relative: normalized,
                size_bytes,
            });
        }
        Ok(())
    };

    push_unique(&image.kernel_path, image.kernel_size_bytes)?;
    push_unique(&image.initrd_path, image.initrd_size_bytes)?;

    if image.payload_files.is_empty() {
        push_unique(&image.rootfs_path, image.rootfs_size_bytes)?;
    } else {
        for payload in &image.payload_files {
            push_unique(&payload.path, payload.size_bytes)?;
        }
    }

    Ok(copies)
}

pub fn build_efi_cmdline(
    image: &ImageDescriptor,
    slug: &str,
    fs_uuid: Option<&str>,
    efi_initrd_path: &str,
) -> Result<String> {
    let base = match image.distro {
        DistroFamily::Arch => {
            let uuid = fs_uuid.ok_or_else(|| {
                RambootError::PreflightBlocked(
                    "Arch Linux (archiso) Guided mode requires a staging filesystem UUID".into(),
                )
            })?;
            format!(
                "archisobasedir={RAMBOOT_DIR_NAME}/{slug}/arch archisodevice=/dev/disk/by-uuid/{uuid} copytoram"
            )
        }
        DistroFamily::Ubuntu => {
            format!(
                "boot=casper toram live-media-path={RAMBOOT_DIR_NAME}/{slug}/casper ignore_uuid"
            )
        }
        DistroFamily::Debian => {
            format!("boot=live components toram live-media-path={RAMBOOT_DIR_NAME}/{slug}/live")
        }
        DistroFamily::Fedora => {
            let uuid = fs_uuid.ok_or_else(|| {
                RambootError::PreflightBlocked(
                    "Fedora (dracut) Guided mode requires a staging filesystem UUID".into(),
                )
            })?;
            let squashimg = Path::new(&image.rootfs_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("squashfs.img");
            format!(
                "root=live:UUID={uuid} rd.live.dir={RAMBOOT_DIR_NAME}/{slug}/LiveOS rd.live.squashimg={squashimg} rd.live.ram=1"
            )
        }
    };
    Ok(format!("{base} initrd={efi_initrd_path}"))
}

pub fn efibootmgr_create_args(
    disk: &str,
    part_num: u32,
    loader: &str,
    label: &str,
    cmdline: &str,
) -> Vec<String> {
    vec![
        "--create-only".to_string(),
        "--disk".to_string(),
        disk.to_string(),
        "--part".to_string(),
        part_num.to_string(),
        "--label".to_string(),
        label.to_string(),
        "--loader".to_string(),
        loader.to_string(),
        "--unicode".to_string(),
        cmdline.to_string(),
    ]
}

pub(crate) fn to_efi_path(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\");
    if !s.starts_with('\\') {
        s.insert(0, '\\');
    }
    s
}

/// Returns the description associated with a specific UEFI boot number.
pub fn parse_boot_entry_label(output: &str, bootnum: &str) -> Option<String> {
    if bootnum.len() != 4 || !bootnum.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let wanted = bootnum.to_ascii_uppercase();
    output.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("Boot")?;
        if rest.len() < 6 || !rest[..4].eq_ignore_ascii_case(&wanted) {
            return None;
        }
        let separator = rest.as_bytes()[4];
        if separator != b'*' && separator != b' ' {
            return None;
        }
        let description = rest[5..].trim();
        let description = description
            .split_once('\t')
            .map_or(description, |(label, _)| label)
            .split_once(" HD(")
            .map_or_else(
                || {
                    description
                        .split_once(" File(")
                        .map_or(description, |(label, _)| label)
                },
                |(label, _)| label,
            )
            .trim();
        (!description.is_empty()).then(|| description.to_string())
    })
}

pub fn parse_boot_entries(output: &str) -> BTreeSet<String> {
    let mut entries = BTreeSet::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Boot") else {
            continue;
        };
        if rest.len() >= 5 {
            let hex = &rest[..4];
            let sep = rest.as_bytes()[4];
            if (sep == b'*' || sep == b' ') && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                entries.insert(hex.to_ascii_uppercase());
            }
        }
    }
    entries
}

pub fn parse_created_bootnum(before: &str, after: &str) -> Option<String> {
    let prev = parse_boot_entries(before);
    let curr = parse_boot_entries(after);
    curr.difference(&prev).next().cloned()
}

pub fn parse_bootnext(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("BootNext:") {
            let val = rest.trim();
            if val.len() == 4 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(val.to_ascii_uppercase());
            }
        }
    }
    None
}

pub(crate) fn remove_owned_files(staging_dir: &Path, files: &[PathBuf]) {
    let mut parent_dirs = BTreeSet::new();
    for file in files {
        if !file.starts_with(staging_dir) {
            continue;
        }
        if let Some(parent) = file.parent() {
            let mut cur = parent;
            while cur.starts_with(staging_dir) {
                parent_dirs.insert(cur.to_path_buf());
                if cur == staging_dir {
                    break;
                }
                match cur.parent() {
                    Some(next) => cur = next,
                    None => break,
                }
            }
        }
        let _ = fs::remove_file(file);
    }

    // Remove deepest empty directories first, stopping at `staging_dir`.
    let mut dirs: Vec<PathBuf> = parent_dirs.into_iter().collect();
    dirs.sort_by_key(|a| std::cmp::Reverse(a.as_os_str().len()));
    for dir in dirs {
        if dir.starts_with(staging_dir) {
            let _ = fs::remove_dir(&dir);
        }
    }
    let _ = fs::remove_dir(staging_dir);
    // Also remove the parent `<root>/ramboot` directory if it is now completely empty.
    if staging_dir.file_name().is_some()
        && let Some(parent) = staging_dir.parent()
        && parent.file_name().is_some_and(|n| n == RAMBOOT_DIR_NAME)
    {
        let _ = fs::remove_dir(parent);
    }
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{FirmwareMode, LockdownMode, MemoryInfo, SecureBootState, ToolAvailability};
    use crate::inspector::PayloadFile;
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
        has_entry_0005: bool,
        boot_next: Option<String>,
        fail_on_bootnext: bool,
    }

    impl MockEfiRunner {
        fn new(fail_on_bootnext: bool) -> Self {
            Self {
                state: Rc::new(RefCell::new(MockEfiState {
                    commands: Vec::new(),
                    has_entry_0005: false,
                    boot_next: None,
                    fail_on_bootnext,
                })),
            }
        }

        fn render(&self) -> String {
            let s = self.state.borrow();
            let mut out = String::new();
            if let Some(next) = &s.boot_next {
                out.push_str(&format!("BootNext: {next}\n"));
            }
            out.push_str("BootCurrent: 0001\nBootOrder: 0001,0000\n");
            out.push_str("Boot0000* Windows Boot Manager\n");
            out.push_str("Boot0001* Linux Boot Manager\n");
            if s.has_entry_0005 {
                out.push_str("Boot0005* ramboot (Arch Linux)\n");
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

            if program != "efibootmgr" {
                return Ok(CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: format!("unexpected command {program}"),
                });
            }

            if args.is_empty() {
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }

            if args.iter().any(|a| a == "--create-only") {
                self.state.borrow_mut().has_entry_0005 = true;
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }

            if let Some(pos) = args.iter().position(|a| a == "--bootnext") {
                if self.state.borrow().fail_on_bootnext {
                    return Ok(CommandOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "simulated BootNext failure".into(),
                    });
                }
                let val = args[pos + 1].to_ascii_uppercase();
                self.state.borrow_mut().boot_next = Some(val);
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
                self.state.borrow_mut().has_entry_0005 = false;
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.render(),
                    stderr: String::new(),
                });
            }

            Ok(CommandOutput {
                success: false,
                stdout: String::new(),
                stderr: "unhandled mock efibootmgr args".into(),
            })
        }
    }

    fn sample_host() -> HostSnapshot {
        let mut tools = BTreeMap::new();
        for name in ["efibootmgr", "bsdtar"] {
            tools.insert(
                name.into(),
                ToolAvailability {
                    name: name.into(),
                    found: true,
                    path: Some(format!("/usr/bin/{name}")),
                },
            );
        }
        HostSnapshot {
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: Some("6.18.0".into()),
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Disabled,
            lockdown: LockdownMode::None,
            memory: MemoryInfo {
                total_bytes: 16 * 1024 * 1024 * 1024,
                available_bytes: 12 * 1024 * 1024 * 1024,
            },
            root_mount: None,
            partitions: Vec::new(),
            batteries: Vec::new(),
            tools,
        }
    }

    fn write_synthetic_pe(buf: &mut [u8], pe_offset: usize, subsystem: u16, num_sections: u16) {
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
        buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        // COFF file header (20 bytes)
        let coff = pe_offset + 4;
        let machine: u16 = if cfg!(target_arch = "x86_64") {
            0x8664
        } else if cfg!(target_arch = "x86") {
            0x014c
        } else if cfg!(target_arch = "aarch64") {
            0xAA64
        } else {
            0
        };
        buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&(112u16).to_le_bytes()); // SizeOfOptionalHeader (PE32+)
        // Optional header (PE32+ = 0x020b)
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
    }

    fn synthetic_efistub_kernel() -> Vec<u8> {
        let mut buf = vec![0u8; 0x210];
        write_synthetic_pe(&mut buf, 0x40, 10, 1);
        buf[0x202..0x206].copy_from_slice(b"HdrS");
        buf
    }

    fn create_mock_arch_dir(base: &Path) -> ImageDescriptor {
        let _ = fs::remove_dir_all(base);
        fs::create_dir_all(base.join("arch/boot/x86_64")).unwrap();
        fs::create_dir_all(base.join("arch/x86_64")).unwrap();
        let kernel = synthetic_efistub_kernel();
        let kernel_len = kernel.len() as u64;
        fs::write(base.join("arch/boot/x86_64/vmlinuz-linux"), &kernel).unwrap();
        fs::write(
            base.join("arch/boot/x86_64/initramfs-linux.img"),
            b"initrd-bytes",
        )
        .unwrap();
        fs::write(base.join("arch/x86_64/airootfs.sfs"), b"squashfs-bytes").unwrap();

        ImageDescriptor {
            source_path: base.to_string_lossy().to_string(),
            image_size_bytes: kernel_len + 12 + 14,
            distro: DistroFamily::Arch,
            kernel_path: "arch/boot/x86_64/vmlinuz-linux".into(),
            kernel_size_bytes: kernel_len,
            initrd_path: "arch/boot/x86_64/initramfs-linux.img".into(),
            initrd_size_bytes: 12,
            rootfs_path: "arch/x86_64/airootfs.sfs".into(),
            rootfs_size_bytes: 14,
            payload_files: vec![PayloadFile {
                path: "arch/x86_64/airootfs.sfs".into(),
                size_bytes: 14,
            }],
            total_staged_bytes: kernel_len + 12 + 14,
            ram_boot_param: "copytoram".into(),
            recommended_cmdline: "copytoram".into(),
            min_ram_bytes: 512 * MIB,
            recommended_ram_bytes: 2 * 1024 * MIB,
            exceeds_fat32_limit: false,
            raw_iso_exceeds_fat32: false,
            any_component_exceeds_fat32: false,
            entry_count: 5,
        }
    }

    #[test]
    fn parses_exact_efi_entry_label_without_matching_other_boot_numbers() {
        let output =
            "Boot0005* ramboot (Arch Linux) HD(1,GPT,... )\nBoot0006* Windows Boot Manager\n";
        assert_eq!(
            parse_boot_entry_label(output, "0005").as_deref(),
            Some("ramboot (Arch Linux)")
        );
        assert_eq!(
            parse_boot_entry_label(output, "0006").as_deref(),
            Some("Windows Boot Manager")
        );
        assert_eq!(parse_boot_entry_label(output, "0007"), None);
        assert_eq!(parse_boot_entry_label(output, "000G"), None);
    }

    #[test]
    fn parses_efibootmgr_entries_and_diff() {
        let before =
            "BootCurrent: 0001\nBootOrder: 0001,0000\nBoot0000* Windows\nBoot0001* Linux\n";
        let after = "BootNext: 000A\nBootCurrent: 0001\nBootOrder: 0001,0000\nBoot0000* Windows\nBoot0001* Linux\nBoot000A* ramboot\n";
        assert_eq!(
            parse_created_bootnum(before, after).as_deref(),
            Some("000A")
        );
        assert_eq!(parse_bootnext(after).as_deref(), Some("000A"));
    }

    #[test]
    fn rejects_unsafe_paths_and_containment() {
        assert!(validate_safe_relative_path("../etc/passwd").is_err());
        assert!(validate_safe_relative_path("/etc/passwd").is_err());
        assert!(validate_safe_relative_path("a\\b").is_err());
        assert!(validate_safe_relative_path("casper/vmlinuz").is_ok());

        assert!(validate_staging_containment(Path::new("/boot"), Path::new("/boot")).is_err());
        assert!(
            validate_staging_containment(Path::new("/boot"), Path::new("/boot/ramboot")).is_err()
        );
        assert!(
            validate_staging_containment(Path::new("/boot"), Path::new("/boot/ramboot/arch-live"))
                .is_ok()
        );
    }

    #[test]
    fn apply_verify_and_undo_happy_path_uses_create_only() {
        let base = std::env::temp_dir().join(format!("ramboot_guided_ok_{}", std::process::id()));
        let src_dir = base.join("src");
        let stage_root = base.join("stage");
        let state_path = base.join("state/state.json");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&stage_root).unwrap();

        let image = create_mock_arch_dir(&src_dir);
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
            available_bytes: 2 * 1024 * MIB,
        };

        let mock = MockEfiRunner::new(false);
        let strategy = EfiBootNextStrategy::with_runner(mock.clone(), StateStore::new(&state_path));

        let plan = strategy
            .plan_with_target(
                &sample_host(),
                &PlanRequest {
                    image,
                    staging_target: Some(stage_root.clone()),
                    keep_rescue: false,
                    dry_run: false,
                },
                &target,
            )
            .unwrap();

        assert!(plan.cmdline.contains("copytoram"));
        assert!(
            plan.cmdline
                .contains("archisodevice=/dev/disk/by-uuid/1234-ABCD")
        );
        assert!(
            plan.cmdline
                .contains("initrd=\\ramboot\\arch-live\\arch\\boot\\x86_64\\initramfs-linux.img")
        );

        let applied = strategy.apply(&plan, &mut NoopProgress).unwrap();
        assert_eq!(applied.efi_boot_num.as_deref(), Some("0005"));
        assert_eq!(applied.file_records.len(), 3);
        assert!(mock.state.borrow().commands.iter().any(|(cmd, args)| {
            cmd == "efibootmgr" && args.iter().any(|a| a == "--create-only")
        }));
        assert!(!mock.state.borrow().commands.iter().any(|(cmd, args)| {
            cmd == "efibootmgr"
                && args
                    .iter()
                    .any(|a| a == "--create" || a == "-c" || a == "--bootorder")
        }));

        // Verify passes initially.
        let verify_ok = strategy.verify(&applied).unwrap();
        assert!(verify_ok.ok);

        // Tampering with a staged file causes verify() to catch SHA-256 mismatch.
        let kernel_dest = stage_root.join("ramboot/arch-live/arch/boot/x86_64/vmlinuz-linux");
        fs::write(&kernel_dest, b"CORRUPTED!!!").unwrap();
        let verify_bad = strategy.verify(&applied).unwrap();
        assert!(!verify_bad.ok);

        // Undo clears BootNext, deletes Boot0005, deletes staged files, removes manifest.
        strategy.undo(&applied).unwrap();
        assert!(!mock.state.borrow().has_entry_0005);
        assert_eq!(mock.state.borrow().boot_next, None);
        assert!(!stage_root.join("ramboot/arch-live").exists());
        assert!(stage_root.exists());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rolls_back_files_and_boot_entry_if_bootnext_fails() {
        let base = std::env::temp_dir().join(format!("ramboot_guided_rb_{}", std::process::id()));
        let src_dir = base.join("src");
        let stage_root = base.join("stage");
        let state_path = base.join("state/state.json");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&stage_root).unwrap();

        let image = create_mock_arch_dir(&src_dir);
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
            available_bytes: 2 * 1024 * MIB,
        };

        let mock = MockEfiRunner::new(true);
        let strategy = EfiBootNextStrategy::with_runner(mock.clone(), StateStore::new(&state_path));

        let plan = strategy
            .plan_with_target(
                &sample_host(),
                &PlanRequest {
                    image,
                    staging_target: Some(stage_root.clone()),
                    keep_rescue: false,
                    dry_run: false,
                },
                &target,
            )
            .unwrap();

        assert!(strategy.apply(&plan, &mut NoopProgress).is_err());
        assert!(!mock.state.borrow().has_entry_0005);
        assert_eq!(mock.state.borrow().boot_next, None);
        assert!(!stage_root.join("ramboot/arch-live").exists());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_to_apply_dry_run_plan() {
        let base = std::env::temp_dir().join(format!("ramboot_guided_dr_{}", std::process::id()));
        let src_dir = base.join("src");
        let stage_root = base.join("stage");
        let state_path = base.join("state/state.json");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&stage_root).unwrap();

        let image = create_mock_arch_dir(&src_dir);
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
            available_bytes: 2 * 1024 * MIB,
        };

        let mock = MockEfiRunner::new(false);
        let strategy = EfiBootNextStrategy::with_runner(mock.clone(), StateStore::new(&state_path));

        let plan = strategy
            .plan_with_target(
                &sample_host(),
                &PlanRequest {
                    image,
                    staging_target: Some(stage_root.clone()),
                    keep_rescue: false,
                    dry_run: true,
                },
                &target,
            )
            .unwrap();

        assert!(strategy.apply(&plan, &mut NoopProgress).is_err());
        assert!(mock.state.borrow().commands.is_empty());
        assert!(!stage_root.join("ramboot").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn keep_rescue_writes_readme_and_portable_manifest_and_undo_cleans_parent() {
        let base = std::env::temp_dir().join(format!("ramboot_guided_kr_{}", std::process::id()));
        let src_dir = base.join("src");
        let stage_root = base.join("stage");
        let state_path = base.join("state/state.json");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&stage_root).unwrap();

        let image = create_mock_arch_dir(&src_dir);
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
            available_bytes: 2 * 1024 * MIB,
        };

        let mock = MockEfiRunner::new(false);
        let strategy = EfiBootNextStrategy::with_runner(mock, StateStore::new(&state_path));

        let plan = strategy
            .plan_with_target(
                &sample_host(),
                &PlanRequest {
                    image,
                    staging_target: Some(stage_root.clone()),
                    keep_rescue: true,
                    dry_run: false,
                },
                &target,
            )
            .unwrap();

        let applied = strategy.apply(&plan, &mut NoopProgress).unwrap();
        assert!(applied.keep_rescue);
        let staging_dir = stage_root.join("ramboot/arch-live");
        assert!(staging_dir.join(RESCUE_README_NAME).is_file());
        assert!(staging_dir.join(STAGING_MANIFEST_NAME).is_file());
        assert!(strategy.verify(&applied).unwrap().ok);

        strategy.undo(&applied).unwrap();
        assert!(!staging_dir.exists());
        assert!(!stage_root.join("ramboot").exists());
        assert!(stage_root.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validates_kernel_and_initrd_headers() {
        let base = std::env::temp_dir().join(format!("ramboot_hdr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Valid EFI stub kernel passes both strict and kexec checks.
        let efistub = base.join("vmlinuz-efi");
        fs::write(&efistub, synthetic_efistub_kernel()).unwrap();
        assert!(validate_kernel_header(&efistub, true).is_ok());
        assert!(validate_kernel_header(&efistub, false).is_ok());

        // Valid PE32+ EFI application located beyond the initial 0x210 prefix also passes.
        let mut far_pe = vec![0u8; 0x500];
        write_synthetic_pe(&mut far_pe, 0x300, 10, 2);
        let far_pe_path = base.join("vmlinuz-far-pe");
        fs::write(&far_pe_path, &far_pe).unwrap();
        assert!(validate_kernel_header(&far_pe_path, true).is_ok());

        // Truncated PE (only MZ + e_lfanew + PE\0\0, missing COFF/Optional header) is rejected.
        // A valid PE signature for a different CPU architecture is rejected.
        let wrong_arch = base.join("pe-wrong-arch");
        let mut wrong = vec![0u8; 0x210];
        write_synthetic_pe(&mut wrong, 0x40, 10, 1);
        let wrong_machine: u16 = if cfg!(target_arch = "x86_64") {
            0xAA64
        } else {
            0x8664
        };
        wrong[0x44..0x46].copy_from_slice(&wrong_machine.to_le_bytes());
        fs::write(&wrong_arch, &wrong).unwrap();
        assert!(validate_kernel_header(&wrong_arch, true).is_err());

        let trunc_pe = base.join("pe-trunc");
        let mut trunc = vec![0u8; 0x60];
        trunc[0] = b'M';
        trunc[1] = b'Z';
        trunc[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        trunc[0x40..0x44].copy_from_slice(b"PE\0\0");
        fs::write(&trunc_pe, &trunc).unwrap();
        assert!(validate_kernel_header(&trunc_pe, true).is_err());
        assert!(validate_kernel_header(&trunc_pe, false).is_err());

        // Non-EFI PE subsystem (e.g. Windows GUI = 2) is rejected.
        let gui_pe = base.join("pe-gui");
        let mut gui = vec![0u8; 0x210];
        write_synthetic_pe(&mut gui, 0x40, 2, 1);
        fs::write(&gui_pe, &gui).unwrap();
        assert!(validate_kernel_header(&gui_pe, true).is_err());
        assert!(validate_kernel_header(&gui_pe, false).is_err());

        // MZ-only file (no valid PE\0\0 signature) is rejected for both.
        let mz_only = base.join("mz-fake");
        let mut fake = vec![0u8; 0x100];
        fake[0] = b'M';
        fake[1] = b'Z';
        fake[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        fake[0x40..0x44].copy_from_slice(b"NOPE");
        fs::write(&mz_only, &fake).unwrap();
        assert!(validate_kernel_header(&mz_only, true).is_err());
        assert!(validate_kernel_header(&mz_only, false).is_err());

        // Out-of-bounds e_lfanew is rejected safely without panicking.
        let oob_pe = base.join("mz-oob");
        let mut oob = vec![0u8; 0x80];
        oob[0] = b'M';
        oob[1] = b'Z';
        oob[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        fs::write(&oob_pe, &oob).unwrap();
        assert!(validate_kernel_header(&oob_pe, true).is_err());
        assert!(validate_kernel_header(&oob_pe, false).is_err());

        // Plain bzImage (no MZ) passes kexec check, rejected for direct UEFI stub.
        let mut bz = vec![0u8; 0x210];
        bz[0x202..0x206].copy_from_slice(b"HdrS");
        let bz_path = base.join("vmlinuz-bz");
        fs::write(&bz_path, &bz).unwrap();
        assert!(validate_kernel_header(&bz_path, true).is_err());
        assert!(validate_kernel_header(&bz_path, false).is_ok());

        // Garbage text file rejected for both.
        let bad = base.join("not-a-kernel");
        fs::write(&bad, b"hello world not a kernel").unwrap();
        assert!(validate_kernel_header(&bad, true).is_err());
        assert!(validate_kernel_header(&bad, false).is_err());

        // Empty initrd rejected; non-empty accepted.
        let empty_initrd = base.join("empty.img");
        fs::write(&empty_initrd, b"").unwrap();
        assert!(validate_initrd_file(&empty_initrd).is_err());
        let ok_initrd = base.join("ok.img");
        fs::write(&ok_initrd, b"initramfs").unwrap();
        assert!(validate_initrd_file(&ok_initrd).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
